"""Composition locale d'images : zones explicites ou objets segmentés, sans accès réseau."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import zipfile
from xml.etree.ElementTree import Element, SubElement, tostring

from PIL import Image, ImageOps, ImageDraw, ImageFilter, ImageChops

MODELE = '/srv/si-app/vision/models/sam2.1-hiera-tiny'


def lire_image(path):
    source = Path(path)
    if source.stat().st_size > 20 * 1024 * 1024:
        raise ValueError('Image supérieure à 20 Mio.')
    with Image.open(source) as image:
        if image.format not in ('PNG', 'JPEG', 'MPO', 'WEBP') or image.width * image.height > 40000000:
            raise ValueError('Format ou dimensions non pris en charge.')
        return ImageOps.exif_transpose(image).convert('RGB')


def valider_zones(zones):
    if not isinstance(zones, list) or len(zones) > 20:
        raise ValueError('Liste de 20 rectangles au maximum requise.')
    for zone in zones:
        if (not isinstance(zone, list) or len(zone) != 4
                or any(type(v) not in (int, float) or not 0 <= v <= 1 for v in zone)
                or zone[2] <= 0 or zone[3] <= 0 or zone[0] + zone[2] > 1 or zone[1] + zone[3] > 1):
            raise ValueError('Rectangle [x,y,largeur,hauteur] normalisé dans l’image requis.')
    return zones


def masque_rectangles(size, zones):
    mask = Image.new('L', size, 0 if zones else 255)
    draw = ImageDraw.Draw(mask)
    w, h = size
    for x, y, width, height in zones:
        draw.rectangle((int(x*w), int(y*h), min(w-1, int((x+width)*w)), min(h-1, int((y+height)*h))), fill=255)
    return mask


def segmenter(image, zones):
    if not zones:
        raise ValueError('Le détourage requiert des boîtes explicites ; aucun objet présumé.')
    os.environ['HF_HUB_OFFLINE'] = '1'
    os.environ['HF_HUB_DISABLE_TELEMETRY'] = '1'
    import torch
    import numpy as np
    from transformers import Sam2Model, Sam2Processor
    torch.set_num_threads(8)
    processor = Sam2Processor.from_pretrained(MODELE, local_files_only=True)
    model = Sam2Model.from_pretrained(MODELE, local_files_only=True).to('cpu').eval()
    w, h = image.size
    boxes = [[int(x*w), int(y*h), min(w-1, int((x+width)*w)), min(h-1, int((y+height)*h))]
             for x, y, width, height in zones]
    inputs = processor(images=image, input_boxes=[boxes], return_tensors='pt')
    with torch.inference_mode():
        outputs = model(**inputs, multimask_output=False)
    masks = processor.post_process_masks(outputs.pred_masks.cpu(), inputs['original_sizes'])[0]
    array = masks.numpy().reshape(len(boxes), h, w)
    alpha = np.any(array > 0, axis=0).astype(np.uint8) * 255
    if not np.any(alpha):
        raise ValueError('Aucun objet segmenté ; aucune composition livrée.')
    return Image.fromarray(alpha).filter(ImageFilter.GaussianBlur(0.5)), outputs.iou_scores.tolist()


def png(image):
    stream = io.BytesIO()
    image.save(stream, format='PNG')
    return stream.getvalue()


def composer(original_path, generated_path, destination, zones, mode='zones', partager_service=False):
    valider_zones(zones)
    if mode not in ('zones', 'detourage_objets'):
        raise ValueError('Mode zones ou detourage_objets requis.')
    original, generated = lire_image(original_path), lire_image(generated_path)
    if max(generated.size) > 1536 or min(generated.size) < 16:
        raise ValueError('Dimensions générées hors contrat de l’éditeur local.')
    original = original.resize(generated.size, Image.Resampling.LANCZOS)
    scores = None
    if mode == 'detourage_objets':
        alpha, scores = segmenter(generated, zones)
    else:
        alpha = masque_rectangles(generated.size, zones)
    result = Image.composite(generated, original, alpha)
    difference = ImageChops.difference(result, original)
    outside = alpha.point(lambda v: 255 if v == 0 else 0)
    maximum = max(v[1] for v in Image.composite(difference, Image.new('RGB', original.size), outside).getextrema())
    if maximum:
        raise ValueError('La composition a changé des pixels hors masque.')
    out = Path(destination)
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    (out / 'image.png').write_bytes(png(result))
    layer = generated.convert('RGBA')
    layer.putalpha(alpha)
    root = Element('image', {'version': '0.0.3', 'w': str(result.width), 'h': str(result.height), 'name': 'Retouche locale'})
    stack = SubElement(root, 'stack')
    for name, src in [('Retouche indépendante', 'data/retouche.png'), ('Photo originale redimensionnée', 'data/original.png')]:
        SubElement(stack, 'layer', {'name': name, 'src': src, 'opacity': '1.0', 'visibility': 'visible', 'composite-op': 'svg:src-over', 'x': '0', 'y': '0'})
    with zipfile.ZipFile(out / 'calques.ora', 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('mimetype', 'image/openraster', compress_type=zipfile.ZIP_STORED)
        archive.writestr('stack.xml', tostring(root, encoding='utf-8'))
        archive.writestr('data/retouche.png', png(layer))
        archive.writestr('data/original.png', png(original))
        archive.writestr('mergedimage.png', png(result))
        archive.writestr('mask.png', png(alpha))
    report = {'statut': 'reussi', 'mode': mode, 'dimensions': list(result.size), 'zones': zones,
              'ecart_max_hors_masque': maximum, 'scores_modele_segmentation': scores,
              'sha256_source': hashlib.sha256(Path(original_path).read_bytes()).hexdigest(),
              'sha256_generation': hashlib.sha256(Path(generated_path).read_bytes()).hexdigest(),
              'sha256_resultat': hashlib.sha256((out / 'image.png').read_bytes()).hexdigest(),
              'livrables': ['image.png', 'calques.ora', 'rapport.json'],
              'limite': 'Le détourage ne garantit ni la qualité visuelle ni une détection automatique des objets ; les boîtes sont explicites.'}
    (out / 'rapport.json').write_text(json.dumps(report, ensure_ascii=False, indent=2))
    for file in out.iterdir():
        file.chmod(0o660 if partager_service else 0o600)
    out.chmod(0o770 if partager_service else 0o700)
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--original', required=True)
    parser.add_argument('--generation', required=True)
    parser.add_argument('--destination', required=True)
    parser.add_argument('--zones-json', default='[]')
    parser.add_argument('--mode', choices=['zones', 'detourage_objets'], default='zones')
    parser.add_argument('--partager-service', action='store_true')
    args = parser.parse_args()
    print(json.dumps(composer(args.original, args.generation, args.destination, json.loads(args.zones_json), args.mode, args.partager_service), ensure_ascii=False))


if __name__ == '__main__':
    main()
