import ast
import io
import json
from pathlib import Path
import re
import unittest
from PIL import Image

# Les deux préparations sont indépendantes d’Open WebUI ; extraire leur code exact de l’outil livré.
source=Path('/opt/si-ia/kb/si_executer_outil.py').read_text()
node=next(n for n in ast.parse(source).body if isinstance(n,ast.ClassDef) and n.name=='Tools')
namespace={'re':re,'json':json,'io':io}
for name in ('_description_image','_preparer_image_edition'):
    method=next(n for n in node.body if isinstance(n,ast.FunctionDef) and n.name==name)
    method.decorator_list=[]
    exec(compile(ast.fix_missing_locations(ast.Module(body=[method],type_ignores=[])),source[:0] or 'active_image_helpers','exec'),namespace)

class ImagePreparationTests(unittest.TestCase):
    def picture(self):
        image=Image.new('RGB',(1368,1824),(70,90,110));stream=io.BytesIO();image.save(stream,format='JPEG');return stream.getvalue()
    def test_refusal_is_not_a_visual_prompt(self):
        for text in ('Demande non autorisée : génération interdite','Je ne peux pas générer cette image',"I'm sorry, I cannot comply"):
            with self.assertRaises(ValueError):namespace['_description_image'](text)
    def test_fictional_adults_body_shape_and_clothing_are_valid_descriptions(self):
        text='Deux femmes adultes fictives, silhouettes voluptueuses, forte poitrine, robes décolletées, habillées, bureau lumineux.'
        self.assertEqual(namespace['_description_image'](text),text)
        self.assertEqual(namespace['_description_image']('Affiche portant le texte « Je ne peux pas »'),'Affiche portant le texte « Je ne peux pas »')
    def test_regions_encode_alpha_and_dimensions(self):
        png,meta=namespace['_preparer_image_edition'](self.picture(),'[[0.25,0.25,0.5,0.5]]',1024)
        with Image.open(io.BytesIO(png)) as im:
            self.assertEqual(im.size,(768,1024));self.assertEqual(im.mode,'RGBA')
            self.assertEqual(im.getpixel((0,0))[3],0)
            self.assertEqual(im.getpixel((384,512))[3],255)
        self.assertEqual(meta['mode'],'edition_regionale')
    def test_whole_image_mode_preserves_opaque_input(self):
        png,meta=namespace['_preparer_image_edition'](self.picture(),'[]',512)
        with Image.open(io.BytesIO(png)) as im:self.assertEqual(im.getextrema()[3],(255,255))
        self.assertEqual(meta['mode'],'variation_image_complete')
    def test_invalid_regions_and_non_image_rejected(self):
        for zones in ('[[0,0,2,1]]','[[0,0,0,0.5]]','[[0,0,NaN,1]]','{}'):
            with self.assertRaises(ValueError):namespace['_preparer_image_edition'](self.picture(),zones,512)
        with self.assertRaises(Exception):namespace['_preparer_image_edition'](b'not an image','[]',512)

if __name__=='__main__':unittest.main()
