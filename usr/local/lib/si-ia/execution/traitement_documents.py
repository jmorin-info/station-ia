#!/usr/bin/env python3
"""Rapprochement local sans LLM : sources immuables, déduplication stricte, conflits explicites."""
import argparse
import csv
import datetime
import hashlib
import json
import os
from pathlib import Path
import unicodedata
import uuid
import zipfile
from urllib.parse import urlsplit

MAX_BYTES = 20 * 1024 * 1024
MAX_RECORDS = 200000


class InputError(ValueError):
    """Diagnostic fixe, sans contenu issu des données importées."""


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def normal(value):
    """Seulement pour les rapprochements possibles ; jamais appliqué aux données exportées."""
    if isinstance(value, str):
        return unicodedata.normalize('NFKC', value).strip().casefold()
    return canonical(value)


def json_value(value):
    if isinstance(value, (datetime.datetime, datetime.date, datetime.time)):
        return value.isoformat()
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise InputError('Type de cellule non pris en charge')


def table_rows(rows):
    iterator = iter(rows)
    header = next(iterator, None)
    if header is None:
        return []
    names = [str(v) if v is not None else '' for v in header]
    if not all(names) or len(set(names)) != len(names):
        raise InputError('En-têtes vides ou dupliqués : fournir une table avec des colonnes uniques')
    result = []
    for line, cells in enumerate(iterator, 2):
        if all(v is None for v in cells):
            continue
        if len(cells) != len(names):
            raise InputError('Ligne de largeur différente des en-têtes')
        result.append((dict(zip(names, map(json_value, cells))), {'ligne': line}))
        if len(result) > MAX_RECORDS:
            raise InputError('Plus de 200000 enregistrements')
    return result


def load_source(filename, profile):
    p = Path(filename)
    if not p.is_file() or p.stat().st_size > MAX_BYTES:
        raise InputError('Source absente ou supérieure à 20 Mio')
    raw = p.read_bytes()
    meta = {'nom': p.name, 'sha256': hashlib.sha256(raw).hexdigest(), 'octets': len(raw)}
    extension = p.suffix.lower()
    envelope = None
    if extension == '.json':
        def unique(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise InputError('Clé JSON dupliquée : import interrompu sans perte silencieuse')
                obj[key] = value
            return obj
        data = json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique,
                          parse_constant=lambda _: (_ for _ in ()).throw(InputError('Nombre JSON non fini')))
        if profile == 'bitwarden':
            if not isinstance(data, dict) or data.get('encrypted') is True or not isinstance(data.get('items'), list):
                raise InputError('Export Bitwarden JSON déchiffré avec items requis ; aucun secret ne sera envoyé au modèle')
            envelope = data
            rows = [(v, {'index': i}) for i, v in enumerate(data['items'])]
        else:
            values = data if isinstance(data, list) else [data]
            rows = [(v, {'index': i}) for i, v in enumerate(values)]
    elif profile == 'bitwarden':
        raise InputError('Profil Bitwarden : JSON requis pour préserver tous les champs ; CSV analysable en profil générique')
    elif extension == '.csv':
        text = raw.decode('utf-8-sig')
        try:
            dialect = csv.Sniffer().sniff(text[:65536], delimiters=',;\t|')
        except csv.Error:
            dialect = csv.excel
        rows = table_rows(csv.reader(text.splitlines(keepends=True), dialect))
    elif extension in ('.xlsx', '.xlsm'):
        # Ne jamais exécuter les macros. data_only=False conserve les formules comme texte.
        with zipfile.ZipFile(p) as archive:
            if sum(i.file_size for i in archive.infolist()) > 200 * 1024 * 1024:
                raise InputError('Classeur décompressé supérieur à 200 Mio')
        import openpyxl
        book = openpyxl.load_workbook(p, read_only=True, data_only=False, keep_links=False)
        rows = []
        try:
            for sheet in book:
                if sheet.max_column and sheet.max_column > 1000:
                    raise InputError('Feuille de plus de 1000 colonnes')
                if sheet.max_row and sheet.max_row > MAX_RECORDS + 1:
                    raise InputError('Feuille trop volumineuse')
                for value, location in table_rows(sheet.values):
                    rows.append((value, {'feuille': sheet.title, **location}))
        finally:
            book.close()
        meta['limite'] = 'Données et formules conservées comme valeurs ; styles/macros non fusionnés. Original inclus dans archive.'
    else:
        raise InputError('Formats pris en charge : JSON, CSV, XLSX, XLSM')
    if len(rows) > MAX_RECORDS or any(not isinstance(v, dict) for v, _ in rows):
        raise InputError('Une liste de 200000 objets au maximum est requise')
    return meta, rows, envelope, raw


def field_value(row, field):
    # Une clé littérale contenant un point reste prioritaire.
    if field in row:
        return row[field]
    value = row
    for part in field.split('.'):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def differing_fields(rows, prefix=''):
    """Chemins des différences, sans inclure les valeurs dans le rapport."""
    result = []
    for key in sorted(set().union(*(row.keys() for row in rows))):
        values = [row.get(key) for row in rows]
        path = prefix + key
        if all(key in row and isinstance(row[key], dict) for row in rows):
            result.extend(differing_fields(values, path + '.'))
        elif len({canonical({'present': key in row, 'valeur': row.get(key)}) for row in rows}) > 1:
            result.append(path)
    return result


def account_services(row):
    login = row.get('login')
    if not isinstance(login, dict) or not isinstance(login.get('username'), str) or not login['username'].strip():
        return []
    services = set()
    for entry in login.get('uris') or []:
        if not isinstance(entry, dict) or not isinstance(entry.get('uri'), str):
            continue
        uri = entry['uri'].strip()
        try:
            parsed = urlsplit(uri if '://' in uri else 'https://' + uri)
            host = parsed.hostname
            if host:
                services.add(canonical([normal(login['username']), host.casefold(), parsed.port]))
        except ValueError:
            continue
    return sorted(services)


def export_csv(retained, destination):
    columns = sorted(set().union(*(rec['donnees'].keys() for rec in retained)))
    neutralised = 0
    with destination.open('w', encoding='utf-8-sig', newline='') as handle:
        writer = csv.writer(handle)
        def cell(value):
            nonlocal neutralised
            text = value if isinstance(value, str) else canonical(value)
            if isinstance(value, str) and (text.startswith(('\t','\r','\n')) or text.lstrip().startswith(('=','+','-','@'))):
                neutralised += 1
                return "'" + text
            return text
        writer.writerow([cell(column) for column in columns])
        for rec in retained:
            row = rec['donnees']
            writer.writerow([cell(row[key]) if key in row else '' for key in columns])
    destination.chmod(0o600)
    return {'fichier': destination.name, 'colonnes': len(columns), 'cellules_neutralisees': neutralised,
            'limite': 'CSV : types, champs absents et null distincts préservés dans consolidation.json ; chaînes de formule préfixées pour une ouverture passive dans un tableur.'}


def process(inputs, destination, profile='generique', keys=(), partager_service=False):
    if not 1 <= len(inputs) <= 50 or profile not in ('generique', 'bitwarden'):
        raise InputError('1 à 50 sources ; profil generique ou bitwarden')
    dest = Path(destination)
    dest.mkdir(mode=0o700, parents=True, exist_ok=False)
    sources, records, originals, envelopes = [], [], [], []
    total = 0
    for number, filename in enumerate(inputs, 1):
        meta, rows, envelope, raw = load_source(filename, profile)
        sid = 'source-' + str(number)
        meta['id'] = sid
        meta['enregistrements'] = len(rows)
        sources.append(meta)
        originals.append((sid + '/' + meta['nom'], raw))
        if envelope is not None:
            envelopes.append((sid, envelope))
        total += len(rows)
        if total > MAX_RECORDS:
            raise InputError('Plus de 200000 enregistrements cumulés')
        for row, position in rows:
            records.append({'donnees': row, 'provenance': [{'source': sid, **position}]})
    by_hash, retained, duplicates = {}, [], []
    for rec in records:
        h = digest(rec['donnees'])
        if h in by_hash:
            by_hash[h]['provenance'].extend(rec['provenance'])
        else:
            rec['id'] = 'enregistrement-' + str(len(retained) + 1)
            by_hash[h] = rec
            retained.append(rec)
    for rec in retained:
        if len(rec['provenance']) > 1:
            duplicates.append({'id': rec['id'], 'provenance': rec['provenance']})
    # Deux niveaux : identité déclarée (conflit), nom ressemblant (candidat seulement).
    indices = [('cle_metier', tuple(keys))] if keys else []
    if profile == 'bitwarden':
        indices += [('identifiant_bitwarden', ('id',)), ('nom_ressemblant', ('name',)), ('compte_service_ressemblant', ())]
    groups = []
    for kind, fields in indices:
        index = {}
        for rec in retained:
            if kind == 'compte_service_ressemblant':
                for key in account_services(rec['donnees']):
                    index.setdefault(key, []).append(rec)
                continue
            values = [field_value(rec['donnees'], f) for f in fields]
            if any(v is None or v == '' for v in values):
                continue
            key = canonical([normal(v) for v in values]) if kind == 'nom_ressemblant' else canonical(values)
            index.setdefault(key, []).append(rec)
        for members in index.values():
            if len(members) < 2:
                continue
            changed = differing_fields([r['donnees'] for r in members])
            groups.append({'type': kind, 'enregistrements': [r['id'] for r in members],
                           'champs_differents': changed, 'decision': 'conserver_toutes_les_variantes'})
    report = {'version': 1, 'profil': profile, 'sources': sources,
              'comptages': {'sources': len(sources), 'entrees': total, 'conservees': len(retained),
                           'doublons_exacts': total - len(retained), 'groupes_a_examiner': len(groups)},
              'cles_comparaison': list(keys), 'doublons_exacts': duplicates, 'rapprochements': groups,
              'garanties': ['Déduplication limitée aux objets strictement identiques, tous champs compris.',
                            'Aucune variante fusionnée ni écrasée sur un nom ou une clé commune.',
                            'Provenance conservée ; fichiers originaux inclus dans archive privée.',
                            'Rapport sans valeurs de champs ; les exports et originaux peuvent contenir des secrets.']}
    consolidated = {'version': 1, 'profil': profile, 'sources': sources, 'enregistrements': retained}
    def write_json(name, value):
        target = dest / name
        target.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + '\n')
        target.chmod(0o600)
    write_json('consolidation.json', consolidated)
    if profile == 'generique':
        report['export_tabulaire'] = export_csv(retained, dest / 'consolidation.csv')
    # Export importable uniquement pour les coffres personnels dont la structure est prise en charge.
    if profile == 'bitwarden':
        personal = all(not e.get('collections') and set(e) <= {'encrypted', 'folders', 'items'}
                       and all(not r.get('organizationId') and not r.get('collectionIds') for r in e['items'])
                       for _, e in envelopes)
        if personal:
            folders, folder_map, seen_folders, seen_items, items, remaps = [], {}, {}, set(), [], []
            for sid, env in envelopes:
                for folder in env.get('folders', []):
                    if not isinstance(folder, dict) or not isinstance(folder.get('id'), str):
                        raise InputError('Structure de dossier Bitwarden invalide')
                    fid = folder['id']
                    content = canonical(folder)
                    if fid in seen_folders and seen_folders[fid] != content:
                        new_id = str(uuid.uuid4())
                    else:
                        new_id = fid
                    folder_map[(sid, fid)] = new_id
                    if new_id not in seen_folders:
                        folders.append({**folder, 'id': new_id})
                        seen_folders[new_id] = content
                    if new_id != fid:
                        remaps.append({'source': sid, 'type': 'dossier', 'raison': 'collision_identifiant'})
            # La même entrée dans deux sources aux dossiers différents doit rester distincte à l'import.
            import_index = set()
            for rec in retained:
                for origin in rec['provenance']:
                    item = dict(rec['donnees'])
                    fid = item.get('folderId')
                    if fid:
                        mapped = folder_map.get((origin['source'], fid))
                        if mapped is None:
                            raise InputError('Référence de dossier manquante ; export importable interrompu')
                        item['folderId'] = mapped
                    h = digest(item)
                    if h in import_index:
                        continue
                    import_index.add(h)
                    if item.get('id') in seen_items:
                        item['id'] = str(uuid.uuid4())
                        remaps.append({'enregistrement': rec['id'], 'type': 'entree', 'raison': 'collision_identifiant'})
                    seen_items.add(item.get('id'))
                    items.append(item)
            write_json('bitwarden-import.json', {'encrypted': False, 'folders': folders, 'items': items})
            report['export_bitwarden'] = {'disponible': True, 'entrees': len(items), 'identifiants_remappes': remaps}
        else:
            report['export_bitwarden'] = {'disponible': False, 'raison': 'Structure organisationnelle ou champs de premier niveau non pris en charge pour import ; consolidation et originaux préservés.'}
    write_json('rapport.json', report)
    counts = report['comptages']
    text = '# Rapprochement multi-documents\n\n' + '\n'.join(f'- {k} : {v}' for k, v in counts.items())
    text += '\n\nLes variantes sont conservées. Examiner rapport.json avant toute décision de fusion.\n'
    text += '\nArchive privée : elle contient les originaux et peut contenir des mots de passe.\n'
    (dest / 'rapport.md').write_text(text)
    (dest / 'rapport.md').chmod(0o600)
    with zipfile.ZipFile(dest / 'resultats.zip', 'x', zipfile.ZIP_DEFLATED) as archive:
        for name, raw in originals:
            archive.writestr('originaux/' + name, raw)
        for p in sorted(dest.iterdir()):
            if p.name != 'resultats.zip':
                archive.write(p, p.name)
    (dest / 'resultats.zip').chmod(0o600)
    # Garder le groupe hérité du dossier personnel jusqu’à la création de tous les fichiers.
    # L’API de fichiers tourne sous un autre UID, avec le groupe de service si-ia.
    if partager_service:
        for output in dest.iterdir():
            output.chmod(0o660)
        dest.chmod(0o770)
    else:
        dest.chmod(0o700)
    return {'statut': 'reussi', 'comptages': counts, 'fichiers': [p.name for p in sorted(dest.iterdir())],
            'contenu_archive': [p.name for p in sorted(dest.iterdir()) if p.name != 'resultats.zip'] + ['originaux/']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destination', required=True)
    parser.add_argument('--profil', choices=['generique', 'bitwarden'], default='generique')
    parser.add_argument('--partager-service', action='store_true', help='Autoriser le groupe hérité du dossier personnel à lire les livrables')
    parser.add_argument('--cles-json', default='[]')
    parser.add_argument('sources', nargs='+')
    args = parser.parse_args()
    os.umask(0o077)
    try:
        keys = json.loads(args.cles_json)
        if not isinstance(keys, list) or any(not isinstance(v, str) or not v for v in keys):
            raise InputError('Clés : liste JSON de noms de champs')
        result = process(args.sources, args.destination, args.profil, keys, args.partager_service)
        print(json.dumps(result, ensure_ascii=False))
    except Exception as exc:
        # Ne jamais recopier un JSON fautif ou une valeur secrète dans stdout/stderr.
        print(json.dumps({'statut': 'echec', 'type': type(exc).__name__,
                          'detail': str(exc) if isinstance(exc, InputError) else 'Import impossible ; vérifier format et structure des sources.'}, ensure_ascii=False))
        raise SystemExit(1)


if __name__ == '__main__':
    main()
