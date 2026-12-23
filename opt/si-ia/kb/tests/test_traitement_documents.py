import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

spec = importlib.util.spec_from_file_location('multidoc', '/usr/local/lib/si-ia/execution/traitement_documents.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class MultiDocumentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
    def tearDown(self):
        self.tmp.cleanup()
    def source(self, name, data):
        p = self.root / name
        p.write_text(json.dumps(data))
        return str(p)
    def run_sources(self, files, profile='generique', keys=()):
        out = self.root / 'result'
        result = m.process(files, out, profile, keys)
        return result, json.loads((out/'rapport.json').read_text()), json.loads((out/'consolidation.json').read_text())
    def test_exact_and_conflict_keep_variants_and_provenance(self):
        a = self.source('a.json', [{'id': 1, 'valeur': 'A'}, {'id': 2, 'valeur': 'B'}])
        b = self.source('b.json', [{'valeur': 'A', 'id': 1}, {'id': 2, 'valeur': 'C'}])
        _, report, data = self.run_sources([a,b], keys=['id'])
        self.assertEqual(report['comptages'], {'sources':2,'entrees':4,'conservees':3,'doublons_exacts':1,'groupes_a_examiner':1})
        self.assertEqual(len(data['enregistrements'][0]['provenance']), 2)
        with zipfile.ZipFile(self.root/'result/resultats.zip') as z:
            self.assertEqual(z.read('originaux/source-1/a.json'), Path(a).read_bytes())
    def test_bitwarden_same_name_different_secret_is_never_lost(self):
        def vault(password):
            return {'encrypted':False,'folders':[{'id':'folder','name':'Dossier'}], 'items':[
                {'id':'entry','name':'Compte','type':1,'folderId':'folder','login':{'username':'admin','password':password}}]}
        a=self.source('a.json',vault('secret-test-A'))
        b=self.source('b.json',vault('secret-test-B'))
        _, report, data=self.run_sources([a,b], 'bitwarden')
        self.assertEqual(len(data['enregistrements']),2)
        self.assertEqual(len(report['rapprochements']),2)
        self.assertNotIn('secret-test', json.dumps(report))
        imported=json.loads((self.root/'result/bitwarden-import.json').read_text())
        self.assertEqual(len({x['id'] for x in imported['items']}),2)
        self.assertEqual({x['login']['password'] for x in imported['items']},{'secret-test-A','secret-test-B'})
    def test_same_item_different_folder_identity_keeps_context(self):
        def vault(folder):
            return {'encrypted':False,'folders':[{'id':'f','name':folder}], 'items':[{'id':'i','name':'A','folderId':'f'}]}
        a=self.source('a.json',vault('One'));b=self.source('b.json',vault('Two'))
        _, report, _=self.run_sources([a,b],'bitwarden')
        imported=json.loads((self.root/'result/bitwarden-import.json').read_text())
        self.assertEqual(report['comptages']['conservees'],1)
        self.assertEqual(len(imported['items']),2)
        self.assertEqual(len({r['folderId'] for r in imported['items']}),2)
        self.assertEqual({r['folderId'] for r in imported['items']},{r['id'] for r in imported['folders']})
    def test_organizations_preserved_without_claiming_import(self):
        a=self.source('a.json',{'items':[{'name':'A','organizationId':'o'}], 'collections':[{'id':'c'}]})
        _, report, _=self.run_sources([a],'bitwarden')
        self.assertFalse(report['export_bitwarden']['disponible'])
        self.assertFalse((self.root/'result/bitwarden-import.json').exists())
    def test_csv_quotes_multiline_and_xlsx_formula_preserved(self):
        import openpyxl
        p=self.root/'a.csv';p.write_text('id;note\n1;"a\nb"\n')
        b=openpyxl.Workbook();s=b.active;s.append(['id','note']);s.append([2,'=1+1']);s.title='Feuille'
        x=self.root/'b.xlsx';b.save(x);b.close()
        _,_,data=self.run_sources([str(p),str(x)])
        self.assertEqual(data['enregistrements'][0]['donnees']['note'],'a\nb')
        self.assertEqual(data['enregistrements'][1]['donnees']['note'],'=1+1')
        self.assertEqual(data['enregistrements'][1]['provenance'][0]['feuille'],'Feuille')
    def test_duplicate_headers_and_json_keys_rejected(self):
        p=self.root/'bad.csv';p.write_text('id,id\n1,2\n')
        with self.assertRaises(ValueError):m.load_source(str(p),'generique')
        p=self.root/'bad.json';p.write_text('{"id":1,"id":2}')
        with self.assertRaises(ValueError):m.load_source(str(p),'generique')
    def test_missing_keys_not_correlated_and_normalization_not_destructive(self):
        a=self.source('a.json',[{'id':'A','v':' x '},{'v':'x'},{'id':'a','v':'x'}])
        _,report,data=self.run_sources([a],keys=['id'])
        self.assertEqual(report['comptages']['groupes_a_examiner'],0)
        self.assertEqual(data['enregistrements'][0]['donnees']['v'],' x ')
    def test_output_permissions_and_no_overwrite(self):
        a=self.source('a.json',[{'id':1}])
        self.run_sources([a])
        self.assertEqual((self.root/'result/resultats.zip').stat().st_mode & 0o777,0o600)
        with self.assertRaises(FileExistsError):m.process([a],self.root/'result')

    def test_bitwarden_renamed_account_correlated_without_merging(self):
        def vault(name,user,uri,password):
            return {'items':[{'id':name,'name':name,'login':{'username':user,'password':password,'uris':[{'uri':uri}]}}]}
        a=self.source('a.json',vault('Ancien nom','Admin','https://APP.example/login','synthetic-first'))
        b=self.source('b.json',vault('Nouveau nom','admin','https://app.example/admin','synthetic-second'))
        _,report,data=self.run_sources([a,b],'bitwarden')
        self.assertEqual(len(data['enregistrements']),2)
        groups=[x for x in report['rapprochements'] if x['type']=='compte_service_ressemblant']
        self.assertEqual(len(groups),1)
        self.assertIn('login.password',groups[0]['champs_differents'])
        self.assertIn('login.username',groups[0]['champs_differents'])
        self.assertNotIn('synthetic-first',json.dumps(report))
    def test_bitwarden_same_username_other_service_not_correlated(self):
        a=self.source('a.json',{'items':[{'name':'A','login':{'username':'admin','uris':[{'uri':'https://a.example'}]}}]})
        b=self.source('b.json',{'items':[{'name':'B','login':{'username':'admin','uris':[{'uri':'https://b.example'}]}}]})
        _,report,_=self.run_sources([a,b],'bitwarden')
        self.assertFalse(report['rapprochements'])
    def test_csv_export_neutralizes_formulas_without_mutating_json(self):
        import csv
        a=self.source('a.json',[{'id':1,'note':'=HYPERLINK("https://example.invalid")','nullable':None,'nested':{'x':2}}, {'id':2,'note':' normal '}])
        result,report,data=self.run_sources([a])
        self.assertEqual(report['export_tabulaire']['cellules_neutralisees'],1)
        with (self.root/'result/consolidation.csv').open(encoding='utf-8-sig',newline='') as f:rows=list(csv.DictReader(f))
        self.assertTrue(rows[0]['note'].startswith("'="))
        self.assertTrue(data['enregistrements'][0]['donnees']['note'].startswith('='))
        self.assertEqual(rows[0]['nested'],'{"x":2}')
        with zipfile.ZipFile(self.root/'result/resultats.zip') as archive:
            self.assertIn('consolidation.csv',archive.namelist())
        self.assertIn('consolidation.csv',result['contenu_archive'])
    def test_nested_missing_field_differs_from_explicit_null(self):
        rows=[{'login':{'password':None}},{'login':{}}]
        self.assertEqual(m.differing_fields(rows),['login.password'])

if __name__=='__main__':unittest.main()
