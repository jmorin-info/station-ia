import importlib.util,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch

module=importlib.util.spec_from_file_location('docs_refs','/usr/local/lib/si-ia/execution/documents.py')
docs=importlib.util.module_from_spec(module);module.loader.exec_module(docs)

class References(unittest.TestCase):
    def request(self):
        return {'utilisateur':'test-user','sujet':'Rapport de validation',
                'plan':[{'titre':'Bibliographie','sections':[{'titre':'Corpus','objectif_mots':400,'mode':'references'}]}],
                'sources':[{'titre':'Titre fourni — accents conservés','url':'https://example.invalid/paper?x=a&b=c','texte':'Extrait fourni.'}]}

    def test_reference_worker_preserves_metadata_without_model(self):
        spec=docs.normalize(self.request())
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);ident='doc-'+'c'*24;p=root/ident;p.mkdir()
            (p/'spec.json').write_text(json.dumps(spec))
            (p/'etat.json').write_text(json.dumps({'statut':'en_cours','unites':{},'fichiers':[]}))
            with patch.object(docs,'STATE',root),patch.object(docs,'assemble'), \
                 patch.object(docs,'llm',side_effect=AssertionError('No LLM needed for references')):
                state=docs.worker(ident)
            self.assertEqual(state['statut'],'termine')
            text=(p/'c01s01.md').read_text()
            self.assertIn('Titre fourni — accents conservés',text)
            self.assertIn('https://example.invalid/paper?x=a&b=c',text)
            self.assertEqual(state['unites']['c01s01']['controle'],'metadonnees_exactes_sans_generation')

    def test_unknown_section_mode_is_rejected(self):
        request=self.request();request['plan'][0]['sections'][0]['mode']='execute'
        with self.assertRaises(ValueError):docs.normalize(request)

if __name__=='__main__':unittest.main()
