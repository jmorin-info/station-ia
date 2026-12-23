"""A failed optional layout pass must preserve the already exported document."""
import importlib.util,subprocess,tempfile,unittest
from pathlib import Path
from unittest.mock import patch

module=importlib.util.spec_from_file_location('docs_layout_failure','/usr/local/lib/si-ia/execution/documents.py')
docs=importlib.util.module_from_spec(module);module.loader.exec_module(docs)

class LayoutFailure(unittest.TestCase):
    def test_layout_timeout_keeps_initial_pdf_and_pagination(self):
        actual_run=subprocess.run
        def run(command,*args,**kwargs):
            if any(str(item).endswith('pagination_document.py') for item in command):
                raise subprocess.TimeoutExpired(command,360)
            return actual_run(command,*args,**kwargs)
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);p=root/'state';p.mkdir()
            work=root/'production'/'travaux';out=work/'test'/'document';out.mkdir(parents=True)
            (p/'c01s01.md').write_text(('Texte de contrôle de pagination. Aucun résultat empirique présenté.\n\n')*200)
            spec={'titre':'Validation du repli de pagination','plan':[{'titre':'Chapitre'}],
                  'unites':[{'id':'c01s01','chapitre':0,'section':0,'titre':'Texte'}],
                  'sources':[],'formats':['md','docx','pdf'],'pages_cible':1}
            state={'repertoire':str(out),'fichiers':[],'avertissements':[]}
            with patch.object(docs,'WORK',work),patch.object(docs.subprocess,'run',side_effect=run):
                docs.assemble(p,spec,state)
            self.assertGreater(state['pagination_pdf']['pages'],1)
            self.assertNotIn('mesure',state['pagination_pdf'])
            self.assertEqual(len(state['fichiers']),3)
            self.assertTrue(any('TimeoutExpired' in warning and 'mesure conservés' in warning for warning in state['avertissements']))
            self.assertTrue(any(path.suffix=='.pdf' for path in out.iterdir()))

if __name__=='__main__':unittest.main()
