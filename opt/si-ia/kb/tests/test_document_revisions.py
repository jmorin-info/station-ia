import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('docs_revisions', '/usr/local/lib/si-ia/execution/documents.py')
docs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(docs)


class Revisions(unittest.TestCase):
    def run_revision(self, reviewed, errors, source_change=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ident = 'doc-' + 'a' * 24
            p = root / ident
            p.mkdir()
            unit = {'id': 'c01s01', 'titre': 'Section', 'objectif_mots': 100}
            spec = {'sujet': 'Sujet de travail', 'consignes': 'Consignes complètes', 'titre': 'Rapport',
                    'unites': [unit], 'sources': [{'id': 'S1', 'texte': 'Corpus initial'}], 'essais_max': 2}
            docs.write_revision(p, spec, unit, 'Brouillon sauvegardé', errors, reviewed)
            if source_change:
                spec['sources'][0]['texte'] = 'Corpus mis à jour'
            (p / 'spec.json').write_text(json.dumps(spec))
            (p / 'etat.json').write_text(json.dumps({'statut': 'echec', 'unites': {}, 'fichiers': []}))
            base = [{'role': 'system', 'content': 'Règles'}, {'role': 'user', 'content': 'Plan et corpus complets S1'}]
            with patch.object(docs, 'STATE', root), patch.object(docs, 'prompt', return_value=base), \
                 patch.object(docs, 'llm', return_value='Brouillon corrigé') as llm, \
                 patch.object(docs, 'issues', return_value=[]), patch.object(docs, 'review_sources', return_value=[]), \
                 patch.object(docs, 'assemble'):
                state = docs.worker(ident)
            self.assertEqual(state['statut'], 'termine', state)
            self.assertFalse((p / 'c01s01-revision.json').exists())
            return (p / 'c01s01.md').read_text(), llm.call_args_list

    def test_pending_draft_is_reviewed_without_regeneration(self):
        text, calls = self.run_revision(False, [])
        self.assertEqual(text, 'Brouillon sauvegardé')
        self.assertEqual(calls, [])

    def test_reviewed_draft_is_not_lost_after_crash_before_commit(self):
        text, calls = self.run_revision(True, [])
        self.assertEqual(text, 'Brouillon sauvegardé')
        self.assertEqual(calls, [])

    def test_failed_draft_keeps_feedback_and_full_task(self):
        text, calls = self.run_revision(True, ['Attribution non étayée'])
        self.assertEqual(text, 'Brouillon corrigé')
        self.assertEqual(len(calls), 1)
        message = calls[0].args[0][1]['content']
        for expected in ('Plan et corpus complets S1', 'Attribution non étayée', 'Brouillon sauvegardé'):
            self.assertIn(expected, message)

    def test_changed_sources_invalidate_old_draft(self):
        text, calls = self.run_revision(False, [], source_change=True)
        self.assertEqual(text, 'Brouillon corrigé')
        self.assertEqual(len(calls), 1)
        self.assertNotIn('Brouillon sauvegardé', calls[0].args[0][1]['content'])

    def test_exhausted_checkpoint_reuses_draft_and_marks_rejected_paragraph(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);ident='doc-'+'c'*24;p=root/ident;p.mkdir()
            unit={'id':'c01s01','titre':'Section','objectif_mots':100}
            spec={'sujet':'Sujet','titre':'Rapport','consignes':'Consignes','sources':[{'id':'S1','titre':'Source','texte':'Corpus'}],
                  'unites':[unit],'essais_max':3}
            text='Introduction appuyée [S1].\n\nAffirmation non étayée [S1].\n\nConclusion appuyée [S1].'
            err=['Relecture des sources (passage 2) : affirmation non étayée']
            docs.write_revision(p,spec,unit,text,err,True)
            (p/'spec.json').write_text(json.dumps(spec))
            (p/'etat.json').write_text(json.dumps({'statut':'en_cours','essai':8,'unites':{},'fichiers':[]}))
            with patch.object(docs,'STATE',root),patch.object(docs,'prompt',return_value=[{'role':'system','content':'R'}, {'role':'user','content':'Corpus'}]), \
                 patch.object(docs,'llm') as llm,patch.object(docs,'issues',return_value=[]), \
                 patch.object(docs,'review_sources',return_value=[]),patch.object(docs,'assemble'):
                result=docs.worker(ident)
            self.assertEqual(result['statut'],'termine',result)
            llm.assert_not_called()
            output=(p/'c01s01.md').read_text()
            self.assertNotIn('Affirmation non étayée',output)
            self.assertIn('[À SOURCER / REFORMULER :',output)


class CompletedSectionRevalidation(unittest.TestCase):
    def scenario(self, stamp, change_source=False):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);ident='doc-'+'b'*24;p=root/ident;p.mkdir()
            unit={'id':'c01s01','titre':'Section','objectif_mots':100}
            spec={'sujet':'Sujet','titre':'Rapport','consignes':'Consignes','sources':[{'id':'S1','titre':'Source','texte':'Corpus initial'}],'unites':[unit],'essais_max':1}
            text='Brouillon existant';(p/'c01s01.md').write_text(text)
            saved={'statut':'validee','sha256':hashlib.sha256(text.encode()).hexdigest(),'mots':2}
            if stamp:saved['validation_key']=docs.validation_key(spec,unit)
            if change_source:spec['sources'][0]['texte']='Corpus modifié'
            (p/'spec.json').write_text(json.dumps(spec));(p/'etat.json').write_text(json.dumps({'statut':'echec','unites':{unit['id']:saved},'fichiers':[],'sections_terminees':1,'mots_rediges':2}))
            base=[{'role':'system','content':'Règles'},{'role':'user','content':'Corpus'}]
            with patch.object(docs,'STATE',root),patch.object(docs,'prompt',return_value=base),patch.object(docs,'llm') as llm,patch.object(docs,'issues',return_value=[]),patch.object(docs,'review_sources',return_value=[]) as review,patch.object(docs,'assemble'):
                result=docs.worker(ident)
            self.assertEqual(result['statut'],'termine',result)
            llm.assert_not_called()
            self.assertEqual((p/'c01s01.md').read_text(),text)
            self.assertEqual(result['unites'][unit['id']]['validation_key'],docs.validation_key(spec,unit))
            return review.call_count

    def test_legacy_validation_reuses_text_but_rechecks_sources(self):
        self.assertEqual(self.scenario(False),1)

    def test_same_validated_context_is_not_generated_or_reviewed_again(self):
        self.assertEqual(self.scenario(True),0)

    def test_changed_corpus_invalidates_the_old_review(self):
        self.assertEqual(self.scenario(True,True),1)


if __name__ == '__main__':
    unittest.main()
