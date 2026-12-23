import importlib.util
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('codex_orch', '/usr/local/lib/si-ia/execution/orchestration.py')
orch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(orch)


class DevelopmentResult(unittest.TestCase):
    def run_log(self, events, verification_externe=False, contrat_auto=False, unchanged=False):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            workspace = state / 'workspace'
            workspace.mkdir()
            if unchanged:
                (workspace / 'rapport.txt').write_text('Rapport de développement')
            def process(*args, **kwargs):
                kwargs['stdout'].write(('\n'.join(json.dumps(event) for event in events) + '\n').encode())
                kwargs['stdout'].flush()
                (workspace / 'rapport.txt').write_text('Rapport de développement')
                return SimpleNamespace(stdin=io.BytesIO(), returncode=0, poll=lambda: 0)
            with patch.object(orch, 'preparer_acces_codex'), patch.object(orch.subprocess, 'Popen', side_effect=process):
                return orch.synthese_codex('Projet synthétique', 10, state, 'dev', workspace, True, verification_externe, contrat_auto)

    @staticmethod
    def change(status, path='main.py'):
        return {'type': 'item.completed', 'item': {'type': 'file_change', 'status': status,
                                                  'changes': [{'path': path, 'kind': 'add'}]}}

    def ending(self):
        return [{'type': 'item.completed', 'item': {'type': 'agent_message', 'text': 'Fin du traitement'}},
                {'type': 'turn.completed'}]

    def test_report_does_not_mask_failed_project_write(self):
        with self.assertRaisesRegex(RuntimeError, 'Écritures Codex échouées'):
            self.run_log([self.change('failed'), self.change('completed', 'rapport.txt'), *self.ending()])

    def test_repaired_file_write_is_accepted(self):
        result, backend = self.run_log([self.change('failed'), self.change('completed'), *self.ending()])
        self.assertEqual(backend, 'codex-cli-workspace-write')
        self.assertIn('rapport.txt', result)

    def test_no_completed_turn_is_not_success(self):
        with self.assertRaisesRegex(RuntimeError, 'résultat complet'):
            self.run_log([self.change('completed')])

    def test_intermediate_failure_requires_independent_contract(self):
        failed = {'type': 'item.completed', 'item': {'type': 'command_execution', 'status': 'completed',
                                                    'exit_code': 1, 'aggregated_output': 'erreur attendue'}}
        with self.assertRaisesRegex(RuntimeError, 'commande de vérification'):
            self.run_log([failed, *self.ending()])
        result, backend = self.run_log([failed, *self.ending()], verification_externe=True)
        self.assertEqual(backend, 'codex-cli-workspace-write')

    def run_verification(self, code=0, expected='livrable.txt', create=True):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)
            if create:
                (p / 'livrable.txt').write_text('preuve')
            e = {'id': 'dev', 'verification_argv': ['/usr/bin/python3', '-m', 'unittest'],
                 'verification_delai_s': 10, 'fichiers_attendus': [expected]}
            state = {'statut': 'reussie' if code == 0 else 'echec', 'code_retour': code,
                     'stdout': '', 'stderr': 'résultat réel'}
            with patch.object(orch, 'appel_tache', side_effect=[{'id': 'job-test'}, state]), \
                 patch.object(orch, 'maj'), patch.object(orch.subprocess, 'Popen'):
                return orch.verifier_developpement(p, {'utilisateur': 'test'}, e, p)

    def test_independent_failure_is_not_success(self):
        with self.assertRaisesRegex(RuntimeError, 'indépendante échouée'):
            self.run_verification(code=1)

    def test_missing_artifact_is_not_success(self):
        with self.assertRaisesRegex(RuntimeError, 'Livrable attendu absent'):
            self.run_verification(create=False)

    def test_independent_success_and_artifact(self):
        result = self.run_verification()
        self.assertEqual(result['code_retour'], 0)
        self.assertEqual(result['job'], 'job-test')

    def test_contract_validation_rejects_bad_argv_and_parent_paths(self):
        base = {'utilisateur': 'test', 'etapes': [{'id': 'dev', 'type': 'codex-dev', 'prompt': 'Projet',
                 'diffusion': 'cloud-ok', 'verification_argv': ['/usr/bin/python3', '-m', 'unittest'],
                 'fichiers_attendus': ['projet.zip']}]}
        self.assertEqual(orch.valider(orch.encoder(base))['etapes'][0]['verification_delai_s'], 600)
        for key, bad in [('verification_argv', 'python3'), ('verification_argv', ['']),
                         ('verification_argv', ['python3', 'bad\x00arg']), ('fichiers_attendus', ['../secret'])]:
            data = json.loads(json.dumps(base))
            data['etapes'][0][key] = bad
            with self.assertRaises(ValueError):
                orch.valider(orch.encoder(data))

    @staticmethod
    def contract():
        return {'resume': 'Résultat à vérifier par le serveur', 'verification_argv': ['/usr/bin/python3','-m','unittest'],
                'fichiers_attendus': ['rapport.txt']}

    def test_auto_contract_is_parsed_before_tolerating_intermediate_failure(self):
        failed = {'type': 'item.completed', 'item': {'type': 'command_execution', 'status': 'completed', 'exit_code': 1}}
        ending = [{'type': 'item.completed', 'item': {'type': 'agent_message', 'text': json.dumps(self.contract())}},
                  {'type': 'turn.completed'}]
        result, _ = self.run_log([failed, *ending], contrat_auto=True)
        self.assertIn('Résultat à vérifier', result)
        with self.assertRaises(ValueError):
            self.run_log([failed, *self.ending()], contrat_auto=True)

    def test_existing_project_can_be_verified_without_fake_file_changes(self):
        ending = [{'type': 'item.completed', 'item': {'type': 'agent_message', 'text': json.dumps(self.contract())}},
                  {'type': 'turn.completed'}]
        result, _ = self.run_log(ending, contrat_auto=True, unchanged=True)
        self.assertIn('Aucun fichier modifié', result)

    def test_auto_contract_rejects_empty_argv_or_missing_artifacts(self):
        for key in ('verification_argv','fichiers_attendus'):
            contract = self.contract()
            contract[key] = []
            with self.assertRaises(ValueError):
                orch.lire_contrat_codex(json.dumps(contract))

    def test_explicit_command_and_artifacts_cannot_be_replaced_by_agent(self):
        request = {'verification_argv': ['/usr/bin/python3','strong-check.py'],
                   'verification_delai_s': 90, 'fichiers_attendus': ['projet.zip']}
        result = orch.fusionner_contrat(request,self.contract())
        self.assertEqual(result['verification_argv'], request['verification_argv'])
        self.assertEqual(result['verification_delai_s'], 90)
        self.assertEqual(result['fichiers_attendus'], ['projet.zip','rapport.txt'])


if __name__ == '__main__':
    unittest.main()
