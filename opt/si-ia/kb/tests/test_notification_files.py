import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('notification_files', '/usr/local/lib/si-ia/execution/notifications.py')
notify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(notify)


class NotificationFiles(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.work = self.root / 'travaux'
        self.folder = self.work / 'owner' / 'plan-test'
        self.folder.mkdir(parents=True)
        self.file = self.folder / 'rapport.md'
        self.file.write_text('Rapport réel de test')
        self.ref = 'production:echange/travaux/owner/plan-test/rapport.md'
        self.patcher = patch.object(notify, 'WORK', self.work)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)

    def test_reference_and_descriptor_are_both_supported(self):
        digest = hashlib.sha256(self.file.read_bytes()).hexdigest()
        result = notify.normaliser_fichiers([self.ref, {'chemin': self.ref, 'sha256': digest}], 'owner')
        self.assertEqual(result[0]['sha256'], digest)
        self.assertEqual(result[1]['nom'], 'rapport.md')

    def test_failure_without_files_needs_no_created_workspace(self):
        self.assertEqual(notify.normaliser_fichiers([], 'workspace-not-created'), [])

    def test_wrong_owner_is_rejected(self):
        (self.work / 'other').mkdir()
        with self.assertRaisesRegex(ValueError, 'hors espace'):
            notify.normaliser_fichiers([self.ref], 'other')

    def test_changed_content_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'empreinte'):
            notify.normaliser_fichiers([{'chemin': self.ref, 'sha256': 'wrong'}], 'owner')

    def test_delivery_is_idempotent_after_source_cleanup(self):
        p = self.root / 'notification.json'
        p.write_text(json.dumps({'id': 'plan-' + 'a' * 24, 'utilisateur': 'owner', 'chat_id': 'chat',
                                'message_id': 'message', 'statut': 'en_attente', 'pieces': {}}))
        state = {'statut': 'reussie', 'fichiers': [self.ref]}
        calls = []
        def deliver(payload):
            calls.append(payload)
            return {'fichier_id': 'id-test', 'nom': 'rapport.md'} if payload.get('fichier') else {'statut': 'notifie'}
        with patch.object(notify, 'etat', return_value=state), patch.object(notify, 'appeler', side_effect=deliver):
            notify.traiter(p)
            self.file.unlink()
            notify.traiter(p)
        self.assertEqual(len(calls), 2)
        self.assertEqual(json.loads(p.read_text())['statut'], 'livree')


if __name__ == '__main__':
    unittest.main()
