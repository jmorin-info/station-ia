import importlib.util
import unittest
from unittest.mock import AsyncMock

SPEC = importlib.util.spec_from_file_location(
    'si_executer_test', '/opt/si-ia/kb/si_executer_outil.py')
si_executer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(si_executer)


class AttachmentPreparation(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tool = si_executer.Tools()
        self.user = {'id': 'admin-user-id', 'role': 'admin'}
        self.uuid = '57bc7445-2c41-476e-a746-86361629158f'

    async def test_openwebui_uuid_is_imported_then_staged_for_jupyter(self):
        imported_path = 'production:echange/travaux/admin-user-id/entrees/abc123/classeur.xlsx'
        self.tool._importer_entree = AsyncMock(return_value={'chemin': imported_path})
        self.tool._lire_octets = AsyncMock(return_value=('classeur.xlsx', b'xlsx-data', None))
        self.tool._ecrire_octets = AsyncMock(return_value={'chemin': 'jupyter:travaux/tache/classeur.xlsx'})

        copies, errors = await self.tool._preparer_entrees(self.uuid, 'jupyter', 'tache', self.user)

        self.assertEqual(copies, ['classeur.xlsx'])
        self.assertEqual(errors, [])
        self.tool._importer_entree.assert_awaited_once_with(self.uuid, self.user)
        self.tool._lire_octets.assert_awaited_once_with(imported_path)
        self.tool._ecrire_octets.assert_awaited_once()

    async def test_unreadable_attachment_is_not_staged(self):
        self.tool._importer_entree = AsyncMock(side_effect=ValueError('Pièce jointe absente ou inaccessible'))
        self.tool._lire_octets = AsyncMock()
        self.tool._ecrire_octets = AsyncMock()

        copies, errors = await self.tool._preparer_entrees(self.uuid, 'jupyter', 'tache', self.user)

        self.assertEqual(copies, [])
        self.assertEqual(len(errors), 1)
        self.assertIn('inaccessible', errors[0])
        self.tool._lire_octets.assert_not_awaited()
        self.tool._ecrire_octets.assert_not_awaited()

    async def test_existing_workspace_reference_keeps_normal_path(self):
        self.tool._lire_octets = AsyncMock(return_value=('source.csv', b'a,b\n1,2\n', None))
        self.tool._ecrire_octets = AsyncMock(return_value={'chemin': 'jupyter:travaux/tache/source.csv'})
        self.tool._importer_entree = AsyncMock()

        copies, errors = await self.tool._preparer_entrees('kb:20_NORMALISE/source.csv', 'jupyter', 'tache', self.user)

        self.assertEqual(copies, ['source.csv'])
        self.assertEqual(errors, [])
        self.tool._importer_entree.assert_not_awaited()


if __name__ == '__main__':
    unittest.main()
