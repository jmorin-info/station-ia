"""Tests isolés du filtre Open WebUI de masquage/import des credentials."""
import asyncio
import importlib.util
import json
import sys
import types
import unittest
from pathlib import Path
from types import SimpleNamespace

SOURCE = Path('/opt/si-ia/kb/si_filtre_coffre.py')


def stub_module(name, **attrs):
    module = types.ModuleType(name)
    for key, value in attrs.items():
        setattr(module, key, value)
    sys.modules[name] = module
    return module


class FakeChats:
    owner = 'user-admin'
    stored = {}

    @classmethod
    async def get_chat_by_id(cls, chat_id):
        return SimpleNamespace(user_id=cls.owner)

    @classmethod
    async def upsert_message_to_chat_by_id_and_message_id(cls, chat_id, message_id, message, **kwargs):
        cls.stored.update(message)
        return object()

    @classmethod
    async def get_message_by_id_and_message_id(cls, chat_id, message_id):
        return dict(cls.stored)


class FakeTools:
    @staticmethod
    async def get_tool_valves_by_id(tool_id):
        return {'JETON_EXECUTION': 'x' * 64}


class FakeResult:
    def __init__(self, values):
        self.values = values
    def scalar(self):
        return self.values[0]
    def one(self):
        return self.values


class FakeConnection:
    async def __aenter__(self):
        return self
    async def __aexit__(self, *args):
        return False
    async def exec_driver_sql(self, sql):
        return FakeResult((1,)) if 'secure_delete' in sql else FakeResult((0, 1, 1))


class FakeEngine:
    def connect(self):
        return FakeConnection()


class FakeBaseModel:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)

stub_module('pydantic', BaseModel=FakeBaseModel)
stub_module('open_webui')
stub_module('open_webui.models')
stub_module('open_webui.models.chats', Chats=FakeChats)
stub_module('open_webui.models.tools', Tools=FakeTools)
stub_module('open_webui.internal')
stub_module('open_webui.internal.db', DATABASE_URL='sqlite:////tmp/test.db', async_engine=FakeEngine())
stub_module('open_webui.utils')
stub_module('open_webui.utils.chat_id', is_saved_chat_id=lambda value: bool(value) and not value.startswith(('temporary:', 'local:', 'channel:')))

spec = importlib.util.spec_from_file_location('si_filtre_coffre_under_test', SOURCE)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class FilterTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        FakeChats.owner = 'user-admin'
        FakeChats.stored = {}
        self.filter = module.Filter()
        self.calls = []
        self.filter._post = lambda token, ident, secret, actor: (
            self.calls.append((ident, secret, actor)) or (200, {'statut': 'enregistre'})
        )

    async def test_admin_import_masks_body_and_saved_message(self):
        raw = json.dumps({
            'si_auto_action': 'enregistrer_identifiants',
            'credentials': [{'identifiant': 'si-api-test', 'secret': {'password': 'RAW_SENTINEL'}}],
        })
        body = {'messages': [{'role': 'user', 'content': raw}]}
        await self.filter.inlet(body, {'id': 'user-admin', 'role': 'admin'},
                                {'chat_id': 'saved-chat', 'user_message_id': 'msg-1'})
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0][0], 'si-api-test')
        self.assertNotIn('RAW_SENTINEL', json.dumps(body))
        self.assertNotIn('RAW_SENTINEL', json.dumps(FakeChats.stored))
        self.assertIn('si-api-test', body['messages'][-1]['content'])

    async def test_direct_api_json_is_imported_without_action_envelope(self):
        raw = json.dumps({
            'identifiant': 'si-api-direct-test', 'url': 'https://api.example.invalid',
            'username': 'svc', 'password': 'RAW_SENTINEL',
        })
        body = {'messages': [{'role': 'user', 'content': raw}]}
        await self.filter.inlet(body, {'id': 'user-admin', 'role': 'admin'},
                                {'chat_id': 'saved-chat', 'user_message_id': 'msg-direct'})
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0][0], 'si-api-direct-test')
        self.assertIn('RAW_SENTINEL', self.calls[0][1])
        self.assertNotIn('RAW_SENTINEL', json.dumps(body))
        self.assertNotIn('RAW_SENTINEL', json.dumps(FakeChats.stored))

    async def test_plaintext_credential_block_is_imported_and_redacted(self):
        raw = ('Cible: DC01.entreprise.example\n'
               'Identifiant: adm-admin\n'
               'Mot de passe: RAW_SENTINEL')
        body = {'messages': [{'role': 'user', 'content': raw}]}
        await self.filter.inlet(body, {'id': 'user-admin', 'role': 'admin'},
                                {'chat_id': 'saved-chat', 'user_message_id': 'msg-plain'})
        self.assertEqual(len(self.calls), 1)
        self.assertRegex(self.calls[0][0], r'^si-api-[a-z0-9-]{1,40}$')
        stored_secret = json.loads(self.calls[0][1])
        self.assertEqual(stored_secret['username'], 'adm-admin')
        self.assertEqual(stored_secret['password'], 'RAW_SENTINEL')
        self.assertNotIn('RAW_SENTINEL', json.dumps(body))
        self.assertNotIn('RAW_SENTINEL', json.dumps(FakeChats.stored))

    def test_generated_alias_is_target_specific_when_suffix_is_truncated(self):
        first, found = self.filter._plain_credentials(
            'Cible: host-a.example.com\nIdentifiant: svc\nMot de passe: value')
        second, found2 = self.filter._plain_credentials(
            'Cible: host-b.example.com\nIdentifiant: svc\nMot de passe: value')
        self.assertTrue(found and found2)
        self.assertNotEqual(first['identifiant'], second['identifiant'])

    async def test_incomplete_plaintext_secret_is_redacted_but_not_imported(self):
        body = {'messages': [{'role': 'user', 'content': 'Mot de passe: RAW_SENTINEL'}]}
        await self.filter.inlet(body, {'id': 'user-admin', 'role': 'admin'},
                                {'chat_id': 'saved-chat', 'user_message_id': 'msg-incomplete'})
        self.assertEqual(self.calls, [])
        self.assertNotIn('RAW_SENTINEL', json.dumps(body))
        self.assertNotIn('RAW_SENTINEL', json.dumps(FakeChats.stored))
        self.assertIn('cible, identifiant et mot de passe', body['messages'][-1]['content'])

    async def test_duplicate_fields_before_password_still_redact_secret(self):
        raw = 'Cible: a\nCible: b\nIdentifiant: svc\nMot de passe: RAW_SENTINEL'
        body = {'messages': [{'role': 'user', 'content': raw}]}
        await self.filter.inlet(body, {'id': 'user-admin', 'role': 'admin'},
                                {'chat_id': 'saved-chat', 'user_message_id': 'msg-duplicate'})
        self.assertEqual(self.calls, [])
        self.assertNotIn('RAW_SENTINEL', json.dumps(body))
        self.assertNotIn('RAW_SENTINEL', json.dumps(FakeChats.stored))

    async def test_plaintext_credentials_from_non_admin_are_redacted_and_rejected(self):
        FakeChats.owner = 'user-standard'
        raw = ('Cible: host-a.example.com\nIdentifiant: svc-test\n'
               'Mot de passe: RAW_SENTINEL')
        body = {'messages': [{'role': 'user', 'content': raw}]}
        await self.filter.inlet(body, {'id': 'user-standard', 'role': 'user'},
                                {'chat_id': 'saved-chat', 'user_message_id': 'msg-nonadmin-plain'})
        self.assertEqual(self.calls, [])
        self.assertNotIn('RAW_SENTINEL', json.dumps(body))
        self.assertNotIn('RAW_SENTINEL', json.dumps(FakeChats.stored))
        self.assertIn('rôle administrateur requis', body['messages'][-1]['content'])

    async def test_plaintext_credential_id_can_bind_existing_alias(self):
        raw = ('Service: vpn\nCompte: svc-exemple\nMot de passe: RAW_SENTINEL\n'
               'Identifiant coffre: si-api-vpn-automation')
        body = {'messages': [{'role': 'user', 'content': raw}]}
        await self.filter.inlet(body, {'id': 'user-admin', 'role': 'admin'},
                                {'chat_id': 'saved-chat', 'user_message_id': 'msg-alias'})
        self.assertEqual(self.calls[0][0], 'si-api-vpn-automation')
        self.assertNotIn('RAW_SENTINEL', json.dumps(body))

    async def test_non_admin_is_redacted_and_never_imported(self):
        FakeChats.owner = 'user-standard'
        raw = json.dumps({
            'si_auto_action': 'enregistrer_identifiants',
            'credentials': [{'identifiant': 'si-api-test', 'secret': 'RAW_SENTINEL'}],
        })
        body = {'messages': [{'role': 'user', 'content': raw}]}
        await self.filter.inlet(body, {'id': 'user-standard', 'role': 'user'},
                                {'chat_id': 'saved-chat', 'user_message_id': 'msg-2'})
        self.assertEqual(self.calls, [])
        self.assertNotIn('RAW_SENTINEL', json.dumps(body))
        self.assertNotIn('RAW_SENTINEL', json.dumps(FakeChats.stored))

    async def test_malformed_marked_json_is_redacted(self):
        body = {'messages': [{'role': 'user', 'content': '{"si_auto_action": "enregistrer_identifiants", "secret": "RAW_SENTINEL"'}]}
        await self.filter.inlet(body, {'id': 'user-admin', 'role': 'admin'},
                                {'chat_id': 'saved-chat', 'user_message_id': 'msg-3'})
        self.assertEqual(self.calls, [])
        self.assertNotIn('RAW_SENTINEL', json.dumps(body))
        self.assertNotIn('RAW_SENTINEL', json.dumps(FakeChats.stored))

    async def test_ordinary_message_passes_unchanged(self):
        body = {'messages': [{'role': 'user', 'content': 'Bonjour'}]}
        await self.filter.inlet(body, {'id': 'user-admin', 'role': 'admin'}, {})
        self.assertEqual(body['messages'][-1]['content'], 'Bonjour')
        self.assertEqual(self.calls, [])


if __name__ == '__main__':
    unittest.main()
