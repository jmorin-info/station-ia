"""
title: Coffre SI-IA : import protégé
version: 1.0.0
author: SI-IA
description: Enregistre des credentials JSON ou un bloc texte étiqueté sans transmettre les valeurs secrètes au modèle ni les conserver dans l'historique.
"""
import asyncio
import json
import re
import unicodedata
import urllib.error
import urllib.request

from pydantic import BaseModel
from open_webui.models.chats import Chats
from open_webui.models.tools import Tools
from open_webui.internal.db import DATABASE_URL, async_engine
from open_webui.utils.chat_id import is_saved_chat_id

ACTION = 'enregistrer_identifiants'
RX_ID = re.compile(r'^si-api-[a-z0-9-]{1,40}$')
MASKED = 'Import coffre SI-IA : valeurs secrètes masquées.'
SECRET_FIELDS = {'secret', 'password', 'passwd', 'token', 'api_key', 'client_secret',
                 'authorization', 'access_token', 'private_key', 'mot_de_passe'}


async def _checkpoint_sensitive_history():
    # Open WebUI uses SQLite/WAL on this station. secure_delete overwrites freed
    # cell content; TRUNCATE removes old WAL frames after the redacted row commits.
    if not DATABASE_URL.startswith('sqlite'):
        return
    async with async_engine.connect() as connection:
        secure_delete = (await connection.exec_driver_sql('PRAGMA secure_delete')).scalar()
        if int(secure_delete or 0) != 1:
            raise RuntimeError('SQLite secure_delete inactif')
        result = await connection.exec_driver_sql('PRAGMA wal_checkpoint(TRUNCATE)')
        checkpoint = result.one()
        if int(checkpoint[0]) != 0:
            raise RuntimeError('checkpoint SQLite occupé')


class Filter:
    class Valves(BaseModel):
        priority: int = -1000

    def __init__(self):
        self.valves = self.Valves()

    @staticmethod
    def _last_user_message(body):
        for message in reversed(body.get('messages') or []):
            if isinstance(message, dict) and message.get('role') == 'user':
                return message
        return None

    @staticmethod
    def _decode(content):
        candidate = content.strip()
        fenced = re.fullmatch(r'```(?:json)?\s*([\s\S]*?)\s*```', candidate, re.IGNORECASE)
        if fenced:
            candidate = fenced.group(1).strip()
        return json.loads(candidate)

    @staticmethod
    def _plain_credentials(content):
        """Recognize a small, explicit plaintext credential block before the model."""
        candidate = re.sub(r'^\s*```[^\n]*\n|\n```\s*$', '', content.strip(), flags=re.IGNORECASE)
        if candidate.lstrip().startswith('{'):
            return None, False
        labels = {
            'target': {'hote', 'host', 'machine', 'serveur', 'service', 'cible', 'api', 'url'},
            'username': {'identifiant', 'login', 'username', 'user', 'compte'},
            'password': {'mot de passe', 'mdp', 'password', 'passwd', 'pwd'},
            'credential_id': {'identifiant coffre', 'credential id', 'coffre id'},
        }
        def norm_key(value):
            value = unicodedata.normalize('NFKD', value).encode('ascii', 'ignore').decode().casefold()
            return re.sub(r'\s+', ' ', value.replace('_', ' ').replace('-', ' ')).strip()
        normalized = {norm_key(x): k for k, values in labels.items() for x in values}
        fields = {}
        has_secret_field = False
        invalid = False
        for line in candidate.splitlines():
            match = re.match(r'^\s*([A-Za-zÀ-ÿ _-]+?)\s*[:=]\s*(.*?)\s*$', line)
            if not match:
                continue
            key = norm_key(match.group(1))
            field = normalized.get(key)
            if field == 'password':
                has_secret_field = True
            if field:
                if field in fields:
                    invalid = True
                    continue
                value = match.group(2).strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
                    value = value[1:-1]
                fields[field] = value
        if not has_secret_field:
            return None, False
        if invalid:
            return None, True
        target, username, password = (fields.get(k, '').strip() for k in ('target', 'username', 'password'))
        if not target or not username or not password or '\x00' in password:
            return None, True
        explicit_id = fields.get('credential_id', '').strip()
        def slug(value):
            value = unicodedata.normalize('NFKD', value).encode('ascii', 'ignore').decode().lower()
            return re.sub(r'[^a-z0-9]+', '-', value).strip('-')
        if explicit_id:
            credential_id = explicit_id.lower()
        else:
            target_name = target.strip().lower().split('://')[-1].split('/')[0].split(':')[0]
            suffix = '-'.join(x for x in (slug(target_name), slug(username)) if x)
            if len(suffix) > 40:
                import hashlib
                suffix = suffix[:31].rstrip('-') + '-' + hashlib.sha256(suffix.encode()).hexdigest()[:8]
            credential_id = 'si-api-' + suffix
        if not re.fullmatch(r'si-api-[a-z0-9-]{1,40}', credential_id):
            return None, True
        return {'identifiant': credential_id,
                'secret': {'username': username, 'password': password, 'target': target}}, True

    async def _persist_redaction(self, body, metadata, user, safe_content):
        message = self._last_user_message(body)
        if message is None:
            raise RuntimeError('message utilisateur absent')
        message['content'] = safe_content
        chat_id = metadata.get('chat_id')
        message_id = metadata.get('user_message_id')
        if not (isinstance(chat_id, str) and is_saved_chat_id(chat_id) and message_id):
            return
        chat = await Chats.get_chat_by_id(chat_id)
        if chat is None or chat.user_id != user.get('id'):
            raise RuntimeError('conversation non vérifiable pour la suppression du secret')
        updated = await Chats.upsert_message_to_chat_by_id_and_message_id(
            chat_id, message_id, {'content': safe_content}, touch=False
        )
        stored = await Chats.get_message_by_id_and_message_id(chat_id, message_id)
        if updated is None or not stored or stored.get('content') != safe_content:
            raise RuntimeError('suppression du secret de l’historique non vérifiée')
        await _checkpoint_sensitive_history()

    @staticmethod
    def _post(token, credential_id, secret, actor):
        payload = json.dumps({'identifiant': credential_id, 'secret': secret, 'acteur': actor},
                             ensure_ascii=False).encode('utf-8')
        req = urllib.request.Request(
            'http://127.0.0.1:8108/v1/chat-import', data=payload, method='POST',
            headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json',
                     'Cache-Control': 'no-store'},
        )
        try:
            with urllib.request.urlopen(req, timeout=55) as response:
                result = json.loads(response.read(8192))
                return response.status, result
        except urllib.error.HTTPError as exc:
            return exc.code, {}

    async def inlet(self, body, __user__, __metadata__):
        message = self._last_user_message(body)
        if not message or not isinstance(message.get('content'), str):
            return body
        raw = message['content']
        has_action_marker = '"si_auto_action"' in raw
        has_direct_credential = bool(re.search(r'"identifiant"\s*:\s*"si-api-[a-z0-9-]{1,40}"', raw)) and bool(
            re.search(r'"(?:secret|password|passwd|token|api_key|client_secret|authorization|access_token|private_key|mot_de_passe)"\s*:', raw, re.IGNORECASE)
        )
        if not has_action_marker and not has_direct_credential:
            plain, sensitive = self._plain_credentials(raw)
            if not sensitive:
                return body
            if plain is None:
                await self._persist_redaction(body, __metadata__, __user__,
                    MASKED + ' Import refusé : fournir cible, identifiant et mot de passe sur des lignes distinctes.')
                return body
            credentials = [plain]
        else:
            try:
                payload = self._decode(raw)
            except (ValueError, TypeError):
                await self._persist_redaction(body, __metadata__, __user__, MASKED + ' Format JSON invalide.')
                return body
            if not isinstance(payload, dict):
                return body
            if has_action_marker:
                if payload.get('si_auto_action') != ACTION:
                    await self._persist_redaction(body, __metadata__, __user__, MASKED + ' Action coffre non reconnue.')
                    return body
                credentials = payload.get('credentials')
            elif isinstance(payload.get('identifiant'), str) and RX_ID.fullmatch(payload['identifiant']):
                if 'secret' in payload:
                    credentials = [{'identifiant': payload['identifiant'], 'secret': payload['secret']}]
                elif SECRET_FIELDS.intersection(k.lower() for k in payload if k != 'identifiant'):
                    credentials = [{'identifiant': payload['identifiant'],
                                    'secret': {k: v for k, v in payload.items() if k != 'identifiant'}}]
                else:
                    return body
            else:
                return body
        safe = MASKED
        await self._persist_redaction(body, __metadata__, __user__, safe)
        if __user__.get('role') != 'admin':
            message['content'] = safe + ' Import refusé : rôle administrateur requis.'
            await self._persist_redaction(body, __metadata__, __user__, message['content'])
            return body
        if not isinstance(credentials, list) or not 1 <= len(credentials) <= 5:
            message['content'] = safe + ' Import refusé : fournir de 1 à 5 identifiants.'
            await self._persist_redaction(body, __metadata__, __user__, message['content'])
            return body

        normalized = []
        seen = set()
        try:
            for entry in credentials:
                if not isinstance(entry, dict) or set(entry) != {'identifiant', 'secret'}:
                    raise ValueError
                ident = entry['identifiant']
                secret = entry['secret']
                if not isinstance(ident, str) or not RX_ID.fullmatch(ident) or ident in seen:
                    raise ValueError
                if isinstance(secret, (dict, list)):
                    secret = json.dumps(secret, ensure_ascii=False, separators=(',', ':'))
                if not isinstance(secret, str) or not secret.strip() or len(secret.encode('utf-8')) > 16384 or '\x00' in secret:
                    raise ValueError
                normalized.append((ident, secret))
                seen.add(ident)
        except (ValueError, TypeError, UnicodeError):
            message['content'] = safe + ' Import refusé : format d’identifiant ou de secret invalide.'
            await self._persist_redaction(body, __metadata__, __user__, message['content'])
            return body

        valves = await Tools.get_tool_valves_by_id('si_executer') or {}
        token = valves.get('JETON_EXECUTION')
        if not isinstance(token, str) or len(token) < 32:
            message['content'] = safe + ' Import impossible : liaison sécurisée au coffre indisponible.'
            await self._persist_redaction(body, __metadata__, __user__, message['content'])
            return body

        actor = str(__user__.get('id') or 'admin')[:80]
        results = []
        for ident, secret in normalized:
            try:
                status, result = await asyncio.to_thread(self._post, token, ident, secret, actor)
                if status == 200 and result.get('statut') == 'enregistre':
                    results.append((ident, True))
                else:
                    results.append((ident, False))
            except Exception:
                results.append((ident, False))
        token = None
        saved = [ident for ident, ok in results if ok]
        failed = [ident for ident, ok in results if not ok]
        parts = [f'Identifiants enregistrés et activation vérifiée : {", ".join(saved)}.' if saved else 'Aucun identifiant enregistré.']
        if failed:
            parts.append(f'Échec à vérifier pour : {", ".join(failed)}.')
        message['content'] = safe + ' ' + ' '.join(parts)
        await self._persist_redaction(body, __metadata__, __user__, message['content'])
        return body
