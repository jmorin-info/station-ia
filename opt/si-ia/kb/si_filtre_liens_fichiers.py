"""
title: SI-AUTO : liens des pièces jointes
version: 1.0.0
author: SI-IA
description: Normalise les liens des fichiers déjà joints dans la conversation propriétaire.
"""
import logging
import re
from pydantic import BaseModel

URL = re.compile(r'https?://[^\s<>()[\]"]+?/(?:api/)?v1/files/([0-9a-fA-F-]{36})/content(?:\?[^\s<>()[\]"]*)?')


def repair_message(message, allowed):
    def repair(value):
        if not isinstance(value, str):
            return value
        def substitute(match):
            fid = match.group(1).lower()
            if fid not in allowed:
                return match.group()
            suffix = '?attachment=true' if 'attachment=true' in match.group() else ''
            return '/api/v1/files/' + fid + '/content' + suffix
        return URL.sub(substitute, value)
    if message.get('role') != 'assistant':
        return message
    message['content'] = repair(message.get('content'))
    for output in message.get('output') or []:
        if output.get('type') != 'message' or output.get('role') != 'assistant':
            continue
        for part in output.get('content') or []:
            if part.get('type') == 'output_text':
                part['text'] = repair(part.get('text'))
    return message


class Filter:
    class Valves(BaseModel):
        priority: int = 100

    def __init__(self):
        self.valves = self.Valves()

    async def outlet(self, body, __user__=None, __metadata__=None):
        from open_webui.models.chats import Chats
        metadata = __metadata__ or {}
        chat_id = metadata.get('chat_id') or body.get('chat_id')
        message_id = metadata.get('message_id') or body.get('id')
        if not chat_id or not message_id or not (__user__ or {}).get('id'):
            return body
        try:
            chat = await Chats.get_chat_by_id_and_user_id(chat_id, __user__['id'])
            if not chat:
                return body
            stored = (chat.chat or {}).get('history', {}).get('messages', {})
            allowed = {str(f['id']).lower() for m in stored.values() for f in (m.get('files') or [])
                       if isinstance(f, dict) and f.get('id')}
            for message in body.get('messages') or []:
                if message.get('id') == message_id:
                    repair_message(message, allowed)
        except Exception as exc:
            logging.getLogger(__name__).warning('Liens des pièces jointes non normalisés : %s', type(exc).__name__)
        return body
