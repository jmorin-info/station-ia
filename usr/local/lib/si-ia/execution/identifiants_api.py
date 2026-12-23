#!/usr/bin/python3
"""Passerelle locale d’administration des identifiants API chiffrés."""
import hmac
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8108
CREDSTORE = Path('/etc/credstore.encrypted')
TOKEN_DIR = Path(os.environ.get('CREDENTIALS_DIRECTORY', '/run/credentials/si-identifiants-api.service'))
TOKEN_FILE = TOKEN_DIR / 'jeton'
IMPORT_TOKEN_FILE = TOKEN_DIR / 'jeton-execution'
AUDIT = Path('/var/log/si-identifiants-api/audit.jsonl')
RX_ID = re.compile(r'^si-api-[a-z0-9-]{1,40}$')
RX_API_ID = re.compile(r'^api-[a-z0-9-]{1,24}$')
RX_POINT = re.compile(r'^[a-z][a-z0-9_]{1,24}$')
RX_PARAM = re.compile(r'^[A-Za-z][A-Za-z0-9_.-]{0,63}$')
API_CONFIG = Path('/etc/si-ia/connecteurs/api-personnalisees/targets.yaml')
API_BACKUPS = Path('/etc/si-ia/connecteurs/api-personnalisees/sauvegardes')
_RATE = {}


def append_audit(user, credential, result, digest=''):
    AUDIT.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    record = {'date': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'acteur': user[:80],
              'credential': credential, 'resultat': result, 'empreinte_chiffree': digest}
    fd = os.open(AUDIT, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
    with os.fdopen(fd, 'a', encoding='utf-8') as f:
        f.write(json.dumps(record, ensure_ascii=False) + '\n')


class Handler(BaseHTTPRequestHandler):
    server_version = 'si-identifiants-api/1'

    def log_message(self, fmt, *args):
        # Ne pas journaliser corps, token, identifiant ou détails sensibles.
        return

    def send_json(self, status, value):
        raw = json.dumps(value, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.end_headers()
        self.wfile.write(raw)

    def authenticated(self):
        try:
            expected = TOKEN_FILE.read_text().strip()
        except OSError:
            return False
        supplied = self.headers.get('Authorization', '')
        return bool(expected) and supplied.startswith('Bearer ') and hmac.compare_digest(
            supplied[7:], expected)

    def do_GET(self):
        if self.path not in ('/v1/credentials', '/v1/apis'):
            return self.send_json(404, {'error': 'indisponible'})
        if not self.authenticated():
            return self.send_json(401, {'error': 'indisponible'})
        if self.path == '/v1/credentials':
            rows = sorted(p.name for p in CREDSTORE.glob('si-api-*') if RX_ID.fullmatch(p.name) and p.is_file())
            return self.send_json(200, {'identifiants': rows})
        try:
            config = json.loads(API_CONFIG.read_text(encoding='utf-8')) if API_CONFIG.exists() else {'cibles': {}}
            rows = []
            for ident, target in sorted((config.get('cibles') or {}).items()):
                rows.append({'identifiant': ident, 'url': target.get('url', ''),
                             'auth': target.get('auth_mode', ''), 'routes': sorted((target.get('points') or {}).keys()),
                             'active': target.get('active') is True})
            return self.send_json(200, {'apis': rows})
        except (OSError, ValueError, TypeError):
            return self.send_json(503, {'error': 'configuration API indisponible'})

    def authenticated_chat_import(self):
        try:
            expected = IMPORT_TOKEN_FILE.read_text().strip()
        except OSError:
            return False
        supplied = self.headers.get('Authorization', '')
        return bool(expected) and supplied.startswith('Bearer ') and hmac.compare_digest(
            supplied[7:], expected)

    def do_POST(self):
        if self.path not in ('/v1/credentials', '/v1/apis', '/v1/chat-import'):
            return self.send_json(404, {'error': 'indisponible'})
        if self.path == '/v1/chat-import':
            if not self.authenticated_chat_import():
                return self.send_json(401, {'error': 'indisponible'})
        elif not self.authenticated():
            return self.send_json(401, {'error': 'indisponible'})
        now = time.monotonic()
        ip = self.client_address[0]
        recent = [x for x in _RATE.get(ip, []) if now - x < 60]
        if len(recent) >= 5:
            return self.send_json(429, {'error': 'limite temporaire atteinte'})
        recent.append(now)
        _RATE[ip] = recent
        try:
            n = int(self.headers.get('Content-Length', '0'))
            if n < 2 or n > 100 * 1024:
                raise ValueError
            obj = json.loads(self.rfile.read(n))
            if self.path == '/v1/chat-import':
                required = {'identifiant', 'secret', 'acteur'}
            elif self.path == '/v1/credentials':
                required = {'identifiant', 'secret'}
            else:
                required = {'identifiant', 'url', 'credential_id', 'auth_mode', 'auth_header', 'routes'}
            if not isinstance(obj, dict) or set(obj) != required:
                raise ValueError
            if self.path == '/v1/apis':
                return self.register_api(obj)
            identifiant, secret = obj['identifiant'], obj['secret']
            actor = obj.get('acteur', 'ui-admin') if self.path == '/v1/chat-import' else 'ui-admin'
            if not isinstance(actor, str) or not actor or len(actor) > 80 or any(ord(ch) < 32 for ch in actor):
                raise ValueError
            if not isinstance(identifiant, str) or not RX_ID.fullmatch(identifiant):
                raise ValueError
            if not isinstance(secret, str) or not secret.strip() or len(secret.encode('utf-8')) > 16384 or '\x00' in secret:
                raise ValueError
        except (ValueError, TypeError, UnicodeError, json.JSONDecodeError):
            return self.send_json(400, {'error': 'identifiant ou secret invalide'})

        try:
            # Sans --sans-redemarrage, si-connecteurs met à jour le drop-in,
            # recharge systemd et redémarre le connecteur actif pour charger le credential.
            before = subprocess.run(['/usr/bin/systemctl', 'show', '--property=MainPID', '--value', 'si-connecteurs.service'],
                                    capture_output=True, text=True, timeout=5, check=False)
            previous_pid = before.stdout.strip() if before.returncode == 0 else ''
            run = subprocess.run(['/usr/local/sbin/si-connecteurs', 'secret-generique', identifiant],
                                 input=(secret + '\n').encode('utf-8'), capture_output=True, timeout=45, check=False)
        except subprocess.TimeoutExpired:
            append_audit(actor, identifiant, 'activation-delai-depasse')
            return self.send_json(503, {'error': 'activation non confirmée ; contrôler si-connecteurs etat'})
        secret = None
        if run.returncode:
            append_audit(actor, identifiant, 'echec-chiffrement')
            return self.send_json(503, {'error': 'chiffrement ou activation impossible'})
        try:
            dropin = Path('/etc/systemd/system/si-connecteurs.service.d/50-secrets.conf').read_text()
            if not (CREDSTORE / identifiant).is_file() or f'LoadCredentialEncrypted={identifiant}:' not in dropin:
                append_audit(actor, identifiant, 'chiffre-activation-a-verifier')
                return self.send_json(503, {'error': 'secret chiffré ; configuration systemd non confirmée'})
            active = subprocess.run(['/usr/bin/systemctl', 'is-active', '--quiet', 'si-connecteurs.service'],
                                    capture_output=True, timeout=5, check=False).returncode == 0
            current = subprocess.run(['/usr/bin/systemctl', 'show', '--property=MainPID', '--value', 'si-connecteurs.service'],
                                     capture_output=True, text=True, timeout=5, check=False)
            current_pid = current.stdout.strip() if current.returncode == 0 else ''
            if not active or not current_pid.isdigit() or current_pid == previous_pid:
                append_audit(actor, identifiant, 'chiffre-redemarrage-non-confirme')
                return self.send_json(503, {'error': 'secret chiffré ; nouveau processus si-connecteurs non confirmé'})
            encrypted = (CREDSTORE / identifiant).read_bytes()
            import hashlib
            digest = hashlib.sha256(encrypted).hexdigest()[:16]
            append_audit(actor, identifiant, 'reussi', digest)
            self.send_json(200, {'statut': 'enregistre', 'identifiant': identifiant,
                                 'empreinte_chiffree': digest, 'activation': 'nouveau processus si-connecteurs vérifié'})
        except (OSError, subprocess.TimeoutExpired):
            append_audit(actor, identifiant, 'chiffre-activation-a-verifier')
            self.send_json(503, {'error': 'secret chiffré ; état du service non confirmé'})

    def register_api(self, obj):
        ident = obj.get('identifiant')
        url = obj.get('url')
        credential = obj.get('credential_id')
        mode = obj.get('auth_mode')
        header = obj.get('auth_header')
        routes = obj.get('routes')
        if not isinstance(ident, str) or not RX_API_ID.fullmatch(ident):
            return self.send_json(400, {'error': 'identifiant API invalide (api-<nom>)'})
        if not isinstance(credential, str) or not RX_ID.fullmatch(credential) or not (CREDSTORE / credential).is_file():
            return self.send_json(400, {'error': 'credential chiffré inconnu'})
        if mode not in ('bearer', 'basic-json', 'api-key'):
            return self.send_json(400, {'error': 'mode d’authentification invalide'})
        if mode == 'api-key' and (not isinstance(header, str) or not re.fullmatch(r'(?i)(x-[a-z0-9-]{1,50}|api-key)', header)):
            return self.send_json(400, {'error': 'nom d’en-tête API key invalide'})
        if not isinstance(url, str) or len(url) > 300:
            return self.send_json(400, {'error': 'URL invalide'})
        parsed = urllib.parse.urlsplit(url)
        if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.query or
                parsed.fragment or parsed.hostname.endswith('.') or '%' in parsed.path or '..' in parsed.path or
                '//' in parsed.path or '\\' in parsed.path or any(ord(ch) < 32 for ch in url)):
            return self.send_json(400, {'error': 'URL HTTPS invalide'})
        if not isinstance(routes, list) or not 1 <= len(routes) <= 20:
            return self.send_json(400, {'error': 'une à vingt routes GET sont requises'})
        digest = hashlib.sha256(ident.encode()).hexdigest()[:8]
        points, local_refs = {}, {}
        seen = set()
        for row in routes:
            if not isinstance(row, dict) or set(row) != {'nom', 'chemin', 'parametres'}:
                return self.send_json(400, {'error': 'format de route invalide'})
            name, path, params = row['nom'], row['chemin'], row['parametres']
            if not isinstance(name, str) or not RX_POINT.fullmatch(name) or name in seen:
                return self.send_json(400, {'error': 'nom de route invalide ou dupliqué'})
            if not isinstance(path, str) or not path.startswith('/') or len(path) > 160 or any(x in path for x in ('..', '//', '%', '?', '#', '\\', '{', '}')) or any(ord(ch) < 32 for ch in path):
                return self.send_json(400, {'error': 'chemin de route invalide'})
            if not isinstance(params, list) or len(params) > 25 or any(not isinstance(x, str) or not RX_PARAM.fullmatch(x) for x in params) or len(set(params)) != len(params):
                return self.send_json(400, {'error': 'liste de paramètres invalide'})
            internal = f'api_{digest}_{name}'
            points[internal] = {'methode': 'GET', 'chemin': path, 'params': params}
            local_refs[name] = internal
            seen.add(name)
        try:
            config = json.loads(API_CONFIG.read_text(encoding='utf-8')) if API_CONFIG.exists() else {
                'connecteur': 'api', 'points': {}, 'cibles': {}}
            if config.get('connecteur') != 'api' or not isinstance(config.get('points'), dict) or not isinstance(config.get('cibles'), dict):
                return self.send_json(503, {'error': 'configuration personnalisée invalide ; aucun écrasement effectué'})
            previous = config['cibles'].get(ident) or {}
            for old_point in (previous.get('points') or {}).values():
                config['points'].pop(old_point, None)
            config['points'].update(points)
            config['cibles'][ident] = {'active': True, 'url': url, 'secret': f'cred://{credential}',
                                       'auth_mode': mode, 'auth_header': header if mode == 'api-key' else '',
                                       'points': local_refs}
            API_BACKUPS.mkdir(mode=0o750, parents=True, exist_ok=True)
            if API_CONFIG.exists():
                backup = API_BACKUPS / f'api-personnalisees-{time.strftime("%Y%m%d-%H%M%S")}-{time.time_ns() % 1000000000:09d}.yaml'
                shutil.copy2(API_CONFIG, backup)
                os.chmod(backup, 0o640)
            tmp = API_CONFIG.with_name(API_CONFIG.name + '.tmp')
            tmp.write_text(json.dumps(config, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
            os.chmod(tmp, 0o640)
            os.replace(tmp, API_CONFIG)
            run = subprocess.run(['/usr/bin/systemctl', 'restart', 'si-connecteurs.service'],
                                 capture_output=True, timeout=45, check=False)
            if run.returncode:
                append_audit('ui-admin', ident, 'api-configured-restart-error')
                return self.send_json(503, {'error': 'configuration enregistrée ; redémarrage du connecteur à vérifier'})
            token = Path('/etc/si-ia/connecteurs/jeton-local').read_text(encoding='utf-8').strip()
            req = urllib.request.Request('http://127.0.0.1:8098/etat', headers={'Authorization': 'Bearer ' + token})
            state = None
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                try:
                    with urllib.request.urlopen(req, timeout=2) as response:
                        state = json.load(response)
                    break
                except urllib.error.HTTPError:
                    raise
                except urllib.error.URLError:
                    time.sleep(0.3)
            if state is None:
                raise urllib.error.URLError('si-connecteurs health check timeout')
            target = next((x for x in state.get('cibles', []) if x.get('id') == ident and x.get('active')), None)
            if not target:
                append_audit('ui-admin', ident, 'api-configured-load-error')
                return self.send_json(503, {'error': 'cible enregistrée mais non chargée/active ; vérifier la configuration'})
            append_audit('ui-admin', ident, 'api-configured', hashlib.sha256(url.encode()).hexdigest()[:16])
            return self.send_json(200, {'statut': 'configure', 'identifiant': ident,
                                        'routes': sorted(local_refs), 'connecteur': 'si-connecteurs actif'})
        except (OSError, ValueError, TypeError, subprocess.TimeoutExpired, urllib.error.URLError) as exc:
            append_audit('ui-admin', ident, 'api-configured-error:' + type(exc).__name__)
            return self.send_json(503, {'error': 'enregistrement effectué ou état à vérifier dans si-connecteurs'})


def main():
    server = ThreadingHTTPServer(('127.0.0.1', PORT), Handler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == '__main__':
    main()
