#!/opt/si-ia/venv/bin/python
"""Plans directs FortiGate ; écritures réservées au chemin critique si-agent."""
import base64
import datetime
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import uuid
import fcntl

sys.path.insert(0, '/usr/local/lib/si-ia/connecteurs')
import httpx
import si_connecteurs as connectors

ROOT = Path('/var/lib/si-ia/fortigate-direct')
ID = re.compile(r'fg-[0-9a-f]{24}')
PROTECTED = {'policyid', 'uuid', 'q_origin_key', 'revision', 'revision_changed', 'mkey'}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def fingerprint(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def plan_digest(plan):
    return fingerprint({k: v for k, v in plan.items() if k not in
                        {'empreinte', 'statut', 'execution', 'restauration'}})


def read_rule(client, rule_id):
    reply = client.get('/api/v2/cmdb/firewall/policy/' + str(rule_id))
    rows = reply.get('results')
    before = rows[0] if isinstance(rows, list) and len(rows) == 1 else rows if isinstance(rows, dict) else None
    if not isinstance(before, dict) or before.get('policyid') != rule_id:
        raise ValueError('La règle retournée ne correspond pas à l’identité demandée.')
    return before, reply.get('revision')


def apply_verified(plan, client, expected_digest, rollback=False, persist=lambda plan: None):
    """Called only by the critical server action; transport can be simulated in tests."""
    if plan_digest(plan) != plan.get('empreinte') or expected_digest != plan.get('empreinte'):
        raise ValueError('Empreinte de plan invalide ou différente de la demande validée.')
    if client.url != plan['url'] or client.vdom != plan['vdom']:
        raise ValueError('Destination ou VDOM modifié depuis la préparation.')
    expected_status = 'applique_verifie' if rollback else 'prepare_non_applique'
    if plan.get('statut') != expected_status:
        raise ValueError('État du plan incompatible ; aucune répétition automatique d’une écriture.')
    before, _ = read_rule(client, plan['policyid'])
    expected_state = plan['execution']['apres_sha256'] if rollback else plan['avant_sha256']
    if fingerprint(before) != expected_state:
        raise ValueError('Dérive de configuration détectée ; re-préparer avant toute écriture.')
    values = {key: plan['avant'][key] for key in plan['patch']} if rollback else plan['patch']
    # Revalidate fields against the current rule before sending a PUT.
    patch_rule(before, values)
    key = 'restauration' if rollback else 'execution'
    plan['statut'] = 'restauration_a_verifier' if rollback else 'application_a_verifier'
    plan[key] = {'debut': datetime.datetime.now().astimezone().isoformat(), 'avant_sha256': fingerprint(before)}
    persist(plan)  # Durable intent before PUT: a timeout/crash must not permit an automatic retry.
    client.put_policy(plan['policyid'], values)
    after, revision = read_rule(client, plan['policyid'])
    if any(after.get(field) != value for field, value in values.items()):
        raise ValueError('Écriture envoyée mais contrôle non conforme ; inspection requise.')
    plan[key].update(apres_sha256=fingerprint(after), revision=revision,
                     fin=datetime.datetime.now().astimezone().isoformat())
    plan['statut'] = 'restaure_verifie' if rollback else 'applique_verifie'
    persist(plan)
    return plan


def patch_rule(before, patch):
    if not isinstance(before, dict) or not isinstance(patch, dict) or not patch:
        raise ValueError('Règle et modification non vide sous forme d’objets JSON requises.')
    for key, value in patch.items():
        if key in PROTECTED or key.startswith('q_') or key not in before:
            raise ValueError('Champ inconnu ou identité de règle protégée : ' + str(key))
        original = before[key]
        if type(value) is not type(original):
            raise ValueError('Type de champ différent de la configuration actuelle : ' + key)
    after = {**before, **patch}
    if after == before:
        raise ValueError('Aucune différence de configuration.')
    return after


class FortiGate:
    def __init__(self, target):
        connectors.verifier_arret()
        self.cfg = connectors.Config()
        self.target = self.cfg.cibles.get(target)
        if not self.target or not self.target.active or self.target.connecteur != 'fortigate':
            raise ValueError('Cible FortiGate active requise dans la configuration administrateur.')
        self.url = self.target.url.rstrip('/')
        connectors.verifier_destination(self.cfg, self.url)
        ref = self.target.conf.get('secret', '')
        if not re.fullmatch(r'cred://[a-zA-Z0-9_-]+', ref):
            raise ValueError('Référence de credential systemd requise.')
        name = ref.removeprefix('cred://')
        run = subprocess.run(['systemd-creds', 'decrypt', '--name=' + name,
                              '/etc/credstore.encrypted/' + name, '-'], capture_output=True, timeout=15)
        if run.returncode:
            raise ValueError('Credential indisponible ; aucune valeur affichée.')
        token = run.stdout.decode().strip()
        ca = str(self.target.conf.get('ca') or self.cfg.ca or '')
        self.client = httpx.Client(verify=ssl.create_default_context(cafile=ca or None), trust_env=False,
                                   follow_redirects=False, timeout=15,
                                   headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/json'})
        self.vdom = str((self.target.conf.get('options') or {}).get('vdom') or 'root')

    def get(self, path, **params):
        connectors.verifier_arret()
        connectors.verifier_destination(self.cfg, self.url)
        response = self.client.get(self.url + path, params={'vdom': self.vdom, **params})
        if response.status_code != 200:
            raise ValueError('Lecture FortiGate refusée/échouée, HTTP ' + str(response.status_code))
        body = response.json()
        if body.get('status') == 'error':
            raise ValueError('FortiGate signale une erreur de lecture.')
        return body

    def close(self):
        self.client.close()

    def put_policy(self, rule_id, values):
        connectors.verifier_arret()
        connectors.verifier_destination(self.cfg, self.url)
        response = self.client.put(self.url + '/api/v2/cmdb/firewall/policy/' + str(rule_id),
                                   params={'vdom': self.vdom}, json=values)
        if not 200 <= response.status_code < 300:
            raise ValueError('Écriture FortiGate refusée/échouée, HTTP ' + str(response.status_code))
        body = response.json()
        if body.get('status') != 'success':
            raise ValueError('FortiGate ne confirme pas le succès de l’écriture.')


def prepare(spec, client):
    if set(spec) != {'cible', 'policyid', 'patch', 'motif'}:
        raise ValueError('Champs requis : cible, policyid, patch, motif.')
    rule_id = spec['policyid']
    if type(rule_id) is not int or not 1 <= rule_id <= 4294967294:
        raise ValueError('policyid positif requis.')
    if not isinstance(spec['motif'], str) or not 10 <= len(spec['motif']) <= 2000:
        raise ValueError('Motif de 10 à 2000 caractères requis.')
    before, revision = read_rule(client, rule_id)
    after = patch_rule(before, spec['patch'])
    diff = '\n'.join(difflib.unified_diff(json.dumps(before, indent=2, ensure_ascii=False, sort_keys=True).splitlines(),
                                         json.dumps(after, indent=2, ensure_ascii=False, sort_keys=True).splitlines(),
                                         fromfile='configuration_actuelle', tofile='configuration_proposee', lineterm=''))
    plan = {'version': 1, 'id': 'fg-' + uuid.uuid4().hex[:24], 'cree': datetime.datetime.now().astimezone().isoformat(),
            'statut': 'prepare_non_applique', 'criticite': 'critique', 'cible': spec['cible'], 'url': client.url,
            'vdom': client.vdom, 'policyid': rule_id, 'motif': spec['motif'], 'revision': revision,
            'avant': before, 'avant_sha256': fingerprint(before), 'patch': spec['patch'], 'apres': after, 'diff': diff}
    plan['empreinte'] = plan_digest(plan)
    return plan


def main(args):
    if os.geteuid() != 0:
        raise ValueError('Opération réservée à l’administrateur système.')
    os.umask(0o077)
    if args and args[0] in ('appliquer', 'restaurer'):
        if len(args) != 3 or not ID.fullmatch(args[1]) or not re.fullmatch(r'[0-9a-f]{64}', args[2]):
            raise ValueError('Identifiant et empreinte complète requis.')
        if os.environ.get('SUDO_USER') != 'si-agent':
            raise ValueError('Passer par l’action critique de si-agent pour cette opération.')
        path = ROOT / (args[1] + '.json')
        with (ROOT / (args[1] + '.lock')).open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            plan = json.loads(path.read_text())
            target_lock = (ROOT / ('cible-' + fingerprint([plan['url'], plan['vdom'], plan['policyid']]) + '.lock')).open('a')
            fcntl.flock(target_lock, fcntl.LOCK_EX)
            client = FortiGate(plan['cible'])
            def persist(value):
                temp = path.with_suffix('.tmp')
                with temp.open('w') as stream:
                    json.dump(value, stream, ensure_ascii=False, indent=2)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temp, path)
            try:
                apply_verified(plan, client, args[2], rollback=args[0] == 'restaurer', persist=persist)
                print(json.dumps({'id': plan['id'], 'statut': plan['statut'], 'empreinte': plan['empreinte']}))
            finally:
                client.close()
                target_lock.close()
        return
    if len(args) != 2 or args[0] not in ('diagnostic', 'preparer', 'apercu'):
        raise ValueError('usage: fortigate_direct.py diagnostic CIBLE | preparer BASE64_JSON | apercu fg-ID')
    if args[0] == 'apercu':
        if not ID.fullmatch(args[1]):
            raise ValueError('Identifiant de plan invalide.')
        print((ROOT / (args[1] + '.json')).read_text())
        return
    spec = json.loads(base64.b64decode(args[1], validate=True)) if args[0] == 'preparer' else None
    client = FortiGate(spec['cible'] if spec else args[1])
    try:
        if spec:
            plan = prepare(spec, client)
            ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
            with (ROOT / (plan['id'] + '.json')).open('x') as stream:
                json.dump(plan, stream, ensure_ascii=False, indent=2)
            print(json.dumps({k: plan[k] for k in ('id', 'statut', 'criticite', 'empreinte', 'diff')}, ensure_ascii=False))
        else:
            status = client.get('/api/v2/monitor/system/status')
            rules = client.get('/api/v2/cmdb/firewall/policy', format='policyid|name|status|action')
            print(json.dumps({'cible': args[1], 'version': status.get('version'),
                              'regles_lues': len(rules.get('results') or []), 'ecriture_effectuee': False}))
    finally:
        client.close()


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except Exception as exc:
        print(json.dumps({'statut': 'echec', 'detail': str(exc)[:350]}, ensure_ascii=False), file=sys.stderr)
        raise SystemExit(1)
