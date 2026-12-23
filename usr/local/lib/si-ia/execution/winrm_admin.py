#!/opt/si-ia/venv-winrm/bin/python
"""WinRM Kerberos chiffré : identité du coffre, cible autorisée et script approuvé par si-agent."""
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile

CONFIG = Path('/etc/si-ia/acces-distant/winrm-admin.yaml')
DIAGNOSTIC = '''$i=[System.Security.Principal.WindowsIdentity]::GetCurrent()
$p=[System.Security.Principal.WindowsPrincipal]::new($i)
[pscustomobject]@{Computer=$env:COMPUTERNAME;Identity=$i.Name;PowerShell=$PSVersionTable.PSVersion.ToString();Administrator=$p.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)} | ConvertTo-Json -Compress'''


def config():
    return json.loads(CONFIG.read_text())


def destination(host, conf):
    if not isinstance(host, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', host):
        raise ValueError('Nom DNS ou IP invalide.')
    try:
        ipaddress.ip_address(host)
        host = socket.gethostbyaddr(host)[0]
    except ValueError:
        pass
    host = host.lower().rstrip('.')
    if not any(host.endswith('.' + domain.lower()) for domain in conf['domaines']):
        raise ValueError('Machine hors des domaines autorisés.')
    ips = {row[4][0] for row in socket.getaddrinfo(host, int(conf['port']), type=socket.SOCK_STREAM)}
    networks = [ipaddress.ip_network(value) for value in conf['reseaux']]
    if not ips or any(not any(ipaddress.ip_address(ip) in network for network in networks) for ip in ips):
        raise ValueError('Adresse de la cible hors des réseaux autorisés.')
    return host


def validate(spec, conf):
    if not isinstance(spec, dict) or set(spec) - {'hote', 'script', 'delai_s'}:
        raise ValueError('Champs admis : hote, script, delai_s.')
    script = spec.get('script')
    delay = spec.get('delai_s', 120)
    if not isinstance(script, str) or not script.strip() or len(script) > 20000:
        raise ValueError('Script PowerShell requis, 20 000 caractères au plus.')
    if type(delay) is not int or not 10 <= delay <= 300:
        raise ValueError('Délai requis : 10 à 300 secondes.')
    return destination(spec.get('hote'), conf), script, delay


def execute(spec):
    conf = config()
    host, script, delay = validate(spec, conf)
    if conf.get('auth') != 'kerberos' or conf.get('chiffrement') != 'always':
        raise ValueError('Kerberos et chiffrement obligatoire requis.')
    for path in ['/etc/si-ia/agent/ARRET', '/var/lib/si-agent/ARRET']:
        if Path(path).exists():
            raise ValueError('Arrêt administratif actif.')
    ref = conf.get('credential', '')
    if not re.fullmatch(r'cred://si-api-[a-z0-9-]{1,40}', ref):
        raise ValueError('Référence de coffre invalide.')
    name = ref.removeprefix('cred://')
    run = subprocess.run(['systemd-creds', 'decrypt', '--name=' + name,
                          '/etc/credstore.encrypted/' + name, '-'], capture_output=True, timeout=15)
    if run.returncode:
        raise ValueError('Credential du coffre indisponible.')
    credential = json.loads(run.stdout)
    with tempfile.TemporaryDirectory(prefix='si-winrm-', dir='/run/si-ia-winrm') as temp:
        os.environ['KRB5_CONFIG'] = '/etc/si-ia/acces-distant/krb5.conf'
        os.environ['KRB5CCNAME'] = 'FILE:' + temp + '/ccache'
        try:
            run = subprocess.run(['kinit', '-l', '5m', '-F', '-P', credential['username']],
                                 input=credential['password'] + '\n', text=True, capture_output=True, timeout=20)
            credential = None
            if run.returncode:
                raise ValueError('Authentification Kerberos refusée ; aucune valeur secrète affichée.')
            from pypsrp.wsman import WSMan
            from pypsrp.powershell import RunspacePool, PowerShell
            with WSMan(host, port=int(conf['port']), ssl=False, auth='kerberos', encryption='always',
                       negotiate_service='HTTP', negotiate_delegate=False, no_proxy=True,
                       connection_timeout=8, read_timeout=delay + 10, operation_timeout=min(delay, 30)) as ws:
                with RunspacePool(ws) as pool:
                    pipeline = PowerShell(pool)
                    pipeline.add_script(script)
                    output = pipeline.invoke()
                    return {'hote': host, 'statut': 'echec' if pipeline.had_errors else 'reussi',
                            'stdout': '\n'.join(str(item) for item in output)[:50000],
                            'stderr': '\n'.join(str(item) for item in pipeline.streams.error)[:10000],
                            'chiffrement': 'Kerberos message encryption always', 'ticket': 'temporaire'}
        finally:
            subprocess.run(['kdestroy'], capture_output=True, timeout=5)


def main(args):
    if os.geteuid() != 0:
        raise ValueError('Administrateur système requis.')
    os.umask(0o077)
    if len(args) != 2 or args[0] not in ('diagnostic', 'executer', 'apercu'):
        raise ValueError('usage: winrm_admin.py diagnostic HOTE | executer BASE64_JSON | apercu BASE64_JSON')
    if args[0] == 'diagnostic':
        spec = {'hote': args[1], 'script': DIAGNOSTIC, 'delai_s': 60}
    else:
        spec = json.loads(base64.b64decode(args[1], validate=True))
        host, script, delay = validate(spec, config())
        if args[0] == 'apercu':
            print(json.dumps({'hote': host, 'script': script, 'delai_s': delay, 'execute': False}, ensure_ascii=False))
            return 0
        if os.environ.get('SUDO_USER') != 'si-agent':
            raise ValueError('Utiliser la validation critique si-agent pour exécuter un script.')
    result = execute(spec)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result['statut'] == 'reussi' else 1


if __name__ == '__main__':
    try:
        raise SystemExit(main(sys.argv[1:]))
    except Exception as exc:
        print(json.dumps({'statut': 'echec', 'type': type(exc).__name__, 'detail': str(exc)[:500]}, ensure_ascii=False), file=sys.stderr)
        raise SystemExit(1)
