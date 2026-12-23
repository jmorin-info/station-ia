#!/usr/bin/python3
"""Exécution hôte via le terminal privilégié et le contrôle de si-agent.

Le mode administration exige l'autorisation effective du serveur. Le mode travail
isole les traitements sous une identité non root. Ce module n'écoute sur aucun
port ; les écritures de préparation et d'archivage sont distinctes des scripts.
"""
import base64
from contextlib import contextmanager
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
import uuid

ROOT = Path('/var/lib/si-ia/execution-taches')
ARRETS = [Path('/etc/si-ia/agent/ARRET'), Path('/var/lib/si-agent/ARRET')]
MAX_LOG = 8 * 1024 * 1024
POLITIQUE = Path('/etc/si-ia/execution/politique.json')


def specification(encoded):
    if len(encoded) > 110000:
        raise ValueError('spécification trop longue')
    d = json.loads(base64.b64decode(encoded, validate=True))
    if not isinstance(d, dict) or d.get('langage') not in ('bash', 'python', 'powershell', 'argv'):
        raise ValueError('langage attendu : bash, python, powershell, argv')
    if d['langage'] == 'argv':
        if not isinstance(d.get('argv'), list) or not d['argv'] or any(not isinstance(x, str) or '\x00' in x for x in d['argv']):
            raise ValueError('argv doit être une liste de chaînes non vide')
    elif not isinstance(d.get('code'), str) or not d['code'].strip():
        raise ValueError('script vide')
    if not isinstance(d.get('cwd', '/srv/si-kb/99_ADMIN/production/echange'), str):
        raise ValueError('cwd invalide')
    cwd = Path(d.get('cwd', '/srv/si-kb/99_ADMIN/production/echange')).resolve(strict=True)
    if not cwd.is_dir():
        raise ValueError('cwd doit être un répertoire existant')
    if d.get('mode', 'administration') not in ('administration', 'travail'):
        raise ValueError('mode invalide')
    if d.get('mode') == 'travail':
        pol = json.loads(POLITIQUE.read_text())
        if not pol.get('travail_preautorise'):
            raise ValueError('travail préautorisé désactivé')
        owner = str(d.get('utilisateur', ''))
        if not re.fullmatch(r'[A-Za-z0-9-]{1,80}', owner):
            raise ValueError('identité utilisateur requise')
        base = Path(pol['racine_travail']) / owner
        if cwd != base and base not in cwd.parents:
            raise ValueError('mode travail : cwd hors espace personnel autorisé')
        d['delai_s'] = min(int(d.get('delai_s', 300)), int(pol['delai_max_travail_s']))
    d['cwd'] = str(cwd)
    submitted = d.get('code', '') + ' ' + json.dumps(d.get('argv', []))
    if re.search('(?is)\\b(?:echo|printf)\\b[^;\\n]{0,100}\\b[0-9]{6}\\b[^;\\n]{0,100}(?:totp|/tmp/otp|/tmp/2fa)', submitted):
        raise ValueError('Ne jamais écrire un code TOTP dans un script ou un fichier ; utiliser uniquement le champ d’authentification.')
    env = d.get('env', {})
    if not isinstance(env, dict) or any(not re.fullmatch('[A-Za-z_][A-Za-z0-9_]*', k) or not isinstance(v, str) or '\x00' in v for k, v in env.items()):
        raise ValueError('variables environnement invalides')
    if any(re.search(r'(?i)secret|password|token|jeton|credential|private.key', k) for k in env):
        raise ValueError('secrets interdits dans les variables du modèle')
    if len(json.dumps(env)) > 8192:
        raise ValueError('environnement trop volumineux')
    d['delai_s'] = max(1, min(int(d.get('delai_s', 300)), 86400))
    return d


def dossier(ident):
    if not re.fullmatch(r'job-[0-9a-f]{24}', ident):
        raise ValueError('identifiant de tâche invalide')
    p = ROOT / ident
    if not p.is_dir():
        raise ValueError('tâche inconnue')
    return p


def sauver(p, d):
    t = p / ('etat.' + uuid.uuid4().hex + '.tmp')
    t.write_text(json.dumps(d, ensure_ascii=False))
    os.replace(t, p / 'etat.json')


def audit(event, **kw):
    # Le code et les variables ne sont jamais copiés dans ce journal.
    import syslog
    syslog.openlog('si-execution-taches')
    syslog.syslog(json.dumps({'date': datetime.datetime.now().astimezone().isoformat(), 'event': event, **kw}))


def lancer(encoded):
    if any(p.exists() for p in ARRETS):
        raise ValueError('kill switch actif')
    d = specification(encoded)
    import shutil
    if shutil.disk_usage(d['cwd']).free < 10*1024**3:
        raise ValueError('moins de 10 Gio libres : libérer de l’espace avant de lancer une tâche')
    actifs = [p for p in ROOT.glob('job-*/etat.json') if etat(p.parent.name).get('statut') in ('preparee', 'en_cours')]
    if len(actifs) >= int(json.loads(POLITIQUE.read_text()).get('concurrence_max', 4)):
        raise ValueError('quatre tâches déjà actives ; attendre ou arrêter une tâche')
    ident = 'job-' + uuid.uuid4().hex[:24]
    p = ROOT / ident
    p.mkdir(mode=0o700)
    (p / 'spec.json').write_text(json.dumps(d))
    h = hashlib.sha256(json.dumps(d, sort_keys=True).encode()).hexdigest()
    sauver(p, {'id': ident, 'statut': 'preparee', 'cree_epoch': time.time(), 'mode': d.get('mode', 'administration'), 'sha256': h, 'utilisateur': d.get('utilisateur', ''), 'cwd': d['cwd']})
    audit('preparee', id=ident, sha256=h, utilisateur=d.get('utilisateur', ''))
    return {'id': ident, 'statut': 'preparee', 'sha256': h}


def executer(ident):
    p = dossier(ident)
    etat = json.loads((p / 'etat.json').read_text())
    if etat['statut'] != 'preparee':
        raise ValueError('tâche déjà démarrée')
    # Une annulation reçue avant le worker ne doit jamais lancer le script.
    if (p / 'arret').exists() or any(a.exists() for a in ARRETS):
        etat.update(statut='arretee', code_retour=None, duree_s=0,
                    fin=datetime.datetime.now().astimezone().isoformat())
        sauver(p, etat)
        audit('fin', id=ident, statut='arretee', code_retour=None,
              raison='arret_avant_demarrage')
        return
    start = time.monotonic()
    proc = None
    statut = 'echec'
    code = None
    work_stage = None
    script_fd = None
    d = {}
    try:
        spec_data = json.loads((p / 'spec.json').read_text())
        if not isinstance(spec_data, dict):
            raise ValueError('Spécification de tâche invalide')
        d = spec_data
        lang = d['langage']
        if lang == 'argv':
            argv = d['argv']
        else:
            f = p / ('script' + {'bash': '.sh', 'python': '.py', 'powershell': '.ps1'}[lang])
            f.write_text(d['code'])
            argv = {'bash': ['/usr/bin/bash'], 'python': ['/opt/si-ia/venv/bin/python', '-u'],
                    'powershell': ['/usr/bin/pwsh', '-NoLogo', '-NoProfile', '-NonInteractive', '-File']}[lang] + [str(f)]
        env = {'PATH': '/opt/si-ia/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin',
               'HOME': '/root', 'LANG': 'C.UTF-8', 'TZ': 'Europe/Paris', **d.get('env', {})}
        # Le terminal conserve ses namespaces ; seul le processus enfant rejoint le réseau hôte.
        if d.get('mode') == 'travail':
            import pwd
            u = pwd.getpwnam('si-work')
            # /mnt always represents the same personal root, independently of cwd.
            policy = json.loads(POLITIQUE.read_text())
            work_root = (Path(policy['racine_travail']) / d['utilisateur']).resolve(strict=True)
            work_cwd = Path(d['cwd']).resolve(strict=True)
            relative_cwd = work_cwd.relative_to(work_root)
            sandbox_cwd = '/mnt' + (('/' + relative_cwd.as_posix()) if relative_cwd.parts else '')
            # Seuls les processus de travail sont bornés ; le terminal administrateur est conservé.
            script_bind = []
            if lang != 'argv':
                # Source auditée privée. Ne jamais écrire en root dans un cwd dont
                # un composant peut avoir été remplacé après la validation.
                script_fd = os.open(f, os.O_RDONLY | os.O_NOFOLLOW)
                script_source = '/tmp/source-' + ident + f.suffix
                script_dest = sandbox_cwd + '/script-' + ident + f.suffix
                script_bind = ['--perms', '0400', '--ro-bind-data', str(script_fd), script_source]
                argv[-1] = script_dest
                # Copie éditable puis exec au même chemin qu'avant, mais seulement
                # après bwrap/UID drop. O_EXCL/NOFOLLOW refusent toute collision.
                script_launcher = (
                    'import os,sys;'
                    'data=open(sys.argv[1],"rb").read();'
                    'fd=os.open(sys.argv[2],os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o660);'
                    'out=os.fdopen(fd,"wb");out.write(data);out.flush();'
                    'os.fchmod(out.fileno(),0o660);os.fsync(out.fileno());out.close();'
                    'os.execv(sys.argv[3],sys.argv[3:])')
                argv = ['/usr/bin/python3', '-I', '-S', '-c', script_launcher,
                        script_source, script_dest] + argv
            env['HOME'] = '/mnt'
            env['JAVA_TOOL_OPTIONS'] = '-Duser.home=/mnt ' + env.get('JAVA_TOOL_OPTIONS', '')
            import tempfile
            work_stage = tempfile.mkdtemp(prefix='si-work-bind-', dir='/run')
            argv = ['/usr/bin/bwrap', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
                    '--tmpfs', '/tmp', '--chmod', '1777', '/tmp'] + script_bind + ['--tmpfs', '/run', '--tmpfs', '/root', '--tmpfs', '/home',
                    '--tmpfs', '/etc/si-ia', '--bind', work_stage, '/mnt', '--chdir', sandbox_cwd,
                    '--unshare-user', '--unshare-pid', '--unshare-ipc', '--unshare-uts', '--unshare-net', '--die-with-parent',
                    '--cap-drop', 'ALL', '--'] + ['/usr/bin/env', '--'] + [k + '=' + v for k, v in env.items()] + argv
            # Ubuntu empile unpriv_bwrap qui interdit les capabilities à ses enfants.
            # Abandonner UID/GID AVANT bwrap ; celui-ci prépare son userns sans root hôte.
            argv = ['/usr/bin/setpriv', '--reuid', str(u.pw_uid), '--regid', str(u.pw_gid), '--clear-groups',
                    '--bounding-set=-all', '--inh-caps=-all', '--ambient-caps=-all', '--no-new-privs', '--'] + argv
            # Monter uniquement la racine validée dans un namespace de montage privé.
            # L'alias est vide et 0700 sur l'hôte ; les ACL des parents ne changent pas.
            # Le code root est fixe : aucun code ni environnement du modèle n'y est appliqué.
            mount_helper = ('import os,subprocess,sys;'
                            'subprocess.run(["/usr/bin/mount","--bind",sys.argv[1],sys.argv[2]],check=True);'
                            'os.execv(sys.argv[3],sys.argv[3:])')
            argv = ['/usr/bin/unshare', '--mount', '--propagation', 'private',
                    '/usr/bin/python3', '-I', '-S', '-c', mount_helper,
                    str(work_root), work_stage] + argv
            # Les variables du modèle ne sont appliquées qu’après UID drop et bwrap.
            env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
        host_namespace = ['/usr/bin/nsenter', '--target', '1', '--net', '--uts', '--ipc']
        if work_stage is not None:
            # Le worker peut provenir du terminal Docker/chroot. Joindre aussi le
            # montage et la racine de l'hôte rend l'exécutable bwrap visible sous
            # son chemin normal : son profil AppArmor s'applique avant userns.
            host_namespace += ['--mount', '--root', '--wd=/']
        argv = host_namespace + ['--'] + argv
        with (p / 'stdout.log').open('wb') as out, (p / 'stderr.log').open('wb') as err:
            import resource
            def limites():
                if d.get('mode') == 'travail':
                    resource.setrlimit(resource.RLIMIT_FSIZE, (4*1024**3, 4*1024**3))
                os.nice(5)
            proc = subprocess.Popen(argv, cwd='/' if work_stage else d['cwd'], env=env, stdout=out, stderr=err,
                                    start_new_session=True, preexec_fn=limites, pass_fds=(() if script_fd is None else (script_fd,)))
            if script_fd is not None:
                os.close(script_fd);script_fd = None
            etat.update(statut='en_cours', pid=proc.pid, worker_pid=os.getpid(), worker_ticks=Path('/proc/self/stat').read_text().split()[21], debut=datetime.datetime.now().astimezone().isoformat())
            sauver(p, etat)
            audit('demarrage', id=ident, pid=proc.pid, sha256=etat['sha256'])
            while proc.poll() is None:
                if (p / 'arret').exists() or any(a.exists() for a in ARRETS):
                    statut = 'arretee'
                    break
                if sum((p / (k + '.log')).stat().st_size for k in ('stdout', 'stderr')) > MAX_LOG:
                    statut = 'sortie_limitee'
                    break
                if time.monotonic() - start >= d['delai_s']:
                    statut = 'delai_depasse'
                    break
                time.sleep(0.2)
            if proc.poll() is not None:
                statut = 'reussie' if proc.returncode == 0 else 'echec'
    except Exception as e:
        if proc is None:
            # Aucun code ni environnement soumis n'est copié dans l'erreur.
            etat.update(erreur='Échec de préparation de la tâche (' + type(e).__name__ + ').',
                        erreur_phase='preparation', erreur_type=type(e).__name__)
        else:
            etat['erreur'] = str(e)[:500]
    finally:
        if script_fd is not None:
            os.close(script_fd)
        if proc:
            # Nettoie également les descendants restés dans le groupe après la fin du script.
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                if proc.poll() is None:
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        pass
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            code = proc.wait()
        if work_stage is not None:
            try:
                # Jamais de suppression récursive : seul le point vide de l'hôte.
                os.rmdir(work_stage)
            except OSError as exc:
                etat['avertissement_montage'] = str(exc)[:200]
        owner=str(d.get('utilisateur',''))
        if re.fullmatch(r'[A-Za-z0-9-]{1,80}',owner):
            try:
                etat['fichiers'] = copier_sorties(p, owner, ident)
            except Exception as exc:
                etat['avertissement_sorties']=str(exc)[:300]
        etat.update(statut=statut, code_retour=code, duree_s=round(time.monotonic()-start, 2),
                    fin=datetime.datetime.now().astimezone().isoformat())
        sauver(p, etat)
        details = ({'phase': 'preparation', 'erreur_type': etat['erreur_type']}
                   if etat.get('erreur_phase') == 'preparation' else {})
        audit('fin', id=ident, statut=statut, code_retour=code, **details)


def etat(ident):
    p = dossier(ident)
    d = json.loads((p / 'etat.json').read_text())
    if d.get('statut') == 'en_cours' and d.get('worker_pid'):
        try:
            vivant = Path('/proc/' + str(d['worker_pid']) + '/stat').read_text().split()[21] == d['worker_ticks']
        except OSError:
            vivant = False
        if not vivant:
            d.update(statut='interrompue', erreur='Worker disparu ; tâche non relancée automatiquement.')
            sauver(p, d)
            audit('interruption', id=ident, raison='worker_disparu')
    elif d.get('statut') == 'preparee' and time.time() - d.get('cree_epoch', time.time()) > 60:
        d.update(statut='interrompue', erreur='Worker non démarré ; vérifier le terminal.')
        sauver(p, d)
        audit('interruption', id=ident, raison='worker_non_demarre')
    for k in ('stdout', 'stderr'):
        f = p / (k + '.log')
        taille=4000 if k=='stdout' else 2000
        try:
            # Un descripteur unique et une lecture bornée, même si le log grossit.
            with f.open('rb') as log:
                longueur = os.fstat(log.fileno()).st_size
                log.seek(max(0, longueur - taille))
                d[k] = log.read(taille).decode('utf-8', 'replace')
            d[k+'_tronque'] = longueur > taille
        except FileNotFoundError:
            d[k] = ''
            d[k+'_tronque'] = False
    return d


def programmes(filtre=''):
    import shutil
    chemins = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin'
    if filtre:
        if not re.fullmatch(r'[A-Za-z0-9_.+-]{1,80}', filtre):
            raise ValueError('filtre invalide : lettres, chiffres, . _ + - ; 1..80 caractères')
        candidats = {}
        alias = {'powershell': ('pwsh',), 'analyzeheadless': ('ghidra',)}
        termes = (filtre.casefold(),) + alias.get(filtre.casefold(), ())
        for dossier in chemins.split(':'):
            try:
                for entree in os.scandir(dossier):
                    if any(t in entree.name.casefold() for t in termes) and entree.is_file(follow_symlinks=True) and os.access(entree.path, os.X_OK):
                        candidats.setdefault(entree.name, entree.path)
            except OSError:
                continue
        tries = sorted(candidats.items(), key=lambda x: x[0].casefold())
        trouve = dict(tries[:80])
        resultat = {'filtre': filtre, 'programmes': trouve, 'total': len(candidats), 'tronque': len(candidats) > len(trouve)}
        if filtre.casefold() in ('ghidra', 'analyzeheadless'):
            resultat['analyzeHeadless'] = [str(p) for p in Path('/opt/ghidra').glob('*/support/analyzeHeadless')]
        return resultat
    noms = ['bash', 'python3', 'pwsh', 'nmap', 'ncat', 'gdb', 'git', 'docker', 'java', 'ghidra', 'ssh', 'curl', 'ss', 'chromium', 'firefox', 'codex', 'claude', 'bwrap', 'node', 'gcc', 'make']
    return {'programmes': {n: shutil.which(n, path=chemins) for n in noms},
            'analyzeHeadless': [str(p) for p in Path('/opt/ghidra').glob('*/support/analyzeHeadless')],
            'aide': 'Recherche complète : programmes <sous-chaîne> (ex. php, terraform, aruba).'}


def espaces():
    import importlib.util
    spec = importlib.util.spec_from_file_location('si_execution_espaces', '/usr/local/lib/si-ia/execution/espaces.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def configurer_espace(fd):
    import pwd, grp
    os.fchown(fd, pwd.getpwnam('si-work').pw_uid, grp.getgrnam('si-ia').gr_gid)
    os.fchmod(fd, 0o2770)
    # /proc/self/fd désigne l'inode déjà ouvert, même si le nom est remplacé.
    subprocess.run(['/usr/bin/setfacl', '-m', 'u:si-work:rwx,d:u:si-work:rwx', '/proc/self/fd/'+str(fd)],
                   pass_fds=(fd,), check=True, capture_output=True, timeout=10)


def politique_espace(owner):
    if not re.fullmatch(r'[A-Za-z0-9-]{1,80}', owner):
        raise ValueError('identité invalide')
    pol = json.loads(POLITIQUE.read_text())
    if not pol.get('travail_preautorise'):
        raise ValueError('travail préautorisé désactivé')
    return Path(pol['racine_travail'])


def espace(owner):
    root = politique_espace(owner)
    module = espaces()
    with module.dossier_fd(root) as root_fd:
        with closing_fd(module.sous_dossier_fd(root_fd, owner, creer=True)) as owner_fd:
            configurer_espace(owner_fd)
    return {'repertoire': str(root / owner)}


@contextmanager
def closing_fd(fd):
    try:
        yield fd
    finally:
        os.close(fd)


def copier_sorties(p, owner, ident):
    import grp
    import shutil
    root = politique_espace(owner)
    module = espaces()
    group = grp.getgrnam('si-ia').gr_gid
    pieces = []
    with module.dossier_fd(root) as root_fd:
        with closing_fd(module.sous_dossier_fd(root_fd, owner, creer=True)) as owner_fd:
            configurer_espace(owner_fd)
            with closing_fd(module.sous_dossier_fd(owner_fd, 'executions', creer=True)) as executions_fd:
                os.fchown(executions_fd, -1, group)
                os.fchmod(executions_fd, 0o2770)
                with closing_fd(module.sous_dossier_fd(executions_fd, ident, creer=True)) as destination_fd:
                    os.fchown(destination_fd, -1, group)
                    os.fchmod(destination_fd, 0o2770)
                    for nom in ('stdout', 'stderr'):
                        source = p / (nom + '.log')
                        if not source.exists():
                            continue
                        filename = nom + '.log'
                        fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                                     0o660, dir_fd=destination_fd)
                        with os.fdopen(fd, 'wb') as output:
                            os.fchown(output.fileno(), -1, group)
                            os.fchmod(output.fileno(), 0o660)
                            with source.open('rb') as input_file:
                                shutil.copyfileobj(input_file, output)
                            output.flush()
                            os.fsync(output.fileno())
                            actual = os.fstat(output.fileno())
                            named = os.stat(filename, dir_fd=destination_fd, follow_symlinks=False)
                            if (actual.st_dev, actual.st_ino) != (named.st_dev, named.st_ino):
                                raise ValueError('Nom de sortie remplacé pendant la copie')
                        with source.open('rb') as input_file:
                            digest = hashlib.file_digest(input_file, 'sha256').hexdigest()
                        dest = root / owner / 'executions' / ident / filename
                        with module.dossier_fd(dest.parent) as current_fd:
                            current = os.fstat(current_fd)
                            opened = os.fstat(destination_fd)
                            if (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
                                raise ValueError('Répertoire de sortie remplacé pendant la copie')
                        pieces.append({'chemin':'production:echange/'+str(dest.relative_to(root.parent)),
                                       'nom':filename, 'taille':actual.st_size, 'sha256':digest})
    return pieces


def main():
    os.umask(0o077)
    action = sys.argv[1]
    if action == 'importer-documentation':
        src = Path(sys.argv[2]).resolve(strict=True)
        base = Path('/srv/si-kb/99_ADMIN/production/echange').resolve()
        if base not in src.parents or not src.is_file() or src.suffix.lower() not in ('.md', '.txt') or src.stat().st_size > 4*1024*1024:
            raise ValueError('document MD/TXT de production:echange requis, 4 Mio au plus')
        run = subprocess.run(['/usr/local/bin/si-import', 'doc', str(src), '--categorie', 'constructeurs',
                              '--diffusion', 'local', '--titre', src.stem], capture_output=True, text=True, timeout=120)
        if run.returncode:
            raise ValueError((run.stdout + run.stderr)[-2000:])
        idx = subprocess.run(['/usr/bin/systemctl', 'start', '--no-block', 'si-ingest.service'], capture_output=True, text=True, timeout=15)
        audit('documentation-importee', source=str(src), sha256=hashlib.sha256(src.read_bytes()).hexdigest())
        return {'import': run.stdout, 'indexation': 'demandee' if idx.returncode == 0 else 'a_verifier',
                'verification': 'Rechercher ensuite le document avec kb_search ; indexation asynchrone.'}
    if action == 'espace':
        return espace(sys.argv[2])
    if action == 'valider':
        return specification(sys.argv[2])
    if action == 'preparer':
        import fcntl
        with (ROOT / 'verrou').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            return lancer(sys.argv[2])
    if action == 'worker':
        executer(sys.argv[2])
        return {'ok': True}
    if action == 'etat':
        return etat(sys.argv[2])
    if action == 'arreter':
        p = dossier(sys.argv[2])
        (p / 'arret').touch()
        audit('arret_demande', id=sys.argv[2])
        return {'id': sys.argv[2], 'arret_demande': True}
    if action == 'programmes':
        if len(sys.argv) > 3:
            raise ValueError('usage: programmes [filtre]')
        return programmes(sys.argv[2] if len(sys.argv) == 3 else '')
    raise ValueError('action inconnue')


if __name__ == '__main__':
    try:
        print(json.dumps(main(), ensure_ascii=False))
    except Exception as e:
        print(json.dumps({'erreur': str(e)}))
        sys.exit(1)
