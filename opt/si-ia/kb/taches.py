#!/usr/bin/python3
"""Exécution hôte via le terminal privilégié. Seul si-agent autorise le lancement.

Ce module n'écoute sur aucun port. Les scripts sont des opérations administratives
de confiance, pas des binaires non fiables. Le conteneur fournit le budget agrégé.
"""
import base64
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
    d = json.loads((p / 'spec.json').read_text())
    etat = json.loads((p / 'etat.json').read_text())
    if etat['statut'] != 'preparee':
        raise ValueError('tâche déjà démarrée')
    lang = d['langage']
    if lang == 'argv':
        argv = d['argv']
    else:
        f = p / ('script' + {'bash': '.sh', 'python': '.py', 'powershell': '.ps1'}[lang])
        f.write_text(d['code'])
        argv = {'bash': ['/usr/bin/bash'], 'python': ['/usr/bin/python3', '-u'],
                'powershell': ['/usr/bin/pwsh', '-NoLogo', '-NoProfile', '-NonInteractive', '-File']}[lang] + [str(f)]
    env = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin',
           'HOME': '/root', 'LANG': 'C.UTF-8', 'TZ': 'Europe/Paris', **d.get('env', {})}
    # Le terminal conserve ses namespaces ; seul le processus enfant rejoint le réseau hôte.
    if d.get('mode') == 'travail':
        import pwd
        u = pwd.getpwnam('si-work')
        # Seuls les processus de travail sont bornés ; le terminal administrateur est conservé.
        if lang != 'argv':
            f = Path(d['cwd']) / ('script-' + ident + f.suffix)
            f.write_text(d['code'])
            os.chown(f, u.pw_uid, -1)
            argv[-1] = '/mnt/' + f.name
        argv = ['/usr/bin/bwrap', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
                '--tmpfs', '/tmp', '--chmod', '1777', '/tmp', '--tmpfs', '/run', '--tmpfs', '/root', '--tmpfs', '/home',
                '--tmpfs', '/etc/si-ia', '--bind', d['cwd'], '/mnt', '--chdir', '/mnt',
                '--unshare-pid', '--unshare-ipc', '--unshare-uts', '--unshare-net', '--die-with-parent',
                '--cap-drop', 'ALL', '--cap-add', 'CAP_DAC_OVERRIDE', '--cap-add', 'CAP_SETUID', '--cap-add', 'CAP_SETGID', '--cap-add', 'CAP_SETPCAP', '--',
                '/usr/bin/setpriv', '--reuid', str(u.pw_uid), '--regid', str(u.pw_gid), '--clear-groups',
                '--bounding-set=-all', '--inh-caps=-all', '--ambient-caps=-all', '--no-new-privs', '--'] + argv
        env['HOME'] = '/mnt'
        env['JAVA_TOOL_OPTIONS'] = '-Duser.home=/mnt ' + env.get('JAVA_TOOL_OPTIONS', '')
        # Ne jamais exposer LD_PRELOAD/PYTHONPATH/etc. aux outils de préparation root.
        # Les variables du modèle sont appliquées APRÈS la perte des privilèges.
        # Le dernier '--' de setpriv précède ici la commande finale.
        drop_end = argv.index('--no-new-privs') + 2
        argv[drop_end:drop_end] = ['/usr/bin/env'] + [k + '=' + v for k, v in env.items()]
        env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
    argv = ['/usr/bin/nsenter', '--target', '1', '--net', '--uts', '--ipc', '--'] + argv
    start = time.monotonic()
    proc = None
    statut = 'echec'
    code = None
    try:
        with (p / 'stdout.log').open('wb') as out, (p / 'stderr.log').open('wb') as err:
            import resource
            def limites():
                if d.get('mode') == 'travail':
                    resource.setrlimit(resource.RLIMIT_FSIZE, (4*1024**3, 4*1024**3))
                os.nice(5)
            proc = subprocess.Popen(argv, cwd=d['cwd'], env=env, stdout=out, stderr=err,
                                    start_new_session=True, preexec_fn=limites)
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
        etat['erreur'] = str(e)[:500]
    finally:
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
        owner=str(d.get('utilisateur',''))
        if re.fullmatch(r'[A-Za-z0-9-]{1,80}',owner):
            try:
                import shutil,grp
                run=subprocess.run(['/usr/bin/python3','-I',str(Path(__file__).resolve()),'espace',owner],capture_output=True,text=True,timeout=10)
                base=Path(json.loads(run.stdout)['repertoire']).resolve()
                rep=base/'executions'/ident
                rep.mkdir(parents=True,exist_ok=True)
                if base not in rep.resolve().parents:
                    raise ValueError('destination de sorties hors espace')
                for folder in (rep.parent,rep):
                    os.chown(folder,-1,grp.getgrnam('si-ia').gr_gid);os.chmod(folder,0o2770)
                etat['fichiers']=[]
                for nom in ('stdout','stderr'):
                    source=p/(nom+'.log')
                    if not source.exists():continue
                    dest=rep/(nom+'.log')
                    with source.open('rb') as inp,dest.open('xb') as out:
                        shutil.copyfileobj(inp,out)
                    os.chown(dest,-1,grp.getgrnam('si-ia').gr_gid);os.chmod(dest,0o660)
                    etat['fichiers'].append({'chemin':'production:echange/'+str(dest.relative_to(base.parent.parent)),
                        'nom':dest.name,'taille':dest.stat().st_size,'sha256':hashlib.sha256(dest.read_bytes()).hexdigest()})
            except Exception as exc:
                etat['avertissement_sorties']=str(exc)[:300]
        etat.update(statut=statut, code_retour=code, duree_s=round(time.monotonic()-start, 2),
                    fin=datetime.datetime.now().astimezone().isoformat())
        sauver(p, etat)
        audit('fin', id=ident, statut=statut, code_retour=code)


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
    elif d.get('statut') == 'preparee' and time.time() - d.get('cree_epoch', time.time()) > 60:
        d.update(statut='interrompue', erreur='Worker non démarré ; vérifier le terminal.')
        sauver(p, d)
    for k in ('stdout', 'stderr'):
        f = p / (k + '.log')
        taille=4000 if k=='stdout' else 2000
        d[k] = f.read_bytes()[-taille:].decode('utf-8', 'replace') if f.exists() else ''
        d[k+'_tronque'] = f.exists() and f.stat().st_size>taille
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
        import pwd, grp
        owner = sys.argv[2]
        if not re.fullmatch(r'[A-Za-z0-9-]{1,80}', owner):
            raise ValueError('identité invalide')
        pol = json.loads(POLITIQUE.read_text())
        if not pol.get('travail_preautorise'):
            raise ValueError('travail préautorisé désactivé')
        p = Path(pol['racine_travail']) / owner
        p.mkdir(parents=True, exist_ok=True)
        os.chown(p, pwd.getpwnam('si-work').pw_uid, grp.getgrnam('si-ia').gr_gid)
        os.chmod(p, 0o2770)
        subprocess.run(['/usr/bin/setfacl', '-m', 'u:si-work:rwx,d:u:si-work:rwx', str(p)], check=True, capture_output=True)
        return {'repertoire': str(p)}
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
