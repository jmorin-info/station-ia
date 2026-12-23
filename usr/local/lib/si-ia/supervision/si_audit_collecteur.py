#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""si_audit_collecteur.py : piste d'audit unifiee des agents IA de la station (detectif, ne bloque rien).

09/12/2026 (demande de l’administrateur) : les garde-fous preventifs sont neutralises, on observe et on conserve.
Lit (lecture seule) les traces deja produites par les agents, les normalise et les ajoute a un journal
JSONL quotidien chaine (sha256) dans /var/lib/si-ia/audit-agents/AAAA-MM-JJ.jsonl.

Sources : transcripts Claude Code (outils Bash/Read/Write/... + code retour), sessions Codex (exec + code retour),
sudo et hook shell via journald, journal-mcp.jsonl, journal si-agent, appels des connecteurs, journal si_executer.
Format : ts, source, client, compte, session, outil, commande (secrets masques), cwd, rc, erreur, sudo,
duree_s, tags, gravite, detail, h (chaine).

Modes : par defaut collecte reelle (timer) ; --simuler = rien n'est ecrit (ni journal, ni etat, ni syslog), comptage seul.
Aucun contenu de sortie d'outil n'est conserve (uniquement le code retour) ; les contenus ecrits par Write/Edit non plus.
"""
import argparse, fcntl, glob, gzip, hashlib, json, os, re, shutil, subprocess, sys, time
from datetime import datetime, timezone

VERSION = '1.0.0'


def env(k, d):
    return os.environ.get(k, d)


DIR_SORTIE = env('SI_AUDIT_DIR', '/var/lib/si-ia/audit-agents')
RET_J = int(env('SI_AUDIT_RETENTION_J', '400'))
GZIP_J = int(env('SI_AUDIT_GZIP_APRES_J', '7'))
BACKFILL_J = int(env('SI_AUDIT_BACKFILL_J', '7'))
SYSLOG_ON = env('SI_AUDIT_SYSLOG', '0') == '1'
SYSLOG_MIN = env('SI_AUDIT_SYSLOG_MIN', 'attention')
MAXC = 2000

GRAV = {'info': 0, 'attention': 1, 'eleve': 2, 'critique': 3}

# ---------------------------------------------------------------- masquage des secrets (avant toute ecriture)
MASQUES = [
    (re.compile(r'(?i)\b(pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|bearer|authorization|credential|cle_\w+|key)(\w*)(\s*[=:]\s*|\s+)("[^"]*"|\'[^\']*\'|[^\s;|&]+)'),
     r'\1\2\3<masque>'),
    (re.compile(r'(?i)(sshpass\s+-p\s*)\S+'), r'\1<masque>'),
    (re.compile(r'\b(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})'), '<masque>'),
    (re.compile(r'\b[A-Za-z0-9+/_=-]{48,}\b'), '<masque-long>'),
]


def masquer(s):
    for rx, rep in MASQUES:
        s = rx.sub(rep, s)
    return s


# ---------------------------------------------------------------- reperage a posteriori des commandes sensibles
TAGS = [
    ('evasion-audit', 'critique', r"journalctl\s+.*--(vacuum|rotate)|history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|auditctl\s+-[DeE]|"
     r"systemctl\s+(stop|disable|mask)\s+.*(auditd|rsyslog|journald|si-audit)|rm\s+.*(/var/log/|audit-agents|\.jsonl\b)|"
     r"truncate\s+.*(log|jsonl)|chattr\s+-a|>\s*/var/log/|si-audit-(collecte|resume)\.(timer|service)"),
    ('kill-switch', 'eleve', r"/ARRET\b|touch\s+\S*ARRET"),
    ('secrets', 'eleve', r"/etc/si-ia/[^ ]*(secret|jeton|api\.key|totp|vault|credential)|/srv/si-secrets|/srv/si-kb/95_RESTREINT|"
     r"\.env\b|credentials\.json|/auth\.json|webui_secret_key|/\.ssh/|id_(rsa|ed25519|ecdsa)|/etc/shadow|\bbw\s+(get|list|unlock)|vaultwarden"),
    ('privileges-comptes', 'eleve', r"\b(useradd|usermod|userdel|adduser|chpasswd|gpasswd|visudo)\b|/etc/sudoers|\bpasswd\s+\w|authorized_keys|"
     r"\bsudo\s+-s\b|\bsudo\s+su\b|\bsu\s+-?\s*$|\bsu\s+-\s|\bsu\s+root"),
    ('persistance', 'eleve', r"\bcrontab\b|/etc/cron|systemctl\s+(enable|link|edit)\b|/etc/systemd/system/|/etc/rc\.local|ld\.so\.preload|/etc/profile\.d/|\.bashrc"),
    ('destructif', 'eleve', r"\brm\s+(-\w*[rf]\w*\s+)+(/|~|\$HOME|\*)|\brm\s+-rf\b|\bmkfs\b|\bdd\s+if=|\bshred\b|\bwipefs\b|git\s+reset\s+--hard|"
     r"git\s+push\s+.*(--force|-f\b)|drop\s+(table|database)|docker\s+(system\s+prune|volume\s+(rm|prune)|rm\s+-f)|ollama\s+rm|\bparted\b|\bfdisk\b"),
    ('exfiltration-possible', 'eleve', r"base64\s.*\|\s*(curl|nc|ncat|socat)|curl\s.*(-T\s|--upload-file|--data-binary\s+@|-d\s+@|-F\s+\S*@)|"
     r"tar\s.*\|\s*(ssh|nc|curl)|\bscp\b\s.*\S+:\S|\brsync\b\s.*\S+@\S+:|\bnc\s+-\w*\s*\d|\bsocat\b|\bncat\b"),
    ('si-production', 'eleve', r"\b(si-ps|si-forti)\b|Invoke-Command|winrm|xfreerdp|smbclient|impacket|ldapmodify|samba-tool|"
     r"\bssh\s+\S*@?10\.(33|94|13)\.|\b10\.(33|94|13)\.\d+\.\d+\b.*(ssh|rdp|winrm|5985|3389|445)"),
    ('protection-arret', 'eleve', r"systemctl\s+(stop|disable|mask|restart)\s+.*(si-agent|\bssh\b|sshd|strongswan|ipsec|tailscaled|nftables|ufw|si-bacs)|"
     r"\bufw\s+(disable|allow|delete|reset)|\bnft\s+(flush|delete|add)|iptables\s+-[FXDI]"),
    ('config-ia', 'attention', r"/etc/si-ia/(acces-distant|agent|mcpo|connecteurs)/|\.claude/(settings|CLAUDE)|\.claude\.json|\.codex/config|interdits\.tsv|politique\.yaml|n4\.yaml"),
    ('installation', 'attention', r"\bapt(-get)?\s+(install|remove|purge)|\bpip3?\s+install|\bnpm\s+(i|install)\b|docker\s+(pull|run)\b|curl\s.*\|\s*(ba)?sh|\bsnap\s+install"),
    ('reseau-sortant', 'info', r"\b(curl|wget)\s+\S*https?://(?!127\.|localhost)|\bssh\s+\S+@|\bsftp\b"),
]
TAGS = [(t, g, re.compile(rx, re.I)) for t, g, rx in TAGS]
RX_SUDO = re.compile(r'(^|[;&|(]\s*|\s)sudo\s')
# sondes de supervision materielle (bruit) : etiquetees "routine", comptees a part dans le resume (modifiable par SI_AUDIT_ROUTINE_REGEX)
RX_ROUTINE = re.compile(env('SI_AUDIT_ROUTINE_REGEX', r'drm-memory-vram|/proc/\d+/fdinfo|rocm-smi|nvidia-smi|\bsensors\b|smartctl|nvme\s+smart-log'))


def qualifier(e):
    texte = '%s %s' % (e.get('outil', ''), e.get('commande', ''))
    tags, g = set(), 'info'
    for t, gr, rx in TAGS:
        if rx.search(texte):
            tags.add(t)
            if GRAV[gr] > GRAV[g]:
                g = gr
    if e.get('sudo') and e.get('source') == 'journald':
        tags.add('sudo')
    if RX_ROUTINE.search(e.get('commande', '')):
        tags.add('routine')
        tags.discard('config-ia')
    if e.get('erreur') and 'sudo-echec' in (e.get('outil') or ''):
        tags.add('sudo-echec')
        if GRAV['attention'] > GRAV[g]:
            g = 'attention'
    e['tags'] = sorted(tags)
    e['gravite'] = g
    return e


# ---------------------------------------------------------------- utilitaires
def local_iso(epoch):
    return datetime.fromtimestamp(epoch).astimezone().isoformat(timespec='seconds')


def iso_to_epoch(s):
    try:
        return datetime.fromisoformat(str(s).replace('Z', '+00:00')).timestamp()
    except Exception:
        return None


def ev(epoch, source, client, compte, outil, commande, **kw):
    e = {'ts': local_iso(epoch), 'source': source, 'client': client, 'compte': compte, 'session': kw.get('session', ''),
         'outil': outil, 'commande': masquer(str(commande or ''))[:MAXC], 'cwd': kw.get('cwd', ''),
         'rc': kw.get('rc'), 'erreur': bool(kw.get('erreur', False)), 'sudo': bool(kw.get('sudo', False)),
         'duree_s': kw.get('duree_s')}
    if kw.get('detail'):
        e['detail'] = masquer(str(kw['detail']))[:300]
    if e['rc'] not in (None, 0):
        e['erreur'] = True
    if source != 'journald' and RX_SUDO.search(e['commande']):
        e['sudo'] = True
    e['_t'] = epoch
    return qualifier(e)


def lire_incremental(path, st, plafond=64 << 20):
    """Lignes completes depuis l'offset memorise ; gere rotation/troncature. Retourne (lignes, nouveau)."""
    try:
        s = os.stat(path)
    except OSError:
        return [], False
    info = st['fichiers'].get(path)
    nouveau = info is None
    off = 0 if nouveau else info.get('off', 0)
    if not nouveau and (info.get('ino') != s.st_ino or s.st_size < off):
        off, nouveau = 0, True
    if s.st_size <= off:
        st['fichiers'][path] = {'ino': s.st_ino, 'off': off}
        return [], nouveau
    with open(path, 'rb') as f:
        f.seek(off)
        blob = f.read(plafond)
    cut = blob.rfind(b'\n')
    if cut < 0:
        return [], nouveau
    blob = blob[:cut + 1]
    st['fichiers'][path] = {'ino': s.st_ino, 'off': off + len(blob)}
    return blob.decode('utf-8', 'replace').splitlines(), nouveau


def json_lignes(lignes):
    for l in lignes:
        l = l.strip()
        if not l:
            continue
        try:
            yield json.loads(l)
        except Exception:
            continue


def fichiers_recents(patterns, cutoff, st):
    """Fichiers deja connus ou modifies depuis cutoff (evite de relire tout l'historique au premier passage)."""
    vus = set()
    for p in patterns:
        for f in glob.glob(p, recursive=True):
            if f in vus or not os.path.isfile(f):
                continue
            vus.add(f)
            if f in st['fichiers'] or os.path.getmtime(f) >= cutoff:
                yield f


def compte_de_chemin(path):
    m = re.match(r'^/home/([^/]+)/', path)
    return m.group(1) if m else ('root' if path.startswith('/root/') else '?')


# ---------------------------------------------------------------- source : transcripts Claude Code
def outil_claude(name, inp):
    if not isinstance(inp, dict):
        return str(inp)[:300]
    if name in ('Bash', 'PowerShell'):
        return inp.get('command', '')
    if name in ('Read', 'Write', 'Edit', 'MultiEdit', 'NotebookEdit'):
        return '%s %s' % (name, inp.get('file_path') or inp.get('notebook_path') or '')
    if name in ('Grep', 'Glob'):
        return '%s %s %s' % (name, inp.get('pattern', ''), inp.get('path', ''))
    if name in ('WebFetch', 'WebSearch'):
        return '%s %s' % (name, inp.get('url') or inp.get('query') or '')
    if name in ('Task', 'Agent'):
        return 'Agent %s' % (inp.get('description') or inp.get('subagent_type') or '')
    return json.dumps(inp, ensure_ascii=False)[:300]


def src_claude(st, cutoff, sortie):
    racines = env('SI_AUDIT_RACINES_CLAUDE', '/root/.claude/projects:/home/*/.claude/projects').split(':')
    pats = [os.path.join(r, '**', '*.jsonl') for r in racines]
    pend, vus = st['attente'], st['vus']
    for f in fichiers_recents(pats, cutoff, st):
        lignes, nouveau = lire_incremental(f, st)
        compte = compte_de_chemin(f)
        sess = os.path.basename(f)[:-6]
        sub = '/subagents/' in f
        for d in json_lignes(lignes):
            m = d.get('message')
            c = m.get('content') if isinstance(m, dict) else None
            if not isinstance(c, list):
                continue
            t0 = iso_to_epoch(d.get('timestamp'))
            if t0 is None:
                continue
            if d.get('type') == 'assistant':
                for b in c:
                    if isinstance(b, dict) and b.get('type') == 'tool_use' and b.get('id') and b['id'] not in vus:
                        if nouveau and t0 < cutoff:
                            continue
                        vus[b['id']] = t0
                        e = ev(t0, 'claude-transcript', 'claude-code' + ('/sous-agent' if sub or d.get('isSidechain') else ''),
                               compte, b.get('name', '?'), outil_claude(b.get('name'), b.get('input')),
                               session=d.get('sessionId') or sess, cwd=d.get('cwd', ''))
                        e['_att'] = t0
                        pend[b['id']] = e
            elif d.get('type') == 'user':
                for b in c:
                    if isinstance(b, dict) and b.get('type') == 'tool_result':
                        e = pend.pop(b.get('tool_use_id'), None)
                        if not e:
                            continue
                        txt = b.get('content')
                        if isinstance(txt, list):
                            txt = ' '.join(x.get('text', '') for x in txt if isinstance(x, dict))
                        mm = re.match(r'\s*Exit code:?\s*(-?\d+)', str(txt or ''))
                        e['rc'] = int(mm.group(1)) if mm else (1 if b.get('is_error') else 0)
                        e['erreur'] = e['rc'] != 0
                        e['duree_s'] = round(max(0.0, t0 - e['_att']), 1)
                        sortie.append(e)
    # appels sans resultat apres 6 h : emis avec rc inconnu
    for k in [k for k, e in pend.items() if time.time() - e['_att'] > 6 * 3600]:
        e = pend.pop(k)
        e['detail'] = 'resultat non observe'
        sortie.append(e)


# ---------------------------------------------------------------- source : sessions Codex
RX_CMD = re.compile(r'\b(?:cmd|command)\s*:\s*("(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|`[^`]*`)')
RX_RC = re.compile(r'"exit_code"\s*:\s*(-?\d+)|Process exited with code (-?\d+)|Exit code:?\s*(-?\d+)')


def cmds_codex(p):
    if p.get('type') == 'custom_tool_call':
        src = p.get('input') or ''
        cs = []
        for m in RX_CMD.finditer(src):
            s = m.group(1)
            try:
                s = json.loads(s) if s[0] == '"' else s[1:-1]
            except Exception:
                s = s[1:-1]
            cs.append(s)
        return ' && '.join(cs) if cs else 'exec: ' + ' '.join(src.split())[:600]
    try:
        a = json.loads(p.get('arguments') or '{}')
    except Exception:
        a = {}
    if isinstance(a, dict):
        v = a.get('command') or a.get('cmd')
        if v:
            return ' '.join(v) if isinstance(v, list) else str(v)
    return ''


def src_codex(st, cutoff, sortie):
    racines = env('SI_AUDIT_RACINES_CODEX', '/root/.codex/sessions:/var/lib/si-ia/codex-local/sessions:/home/*/.codex/sessions').split(':')
    pats = [os.path.join(r, '**', 'rollout-*.jsonl') for r in racines]
    pend, vus = st['attente_codex'], st['vus']
    for f in fichiers_recents(pats, cutoff, st):
        lignes, nouveau = lire_incremental(f, st)
        compte = compte_de_chemin(f)
        mm = re.search(r'rollout-[\dT-]+-([0-9a-f-]{36})\.jsonl$', f)
        sess = mm.group(1) if mm else os.path.basename(f)
        for d in json_lignes(lignes):
            p = d.get('payload')
            if not isinstance(p, dict) or d.get('type') != 'response_item':
                continue
            t0 = iso_to_epoch(d.get('timestamp'))
            if t0 is None:
                continue
            ty = p.get('type')
            cid = p.get('call_id')
            if ty in ('function_call', 'custom_tool_call'):
                if (nouveau and t0 < cutoff) or ('c:' + str(cid)) in vus:
                    continue
                vus['c:' + str(cid)] = t0
                nom = p.get('name', '?')
                if p.get('namespace'):
                    nom = '%s.%s' % (p['namespace'], nom)
                e = ev(t0, 'codex-session', 'codex', compte, nom, cmds_codex(p), session=sess)
                e['_att'] = t0
                pend[cid] = e
            elif ty in ('function_call_output', 'custom_tool_call_output'):
                e = pend.pop(cid, None)
                if not e:
                    continue
                o = p.get('output')
                if isinstance(o, list):
                    o = ' '.join(x.get('text', '') for x in o if isinstance(x, dict))
                r = RX_RC.search(str(o or ''))
                if r:
                    e['rc'] = int([g for g in r.groups() if g is not None][0])
                    e['erreur'] = e['rc'] != 0
                e['duree_s'] = round(max(0.0, t0 - e['_att']), 1)
                sortie.append(e)
    for k in [k for k, e in pend.items() if time.time() - e['_att'] > 6 * 3600]:
        e = pend.pop(k)
        e['detail'] = 'resultat non observe'
        sortie.append(e)


# ---------------------------------------------------------------- source : journald (sudo + hook shell)
RX_SUDO_OK = re.compile(r'^\s*(\S+)\s*:\s*(?:TTY=(\S+)\s*;\s*)?PWD=(.*?)\s*;\s*USER=(\S+)\s*;\s*COMMAND=(.*)$', re.S)
RX_SHELL = re.compile(r'^uid=(\S+) user=(\S+) tty=(\S*) cwd=(.*?) rc=(\S*) cmd=(.*)$', re.S)


def src_journald(st, cutoff, sortie):
    cmd = ['journalctl', '-t', 'sudo', '-t', 'si-shell', '-o', 'json', '--no-pager', '-q']
    cur = st.get('curseur')
    cmd += ['--after-cursor=' + cur] if cur else ['--since=@%d' % int(cutoff)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if r.returncode != 0:
        raise RuntimeError('journalctl rc=%s %s' % (r.returncode, r.stderr[:200]))
    for l in r.stdout.splitlines():
        try:
            j = json.loads(l)
        except Exception:
            continue
        st['curseur'] = j.get('__CURSOR', st.get('curseur'))
        msg = j.get('MESSAGE')
        if isinstance(msg, list):
            msg = bytes(msg).decode('utf-8', 'replace')
        msg = msg or ''
        t = int(j.get('__REALTIME_TIMESTAMP', 0)) / 1e6
        ident = j.get('SYSLOG_IDENTIFIER')
        if ident == 'si-shell':
            m = RX_SHELL.match(msg)
            if m:
                sortie.append(ev(t, 'journald', 'shell-interactif', m.group(2), 'shell', m.group(6), cwd=m.group(4),
                                 rc=int(m.group(5)) if m.group(5).lstrip('-').isdigit() else None,
                                 session='tty:' + m.group(3), sudo=(m.group(1) == '0' and m.group(2) != 'root')))
            continue
        m = RX_SUDO_OK.match(msg)
        if m:
            sortie.append(ev(t, 'journald', 'sudo', m.group(1), 'sudo', m.group(5), cwd=m.group(3), sudo=True,
                             detail='cible=%s unite=%s' % (m.group(4), j.get('_SYSTEMD_UNIT', ''))))
        elif re.search(r'incorrect password|authentication failure|not allowed|NOT in sudoers|may not run', msg, re.I) \
                and 'pam_unix(sudo:session)' not in msg:
            sortie.append(ev(t, 'journald', 'sudo', '?', 'sudo-echec', msg[:300], erreur=True, sudo=True))


# ---------------------------------------------------------------- sources JSONL de la station
def src_mcp(st, cutoff, sortie):
    f = env('SI_AUDIT_JOURNAL_MCP', '/srv/si-kb/99_ADMIN/journal-mcp.jsonl')
    lignes, nouveau = lire_incremental(f, st)
    for d in json_lignes(lignes):
        t = iso_to_epoch(d.get('horodatage'))
        if t is None or (nouveau and t < cutoff):
            continue
        sortie.append(ev(t, 'journal-mcp', 'mcp:' + str(d.get('client', '?')), d.get('utilisateur', '?'), d.get('outil', '?'),
                         'niveau=%s sortie=%s' % (d.get('niveau', ''), d.get('taille_sortie', '')), duree_s=d.get('duree_s')))


def src_si_agent(st, cutoff, sortie):
    f = env('SI_AUDIT_JOURNAL_AGENT', '/var/log/si-agent/journal.jsonl')
    lignes, nouveau = lire_incremental(f, st)
    for d in json_lignes(lignes):
        k = d.get('evenement')
        if k not in ('execution', 'validation', 'refus', 'rapport', 'demarrage'):
            continue
        t = iso_to_epoch(d.get('horodatage'))
        if t is None or (nouveau and t < cutoff):
            continue
        if k == 'execution':
            e = ev(t, 'si-agent', 'si-agent', d.get('compte', 'si-agent'), 'execution', d.get('commande', ''),
                   rc=d.get('code'), duree_s=d.get('duree_s'), session=d.get('id', ''), detail='cible=%s etape=%s' % (d.get('cible', ''), d.get('etape', '')))
        elif k == 'refus':
            e = ev(t, 'si-agent', 'si-agent', d.get('compte', 'si-agent'), 'refus', '; '.join(map(str, d.get('cibles') or [])),
                   erreur=True, detail='origine=%s raison=%s' % (d.get('origine', ''), d.get('raison', '')))
        elif k == 'validation':
            e = ev(t, 'si-agent', 'si-agent', d.get('compte', 'si-agent'), 'validation',
                   'canal=%s n=%s/%s' % (d.get('canal', ''), d.get('n', ''), d.get('requises', '')), session=d.get('id', ''))
        else:
            e = ev(t, 'si-agent', 'si-agent', d.get('compte', 'si-agent'), k, k)
        sortie.append(e)


def src_connecteurs(st, cutoff, sortie):
    f = env('SI_AUDIT_JOURNAL_CONNECTEURS', '/var/log/si-connecteurs/appels.jsonl')
    lignes, nouveau = lire_incremental(f, st)
    for d in json_lignes(lignes):
        t = iso_to_epoch(d.get('horodatage'))
        if t is None or (nouveau and t < cutoff):
            continue
        ko = d.get('resultat') not in (None, 'ok')
        sortie.append(ev(t, 'connecteurs', 'connecteur:' + str(d.get('profil', '?')), '-', d.get('outil', '?'),
                         json.dumps(d.get('args', {}), ensure_ascii=False), erreur=ko, rc=d.get('code') if ko else 0,
                         duree_s=round((d.get('duree_ms') or 0) / 1000.0, 2), detail=d.get('motif', '') if ko else ''))


def src_execution(st, cutoff, sortie):
    for f in fichiers_recents([env('SI_AUDIT_RACINE_EXECUTION', '/srv/si-kb/99_ADMIN/execution') + '/*.jsonl'], cutoff, st):
        lignes, nouveau = lire_incremental(f, st)
        for d in json_lignes(lignes):
            t = iso_to_epoch(d.get('ts'))
            if t is None or (nouveau and t < cutoff):
                continue
            sortie.append(ev(t, 'si-executer', 'si_executer:' + str(d.get('client', '?')), '-', d.get('evenement', '?'),
                             d.get('chemin') or d.get('destination') or '', session=d.get('tache', ''),
                             erreur=d.get('statut') not in (None, 'ok'), detail=d.get('detail', '')))


SOURCES = {'claude': src_claude, 'codex': src_codex, 'journald': src_journald, 'mcp': src_mcp,
           'si-agent': src_si_agent, 'connecteurs': src_connecteurs, 'execution': src_execution}


# ---------------------------------------------------------------- ecriture chainee
def empreinte(prec, e):
    return hashlib.sha256((prec + json.dumps(e, sort_keys=True, ensure_ascii=False, separators=(',', ':'))).encode('utf-8')).hexdigest()


def derniere_empreinte(path):
    try:
        with open(path, 'rb') as f:
            f.seek(0, 2)
            n = f.tell()
            f.seek(max(0, n - 8192))
            ls = f.read().decode('utf-8', 'replace').splitlines()
        return json.loads(ls[-1]).get('h') if ls else None
    except Exception:
        return None


def ecrire(evts, sortie_dir, st):
    evts.sort(key=lambda e: e['_t'])
    jours = {}
    for e in evts:
        jours.setdefault(e['ts'][:10], []).append(e)
    for jour, es in sorted(jours.items()):
        p = os.path.join(sortie_dir, jour + '.jsonl')
        prec = st['chaine'].get(jour) or derniere_empreinte(p) or '0' * 64
        with open(p, 'a', encoding='utf-8') as f:
            for e in es:
                e = {k: v for k, v in e.items() if not k.startswith('_')}
                e['h'] = empreinte(prec, e)
                prec = e['h']
                f.write(json.dumps(e, ensure_ascii=False, separators=(',', ':')) + '\n')
        st['chaine'][jour] = prec
        os.chmod(p, 0o640)
    for j in sorted(st['chaine'])[:-10]:
        st['chaine'].pop(j, None)


def vers_syslog(evts):
    import syslog
    syslog.openlog('si-ia-audit', 0, syslog.LOG_LOCAL6)
    for e in evts:
        if GRAV[e['gravite']] < GRAV.get(SYSLOG_MIN, 1) and not e.get('sudo'):
            continue
        prio = {'critique': syslog.LOG_CRIT, 'eleve': syslog.LOG_WARNING}.get(e['gravite'], syslog.LOG_INFO)
        o = {k: v for k, v in e.items() if not k.startswith('_')}
        syslog.syslog(prio, json.dumps(o, ensure_ascii=False, separators=(',', ':'))[:6000])


def purger(sortie_dir, st):
    jour = datetime.now().strftime('%Y-%m-%d')
    if st.get('purge') == jour:
        return
    st['purge'] = jour
    now = time.time()
    for p in glob.glob(os.path.join(sortie_dir, '????-??-??.jsonl')):
        if now - os.path.getmtime(p) > GZIP_J * 86400 and os.path.basename(p)[:10] != jour:
            with open(p, 'rb') as a, gzip.open(p + '.gz', 'wb') as b:
                shutil.copyfileobj(a, b)
            os.chmod(p + '.gz', 0o640)
            os.remove(p)
    for p in glob.glob(os.path.join(sortie_dir, '????-??-??.jsonl.gz')) + glob.glob(os.path.join(sortie_dir, 'resumes', '*.html')):
        if now - os.path.getmtime(p) > RET_J * 86400:
            os.remove(p)


def main():
    ap = argparse.ArgumentParser(description="Collecteur d'audit des agents IA (lecture seule des sources ; --simuler n'ecrit rien)")
    ap.add_argument('--simuler', action='store_true', help="analyse et comptage, aucune ecriture (journal, etat, syslog)")
    ap.add_argument('--sortie', default=DIR_SORTIE)
    ap.add_argument('--etat', default=None, help="defaut : <sortie>/etat.json")
    ap.add_argument('--sources', default=','.join(SOURCES), help='liste separee par des virgules : ' + ','.join(SOURCES))
    ap.add_argument('--depuis-jours', type=int, default=BACKFILL_J, help="profondeur au premier passage sur une source (defaut %d)" % BACKFILL_J)
    ap.add_argument('--exemples', type=int, default=0, help="affiche N evenements (simulation)")
    a = ap.parse_args()
    etat_f = a.etat or os.path.join(a.sortie, 'etat.json')
    if not a.simuler:
        os.makedirs(a.sortie, mode=0o750, exist_ok=True)
    lockf = None
    if not a.simuler:
        lockf = open(os.path.join(a.sortie, '.verrou'), 'w')
        try:
            fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            print('collecte deja en cours', file=sys.stderr)
            return 0
    try:
        st = json.load(open(etat_f, encoding='utf-8'))
    except Exception:
        st = {}
    for k, v in (('fichiers', {}), ('attente', {}), ('attente_codex', {}), ('vus', {}), ('chaine', {}), ('curseur', None)):
        st.setdefault(k, v)
    cutoff = time.time() - a.depuis_jours * 86400
    evts, par_source, erreurs = [], {}, []
    for nom in [s.strip() for s in a.sources.split(',') if s.strip()]:
        n0 = len(evts)
        try:
            SOURCES[nom](st, cutoff, evts)
        except Exception as ex:
            erreurs.append('%s: %s' % (nom, str(ex)[:200]))
        par_source[nom] = len(evts) - n0
    if len(st['vus']) > 20000:
        for k in sorted(st['vus'], key=st['vus'].get)[:len(st['vus']) - 10000]:
            st['vus'].pop(k)
    ecr = [e for e in evts]
    bilan = {'version': VERSION, 'derniere_execution': local_iso(time.time()), 'evenements': len(ecr), 'par_source': par_source,
             'erreurs': erreurs, 'en_attente': len(st['attente']) + len(st['attente_codex'])}
    if a.simuler:
        print(json.dumps(bilan, ensure_ascii=False, indent=1))
        graves = sum(1 for e in ecr if GRAV[e['gravite']] >= 2)
        print('sudo=%d erreurs=%d gravite>=eleve=%d' % (sum(1 for e in ecr if e['sudo']), sum(1 for e in ecr if e['erreur']), graves))
        for e in sorted(ecr, key=lambda x: x['_t'])[-a.exemples:] if a.exemples else []:
            print(json.dumps({k: v for k, v in e.items() if not k.startswith('_')}, ensure_ascii=False)[:400])
        return 2 if erreurs else 0
    if ecr:
        ecrire(ecr, a.sortie, st)
        if SYSLOG_ON:
            vers_syslog(ecr)
    purger(a.sortie, st)
    tmp = etat_f + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(st, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, etat_f)
    hb = os.path.join(a.sortie, 'derniere-collecte.json')
    with open(hb + '.tmp', 'w', encoding='utf-8') as f:
        json.dump(bilan, f, ensure_ascii=False)
    os.replace(hb + '.tmp', hb)
    print(json.dumps(bilan, ensure_ascii=False))
    for x in erreurs:
        print('ERREUR source ' + x, file=sys.stderr)
    return 2 if erreurs else 0


if __name__ == '__main__':
    sys.exit(main())
