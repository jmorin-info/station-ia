#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""si_audit_resume.py : resume quotidien de l'activite des agents IA de la station (lecture a posteriori, aucun blocage).

09/12/2026 (demande de l’administrateur). Lit le journal chaine /var/lib/si-ia/audit-agents/AAAA-MM-JJ.jsonl[.gz] produit par
si_audit_collecteur.py, verifie la chaine, calcule : volumes, actions sudo, commandes sensibles reperees, erreurs,
activite si-agent, etat des controles compensatoires. Envoie un mail a informatique@entreprise.example via le relais
relais-smtp (port 25, sans TLS, sans authentification : AUCUN secret n'est utilise ni ecrit).

Objet normalise comme les rapports EXEMPLE : [ENT][NIVEAU][IA-LOCALE] Titre.
--sans-mail : n'envoie rien, affiche le texte et ecrit l'archive HTML (--html-seulement pour ne pas ecrire non plus).
"""
import argparse, collections, glob, gzip, hashlib, html, json, os, re, smtplib, subprocess, sys, time
from datetime import datetime, timedelta
from email.header import Header
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formatdate

DIR = os.environ.get('SI_AUDIT_DIR', '/var/lib/si-ia/audit-agents')
SMTP = os.environ.get('SI_AUDIT_SMTP', 'smtp.entreprise.example')
PORT = int(os.environ.get('SI_AUDIT_SMTP_PORT', '25'))
FROM = os.environ.get('SI_AUDIT_MAIL_FROM', 'no-reply@entreprise.example')
TO = [x.strip() for x in os.environ.get('SI_AUDIT_MAIL_TO', 'informatique@entreprise.example').split(',') if x.strip()]
GRAV = {'info': 0, 'attention': 1, 'eleve': 2, 'critique': 3}


def empreinte(prec, e):
    return hashlib.sha256((prec + json.dumps(e, sort_keys=True, ensure_ascii=False, separators=(',', ':'))).encode('utf-8')).hexdigest()


def charger(jour):
    """(evenements, chaine_ok, derniere_empreinte, nb_lignes_invalides)"""
    p = os.path.join(DIR, jour + '.jsonl')
    ouvrir = open
    if not os.path.exists(p) and os.path.exists(p + '.gz'):
        p, ouvrir = p + '.gz', gzip.open
    if not os.path.exists(p):
        return [], None, None, 0
    evts, prec, ok, bad = [], '0' * 64, True, 0
    with ouvrir(p, 'rt', encoding='utf-8') as f:
        for l in f:
            try:
                e = json.loads(l)
            except Exception:
                bad += 1
                continue
            h = e.pop('h', None)
            if h != empreinte(prec, e):
                ok = False
            prec = h or prec
            e['h'] = h
            evts.append(e)
    return evts, ok, prec, bad


def sh(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout.strip()
    except Exception:
        return ''


def posture():
    """Etat des controles compensatoires (preventifs neutralises, detectifs en place)."""
    p = {}
    p['ARRET (kill switch si-agent)'] = 'PRESENT (si-agent bloque en ecriture)' if any(os.path.exists(x) for x in ('/etc/si-ia/agent/ARRET', '/var/lib/si-agent/ARRET')) else 'absent (normal)'
    try:
        l = open('/etc/si-ia/acces-distant/interdits.tsv', encoding='utf-8').read().splitlines()
        p['interdits.tsv'] = '%d regles actives, %d neutralisees (#OUVERT)' % (
            sum(1 for x in l if x.strip() and not x.startswith('#')), sum(1 for x in l if x.startswith('#OUVERT')))
    except Exception:
        p['interdits.tsv'] = 'illisible'
    sud = []
    for f in sorted(glob.glob('/etc/sudoers.d/*')):
        try:
            if re.search(r'^[^#]*NOPASSWD\s*:\s*ALL', open(f, encoding='utf-8', errors='replace').read(), re.M):
                sud.append(os.path.basename(f))
        except Exception:
            pass
    p['sudoers NOPASSWD ALL'] = ', '.join(sud) if sud else 'aucun'
    try:
        s = json.load(open('/home/utilisateur/.claude/settings.json', encoding='utf-8')).get('permissions', {})
        p['Claude Code (utilisateur)'] = 'mode=%s, deny=%d' % (s.get('defaultMode', '?'), len(s.get('deny', [])))
    except Exception:
        p['Claude Code (utilisateur)'] = 'illisible'
    for t in ('si-audit-collecte.timer', 'si-audit-resume.timer', 'si-agent.service', 'rsyslog.service'):
        p['unite ' + t] = sh(['systemctl', 'is-active', t]) or '?'
    return p


def norm_cmd(c):
    c = re.sub(r'\s+', ' ', c).strip()
    c = re.sub(r'\b\d{4,}\b', 'N', c)
    return c[:140]


def calculer(jour):
    evts, ok, tete, bad = charger(jour)
    r = {'jour': jour, 'n': len(evts), 'chaine': ok, 'tete': tete, 'invalides': bad}
    r['par_client'] = collections.Counter(e['client'].split('/')[0].split(':')[0] for e in evts)
    r['par_compte'] = collections.Counter(e['compte'] for e in evts)
    r['par_outil'] = collections.Counter(e['outil'] for e in evts).most_common(10)
    su_all = [e for e in evts if e['source'] == 'journald' and e['sudo'] and e['outil'] == 'sudo']
    su = [e for e in su_all if 'routine' not in e.get('tags', [])]
    r['sudo_n'] = len(su)
    r['sudo_routine'] = len(su_all) - len(su)
    r['sudo_top'] = collections.Counter(norm_cmd(e['commande']) for e in su).most_common(10)
    r['sudo_echecs'] = [e for e in evts if e['outil'] == 'sudo-echec']
    r['sudo_cmd_transcripts'] = sum(1 for e in evts if e['sudo'] and e['source'] != 'journald')
    r['hook_shell'] = sum(1 for e in evts if e['client'] == 'shell-interactif')
    sens = collections.defaultdict(list)
    for e in evts:
        if 'routine' in e.get('tags', []):
            continue
        for t in e.get('tags', []):
            if t not in ('sudo', 'reseau-sortant') or GRAV[e['gravite']] >= 1:
                if t != 'sudo':
                    sens[t].append(e)
    r['sensibles'] = sens
    r['n_eleve'] = sum(1 for e in evts if GRAV.get(e['gravite'], 0) >= 2)
    r['n_critique'] = sum(1 for e in evts if e['gravite'] == 'critique')
    err = [e for e in evts if e['erreur'] and e['outil'] != 'sudo-echec']
    r['erreurs_n'] = len(err)
    r['erreurs_client'] = collections.Counter(e['client'].split('/')[0].split(':')[0] for e in err)
    r['erreurs_ex'] = collections.Counter((e['client'].split('/')[0], norm_cmd(e['commande'] or e['outil'])) for e in err).most_common(8)
    ag = [e for e in evts if e['source'] == 'si-agent']
    r['agent'] = collections.Counter(e['outil'] for e in ag)
    r['evts'] = evts
    try:
        b = json.load(open(os.path.join(DIR, 'derniere-collecte.json'), encoding='utf-8'))
        r['collecte'] = b
        r['collecte_age_min'] = round((time.time() - datetime.fromisoformat(b['derniere_execution']).timestamp()) / 60)
    except Exception:
        r['collecte'], r['collecte_age_min'] = None, None
    return r


def niveau(r, post):
    raisons = []
    n = 'INFO'
    if r['chaine'] is False or r['invalides']:
        n = 'CRITIQUE'; raisons.append('chaine du journal d audit rompue ou lignes illisibles')
    if r['n_critique']:
        n = 'CRITIQUE'; raisons.append('%d action(s) de gravite critique (atteinte a la tracabilite)' % r['n_critique'])
    if r['collecte'] is None or (r['collecte_age_min'] is not None and r['collecte_age_min'] > 120):
        n = 'CRITIQUE'; raisons.append('collecteur silencieux depuis plus de 2 h ou jamais execute')
    if r['collecte'] and r['collecte'].get('erreurs'):
        if n == 'INFO':
            n = 'ATTENTION'
        raisons.append('erreurs de collecte : ' + '; '.join(r['collecte']['erreurs'])[:200])
    if n == 'INFO' and (r['n_eleve'] or r['sudo_echecs']):
        n = 'ATTENTION'; raisons.append('%d action(s) de gravite elevee / %d echec(s) sudo' % (r['n_eleve'], len(r['sudo_echecs'])))
    if n == 'INFO' and r['n'] == 0:
        n = 'ATTENTION'; raisons.append('aucun evenement ce jour (ou collecte absente)')
    if post.get('unite si-audit-collecte.timer') not in ('active',) and n != 'CRITIQUE':
        n = 'CRITIQUE'; raisons.append('timer de collecte inactif')
    return n, raisons


def exemples(es, n):
    out = []
    for e in sorted(es, key=lambda x: x['ts'])[:n]:
        out.append('%s  [%s/%s] %s  rc=%s  %s' % (e['ts'][11:19], e['client'], e['compte'], e['outil'], e['rc'], e['commande'][:160].replace('\n', ' ')))
    return out


def construire(r, post, niv, raisons):
    T = []  # (titre, lignes)
    T.append(('Synthese', [
        'Journee : %s ; niveau %s' % (r['jour'], niv),
        'Actions tracees : %d ; sudo (journald) : %d ; erreurs : %d ; gravite elevee ou critique : %d' % (r['n'], r['sudo_n'], r['erreurs_n'], r['n_eleve']),
        'Journal chaine : %s ; empreinte de tete : %s' % ({True: 'INTEGRE', False: 'ROMPU', None: 'absent'}[r['chaine']], (r['tete'] or '-')[:32]),
        'Collecteur : derniere execution il y a %s min' % r['collecte_age_min'] if r['collecte_age_min'] is not None else 'Collecteur : aucune execution observee',
    ] + ['A noter : ' + x for x in raisons]))
    T.append(('Par client / compte', ['%s : %d' % kv for kv in r['par_client'].most_common()] + ['compte %s : %d' % kv for kv in r['par_compte'].most_common()]))
    T.append(('Outils les plus utilises', ['%s : %d' % kv for kv in r['par_outil']]))
    l = ['Appels sudo journalises : %d hors routine (+ %d sondes materielles de routine) ; %d echec(s) ; commandes contenant sudo dans les transcripts : %d' % (r['sudo_n'], r['sudo_routine'], len(r['sudo_echecs']), r['sudo_cmd_transcripts'])]
    l += ['%4d x  %s' % (n, c) for c, n in r['sudo_top']]
    l += ['ECHEC sudo : ' + x for x in exemples(r['sudo_echecs'], 5)]
    T.append(('Actions sudo', l))
    l = []
    for t, es in sorted(r['sensibles'].items(), key=lambda kv: -max(GRAV[e['gravite']] for e in kv[1])):
        g = max(es, key=lambda e: GRAV[e['gravite']])['gravite']
        l.append('%s [%s] : %d occurrence(s)' % (t, g, len(es)))
        l += ['      ' + x for x in exemples(es, 5 if g in ('eleve', 'critique') else 2)]
    T.append(('Commandes sensibles reperees (lecture a posteriori, aucun blocage)', l or ['aucune']))
    l = ['Erreurs : %d (%s)' % (r['erreurs_n'], ', '.join('%s %d' % kv for kv in r['erreurs_client'].most_common()) or '-')]
    l += ['%s : %s' % (c, k) for (c, k), n in r['erreurs_ex']]
    T.append(('Erreurs', l))
    T.append(('Activite si-agent', ['%s : %d' % kv for kv in r['agent'].most_common()] or ['aucune (hors lecture)']))
    T.append(('Controles compensatoires (etat constate)', ['%s : %s' % kv for kv in post.items()] +
              ['hook shell : %d commande(s) interactives tracees' % r['hook_shell']]))
    T.append(('Limites', ['Piste detective : un agent root peut en theorie alterer les fichiers ; la chaine et l empreinte de tete ci-dessus permettent de le detecter, '
                          'et la copie Graylog (si activee) est la reference hors machine.',
                          'Le terminal hote root d Open WebUI ne journalise pas les commandes sans hook shell / auditd.']))
    return T


def rendre(T, niv, r):
    couleur = {'INFO': '#2e7d32', 'ATTENTION': '#ef6c00', 'CRITIQUE': '#c62828'}[niv]
    h = ['<html><body style="font-family:Segoe UI,Arial,sans-serif;font-size:13px;color:#222">',
         '<h2 style="margin:0">Supervision des agents IA - station &laquo; utilisateur &raquo;</h2>',
         '<p style="margin:2px 0 12px"><span style="background:%s;color:#fff;padding:2px 8px;border-radius:3px">%s</span> &nbsp; journee du %s</p>' % (couleur, niv, r['jour'])]
    t = ['Supervision des agents IA - station utilisateur - %s - %s' % (r['jour'], niv), '']
    for titre, lignes in T:
        h.append('<h3 style="border-bottom:1px solid #ccc;margin:14px 0 4px">%s</h3><pre style="margin:0;white-space:pre-wrap">%s</pre>' % (
            html.escape(titre), html.escape('\n'.join(lignes))))
        t += ['== ' + titre] + lignes + ['']
    h.append('<p style="color:#888;font-size:11px">Genere par si_audit_resume.py (detectif, lecture seule). Retour express : voir aide-memoire refermer.</p></body></html>')
    return '\n'.join(t), '\n'.join(h)


def envoyer(sujet, texte, htm):
    m = MIMEMultipart('alternative')
    m['Subject'] = str(Header(sujet, 'utf-8'))
    m['From'] = FROM
    m['To'] = ', '.join(TO)
    m['Date'] = formatdate(localtime=True)
    m['X-ENT-Source'] = 'station-ia-supervision'
    m.attach(MIMEText(texte, 'plain', 'utf-8'))
    m.attach(MIMEText(htm, 'html', 'utf-8'))
    with smtplib.SMTP(SMTP, PORT, timeout=25) as s:
        s.send_message(m)


def main():
    ap = argparse.ArgumentParser(description='Resume quotidien des agents IA (envoi par defaut ; --sans-mail pour tester)')
    ap.add_argument('--date', default=(datetime.now() - timedelta(days=1)).strftime('%Y-%m-%d'), help='AAAA-MM-JJ (defaut : hier)')
    ap.add_argument('--sans-mail', action='store_true', help="n'envoie rien : affiche le texte et ecrit l'archive HTML")
    ap.add_argument('--html-seulement', action='store_true', help="avec --sans-mail : n'ecrit meme pas l'archive")
    a = ap.parse_args()
    r = calculer(a.date)
    post = posture()
    niv, raisons = niveau(r, post)
    T = construire(r, post, niv, raisons)
    texte, htm = rendre(T, niv, r)
    sujet = '[ENT][%s][IA-LOCALE] Supervision des agents IA - %s - %d actions, %d sudo' % (niv, a.date, r['n'], r['sudo_n'])
    if not (a.sans_mail and a.html_seulement):
        os.makedirs(os.path.join(DIR, 'resumes'), exist_ok=True)
        with open(os.path.join(DIR, 'resumes', 'Supervision-IA_%s.html' % a.date.replace('-', '')), 'w', encoding='utf-8') as f:
            f.write(htm)
    if a.sans_mail:
        print('Objet : ' + sujet + '\n')
        print(texte)
        return 0
    try:
        envoyer(sujet, texte, htm)
        subprocess.run(['logger', '-t', 'si-ia-audit-resume', 'resume %s envoye niveau=%s n=%d' % (a.date, niv, r['n'])])
    except Exception as ex:
        subprocess.run(['logger', '-t', 'si-ia-audit-resume', '-p', 'user.err', 'envoi du resume %s impossible : %s' % (a.date, ex)])
        print('ERREUR envoi : %s (archive HTML conservee)' % ex, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
