#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""si_superviseur_alertes.py : surveillance PROACTIVE du projet si-ia (station IA EXEMPLE).

10/12/2026 (demande de l’administrateur -- chantier superviseur, lot C).  a installer apres go (voir lot D).

Ce que fait ce script
---------------------
Il LIT l'etat produit par le collecteur du superviseur (lot A) :
  /var/lib/si-ia/superviseur/etat.json  (contrat commun : gpu, agents, services, mcpo, disque, resume, alertes)
et, en complement, journald en LECTURE SEULE (`journalctl -u <unite> --since -Nmin -o json`) pour reperer les
erreurs recentes. Il applique des REGLES de surveillance proactive (seuils dans /etc/si-ia/superviseur-alertes.conf)
et notifie par courriel, avec un etat d'alerte anti-spam.

LECTURE SEULE cote SI : aucune action corrective, aucun redemarrage, aucun kill. Les seules ecritures sont dans
/var/lib/si-ia/superviseur/ (etat d'alerte + liste des alertes actives, destines a la page et au collecteur).

AUCUN SECRET : les courriels et les sorties ne contiennent que des identifiants d'agents/unites, des etats, des
pourcentages, des durees et des comptes. Jamais de ligne de commande, jamais de champ libre « tache »/« detail »
d'agent (qui pourrait contenir un fragment sensible), jamais de contenu de fichier.

Regles couvertes (chacune activable/desactivable, seuils configurables)
  - collecteur muet       : etat.json absent, illisible, ou horodatage perime (> COLLECTEUR_PERIME_S). CRITIQUE immediat.
                            (« surveillant du surveillant » : si le collecteur se tait, on le dit.)
  - agent bloque          : agent en « attente » depuis > AGENT_ATTENTE_MAX_MIN (ex. Codex « attente » > 10 min),
                            ou en « actif » depuis > AGENT_ACTIF_MAX_MIN (tache qui n'avance plus).
  - agents en erreur      : agents en etat « erreur » ; alerte si le nombre >= AGENTS_ERREUR_SEUIL.
  - timer en echec        : agent de type « timer » en etat « echec » (minuteur si-* qui a rate son passage).
  - service attendu down  : un service de SERVICES_ATTENDUS est inactif (etat.services) ou absent de l'etat.
  - serveur mcpo KO       : etat.mcpo.ko non vide (un ou plusieurs serveurs d'outils ne repondent plus), ou mcpo total=0.
  - GPU anormale          : VRAM saturee en continu (>= seuil, confirme sur plusieurs passages), ou « spin »
                            (GPU occupee alors qu'aucun agent n'est actif et qu'aucun modele n'est charge).
  - disque bas            : racine_pct / modeles_pct au-dela des seuils.
  - erreurs journald      : un pic d'entrees de priorite <= JOURNALD_PRIO sur une unite surveillee en N minutes.

Anti-spam (etats d'alerte)
  - Etat persiste dans /var/lib/si-ia/superviseur/alertes-etat.json.
  - On ne notifie qu'aux TRANSITIONS : NOUVELLE alerte, AGGRAVATION, RETABLIE ; plus un RE-RAPPEL configurable
    (RAPPEL_H) si un probleme dure. Confirmation sur CONFIRMATIONS passages consecutifs (anti-battement ;
    les cas critiques immediats l'ignorent). Plafond MAX_MAILS_HEURE courriels/heure (anti-boucle).

Canal = courriel, en REUTILISANT le chemin d'envoi de si-audit-resume.service (relais relais-smtp, port 25,
sans TLS, sans authentification -> aucun secret). >>> L'envoi est abstrait derriere envoyer_mail() : voir la note
dans cette fonction et dans le Rapport (le mecanisme exact de si-audit-resume est a confirmer sur la station). <<<
Option --journald : ecrit aussi un evenement structure (syslog local6, ident si-superviseur-alerte) -> Graylog.

Modes (SIMULATION PAR DEFAUT)
  (aucun flag) ou --simuler : controles + decision, AFFICHE ce qui serait envoye ; n'ecrit RIEN (ni etat, ni mail,
                              ni journald). C'est le mode sur.
  --envoyer                 : passage reel : met a jour l'etat d'alerte + alertes-actives.json, envoie le courriel,
                              et (si --journald) ecrit l'evenement structure.
  --sans-mail               : passage reel SANS courriel (met a jour l'etat et alertes-actives.json ; utile tant que
                              le relais mail n'est pas valide -- les transitions seront tracees mais pas mailees).
  --journald                : active la trace structuree syslog (avec --envoyer ou --sans-mail).
  --etat-json FICHIER       : autre chemin pour l'etat du collecteur (defaut /var/lib/si-ia/superviseur/etat.json).
  --config FICHIER          : autre fichier de configuration (defaut /etc/si-ia/superviseur-alertes.conf).

Compatible python3 stdlib seule, lance `python3 -I`. Jamais bloquant : chaque regle est isolee, timeouts courts.
"""
import argparse
import fcntl
import json
import os
import re
import smtplib
import socket
import subprocess
import sys
import time
from datetime import datetime
from email.header import Header
from email.mime.text import MIMEText
from email.utils import formatdate

CONF_DEFAUT = '/etc/si-ia/superviseur-alertes.conf'
HOTE = socket.gethostname()

# --- configuration (fichier KEY=VALEUR ; l'environnement SI_SUPERVISEUR_<CLE> prime ; JAMAIS de secret ici) -----------
DEFAUTS = {
    'ETAT_JSON': '/var/lib/si-ia/superviseur/etat.json',
    'DOSSIER_ETAT': '/var/lib/si-ia/superviseur',
    'FICHIER_ETAT_ALERTES': 'alertes-etat.json',       # etat d'alerte (anti-spam), interne
    'FICHIER_ALERTES_ACTIVES': 'alertes-actives.json',  # liste publiable, relue par la page / le collecteur
    # courriel (relais interne : port 25, sans TLS, sans authentification)
    'MAIL_ACTIF': 'oui',
    'SMTP_HOTE': 'smtp.entreprise.example', 'SMTP_PORT': '25',
    'MAIL_A': 'informatique@entreprise.example',
    'MAIL_DE': 'si-superviseur@entreprise.example',
    'MAX_MAILS_HEURE': '6',        # anti-boucle : au-dela, le courriel est supprime (trace dans le journal / syslog)
    'RAPPEL_H': '24',              # re-amorcage : re-rappel si le probleme dure (0 = jamais)
    'CONFIRMATIONS': '2',          # passages consecutifs en defaut avant alerte ; les cas critiques immediats l'ignorent
    # collecteur
    'COLLECTEUR_PERIME_S': '120',  # etat.json considere « muet » au-dela de ce delai (contrat : collecte toutes les 30 s)
    # bascules de familles de regles
    'CHECK_COLLECTEUR': 'oui', 'CHECK_AGENTS': 'oui', 'CHECK_TIMERS': 'oui', 'CHECK_SERVICES': 'oui',
    'CHECK_MCPO': 'oui', 'CHECK_GPU': 'oui', 'CHECK_DISQUE': 'oui', 'CHECK_JOURNALD': 'oui',
    # agents
    'AGENT_ATTENTE_MAX_MIN': '10',    # agent en « attente » depuis plus longtemps = bloque (ex. Codex)
    'AGENT_ACTIF_MAX_MIN': '60',      # agent en « actif » depuis plus longtemps = tache qui n'avance plus
    'AGENTS_ERREUR_SEUIL': '1',       # nombre d'agents en etat « erreur » qui declenche une alerte
    'AGENT_ATTENTE_CRITIQUE_MIN': '0',  # 0 = jamais critique sur l'attente ; sinon seuil (min) de passage en CRITIQUE
    # services attendus actifs (lus depuis etat.services ; un service absent de l'etat est aussi signale)
    'SERVICES_ATTENDUS': 'si-mcpo ollama',
    # mcpo
    'MCPO_KO_CRITIQUE': 'non',        # oui = un serveur mcpo KO est CRITIQUE ; non = ATTENTION (mcpo racine injoignable reste CRITIQUE)
    # gpu
    'GPU_VRAM_ATTENTION_PCT': '97', 'GPU_VRAM_CRITIQUE_PCT': '99',
    'GPU_SPIN_PCT': '85',             # GPU occupee a ce point SANS agent actif ni modele charge = « spin » suspect
    # disque
    'DISQUE_ATTENTION_PCT': '85', 'DISQUE_CRITIQUE_PCT': '95',
    # journald (lecture seule) : pic d'erreurs recentes sur des unites surveillees
    'UNITES_JOURNALD': 'si-mcpo si-superviseur-collecte ollama',
    'JOURNALD_FENETRE_MIN': '5', 'JOURNALD_PRIO': '3', 'JOURNALD_SEUIL': '10',
    # syslog
    'SYSLOG_FACILITY': 'local6',
}
ENTIERS = ('SMTP_PORT', 'MAX_MAILS_HEURE', 'RAPPEL_H', 'CONFIRMATIONS', 'COLLECTEUR_PERIME_S',
           'AGENT_ATTENTE_MAX_MIN', 'AGENT_ACTIF_MAX_MIN', 'AGENTS_ERREUR_SEUIL', 'AGENT_ATTENTE_CRITIQUE_MIN',
           'GPU_VRAM_ATTENTION_PCT', 'GPU_VRAM_CRITIQUE_PCT', 'GPU_SPIN_PCT',
           'DISQUE_ATTENTION_PCT', 'DISQUE_CRITIQUE_PCT',
           'JOURNALD_FENETRE_MIN', 'JOURNALD_PRIO', 'JOURNALD_SEUIL')

NIV = {'ATTENTION': 1, 'CRITIQUE': 2}


# --- configuration ----------------------------------------------------------------------------------------------------
def vrai(v):
    return str(v).strip().lower() in ('oui', 'o', '1', 'true', 'yes')


def charger_conf(chemin):
    c = dict(DEFAUTS)
    if chemin and os.path.isfile(chemin):
        try:
            with open(chemin, encoding='utf-8') as f:
                for ligne in f:
                    ligne = ligne.strip()
                    if not ligne or ligne.startswith('#') or '=' not in ligne:
                        continue
                    k, v = ligne.split('=', 1)
                    k = k.strip()
                    if k in c:
                        c[k] = v.strip().strip('"').strip("'")
        except Exception as e:  # noqa
            print('conf illisible (%s) : valeurs par defaut' % e, file=sys.stderr)
    for k in list(c):
        env = os.environ.get('SI_SUPERVISEUR_' + k)
        if env is not None:
            c[k] = env
    for k in ENTIERS:
        try:
            c[k] = int(c[k])
        except (ValueError, TypeError):
            c[k] = int(DEFAUTS[k])
    return c


# --- utilitaires ------------------------------------------------------------------------------------------------------
def duree(s):
    s = int(max(0, s))
    if s < 3600:
        return '%d min' % (s // 60)
    if s < 86400:
        return '%d h %02d' % (s // 3600, (s % 3600) // 60)
    return '%d j %d h' % (s // 86400, (s % 86400) // 3600)


def age_horodatage(ts, maintenant):
    """Age en secondes d'un horodatage ISO 8601 ; None si illisible."""
    if not ts:
        return None
    try:
        return maintenant - datetime.fromisoformat(ts).timestamp()
    except Exception:
        try:  # repli : horodatage epoch
            return maintenant - float(ts)
        except Exception:
            return None


class Res:
    """Constats du passage : cle -> dict(niveau, titre, detail, objet, immediat, depuis_s)."""
    def __init__(self):
        self.d = {}

    def ajoute(self, cle, niveau, titre, detail, objet='', immediat=False, depuis_s=None):
        self.d[cle] = {'niveau': niveau, 'titre': titre, 'detail': detail,
                       'objet': objet, 'immediat': immediat, 'depuis_s': depuis_s}


# --- lecture de l'etat du collecteur ---------------------------------------------------------------------------------
def charger_etat_collecteur(chemin):
    """(etat_dict_ou_None, erreur_ou_None, age_s_ou_None)."""
    try:
        age = time.time() - os.path.getmtime(chemin)
    except OSError:
        return None, 'absent', None
    try:
        with open(chemin, encoding='utf-8') as f:
            e = json.load(f)
        if not isinstance(e, dict):
            return None, 'format inattendu', age
        return e, None, age
    except Exception as ex:  # noqa
        return None, 'illisible (%s)' % type(ex).__name__, age


# --- regles -----------------------------------------------------------------------------------------------------------
def ctl_collecteur(c, r, etat, err, age_fichier, maintenant):
    """« Surveillant du surveillant » : le collecteur produit-il un etat frais ?"""
    if err == 'absent':
        r.ajoute('collecteur.absent', 'CRITIQUE', 'Collecteur muet : etat.json absent',
                 'Le fichier %s n\'existe pas : le collecteur du superviseur n\'a jamais tourne ou son minuteur est arrete.' % c['ETAT_JSON'],
                 objet='si-superviseur-collecte', immediat=True)
        return False
    if err:
        r.ajoute('collecteur.illisible', 'CRITIQUE', 'Etat du collecteur illisible',
                 'Lecture de %s impossible : %s. Alerte emise sur les anciennes donnees restantes.' % (c['ETAT_JSON'], err),
                 objet='si-superviseur-collecte', immediat=True)
        return False
    # age : on prend le plus recent entre l'horodatage interne et la date du fichier (robuste si l'un des deux derape)
    age_h = age_horodatage(etat.get('horodatage'), maintenant)
    ages = [a for a in (age_h, age_fichier) if a is not None]
    age = min(ages) if ages else None
    if age is None:
        r.ajoute('collecteur.horodatage', 'ATTENTION', 'Etat du collecteur sans horodatage exploitable',
                 'Champ « horodatage » absent ou invalide dans etat.json.', objet='si-superviseur-collecte')
    elif age > c['COLLECTEUR_PERIME_S']:
        r.ajoute('collecteur.muet', 'CRITIQUE', 'Collecteur muet depuis %s' % duree(age),
                 'etat.json n\'a pas ete rafraichi depuis %s (seuil %d s). La page et les alertes travaillent sur des '
                 'donnees perimees ; verifier si-superviseur-collecte.timer.' % (duree(age), c['COLLECTEUR_PERIME_S']),
                 objet='si-superviseur-collecte', immediat=True, depuis_s=int(age))
    return True


def ctl_agents(c, r, etat):
    agents = etat.get('agents') or []
    if not isinstance(agents, list):
        return
    att_max = c['AGENT_ATTENTE_MAX_MIN'] * 60
    act_max = c['AGENT_ACTIF_MAX_MIN'] * 60
    att_crit = c['AGENT_ATTENTE_CRITIQUE_MIN'] * 60
    nb_erreur = 0
    for a in agents:
        if not isinstance(a, dict):
            continue
        aid = str(a.get('id') or a.get('role') or '?')
        typ = str(a.get('type') or '')
        if typ == 'timer':
            continue  # traite par ctl_timers
        etat_a = str(a.get('etat') or '').lower()
        try:
            depuis = float(a.get('depuis_s') or 0)
        except (ValueError, TypeError):
            depuis = 0
        role = a.get('role') or ''
        etiq = '%s%s' % (aid, (' (%s)' % role if role and role not in aid else ''))
        if a.get('boucle'):
            rep = a.get('boucle_repet') or '?'
            ncmd = a.get('boucle_cmd') or '?'
            r.ajoute('agent.boucle:' + aid, 'ATTENTION', 'Agent %s en emballement (boucle)' % etiq,
                     'Agent « %s » (type %s) repete la meme commande %s fois (sur %s commandes recentes) sans '
                     'progresser : emballement / boucle probable. A verifier -- un agent emballe peut consommer des '
                     'ressources ou perturber d\'autres process.'
                     % (etiq, typ or '?', rep, ncmd), objet=aid)
        if etat_a == 'erreur':
            nb_erreur += 1
            continue
        if etat_a == 'attente' and depuis > att_max:
            niv = 'CRITIQUE' if (att_crit and depuis > att_crit) else 'ATTENTION'
            r.ajoute('agent.attente:' + aid, niv, 'Agent %s en attente depuis %s' % (etiq, duree(depuis)),
                     'Agent « %s » (type %s) en etat « attente » au-dela du seuil %d min. Possible blocage / attente '
                     'd\'une entree humaine ou d\'un outil.' % (etiq, typ or '?', c['AGENT_ATTENTE_MAX_MIN']),
                     objet=aid, depuis_s=int(depuis))
        elif etat_a == 'actif' and act_max and depuis > act_max:
            r.ajoute('agent.actif:' + aid, 'ATTENTION', 'Agent %s actif depuis %s' % (etiq, duree(depuis)),
                     'Agent « %s » (type %s) en etat « actif » au-dela du seuil %d min : tache longue ou qui n\'avance '
                     'plus.' % (etiq, typ or '?', c['AGENT_ACTIF_MAX_MIN']), objet=aid, depuis_s=int(depuis))
    if nb_erreur >= c['AGENTS_ERREUR_SEUIL']:
        ids = ', '.join(sorted(str(a.get('id') or a.get('role') or '?') for a in agents
                               if isinstance(a, dict) and str(a.get('etat') or '').lower() == 'erreur'
                               and str(a.get('type') or '') != 'timer'))
        r.ajoute('agents.erreur', 'ATTENTION', '%d agent(s) en erreur' % nb_erreur,
                 'Agents en etat « erreur » (seuil %d) : %s.' % (c['AGENTS_ERREUR_SEUIL'], ids), objet='agents')


def ctl_timers(c, r, etat):
    for a in etat.get('agents') or []:
        if not isinstance(a, dict) or str(a.get('type') or '') != 'timer':
            continue
        if str(a.get('etat') or '').lower() == 'echec':
            aid = str(a.get('id') or '?')
            unite = aid.split(':', 1)[1] if ':' in aid else aid
            r.ajoute('timer.echec:' + unite, 'ATTENTION', 'Minuteur %s en echec' % unite,
                     'Le dernier passage du minuteur « %s » s\'est solde par un echec (Result<>success). '
                     'Dernier : %s ; prochain : %s.' % (unite, a.get('dernier') or '?', a.get('prochain') or '?'),
                     objet=unite)


def ctl_services(c, r, etat):
    services = etat.get('services') or []
    index = {}
    for s in services:
        if isinstance(s, dict) and s.get('nom'):
            index[str(s['nom'])] = s
    attendus = c['SERVICES_ATTENDUS'].split()
    for nom in attendus:
        s = index.get(nom)
        if s is None:
            r.ajoute('service.absent:' + nom, 'ATTENTION', 'Service attendu %s absent de l\'etat' % nom,
                     'Le service « %s » est attendu actif mais n\'apparait pas dans etat.services '
                     '(collecteur incomplet ou unite inconnue).' % nom, objet=nom)
            continue
        if not s.get('actif'):
            sous = str(s.get('sous_etat') or '')
            niv = 'CRITIQUE' if sous in ('failed', 'dead') or nom in ('si-mcpo', 'ollama') else 'ATTENTION'
            r.ajoute('service.down:' + nom, niv, 'Service %s inactif' % nom,
                     'Le service attendu « %s » est inactif (sous-etat : %s). Aucune action automatique.' % (nom, sous or '?'),
                     objet=nom, immediat=(niv == 'CRITIQUE'))


def ctl_mcpo(c, r, etat):
    m = etat.get('mcpo')
    if not isinstance(m, dict):
        return
    total = m.get('total')
    ko = m.get('ko') or []
    if total == 0:
        r.ajoute('mcpo.racine', 'CRITIQUE', 'mcpo : aucun serveur d\'outils',
                 'Le collecteur ne voit aucun serveur mcpo (total=0) : la couche d\'outils MCP est indisponible.',
                 objet='si-mcpo', immediat=True)
        return
    if ko:
        niv = 'CRITIQUE' if vrai(c['MCPO_KO_CRITIQUE']) else 'ATTENTION'
        liste = ', '.join(sorted(str(x) for x in ko))
        r.ajoute('mcpo.ko', niv, 'mcpo : %d serveur(s) KO' % len(ko),
                 'Serveur(s) d\'outils mcpo qui ne repondent plus (openapi.json <> 200) : %s. Sur %s au total.' % (
                     liste, total if total is not None else '?'), objet='si-mcpo')


def ctl_gpu(c, r, etat):
    g = etat.get('gpu')
    if not isinstance(g, dict):
        return
    pct = g.get('pct')
    try:
        pct = float(pct) if pct is not None else None
    except (ValueError, TypeError):
        pct = None
    if pct is None:
        return
    modeles = g.get('modeles') or []
    agents_actifs = (etat.get('resume') or {}).get('agents_actifs')
    if agents_actifs is None:
        agents_actifs = sum(1 for a in (etat.get('agents') or [])
                            if isinstance(a, dict) and str(a.get('etat') or '').lower() == 'actif')
    if pct >= c['GPU_VRAM_CRITIQUE_PCT']:
        r.ajoute('gpu.vram', 'CRITIQUE', 'GPU : VRAM a %.0f %%' % pct,
                 '%.1f / %.1f Go utilises (seuil critique %d %%). Saturation : risque d\'eviction de modeles / lenteur.' % (
                     g.get('vram_utilisee_go') or 0, g.get('vram_totale_go') or 0, c['GPU_VRAM_CRITIQUE_PCT']),
                 objet='gpu')
    elif pct >= c['GPU_VRAM_ATTENTION_PCT']:
        r.ajoute('gpu.vram', 'ATTENTION', 'GPU : VRAM a %.0f %%' % pct,
                 '%.1f / %.1f Go utilises (seuil attention %d %%).' % (
                     g.get('vram_utilisee_go') or 0, g.get('vram_totale_go') or 0, c['GPU_VRAM_ATTENTION_PCT']),
                 objet='gpu')
    # « spin » : GPU occupee alors que rien ne tourne (ni agent actif, ni modele charge cote Ollama)
    elif pct >= c['GPU_SPIN_PCT'] and not modeles and not agents_actifs:
        r.ajoute('gpu.spin', 'ATTENTION', 'GPU occupee a %.0f %% sans activite attendue' % pct,
                 'VRAM a %.0f %% alors qu\'aucun modele n\'est charge (Ollama) et qu\'aucun agent n\'est actif : '
                 'possible processus bloque qui retient la carte (cf. incident ComfyUI spin).' % pct, objet='gpu')


def ctl_disque(c, r, etat):
    d = etat.get('disque')
    if not isinstance(d, dict):
        return
    for cle, libelle in (('racine_pct', 'racine (/)'), ('modeles_pct', 'volume des modeles')):
        v = d.get(cle)
        try:
            v = float(v) if v is not None else None
        except (ValueError, TypeError):
            v = None
        if v is None:
            continue
        if v >= c['DISQUE_CRITIQUE_PCT']:
            r.ajoute('disque:' + cle, 'CRITIQUE', 'Disque %s plein a %.0f %%' % (libelle, v),
                     'Occupation %.0f %% (seuil critique %d %%).' % (v, c['DISQUE_CRITIQUE_PCT']), objet=cle, immediat=True)
        elif v >= c['DISQUE_ATTENTION_PCT']:
            r.ajoute('disque:' + cle, 'ATTENTION', 'Disque %s a %.0f %%' % (libelle, v),
                     'Occupation %.0f %% (seuil attention %d %%).' % (v, c['DISQUE_ATTENTION_PCT']), objet=cle)


def ctl_journald(c, r):
    """Pic d'erreurs recentes sur des unites surveillees. Lecture seule, timeout court, jamais bloquant."""
    fenetre = c['JOURNALD_FENETRE_MIN']
    prio = c['JOURNALD_PRIO']
    seuil = c['JOURNALD_SEUIL']
    for unite in c['UNITES_JOURNALD'].split():
        try:
            p = subprocess.run(
                ['journalctl', '-u', unite, '--since', '-%dmin' % fenetre, '-p', str(prio),
                 '-o', 'json', '--no-pager', '-q'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=12)
        except Exception:  # noqa : journald indisponible ne doit pas casser le reste
            continue
        n = 0
        for ligne in p.stdout.splitlines():
            ligne = ligne.strip()
            if not ligne:
                continue
            try:
                ev = json.loads(ligne)
            except Exception:
                continue
            try:
                if int(ev.get('PRIORITY', 9)) <= prio:
                    n += 1
            except (ValueError, TypeError):
                n += 1
        if n >= seuil:
            r.ajoute('journald:' + unite, 'ATTENTION', 'Unite %s : %d erreur(s) en %d min' % (unite, n, fenetre),
                     '%d entree(s) de priorite <= %d dans le journal de « %s » sur les %d dernieres minutes '
                     '(seuil %d). Consulter : journalctl -u %s -p %d --since -%dmin.' % (
                         n, prio, unite, fenetre, seuil, unite, prio, fenetre), objet=unite)


# --- etat d'alerte (anti-spam) ---------------------------------------------------------------------------------------
def charger_etat_alertes(chemin):
    try:
        with open(chemin, encoding='utf-8') as f:
            e = json.load(f)
        if isinstance(e, dict):
            return e
    except Exception:
        pass
    return {}


def sauver_json(chemin, obj):
    tmp = chemin + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    os.replace(tmp, chemin)


def decider(c, etat, res, maintenant):
    """Met a jour etat['problemes'] ; renvoie (evenements, retablis, traces). Ne notifie rien."""
    pb = etat.setdefault('problemes', {})
    ev = {'nouveau': [], 'aggrave': [], 'rappel': [], 'retabli': []}
    traces = []
    for cle, x in res.d.items():
        p = pb.setdefault(cle, {'n': 0, 'notifie': None, 'trace': None, 'depuis': maintenant, 'dernier_mail': 0})
        p['n'] = c['CONFIRMATIONS'] if x['immediat'] else p['n'] + 1
        p.update(niveau=x['niveau'], titre=x['titre'], detail=x['detail'], objet=x.get('objet', ''))
        if p['n'] < c['CONFIRMATIONS']:
            continue
        if p['trace'] != x['niveau']:
            traces.append(('NOUVEAU' if p['trace'] is None else 'CHANGEMENT', x['niveau'], x['titre'], x['detail']))
        if p['notifie'] is None:
            ev['nouveau'].append(cle)
        elif NIV[x['niveau']] > NIV[p['notifie']]:
            ev['aggrave'].append(cle)
        elif c['RAPPEL_H'] > 0 and maintenant - p['dernier_mail'] >= c['RAPPEL_H'] * 3600:
            ev['rappel'].append(cle)
    retablis = []
    for cle in list(pb):
        if cle not in res.d:
            p = pb.pop(cle)
            if p.get('notifie') or p.get('trace'):
                retablis.append(p)
                traces.append(('RETABLI', 'INFO', p.get('titre', cle),
                               'Retour a la normale apres %s.' % duree(maintenant - p.get('depuis', maintenant))))
    return ev, retablis, traces


def niveau_global(c, etat):
    pb = etat.get('problemes', {})
    n = [NIV[p['niveau']] for p in pb.values() if p['n'] >= c['CONFIRMATIONS']]
    if not n:
        return 'INFO'
    return 'CRITIQUE' if max(n) == 2 else 'ATTENTION'


def alertes_actives(c, etat, maintenant):
    """Liste publiable (schema compatible etat.json.alertes : niveau/code/objet/message/depuis_s). Sans secret."""
    out = []
    for cle, p in etat.get('problemes', {}).items():
        if p['n'] < c['CONFIRMATIONS']:
            continue
        out.append({
            'niveau': p['niveau'].lower(),
            'code': cle,
            'objet': p.get('objet', ''),
            'message': p.get('titre', cle),
            'depuis_s': int(maintenant - p.get('depuis', maintenant)),
        })
    ordre = {'critique': 0, 'attention': 1, 'info': 2}
    out.sort(key=lambda a: (ordre.get(a['niveau'], 3), -a['depuis_s']))
    return out


# --- notification -----------------------------------------------------------------------------------------------------
def corps_mail(c, etat, ev, retablis, maintenant):
    pb = etat['problemes']
    L = ['Superviseur si-ia - station %s - %s' % (HOTE, datetime.fromtimestamp(maintenant).strftime('%d/%m/%Y %H:%M')), '']

    def bloc(titre, cles):
        if cles:
            L.append(titre)
            for k in cles:
                p = pb[k]
                L.append('  - [%s] %s' % (p['niveau'], p['titre']))
                L.append('      %s' % p['detail'])
            L.append('')
    bloc('NOUVELLES ALERTES', ev['nouveau'])
    bloc('AGGRAVATIONS', ev['aggrave'])
    bloc('RE-RAPPEL (alerte toujours presente)', ev['rappel'])
    if retablis:
        L.append('RETABLIES')
        for p in retablis:
            L.append('  - %s' % p.get('titre'))
        L.append('')
    ouverts = [k for k, p in pb.items() if p['n'] >= c['CONFIRMATIONS']]
    L.append('ETAT COURANT : %d alerte(s) ouverte(s)' % len(ouverts))
    for k in sorted(ouverts, key=lambda k: -NIV[pb[k]['niveau']]):
        L.append('  - [%s] %s (depuis %s)' % (pb[k]['niveau'], pb[k]['titre'], duree(maintenant - pb[k]['depuis'])))
    L += ['', 'Surveillance proactive du projet si-ia en LECTURE SEULE : aucune action corrective n\'a ete lancee.',
          'Seuils : %s. Message automatique si-superviseur-alertes (timer systemd). Ne contient aucun secret.' % (c.get('_source') or CONF_DEFAUT)]
    return '\n'.join(L)


def envoyer_mail(c, sujet, corps):
    """Envoi du courriel d'alerte.

    >>> A CONFIRMER SUR LA STATION <<<
    l’administrateur demande de REUTILISER le chemin d'envoi de si-audit-resume.service. Inspecter l'unite sur la station :
        systemctl cat si-audit-resume.service       # voir ExecStart et le script appele
        grep -n -E 'smtp|sendmail|mail' /opt/si-ia/kb/si_audit_resume.py
    Le resume d'audit existant (si_audit_resume.py) envoie par SMTP direct vers le relais interne, port 25, SANS TLS
    ni authentification (donc AUCUN secret). On reproduit ici EXACTEMENT ce chemin. Si, sur la station, si-audit-resume
    envoie autrement (binaire `mail`/`sendmail`, variables d'env SI_AUDIT_MAIL_*), remplacer le corps de cette fonction
    par le meme appel -- l'interface (sujet, corps) ne change pas pour le reste du script.
    """
    m = MIMEText(corps, 'plain', 'utf-8')
    m['Subject'] = Header(sujet, 'utf-8')
    m['From'] = c['MAIL_DE']
    m['To'] = c['MAIL_A']
    m['Date'] = formatdate(localtime=True)
    m['X-ENT-Source'] = 'station-ia-superviseur'
    with smtplib.SMTP(c['SMTP_HOTE'], c['SMTP_PORT'], timeout=20) as s:  # sans TLS, sans authentification : aucun secret
        s.sendmail(c['MAIL_DE'], [x.strip() for x in c['MAIL_A'].split(',') if x.strip()], m.as_string())


def trace_syslog(c, lignes):
    import syslog
    fac = getattr(syslog, 'LOG_' + str(c.get('SYSLOG_FACILITY', 'local6')).upper(), syslog.LOG_LOCAL6)
    syslog.openlog('si-superviseur-alerte', 0, fac)
    for typ, niv, titre, detail in lignes:
        prio = {'CRITIQUE': syslog.LOG_CRIT, 'ATTENTION': syslog.LOG_WARNING}.get(niv, syslog.LOG_INFO)
        syslog.syslog(prio, json.dumps(
            {'source': 'si-superviseur-alerte', 'hote': HOTE, 'type': typ, 'niveau': niv,
             'titre': titre, 'detail': detail[:500]}, ensure_ascii=False, separators=(',', ':')))


# --- deroulement principal -------------------------------------------------------------------------------------------
def collecter(c, res, etat_collecteur, err, age_fichier, maintenant):
    """Applique toutes les familles de regles, chacune isolee (une erreur n'arrete pas les autres)."""
    familles = []
    if vrai(c['CHECK_COLLECTEUR']):
        familles.append(('collecteur', lambda: ctl_collecteur(c, res, etat_collecteur, err, age_fichier, maintenant)))
    frais = etat_collecteur is not None and err is None
    if frais:
        if vrai(c['CHECK_AGENTS']):
            familles.append(('agents', lambda: ctl_agents(c, res, etat_collecteur)))
        if vrai(c['CHECK_TIMERS']):
            familles.append(('timers', lambda: ctl_timers(c, res, etat_collecteur)))
        if vrai(c['CHECK_SERVICES']):
            familles.append(('services', lambda: ctl_services(c, res, etat_collecteur)))
        if vrai(c['CHECK_MCPO']):
            familles.append(('mcpo', lambda: ctl_mcpo(c, res, etat_collecteur)))
        if vrai(c['CHECK_GPU']):
            familles.append(('gpu', lambda: ctl_gpu(c, res, etat_collecteur)))
        if vrai(c['CHECK_DISQUE']):
            familles.append(('disque', lambda: ctl_disque(c, res, etat_collecteur)))
    if vrai(c['CHECK_JOURNALD']):
        familles.append(('journald', lambda: ctl_journald(c, res)))
    actives = []
    for nom, f in familles:
        try:
            f()
            actives.append(nom)
        except Exception as e:  # noqa : une regle en erreur ne doit jamais faire taire les autres
            res.ajoute('regle.erreur:' + nom, 'ATTENTION', 'Regle %s en erreur interne' % nom,
                       '%s : %s' % (type(e).__name__, str(e)[:200]), objet=nom)
    return actives


def main():
    ap = argparse.ArgumentParser(description='Surveillance proactive du projet si-ia (lecture seule ; simulation par defaut).')
    ap.add_argument('--simuler', action='store_true', help='controles et decision affiches ; rien n\'est ecrit (defaut)')
    ap.add_argument('--envoyer', action='store_true', help='passage reel : met a jour l\'etat et envoie le courriel')
    ap.add_argument('--sans-mail', action='store_true', help='passage reel SANS courriel (etat et alertes-actives.json mis a jour)')
    ap.add_argument('--journald', action='store_true', help='ecrit aussi une trace structuree syslog (Graylog)')
    ap.add_argument('--etat-json', default=None, help='chemin de l\'etat du collecteur (defaut : conf ETAT_JSON)')
    ap.add_argument('--config', default=CONF_DEFAUT)
    a = ap.parse_args()

    c = charger_conf(a.config)
    c['_source'] = a.config
    if a.etat_json:
        c['ETAT_JSON'] = a.etat_json
    reel = a.envoyer or a.sans_mail         # un vrai passage ecrit l'etat ; sinon simulation pure
    envoyer = a.envoyer and not a.sans_mail and vrai(c['MAIL_ACTIF'])
    maintenant = time.time()

    verrou = None
    if reel:
        try:
            os.makedirs(c['DOSSIER_ETAT'], mode=0o750, exist_ok=True)
        except Exception as e:  # noqa
            print('impossible de creer %s : %s' % (c['DOSSIER_ETAT'], e), file=sys.stderr)
            return 1
        verrou = open(os.path.join(c['DOSSIER_ETAT'], 'alertes.verrou'), 'w')
        try:
            fcntl.flock(verrou, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            print('un autre passage est en cours', file=sys.stderr)
            return 0

    chemin_etat_alertes = os.path.join(c['DOSSIER_ETAT'], c['FICHIER_ETAT_ALERTES'])
    etat = charger_etat_alertes(chemin_etat_alertes)

    etat_collecteur, err, age_fichier = charger_etat_collecteur(c['ETAT_JSON'])
    res = Res()
    actives_fam = collecter(c, res, etat_collecteur, err, age_fichier, maintenant)

    ev, retablis, traces = decider(c, etat, res, maintenant)
    pb = etat['problemes']
    a_notifier = bool(ev['nouveau'] or ev['aggrave'] or ev['rappel'] or retablis)
    niv_glob = niveau_global(c, etat)

    # compte-rendu console
    print('si-superviseur-alertes %s - familles : %s' % (
        datetime.fromtimestamp(maintenant).strftime('%d/%m/%Y %H:%M:%S'), ' '.join(actives_fam) or '-'))
    print('etat collecteur : %s' % ('OK (age %s)' % duree(age_fichier) if (etat_collecteur is not None and err is None)
                                    else 'PROBLEME (%s)' % (err or '?')))
    print('constats : %d (dont %d confirmes) ; niveau global : %s' % (
        len(res.d), sum(1 for p in pb.values() if p['n'] >= c['CONFIRMATIONS']), niv_glob))
    for k, x in sorted(res.d.items()):
        print('  [%s] %s (essai %d/%d)' % (x['niveau'], x['titre'], pb[k]['n'], c['CONFIRMATIONS']))
    print('evenements : nouvelles=%d aggravees=%d rappels=%d retablies=%d' % (
        len(ev['nouveau']), len(ev['aggrave']), len(ev['rappel']), len(retablis)))

    sujet = '[ENT][%s][IA-LOCALE] Superviseur si-ia %s : %s' % (
        niv_glob, HOTE, ('%d alerte(s) ouverte(s)' % sum(1 for p in pb.values() if p['n'] >= c['CONFIRMATIONS']))
        if niv_glob != 'INFO' else 'retour a la normale')

    if not reel:  # SIMULATION (defaut ou --simuler) : rien n'est ecrit
        if a_notifier:
            print('\n--- courriel qui serait envoye (simulation ; aucun envoi, aucune ecriture) ---')
            print('Objet : ' + sujet)
            print(corps_mail(c, etat, ev, retablis, maintenant))
        else:
            print('aucun courriel (rien de nouveau)')
        print('\n--- alertes-actives.json qui serait ecrit ---')
        print(json.dumps({'horodatage': datetime.fromtimestamp(maintenant).isoformat(timespec='seconds'),
                          'hote': HOTE, 'niveau_global': niv_glob,
                          'actives': alertes_actives(c, etat, maintenant)}, ensure_ascii=False, indent=1))
        return 0

    # --- passage reel : traces, courriel, etat --------------------------------------------------------------------
    if traces and a.journald:
        try:
            trace_syslog(c, traces)
        except Exception as e:  # noqa
            print('syslog : %s' % e, file=sys.stderr)
    for p in pb.values():
        if p['n'] >= c['CONFIRMATIONS']:
            p['trace'] = p['niveau']

    if a_notifier and envoyer:
        etat['mails'] = [t for t in etat.get('mails', []) if maintenant - t < 3600]
        if len(etat['mails']) >= c['MAX_MAILS_HEURE']:
            print('anti-boucle : plafond de %d courriels/heure atteint, envoi supprime' % c['MAX_MAILS_HEURE'], file=sys.stderr)
            if a.journald:
                try:
                    trace_syslog(c, [('ANTIBOUCLE', 'ATTENTION', 'Courriels si-superviseur supprimes (plafond horaire)',
                                      'plafond=%d' % c['MAX_MAILS_HEURE'])])
                except Exception:
                    pass
        else:
            try:
                envoyer_mail(c, sujet, corps_mail(c, etat, ev, retablis, maintenant))
                etat['mails'].append(maintenant)
                for k in ev['nouveau'] + ev['aggrave'] + ev['rappel']:
                    pb[k]['notifie'] = pb[k]['niveau']
                    pb[k]['dernier_mail'] = maintenant
                print('courriel envoye : %s' % sujet)
            except Exception as e:  # noqa : nouvel essai au prochain passage (etat non marque notifie)
                print('courriel NON envoye (%s : %s) ; nouvel essai au prochain passage' % (type(e).__name__, e), file=sys.stderr)
    elif a_notifier:
        print('courriel non envoye (mode --sans-mail ou MAIL_ACTIF=non) ; transitions tracees dans l\'etat')

    # degradation silencieuse (critique -> attention) : pas de courriel, on aligne le niveau notifie
    for p in pb.values():
        if p.get('notifie') and p['n'] >= c['CONFIRMATIONS'] and NIV[p['niveau']] < NIV[p['notifie']]:
            p['notifie'] = p['niveau']

    etat['horodatage'] = datetime.fromtimestamp(maintenant).isoformat(timespec='seconds')
    sauver_json(chemin_etat_alertes, etat)

    # liste publiable des alertes actives (relue par la page / integrable par le collecteur dans etat.json.alertes)
    publiable = {
        'horodatage': etat['horodatage'], 'hote': HOTE, 'niveau_global': niv_glob,
        'source_etat': (etat_collecteur or {}).get('horodatage'),
        'resume': {'total': sum(1 for p in pb.values() if p['n'] >= c['CONFIRMATIONS']),
                   'critique': sum(1 for p in pb.values() if p['n'] >= c['CONFIRMATIONS'] and p['niveau'] == 'CRITIQUE'),
                   'attention': sum(1 for p in pb.values() if p['n'] >= c['CONFIRMATIONS'] and p['niveau'] == 'ATTENTION')},
        'actives': alertes_actives(c, etat, maintenant),
    }
    try:
        sauver_json(os.path.join(c['DOSSIER_ETAT'], c['FICHIER_ALERTES_ACTIVES']), publiable)
    except Exception as e:  # noqa
        print('ecriture de %s impossible : %s' % (c['FICHIER_ALERTES_ACTIVES'], e), file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main())
