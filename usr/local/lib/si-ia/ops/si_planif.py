#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""si_planif.py - ordonnanceur de taches de fond de l'IA locale EXEMPLE (essaim si-team).
09/12/2026 (demande de l’administrateur) 

Sur declenchement (timer systemd), soumet une tache definie dans un fichier JSON (prompt + role) a l'API locale
de la cellule (POST http://127.0.0.1:8091/v1/essaim), recupere le resultat et le depose :
  - fichier date  /srv/si-kb/99_ADMIN/planif/<tache>/<AAAAMMJJ-hhmm>.md
  - et/ou mail de synthese (relais smtp.entreprise.example:25, SANS TLS, SANS secret) objet [ENT][NIVEAU][IA-LOCALE].

Garde-fous (voir Rapport.md) : local uniquement (cloud seulement si la tache ET la config disent cloud-ok) ; lecture et synthese
seulement (aucune action systeme, sources en lecture seule dans des racines autorisees) ; 1 run a la fois (verrou flock) ;
hors heures de pointe (configurable) ; attente que la cellule et le GPU soient au repos ; chaque run journalise (sans contenu) ;
--dry-run / --sans-mail pour tester ; aucun secret lu ni ecrit (le jeton de l'API n'est lu que pour l'en-tete HTTP).

Usage :
  si_planif.py lancer NOM [--dry-run] [--sans-mail] [--sans-fichier] [--forcer] [--conf FICHIER]
  si_planif.py liste | valider [NOM] | timer NOM
Stdlib seule (Python 3, venv /opt/si-ia/venv ou systeme).
"""
import argparse
import datetime as dt
import fcntl
import glob
import html
import json
import os
import pathlib
import re
import smtplib
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from email.message import EmailMessage

CONF_DEFAUT = "/etc/si-ia/planif/planif.json"
NOM_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,48}$")
SECRET_RES = [
    re.compile(r"(?i)\b(password|passwd|mot de passe|secret|token|jeton|api[_-]?key|apikey|authorization)\b\s*[:=]\s*\S+"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
    re.compile(r"\b(?:sk|ghp|glpat|xox[abp])-?[A-Za-z0-9_-]{20,}\b"),
]
FICHIERS_REFUSES = re.compile(r"(?i)(\.env$|\.env\.|secret|credential|\.key$|\.pem$|\.pfx$|id_rsa|id_ed25519|\.token$)")

CONF_PAR_DEFAUT = {
    "api": "http://127.0.0.1:8091",
    "jeton_fichier": "/etc/si-ia/team/api.token",
    "dossier_taches": "/etc/si-ia/planif/taches.d",
    "dossier_sortie": "/srv/si-kb/99_ADMIN/planif",
    "racines_lecture": ["/srv/si-kb", "/srv/si-app/observabilite"],
    "cloud_ok_autorise": False,
    "essaim_max": 8,
    "contexte_max_car": 10000,
    "retention_fichiers": 90,
    "pointe": {"actif": True, "jours": [1, 2, 3, 4, 5], "de": "07:30", "a": "19:00", "action": "attendre"},
    "attente_max_s": 14400,
    "gpu": {"verifier": True, "occupation_max_pct": 50, "attente_max_s": 3600},
    "mail": {"actif": False, "serveur": "smtp.entreprise.example", "port": 25,
             "expediteur": "ia-locale@entreprise.example", "destinataire": "informatique@entreprise.example",
             "max_car": 20000},
}


# ----------------------------------------------------------------------------- utilitaires
def maintenant():
    return dt.datetime.now()


def fusion(base, ajout):
    r = dict(base)
    for k, v in (ajout or {}).items():
        r[k] = fusion(r[k], v) if isinstance(v, dict) and isinstance(r.get(k), dict) else v
    return r


def charger_json(chemin):
    with open(chemin, "r", encoding="utf-8") as f:
        return json.load(f)


def charger_conf(chemin):
    conf = CONF_PAR_DEFAUT
    if os.path.exists(chemin):
        conf = fusion(CONF_PAR_DEFAUT, charger_json(chemin))
    return conf


def expurger(texte):
    for rx in SECRET_RES:
        texte = rx.sub("[expurge]", texte)
    return texte


def hm(s):
    h, m = s.split(":")
    return int(h) * 60 + int(m)


def sous_racine(chemin, racines):
    try:
        r = os.path.realpath(chemin)
    except OSError:
        return False
    return any(r == os.path.realpath(x) or r.startswith(os.path.realpath(x) + os.sep) for x in racines)


class Journal:
    """Une ligne JSON par evenement, sans contenu de prompt ni de reponse."""

    def __init__(self, dossier, dry):
        self.fichier = pathlib.Path(dossier) / "journal.jsonl"
        self.dry = dry

    def ecrire(self, tache, statut, **extra):
        ligne = {"horodatage": maintenant().isoformat(timespec="seconds"), "tache": tache, "statut": statut}
        ligne.update(extra)
        txt = json.dumps(ligne, ensure_ascii=False)
        if self.dry:
            print("[dry-run] journal : " + txt)
            return
        try:
            with open(self.fichier, "a", encoding="utf-8") as f:
                f.write(txt + "\n")
        except OSError as e:
            print("AVERTISSEMENT journal non ecrit : %s" % e, file=sys.stderr)


# ----------------------------------------------------------------------------- validation des taches
def valider_tache(t, nom_fichier=None):
    err = []
    if not isinstance(t, dict):
        return ["la tache doit etre un objet JSON"]
    nom = t.get("nom", "")
    if not NOM_RE.match(str(nom)):
        err.append("nom invalide (minuscules, chiffres, tirets)")
    if nom_fichier and nom != nom_fichier:
        err.append("nom (%s) different du nom de fichier (%s)" % (nom, nom_fichier))
    if not str(t.get("prompt", "")).strip() and t.get("mode") != "par_element":
        err.append("prompt manquant")
    if t.get("mode", "unique") not in ("unique", "par_element"):
        err.append("mode : unique | par_element")
    if t.get("mode") == "par_element" and not t.get("checklist"):
        err.append("mode par_element : champ checklist (chemin) requis")
    if t.get("diffusion", "local") not in ("local", "cloud-ok"):
        err.append("diffusion : local | cloud-ok")
    for s in t.get("sources", []) or []:
        if s.get("type") not in SOURCES:
            err.append("source inconnue : %r" % s.get("type"))
    sortie = t.get("sortie", {})
    if not (sortie.get("fichier", True) or sortie.get("mail", False)):
        err.append("sortie : au moins fichier ou mail")
    return err


def charger_taches(conf):
    res = {}
    for f in sorted(glob.glob(os.path.join(conf["dossier_taches"], "*.json"))):
        try:
            res[pathlib.Path(f).stem] = (f, charger_json(f))
        except (OSError, ValueError) as e:
            res[pathlib.Path(f).stem] = (f, {"_erreur": str(e)})
    return res


# ----------------------------------------------------------------------------- sources (LECTURE SEULE)
def src_kb_nouveautes(s, conf):
    """Fichiers texte modifies depuis N heures sous un dossier autorise : nom, date, debut du contenu."""
    d = s["dossier"]
    if not sous_racine(d, conf["racines_lecture"]):
        return "[source refusee : dossier hors racines autorisees : %s]" % d
    depuis = time.time() - float(s.get("depuis_h", 24)) * 3600
    exts = tuple(s.get("ext", [".md", ".txt"]))
    max_f, max_c = int(s.get("max_fichiers", 20)), int(s.get("max_car_fichier", 2500))
    trouves = []
    for rac, dirs, fichiers in os.walk(d):
        dirs[:] = [x for x in dirs if not x.startswith(".") and not FICHIERS_REFUSES.search(x)]
        for n in fichiers:
            if not n.lower().endswith(exts) or FICHIERS_REFUSES.search(n):
                continue
            p = os.path.join(rac, n)
            try:
                m = os.stat(p).st_mtime
            except OSError:
                continue
            if m >= depuis:
                trouves.append((m, p))
    trouves.sort(reverse=True)
    sortie = ["Fichiers modifies depuis %s h sous %s : %d (affiches : %d)" % (s.get("depuis_h", 24), d, len(trouves), min(len(trouves), max_f))]
    for m, p in trouves[:max_f]:
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                corps = f.read(max_c)
        except OSError as e:
            corps = "[illisible : %s]" % e.strerror
        sortie.append("\n### %s (%s)\n%s" % (os.path.relpath(p, d), dt.datetime.fromtimestamp(m).strftime("%d/%m/%Y %H:%M"), corps))
    return "\n".join(sortie)


def src_liste_dossier(s, conf):
    """Noms, tailles, dates uniquement (jamais le contenu)."""
    d = s["dossier"]
    if not sous_racine(d, conf["racines_lecture"]):
        return "[source refusee : dossier hors racines autorisees : %s]" % d
    lignes = []
    try:
        with os.scandir(d) as it:
            for e in sorted(it, key=lambda x: x.name)[-int(s.get("max", 60)):]:
                st = e.stat()
                lignes.append("%s  %s  %d o" % (dt.datetime.fromtimestamp(st.st_mtime).strftime("%d/%m/%Y %H:%M"), e.name, st.st_size))
    except OSError as e:
        return "[dossier illisible : %s]" % e.strerror
    return "Contenu de %s (noms, dates, tailles) :\n%s" % (d, "\n".join(lignes))


def src_fichier(s, conf):
    p = s["chemin"]
    if not sous_racine(p, conf["racines_lecture"]) or FICHIERS_REFUSES.search(os.path.basename(p)):
        return "[source refusee : %s]" % p
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            t = f.read(int(s.get("max_car", 8000)) * (6 if p.endswith(".html") else 1))
    except OSError as e:
        return "[fichier illisible : %s]" % e.strerror
    if p.endswith(".html"):
        t = re.sub(r"(?is)<(script|style).*?</\1>", " ", t)
        t = html.unescape(re.sub(r"<[^>]+>", " ", t))
        t = re.sub(r"[ \t]+", " ", re.sub(r"\n\s*\n+", "\n", t))
    return "Contenu de %s :\n%s" % (os.path.basename(p), t[: int(s.get("max_car", 8000))])


def src_jsonl_stats(s, conf):
    """Comptages par champ (liste blanche fournie par la tache) sur une fenetre de temps ; aucun contenu libre."""
    p = s["chemin"]
    if not sous_racine(p, conf["racines_lecture"]):
        return "[source refusee : %s]" % p
    limite = maintenant() - dt.timedelta(hours=float(s.get("depuis_h", 168)))
    champs = s.get("champs", [])
    cptr = {c: {} for c in champs}
    total = 0
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            for ligne in f:
                try:
                    o = json.loads(ligne)
                    h = dt.datetime.fromisoformat(str(o.get("horodatage", ""))[:19])
                except (ValueError, TypeError):
                    continue
                if h < limite:
                    continue
                total += 1
                for c in champs:
                    v = str(o.get(c, "-"))[:60]
                    cptr[c][v] = cptr[c].get(v, 0) + 1
    except OSError as e:
        return "[journal illisible : %s]" % e.strerror
    sortie = ["%s : %d evenements sur %s h" % (os.path.basename(p), total, s.get("depuis_h", 168))]
    for c, d in cptr.items():
        top = sorted(d.items(), key=lambda x: -x[1])[:10]
        sortie.append("  %s : %s" % (c, ", ".join("%s=%d" % kv for kv in top) or "-"))
    return "\n".join(sortie)


def src_http_local(s, conf):
    u = s["url"]
    if not re.match(r"^http://(127\.0\.0\.1|localhost)(:\d+)?/", u):
        return "[source refusee : seule l'adresse locale est autorisee]"
    try:
        with urllib.request.urlopen(u, timeout=10) as r:      # GET sans jeton : /sante etc.
            return "GET %s -> %s" % (u, r.read(4000).decode("utf-8", "replace"))
    except (OSError, ValueError) as e:
        return "GET %s -> erreur : %s" % (u, e)


def src_systemd_etat(s, conf):
    """Unites en echec + liste des timers si-* (lecture, commandes fixes)."""
    sortie = []
    for titre, cmd in (("Unites en echec", ["systemctl", "list-units", "--failed", "--plain", "--no-legend", "--no-pager"]),
                       ("Timers si-*", ["systemctl", "list-timers", "si-*", "--all", "--plain", "--no-legend", "--no-pager"])):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            sortie.append("%s :\n%s" % (titre, r.stdout.strip() or "(aucune)"))
        except (OSError, subprocess.SubprocessError) as e:
            sortie.append("%s : erreur %s" % (titre, e))
    return "\n".join(sortie)


SOURCES = {"kb_nouveautes": src_kb_nouveautes, "liste_dossier": src_liste_dossier, "fichier": src_fichier,
           "jsonl_stats": src_jsonl_stats, "http_local": src_http_local, "systemd_etat": src_systemd_etat}


def construire_contexte(sources, conf, plafond):
    morceaux = []
    for s in sources or []:
        try:
            morceaux.append(SOURCES[s["type"]](s, conf))
        except (KeyError, ValueError, TypeError) as e:
            morceaux.append("[source %s invalide : %s]" % (s.get("type"), e))
    ctx = expurger("\n\n".join(morceaux))
    if len(ctx) > plafond:
        ctx = ctx[:plafond] + "\n[... tronque a %d caracteres ...]" % plafond
    return ctx


# ----------------------------------------------------------------------------- gardes (pointe, verrou, GPU, cellule)
def en_pointe(conf, now):
    p = conf["pointe"]
    if not p.get("actif"):
        return 0
    if now.isoweekday() not in p["jours"]:
        return 0
    m = now.hour * 60 + now.minute
    if hm(p["de"]) <= m < hm(p["a"]):
        return (hm(p["a"]) - m) * 60          # secondes restantes
    return 0


def occupation_gpu():
    """Pourcentage d'occupation lu dans sysfs (carte AMD) ; None si indisponible."""
    vals = []
    for f in glob.glob("/sys/class/drm/card*/device/gpu_busy_percent"):
        try:
            with open(f) as fh:
                vals.append(int(fh.read().strip()))
        except (OSError, ValueError):
            pass
    return max(vals) if vals else None


def cellule_libre(conf):
    try:
        with urllib.request.urlopen(conf["api"] + "/sante", timeout=5) as r:
            d = json.loads(r.read().decode())
        f = d.get("file", {})
        return d.get("statut") == "ok" and f.get("en_cours", 0) == 0 and f.get("en_attente", 0) == 0, d
    except (OSError, ValueError) as e:
        return None, str(e)


def attendre_conditions(conf, tache, forcer, dry, jr):
    """Retourne None si on peut lancer, sinon le motif d'abandon."""
    debut = time.time()
    pointe = conf["pointe"]
    while not forcer:
        reste = en_pointe(conf, maintenant())
        if not reste:
            break
        if dry:
            print("[dry-run] heure de pointe (%s-%s) : le run %s." % (pointe["de"], pointe["a"], "attendrait" if pointe.get("action") == "attendre" else "serait saute"))
            break
        if pointe.get("action") != "attendre" or time.time() - debut + reste > conf["attente_max_s"]:
            return "pointe"
        time.sleep(min(reste, 300) + 1)
    g = conf["gpu"]
    t0 = time.time()
    while g.get("verifier") and not forcer:
        occ = occupation_gpu()
        libre, _ = cellule_libre(conf)
        if dry:
            print("[dry-run] GPU occupation=%s %% (seuil %s) ; cellule libre=%s" % (occ, g["occupation_max_pct"], libre))
            break
        if (occ is None or occ <= g["occupation_max_pct"]) and libre is not False:
            break
        if time.time() - t0 > g["attente_max_s"]:
            return "gpu_occupe"
        time.sleep(60)
    return None


class Verrou:
    def __init__(self, chemin, attente_s):
        self.chemin, self.attente_s, self.fd = chemin, attente_s, None

    def __enter__(self):
        self.fd = open(self.chemin, "a+")
        t0 = time.time()
        while True:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except OSError:
                if time.time() - t0 > self.attente_s:
                    raise TimeoutError("verrou occupe (un autre run est en cours)")
                time.sleep(15)

    def __exit__(self, *a):
        try:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            self.fd.close()
        except OSError:
            pass


# ----------------------------------------------------------------------------- appel de l'essaim
CADRE = ("Cadre impose : tu fais uniquement de la LECTURE et de la SYNTHESE en francais. Tu n'executes ni ne proposes d'executer "
         "aucune commande ; tu n'inventes rien : ce qui n'est pas dans les donnees fournies est note « non renseigne ». "
         "Reste factuel et concis.\n\n")


def appeler_essaim(conf, jeton, taches, delai):
    corps = json.dumps({"demandeur": "si-planif", "taches": taches}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(conf["api"] + "/v1/essaim", data=corps, method="POST",
                                 headers={"Authorization": "Bearer " + jeton, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=delai) as r:
        return json.loads(r.read().decode("utf-8"))


def rendre_resultat(r):
    if r.get("statut") != "ok":
        return "(echec : statut=%s, raison=%s)" % (r.get("statut"), r.get("raison", "-"))
    if isinstance(r.get("sortie"), (dict, list)):
        return "```json\n%s\n```" % json.dumps(r["sortie"], ensure_ascii=False, indent=1)
    return str(r.get("texte") or r.get("sortie") or "").strip()


def preparer_taches(t, conf):
    """Retourne la liste des lots (chaque lot <= essaim_max taches) et le nombre d'elements."""
    diffusion = t.get("diffusion", "local")
    if diffusion == "cloud-ok" and not conf["cloud_ok_autorise"]:
        diffusion = "local"                                    # la config globale prime : jamais de cloud sans autorisation
    base = {"diffusion": diffusion}
    for k in ("role", "lourd", "budget", "delai_s"):
        if k in t:
            base[k] = t[k]
    plafond = int(conf["contexte_max_car"])
    elements = []
    if t.get("mode") == "par_element":
        liste = charger_json(t["checklist"])
        for e in liste.get("elements", []):
            ctx = construire_contexte(e.get("sources", []), conf, plafond)
            p = CADRE + "%s\n\nControle : %s - %s\nQuestion : %s\n\nDonnees disponibles :\n%s" % (
                t.get("prompt", ""), e.get("id", "?"), e.get("controle", ""), e.get("question", ""), ctx or "(aucune)")
            x = dict(base, id=str(e.get("id", len(elements) + 1)), prompt=p)
            elements.append(x)
    else:
        ctx = construire_contexte(t.get("sources", []), conf, plafond)
        elements.append(dict(base, id=t["nom"], prompt=CADRE + t["prompt"],
                             contexte="Donnees disponibles :\n" + ctx if ctx else ""))
    n = max(1, min(int(conf["essaim_max"]), 8))
    return [elements[i:i + n] for i in range(0, len(elements), n)], len(elements)


# ----------------------------------------------------------------------------- depot (fichier / mail)
def deposer_fichier(conf, t, md, now):
    d = pathlib.Path(conf["dossier_sortie"]) / t["nom"]
    d.mkdir(parents=True, exist_ok=True)
    f = d / (now.strftime("%Y%m%d-%H%M") + ".md")
    f.write_text(md, encoding="utf-8")
    n = int(conf["retention_fichiers"])
    if n > 0:                                                  # purge de NOS propres fichiers datés uniquement
        anciens = sorted(x for x in d.glob("*.md") if re.match(r"^\d{8}-\d{4}\.md$", x.name))
        for x in anciens[:-n]:
            try:
                x.unlink()
            except OSError:
                pass
    return str(f)


def envoyer_mail(conf, t, niveau, md, chemin_fichier):
    m = conf["mail"]
    titre = t.get("sortie", {}).get("sujet") or t.get("description") or t["nom"]
    msg = EmailMessage()
    msg["Subject"] = "[ENT][%s][IA-LOCALE] %s" % (niveau, titre)
    msg["From"], msg["To"] = m["expediteur"], m["destinataire"]
    corps = md if len(md) <= m["max_car"] else md[: m["max_car"]] + "\n\n[... tronque ; texte complet : %s]" % chemin_fichier
    msg.set_content(corps + ("\n\n-- \nGenere par si-planif sur %s. Fichier : %s" % (socket.gethostname(), chemin_fichier or "(non ecrit)")))
    with smtplib.SMTP(m["serveur"], int(m["port"]), timeout=30) as s:   # sans TLS, sans authentification : jamais de secret
        s.send_message(msg)


# ----------------------------------------------------------------------------- commande lancer
def cmd_lancer(a):
    conf = charger_conf(a.conf)
    taches = charger_taches(conf)
    if a.nom not in taches:
        print("Tache inconnue : %s (voir : si_planif.py liste)" % a.nom, file=sys.stderr)
        return 2
    chemin, t = taches[a.nom]
    jr = Journal(conf["dossier_sortie"], a.dry_run)
    err = [t["_erreur"]] if "_erreur" in t else valider_tache(t, a.nom)
    if err:
        print("Tache invalide : " + " ; ".join(err), file=sys.stderr)
        jr.ecrire(a.nom, "invalide", detail=err)
        return 2
    if not t.get("actif", True) and not a.forcer:
        print("Tache inactive (actif=false) : rien a faire.")
        jr.ecrire(a.nom, "inactive")
        return 0
    now = maintenant()
    t0 = time.time()
    if not a.dry_run:
        os.makedirs(conf["dossier_sortie"], exist_ok=True)
    verrou = None if a.dry_run else Verrou(os.path.join(conf["dossier_sortie"], ".verrou"), conf["attente_max_s"])
    try:
        if verrou:
            verrou.__enter__()
        motif = attendre_conditions(conf, t, a.forcer, a.dry_run, jr)
        if motif:
            print("Run abandonne (%s) : sera relance par le prochain declenchement." % motif)
            jr.ecrire(a.nom, "reporte", motif=motif)
            return 0
        lots, n = preparer_taches(t, conf)
        diff = lots[0][0]["diffusion"] if lots and lots[0] else "local"
        if a.dry_run:
            print("[dry-run] tache=%s mode=%s role=%s diffusion=%s elements=%d lots=%d" % (a.nom, t.get("mode", "unique"), t.get("role", "-"), diff, n, len(lots)))
            for lot in lots:
                for x in lot:
                    print("[dry-run]   id=%s prompt+contexte=%d car. (apercu : %s...)" % (x["id"], len(x["prompt"]) + len(x.get("contexte", "")), x["prompt"][len(CADRE):len(CADRE) + 90].replace("\n", " ")))
            print("[dry-run] aucun appel API, aucun fichier, aucun mail.")
            jr.ecrire(a.nom, "dry-run", elements=n)
            return 0
        jeton = open(conf["jeton_fichier"], "r", encoding="utf-8").read().strip()
        jr.ecrire(a.nom, "demarre", elements=n, diffusion=diff)
        sections, erreurs, routes = [], 0, {}
        for lot in lots:
            rep = appeler_essaim(conf, jeton, lot, int(t.get("delai_total_s", 3600)))
            for x, r in zip(lot, rep.get("resultats", [])):
                if r.get("statut") != "ok":
                    erreurs += 1
                routes[r.get("route", "?")] = routes.get(r.get("route", "?"), 0) + 1
                sections.append((x["id"], rendre_resultat(r)))
        niveau = "INFO" if erreurs == 0 else ("AVERTISSEMENT" if erreurs < n else "ERREUR")
        duree = round(time.time() - t0, 1)
        corps = ["# %s" % (t.get("description") or t["nom"]),
                 "", "- Tache : `%s` - date : %s - duree : %s s - route : %s - erreurs : %d/%d" % (
                     t["nom"], now.strftime("%d/%m/%Y %H:%M"), duree, ", ".join("%s=%d" % kv for kv in routes.items()) or "-", erreurs, n),
                 "- Genere par si-planif (essaim local, lecture et synthese seules). A relire : sortie d'un modele, non verifiee.", ""]
        if t.get("mode") == "par_element":
            for i, c in sections:
                corps += ["## %s" % i, "", expurger(c), ""]
        else:
            corps += [expurger(sections[0][1]) if sections else "(aucun resultat)", ""]
        md = "\n".join(corps)
        so = t.get("sortie", {})
        chemin_f = ""
        if so.get("fichier", True) and not a.sans_fichier:
            chemin_f = deposer_fichier(conf, t, md, now)
        mail_ok = None
        if so.get("mail", False) and not a.sans_mail and conf["mail"]["actif"]:
            try:
                envoyer_mail(conf, t, niveau, md, chemin_f)
                mail_ok = True
            except (OSError, smtplib.SMTPException) as e:
                mail_ok = False
                print("Mail non envoye : %s" % e, file=sys.stderr)
        jr.ecrire(a.nom, "termine" if erreurs == 0 else "termine_avec_erreurs", niveau=niveau, duree_s=duree, routes=routes,
                  erreurs=erreurs, fichier=chemin_f, mail=mail_ok, taille=len(md))
        print("Termine : %s (%s) fichier=%s mail=%s" % (a.nom, niveau, chemin_f or "-", mail_ok))
        return 0 if erreurs < n else 1
    except TimeoutError as e:
        jr.ecrire(a.nom, "reporte", motif="verrou")
        print(str(e))
        return 0
    except (OSError, ValueError, urllib.error.URLError) as e:
        jr.ecrire(a.nom, "echec", erreur=type(e).__name__, detail=str(e)[:200])
        print("ECHEC : %s" % e, file=sys.stderr)
        return 1
    finally:
        if verrou:
            verrou.__exit__()


# ----------------------------------------------------------------------------- autres commandes
def cmd_liste(a):
    conf = charger_conf(a.conf)
    for nom, (f, t) in charger_taches(conf).items():
        print("%-28s actif=%-5s mode=%-11s %s | %s" % (nom, t.get("actif", True), t.get("mode", "unique"), t.get("planification", "-"), t.get("description", t.get("_erreur", ""))))
    return 0


def cmd_valider(a):
    conf = charger_conf(a.conf)
    rc = 0
    for nom, (f, t) in charger_taches(conf).items():
        if a.nom and a.nom != nom:
            continue
        err = [t["_erreur"]] if "_erreur" in t else valider_tache(t, nom)
        print("%-28s %s" % (nom, "OK" if not err else "ERREUR : " + " ; ".join(err)))
        rc |= bool(err)
    return rc


def cmd_timer(a):
    """Imprime l'unite timer d'une tache (source unique : le champ planification du JSON)."""
    conf = charger_conf(a.conf)
    f, t = charger_taches(conf).get(a.nom, (None, None))
    if not t or "planification" not in t:
        print("Tache ou champ planification absent : %s" % a.nom, file=sys.stderr)
        return 2
    print("# 09/12/2026 (demande de l’administrateur) - genere par si_planif.py timer %s\n[Unit]\nDescription=SI-IA planif : %s\n\n[Timer]\n"
          "OnCalendar=%s\nUnit=si-planif@%s.service\nPersistent=true\nRandomizedDelaySec=0\nAccuracySec=1min\n\n[Install]\nWantedBy=timers.target"
          % (a.nom, t.get("description", a.nom), t["planification"], a.nom))
    return 0


def main():
    ap = argparse.ArgumentParser(description="Ordonnanceur de taches de fond de l'IA locale (essaim si-team)")
    ap.add_argument("--conf", default=os.environ.get("SI_PLANIF_CONF", CONF_DEFAUT))
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("lancer")
    p.add_argument("nom")
    p.add_argument("--dry-run", "--simuler", dest="dry_run", action="store_true", help="aucun appel API, fichier, mail ni journal disque")
    p.add_argument("--sans-mail", "-SansMail", action="store_true")
    p.add_argument("--sans-fichier", action="store_true")
    p.add_argument("--forcer", action="store_true", help="ignore heures de pointe, GPU occupe et tache inactive")
    sp.add_parser("liste")
    p = sp.add_parser("valider")
    p.add_argument("nom", nargs="?")
    p = sp.add_parser("timer")
    p.add_argument("nom")
    a = ap.parse_args()
    return {"lancer": cmd_lancer, "liste": cmd_liste, "valider": cmd_valider, "timer": cmd_timer}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
