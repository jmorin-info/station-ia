"""si-runner : exécution encadrée (niveau N3) des actions d'un dossier de changement APPROUVÉ par un humain.

Principes (dossier d'architecture §0, §8.2, §8.3 ; docs/runner.md) :
- le runner n'exécute QUE des actions du CATALOGUE déclaratif (/etc/si-ia/runner/actions/*.yaml, copie root) ; jamais
  une commande libre écrite par un modèle ;
- une action n'est exécutée que si elle figure dans un dossier de changement (80_MEMOIRE_OPERATIONNELLE/decisions/
  chg-*.md) dont la décision humaine (fichier .decision-humaine.md écrit par l'interface de gestion) est « approuve »,
  avec la même empreinte SHA-256 que le dossier, le nombre d'approbations requis (double validation pour les actions
  critiques) et un aperçu (dry-run) enregistré dans le dossier avant l'approbation ;
- déclenchement HUMAIN uniquement : « sudo si-runner executer » depuis un terminal (TTY, hors Claude Code) ou demande
  de l'interface ; dans les deux cas un code TOTP du déclencheur (et du second validateur si double validation),
  qu'aucun agent ne peut produire ;
- mode « simulation » par défaut (runner.yaml) : pré-contrôles, sauvegarde et aperçu seulement ;
- interdits EXEMPLE (/etc/si-ia/runner/interdits.yaml) vérifiés sur le catalogue ET sur les valeurs des paramètres ;
- plages horaires, plafonds, sauvegarde préalable obligatoire, contrôle après, retour arrière ;
- secrets résolus au dernier moment (vault://runner/<chemin>#<champ> via OpenBao AppRole, ou cred://<nom> via
  systemd-creds), masqués dans toute sortie ;
- journal append-only chaîné par empreinte (/var/log/si-runner/journal.jsonl, attribut +a, copie syslog) ;
- kill switch : /etc/si-ia/runner/ARRET (sudo si-runner arret) vérifié avant chaque opération + révocation du jeton.

Bibliothèque standard + PyYAML (paquet python3-yaml) : exécuté par /usr/bin/python3 -I depuis une copie root
(/usr/local/lib/si-ia/si_runner.py).
"""
import argparse
import base64
import datetime as dt
import fcntl
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import pathlib
import pwd
import re
import secrets
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

import yaml

ENV_FILE = "/etc/si-ia/si-ia.env"
ETC = pathlib.Path("/etc/si-ia/runner")
CONF_F = ETC / "runner.yaml"
CATALOGUE = ETC / "actions"
INTERDITS_F = ETC / "interdits.yaml"
TOTP_DIR = ETC / "totp"
ARRET = ETC / "ARRET"
LIB = pathlib.Path("/usr/local/lib/si-ia/runner")
VAR = pathlib.Path("/var/lib/si-runner")
SAUV = VAR / "sauvegardes"
DEM_ROOT = VAR / "demandes"
ETAT = VAR / "etat"
JOURNAL_F = pathlib.Path("/var/log/si-runner/journal.jsonl")
RUNNER_USER = "si-runner"
SERVICE = "si-runner-demandes.service"
SUFFIXE_HUMAIN = ".decision-humaine.md"
MASQUE = "‹SECRET›"
MAX_REPONSE = 8 * 1024 * 1024
RX_ID = re.compile(r"^chg-\d{8}-\d{6}-[0-9a-f]{4}$")
RX_ACTION = re.compile(r"^[a-z0-9][a-z0-9-]{2,60}$")
RX_NONCE = re.compile(r"^[0-9a-f]{32}$")
RX_VAULT = re.compile(r"^vault://(runner/[a-z0-9][a-z0-9/_.-]{0,150})#([A-Za-z0-9_.-]{1,64})$")
RX_CRED = re.compile(r"^cred://([A-Za-z0-9_.-]{1,64})$")
RX_T = re.compile(r"\{\{\s*([pcrs])\.([A-Za-z0-9_.\[\]-]+)\s*(?:\|\s*(url|maj|min))?\s*\}\}")
# verbes interdits dans les opérations WinRM des étapes de LECTURE (pré-contrôles, sauvegarde, aperçu, contrôle)
RX_ECRITURE_PS = re.compile(
    r"(?i)\b(?:Set|Remove|Restart|Stop|New|Disable|Enable|Clear|Rename|Move|Add|Install|Uninstall|Suspend|Resume|"
    r"Reset|Update|Register|Unregister|Grant|Revoke|Copy)-[A-Za-z]+|\bOut-File\b|\bStart-(?!Sleep\b)[A-Za-z]+|"
    r"\bInvoke-(?:Expression|WebRequest|RestMethod|Command|Item)\b|\biex\b|gpupdate|shutdown|\bsc(?:\.exe)?\s+"
    r"(?:stop|start|config|delete)|\bnet\s+(?:stop|start|user|localgroup)|\breg(?:\.exe)?\s+(?:add|delete|import)")
ETAPES = ("precontroles", "sauvegarde", "apercu", "execution", "controle", "retour_arriere")
ETAPES_LECTURE = ("precontroles", "sauvegarde", "apercu", "controle")
TYPES_OP = ("http", "winrm", "attendre_que", "resume", "verifier")
CRITICITES = ("faible", "moyenne", "haute", "critique")
NIVEAU_RISQUE = {"faible": "faible", "moyenne": "moyen", "haute": "élevé", "critique": "critique"}
JOURS = {"lun": 0, "mar": 1, "mer": 2, "jeu": 3, "ven": 4, "sam": 5, "dim": 6}
ABSENT = object()


class Refus(Exception):
    """Refus d'exécuter (le message ne contient jamais de secret)."""


class EchecEtape(Exception):
    """Une opération ou une vérification a échoué pendant une étape."""


# --- configuration ------------------------------------------------------------------------------------------------

def _env(path):
    d = {}
    try:
        with open(path, encoding="utf-8") as f:
            for ligne in f:
                ligne = ligne.strip()
                if ligne and not ligne.startswith("#") and "=" in ligne:
                    k, v = ligne.split("=", 1)
                    d[k.strip()] = re.sub(r"\s+#.*$", "", v).strip().strip('"').strip("'")
    except OSError:
        pass
    return d


CFG = _env(ENV_FILE)
SI_ROOT = pathlib.Path(CFG.get("SI_ROOT") or "/srv/si-kb")
DECISIONS = SI_ROOT / "80_MEMOIRE_OPERATIONNELLE" / "decisions"
CHANGEMENTS = SI_ROOT / "80_MEMOIRE_OPERATIONNELLE" / "changements" / "runner"
ADM_RUN = SI_ROOT / "99_ADMIN" / "runner"
DEM_UI = ADM_RUN / "demandes"
SIMULATIONS = ADM_RUN / "simulations"
VALIDATIONS_UI = SI_ROOT / "99_ADMIN" / "ui" / "validations.jsonl"


def charger_yaml(p):
    with open(p, encoding="utf-8") as f:
        d = yaml.safe_load(f) or {}
    if not isinstance(d, dict):
        raise Refus(f"{p} : contenu YAML inattendu")
    return d


def conf():
    try:
        c = charger_yaml(CONF_F)
    except (OSError, yaml.YAMLError) as e:
        raise Refus(f"configuration {CONF_F} illisible ({type(e).__name__}) : sudo ./install.sh 77") from None
    c.setdefault("mode", "simulation")
    if c["mode"] not in ("simulation", "reel"):
        raise Refus("runner.yaml : mode doit valoir « simulation » ou « reel »")
    return c


def interdits():
    try:
        d = charger_yaml(INTERDITS_F)
    except (OSError, yaml.YAMLError) as e:
        raise Refus(f"liste des interdits {INTERDITS_F} illisible ({type(e).__name__}) : refus par prudence") from None
    for cle in ("motifs_catalogue", "motifs_valeurs", "hotes_interdits", "services_interdits"):
        d.setdefault(cle, [])
    return d


def maintenant():
    return dt.datetime.now().astimezone()


def iso(t=None):
    return (t or maintenant()).isoformat(timespec="seconds")


def sha256_octets(b):
    return hashlib.sha256(b).hexdigest()


def sha256_fichier(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _date(v):
    if isinstance(v, dt.datetime):
        return v if v.tzinfo else v.astimezone()
    if isinstance(v, dt.date):
        return dt.datetime(v.year, v.month, v.day).astimezone()
    try:
        d = dt.datetime.fromisoformat(str(v).strip().replace(" ", "T", 1))
        return d if d.tzinfo else d.astimezone()
    except ValueError:
        return None


def front_matter(texte):
    if texte.startswith("---"):
        fin = texte.find("\n---", 3)
        if fin > 0:
            try:
                fm = yaml.safe_load(texte[3:fin]) or {}
            except yaml.YAMLError:
                fm = {}
            corps = texte[fin + 4:]
            corps = corps[corps.find("\n") + 1:] if "\n" in corps else ""
            return (fm if isinstance(fm, dict) else {}), corps
    return {}, texte


def ecrire_atomique(p, texte, mode=0o640):
    p = pathlib.Path(p)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f".{p.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.write(texte)
    os.chmod(tmp, mode)
    os.replace(tmp, p)
    return p


def compte_courant():
    return pwd.getpwuid(os.getuid()).pw_name


# --- masquage des secrets -----------------------------------------------------------------------------------------

class Masque:
    def __init__(self):
        self.valeurs = set()

    def ajouter(self, v):
        if isinstance(v, str) and len(v) >= 4:
            self.valeurs.add(v)

    def ajouter_obj(self, o):
        if isinstance(o, dict):
            for x in o.values():
                self.ajouter_obj(x)
        elif isinstance(o, list):
            for x in o:
                self.ajouter_obj(x)
        elif isinstance(o, str) and len(o) >= 8:
            self.valeurs.add(o)

    def texte(self, s):
        s = str(s)
        for v in sorted(self.valeurs, key=len, reverse=True):
            s = s.replace(v, MASQUE)
        return s

    def obj(self, o):
        if not self.valeurs:
            return o
        return json.loads(self.texte(json.dumps(o, ensure_ascii=False, default=str)))


# --- journal append-only chaîné -----------------------------------------------------------------------------------

def _canon(d):
    return json.dumps(d, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


class Journal:
    """Une ligne JSON par événement ; « prec » = empreinte de la ligne précédente, « empreinte » =
    SHA-256(prec + JSON canonique de l'événement). Toute ligne modifiée, retirée ou insérée casse la chaîne."""

    def __init__(self, f=JOURNAL_F, masque=None, syslog=True):
        self.f = pathlib.Path(f)
        self.masque = masque or Masque()
        self.syslog = syslog

    def ecrire(self, **ev):
        ev = self.masque.obj({"horodatage": iso(), "compte": compte_courant(), **ev})
        with open(self.f, "ab+") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            prec = self._derniere_empreinte(fh)
            emp = sha256_octets((prec + _canon(ev)).encode("utf-8"))
            fh.write((_canon({**ev, "prec": prec, "empreinte": emp}) + "\n").encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        if not self.syslog:
            return emp
        try:
            subprocess.run(["logger", "-t", "si-runner", "-p", "auth.notice", _canon({**ev, "empreinte": emp})[:3500]],
                           timeout=5, check=False)
        except (OSError, subprocess.SubprocessError):
            pass
        return emp

    @staticmethod
    def _derniere_empreinte(fh):
        fh.seek(0, 2)
        n = fh.tell()
        if n == 0:
            return "0" * 64
        fh.seek(max(0, n - 262144))
        lignes = [x for x in fh.read().split(b"\n") if x.strip()]
        try:
            return json.loads(lignes[-1].decode("utf-8"))["empreinte"]
        except (IndexError, ValueError, KeyError):
            raise Refus("journal du runner illisible (dernière ligne) : vérifier « si-runner journal --verifier »") from None

    def verifier(self):
        prec, n = "0" * 64, 0
        with open(self.f, "rb") as fh:
            for i, brut in enumerate(fh, 1):
                if not brut.strip():
                    continue
                d = json.loads(brut.decode("utf-8"))
                emp, p = d.pop("empreinte", ""), d.pop("prec", "")
                if p != prec:
                    return False, f"ligne {i} : chaînage rompu (prec attendu {prec[:12]}…)", n
                if sha256_octets((p + _canon(d)).encode("utf-8")) != emp:
                    return False, f"ligne {i} : empreinte incorrecte (ligne modifiée)", n
                prec, n = emp, n + 1
        return True, f"{n} événement(s), chaîne intègre, dernière empreinte {prec}", n

    def evenements(self):
        try:
            with open(self.f, encoding="utf-8") as fh:
                for brut in fh:
                    try:
                        yield json.loads(brut)
                    except ValueError:
                        continue
        except OSError:
            return


# --- TOTP (RFC 6238) : facteur humain du déclenchement ---------------------------------------------------------------

def totp(secret_b32, t=None, pas=30, chiffres=6):
    cle = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    compteur = int((time.time() if t is None else t) // pas)
    h = hmac.new(cle, struct.pack(">Q", compteur), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    v = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** chiffres)
    return str(v).zfill(chiffres)


def verifier_totp(nom, code):
    """Vérifie le code (fenêtre ±30 s) et interdit sa réutilisation. Réservé au compte si-runner ou à root."""
    if not re.fullmatch(r"[a-z0-9._-]{1,64}", nom or "") or not re.fullmatch(r"\d{6}", str(code or "")):
        return False
    try:
        graine = (TOTP_DIR / nom).read_text(encoding="utf-8").strip()
    except OSError:
        return False
    maintenant_s = time.time()
    etat_f = ETAT / "totp-utilises.json"
    with open(ETAT / "totp.lock", "a") as verrou:
        fcntl.flock(verrou, fcntl.LOCK_EX)
        try:
            utilises = json.loads(etat_f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            utilises = {}
        for d in (-1, 0, 1):
            c = int(maintenant_s // 30) + d
            if hmac.compare_digest(totp(graine, c * 30), str(code)):
                if c <= int(utilises.get(nom, 0)):
                    return False                         # code déjà utilisé (rejeu)
                utilises[nom] = c
                ecrire_atomique(etat_f, json.dumps(utilises), 0o600)
                return True
    return False


# --- interdits, paramètres, plages --------------------------------------------------------------------------------

def _motifs(liste):
    out = []
    for x in liste or []:
        if isinstance(x, str):
            out.append((re.compile(x), x))
        elif isinstance(x, dict) and x.get("motif"):
            out.append((re.compile(str(x["motif"])), str(x.get("raison") or x["motif"])))
    return out


def valider_parametres(action, bruts, intd):
    defs = action.get("parametres") or {}
    inconnus = set(bruts) - set(defs)
    if inconnus:
        raise Refus(f"paramètre(s) inconnu(s) pour {action['nom']} : {', '.join(sorted(inconnus))}")
    out = {}
    hotes, valeurs = _motifs(intd["hotes_interdits"]), _motifs(intd["motifs_valeurs"])
    services = [(str(s.get("nom") if isinstance(s, dict) else s).lower(),
                 str(s.get("raison", "service interdit") if isinstance(s, dict) else "service interdit"))
                for s in intd["services_interdits"]]
    for nom, d in defs.items():
        v = bruts.get(nom, d.get("defaut"))
        if v is None or v == "":
            if d.get("obligatoire", True):
                raise Refus(f"paramètre obligatoire absent : {nom}")
            continue
        t = d.get("type")
        if t == "chaine":
            v = str(v)
            if len(v) > int(d.get("longueur_max", 200)) or not re.fullmatch(str(d["motif"]), v):
                raise Refus(f"{nom} : valeur refusée (motif {d['motif']})")
        elif t == "entier":
            try:
                v = int(str(v))
            except ValueError:
                raise Refus(f"{nom} : entier attendu") from None
            if v < int(d.get("min", -2 ** 31)) or v > int(d.get("max", 2 ** 31)):
                raise Refus(f"{nom} : hors bornes [{d.get('min')} ; {d.get('max')}]")
        elif t == "booleen":
            s = str(v).strip().lower()
            if s not in ("true", "false", "oui", "non", "yes", "no", "1", "0"):
                raise Refus(f"{nom} : booléen attendu")
            v = s in ("true", "oui", "yes", "1")
        elif t == "choix":
            v = str(v)
            if v not in [str(x) for x in d.get("valeurs") or []]:
                raise Refus(f"{nom} : valeur hors liste {d.get('valeurs')}")
        elif t == "nom_hote":
            v = str(v).strip().upper()
            if not re.fullmatch(r"[A-Z0-9][A-Z0-9-]{0,14}", v):
                raise Refus(f"{nom} : nom NetBIOS attendu (15 caractères max., sans domaine)")
            for rx, raison in hotes:
                if rx.search(v):
                    raise Refus(f"{nom} = {v} : hôte interdit ({raison})")
        elif t == "nom_service":
            v = str(v).strip()
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", v):
                raise Refus(f"{nom} : nom de service Windows attendu")
            for s, raison in services:
                if re.fullmatch(re.escape(s).replace(r"\*", ".*"), v.lower()):
                    raise Refus(f"{nom} = {v} : {raison}")
        elif t == "ipv4_reseau":
            try:
                net = ipaddress.IPv4Network(str(v).strip(), strict=True)
            except ValueError:
                raise Refus(f"{nom} : réseau IPv4 attendu (ex. 198.18.10.12/32, adresse de réseau exacte)") from None
            pmin, pmax = int(d.get("prefixe_min", 16)), int(d.get("prefixe_max", 32))
            if not pmin <= net.prefixlen <= pmax or net.is_multicast or net.is_loopback or net.is_unspecified \
                    or net.network_address.is_reserved:
                raise Refus(f"{nom} : réseau refusé (préfixe /{pmin} à /{pmax}, ni 0.0.0.0, ni multicast)")
            v = str(net)
            out[f"{nom}_masque"] = f"{net.network_address} {net.netmask}"
        else:
            raise Refus(f"{nom} : type de paramètre inconnu {t}")
        if isinstance(v, str):
            for rx, raison in valeurs:
                if rx.search(v):
                    raise Refus(f"{nom} : valeur interdite ({raison})")
        out[nom] = v
    return out


def _jours(spec):
    if spec == "tous":
        return set(range(7))
    out = set()
    for morceau in spec.split(","):
        if "-" in morceau:
            a, b = morceau.split("-", 1)
            if a not in JOURS or b not in JOURS:
                raise Refus(f"plage horaire : jour inconnu dans « {spec} »")
            i = JOURS[a]
            while True:
                out.add(i)
                if i == JOURS[b]:
                    break
                i = (i + 1) % 7
        elif morceau in JOURS:
            out.add(JOURS[morceau])
        else:
            raise Refus(f"plage horaire : jour inconnu dans « {spec} »")
    return out


def analyser_plage(p):
    m = re.fullmatch(r"\s*([a-z,-]+)\s+(\d{2}):(\d{2})-(\d{2}):(\d{2})\s*", str(p))
    if not m:
        raise Refus(f"plage horaire invalide « {p} » (attendu : « lun-ven 08:00-18:30 »)")
    debut, fin = int(m.group(2)) * 60 + int(m.group(3)), int(m.group(4)) * 60 + int(m.group(5))
    if not 0 <= debut < fin <= 1440:
        raise Refus(f"plage horaire invalide « {p} »")
    return _jours(m.group(1)), debut, fin


def dans_plage(plages, t=None):
    t = t or maintenant()
    minute = t.hour * 60 + t.minute
    for p in plages or []:
        jours, debut, fin = analyser_plage(p)
        if t.weekday() in jours and debut <= minute < fin:
            return True
    return False


# --- catalogue ----------------------------------------------------------------------------------------------------

def _ops(action):
    for etape in ETAPES:
        for op in (action.get("etapes") or {}).get(etape) or []:
            yield etape, op
            if isinstance(op, dict) and op.get("type") == "attendre_que":
                for cle in ("operation", "avant_chaque"):
                    if isinstance(op.get(cle), dict):
                        yield etape, op[cle]


def charger_action(nom, intd=None):
    if not RX_ACTION.fullmatch(str(nom)):
        raise Refus(f"nom d'action invalide : {nom}")
    f = CATALOGUE / f"{nom}.yaml"
    try:
        brut = f.read_bytes()
        a = yaml.safe_load(brut.decode("utf-8")) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        raise Refus(f"action {nom} absente ou illisible du catalogue ({type(e).__name__})") from None
    erreurs = valider_action(a, nom, intd or interdits())
    if erreurs:
        raise Refus(f"action {nom} invalide : " + " ; ".join(erreurs))
    a["_sha256"] = sha256_octets(brut)
    if a.get("criticite") == "critique":
        a["double_validation"] = True
    return a


def valider_action(a, nom, intd):
    e = []
    if not isinstance(a, dict):
        return ["contenu YAML inattendu"]
    if a.get("nom") != nom:
        e.append("« nom » différent du nom de fichier")
    for cle in ("description", "criticite", "cible", "parametres", "etapes", "plages_autorisees", "plafonds"):
        if cle not in a:
            e.append(f"clé obligatoire absente : {cle}")
    if a.get("criticite") not in CRITICITES:
        e.append(f"criticite parmi {CRITICITES}")
    et = a.get("etapes") or {}
    if set(et) - set(ETAPES):
        e.append(f"étapes inconnues : {sorted(set(et) - set(ETAPES))}")
    if not et.get("sauvegarde"):
        e.append("sauvegarde préalable obligatoire (étape « sauvegarde » vide)")
    if not et.get("execution"):
        e.append("étape « execution » vide")
    if not et.get("controle"):
        e.append("contrôle après obligatoire (étape « controle » vide)")
    if not et.get("retour_arriere") and not str(a.get("retour_arriere_note") or "").strip():
        e.append("retour arrière obligatoire (étape « retour_arriere » ou « retour_arriere_note » justifiée)")
    try:
        for p in a.get("plages_autorisees") or []:
            analyser_plage(p)
        if not a.get("plages_autorisees"):
            e.append("plages_autorisees vide")
    except Refus as x:
        e.append(str(x))
    pl = a.get("plafonds") or {}
    for cle in ("max_par_dossier", "max_par_jour"):
        if not isinstance(pl.get(cle), int) or pl.get(cle) < 1:
            e.append(f"plafonds.{cle} : entier ≥ 1 obligatoire")
    for n, d in (a.get("parametres") or {}).items():
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,40}", str(n)) or not isinstance(d, dict):
            e.append(f"paramètre {n} mal défini")
        elif d.get("type") == "chaine" and not d.get("motif"):
            e.append(f"paramètre {n} : « motif » obligatoire pour une chaîne")
    for nom_s, ref in (a.get("secrets") or {}).items():
        if not (str(ref).startswith("vault://runner/") or RX_CRED.match(str(ref))):
            e.append(f"secret {nom_s} : référence vault://runner/…#champ ou cred://nom attendue")
    for etape, op in _ops(a):
        if not isinstance(op, dict) or op.get("type") not in TYPES_OP or not op.get("nom"):
            e.append(f"{etape} : opération sans « nom » ou de type inconnu (types : {TYPES_OP})")
            continue
        if etape in ETAPES_LECTURE:
            if op["type"] == "http" and str(op.get("methode", "GET")).upper() != "GET" and not op.get("sans_effet"):
                e.append(f"{etape}/{op['nom']} : seule la méthode GET est admise en lecture (sinon « sans_effet: true » relu)")
            if op["type"] == "winrm" and RX_ECRITURE_PS.search(str(op.get("script") or "")):
                e.append(f"{etape}/{op['nom']} : commande d'écriture interdite dans une étape de lecture")
    texte = yaml.safe_dump(a.get("etapes") or {}, allow_unicode=True) + yaml.safe_dump(a.get("secrets") or {})
    for rx, raison in _motifs(intd["motifs_catalogue"]):
        if rx.search(texte):
            e.append(f"interdit EXEMPLE : {raison}")
    return e


def catalogue_noms():
    return sorted(p.stem for p in CATALOGUE.glob("*.yaml") if RX_ACTION.fullmatch(p.stem))


# --- gabarits et vérifications --------------------------------------------------------------------------------------

def chemin_valeur(obj, ch):
    for part in re.findall(r"[^.\[\]]+", ch):
        if isinstance(obj, list):
            try:
                obj = obj[int(part)]
            except (ValueError, IndexError):
                raise KeyError(ch) from None
        elif isinstance(obj, dict):
            if part not in obj:
                raise KeyError(ch)
            obj = obj[part]
        else:
            raise KeyError(ch)
    return obj


class Ctx:
    """Contexte d'une action : p = paramètres validés, c = cible (runner.yaml), r = résultats enregistrés,
    s = secrets (résolus à la première utilisation, masqués partout)."""

    def __init__(self, params, cible, secrets_def, resolveur, masque, secrets_fictifs=False):
        self.p, self.c, self.r = params, cible, {}
        self._sdef, self._sval, self._res, self.masque = secrets_def or {}, {}, resolveur, masque
        self.secrets_fictifs = secrets_fictifs

    def valeur(self, esp, ch):
        if esp == "p":
            return chemin_valeur(self.p, ch)
        if esp == "c":
            return chemin_valeur(self.c, ch)
        if esp == "r":
            return chemin_valeur(self.r, ch)
        if self.secrets_fictifs:
            return MASQUE
        if ch not in self._sdef:
            raise KeyError(f"s.{ch}")
        if ch not in self._sval:
            ref = rendre_params(self._sdef[ch], self.p)
            v = self._res(ref)
            self.masque.ajouter(v)
            self._sval[ch] = v
        return self._sval[ch]

    def rendre(self, v):
        if isinstance(v, dict):
            return {k: self.rendre(x) for k, x in v.items()}
        if isinstance(v, list):
            return [self.rendre(x) for x in v]
        if not isinstance(v, str):
            return v
        m = RX_T.fullmatch(v.strip())
        if m and not m.group(3):
            return self._un(m)

        def _sub(mm):
            x = self._un(mm)
            if mm.group(3) == "url":
                return urllib.parse.quote(str(x), safe="")
            if mm.group(3) == "maj":
                return str(x).upper()
            if mm.group(3) == "min":
                return str(x).lower()
            return "true" if x is True else "false" if x is False else str(x)
        return RX_T.sub(_sub, v)

    def _un(self, m):
        try:
            return self.valeur(m.group(1), m.group(2))
        except KeyError:
            raise EchecEtape(f"valeur indéfinie {{{{{m.group(1)}.{m.group(2)}}}}}") from None


def rendre_params(v, params):
    def _sub(m):
        if m.group(1) != "p":
            raise Refus("une référence de secret ne peut utiliser que des paramètres {{p.…}}")
        x = chemin_valeur(params, m.group(2))
        return urllib.parse.quote(str(x), safe="") if m.group(3) == "url" else str(x)
    return RX_T.sub(_sub, str(v))


def _egal(a, b):
    if isinstance(a, bool) or isinstance(b, bool):
        return str(a).lower() == str(b).lower()
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    return str(a) == str(b)


def _verif1(res, a, ctx):
    try:
        val = chemin_valeur(res, str(a.get("chemin", "")))
    except KeyError:
        val = ABSENT
    ch = a.get("chemin")
    if "existe" in a:
        return (val is not ABSENT) == bool(a["existe"]), f"{ch} : existence ≠ {a['existe']}"
    if val is ABSENT:
        return False, f"{ch} : absent de la réponse"
    if "egal" in a:
        x = ctx.rendre(a["egal"])
        return _egal(val, x), f"{ch} = {str(val)[:120]} (attendu {str(x)[:120]})"
    if "different" in a:
        x = ctx.rendre(a["different"])
        return not _egal(val, x), f"{ch} = {str(val)[:120]} (doit différer)"
    if "dans" in a:
        x = ctx.rendre(a["dans"])
        return any(_egal(val, y) for y in x), f"{ch} = {str(val)[:120]} (attendu parmi {x})"
    if "hors" in a:
        x = ctx.rendre(a["hors"])
        return not any(_egal(val, y) for y in x), f"{ch} = {str(val)[:120]} (interdit : {x})"
    if "motif" in a:
        return re.search(str(a["motif"]), str(val)) is not None, f"{ch} ne correspond pas au motif {a['motif']}"
    if "nombre" in a:
        n = len(val) if isinstance(val, (list, dict, str)) else -1
        return n == int(a["nombre"]), f"{ch} : {n} élément(s) (attendu {a['nombre']})"
    if "min" in a or "max" in a:
        try:
            f = float(val)
        except (TypeError, ValueError):
            return False, f"{ch} : nombre attendu"
        ok = ("min" not in a or f >= float(a["min"])) and ("max" not in a or f <= float(a["max"]))
        return ok, f"{ch} = {f} (bornes {a.get('min')} – {a.get('max')})"
    return False, f"{ch} : vérification sans critère"


def controler(res, attendus, ctx):
    for a in attendus or []:
        if "un_parmi" in a:
            essais = [_verif1(res, x, ctx) for x in a["un_parmi"]]
            if not any(ok for ok, _ in essais):
                return False, " ou ".join(m for _, m in essais)
            continue
        ok, msg = _verif1(res, a, ctx)
        if not ok:
            return False, msg
    return True, "ok"


def _dernier_json(texte):
    for ligne in reversed([x.strip() for x in str(texte or "").splitlines() if x.strip()]):
        if ligne[:1] in "{[":
            try:
                return json.loads(ligne)
            except ValueError:
                return None
    return None


def _krb5_conf():
    f = ETC / "krb5.conf"            # configuration Kerberos propre au runner (la station n'est pas jointe au domaine)
    return {"KRB5_CONFIG": str(f)} if f.exists() else {}


class _SansRedirection(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# --- coffre ---------------------------------------------------------------------------------------------------------

class Coffre:
    """Accès OpenBao par AppRole (identifiant livré par systemd-creds), jeton court révoqué en fin d'exécution."""

    def __init__(self, c, masque):
        self.c, self.masque = c.get("coffre") or {}, masque
        self.jeton = None

    def _requete(self, methode, chemin, corps=None):
        url = str(self.c.get("adresse") or "https://127.0.0.1:8200").rstrip("/") + chemin
        ctx = ssl.create_default_context(cafile=self.c.get("ca") or None) if url.startswith("https") else None
        entetes = {"Content-Type": "application/json"}
        if self.jeton:
            entetes["X-Vault-Token"] = self.jeton
        req = urllib.request.Request(url, data=json.dumps(corps).encode() if corps is not None else None,
                                     method=methode, headers=entetes)
        try:
            with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
                return json.loads(r.read(MAX_REPONSE) or b"{}")
        except urllib.error.HTTPError as e:
            raise Refus(f"coffre : HTTP {e.code} sur {chemin.split('/data/')[0]}…") from None
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise Refus(f"coffre injoignable ou scellé ({type(e).__name__})") from None

    def connexion(self):
        if self.jeton:
            return
        if ARRET.exists():
            raise Refus("kill switch actif (/etc/si-ia/runner/ARRET) : aucune résolution de secret")
        nom = str(self.c.get("approle_credential") or "approle-si-runner")
        cd = os.environ.get("CREDENTIALS_DIRECTORY")
        f = pathlib.Path(cd) / nom if cd else None
        if not f or not f.exists():
            raise Refus("identifiant AppRole du runner absent (sudo si-coffre approle si-runner, puis sudo ./install.sh 77)")
        d = json.loads(f.read_text(encoding="utf-8"))
        r = self._requete("POST", "/v1/auth/approle/login", {"role_id": d["role_id"], "secret_id": d["secret_id"]})
        self.jeton = r["auth"]["client_token"]
        self.masque.ajouter(self.jeton)
        ecrire_atomique(ETAT / "jeton.accessor", r["auth"].get("accessor", "") + "\n", 0o600)

    def lire(self, chemin, champ):
        self.connexion()
        montage = str(self.c.get("montage_kv") or "kv")
        r = self._requete("GET", f"/v1/{montage}/data/{chemin}")
        try:
            v = r["data"]["data"][champ]
        except (KeyError, TypeError):
            raise Refus(f"coffre : champ « {champ} » absent de {chemin}") from None
        return str(v)

    def revoquer(self):
        if self.jeton:
            try:
                self._requete("POST", "/v1/auth/token/revoke-self", {})
            except Refus:
                pass
            self.jeton = None
        try:
            (ETAT / "jeton.accessor").unlink()
        except OSError:
            pass


def resoudre_secret(ref, coffre):
    """vault://runner/<chemin>#<champ> (OpenBao) ou cred://<nom> (systemd-creds). Jamais d'affichage."""
    m = RX_VAULT.fullmatch(ref)
    if m:
        if ".." in m.group(1):
            raise Refus("référence de secret invalide")
        return coffre.lire(m.group(1), m.group(2))
    m = RX_CRED.fullmatch(ref)
    if m:
        cd = os.environ.get("CREDENTIALS_DIRECTORY")
        f = pathlib.Path(cd) / m.group(1) if cd else None
        if not f or not f.exists():
            raise Refus(f"identifiant systemd « {m.group(1)} » non chargé dans le service du runner")
        return f.read_text(encoding="utf-8").rstrip("\n")
    raise Refus("référence de secret non admise (vault://runner/…#champ ou cred://nom ; Vaultwarden : passer par OpenBao)")


# --- dossiers de changement -------------------------------------------------------------------------------------------

def chemin_dossier(nom):
    nom = str(nom).removesuffix(".md")
    if not RX_ID.fullmatch(nom):
        raise Refus(f"identifiant de dossier invalide : {nom} (attendu chg-AAAAMMJJ-HHMMSS-xxxx)")
    p = DECISIONS / f"{nom}.md"
    if not p.is_file() or p.is_symlink():
        raise Refus(f"dossier introuvable : {p}")
    return p


def lire_dossier(p):
    brut = p.read_bytes()
    texte = brut.decode("utf-8")
    fm, corps = front_matter(texte)
    if fm.get("type") != "dossier-changement":
        raise Refus("ce fichier n'est pas un dossier de changement (type: dossier-changement)")
    m = re.search(r"```yaml si-runner\n(.*?)\n```", corps, re.S)
    if not m:
        raise Refus("bloc d'exécution « ```yaml si-runner » absent du dossier")
    bloc = yaml.safe_load(m.group(1)) or {}
    if not isinstance(bloc, dict) or bloc.get("dossier_changement") != fm.get("id") or fm.get("id") != p.stem:
        raise Refus("bloc d'exécution incohérent avec l'identifiant du dossier")
    acts = bloc.get("actions")
    if not isinstance(acts, list) or not acts or not all(isinstance(x, dict) and x.get("action") for x in acts):
        raise Refus("bloc d'exécution : liste « actions » vide ou mal formée")
    return fm, corps, acts, sha256_octets(brut)


def approbations_requises(fm, actions_def):
    return 2 if fm.get("double_validation") or any(a.get("double_validation") for a in actions_def) else 1


def verifier_approbation(p, empreinte, requis, c):
    side = p.with_name(p.stem + SUFFIXE_HUMAIN)
    if not side.exists():
        raise Refus("aucune décision humaine enregistrée (interface de gestion → Décisions)")
    fs, _ = front_matter(side.read_text(encoding="utf-8"))
    if str(fs.get("decision") or "") != "approuve":
        raise Refus(f"décision humaine « {fs.get('decision') or 'aucune'} » : seule « approuve » permet l'exécution")
    if not hmac.compare_digest(str(fs.get("empreinte_dossier_sha256") or ""), empreinte):
        raise Refus("le dossier a changé depuis la décision humaine : nouvelle validation nécessaire")
    autorises = set(c.get("validateurs") or [])
    apps, vus = [], set()
    for a in fs.get("approbations") or []:
        if isinstance(a, dict) and a.get("validateur") in autorises and a["validateur"] not in vus:
            vus.add(a["validateur"])
            apps.append(a)
    if len(apps) < requis:
        raise Refus(f"{len(apps)} approbation(s) valide(s) de validateurs autorisés sur {requis} requise(s)")
    validite = dt.timedelta(days=int(c.get("validite_approbation_jours") or 7))
    derniere = max((_date(a.get("date")) or dt.datetime.min.replace(tzinfo=dt.timezone.utc)) for a in apps)
    if maintenant() - derniere > validite:
        raise Refus(f"approbation trop ancienne (> {validite.days} j) : faire revalider")
    if c.get("verifier_journal_ui", True):
        vus_ui = set()
        try:
            with open(VALIDATIONS_UI, encoding="utf-8") as f:
                for ligne in f:
                    try:
                        d = json.loads(ligne)
                    except ValueError:
                        continue
                    if d.get("empreinte") == empreinte and d.get("saisie") == "approuve":
                        vus_ui.add(d.get("utilisateur"))
        except OSError:
            pass
        manquants = [a["validateur"] for a in apps if a["validateur"] not in vus_ui]
        if manquants:
            raise Refus(f"approbation(s) absente(s) du registre de l'interface (validations.jsonl) : {manquants}")
    return apps


def preparer(actions_demandees, titre, motif, decision="", auteur=""):
    intd = interdits()
    c = conf()
    if not (0 < len(actions_demandees) <= int(c.get("max_actions_par_dossier") or 5)):
        raise Refus(f"1 à {c.get('max_actions_par_dossier') or 5} action(s) par dossier")
    titre, motif = str(titre).strip()[:120], str(motif).strip()[:3000]
    if not titre or not motif:
        raise Refus("--titre et --motif sont obligatoires (le motif est lu par les validateurs)")
    if decision and not re.fullmatch(r"[A-Za-z0-9._-]{1,120}", str(decision)):
        raise Refus("--decision : identifiant de dossier de décision invalide")
    defs, lignes, bloc, actifs, compte = [], [], [], [], {}
    for i, item in enumerate(actions_demandees, 1):
        a = charger_action(item["action"], intd)
        params = valider_parametres(a, item.get("parametres") or {}, intd)
        compte[a["nom"]] = compte.get(a["nom"], 0) + 1
        if compte[a["nom"]] > a["plafonds"]["max_par_dossier"]:
            raise Refus(f"{a['nom']} : plafond de {a['plafonds']['max_par_dossier']} par dossier dépassé")
        defs.append((a, params))
        bloc.append({"action": a["nom"], "parametres": {k: v for k, v in params.items()
                                                        if k in (a.get("parametres") or {})}})
        for x in a.get("actifs") or []:
            v = rendre_params(x, params)
            if v not in actifs:
                actifs.append(v)
    ident = f"chg-{maintenant():%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"
    crit = max((a["criticite"] for a, _ in defs), key=CRITICITES.index)
    double = any(a.get("double_validation") for a, _ in defs)
    fm = {"id": ident, "titre": titre, "type": "dossier-changement", "date": maintenant().date().isoformat(),
          "genere_par": f"si-runner preparer ({auteur or compte_courant()})", "statut": "en-attente-decision-humaine",
          "niveau_requis": "N3", "double_validation": double, "niveau_risque": NIVEAU_RISQUE[crit],
          "alertes_bloquantes": 0, "diffusion": "local", "dossier_decision": decision or "",
          "actions": [a["nom"] for a, _ in defs], "catalogue_sha256": {a["nom"]: a["_sha256"] for a, _ in defs},
          "apercu_sha256": {}, "a_verifier": True}
    L = ["---", yaml.safe_dump(fm, allow_unicode=True, sort_keys=False, width=1000).strip(), "---", "",
         f"# Dossier de changement — {titre}", "",
         "> Préparé par `si-runner preparer` à partir du **catalogue** d'actions déclaratives ; **rien n'a été exécuté**. "
         "Le runner n'exécutera que le bloc « si-runner » ci-dessous, après : (1) simulation (aperçu inscrit au §6), "
         "(2) décision humaine « approuve » dans l'interface de gestion (empreinte SHA-256 inchangée"
         + (", **double validation**" if double else "") + "), (3) déclenchement humain avec code TOTP, "
         "(4) mode « reel » activé par root dans /etc/si-ia/runner/runner.yaml.", "",
         "## 0. Synthèse", "", motif, "",
         "## 1. Contexte et demande", "", f"- **Demande** : {motif}", f"- **Actifs** : {', '.join(actifs) or '—'}",
         f"- **Dossier de décision lié** : {decision or '—'}", f"- **Préparé par** : {auteur or compte_courant()}",
         f"- **Criticité maximale** : {crit} ; **double validation** : {'OUI' if double else 'non'}", "",
         "## 2. Actions du catalogue", "", "| # | Action | Criticité | Aperçu seul | Activée | Paramètres |",
         "|---|---|---|---|---|---|"]
    for i, (a, params) in enumerate(defs, 1):
        L.append(f"| {i} | `{a['nom']}` v{a.get('version', 1)} | {a['criticite']} | "
                 f"{'oui' if a.get('apercu_seul') else 'non'} | {'oui' if a.get('active') else 'NON (simulation seule)'} | "
                 + ", ".join(f"{k} = `{v}`" for k, v in params.items() if k in (a.get("parametres") or {})) + " |")
    L += ["", "## 3. Bloc d'exécution (lu par le runner — toute modification invalide la décision)", "",
          "```yaml si-runner",
          yaml.safe_dump({"dossier_changement": ident, "actions": bloc}, allow_unicode=True, sort_keys=False).strip(),
          "```", ""]
    for titre_s, etape in (("4. Pré-contrôles (lecture)", "precontroles"),
                           ("5. Sauvegarde préalable (obligatoire)", "sauvegarde")):
        L += [f"## {titre_s}", ""]
        for i, (a, _) in enumerate(defs, 1):
            L += [f"- Action {i} ({a['nom']}) : " + "; ".join(_desc_op(op) for op in a["etapes"].get(etape) or [])]
        L.append("")
    L += ["## 6. Aperçu (simulation)", "", "<!-- si-runner:apercu:debut -->",
          "_Aucun aperçu : lancer `sudo si-runner simuler " + ident + "` AVANT l'approbation (obligatoire pour "
          "l'exécution réelle)._", "<!-- si-runner:apercu:fin -->", "",
          "## 7. Plan d'exécution (étapes du catalogue, après go)", ""]
    for i, (a, _) in enumerate(defs, 1):
        L += [f"### Action {i} — {a['nom']}", "", str(a.get("description") or "").strip(), ""]
        L += [f"- {_desc_op(op)}" for op in a["etapes"].get("execution") or []]
        if a.get("apercu_seul"):
            L.append("- **Action en aperçu seul** : même en mode réel, le runner s'arrête après l'aperçu (diff).")
        L.append("")
    L += ["## 8. Contrôle après", ""]
    for i, (a, _) in enumerate(defs, 1):
        L.append(f"- Action {i} : " + "; ".join(_desc_op(op) for op in a["etapes"].get("controle") or []))
    L += ["", "## 9. Retour arrière", ""]
    for i, (a, _) in enumerate(defs, 1):
        ra = a["etapes"].get("retour_arriere") or []
        L.append(f"- Action {i} : " + ("; ".join(_desc_op(op) for op in ra) if ra else "—")
                 + (f" (automatique en cas d'échec du contrôle)" if ra and a.get("retour_auto") else "")
                 + (f" — {str(a.get('retour_arriere_note')).strip()}" if a.get("retour_arriere_note") else ""))
    L += ["", "## 10. Plages horaires, plafonds et interdits", ""]
    for i, (a, _) in enumerate(defs, 1):
        L.append(f"- Action {i} : plages {', '.join(a['plages_autorisees'])} ; plafonds {a['plafonds']['max_par_dossier']}"
                 f" par dossier, {a['plafonds']['max_par_jour']} par jour ; interdits propres : "
                 + ("; ".join(str(x) for x in a.get("interdits") or []) or "—"))
    L += ["- Interdits EXEMPLE vérifiés sur le catalogue et les paramètres (/etc/si-ia/runner/interdits.yaml).", "",
          "## 11. Décision humaine requise", "",
          f"**OUI — N3.** Approuver dans l'interface de gestion (Décisions → {ident}.md) "
          + ("par **deux validateurs distincts**" if double else "par un validateur autorisé")
          + ", puis déclencher : `sudo si-runner executer " + ident + " --reel` (terminal, code TOTP).", ""]
    p = DECISIONS / f"{ident}.md"
    ecrire_atomique(p, "\n".join(L) + "\n", 0o664)
    return ident, p


def _desc_op(op):
    d = op.get("description") or ""
    t = op.get("type")
    if t == "http":
        return f"{op['nom']} ({str(op.get('methode', 'GET')).upper()} {op.get('chemin')}){' – ' + d if d else ''}"
    return f"{op['nom']} ({t}){' – ' + d if d else ''}"


def inscrire_apercu(p, apercus, empreinte_avant):
    """Inscrit l'aperçu dans le dossier (si aucune décision n'a encore été enregistrée et s'il n'a pas changé)."""
    if p.with_name(p.stem + SUFFIXE_HUMAIN).exists():
        return False
    brut = p.read_bytes()
    if sha256_octets(brut) != empreinte_avant:
        return False
    fm, corps = front_matter(brut.decode("utf-8"))
    fm["apercu_sha256"] = {str(i): sha256_octets(_canon(t).encode()) for i, t in apercus.items()}
    fm["apercu_date"] = iso()
    bloc = [f"_Aperçu produit le {iso()} par `si-runner simuler` (lecture seule ; l'exécution réelle refait l'aperçu "
            "et s'arrête s'il diffère)._", ""]
    for i, textes in apercus.items():
        bloc += [f"**Action {i}**", "", "```text"] + [t for t in textes] + ["```", ""]
    corps = re.sub(r"<!-- si-runner:apercu:debut -->.*?<!-- si-runner:apercu:fin -->",
                   lambda _: "<!-- si-runner:apercu:debut -->\n" + "\n".join(bloc) + "<!-- si-runner:apercu:fin -->",
                   corps, flags=re.S)
    texte = "---\n" + yaml.safe_dump(fm, allow_unicode=True, sort_keys=False, width=1000).strip() + "\n---\n" + corps
    ecrire_atomique(p, texte, 0o664)
    return True


# --- exécution ------------------------------------------------------------------------------------------------------

class Execution:
    def __init__(self, c, demande, journal, masque):
        self.c, self.d, self.j, self.masque = c, demande, journal, masque
        self.reel = demande.get("mode") == "reel"
        self.coffre = Coffre(c, masque)
        self.traces, self.declarations, self.apercus = [], [], {}
        self.ccache = None
        self.debut = maintenant()

    def verifier_arret(self):
        if ARRET.exists():
            raise Refus("kill switch actif (/etc/si-ia/runner/ARRET) : arrêt immédiat")

    # facteur humain : codes TOTP
    def facteurs(self, apps, requis):
        codes = self.d.get("codes") or {}
        decl = str(self.d.get("declencheur") or "")
        exige = self.reel or self.d.get("origine") == "ui"
        if not exige:
            return []
        if decl not in set(self.c.get("executants") or []):
            raise Refus(f"déclencheur « {decl} » absent de la liste des exécutants (runner.yaml)")
        if not verifier_totp(decl, codes.get(decl)):
            raise Refus(f"code TOTP de {decl} absent, invalide ou déjà utilisé")
        valides = {decl}
        if self.reel and requis >= 2:
            noms_app = {a["validateur"] for a in apps}
            for nom, code in codes.items():
                if nom != decl and nom in noms_app and verifier_totp(nom, code):
                    valides.add(nom)
            if len(valides & noms_app) < 2:
                raise Refus("double validation : codes TOTP de deux validateurs ayant approuvé le dossier requis")
        return sorted(valides)

    def lancer(self):
        p = chemin_dossier(self.d.get("chg"))
        fm, corps, acts, emp = lire_dossier(p)
        if not hmac.compare_digest(emp, str(self.d.get("empreinte") or "")):
            raise Refus("le dossier a changé depuis la demande d'exécution")
        if len(acts) > int(self.c.get("max_actions_par_dossier") or 5):
            raise Refus("trop d'actions dans le dossier")
        intd = interdits()
        defs, notes = [], []
        for item in acts:
            a = charger_action(item["action"], intd)
            approuve = (fm.get("catalogue_sha256") or {}).get(a["nom"])
            if approuve != a["_sha256"]:
                msg = f"{a['nom']} : définition du catalogue modifiée depuis la préparation du dossier"
                if self.reel:
                    raise Refus(msg + " : préparer un nouveau dossier")
                notes.append(msg)
            defs.append((a, valider_parametres(a, item.get("parametres") or {}, intd)))
        requis = approbations_requises(fm, [a for a, _ in defs])
        apps = []
        if self.reel:
            if self.c.get("mode") != "reel":
                raise Refus("runner en mode « simulation » (/etc/si-ia/runner/runner.yaml) : exécution réelle refusée")
            apps = verifier_approbation(p, emp, requis, self.c)
            if emp in self._executes():
                raise Refus("ce dossier a déjà été exécuté en réel : en préparer un nouveau")
            for i, (a, _) in enumerate(defs, 1):
                if not a.get("active"):
                    raise Refus(f"action {a['nom']} désactivée dans le catalogue (active: false)")
                if not dans_plage(a["plages_autorisees"]):
                    raise Refus(f"action {a['nom']} hors plage autorisée ({', '.join(a['plages_autorisees'])})")
                if self._compte_jour(a["nom"]) >= a["plafonds"]["max_par_jour"]:
                    raise Refus(f"action {a['nom']} : plafond journalier de {a['plafonds']['max_par_jour']} atteint")
                if a["etapes"].get("apercu") and str(i) not in (fm.get("apercu_sha256") or {}):
                    raise Refus(f"action {i} ({a['nom']}) : aucun aperçu inscrit dans le dossier avant l'approbation "
                                "(sudo si-runner simuler, puis faire réapprouver)")
        humains = self.facteurs(apps, requis)
        self.j.ecrire(evenement="debut", chg=fm["id"], mode="reel" if self.reel else "simulation",
                      declencheur=self.d.get("declencheur"), origine=self.d.get("origine"), empreinte_dossier=emp,
                      validateurs=[a["validateur"] for a in apps], totp_verifies=humains,
                      actions=[a["nom"] for a, _ in defs])
        resultat, erreur = "ok", ""
        try:
            for i, (a, params) in enumerate(defs, 1):
                self.action(i, a, params, fm)
        except (Refus, EchecEtape) as e:
            resultat, erreur = "echec", self.masque.texte(str(e))
        finally:
            self.coffre.revoquer()
        if self.reel and any(t.get("etape") == "execution" for t in self.traces):
            ex = self._executes()
            ex[emp] = {"chg": fm["id"], "date": iso()}
            ecrire_atomique(ETAT / "executes.json", json.dumps(ex, ensure_ascii=False, indent=1), 0o600)
        if not self.reel and resultat == "ok" and self.apercus:
            if inscrire_apercu(p, self.apercus, emp):
                notes.append("aperçu inscrit dans le dossier (§6) : la décision humaine peut maintenant être prise")
            else:
                notes.append("aperçu NON inscrit (dossier déjà décidé ou modifié) : voir le rapport de simulation")
        rapport = self.rapport(fm, p, emp, resultat, erreur, notes, apps, humains)
        self.j.ecrire(evenement="fin", chg=fm["id"], mode="reel" if self.reel else "simulation", resultat=resultat,
                      erreur=erreur, rapport=str(rapport), empreinte_rapport=sha256_fichier(rapport))
        return {"chg": fm["id"], "resultat": resultat, "erreur": erreur, "rapport": str(rapport), "notes": notes}

    def _executes(self):
        try:
            return json.loads((ETAT / "executes.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def _compte_jour(self, nom):
        jour, n = maintenant().date().isoformat(), 0
        for ev in self.j.evenements():
            if ev.get("evenement") == "action-fin" and ev.get("action") == nom and ev.get("mode") == "reel" \
                    and str(ev.get("horodatage", "")).startswith(jour) and ev.get("etape_atteinte") == "execution":
                n += 1
        return n

    def action(self, i, a, params, fm):
        self.verifier_arret()
        cle = rendre_params(a["cible"], params)
        cible = (self.c.get("cibles") or {}).get(cle)
        if not isinstance(cible, dict):
            raise Refus(f"cible « {cle} » absente de runner.yaml")
        if "<" in json.dumps(cible):
            raise Refus(f"cible « {cle} » non renseignée (valeur <…> dans runner.yaml)")
        ctx = Ctx(params, cible, a.get("secrets"), lambda ref: resoudre_secret(ref, self.coffre), self.masque)
        mode = "reel" if self.reel else "simulation"
        self.j.ecrire(evenement="action-debut", chg=fm["id"], action=a["nom"], index=i, mode=mode,
                      parametres=params, catalogue_sha256=a["_sha256"])
        atteinte = "precontroles"
        try:
            self.etape(i, a, "precontroles", ctx)
            atteinte = "sauvegarde"
            self.etape(i, a, "sauvegarde", ctx)
            self.sauvegarder(i, a, ctx, fm)
            atteinte = "apercu"
            textes = self.etape(i, a, "apercu", ctx)
            self.apercus[i] = textes
            attendu = (fm.get("apercu_sha256") or {}).get(str(i))
            if self.reel and attendu and a.get("apercu_comparable", True) \
                    and attendu != sha256_octets(_canon(textes).encode()):
                raise Refus(f"action {i} : l'aperçu diffère de celui qui a été approuvé (l'état a changé) : arrêt")
            if not self.reel or a.get("apercu_seul"):
                for op in a["etapes"].get("execution") or []:
                    self.traces.append({"action": i, "etape": "execution (simulée)", "operation": op["nom"],
                                        "resultat": "non exécuté", "detail": self.decrire(op, ctx), "duree": 0})
                motif = "aperçu seul (catalogue)" if a.get("apercu_seul") else "mode simulation"
                self.j.ecrire(evenement="action-fin", chg=fm["id"], action=a["nom"], index=i, mode=mode,
                              resultat="simule", motif=motif, etape_atteinte="apercu")
                return
            atteinte = "execution"
            self.declarations.append({"debut": maintenant(), "action": a, "params": params, "fin": None})
            try:
                self.etape(i, a, "execution", ctx)
                self.etape(i, a, "controle", ctx)
            except EchecEtape as e:
                self.declarations[-1]["fin"] = maintenant()
                self.declarations[-1]["resultat"] = "échec"
                if not (a["etapes"].get("retour_arriere") and a.get("retour_auto")):
                    raise EchecEtape(f"{e} — retour arrière manuel : voir §9 du dossier") from None
                self.j.ecrire(evenement="retour-arriere", chg=fm["id"], action=a["nom"], cause=str(e))
                try:
                    self.etape(i, a, "retour_arriere", ctx)
                except EchecEtape as e2:
                    raise EchecEtape(f"{e} — RETOUR ARRIÈRE EN ÉCHEC ({e2}) : intervention humaine") from None
                raise EchecEtape(f"{e} — retour arrière automatique effectué") from None
            self.declarations[-1]["fin"] = maintenant()
            self.declarations[-1]["resultat"] = "ok"
            self.j.ecrire(evenement="action-fin", chg=fm["id"], action=a["nom"], index=i, mode=mode,
                          resultat="ok", etape_atteinte="execution")
        except (Refus, EchecEtape) as e:
            self.j.ecrire(evenement="action-fin", chg=fm["id"], action=a["nom"], index=i, mode=mode,
                          resultat="echec", etape_atteinte=atteinte, erreur=str(e))
            raise
        finally:
            self.fin_kerberos()

    def etape(self, i, a, nom, ctx):
        textes = []
        lecture = nom in ETAPES_LECTURE
        for op in a["etapes"].get(nom) or []:
            self.verifier_arret()
            si = op.get("si")
            if isinstance(si, dict) and not _egal(ctx.rendre(si.get("valeur")), ctx.rendre(si.get("egal"))):
                continue
            t0 = time.monotonic()
            try:
                res = self.operation(op, ctx, lecture)
            except EchecEtape as e:
                self.trace(i, nom, op, "échec", str(e), t0)
                raise EchecEtape(f"action {i} {a['nom']} / {nom} / {op['nom']} : {e}") from None
            if op.get("secret"):
                self.masque.ajouter_obj(res.get("json"))
            if op["type"] == "attendre_que":
                ok, msg = bool(res.get("attente_ok")), res.get("message") or "délai dépassé"
            else:
                ok, msg = controler(res, op.get("attendu"), ctx)
            if op.get("enregistrer"):
                ctx.r[op["enregistrer"]] = res
            if op["type"] == "resume":
                textes.append(self.masque.texte(res["texte"]))
            detail = "réponse secrète (non journalisée)" if op.get("secret") else self._resume_res(res)
            self.trace(i, nom, op, "ok" if ok else "échec", detail if ok else f"{msg} | {detail}", t0)
            if not ok:
                raise EchecEtape(f"action {i} {a['nom']} / {nom} / {op['nom']} : {msg}")
        return textes

    def trace(self, i, etape, op, resultat, detail, t0):
        t = {"action": i, "etape": etape, "operation": op["nom"], "resultat": resultat,
             "detail": self.masque.texte(detail)[:600], "duree": round(time.monotonic() - t0, 1)}
        self.traces.append(t)
        self.j.ecrire(evenement="operation", chg=self.d.get("chg"), **t)

    def _resume_res(self, res):
        if "texte" in res and res.get("type") == "resume":
            return res["texte"][:400]
        parts = []
        for k in ("statut", "code"):
            if k in res:
                parts.append(f"{k} {res[k]}")
        if res.get("json") is not None:
            parts.append(json.dumps(res["json"], ensure_ascii=False, default=str)[:300])
        elif res.get("texte"):
            parts.append(str(res["texte"])[:300])
        return " ; ".join(parts)

    def decrire(self, op, ctx):
        fictif = Ctx(ctx.p, ctx.c, ctx._sdef, None, self.masque, secrets_fictifs=True)
        fictif.r = ctx.r
        try:
            if op["type"] == "http":
                corps = fictif.rendre(op.get("corps") or op.get("formulaire") or {})
                return f"{str(op.get('methode', 'GET')).upper()} {fictif.rendre(op['chemin'])} {json.dumps(corps, ensure_ascii=False)[:300]}"
            if op["type"] == "winrm":
                return f"WinRM {fictif.rendre(op.get('hote', '{{p.poste}}'))} : {op.get('description') or op['nom']} " \
                       f"{json.dumps(fictif.rendre(op.get('arguments') or {}), ensure_ascii=False)[:200]}"
        except EchecEtape as e:
            return f"(valeur non disponible en simulation : {e})"
        return op.get("description") or op["nom"]

    def operation(self, op, ctx, lecture):
        t = op["type"]
        if t == "http":
            return self.http(op, ctx, lecture)
        if t == "winrm":
            return self.winrm(op, ctx)
        if t == "resume":
            return {"type": "resume", "texte": str(ctx.rendre(op["texte"]))}
        if t == "verifier":
            return {"type": "verifier", "valeur": ctx.rendre(op.get("valeur"))}
        if t == "attendre_que":
            sous = op["operation"]
            intervalle = max(5, int(op.get("intervalle", 30)))
            unite = 60 if op.get("delai_max_unite") == "minutes" else 1
            fin = time.monotonic() + min(int(ctx.rendre(op.get("delai_max", 600))) * unite, 43200)
            avant = op.get("avant_chaque")             # ex. renouvellement d'un jeton d'API à durée courte
            while True:
                self.verifier_arret()
                if isinstance(avant, dict):
                    r_av = self.operation(avant, ctx, lecture)
                    if avant.get("secret"):
                        self.masque.ajouter_obj(r_av.get("json"))
                    ok_av, msg_av = controler(r_av, avant.get("attendu"), ctx)
                    if not ok_av:
                        raise EchecEtape(f"{avant.get('nom')} : {msg_av}")
                    if avant.get("enregistrer"):
                        ctx.r[avant["enregistrer"]] = r_av
                res = self.operation(sous, ctx, lecture)
                ok, msg = controler(res, op.get("attendu"), ctx)
                if ok:
                    return {**res, "attente_ok": True}
                if time.monotonic() + intervalle > fin:
                    return {**res, "attente_ok": False, "message": f"délai dépassé : {msg}"}
                time.sleep(intervalle)
        raise EchecEtape(f"type d'opération inconnu : {t}")

    def http(self, op, ctx, lecture):
        methode = str(op.get("methode", "GET")).upper()
        if methode not in ("GET", "POST", "PUT", "DELETE"):
            raise EchecEtape(f"méthode {methode} non admise")
        if lecture and methode != "GET" and not op.get("sans_effet"):
            raise EchecEtape("écriture refusée dans une étape de lecture")
        base = str(ctx.c.get("url") or "").rstrip("/")
        if not base.startswith("https://") and not ctx.c.get("http_autorise"):
            raise EchecEtape("cible sans HTTPS refusée")
        chemin = str(ctx.rendre(op["chemin"]))
        if not chemin.startswith("/") or "://" in chemin or "/../" in chemin + "/" or "\\" in chemin:
            raise EchecEtape("chemin d'API invalide")
        q = ctx.rendre(op.get("requete") or {})
        url = base + chemin + ("?" + urllib.parse.urlencode(q) if q else "")
        entetes = {"Accept": "application/json", **{k: str(v) for k, v in (ctx.c.get("entetes") or {}).items()},
                   **{k: str(v) for k, v in ctx.rendre(op.get("entetes") or {}).items()}}
        data = None
        if "formulaire" in op:
            data = urllib.parse.urlencode(ctx.rendre(op["formulaire"])).encode()
            entetes["Content-Type"] = "application/x-www-form-urlencoded"
        elif "corps" in op:
            data = json.dumps(ctx.rendre(op["corps"])).encode()
            entetes["Content-Type"] = "application/json"
        if base.startswith("https://"):
            if ctx.c.get("tls_verifier", True) is False:
                if not self.c.get("tls_non_verifie_autorise"):
                    raise EchecEtape("certificat non vérifié refusé (tls_non_verifie_autorise: false)")
                sslctx = ssl._create_unverified_context()
            else:
                ca = ctx.c.get("ca")
                if ca and not os.path.exists(ca):
                    raise EchecEtape(f"certificat d'autorité absent : {ca}")
                sslctx = ssl.create_default_context(cafile=ca or None)
            ouvreur = urllib.request.build_opener(_SansRedirection, urllib.request.HTTPSHandler(context=sslctx))
        else:
            ouvreur = urllib.request.build_opener(_SansRedirection)
        req = urllib.request.Request(url, data=data, method=methode, headers=entetes)
        try:
            with ouvreur.open(req, timeout=int(op.get("delai", 60))) as r:
                code, brut = r.status, r.read(MAX_REPONSE)
        except urllib.error.HTTPError as e:
            code, brut = e.code, (e.read(MAX_REPONSE) if e.fp else b"")
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            raise EchecEtape(f"connexion impossible à {base} ({type(e).__name__})") from None
        texte = brut.decode("utf-8", errors="replace")
        try:
            j = json.loads(texte) if texte.strip()[:1] in ("{", "[") else None
        except ValueError:
            j = None
        res = {"statut": code, "json": j, "texte": texte[:20000]}
        if op.get("brut"):
            res["brut"] = texte
        return res

    def kerberos(self, ctx):
        if self.ccache:
            return
        princ = str(ctx.valeur("s", "identifiant"))
        mdp = str(ctx.valeur("s", "mot_de_passe"))
        if "@" not in princ:
            princ += "@" + str((self.c.get("winrm") or {}).get("domaine_kerberos") or "ENTREPRISE.EXAMPLE")
        fd, chemin = tempfile.mkstemp(prefix="krb5cc_si-runner_")
        os.close(fd)
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "KRB5CCNAME": f"FILE:{chemin}", **_krb5_conf()}
        r = subprocess.run(["kinit", "-c", f"FILE:{chemin}", princ], input=mdp + "\n", capture_output=True,
                           text=True, timeout=30, env=env)
        if r.returncode != 0:
            os.unlink(chemin)
            raise EchecEtape("kinit refusé pour le compte du runner (mot de passe, compte désactivé ou horloge)")
        self.ccache = f"FILE:{chemin}"

    def fin_kerberos(self):
        if self.ccache:
            subprocess.run(["kdestroy", "-q", "-c", self.ccache], check=False, timeout=10,
                           env={"PATH": "/usr/bin:/bin"}, capture_output=True)
            try:
                os.unlink(self.ccache.removeprefix("FILE:"))
            except OSError:
                pass
            self.ccache = None

    def winrm(self, op, ctx):
        w = self.c.get("winrm") or {}
        py = str(w.get("python") or "/opt/si-runner/venv/bin/python")
        if not os.path.exists(py) or not (LIB / "winrm_exec.py").exists():
            raise EchecEtape("exécuteur WinRM absent (RUNNER_WINRM=yes puis sudo ./install.sh 77)")
        hote = str(ctx.rendre(op.get("hote", "{{p.poste}}"))).upper()
        if not re.fullmatch(r"[A-Z0-9][A-Z0-9-]{0,14}", hote):
            raise EchecEtape("nom d'hôte invalide")
        self.kerberos(ctx)
        req = {"hote": f"{hote}.{ctx.c.get('suffixe_dns') or 'entreprise.example'}", "port": int(ctx.c.get("port", 5985)),
               "https": bool(ctx.c.get("https", False)), "ca": ctx.c.get("ca"), "script": str(op["script"]),
               "arguments": ctx.rendre(op.get("arguments") or {}), "delai": int(op.get("delai", 120))}
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "KRB5CCNAME": self.ccache, "HOME": str(VAR), **_krb5_conf()}
        try:
            r = subprocess.run([py, "-I", str(LIB / "winrm_exec.py")], input=json.dumps(req), capture_output=True,
                               text=True, timeout=req["delai"] + 60, env=env)
        except subprocess.TimeoutExpired:
            raise EchecEtape(f"WinRM {hote} : délai dépassé") from None
        try:
            out = json.loads(r.stdout or "{}")
        except ValueError:
            out = {}
        if r.returncode != 0 or "code" not in out:
            raise EchecEtape(f"WinRM {hote} : échec de l'exécuteur ({self.masque.texte(out.get('erreur') or r.stderr)[-300:]})")
        sortie = self.masque.texte(out.get("stdout") or "")
        return {"code": out["code"], "texte": sortie[:20000], "erreur": self.masque.texte(out.get("stderr") or "")[:2000],
                "json": _dernier_json(sortie)}

    def sauvegarder(self, i, a, ctx, fm):
        noms = [op.get("enregistrer") for op in a["etapes"].get("sauvegarde") or [] if op.get("enregistrer")]
        contenu = {"chg": fm["id"], "action": a["nom"], "date": iso(), "parametres": ctx.p,
                   "mode": "reel" if self.reel else "simulation",
                   "resultats": {n: ctx.r.get(n) for n in noms}}
        rep = SAUV / fm["id"]
        rep.mkdir(mode=0o700, parents=True, exist_ok=True)
        f = rep / f"{i:02d}-{a['nom']}-{maintenant():%H%M%S}{'' if self.reel else '-simulation'}.json"
        ecrire_atomique(f, json.dumps(contenu, ensure_ascii=False, indent=1, default=str), 0o600)
        emp = sha256_fichier(f)
        self.traces.append({"action": i, "etape": "sauvegarde", "operation": "enregistrement",
                            "resultat": "ok", "detail": f"{f} (SHA-256 {emp[:16]}…)", "duree": 0})
        self.j.ecrire(evenement="sauvegarde", chg=fm["id"], action=a["nom"], fichier=str(f), sha256=emp)

    def rapport(self, fm, p, emp, resultat, erreur, notes, apps, humains):
        fin = maintenant()
        mode = "reel" if self.reel else "simulation"
        entete = {"titre": f"Rapport du runner — {fm.get('titre')}", "date": fin.date().isoformat(),
                  "type": "rapport-changement", "genere_par": "si-runner", "dossier": f"{p.stem}.md",
                  "chg": fm["id"], "mode": mode, "resultat": resultat, "empreinte_dossier_sha256": emp,
                  "diffusion": "local"}
        L = ["---", yaml.safe_dump(entete, allow_unicode=True, sort_keys=False, width=1000).strip(), "---", "",
             f"# Rapport du runner — {fm.get('titre')}", "",
             f"- Dossier : `{p.name}` (SHA-256 `{emp}`)", f"- Mode : **{mode}** ; résultat : **{resultat}**",
             f"- Début : {iso(self.debut)} ; fin : {iso(fin)}",
             f"- Déclencheur : {self.d.get('declencheur') or '?'} ({self.d.get('origine')}) ; TOTP vérifiés : "
             f"{', '.join(humains) or '—'}",
             f"- Validateurs : {', '.join(a['validateur'] + ' (' + str(a.get('date')) + ')' for a in apps) or '— (simulation)'}"]
        if erreur:
            L.append(f"- **Arrêt** : {erreur}")
        L += [f"- Note : {n}" for n in notes]
        L += ["", "## Opérations", "", "| Action | Étape | Opération | Résultat | Durée (s) | Détail |",
              "|---|---|---|---|---|---|"]
        for t in self.traces:
            det = str(t["detail"]).replace("|", "/").replace("\n", " ")[:300]
            L.append(f"| {t['action']} | {t['etape']} | {t['operation']} | {t['resultat']} | {t['duree']} | {det} |")
        if self.apercus:
            L += ["", "## Aperçu", ""]
            for i, textes in self.apercus.items():
                L += [f"**Action {i}**", "", "```text"] + textes + ["```", ""]
        decl = [x for x in self.declarations if x.get("fin")]
        if self.reel and decl:
            L += ["", "## Déclaration des changements (lue par si-drift)", "",
                  "| date | fin | actifs | objet | reference | auteur |", "|---|---|---|---|---|---|"]
            for x in decl:
                actifs = ", ".join(rendre_params(v, x["params"]) for v in x["action"].get("actifs") or [])
                objet = f"{x['action']['nom']} ({x.get('resultat')}) : " + ", ".join(
                    f"{k}={v}" for k, v in x["params"].items() if k in (x["action"].get("parametres") or {}))
                L.append(f"| {iso(x['debut'])} | {iso(x['fin'])} | {actifs} | {objet.replace('|', '/')} | "
                         f"{fm['id']} | si-runner ({self.d.get('declencheur')}) |")
        texte = self.masque.texte("\n".join(L) + "\n")
        if self.reel and decl:
            f = CHANGEMENTS / f"{fin:%Y}" / f"{fin:%Y-%m-%d_%H%M%S}_{fm['id']}.md"
        else:
            f = (CHANGEMENTS if self.reel else SIMULATIONS) / f"{fin:%Y-%m-%d_%H%M%S}_{fm['id']}_{mode}.md"
        return ecrire_atomique(f, texte, 0o664)


# --- traitement des demandes (service si-runner-demandes, compte si-runner) ---------------------------------------------

def traiter():
    if compte_courant() != RUNNER_USER:
        sys.exit(f"Réservé au service {SERVICE} (compte {RUNNER_USER}).")
    c = conf()
    masque = Masque()
    j = Journal(masque=masque)
    ETAT.mkdir(parents=True, exist_ok=True)
    with open(ETAT / "runner.lock", "a") as verrou:
        fcntl.flock(verrou, fcntl.LOCK_EX)
        sources = [(DEM_ROOT, "cli")] + ([(DEM_UI, "ui")] if c.get("demandes_interface") else [])
        for rep, origine in sources:
            for f in sorted(rep.glob("*.json")) if rep.exists() else []:
                try:
                    brut = f.read_text(encoding="utf-8")
                    f.unlink()
                except OSError:
                    continue
                traiter_une(brut, origine, c, j, masque)


def traiter_une(brut, origine, c, j, masque):
    try:
        d = json.loads(brut)
    except ValueError:
        j.ecrire(evenement="demande-refusee", origine=origine, raison="JSON illisible")
        return
    nonce = str(d.get("nonce") or "")
    res = {"resultat": "refus", "erreur": "", "chg": d.get("chg")}
    try:
        if not RX_NONCE.fullmatch(nonce) or d.get("mode") not in ("simulation", "reel"):
            raise Refus("demande mal formée")
        d["origine"] = origine
        age = maintenant() - (_date(d.get("date")) or dt.datetime.min.replace(tzinfo=dt.timezone.utc))
        if not dt.timedelta(seconds=-30) <= age <= dt.timedelta(seconds=int(c.get("demande_validite_s") or 300)):
            raise Refus("demande expirée")
        if ARRET.exists():
            raise Refus("kill switch actif")
        res = Execution(c, d, j, masque).lancer()
    except Refus as e:
        res["erreur"] = masque.texte(str(e))
        j.ecrire(evenement="demande-refusee", origine=origine, chg=d.get("chg"), raison=res["erreur"],
                 declencheur=d.get("declencheur"), mode=d.get("mode"))
    except Exception as e:  # noqa: BLE001 – aucune trace susceptible de contenir un secret
        res = {"resultat": "erreur", "erreur": f"erreur interne {type(e).__name__}", "chg": d.get("chg")}
        j.ecrire(evenement="erreur-interne", chg=d.get("chg"), type=type(e).__name__)
    if RX_NONCE.fullmatch(nonce):
        ecrire_atomique(ETAT / "resultats" / f"{nonce}.json", json.dumps(res, ensure_ascii=False), 0o640)
    print(json.dumps(res, ensure_ascii=False))


# --- commandes humaines ---------------------------------------------------------------------------------------------

def _ancetres_suspects():
    pid = os.getppid()
    for _ in range(25):
        if pid <= 1:
            return False
        try:
            cmd = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").lower()
            env = pathlib.Path(f"/proc/{pid}/environ").read_bytes()
            stat = pathlib.Path(f"/proc/{pid}/stat").read_text()
        except OSError:
            return False
        if b"claude" in cmd or b"CLAUDECODE=" in env or b"SI_TEAM_CLIENT=" in env or b"SI_MCP_CLIENT=" in env:
            return True
        pid = int(stat.rsplit(")", 1)[1].split()[1])
    return False


def exiger_humain(tty_obligatoire=True):
    if os.geteuid() != 0:
        sys.exit("À lancer par un humain avec sudo depuis un terminal : sudo si-runner …")
    if not os.environ.get("SUDO_USER") or os.environ.get("SUDO_USER") == "root":
        sys.exit("Lancer avec sudo depuis son compte personnel (identité du déclencheur).")
    if any(os.environ.get(v) for v in ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "SI_TEAM_CLIENT", "SI_MCP_CLIENT")) \
            or _ancetres_suspects():
        Journal().ecrire(evenement="refus-agent", commande=" ".join(sys.argv[1:3]), sudo_user=os.environ.get("SUDO_USER"))
        sys.exit("REFUS : commande lancée depuis un agent (Claude Code, cellule SI). Le runner se déclenche à la main.")
    if tty_obligatoire:
        try:
            tty = open("/dev/tty", "r+", encoding="utf-8")
        except OSError:
            sys.exit("REFUS : terminal interactif requis (pas de déclenchement scripté).")
        if not (sys.stdin.isatty() and os.isatty(tty.fileno())):
            sys.exit("REFUS : terminal interactif requis (pas de déclenchement scripté).")
        return tty
    return None


def _demander(tty, question, secret=False):
    if secret:
        return getpass.getpass(question, stream=tty).strip()
    tty.write(question)
    tty.flush()
    return tty.readline().strip()


def _compte_ui(c):
    u = os.environ.get("SUDO_USER", "")
    return str((c.get("comptes_linux") or {}).get(u) or u)


def cmd_executer(a, reel):
    tty = exiger_humain()
    if ARRET.exists():
        sys.exit("REFUS : kill switch actif (sudo si-runner reprise pour le lever).")
    c = conf()
    p = chemin_dossier(a.dossier)
    fm, _, acts, emp = lire_dossier(p)
    intd = interdits()
    defs = [charger_action(x["action"], intd) for x in acts]
    requis = approbations_requises(fm, defs)
    tty.write(f"\nDossier {fm['id']} — {fm.get('titre')}\nActions : "
              + ", ".join(f"{x['action']} {x.get('parametres') or {}}" for x in acts)
              + f"\nMode demandé : {'RÉEL' if reel else 'simulation (aucune modification)'} ; mode du runner : {c['mode']}"
              + f" ; approbations requises : {requis}\n")
    if reel:
        try:
            apps = verifier_approbation(p, emp, requis, c)
            tty.write("Approbations : " + ", ".join(x["validateur"] for x in apps) + "\n")
        except Refus as e:
            sys.exit(f"REFUS : {e}")
    if _demander(tty, f"Taper l'identifiant du dossier pour confirmer ({fm['id']}) : ") != fm["id"]:
        sys.exit("Confirmation incorrecte : rien n'est fait.")
    decl = _compte_ui(c)
    codes = {}
    if reel:
        codes[decl] = _demander(tty, f"Code TOTP de {decl} : ", secret=True)
        if requis >= 2:
            second = _demander(tty, "Second validateur (nom dans l'interface) : ")
            codes[second] = _demander(tty, f"Code TOTP de {second} : ", secret=True)
    nonce = secrets.token_hex(16)
    dem = {"chg": fm["id"], "empreinte": emp, "mode": "reel" if reel else "simulation", "declencheur": decl,
           "codes": codes, "date": iso(), "nonce": nonce}
    DEM_ROOT.mkdir(parents=True, exist_ok=True)
    f = DEM_ROOT / f"{nonce}.json"
    ecrire_atomique(f, json.dumps(dem), 0o600)
    u = pwd.getpwnam(RUNNER_USER)
    os.chown(f, u.pw_uid, u.pw_gid)
    tty.write("Exécution par le service si-runner-demandes (journal : journalctl -fu si-runner-demandes)…\n")
    tty.flush()
    subprocess.run(["systemctl", "start", SERVICE], check=False)
    rf = ETAT / "resultats" / f"{nonce}.json"
    for _ in range(60):
        if rf.exists():
            break
        time.sleep(2)
    try:
        r = json.loads(rf.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        sys.exit("Résultat introuvable : journalctl -u si-runner-demandes -n 100")
    print(f"Résultat : {r.get('resultat')} {('— ' + r['erreur']) if r.get('erreur') else ''}")
    for n in r.get("notes") or []:
        print(f"Note : {n}")
    if r.get("rapport"):
        print(f"Rapport : {r['rapport']}")
    return 0 if r.get("resultat") == "ok" else 2


def cmd_preparer(a):
    actions = []
    titre, motif, decision = a.titre, a.motif, a.decision
    if a.fichier:
        d = charger_yaml(a.fichier)
        actions = d.get("actions") or []
        titre, motif, decision = titre or d.get("titre"), motif or d.get("motif"), decision or d.get("decision")
    if a.action:
        params = {}
        for kv in a.parametres or []:
            if "=" not in kv:
                raise Refus(f"paramètre « {kv} » : attendu nom=valeur")
            k, v = kv.split("=", 1)
            params[k.strip()] = v
        actions.append({"action": a.action, "parametres": params})
    ident, p = preparer(actions, titre or "", motif or "", decision or "", os.environ.get("SUDO_USER") or compte_courant())
    print(f"Dossier préparé : {p}\nÉtapes suivantes : sudo si-runner simuler {ident} (aperçu inscrit au §6) → "
          f"approbation dans l'interface de gestion → sudo si-runner executer {ident} --reel")
    return 0


def cmd_etat(a):
    c = conf()
    p = chemin_dossier(a.dossier)
    fm, _, acts, emp = lire_dossier(p)
    intd = interdits()
    print(f"{fm['id']} — {fm.get('titre')}\nempreinte {emp}\nmode du runner : {c['mode']} ; kill switch : "
          f"{'ACTIF' if ARRET.exists() else 'non'}")
    defs = []
    for i, x in enumerate(acts, 1):
        try:
            d = charger_action(x["action"], intd)
            valider_parametres(d, x.get("parametres") or {}, intd)
            defs.append(d)
            catal = "inchangé" if (fm.get("catalogue_sha256") or {}).get(d["nom"]) == d["_sha256"] else "MODIFIÉ"
            print(f"  action {i} {d['nom']} : active={'oui' if d.get('active') else 'NON'} ; catalogue {catal} ; "
                  f"plage {'OUVERTE' if dans_plage(d['plages_autorisees']) else 'fermée'} ; aperçu "
                  f"{'inscrit' if str(i) in (fm.get('apercu_sha256') or {}) else 'ABSENT'}")
        except Refus as e:
            print(f"  action {i} {x.get('action')} : REFUS {e}")
    requis = approbations_requises(fm, defs)
    try:
        apps = verifier_approbation(p, emp, requis, c)
        print(f"  approbation : OK ({', '.join(x['validateur'] for x in apps)}, {requis} requise(s))")
    except Refus as e:
        print(f"  approbation : NON — {e}")
    return 0


def cmd_catalogue(a):
    intd = interdits()
    for n in catalogue_noms():
        try:
            d = charger_action(n, intd)
            print(f"{n:<34} {'ACTIVE ' if d.get('active') else 'inactive'} {d['criticite']:<9} "
                  f"{'aperçu-seul ' if d.get('apercu_seul') else ''}{'double-validation ' if d.get('double_validation') else ''}"
                  f"— {str(d.get('description')).strip().splitlines()[0][:90]}")
            if a.detail:
                for k, v in (d.get("parametres") or {}).items():
                    print(f"      {k} : {v.get('type')} {v.get('description', '')}")
        except Refus as e:
            print(f"{n:<34} INVALIDE : {e}")
    return 0


def cmd_arret(a):
    exiger_humain(tty_obligatoire=False)
    ecrire_atomique(ARRET, json.dumps({"date": iso(), "par": os.environ.get("SUDO_USER"), "motif": a.motif or ""},
                                      ensure_ascii=False) + "\n", 0o644)
    Journal().ecrire(evenement="kill-switch", etat="actif", par=os.environ.get("SUDO_USER"), motif=a.motif or "")
    subprocess.run(["systemctl", "stop", "si-runner-demandes.path", SERVICE], check=False)
    print("Kill switch ACTIF : aucune opération ne sera plus lancée (vérifié avant chaque opération).")
    if a.coffre:
        subprocess.run(["/usr/local/bin/si-coffre", "revoquer", "si-runner"], check=False)
    else:
        print("Révocation du coffre : sudo si-coffre revoquer si-runner (jetons + secret_id du runner).")
    return 0


def cmd_reprise(a):
    tty = exiger_humain()
    if not ARRET.exists():
        print("Kill switch non actif.")
        return 0
    if _demander(tty, "Taper REPRISE pour lever le kill switch : ") != "REPRISE":
        sys.exit("Rien n'est fait.")
    ARRET.unlink()
    Journal().ecrire(evenement="kill-switch", etat="leve", par=os.environ.get("SUDO_USER"))
    subprocess.run(["systemctl", "start", "si-runner-demandes.path"], check=False)
    print("Kill switch levé. Si le coffre a été révoqué : sudo si-coffre approle si-runner puis sudo ./install.sh 77.")
    return 0


def cmd_totp_init(a):
    tty = exiger_humain()
    nom = a.validateur
    if not re.fullmatch(r"[a-z0-9._-]{1,64}", nom):
        sys.exit("Nom invalide (identique au compte de l'interface de gestion).")
    f = TOTP_DIR / nom
    if f.exists() and not a.remplacer:
        sys.exit(f"Graine déjà présente pour {nom} (--remplacer pour la changer).")
    graine = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    tty.write(f"\nÀ saisir dans l'application d'authentification de {nom} (affiché une seule fois, jamais journalisé) :\n"
              f"  clé : {graine}\n  URI : otpauth://totp/SI-IA%20runner:{nom}?secret={graine}&issuer=SI-IA%20runner"
              "&digits=6&period=30\n")
    code = _demander(tty, "Code affiché par l'application (contrôle) : ")
    if not any(hmac.compare_digest(totp(graine, time.time() + d * 30), code) for d in (-1, 0, 1)):
        sys.exit("Code incorrect : rien n'est enregistré.")
    TOTP_DIR.mkdir(mode=0o750, parents=True, exist_ok=True)
    ecrire_atomique(f, graine + "\n", 0o640)
    u = pwd.getpwnam(RUNNER_USER)
    os.chown(f, 0, u.pw_gid)
    tty.write("\033[2J\033[H")
    Journal().ecrire(evenement="totp-init", validateur=nom, par=os.environ.get("SUDO_USER"))
    print(f"Graine TOTP enregistrée pour {nom} ({f}, root:{RUNNER_USER} 640). Écran effacé.")
    return 0


def cmd_journal(a):
    j = Journal()
    if a.verifier:
        ok, msg, _ = j.verifier()
        print(("OK : " if ok else "ALERTE : ") + msg)
        return 0 if ok else 3
    evs = list(j.evenements())[-a.n:]
    for e in evs:
        print(f"{e.get('horodatage')} {e.get('evenement'):<16} {e.get('chg') or '':<26} "
              f"{e.get('action') or e.get('operation') or ''} {e.get('resultat') or e.get('raison') or ''}")
    return 0


def cmd_selftest(a):
    erreurs = []
    if totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59, chiffres=8) != "94287082":
        erreurs.append("TOTP : vecteur RFC 6238 incorrect")
    m = Masque()
    m.ajouter("MotDePasseTest42")
    if MASQUE not in m.texte("x MotDePasseTest42 y"):
        erreurs.append("masquage")
    ctx = Ctx({"job": "SOCLE QUOT", "n": 3}, {"url": "https://x"}, {}, None, m)
    ctx.r["etat"] = {"json": {"data": [{"id": "a/b", "lastResult": "Failed"}]}}
    if ctx.rendre("/j/{{r.etat.json.data[0].id|url}}/{{p.job|maj}}") != "/j/a%2Fb/SOCLE QUOT" or ctx.rendre("{{p.n}}") != 3:
        erreurs.append("gabarits")
    ok, _ = controler(ctx.r["etat"], [{"chemin": "json.data[0].lastResult", "dans": ["Failed"]},
                                      {"chemin": "json.data", "nombre": 1}], ctx)
    if not ok:
        erreurs.append("vérifications")
    try:
        if not dans_plage(["tous 00:00-24:00"]) or dans_plage(["lun 00:00-00:01"], dt.datetime(2026, 10, 27, 12, 0)):
            erreurs.append("plages horaires")
    except Refus as e:
        erreurs.append(str(e))
    with tempfile.TemporaryDirectory() as d:
        j = Journal(pathlib.Path(d) / "j.jsonl", syslog=False)
        j.ecrire(evenement="test", n=1)
        j.ecrire(evenement="test", n=2)
        if not j.verifier()[0]:
            erreurs.append("journal chaîné")
        lignes = (pathlib.Path(d) / "j.jsonl").read_text().splitlines()
        (pathlib.Path(d) / "j.jsonl").write_text(lignes[0].replace('"n":1', '"n":9') + "\n" + lignes[1] + "\n")
        if j.verifier()[0]:
            erreurs.append("journal : falsification non détectée")
    try:
        intd = interdits()
        for n in catalogue_noms():
            try:
                charger_action(n, intd)
                print(f"  catalogue : {n} valide")
            except Refus as e:
                erreurs.append(str(e))
        try:
            valider_parametres({"nom": "t", "parametres": {"s": {"type": "nom_service"}}}, {"s": "TermService"}, intd)
            erreurs.append("interdits : TermService accepté")
        except Refus:
            pass
    except Refus as e:
        print(f"  (catalogue non vérifié : {e})")
    for e in erreurs:
        print(f"  [KO] {e}")
    print("selftest : OK" if not erreurs else f"selftest : {len(erreurs)} erreur(s)")
    return 0 if not erreurs else 1


def main():
    ap = argparse.ArgumentParser(prog="si-runner", description="Exécution encadrée N3 (docs/runner.md)")
    sp = ap.add_subparsers(dest="cmd")
    s = sp.add_parser("catalogue", help="actions du catalogue")
    s.add_argument("--detail", action="store_true")
    s = sp.add_parser("preparer", help="préparer un dossier de changement (rien n'est exécuté)")
    s.add_argument("action", nargs="?")
    s.add_argument("parametres", nargs="*", help="nom=valeur")
    s.add_argument("--titre", default="")
    s.add_argument("--motif", default="")
    s.add_argument("--decision", default="", help="identifiant du dossier de décision si-team lié")
    s.add_argument("--fichier", help="plan YAML (titre, motif, decision, actions)")
    for nom in ("etat", "simuler"):
        s = sp.add_parser(nom)
        s.add_argument("dossier")
    s = sp.add_parser("executer")
    s.add_argument("dossier")
    s.add_argument("--reel", action="store_true", help="exécution réelle (sinon simulation)")
    s = sp.add_parser("arret", help="kill switch")
    s.add_argument("--motif", default="")
    s.add_argument("--coffre", action="store_true", help="révoquer aussi le runner dans OpenBao")
    sp.add_parser("reprise")
    s = sp.add_parser("totp-init")
    s.add_argument("validateur")
    s.add_argument("--remplacer", action="store_true")
    s = sp.add_parser("journal")
    s.add_argument("--verifier", action="store_true")
    s.add_argument("--n", type=int, default=30)
    sp.add_parser("selftest")
    sp.add_parser("_traiter")
    a = ap.parse_args()
    try:
        if a.cmd == "catalogue":
            return cmd_catalogue(a)
        if a.cmd == "preparer":
            return cmd_preparer(a)
        if a.cmd == "etat":
            return cmd_etat(a)
        if a.cmd == "simuler":
            return cmd_executer(a, False)
        if a.cmd == "executer":
            return cmd_executer(a, a.reel)
        if a.cmd == "arret":
            return cmd_arret(a)
        if a.cmd == "reprise":
            return cmd_reprise(a)
        if a.cmd == "totp-init":
            return cmd_totp_init(a)
        if a.cmd == "journal":
            return cmd_journal(a)
        if a.cmd == "selftest":
            return cmd_selftest(a)
        if a.cmd == "_traiter":
            return traiter()
    except Refus as e:
        print(f"REFUS : {e}", file=sys.stderr)
        return 2
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
