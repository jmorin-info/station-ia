#!/usr/bin/env python3
"""si-agent : exécution autonome ENCADRÉE de la station IA (niveaux N1 → N4, docs/agent.md).

Les modèles (si-assistant / si-reflexion dans Open WebUI, Claude par le pont ou Claude Code) demandent des actions
par des outils MCP / OpenAPI ; ce service, sous le compte système dédié « si-agent », décide selon la POLITIQUE :

  N1 lecture      commande reconnue comme lecture (si-ps --lecture, si-forti, catalogue station « lecture »)
                  → exécutée tout de suite, journalisée, sortie expurgée et plafonnée ;
  N2/N3 écriture  → DEMANDE en attente : aperçu (simulation), empreinte, notification ; exécutée seulement après
                  validation HUMAINE par un canal authentifié (chat Open WebUI « Valider », page Agent de l'interface
                  de gestion ou terminal) ; TOTP selon la criticité (toujours pour DC / Tier 0 et hors chat), double
                  validation pour les criticités listées ; puis contrôle et retour arrière s'ils sont définis ;
  N4 borné        action du catalogue n4.yaml pré-approuvée : paramètres fermés, plafonds, plages, notifiée ;
  interdits       interdits.tsv EXEMPLE (via si_acces), hôtes interdits, règles station : TOUJOURS refusés.

Aucun modèle ne peut valider : les jetons « client » (modèles) n'ouvrent que lire / proposer / N4 ; les jetons
« canal » (humains) ouvrent la validation, et seul le canal Open WebUI peut valider sans TOTP (criticité basse).
Journal append-only chaîné (/var/log/si-agent/journal.jsonl, chattr +a, copie syslog auth « si-agent »).
Kill switch : /etc/si-ia/agent/ARRET (sudo si-agent arret) ou /var/lib/si-agent/ARRET (bouton de l'interface).

    si-agent serve                         service HTTP 127.0.0.1:AGENT_PORT (unité si-agent.service)
    si-agent fond                          boucle de fond (timer) : constats, N4, propositions, rapport quotidien
    si-agent attente | voir <id>           demandes (root ou si-agent)
    sudo si-agent valider <id> | refuser <id>      validation au terminal (TTY + TOTP)
    sudo si-agent arret [--motif …] | reprise      kill switch
    sudo si-agent seance ouvrir [--ecriture] [--ssh] [--duree 8h] | fermer | etat
    sudo si-agent totp-init <validateur> [--depuis-runner]
    si-agent journal [--n 50] [--verifier] | rapport | selftest
Bibliothèque standard + PyYAML ; exécuté par /usr/bin/python3 -I depuis une copie root (/usr/local/lib/si-ia/si_agent.py).
"""
import argparse
import base64
from collections import deque
import datetime as dt
import fcntl
import getpass
import hashlib
import hmac
import importlib.util
import json
import os
import pathlib
import pwd
import re
import secrets
import shlex
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import yaml

VERSION = "1.0.0"
ICI = pathlib.Path(__file__).resolve().parent
INSTALLE = str(ICI).startswith("/usr/local/lib/si-ia")
# Surcharges par l'environnement : copie de travail + SI_AGENT_TEST=1 seulement (tests hors ligne). Installé, le
# service lit toujours /etc, /var : un agent ne peut pas pointer vers une politique de sa fabrication.
_TEST = (not INSTALLE) and os.environ.get("SI_AGENT_TEST") == "1"
_BASE = pathlib.Path(os.environ["SI_AGENT_BASE"]) if _TEST and os.environ.get("SI_AGENT_BASE") else None


def _chemin(defaut, rel):
    return (_BASE / rel) if _BASE else pathlib.Path(defaut)


ETC = _chemin("/etc/si-ia/agent", "etc")
VAR = _chemin("/var/lib/si-agent", "var")
LOGD = _chemin("/var/log/si-agent", "log")
ENV_FILE = _chemin("/etc/si-ia/si-ia.env", "si-ia.env")
POLITIQUE_F = ETC / "politique.yaml"
N4_F = ETC / "n4.yaml"
JETONS = ETC / "jetons"
TOTP_DIR = ETC / "totp"
RUNNER_TOTP = _chemin("/etc/si-ia/runner/totp", "runner-totp")
ARRET_ETC = ETC / "ARRET"
ARRET_VAR = VAR / "ARRET"
DEMANDES = VAR / "demandes"
SORTIES = VAR / "sorties"
ETAT = VAR / "etat"
JOURNAL_F = LOGD / "journal.jsonl"
RUN = _chemin("/run/si-agent", "run")
COMPTE = "si-agent"

if _TEST:
    SI_PS = [os.environ.get("SI_AGENT_SI_PS", "si-ps")]
    SI_FORTI = [os.environ.get("SI_AGENT_SI_FORTI", "si-forti")]
    STATION = json.loads(os.environ.get("SI_AGENT_STATION", '["si-agent-station"]'))
    SI_ACCES_PY = os.environ.get("SI_AGENT_SI_ACCES", str(ICI.parent / "acces-distant" / "si_acces.py"))
else:
    SI_PS = ["/usr/local/bin/si-ps"]
    SI_FORTI = ["/usr/local/bin/si-forti"]
    STATION = ["/usr/bin/sudo", "-n", "/usr/local/sbin/si-agent-station"]
    SI_ACCES_PY = "/usr/local/lib/si-ia/si_acces.py"

RX_ID = re.compile(r"^agt-\d{8}-\d{6}-[0-9a-f]{4}$")
RX_NOM = re.compile(r"^[a-z0-9._-]{1,64}$")
CRITICITES = ("faible", "moyenne", "haute", "critique")
JOURS = {"lun": 0, "mar": 1, "mer": 2, "jeu": 3, "ven": 4, "sam": 5, "dim": 6}
MAX_CORPS = 256 * 1024
FINAUX = ("executee", "echec", "refusee", "expiree", "annulee", "retour-arriere")


class Refus(Exception):
    """Demande refusée par une règle (le message est renvoyé au modèle)."""


# ================================================================================================ configuration
def lire_env(p=ENV_FILE):
    d = {}
    try:
        for ligne in pathlib.Path(p).read_text(encoding="utf-8").splitlines():
            m = re.match(r"^\s*([A-Z][A-Z0-9_]*)=(.*)$", ligne)
            if m:
                d[m.group(1)] = re.sub(r"\s+#.*$", "", m.group(2)).strip().strip("'\"")
    except OSError:
        pass
    return d


ENVD = lire_env()
SI_ROOT = pathlib.Path(os.environ["SI_ROOT"]) if _TEST and os.environ.get("SI_ROOT") else \
    pathlib.Path(ENVD.get("SI_ROOT") or "/srv/si-kb")
RAPPORTS = SI_ROOT / "99_ADMIN" / "agent" / "rapports"
PORT = int(ENVD.get("AGENT_PORT") or 8100)


def politique():
    try:
        d = yaml.safe_load(POLITIQUE_F.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as e:
        raise Refus(f"politique {POLITIQUE_F} illisible ({type(e).__name__}) : tout est refusé par prudence") from None
    if not isinstance(d, dict):
        raise Refus("politique : contenu inattendu — refus par prudence")
    d.setdefault("validateurs", {})
    d.setdefault("clients", {})
    d.setdefault("lecture", {})
    d.setdefault("notifications", {})
    d.setdefault("fond", {})
    if d.get("totp_a_partir_de", "haute") not in CRITICITES:
        raise Refus("politique : totp_a_partir_de invalide — refus par prudence")
    return d


def catalogue_n4():
    try:
        d = yaml.safe_load(N4_F.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return {}
    return {a["nom"]: a for a in (d.get("actions") or []) if isinstance(a, dict) and a.get("nom")}


def maintenant():
    return dt.datetime.now().astimezone()


def iso(t=None):
    return (t or maintenant()).isoformat(timespec="seconds")


def _canon(d):
    return json.dumps(d, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def sha256(s):
    return hashlib.sha256(s.encode("utf-8") if isinstance(s, str) else s).hexdigest()


def ecrire_atomique(p, texte, mode=0o640):
    p = pathlib.Path(p)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f".{p.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(texte)
    os.replace(tmp, p)


def arret_actif():
    for p in (ARRET_ETC, ARRET_VAR):
        if p.exists():
            try:
                return json.loads(p.read_text(encoding="utf-8")) or {"motif": ""}
            except (OSError, ValueError):
                return {"motif": "fichier ARRET présent"}
    return None


# ================================================================================================ expurgation
_REDACT = None


def expurger(texte):
    """kb/redact.py de la station (mêmes motifs que la base) ; repli minimal sinon."""
    global _REDACT
    if _REDACT is None:
        _REDACT = False
        for cand in (pathlib.Path(ENVD.get("SI_APP") or "/opt/si-ia") / "kb" / "redact.py", ICI / "redact.py"):
            try:
                if cand.is_file():
                    spec = importlib.util.spec_from_file_location("si_redact_agent", cand)
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    _REDACT = mod.redact
                    break
            except Exception:  # noqa: BLE001
                _REDACT = False
    texte = str(texte)
    if _REDACT:
        try:
            return _REDACT(texte)[0]
        except Exception:  # noqa: BLE001
            pass
    texte = re.sub(r"(?im)^(\s*set\s+(password|passwd|psksecret|secret|key|private-key|passphrase)\s+).*$", r"\1‹SECRET-EXPURGÉ›", texte)
    texte = re.sub(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", "‹SECRET-EXPURGÉ›", texte, flags=re.S)
    return re.sub(r"(?i)\b(password|mdp|secret|token|jeton|api[_-]?key)(\s*[:=]\s*)\S{6,}", r"\1\2‹SECRET-EXPURGÉ›", texte)


def expurger_obj(o):
    """Expurgation valeur par valeur (une expurgation du JSON entier pourrait en casser la syntaxe)."""
    if isinstance(o, dict):
        return {k: expurger_obj(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [expurger_obj(v) for v in o]
    if isinstance(o, str):
        return expurger(o)
    if o is None or isinstance(o, (bool, int, float)):
        return o
    return expurger(str(o))


# ================================================================================================ journal chaîné
def _sans_specification_journal(value):
    if isinstance(value,dict):return {k:_sans_specification_journal(v) for k,v in value.items()}
    if isinstance(value,list):return [_sans_specification_journal(v) for v in value]
    if isinstance(value,str):
        return re.sub(r"((?:tache-lancer|tache-travail|document-creer|plan-creer|planadmin-creer) )([A-Za-z0-9+/=]{24,})",
            lambda m:m.group(1)+"[specification sha256="+sha256(m.group(2))+"]",value)
    return value


class Journal:
    """Une ligne JSON par événement ; prec = empreinte de la ligne précédente ; empreinte = SHA-256(prec + JSON
    canonique). Toute ligne modifiée, supprimée ou insérée casse la chaîne (si-agent journal --verifier)."""

    def __init__(self, f=None, syslog=not _TEST):
        self.f = pathlib.Path(f or JOURNAL_F)
        self.syslog = syslog
        self.verrou = threading.Lock()

    def ecrire(self, **ev):
        ev = expurger_obj(_sans_specification_journal({"horodatage": iso(), "compte": pwd.getpwuid(os.getuid()).pw_name, **ev}))
        for k in ("prec", "empreinte"):                 # champs réservés au chaînage
            if k in ev:
                ev[f"{k}_evenement"] = ev.pop(k)
        self.f.parent.mkdir(parents=True, exist_ok=True)
        with self.verrou, open(self.f, "ab+") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            prec = self._derniere(fh)
            emp = sha256(prec + _canon(ev))
            fh.write((_canon({**ev, "prec": prec, "empreinte": emp}) + "\n").encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        if self.syslog:
            try:
                subprocess.run(["logger", "-t", "si-agent", "-p", "auth.notice", _canon({**ev, "empreinte": emp})[:3500]],
                               timeout=5, check=False)
            except (OSError, subprocess.SubprocessError):
                pass
        return emp

    @staticmethod
    def _derniere(fh):
        fh.seek(0, 2)
        n = fh.tell()
        if n == 0:
            return "0" * 64
        fh.seek(max(0, n - 262144))
        lignes = [x for x in fh.read().split(b"\n") if x.strip()]
        try:
            return json.loads(lignes[-1].decode("utf-8"))["empreinte"]
        except (IndexError, ValueError, KeyError):
            raise Refus("journal illisible (dernière ligne) : si-agent journal --verifier") from None

    def verifier(self):
        prec, n = "0" * 64, 0
        try:
            fh = open(self.f, "rb")
        except OSError:
            return True, "journal vide", 0
        with fh:
            for i, brut in enumerate(fh, 1):
                if not brut.strip():
                    continue
                try:
                    d = json.loads(brut.decode("utf-8"))
                except ValueError:
                    return False, f"ligne {i} : JSON invalide", n
                emp, p = d.pop("empreinte", ""), d.pop("prec", "")
                if p != prec:
                    return False, f"ligne {i} : chaînage rompu (ligne supprimée ou insérée)", n
                if sha256(p + _canon(d)) != emp:
                    return False, f"ligne {i} : empreinte incorrecte (ligne modifiée)", n
                prec, n = emp, n + 1
        return True, f"{n} événement(s), chaîne intègre, dernière empreinte {prec[:16]}…", n

    def evenements(self, depuis=None):
        try:
            with open(self.f, encoding="utf-8") as fh:
                for brut in fh:
                    try:
                        e = json.loads(brut)
                    except ValueError:
                        continue
                    if depuis and e.get("horodatage", "") < depuis:
                        continue
                    yield e
        except OSError:
            return


JOURNAL = Journal()


# ================================================================================================ TOTP (RFC 6238)
def totp(graine_b32, t=None, pas=30, chiffres=6):
    cle = base64.b32decode(graine_b32.upper() + "=" * (-len(graine_b32) % 8))
    compteur = int((time.time() if t is None else t) // pas)
    h = hmac.new(cle, struct.pack(">Q", compteur), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return str((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** chiffres)).zfill(chiffres)


_TOTP_VERROU = threading.Lock()


def verifier_totp(nom, code):
    """Code du validateur (fenêtre ±30 s), réutilisation interdite. Graines root:si-agent 640."""
    if not RX_NOM.fullmatch(nom or "") or not re.fullmatch(r"\d{6}", str(code or "")):
        return False
    try:
        graine = (TOTP_DIR / nom).read_text(encoding="utf-8").strip()
    except OSError:
        return False
    ETAT.mkdir(parents=True, exist_ok=True)
    f = ETAT / "totp-utilises.json"
    with _TOTP_VERROU, open(ETAT / "totp.lock", "a") as v:
        fcntl.flock(v, fcntl.LOCK_EX)
        try:
            utilises = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            utilises = {}
        for d in (-1, 0, 1):
            c = int(time.time() // 30) + d
            if hmac.compare_digest(totp(graine, c * 30), str(code)):
                if c <= int(utilises.get(nom, 0)):
                    return False
                utilises[nom] = c
                ecrire_atomique(f, json.dumps(utilises), 0o600)
                return True
    return False


# ================================================================================================ plages
def _jours(spec):
    out = set()
    for morceau in spec.split(","):
        if "-" in morceau:
            a, b = morceau.split("-")
            i, j = JOURS[a], JOURS[b]
            out |= set(range(i, j + 1)) if i <= j else set(range(i, 7)) | set(range(0, j + 1))
        else:
            out.add(JOURS[morceau])
    return out


def dans_plage(plages, t=None):
    t = t or maintenant()
    if not plages:
        return True
    for p in plages:
        m = re.fullmatch(r"\s*([a-z,-]+)\s+(\d\d):(\d\d)-(\d\d):(\d\d)\s*", str(p))
        if not m:
            continue
        try:
            jours = _jours(m.group(1))
        except KeyError:
            continue
        hm = t.hour * 60 + t.minute
        if t.weekday() in jours and int(m.group(2)) * 60 + int(m.group(3)) <= hm <= int(m.group(4)) * 60 + int(m.group(5)):
            return True
    return False


# ================================================================================================ classification
_ACCES = None


def acces():
    """Module si_acces (étape 78) : inventaire, interdits EXEMPLE, analyse lecture / écriture / CLI."""
    global _ACCES
    if _ACCES is None:
        if not pathlib.Path(SI_ACCES_PY).is_file():
            raise Refus("accès distant non installé (étape 78) : cibles du SI inactives")
        spec = importlib.util.spec_from_file_location("si_acces_agent", SI_ACCES_PY)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _ACCES = mod
    return _ACCES


_CAT_STATION = {"t": 0, "d": None}


def catalogue_station():
    if _CAT_STATION["d"] is None or time.time() - _CAT_STATION["t"] > 300:
        try:
            r = subprocess.run(STATION + ["catalogue"], capture_output=True, text=True, timeout=30, check=False)
            _CAT_STATION["d"] = json.loads(r.stdout) if r.returncode == 0 else None
        except (OSError, ValueError, subprocess.SubprocessError):
            _CAT_STATION["d"] = None
        _CAT_STATION["t"] = time.time()
    if not _CAT_STATION["d"]:
        raise Refus("assistant station indisponible (si-agent-station, règle sudoers de l'étape 81)")
    return _CAT_STATION["d"]


def _unite(u):
    return u if "." in u else u + ".service"


def traduire_station(commande):
    """Commande en langage courant → action du catalogue station (aucun shell n'est jamais lancé)."""
    c = commande.strip()
    if re.search(r"[;&|`$<>\n]|\$\(", c):
        raise Refus("station : pas d'enchaînement, de redirection ni de substitution (une action du catalogue)")
    try:
        t = shlex.split(c)
    except ValueError as e:
        raise Refus(f"station : commande illisible ({e})") from None
    if not t:
        raise Refus("station : commande vide")
    t = [x for x in t if x not in ("sudo", "--no-pager", "-l", "--full")]
    if not t:
        raise Refus("station : commande vide")
    p, a = t[0], t[1:]

    def opt(nom, defaut=None):
        for i, x in enumerate(a):
            if x == nom and i + 1 < len(a):
                return a[i + 1]
            if x.startswith(nom + "="):
                return x.split("=", 1)[1]
        return defaut

    if p == "systemctl" and a:
        verbe = a[0]
        if verbe in ("status", "restart", "start", "stop") and len(a) >= 2:
            return {"status": "statut-service", "restart": "redemarrer-service", "start": "demarrer-service",
                    "stop": "arreter-service"}[verbe], [_unite(a[1])]
        if verbe == "list-units" or verbe == "--failed":
            return "etat-services", []
        if verbe == "list-timers":
            return "timers", []
        if verbe in ("is-active", "is-failed") and len(a) >= 2:
            return "statut-service", [_unite(a[1])]
    if p == "journalctl":
        u = opt("-u") or opt("--unit")
        if u:
            n = opt("-n") or opt("--lines") or "100"
            return "journal-service", [_unite(u), n]
    if p == "docker" and a:
        if a[0] == "ps":
            return "conteneurs", []
        if a[0] == "logs" and len(a) >= 2:
            return "journal-conteneur", [a[-1], opt("--tail") or opt("-n") or "100"]
        if a[0] == "restart" and len(a) >= 2:
            return "redemarrer-conteneur", [a[-1]]
    simples = {"df": "disque", "free": "memoire", "uptime": "charge", "nvidia-smi": "gpu", "rocm-smi": "gpu",
               "amd-smi": "gpu", "ss": "ecoute", "netstat": "ecoute"}
    if p in simples:
        return simples[p], []
    if p in ("bash", "sh") and len(a) == 2 and a[0] == "-n":
        m = re.search(r"(\d\d)-[\w-]+\.sh$", a[1])
        if m:
            return "etape-syntaxe", [m.group(1)]
    if re.search(r"install\.sh$", p) and a:
        return "relancer-etape", [a[0]]
    if p in ("notification-enregistrer","rechercher-fichiers"):
        return p, a
    if p.startswith(("document-", "plan-", "planadmin-")):
        return p, a
    if p in ("documentation-importer", "tache-lancer", "tache-travail", "tache-espace", "tache-etat", "tache-arreter", "programmes"):
        return p, a
    # forme directe : « <action> arg1 arg2 » ou « <action> nom=valeur »
    return p, [x.split("=", 1)[1] if "=" in x else x for x in a]


def classer(cible, commande, pol):
    """→ étape normalisée {cible, outil, commande, nature, criticite, type_cible, action, args}. Lève Refus."""
    cible = str(cible or "").strip()
    commande = str(commande or "").strip()
    if not cible or not commande:
        raise Refus("cible et commande obligatoires (cible = « station » ou un hôte de l'inventaire)")
    if len(commande) > (120000 if commande.startswith(("winrm-executer ", "tache-lancer ", "tache-travail ", "document-creer ", "plan-creer ", "notification-enregistrer ", "planadmin-creer ")) else 4000):
        raise Refus("commande trop longue (4000 caractères)")
    if cible.lower() in ("station", "localhost", "si-ia", "locale"):
        if not pol.get("station", False):
            raise Refus("actions station désactivées (politique : station: false)")
        action, args = traduire_station(commande)
        cat = catalogue_station()
        if action not in cat:
            raise Refus(f"station : « {action} » hors catalogue (agent_catalogue). Le shell libre n'existe pas ici.")
        r = subprocess.run(STATION + ["verifier", action, *args], capture_output=True, text=True, timeout=30, check=False)
        if r.returncode != 0:
            raise Refus((r.stderr or r.stdout).strip().removeprefix("REFUS : ") or "station : refusé")
        info = cat[action]
        nature = "lecture" if info["nature"] in ("lecture",) else "ecriture"
        return {"cible": "station", "outil": "station", "type_cible": "station", "action": action, "args": args,
                "commande": f"{action} {' '.join(args)}".strip(), "nature": nature,
                "criticite": info.get("criticite") or ("faible" if nature == "ecriture" else None),
                "controle_auto": info.get("controle"), "retour_auto": info.get("retour")}
    if not pol.get("distant", False):
        raise Refus("cibles du SI inactives (politique : distant: false — étape 78, comptes et séance à mettre en place)")
    A = acces()
    regles = A.charger_interdits()
    hotes = A.charger_inventaire()
    h = hotes.get(cible.lower())
    if not h:
        raise Refus(f"hôte « {cible} » absent de l'inventaire hotes.tsv")
    outil = "forti" if h["transport"] == "ssh-cli" else "ps"
    try:
        A.hote_autorise(hotes, regles, cible, outil)
    except A.Refus as e:
        raise Refus(str(e)) from None
    base = {"cible": h["nom"], "outil": outil, "type_cible": h["type"], "commande": commande}
    if outil == "forti":
        try:
            A.analyser_cli(h["type"], commande, regles)
        except A.Refus as e:
            raise Refus(f"{e} — si-forti n'écrit jamais : un changement Fortinet/Aruba passe par FortiManager ou un "
                        "dossier du runner (si-runner preparer fortigate-objet-adresse …, double validation)") from None
        return {**base, "nature": "lecture", "criticite": None}
    try:
        A.appliquer(regles, "commande", commande)
        A.appliquer(regles, "lecture", commande)     # ex. Get-WinEvent sans -MaxEvents : refusé, jamais « écriture »
    except A.Refus as e:
        raise Refus(str(e)) from None
    try:
        A.analyser_lecture(commande, regles)
        return {**base, "nature": "lecture", "criticite": None}
    except A.Refus as e_lecture:
        try:
            A.analyser_ecriture(commande, regles)
        except A.Refus as e:
            raise Refus(str(e)) from None
        if h["palier"] < 2 or h["jea"] == "-" or h["compte_ecriture"] == "-":
            raise Refus(f"{h['nom']} : écriture non ouverte (palier {h['palier']}, JEA {h['jea']}) — {e_lecture}")
        crit = (pol.get("criticite_cibles") or {}).get(h["type"], "moyenne")
        if h["type"] == "dc":
            crit = "critique"
        return {**base, "nature": "ecriture", "criticite": crit if crit in CRITICITES else "moyenne"}


def exigences(etapes, pol):
    """Criticité globale, TOTP, nombre de validations."""
    crits = [e["criticite"] for e in etapes if e["nature"] == "ecriture" and e.get("criticite")]
    crit = max(crits, key=CRITICITES.index) if crits else "faible"
    seuil = pol.get("totp_a_partir_de", "haute")
    tier0 = any(e.get("type_cible") == "dc" for e in etapes if e["nature"] == "ecriture")
    besoin_totp = tier0 or CRITICITES.index(crit) >= CRITICITES.index(seuil)
    n = 2 if crit in (pol.get("double_validation") or []) else 1
    return crit, besoin_totp, n, tier0


# ================================================================================================ exécution
def _politique_restitution(client, pol):
    if client != "claude":
        return "brut"
    v = (pol.get("restitution_claude") or ENVD.get("ACCES_DISTANT_RESTITUTION_CLAUDE") or "brut").lower()
    return v if v in ("brut", "resume", "local") else "resume"


def executer_etape(e, client, pol, motif="", ident="", focus=""):
    """→ (code, sortie). Code 2 = refus par l'outil, 3 = prérequis manquant."""
    delai = int(pol.get("delai_commande_s") or 300)
    if e["outil"] == "station":
        mode = "executer"
        argv = STATION + [mode, e["action"], *e["args"]]
    elif e["outil"] == "forti":
        argv = SI_FORTI + [e["cible"]]
    elif e["nature"] == "lecture":
        argv = SI_PS + ["--lecture", e["cible"]]
    else:
        argv = SI_PS + ["--ecriture", e["cible"], "--motif", f"{motif[:200]} [si-agent {ident}]"]
    if e["outil"] in ("ps", "forti"):
        r = _politique_restitution(client, pol)
        if r == "local":
            argv.append("--local")
        elif r == "resume" or focus:
            argv += ["--resume", focus or "état général, erreurs, anomalies, comptes et totaux"]
        argv += ["--", e["commande"]]
    env = dict(os.environ) if _TEST else \
        {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "HOME", "SSH_AUTH_SOCK", "TZ")}
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=delai + 30, check=False, env=env)
    except FileNotFoundError:
        return 3, f"outil absent : {argv[0]} (étape 78 / 81)"
    except subprocess.TimeoutExpired:
        return 1, f"délai dépassé ({delai} s)"
    sortie = p.stdout + (f"\n[stderr]\n{p.stderr.strip()}" if p.stderr.strip() else "")
    return p.returncode, sortie


def conserver_sortie(ident, texte):
    try:
        SORTIES.mkdir(parents=True, exist_ok=True)
        f = SORTIES / f"{ident}.txt"
        ecrire_atomique(f, texte, 0o600)
        return str(f)
    except OSError:
        return ""


def restituer(texte, pol):
    m = int((pol.get("lecture") or {}).get("max_sortie") or 12000)
    t = expurger(texte)
    return t if len(t) <= m else t[:m] + f"\n[… tronqué à {m} caractères : affiner la commande ou demander un résumé (focus)]"


# ================================================================================================ demandes
_VERROU = threading.RLock()


def nouvel_id():
    return f"agt-{maintenant():%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"


def charger(ident):
    if not RX_ID.fullmatch(str(ident or "")):
        raise Refus("identifiant de demande invalide")
    try:
        return json.loads((DEMANDES / f"{ident}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise Refus(f"demande {ident} introuvable") from None


def sauver(d):
    ecrire_atomique(DEMANDES / f"{d['id']}.json", json.dumps(d, ensure_ascii=False, indent=1), 0o640)


def lister(statut=None, client=None, depuis=None):
    out = []
    for f in sorted(DEMANDES.glob("agt-*.json")) if DEMANDES.is_dir() else []:
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if statut and d.get("statut") != statut:
            continue
        if client and d.get("client") != client:
            continue
        if depuis and d.get("cree", "") < depuis:
            continue
        out.append(d)
    return out


def empreinte_demande(d):
    return sha256(_canon({k: d.get(k) for k in ("etapes", "controle", "retour_arriere", "motif")}))


def expirer():
    n = 0
    with _VERROU:
        for d in lister("en_attente"):
            if d.get("expire", "") and d["expire"] < iso():
                d["statut"] = "expiree"
                sauver(d)
                JOURNAL.ecrire(evenement="demande-expiree", id=d["id"])
                n += 1
    return n


def apercu_etape(e, motif):
    """Simulation : aucune modification (si-ps --simuler, si-agent-station simuler)."""
    if e["outil"] == "station":
        argv = STATION + ["simuler", e["action"], *e["args"]]
    elif e["outil"] == "ps":
        argv = SI_PS + ["--ecriture" if e["nature"] == "ecriture" else "--lecture", e["cible"], "--simuler"] + \
            (["--motif", f"{motif[:200]} [aperçu si-agent]"] if e["nature"] == "ecriture" else []) + ["--", e["commande"]]
    else:
        argv = SI_FORTI + [e["cible"], "--simuler", "--", e["commande"]]
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False)
        return expurger((p.stdout + p.stderr).strip())[:(120000 if e.get("action") in ("tache-lancer", "planadmin-creer", "planadmin-reprendre") else 3000)] or f"(code {p.returncode})"
    except (OSError, subprocess.SubprocessError) as ex:
        return f"aperçu indisponible ({type(ex).__name__})"


def proposer(etapes_brutes, motif, client, origine="", conversation="", controle=None, retour_arriere=None, pol=None,
             notifier_humain=True):
    """N1 si tout est lecture (exécuté tout de suite) ; sinon demande N3 en attente de validation humaine."""
    pol = pol or politique()
    verifier_ouvert(pol, client, "proposer")
    if not isinstance(etapes_brutes, list) or not etapes_brutes:
        raise Refus("au moins une commande attendue")
    if len(etapes_brutes) > int(pol.get("max_etapes") or 5):
        raise Refus(f"plan limité à {pol.get('max_etapes') or 5} commandes par demande")
    etapes = [classer(x.get("cible"), x.get("commande"), pol) for x in etapes_brutes]
    if all(e["nature"] == "lecture" for e in etapes):
        return {"niveau": "N1", "resultats": [lire_une(e, client, pol, origine) for e in etapes]}
    motif = str(motif or "").strip()
    if len(motif) < 10:
        raise Refus("écriture : motif obligatoire (≥ 10 caractères : pourquoi, référence ticket / décision)")
    ctl = None
    if controle and controle.get("commande"):
        ctl = classer(controle.get("cible") or etapes[-1]["cible"], controle["commande"], pol)
        if ctl["nature"] != "lecture":
            raise Refus("le contrôle après exécution doit être une LECTURE")
        ctl["attendu"] = str(controle.get("attendu") or "")[:300]
        try:
            re.compile(ctl["attendu"])
        except re.error:
            raise Refus("contrôle : « attendu » n'est pas une expression régulière valide") from None
    elif len(etapes) == 1 and etapes[0].get("controle_auto"):
        ctl = classer("station", f"{etapes[0]['controle_auto']} {' '.join(etapes[0]['args'])}".strip(), pol)
        ctl["attendu"] = ""
    ra = [classer(x.get("cible"), x.get("commande"), pol) for x in (retour_arriere or [])]
    for x in ra:
        if x["nature"] != "ecriture":
            raise Refus("retour arrière : commandes d'écriture attendues (sinon : contrôle)")
    tout = etapes + ra
    crit, besoin_totp, n_valid, tier0 = exigences(tout, pol)
    with _VERROU:
        expirer()
        if len(lister("en_attente")) >= int(pol.get("max_en_attente") or 20):
            raise Refus("trop de demandes en attente : faire valider ou annuler les précédentes")
        d = {"id": nouvel_id(), "version": 1, "cree": iso(), "client": client, "origine": str(origine)[:80],
             "conversation": str(conversation or "")[:80], "motif": motif[:600], "etapes": etapes, "controle": ctl,
             "retour_arriere": ra, "niveau": "N3", "criticite": crit, "totp": besoin_totp, "tier0": tier0,
             "validations_requises": n_valid, "validations": [], "statut": "en_attente",
             "expire": iso(maintenant() + dt.timedelta(minutes=int(pol.get("demande_ttl_min") or 30)))}
        d["empreinte"] = empreinte_demande(d)
        d["apercu"] = [apercu_etape(e, motif) for e in etapes]
        sauver(d)
    JOURNAL.ecrire(evenement="demande-creee", id=d["id"], client=client, origine=d["origine"], criticite=crit,
                   totp=besoin_totp, validations_requises=n_valid,
                   etapes=[f"{e['cible']}: {e['commande']}" for e in etapes], motif=motif[:300], empreinte_demande=d["empreinte"])
    if notifier_humain:
        notifier(f"Validation demandée ({crit}{', TOTP' if besoin_totp else ''}{', 2 validateurs' if n_valid > 1 else ''})",
                 f"{d['id']}\n" + "\n".join(f"• {e['cible']} : {e['commande'][:150]}" for e in etapes) + f"\nMotif : {motif[:200]}",
                 priorite=4 if crit in ("haute", "critique") else 3, lien=d["id"], pol=pol)
    return {"niveau": "N3", "demande": resume_demande(d)}


def resume_demande(d, complet=False):
    r = {k: d.get(k) for k in ("id", "statut", "cree", "expire", "client", "origine", "motif", "niveau", "criticite",
                               "totp", "validations_requises", "empreinte")}
    r["validations"] = [{"validateur": v["validateur"], "canal": v["canal"], "date": v["date"]} for v in d.get("validations", [])]
    r["etapes"] = [{"cible": e["cible"], "commande": e["commande"], "nature": e["nature"], "criticite": e.get("criticite")}
                   for e in d.get("etapes", [])]
    if d.get("controle"):
        r["controle"] = {"cible": d["controle"]["cible"], "commande": d["controle"]["commande"],
                         "attendu": d["controle"].get("attendu")}
    r["retour_arriere"] = [{"cible": e["cible"], "commande": e["commande"]} for e in d.get("retour_arriere") or []]
    r["apercu"] = d.get("apercu")
    if d.get("resultat"):
        r["resultat"] = d["resultat"]
    return r


ECHECS_TOTP_MAX = 5
_ECHECS_TOTP = {}


def _totp_echec(nom):
    """Compte les codes faux par validateur sur 15 min (le jeton du canal « ui » est lisible par le compte de
    l'interface : sans ce plafond, un processus local pourrait essayer des codes en boucle)."""
    t = time.time()
    lst = [x for x in _ECHECS_TOTP.get(nom, []) if t - x < 900] + [t]
    _ECHECS_TOTP[nom] = lst
    return len(lst)


def _totp_bloque(nom):
    return len([x for x in _ECHECS_TOTP.get(nom, []) if time.time() - x < 900]) >= ECHECS_TOTP_MAX


def validateur_de(pol, canal, identite):
    identite = str(identite or "").strip().lower()
    for nom, ids in (pol.get("validateurs") or {}).items():
        if identite and identite in [str(x).lower() for x in ((ids or {}).get(canal) or [])]:
            return nom
    return None


def valider(ident, canal, identite, empreinte, code_totp="", decision="valider", commentaire="", pol=None,
            asynchrone=True):
    pol = pol or politique()
    if arret_actif() and decision == "valider":
        raise Refus("kill switch actif : aucune validation acceptée")
    nom = validateur_de(pol, canal, identite)
    if not nom:
        JOURNAL.ecrire(evenement="validation-refusee", id=ident, canal=canal, identite=str(identite)[:80],
                       raison="identité non reconnue")
        raise Refus(f"« {identite} » n'est pas un validateur déclaré pour le canal {canal} (politique.yaml)")
    with _VERROU:
        expirer()
        d = charger(ident)
        if d["statut"] != "en_attente":
            raise Refus(f"demande {ident} : statut {d['statut']} (plus validable)")
        if not hmac.compare_digest(str(empreinte or ""), d["empreinte"]) or empreinte_demande(d) != d["empreinte"]:
            JOURNAL.ecrire(evenement="validation-refusee", id=ident, validateur=nom, canal=canal, raison="empreinte")
            raise Refus("empreinte différente de celle affichée : la demande a changé, relire l'aperçu")
        if decision == "refuser":
            d["statut"] = "refusee"
            d["validations"].append({"validateur": nom, "canal": canal, "date": iso(), "decision": "refuser",
                                     "commentaire": str(commentaire)[:300]})
            sauver(d)
            JOURNAL.ecrire(evenement="demande-refusee", id=ident, validateur=nom, canal=canal, commentaire=str(commentaire)[:300])
            return resume_demande(d)
        if any(v["validateur"] == nom for v in d["validations"]):
            raise Refus("ce validateur a déjà validé : une double validation exige un SECOND validateur distinct")
        totp_exige = d["totp"] or canal != "openwebui"
        if totp_exige and _totp_bloque(nom):
            raise Refus(f"validations TOTP de {nom} bloquées 15 min après {ECHECS_TOTP_MAX} échecs (force brute ?)")
        if totp_exige and not verifier_totp(nom, code_totp):
            n_ech = _totp_echec(nom)
            JOURNAL.ecrire(evenement="validation-refusee", id=ident, validateur=nom, canal=canal, raison="TOTP", echecs=n_ech)
            if n_ech == ECHECS_TOTP_MAX:
                notifier("TOTP : validations bloquées", f"{ECHECS_TOTP_MAX} codes faux pour {nom} (canal {canal}) : "
                         "blocage 15 min. Tentative de force brute ?", priorite=5, pol=pol)
            raise Refus("code TOTP invalide, absent ou déjà utilisé" + ("" if d["totp"] else
                        f" (le canal {canal} exige toujours un TOTP ; sans TOTP : bouton Valider du chat)"))
        d["validations"].append({"validateur": nom, "canal": canal, "date": iso(), "decision": "valider",
                                 "totp": bool(totp_exige), "commentaire": str(commentaire)[:300]})
        JOURNAL.ecrire(evenement="validation", id=ident, validateur=nom, canal=canal, totp=bool(totp_exige),
                       n=len(d["validations"]), requises=d["validations_requises"], empreinte_demande=d["empreinte"])
        if len([v for v in d["validations"] if v["decision"] == "valider"]) < d["validations_requises"]:
            sauver(d)
            notifier("Seconde validation requise", f"{ident} validée par {nom} ; un second validateur doit confirmer.",
                     lien=ident, pol=pol)
            return resume_demande(d)
        d["statut"] = "en_cours"
        sauver(d)
    if asynchrone:
        threading.Thread(target=executer_demande, args=(ident,), daemon=True).start()
    else:
        executer_demande(ident)
    return resume_demande(charger(ident))


def executer_demande(ident):
    pol = politique()
    d = charger(ident)
    res = {"debut": iso(), "etapes": []}
    statut = "executee"
    if not dans_plage(pol.get("plages_ecriture")):
        statut, res["erreur"] = "echec", "hors plage d'écriture (politique : plages_ecriture)"
    for i, e in enumerate(d["etapes"] if statut == "executee" else []):
        if arret_actif():
            statut, res["erreur"] = "echec", "kill switch activé pendant l'exécution"
            break
        t0 = time.time()
        code, sortie = executer_etape(e, d["client"], pol, d["motif"], ident)
        brut = conserver_sortie(f"{ident}-{i + 1}", sortie)
        res["etapes"].append({"cible": e["cible"], "commande": e["commande"], "code": code,
                              "duree_s": round(time.time() - t0, 1), "sortie": restituer(sortie, pol)[:4000],
                              "brut": brut})
        JOURNAL.ecrire(evenement="execution", id=ident, etape=i + 1, cible=e["cible"], commande=e["commande"],
                       code=code, sortie_sha256=sha256(sortie), duree_s=round(time.time() - t0, 1))
        if code != 0:
            statut = "echec"
            break
    if statut == "executee" and d.get("controle"):
        c = d["controle"]
        code, sortie = executer_etape(c, d["client"], pol, d["motif"], ident)
        ok = code == 0 and (not c.get("attendu") or re.search(c["attendu"], sortie, re.M) is not None)
        res["controle"] = {"commande": c["commande"], "code": code, "conforme": ok, "sortie": restituer(sortie, pol)[:3000]}
        JOURNAL.ecrire(evenement="controle", id=ident, conforme=ok, code=code)
        if not ok:
            statut = "echec"
    if statut == "echec" and d.get("retour_arriere") and res["etapes"]:
        res["retour_arriere"] = []
        for e in d["retour_arriere"]:
            if arret_actif():
                break
            code, sortie = executer_etape(e, d["client"], pol, d["motif"] + " (retour arrière)", ident)
            res["retour_arriere"].append({"cible": e["cible"], "commande": e["commande"], "code": code,
                                          "sortie": restituer(sortie, pol)[:2000]})
            JOURNAL.ecrire(evenement="retour-arriere", id=ident, cible=e["cible"], commande=e["commande"], code=code)
        statut = "retour-arriere"
    res["fin"] = iso()
    with _VERROU:
        d = charger(ident)
        d["statut"], d["resultat"] = statut, res
        sauver(d)
    JOURNAL.ecrire(evenement="demande-terminee", id=ident, statut=statut)
    notifier(f"Demande {statut}", f"{ident} : {statut}" + (f" — {res.get('erreur')}" if res.get("erreur") else ""),
             priorite=4 if statut != "executee" else 2, lien=ident, pol=pol)
    return statut


def annuler(ident, client):
    with _VERROU:
        d = charger(ident)
        if d["client"] != client:
            raise Refus("demande d'un autre client")
        if d["statut"] != "en_attente":
            raise Refus(f"statut {d['statut']} : plus annulable")
        d["statut"] = "annulee"
        sauver(d)
    JOURNAL.ecrire(evenement="demande-annulee", id=ident, client=client)
    return resume_demande(d)


# ================================================================================================ lecture N1
_COMPTEURS = {}
_C_VERROU = threading.Lock()
_SUIVI_JOBS = {}


def verifier_quota_lecture(client, commande, pol):
    """Le polling d'état d'un job ne consomme pas le quota N1 horaire.

    Les identifiants sont strictement validés et ce chemin lecture seule est
    plafonné à 20 requêtes/s par client pour protéger le service.
    """
    cmd = str(commande or "").strip()
    if re.fullmatch(r"tache-etat job-[0-9a-f]{24}", cmd):
        maintenant = time.monotonic()
        with _C_VERROU:
            q = _SUIVI_JOBS.setdefault(client, deque())
            while q and maintenant - q[0] >= 1.0:
                q.popleft()
            if len(q) >= 20:
                raise Refus("suivi de tâches limité à 20 lectures/s par client ; réessayer après une courte pause")
            q.append(maintenant)
        return
    m = int((pol.get("lecture") or {}).get("max_par_heure", 120))
    if m <= 0:
        return
    h = int(time.time() // 3600)
    with _C_VERROU:
        k = (client, h)
        _COMPTEURS[k] = _COMPTEURS.get(k, 0) + 1
        if _COMPTEURS[k] > m:
            raise Refus(f"plafond de lectures atteint ({m}/heure pour {client})")


def verifier_ouvert(pol, client, droit):
    a = arret_actif()
    if a:
        raise Refus(f"kill switch actif ({a.get('motif') or 'arrêt'}) : aucune action")
    if not pol.get("actif", False):
        raise Refus("agent désactivé (politique : actif: false)")
    if not (pol.get("clients") or {}).get(client, {}).get(droit, False):
        raise Refus(f"client « {client} » : droit « {droit} » non accordé (politique : clients)")


def lire_une(e, client, pol, origine="", focus=""):
    verifier_quota_lecture(client, e.get("commande", ""), pol)
    ident = f"lec-{maintenant():%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"
    t0 = time.time()
    code, sortie = executer_etape(e, client, pol, ident=ident, focus=focus)
    brut = conserver_sortie(ident, sortie)
    JOURNAL.ecrire(evenement="lecture", id=ident, client=client, origine=str(origine)[:80], cible=e["cible"],
                   commande=e["commande"], code=code, duree_s=round(time.time() - t0, 1), sortie_sha256=sha256(sortie))
    return {"id": ident, "cible": e["cible"], "commande": e["commande"], "code": code,
            "sortie": restituer(sortie, pol), "brut_station": brut}


def lire(cible, commande, client, origine="", focus="", pol=None):
    pol = pol or politique()
    verifier_ouvert(pol, client, "lire")
    e = classer(cible, commande, pol)
    if e["nature"] != "lecture":
        raise Refus("commande d'ÉCRITURE : utiliser agent_proposer (validation humaine), jamais agent_lire")
    return lire_une(e, client, pol, origine, focus)


# ================================================================================================ N4
def compter_n4(nom, secondes):
    depuis = iso(maintenant() - dt.timedelta(seconds=secondes))
    return sum(1 for e in JOURNAL.evenements(depuis) if e.get("evenement") == "n4" and e.get("action") == nom
               and e.get("resultat") in ("executee", "echec"))


def n4(nom, parametres, client, origine="", pol=None):
    pol = pol or politique()
    verifier_ouvert(pol, client, "n4")
    a = catalogue_n4().get(str(nom))
    if not a:
        raise Refus(f"action N4 « {nom} » inconnue (agent_catalogue)")
    if not a.get("active"):
        raise Refus(f"action N4 « {nom} » inactive (n4.yaml, décision de l’administrateur)")
    if not dans_plage(a.get("plages")):
        raise Refus(f"{nom} : hors plage horaire {a.get('plages')}")
    parametres = {str(k): str(v) for k, v in (parametres or {}).items()}
    admis = a.get("parametres") or {}
    if set(parametres) != set(admis):
        raise Refus(f"{nom} : paramètres attendus {sorted(admis)}")
    for k, v in parametres.items():
        if v not in [str(x) for x in (admis.get(k) or [])]:
            raise Refus(f"{nom} : {k}={v} hors liste pré-approuvée {admis.get(k)}")
    if a["execution"].get("type") == "station" and a["execution"].get("action") == "redemarrer-conteneur" and \
            parametres.get("conteneur") in ((pol.get("station_regles") or {}).get("conteneurs_proteges_n4") or []):
        raise Refus(f"{parametres['conteneur']} : protégé du N4 (validation humaine requise)")
    pl = a.get("plafonds") or {}
    with _VERROU:
        for duree, cle in ((3600, "par_heure"), (86400, "par_jour")):
            if pl.get(cle) is not None and compter_n4(nom, duree) >= int(pl[cle]):
                JOURNAL.ecrire(evenement="n4", action=nom, parametres=parametres, client=client, resultat="plafond",
                               raison=f"{cle}={pl[cle]}")
                raise Refus(f"{nom} : plafond atteint ({cle} = {pl[cle]}) — proposer une demande N3 si nécessaire")
        ex = a["execution"]
        if ex.get("type") == "station":
            vals = list(parametres.values())
            e = classer("station", f"{ex['action']} {' '.join(vals)}", pol)
        elif ex.get("type") == "ps_ecriture":
            p = dict(parametres)
            hote = p.pop("hote", "")
            e = classer(hote, ex["commande"].format(**p), pol)
        else:
            raise Refus(f"{nom} : type d'exécution {ex.get('type')} non pris en charge")
        if e["nature"] != "ecriture":
            raise Refus(f"{nom} : action N4 attendue en écriture")
        ident = f"n4-{maintenant():%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"
        JOURNAL.ecrire(evenement="n4", action=nom, id=ident, parametres=parametres, client=client,
                       origine=str(origine)[:80], resultat="lancee")
    code, sortie = executer_etape(e, client, pol, f"N4 {nom}", ident)
    conserver_sortie(ident, sortie)
    resultat = "executee" if code == 0 else "echec"
    JOURNAL.ecrire(evenement="n4", action=nom, id=ident, parametres=parametres, client=client, resultat=resultat,
                   code=code, sortie_sha256=sha256(sortie))
    if (pol.get("notifications") or {}).get("n4", True):
        notifier(f"N4 {nom} : {resultat}", f"{ident} {parametres} (code {code})", priorite=2 if code == 0 else 4, pol=pol)
    return {"id": ident, "action": nom, "parametres": parametres, "resultat": resultat, "code": code,
            "sortie": restituer(sortie, pol)}


# ================================================================================================ notifications
def notifier(titre, message, priorite=3, lien=None, pol=None):
    """ntfy (iPhone par Tailscale / réseau interne) + bureau. Ne lève jamais d'exception ; jamais de secret."""
    try:
        pol = pol or politique()
    except Refus:
        return
    conf = pol.get("notifications") or {}
    env = lire_env(ETC / "notifications.env")
    ntfy_url = os.environ.get("AGENT_NTFY_URL") if _TEST else env.get("AGENT_NTFY_URL")
    url_val = str(conf.get("url_validation") or "").rstrip("/")
    if conf.get("ntfy") and ntfy_url:
        donnees = {"topic": env.get("AGENT_NTFY_SUJET") or "si-ia-agent", "title": f"si-agent : {titre}"[:250],
                   "message": expurger(message)[:3500], "priority": int(priorite), "tags": ["robot"]}
        if lien and url_val:
            donnees["click"] = f"{url_val}/voir?id={lien}"
            donnees["actions"] = [{"action": "view", "label": "Ouvrir (TOTP)", "url": f"{url_val}/voir?id={lien}",
                                   "clear": True}]
        req = urllib.request.Request(ntfy_url.rstrip("/"), data=json.dumps(donnees).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        jf = env.get("AGENT_NTFY_JETON_FICHIER") or str(ETC / "ntfy.jeton")
        try:
            if os.path.exists(jf):
                req.add_header("Authorization", "Bearer " + pathlib.Path(jf).read_text(encoding="utf-8").strip())
            with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310 – URL de la configuration root
                r.read(256)
        except (OSError, urllib.error.URLError, ValueError) as e:
            print(f"si-agent : ntfy en échec ({type(e).__name__})", file=sys.stderr)
    if conf.get("bureau"):
        try:
            subprocess.run(STATION + ["executer", "notifier-bureau", f"si-agent : {titre}"[:200], expurger(message)[:380]],
                           capture_output=True, timeout=20, check=False)
        except (OSError, subprocess.SubprocessError):
            pass


# ================================================================================================ catalogue (outil)
def catalogue_texte(client, pol=None):
    pol = pol or politique()
    out = {"niveaux": {"N1": "lecture immédiate (agent_lire)", "N3": "écriture : agent_proposer → validation humaine",
                       "N4": "agent_n4 : actions pré-approuvées, plafonnées"},
           "station": {}, "n4": {}, "distant": bool(pol.get("distant")), "kill_switch": bool(arret_actif())}
    try:
        out["station"] = {k: {"nature": v["nature"], "criticite": v.get("criticite"), "parametres": v["parametres"],
                              "description": v["description"]} for k, v in catalogue_station().items()
                          if v["nature"] != "notification"}
    except Refus as e:
        out["station_erreur"] = str(e)
    if (pol.get("clients") or {}).get(client, {}).get("n4"):
        out["n4"] = {k: {"description": a.get("description"), "active": bool(a.get("active")),
                         "parametres": a.get("parametres"), "plafonds": a.get("plafonds")} for k, a in catalogue_n4().items()}
    if pol.get("distant"):
        try:
            A = acces()
            out["hotes"] = {h["nom"]: {"type": h["type"], "palier": h["palier"], "ecriture": h["palier"] >= 2 and h["jea"] != "-"}
                            for h in A.charger_inventaire().values() if h["palier"] >= 1}
        except Exception as e:  # noqa: BLE001
            out["hotes_erreur"] = str(e)[:200]
    return out


# ================================================================================================ API HTTP
def charger_jetons():
    """jetons/<type>-<nom> : client-local, client-claude (modèles) ; canal-openwebui, canal-terminal (humains) ;
    ui/canal-ui (interface de gestion, TOTP toujours exigé)."""
    j = {}
    fichiers = sorted(JETONS.glob("*")) if JETONS.is_dir() else []
    if (ETC / "ui" / "canal-ui").is_file():          # monté dans le conteneur de l'interface (dossier dédié)
        fichiers.append(ETC / "ui" / "canal-ui")
    for f in fichiers:
        m = re.fullmatch(r"(client|canal)-([a-z]+)", f.name)
        if not m:
            continue
        try:
            v = f.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if len(v) >= 32:
            j[sha256(v)] = (m.group(1), m.group(2))
    return j


class Serveur(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Gestionnaire(BaseHTTPRequestHandler):
    server_version = "si-agent"
    sys_version = ""
    jetons = {}

    def log_message(self, fmt, *a):
        pass

    def _rep(self, code, obj):
        b = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def _qui(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        return self.jetons.get(sha256(auth[7:].strip()))

    def _corps(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if n < 0 or n > MAX_CORPS:
            raise Refus("taille de requête invalide")
        if n == 0:
            return {}
        d = json.loads(self.rfile.read(n))
        if not isinstance(d, dict):
            raise Refus("objet JSON attendu")
        return d

    def _traiter(self, methode):
        if not self.client_address[0].startswith("127.") and self.client_address[0] != "::1":
            return self._rep(403, {"erreur": "local uniquement"})
        chemin, _, requete = self.path.partition("?")
        if chemin == "/sante":
            return self._rep(200, {"etat": "ok", "version": VERSION, "kill_switch": bool(arret_actif())})
        qui = self._qui()
        if not qui:
            return self._rep(401, {"erreur": "jeton absent ou invalide"})
        type_, nom = qui
        corps = {}
        try:
            corps = self._corps() if methode == "POST" else {}
            params = dict(x.split("=", 1) for x in requete.split("&") if "=" in x)
            params = {k: urllib.parse.unquote(v) for k, v in params.items()}
            return self._rep(200, self._router(methode, chemin, type_, nom, corps, params))
        except Refus as e:
            if chemin in ("/v1/lire", "/v1/proposer", "/v1/n4"):
                JOURNAL.ecrire(evenement="refus", client=nom, chemin=chemin, origine=str(corps.get("origine", ""))[:80],
                               cibles=[f"{x.get('cible')}: {str(x.get('commande'))[:300]}" for x in
                                       (corps.get("etapes") or [corps]) if isinstance(x, dict)],
                               action=corps.get("action"), raison=str(e))
            return self._rep(422, {"refus": str(e)})
        except (ValueError, KeyError, TypeError) as e:
            return self._rep(400, {"erreur": f"requête invalide ({type(e).__name__})"})
        except Exception as e:  # noqa: BLE001
            print(f"si-agent : erreur interne {type(e).__name__}: {e}", file=sys.stderr)
            return self._rep(500, {"erreur": f"erreur interne ({type(e).__name__})"})

    def _router(self, methode, chemin, type_, nom, c, q):
        client = nom if type_ == "client" else None
        if methode == "GET" and chemin == "/v1/catalogue":
            return catalogue_texte(client or "local")
        if methode == "POST" and chemin == "/v1/lire" and client:
            return lire(c.get("cible"), c.get("commande"), client, c.get("origine", ""), str(c.get("focus") or "")[:200])
        if methode == "POST" and chemin == "/v1/proposer" and client:
            etapes = c.get("etapes") or ([{"cible": c.get("cible"), "commande": c.get("commande")}] if c.get("commande") else [])
            return proposer(etapes, c.get("motif"), client, c.get("origine", ""), c.get("conversation", ""),
                            c.get("controle"), c.get("retour_arriere"))
        if methode == "POST" and chemin == "/v1/n4" and client:
            return n4(c.get("action"), c.get("parametres"), client, c.get("origine", ""))
        if methode == "GET" and chemin == "/v1/demandes":
            expirer()
            ds = lister(q.get("statut") or None, client or q.get("client") or None, q.get("depuis") or None)
            if q.get("conversation"):
                ds = [d for d in ds if d.get("conversation") == q["conversation"]]
            return {"demandes": [resume_demande(d) for d in ds[-50:]]}
        m = re.fullmatch(r"/v1/demandes/(agt-[0-9-]+-[0-9a-f]{4})(/valider|/annuler)?", chemin)
        if m:
            ident, act = m.group(1), m.group(2)
            if methode == "GET" and not act:
                d = charger(ident)
                if client and d["client"] != client:
                    raise Refus("demande d'un autre client")
                return resume_demande(d)
            if methode == "POST" and act == "/annuler" and client:
                return annuler(ident, client)
            if methode == "POST" and act == "/valider" and type_ == "canal":
                return valider(ident, nom, c.get("identite"), c.get("empreinte"), str(c.get("totp") or ""),
                               c.get("decision", "valider"), c.get("commentaire", ""))
            if act == "/valider":
                JOURNAL.ecrire(evenement="validation-refusee", id=ident, raison=f"jeton {type_}-{nom} (un modèle ne valide pas)")
                raise Refus("un client (modèle) ne peut pas valider : validation humaine par le chat, l'interface ou le terminal")
        if methode == "POST" and chemin == "/v1/arret" and type_ == "canal":
            ecrire_atomique(ARRET_VAR, json.dumps({"date": iso(), "canal": nom, "par": str(c.get("identite"))[:80],
                                                   "motif": str(c.get("motif") or "")[:200]}, ensure_ascii=False), 0o640)
            JOURNAL.ecrire(evenement="kill-switch", etat="actif", canal=nom, par=str(c.get("identite"))[:80])
            notifier("ARRÊT d'urgence", f"kill switch activé depuis {nom}", priorite=5)
            return {"kill_switch": True}
        raise Refus(f"opération non permise ({methode} {chemin} pour {type_}-{nom})")

    def do_GET(self):  # noqa: N802
        self._traiter("GET")

    def do_POST(self):  # noqa: N802
        self._traiter("POST")


def cmd_serve(a):
    Gestionnaire.jetons = charger_jetons()
    if not Gestionnaire.jetons:
        print(f"si-agent : aucun jeton dans {JETONS} : toutes les requêtes seront refusées", file=sys.stderr)
    for d in (DEMANDES, SORTIES, ETAT):
        d.mkdir(parents=True, exist_ok=True)
    # demandes interrompues par un arrêt du service : jamais relancées automatiquement
    for d in lister("en_cours"):
        d["statut"] = "echec"
        d.setdefault("resultat", {})["erreur"] = "service arrêté pendant l'exécution (vérifier l'état de la cible)"
        sauver(d)
        JOURNAL.ecrire(evenement="demande-interrompue", id=d["id"])
    srv = Serveur(("127.0.0.1", a.port), Gestionnaire)
    JOURNAL.ecrire(evenement="demarrage", version=VERSION, port=a.port, jetons=len(Gestionnaire.jetons))
    print(f"si-agent {VERSION} à l'écoute sur 127.0.0.1:{a.port}", file=sys.stderr)
    srv.serve_forever()
    return 0


# ================================================================================================ boucle de fond
def _etat_fond():
    try:
        return json.loads((ETAT / "fond.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _veeam_echecs():
    """Échecs Veeam 24 h par si-connecteurs (jeton du client claude : synthèse cloud-ok), si l'étape 83 est en place."""
    jf = pathlib.Path(os.environ.get("SI_AGENT_CONNECTEURS_JETON", "")) if _TEST else pathlib.Path("/etc/si-ia/connecteurs/jeton-claude")
    url = (os.environ.get("SI_AGENT_CONNECTEURS_URL") if _TEST else None) or f"http://127.0.0.1:{ENVD.get('CONNECTEURS_PORT') or 8098}"
    try:
        jeton = jf.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    req = urllib.request.Request(f"{url}/outil/veeam_echecs_recents", data=json.dumps({"heures": 24}).encode(),
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {jeton}"})
    try:
        with urllib.request.urlopen(req, timeout=90) as r:  # noqa: S310 – boucle locale
            return expurger(json.loads(r.read()).get("texte") or "")[:3000]
    except (OSError, urllib.error.URLError, ValueError) as e:
        return f"connecteur Veeam indisponible ({type(e).__name__})"


def fond(a=None):
    """Constate, applique le N4 couvert, propose le reste (N3), rapport quotidien. Aucune décision par un modèle."""
    pol = politique()
    f = pol.get("fond") or {}
    if arret_actif() or not pol.get("actif") or not f.get("actif", True):
        JOURNAL.ecrire(evenement="fond", resultat="ignore", raison="kill switch / politique")
        return 0
    expirer()
    constats = {"date": iso(), "services_en_echec": [], "n4": [], "propositions": [], "alertes": "", "veeam": None,
                "ecarts": None}
    if f.get("services_en_echec", True) and pol.get("station"):
        code, sortie = executer_etape({"outil": "station", "action": "etat-services", "args": [], "nature": "lecture",
                                       "cible": "station", "commande": "etat-services"}, "fond", pol)
        echecs = [ln.split()[0] for ln in sortie.splitlines() if re.search(r"\sfailed\s", ln) and ln.split()]
        constats["services_en_echec"] = echecs
        couverts = {}
        for nom, act in catalogue_n4().items():
            if act.get("active") and (act.get("declencheur") or {}).get("service_en_echec"):
                for u in (act.get("parametres") or {}).get("unite") or []:
                    couverts.setdefault(u, nom)
        en_attente = {e["commande"] for d in lister("en_attente") for e in d["etapes"]}
        for u in echecs:
            try:
                if u in couverts:
                    r = n4(couverts[u], {"unite": u}, "fond", "fond", pol)
                    constats["n4"].append(f"{couverts[u]} {u} : {r['resultat']}")
                    continue
            except Refus as e:
                constats["n4"].append(f"{couverts[u]} {u} : refus ({e})")
            if f"redemarrer-service {u}" in en_attente:
                continue
            try:
                r = proposer([{"cible": "station", "commande": f"redemarrer-service {u}"}],
                             f"Boucle de fond : unité {u} en échec, non couverte par le N4 (ou plafond atteint)",
                             "fond", "si-agent-fond", pol=pol)
                constats["propositions"].append(r["demande"]["id"])
            except Refus as e:
                constats["propositions"].append(f"{u} : {e}")
    if f.get("alertes", True) and pol.get("station"):
        _, s = executer_etape({"outil": "station", "action": "alertes", "args": [], "nature": "lecture",
                               "cible": "station", "commande": "alertes"}, "fond", pol)
        constats["alertes"] = expurger(s)[:2000]
    if f.get("veeam", True):
        constats["veeam"] = _veeam_echecs()
    if f.get("ecarts", True):
        try:
            der = json.loads((SI_ROOT / "99_ADMIN" / "ecarts" / "derniere.json").read_text(encoding="utf-8"))
            constats["ecarts"] = {k: der.get(k) for k in ("date", "non_declares", "rapport") if k in der}
        except (OSError, ValueError):
            constats["ecarts"] = None
    etat = _etat_fond()
    etat["dernier"] = constats
    ecrire_atomique(ETAT / "fond.json", json.dumps(etat, ensure_ascii=False, indent=1), 0o640)
    JOURNAL.ecrire(evenement="fond", resultat="ok", echecs=len(constats["services_en_echec"]), n4=constats["n4"],
                   propositions=constats["propositions"])
    h = str(f.get("rapport_heure") or "07:30")
    if getattr(a, "rapport", False) or (maintenant().strftime("%H:%M") >= h and etat.get("rapport") != f"{dt.date.today()}"):
        rapport(constats, pol)
        etat["rapport"] = f"{dt.date.today()}"
        ecrire_atomique(ETAT / "fond.json", json.dumps(etat, ensure_ascii=False, indent=1), 0o640)
    return 0


def rapport(constats=None, pol=None):
    pol = pol or politique()
    constats = constats or (_etat_fond().get("dernier") or {})
    depuis = iso(maintenant() - dt.timedelta(hours=24))
    evs = list(JOURNAL.evenements(depuis))
    compte = {}
    for e in evs:
        compte[e.get("evenement")] = compte.get(e.get("evenement"), 0) + 1
    n4s = [e for e in evs if e.get("evenement") == "n4" and e.get("resultat") in ("executee", "echec", "plafond")]
    attente = lister("en_attente")
    ok, msg, _ = JOURNAL.verifier()
    jour = f"{dt.date.today()}"
    L = ["---", f"titre: Rapport quotidien si-agent du {jour}", f"date: {jour}", "type: rapport-agent", "diffusion: local",
         "---", f"# Rapport si-agent – {jour}", "",
         f"- Kill switch : {'**ACTIF**' if arret_actif() else 'inactif'} ; politique : distant={pol.get('distant')}, station={pol.get('station')}",
         f"- Journal : {'intègre' if ok else '**ALERTE** ' + msg}",
         f"- 24 h : {compte.get('lecture', 0)} lecture(s), {compte.get('demande-creee', 0)} demande(s), "
         f"{compte.get('validation', 0)} validation(s), {compte.get('execution', 0)} exécution(s), "
         f"{compte.get('refus', 0) + compte.get('validation-refusee', 0)} refus, {len(n4s)} action(s) N4", "",
         "## Demandes en attente de validation", ""]
    L += [f"- `{d['id']}` ({d['criticite']}{', TOTP' if d['totp'] else ''}) : " +
          " ; ".join(f"{e['cible']} `{e['commande'][:100]}`" for e in d["etapes"]) for d in attente] or ["- aucune"]
    L += ["", "## Actions N4 (24 h)", ""]
    L += [f"- {e['horodatage']} {e.get('action')} {e.get('parametres')} → {e.get('resultat')}" for e in n4s] or ["- aucune"]
    L += ["", "## Constats de la boucle de fond", "",
          f"- Unités en échec : {', '.join(constats.get('services_en_echec') or []) or 'aucune'}",
          f"- Propositions créées : {', '.join(constats.get('propositions') or []) or 'aucune'}",
          f"- Écarts de configuration : {constats.get('ecarts') or 'pas de passage si-drift lisible'}", "",
          "### Alertes ouvertes", "", "```", (constats.get("alertes") or "—")[:2000], "```", "",
          "### Veeam (24 h)", "", "```", (constats.get("veeam") or "connecteurs non installés (étape 83)")[:2500], "```", "",
          "> Échec Veeam : relance par le runner N3 (`si-runner preparer veeam-relancer-job job=<job> operation=retry`), "
          "jamais par l'agent tant que l'action N4 correspondante n'est pas décidée."]
    try:
        RAPPORTS.mkdir(parents=True, exist_ok=True)
        f = RAPPORTS / f"{jour}.md"
        ecrire_atomique(f, "\n".join(L) + "\n", 0o640)
    except OSError as e:
        f = f"(non écrit : {e})"
    JOURNAL.ecrire(evenement="rapport", fichier=str(f), attente=len(attente))
    notifier("Rapport quotidien", f"{len(attente)} demande(s) en attente, {len(n4s)} action(s) N4, "
             f"{len(constats.get('services_en_echec') or [])} unité(s) en échec. {f}", priorite=2, pol=pol)
    return str(f)


# ================================================================================================ commandes humaines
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


def exiger_humain(tty=True):
    if _TEST and os.environ.get("SI_AGENT_TEST_HUMAIN") == "1":
        return None
    if os.geteuid() != 0 or not os.environ.get("SUDO_USER") or os.environ.get("SUDO_USER") == "root":
        sys.exit("À lancer par un humain avec sudo depuis son compte personnel : sudo si-agent …")
    if any(os.environ.get(v) for v in ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "SI_TEAM_CLIENT", "SI_MCP_CLIENT")) \
            or _ancetres_suspects():
        JOURNAL.ecrire(evenement="refus-agent", commande=" ".join(sys.argv[1:3]), sudo_user=os.environ.get("SUDO_USER"))
        sys.exit("REFUS : commande lancée depuis un agent (Claude Code, cellule SI). Réservé à l'humain.")
    if tty:
        try:
            t = open("/dev/tty", "r+", encoding="utf-8")
        except OSError:
            sys.exit("REFUS : terminal interactif requis.")
        if not sys.stdin.isatty():
            sys.exit("REFUS : terminal interactif requis.")
        return t
    return None


def _demander(t, question, secret=False):
    if t is None:
        return input(question).strip()
    if secret:
        return getpass.getpass(question, stream=t).strip()
    t.write(question)
    t.flush()
    return t.readline().strip()


def _afficher(d):
    print(f"{d['id']}  [{d['statut']}]  {d['criticite']}{' TOTP' if d['totp'] else ''}  "
          f"{len([v for v in d['validations'] if v.get('decision') == 'valider'])}/{d['validations_requises']} validation(s)  "
          f"client={d['client']} ({d.get('origine') or '-'})  expire {d.get('expire')}")
    print(f"  motif : {d['motif']}")
    for i, e in enumerate(d["etapes"], 1):
        print(f"  {i}. [{e['cible']}] {e['commande']}")
    if d.get("controle"):
        print(f"  contrôle : [{d['controle']['cible']}] {d['controle']['commande']}  attendu /{d['controle'].get('attendu')}/")
    for e in d.get("retour_arriere") or []:
        print(f"  retour arrière : [{e['cible']}] {e['commande']}")
    for a in d.get("apercu") or []:
        print("  aperçu : " + a.replace("\n", "\n           ")[:1500])
    print(f"  empreinte : {d['empreinte']}")


def _api_terminal(chemin, corps):
    jeton = (JETONS / "canal-terminal").read_text(encoding="utf-8").strip()
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{chemin}", data=json.dumps(corps).encode(),
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {jeton}"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return json.loads(e.read() or b"{}")


def cmd_valider(a, decision):
    t = exiger_humain()
    d = charger(a.id)
    _afficher(d)
    if decision == "refuser":
        motif = _demander(t, "Motif du refus : ")
        r = _api_terminal(f"/v1/demandes/{a.id}/valider", {"identite": os.environ.get("SUDO_USER"), "decision": "refuser",
                                                            "empreinte": d["empreinte"], "commentaire": motif})
    else:
        if _demander(t, "Taper VALIDER pour autoriser exactement ce qui est affiché : ") != "VALIDER":
            sys.exit("Rien n'est fait.")
        code = _demander(t, "Code TOTP : ", secret=True)
        r = _api_terminal(f"/v1/demandes/{a.id}/valider", {"identite": os.environ.get("SUDO_USER"), "decision": "valider",
                                                            "empreinte": d["empreinte"], "totp": code})
    print(json.dumps(r, ensure_ascii=False, indent=1)[:4000])
    return 0 if "refus" not in r and "erreur" not in r else 2


def cmd_arret(a):
    exiger_humain(tty=False)
    ecrire_atomique(ARRET_ETC, json.dumps({"date": iso(), "par": os.environ.get("SUDO_USER"), "motif": a.motif or ""},
                                          ensure_ascii=False) + "\n", 0o644)
    JOURNAL.ecrire(evenement="kill-switch", etat="actif", par=os.environ.get("SUDO_USER"), motif=a.motif or "")
    if not _TEST:
        subprocess.run(["systemctl", "stop", "si-agent-fond.timer", "si-agent.service"], check=False)
        cmd_seance(argparse.Namespace(action="fermer", ecriture=False, ssh=False, duree="8h"), humain=False)
    print("Kill switch ACTIF : service et boucle de fond arrêtés, tickets Kerberos et clés SSH de si-agent retirés.\n"
          "Révocation complète : désactiver svc-lecture-win / svc-jea dans l'AD ; reprise : sudo si-agent reprise")
    return 0


def cmd_reprise(a):
    t = exiger_humain()
    if _demander(t, "Taper REPRISE pour lever le kill switch : ") != "REPRISE":
        sys.exit("Rien n'est fait.")
    for p in (ARRET_ETC, ARRET_VAR):
        if p.exists():
            p.unlink()
    JOURNAL.ecrire(evenement="kill-switch", etat="leve", par=os.environ.get("SUDO_USER"))
    if not _TEST:
        subprocess.run(["systemctl", "start", "si-agent.service", "si-agent-fond.timer"], check=False)
    print("Kill switch levé. Séance du compte si-agent à rouvrir si besoin : sudo si-agent seance ouvrir")
    return 0


def _comme_agent(argv, env_extra=None):
    env = {"HOME": "/var/lib/si-agent", "PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8",
           "SUDO_USER": os.environ.get("SUDO_USER", ""),   # kinit de si-ps : réservé à un humain (sudo + TTY)
           "SSH_AUTH_SOCK": str(RUN / "ssh-agent.sock"), **(env_extra or {})}
    return subprocess.run(["runuser", "-u", COMPTE, "--", "env", *[f"{k}={v}" for k, v in env.items()], *argv], check=False)


def cmd_seance(a, humain=True):
    """Séance du compte si-agent : tickets Kerberos et clés SSH ouverts PAR L'HUMAIN, à durée limitée."""
    if humain:
        exiger_humain(tty=a.action == "ouvrir")
    if a.action == "ouvrir":
        if arret_actif():
            sys.exit("Kill switch actif : sudo si-agent reprise d'abord.")
        _comme_agent(["/usr/local/bin/si-ps", "--kinit", "lecture"])
        if a.ecriture:
            _comme_agent(["/usr/local/bin/si-ps", "--kinit", "ecriture"])
        if a.ssh:
            sock = RUN / "ssh-agent.sock"
            if not sock.exists():
                _comme_agent(["ssh-agent", "-a", str(sock), "-t", a.duree])
            cles = sorted(pathlib.Path("/var/lib/si-agent/.ssh/si-ia").glob("*-ro")) if pathlib.Path("/var/lib/si-agent/.ssh/si-ia").is_dir() else []
            for c in cles:
                _comme_agent(["ssh-add", "-t", a.duree, str(c)])
            if not cles:
                print("Aucune clé /var/lib/si-agent/.ssh/si-ia/*-ro : sudo -u si-agent -H si-ssh init fortigate-ro aruba-ro")
        JOURNAL.ecrire(evenement="seance", action="ouverte", ecriture=bool(a.ecriture), ssh=bool(a.ssh),
                       par=os.environ.get("SUDO_USER"))
    elif a.action == "fermer":
        _comme_agent(["/usr/local/bin/si-ps", "--kdestroy"])
        if (RUN / "ssh-agent.sock").exists():
            _comme_agent(["ssh-add", "-D"])
        JOURNAL.ecrire(evenement="seance", action="fermee", par=os.environ.get("SUDO_USER", "kill-switch"))
    else:
        _comme_agent(["/usr/local/bin/si-ps", "--klist"])
        if (RUN / "ssh-agent.sock").exists():
            _comme_agent(["ssh-add", "-l"])
    return 0


def cmd_totp_init(a):
    t = exiger_humain()
    nom = a.validateur
    if not RX_NOM.fullmatch(nom):
        sys.exit("Nom invalide (celui de politique.yaml → validateurs).")
    f = TOTP_DIR / nom
    if f.exists() and not a.remplacer:
        sys.exit(f"Graine déjà présente pour {nom} (--remplacer pour la changer).")
    if a.depuis_runner:
        try:
            graine = (RUNNER_TOTP / nom).read_text(encoding="utf-8").strip()
        except OSError:
            sys.exit(f"Pas de graine runner pour {nom} ({RUNNER_TOTP}).")
        t.write("Graine reprise du runner : même entrée dans l'application d'authentification.\n")
    else:
        graine = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
        t.write(f"\nÀ saisir dans l'application d'authentification de {nom} (affiché une seule fois) :\n  clé : {graine}\n"
                f"  URI : otpauth://totp/SI-IA%20agent:{nom}?secret={graine}&issuer=SI-IA%20agent&digits=6&period=30\n")
    code = _demander(t, "Code affiché par l'application (contrôle) : ")
    if not any(hmac.compare_digest(totp(graine, time.time() + d * 30), code) for d in (-1, 0, 1)):
        sys.exit("Code incorrect : rien n'est enregistré.")
    TOTP_DIR.mkdir(mode=0o750, parents=True, exist_ok=True)
    ecrire_atomique(f, graine + "\n", 0o640)
    if not _TEST:
        os.chown(f, 0, pwd.getpwnam(COMPTE).pw_gid)
        t.write("\033[2J\033[H")
    JOURNAL.ecrire(evenement="totp-init", validateur=nom, par=os.environ.get("SUDO_USER"))
    print(f"Graine TOTP enregistrée pour {nom} ({f}, root:{COMPTE} 640).")
    return 0


def cmd_journal(a):
    if a.verifier:
        ok, msg, _ = JOURNAL.verifier()
        print(("OK : " if ok else "ALERTE : ") + msg)
        return 0 if ok else 3
    for e in list(JOURNAL.evenements())[-a.n:]:
        print(f"{e.get('horodatage')} {e.get('evenement', ''):<18} {e.get('id') or '':<26} "
              f"{e.get('cible') or e.get('action') or ''} {str(e.get('commande') or '')[:60]} "
              f"{e.get('statut') or e.get('resultat') or e.get('raison') or e.get('code', '')}")
    return 0


def cmd_selftest(a):
    """Contrôles hors ligne : traduction station, plages, TOTP, chaîne du journal (fichier temporaire)."""
    ech = 0

    def v(lib, cond):
        nonlocal ech
        ech += not cond
        print(f"  [{'OK' if cond else 'KO'}]  {lib}")
    v("systemctl restart si-ingest → redemarrer-service",
      traduire_station("systemctl restart si-ingest") == ("redemarrer-service", ["si-ingest.service"]))
    v("journalctl -u si-drift -n 50 → journal-service",
      traduire_station("journalctl -u si-drift -n 50") == ("journal-service", ["si-drift.service", "50"]))
    v("docker logs --tail 20 si-ia-qdrant-1", traduire_station("docker logs --tail 20 si-ia-qdrant-1")
      == ("journal-conteneur", ["si-ia-qdrant-1", "20"]))
    for c in ("rm -rf / ; ls", "cat /etc/shadow | head", "echo $(id)"):
        try:
            traduire_station(c)
            v(f"refus de « {c} »", False)
        except Refus:
            v(f"refus de « {c} »", True)
    v("plage lun-dim 00:00-23:59", dans_plage(["lun-dim 00:00-23:59"]))
    v("plage vide = toujours", dans_plage([]))
    g = base64.b32encode(b"12345678901234567890").decode()
    v("TOTP RFC 6238 (59 s → 287082)", totp(g, 59) == "287082")
    import tempfile  # noqa: PLC0415
    with tempfile.TemporaryDirectory() as d:
        j = Journal(pathlib.Path(d) / "j.jsonl", syslog=False)
        j.ecrire(evenement="a")
        j.ecrire(evenement="b")
        v("journal chaîné intègre", j.verifier()[0])
        lignes = (pathlib.Path(d) / "j.jsonl").read_text().splitlines()
        (pathlib.Path(d) / "j.jsonl").write_text(lignes[1] + "\n")
        v("ligne supprimée détectée", not j.verifier()[0])
    print(f"  [{'OK' if not ech else 'KO'}]  autotest si-agent")
    return 1 if ech else 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="si-agent", description="Exécution autonome encadrée (docs/agent.md)")
    sp = ap.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("serve")
    s.add_argument("--port", type=int, default=PORT)
    s = sp.add_parser("fond")
    s.add_argument("--rapport", action="store_true", help="forcer le rapport quotidien")
    sp.add_parser("rapport")
    sp.add_parser("attente")
    s = sp.add_parser("voir")
    s.add_argument("id")
    for n in ("valider", "refuser"):
        s = sp.add_parser(n)
        s.add_argument("id")
    s = sp.add_parser("arret")
    s.add_argument("--motif", default="")
    sp.add_parser("reprise")
    s = sp.add_parser("seance")
    s.add_argument("action", choices=["ouvrir", "fermer", "etat"])
    s.add_argument("--ecriture", action="store_true", help="ticket svc-jea 1 h (palier 2)")
    s.add_argument("--ssh", action="store_true", help="clés si-forti dans l'agent SSH de si-agent")
    s.add_argument("--duree", default="8h")
    s = sp.add_parser("totp-init")
    s.add_argument("validateur")
    s.add_argument("--remplacer", action="store_true")
    s.add_argument("--depuis-runner", action="store_true")
    s = sp.add_parser("journal")
    s.add_argument("--n", type=int, default=50)
    s.add_argument("--verifier", action="store_true")
    sp.add_parser("selftest")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "serve":
            return cmd_serve(a)
        if a.cmd == "fond":
            return fond(a)
        if a.cmd == "rapport":
            print(rapport())
            return 0
        if a.cmd == "attente":
            expirer()
            for d in lister("en_attente"):
                _afficher(d)
            return 0
        if a.cmd == "voir":
            d = charger(a.id)
            _afficher(d)
            if d.get("resultat"):
                print(json.dumps(d["resultat"], ensure_ascii=False, indent=1)[:6000])
            return 0
        if a.cmd in ("valider", "refuser"):
            return cmd_valider(a, a.cmd)
        if a.cmd == "arret":
            return cmd_arret(a)
        if a.cmd == "reprise":
            return cmd_reprise(a)
        if a.cmd == "seance":
            return cmd_seance(a)
        if a.cmd == "totp-init":
            return cmd_totp_init(a)
        if a.cmd == "journal":
            return cmd_journal(a)
        if a.cmd == "selftest":
            return cmd_selftest(a)
    except Refus as e:
        print(f"REFUS : {e}", file=sys.stderr)
        return 2
    return 3


if __name__ == "__main__":
    sys.exit(main())
