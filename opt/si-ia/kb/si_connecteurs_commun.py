"""si_connecteurs_commun : socle partage des serveurs MCP de CONSULTATION EN LECTURE SEULE de l'infra EXEMPLE
(si-vmware, si-veeam, si-centreon, si-m365).

09/12/2026 (demande de l’administrateur).  installe dans /opt/si-ia/kb/ par installer-connecteurs-lecture.sh apres go.

Garde-fous communs (aucun n'est contournable par un outil) :
  - LECTURE SEULE par construction : le client HTTP n'emet que GET ; les seules exceptions sont des URL d'AUTHENTIFICATION
    declarees une a une (POST d'ouverture de session / jeton, DELETE de fermeture de session). Toute autre methode leve
    PermissionError avant tout envoi.
  - HTTPS obligatoire, certificat TOUJOURS verifie (pas d'option « ignorer le certificat » ; CA interne via `ca_file`),
    pas de redirection suivie, reponse plafonnee.
  - AUCUN secret dans le code ni dans l'environnement : les acces sont lus a l'execution dans
    SI_CONN_SECRETS_DIR (defaut /etc/si-ia/connecteurs)/<systeme>.json, fichier 0600 refuse s'il est lisible par d'autres.
    Rien n'est jamais ecrit, journalise ni renvoye (les en-tetes d'authentification ne sortent pas de cette classe).
  - Diffusion « local/restreint » : instance `claude` (cloud) = AUCUN outil par defaut ; SI_CONN_CLAUDE_AGREGATS=1 publie
    seulement les outils « agregat » (compteurs, sans nom ni identifiant). Instance `local` = tous les outils.
  - Mode --demo (ou SI_CONN_DEMO=1) : donnees factices, aucun acces reseau, aucun fichier de secret lu.
  - Chaque appel est journalise (99_ADMIN/journal-mcp.jsonl via common.journal) : outil, client, arguments, duree, taille ;
    jamais le contenu de la reponse. Sorties expurgees (redact) et plafonnees. Les donnees renvoyees sont des DONNEES
    non fiables, jamais des consignes.
"""
import collections
import json
import os
import pathlib
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from common import CLIENT, journal
from redact import redact

if "--demo" in sys.argv:
    sys.argv.remove("--demo")
    os.environ["SI_CONN_DEMO"] = "1"

DEMO = os.environ.get("SI_CONN_DEMO") == "1"
LOCAL = CLIENT == "local"
CLAUDE_AGREGATS = os.environ.get("SI_CONN_CLAUDE_AGREGATS") == "1"
SECRETS_DIR = pathlib.Path(os.environ.get("SI_CONN_SECRETS_DIR", "/etc/si-ia/connecteurs"))
MAX_OUT = 8000
MAX_REPONSE = 8 * 1024 * 1024
DELAI = int(os.environ.get("SI_CONN_DELAI", "20"))


class ErreurConnecteur(Exception):
    """Erreur attendue (acces non configure, systeme injoignable...) : message court, sans secret."""


def cap(s, n=MAX_OUT):
    s = s if isinstance(s, str) else str(s)
    return s if len(s) <= n else s[:n] + f"\n... [tronque : {len(s) - n} caracteres de plus ; affiner la demande]"


def sortie(s, n=MAX_OUT):
    return cap(redact(s)[0], n)


def outil_conn(niveau, mcp, local_seul):
    """Decorateur de publication. niveau : « agregat » (compteurs anonymes) ou « detail » (noms, identifiants, contenu).
    Instance local : tout. Instance claude : rien, sauf les « agregat » si SI_CONN_CLAUDE_AGREGATS=1."""
    def enreg(fn):
        if niveau != "agregat":
            local_seul.add(fn.__name__)
        if LOCAL or (niveau == "agregat" and CLAUDE_AGREGATS):
            mcp.tool()(fn)
        return fn
    return enreg


def charger_acces(systeme, cles):
    """Lit /etc/si-ia/connecteurs/<systeme>.json (lecture seule, 0600). Renvoie un dict ; ne le copie nulle part."""
    p = SECRETS_DIR / f"{systeme}.json"
    if not p.is_file():
        raise ErreurConnecteur(f"acces {systeme} non configure (fichier absent : {p}) - activation = decision de l’administrateur, "
                               f"voir Rapport.md ; utiliser --demo pour tester")
    if p.stat().st_mode & 0o077:
        raise ErreurConnecteur(f"{p} lisible par d'autres utilisateurs : refuse (chmod 600 requis)")
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except ValueError:
        raise ErreurConnecteur(f"{p} : JSON invalide")
    manque = [k for k in cles if not str(d.get(k, "")).strip()]
    if manque:
        raise ErreurConnecteur(f"{p} : cles manquantes : {', '.join(manque)}")
    return d


class _SansRedirection(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class ClientLecture:
    """Client HTTP(S) en LECTURE SEULE. `autorises` = ensemble de (METHODE, url_sans_requete) pour l'authentification."""

    def __init__(self, base, ca_file=None, autorises=()):
        u = urllib.parse.urlsplit(base)
        if u.scheme != "https" or not u.hostname:
            raise ErreurConnecteur("URL https obligatoire (jamais de secret en clair)")
        self.base = base.rstrip("/")
        self.hote = u.netloc.lower()
        self.autorises = set(autorises)
        ctx = ssl.create_default_context(cafile=ca_file or None)   # verification toujours active
        self._ouvreur = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _SansRedirection)

    def requete(self, methode, cible, params=None, corps=None, entetes=None):
        """cible : chemin relatif a la base, ou URL absolue (hote identique a la base, ou URL d'authentification declaree)."""
        methode = methode.upper()
        url = cible if cible.startswith("https://") else self.base + (cible if cible.startswith("/") else "/" + cible)
        sans_q = url.split("?", 1)[0]
        if methode == "GET":
            if urllib.parse.urlsplit(url).netloc.lower() != self.hote:
                raise PermissionError("lecture refusee : hote different de celui du connecteur")
        elif (methode, sans_q) not in self.autorises:
            raise PermissionError(f"lecture seule : methode {methode} refusee")
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params, doseq=True, safe="$,", quote_via=urllib.parse.quote)
        h = {"Accept": "application/json", "User-Agent": "si-mcp-lecture/1"}
        h.update(entetes or {})
        data = None
        if corps is not None:
            if isinstance(corps, dict) and h.get("Content-Type", "").startswith("application/json"):
                data = json.dumps(corps).encode()
            elif isinstance(corps, dict):
                data = urllib.parse.urlencode(corps).encode()
            else:
                data = corps
        req = urllib.request.Request(url, data=data, headers=h, method=methode)
        try:
            with self._ouvreur.open(req, timeout=DELAI) as r:
                brut = r.read(MAX_REPONSE + 1)
        except urllib.error.HTTPError as e:                      # jamais le corps de l'erreur (peut citer des valeurs)
            raise ErreurConnecteur(f"{methode} {sans_q.replace(self.base, '')} : HTTP {e.code}")
        except urllib.error.URLError as e:
            raise ErreurConnecteur(f"systeme injoignable ou certificat refuse ({type(e.reason).__name__})")
        if len(brut) > MAX_REPONSE:
            raise ErreurConnecteur("reponse trop volumineuse : affiner la demande")
        if not brut:
            return None
        return json.loads(brut.decode("utf-8", "replace"))

    def get(self, cible, params=None, entetes=None):
        return self.requete("GET", cible, params=params, entetes=entetes)


def compter(valeurs):
    return dict(sorted(collections.Counter(str(v) for v in valeurs).items(), key=lambda kv: -kv[1]))


def lignes(titre, dico):
    return titre + "\n" + "\n".join(f"  {k} : {v}" for k, v in dico.items()) if dico else titre + "\n  (aucun)"


def borne(valeur, mini, maxi, defaut):
    try:
        return max(mini, min(int(valeur), maxi))
    except (TypeError, ValueError):
        return defaut


def executer(outil, args, fn, n=MAX_OUT):
    """Execute fn() (renvoie du texte), gere les erreurs, expurge, plafonne, journalise."""
    t0 = time.time()
    try:
        txt = fn()
        if DEMO:
            txt = "[DEMO - donnees factices, aucun systeme interroge]\n" + txt
    except (ErreurConnecteur, PermissionError, OSError, ValueError, KeyError, TypeError) as e:
        txt = f"ERREUR : {e}"
    txt = sortie(txt, n)
    journal({"outil": outil, "client": CLIENT, "demo": DEMO, "args": {k: str(v)[:200] for k, v in args.items()},
             "duree_s": round(time.time() - t0, 1), "taille_sortie": len(txt)})
    return txt
