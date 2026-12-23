"""si_analyse_commun : socle partage des serveurs MCP d'ANALYSE DEFENSIVE (si-forensic-reseau, si-triage-fichier).

09/12/2026 (demande de l’administrateur).  installe dans /opt/si-ia/kb/ par installer-analyse-defensive.sh apres go.

Perimetre strictement defensif : lecture et analyse de fichiers deja enregistres (captures reseau, fichiers suspects)
fournis par l'analyste. Aucun fichier n'est jamais execute, aucune capture live, aucune generation d'attaque.
Garde-fous communs :
  - chemins limites aux racines d'analyse (SI_ANALYSE_RACINES, defaut /home/utilisateur/analyses:/srv/si-kb/analyses),
    liens symboliques resolus, motifs de secrets refuses, fichier ordinaire obligatoire, taille plafonnee ;
  - sous-processus lances en liste (jamais par un shell), avec delai maximal et sortie plafonnee ;
  - sorties expurgees (redact) et plafonnees ; chaque appel journalise dans 99_ADMIN/journal-mcp.jsonl
    (outil, client, arguments, sha256 du fichier analyse, duree, taille de sortie ; jamais le contenu).
"""
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import time

from common import CLIENT, journal
from redact import redact

MAX_OUT = 8000
LOCAL = CLIENT == "local"

RACINES = [pathlib.Path(p) for p in os.environ.get(
    "SI_ANALYSE_RACINES", "/home/utilisateur/analyses:/srv/si-kb/analyses").split(":") if p.strip()]
SORTIE = pathlib.Path(os.environ.get("SI_ANALYSE_SORTIE", "/srv/si-kb/analyses/sorties"))

DENY = re.compile(r"(?i)(/\.ssh/|/\.gnupg/|\.env$|\.env\.|/secrets?/|credentials|id_rsa|id_ed25519|\.pem$|\.key$|\.kdbx$|"
                  r"/etc/(shadow|sudoers)|/si-secrets|/etc/si-ia/)")


def cap(s, n=MAX_OUT):
    s = s if isinstance(s, str) else str(s)
    return s if len(s) <= n else s[:n] + f"\n... [tronque : {len(s) - n} caracteres de plus ; affiner la demande]"


def sortie(s, n=MAX_OUT):
    """Expurgation des secrets puis plafonnement."""
    return cap(redact(s)[0], n)


def outil_si(diffusion, mcp, local_seul):
    """Decorateur : un outil « local » (contenu : chaines, URL, certificats, decompilation) n'est pas publie
    dans l'instance claude (cloud) ; il l'est dans l'instance local (Open WebUI / Codex local)."""
    def enreg(fn):
        if diffusion == "local":
            local_seul.add(fn.__name__)
        if diffusion != "local" or LOCAL:
            mcp.tool()(fn)
        return fn
    return enreg


def chemin_analyse(chemin, taille_max):
    """Valide le chemin fourni par l'analyste. Leve PermissionError / FileNotFoundError / ValueError."""
    p = pathlib.Path(str(chemin).strip())
    if not p.is_absolute():
        raise ValueError("chemin absolu requis")
    p = p.resolve()
    if DENY.search(str(p)):
        raise PermissionError(f"chemin non autorise : {chemin}")
    if not any(r.exists() and p.is_relative_to(r.resolve()) for r in RACINES):
        raise PermissionError("chemin hors des racines d'analyse (" + ", ".join(str(r) for r in RACINES) + ")")
    if not p.is_file():
        raise FileNotFoundError(f"fichier introuvable ou non ordinaire : {chemin}")
    if p.stat().st_size > taille_max:
        raise ValueError(f"fichier trop gros ({p.stat().st_size} octets > {taille_max})")
    return p


def empreintes(p):
    md5, sha = hashlib.md5(), hashlib.sha256()   # md5 : correspondance avec les bases de renseignement, pas de securite
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            md5.update(b)
            sha.update(b)
    return md5.hexdigest(), sha.hexdigest()


def sha256_court(p):
    try:
        return empreintes(p)[1]
    except OSError:
        return "?"


def trace(outil, args, t0, texte, fichier=None):
    a = {k: str(v)[:200] for k, v in args.items()}
    if fichier is not None:
        a["sha256"] = sha256_court(fichier)
    journal({"outil": outil, "client": CLIENT, "args": a, "duree_s": round(time.time() - t0, 1),
             "taille_sortie": len(texte)})
    return texte


def present(nom):
    return shutil.which(nom) is not None


def lancer(cmd, delai=120, env=None, max_octets=20_000_000):
    """Execute une commande d'ANALYSE (liste d'arguments, pas de shell). Renvoie (code, stdout, stderr).
    La sortie est plafonnee ; jamais d'entree standard."""
    e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
    if env:
        e.update(env)
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=delai, env=e, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return 124, "", f"delai depasse ({delai} s)"
    except FileNotFoundError:
        return 127, "", f"commande absente : {cmd[0]}"
    return (r.returncode, r.stdout[:max_octets].decode("utf-8", "replace"),
            r.stderr[:20000].decode("utf-8", "replace"))


def dossier_temp(prefixe):
    """Dossier de travail prive (0700) ; a supprimer par l'appelant (shutil.rmtree)."""
    return tempfile.mkdtemp(prefix=prefixe)
