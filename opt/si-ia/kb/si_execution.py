#!/usr/bin/env python3
"""si-execution : plan « fichiers + journal » du moteur d'exécution polyvalent d'Open WebUI (docs/execution.md).

Pourquoi ce petit service : l'outil Open WebUI `si_executer` tourne DANS le conteneur Open WebUI, qui ne voit ni la base
(/srv/si-kb), ni le dossier de production, ni l'échange du terminal ; les bacs à sable (terminal, Jupyter) ne voient que
leur propre `echange/` et ne joignent jamais l'hôte. Ce service, sous le compte utilisateur (groupe si-ia), à l'écoute de
127.0.0.1 seulement, avec un jeton, offre au seul outil :

  * des ESPACES nommés, bornés (aucun chemin hors racine, liens symboliques sortants refusés, zones sensibles exclues) :
      kb:          /srv/si-kb (LECTURE ; 10_BRUT, 90_SECRETS, 95_RESTREINT, depot, models, 99_ADMIN exclus)
      production:  /srv/si-kb/99_ADMIN/production (lecture / écriture versionnée)
      jupyter:     /srv/si-kb/99_ADMIN/production/echange   (= /home/jovyan/echange dans le Code Interpreter)
      terminal:    /srv/si-app/terminal/echange             (= /root/echange dans le terminal isolé)
      execution:   /srv/si-kb/99_ADMIN/execution            (LECTURE : journaux et rapports du moteur)
  * des opérations SANS PERTE : écriture atomique (fichier temporaire du même dossier, fsync, contrôle SHA-256, puis
    lien sans écrasement ou remplacement atomique) ; mode « versionner » par défaut (nom-v2.ext…) ; « nouveau » refuse un
    fichier existant ; « remplacer » exige une autorisation explicite (validation humaine obtenue par l'outil ou fenêtre
    de confiance) et ARCHIVE l'ancienne version dans .versions/ ; aucune suppression ;
  * un aperçu (taille, SHA-256, diff unifié pour un texte) avant remplacement ;
  * le JOURNAL du moteur : JSONL horodaté, chaîné (empreinte de la ligne précédente), expurgé (aucun secret), dans
    /srv/si-kb/99_ADMIN/execution/AAAA-MM-JJ.jsonl.

API (JSON, en-tête « Authorization: Bearer <jeton> », sauf /sante) :
  GET  /sante                       → {etat, version, espaces}
  GET  /v1/espaces
  POST /v1/lister   {chemin, recursif?, motif?, tri?: taille|date|nom, max?}
  POST /v1/info     {chemin}                                   → taille, date, sha256
  POST /v1/lire     {chemin, debut?, taille?}                  → base64 (≤ 16 Mo par appel), sha256 du fichier entier
  POST /v1/apercu   {chemin, base64|texte}                     → existe, sha256 avant/après, diff (texte)
  POST /v1/ecrire   {chemin, base64|texte, mode?, sha256?, autorise?, motif?}
  POST /v1/copier   {source, destination, mode?, autorise?, motif?}
  POST /v1/journal  {evenement, ...}                           → ligne ajoutée (expurgée, chaînée)
  GET  /v1/journal?date=AAAA-MM-JJ&n=50&tache=…                → dernières lignes
Chemins : « espace:relatif » ou chemin absolu de la station / des conteneurs (/home/jovyan/echange/…, /root/echange/…).

Usage : si_execution.py serve [--ecoute 127.0.0.1:8106] | selftest
Variables : EXEC_JETON_FICHIER (/etc/si-ia/execution/jeton) ou EXEC_JETON (tests), SI_ROOT (/srv/si-kb),
EXEC_TERMINAL_ECHANGE (/srv/si-app/terminal/echange), EXEC_JOURNAL_DIR, EXEC_MAX_MO (64).
"""
import base64
import datetime as dt
import difflib
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERSION = "1.0.0"
MAX_MO = int(os.environ.get("EXEC_MAX_MO", "64"))
LIRE_MAX = 16 * 1024 * 1024
LISTER_MAX = 50000

try:  # expurgation commune de la station (kb/redact.py, installé à côté dans /usr/local/lib/si-ia)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from redact import redact as _redact_commun  # type: ignore
except Exception:  # noqa: BLE001
    _redact_commun = None

_MOTIFS_SECRETS = [
    (re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{12,}"), r"\1‹SECRET›"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "‹SECRET›"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S), "‹SECRET›"),
    (re.compile(r"(?i)\b(password|passwd|pwd|mdp|mot de passe|secret|token|jeton|api[_-]?key|apikey|client[_-]?secret|"
                r"psk|passphrase)\b(\s*[:=]\s*|\s+)([\"']?)([^\s\"',;]{4,})\3"), r"\1\2\3‹SECRET›\3"),
    (re.compile(r"(?i)(-(?:Pwd|Password|Secret|Token|ApiKey|Credential)\s+)([\"'])(.+?)\2"), r"\1\2‹SECRET›\2"),
]
_CLES_SECRETES = re.compile(r"(?i)(jeton|token|password|passwd|mot_de_passe|secret|authorization|api_?key|cle_|totp)")
_CLES_SURES = {"sha256", "sha256_avant", "sha256_apres", "empreinte", "prec", "code_sha256"}


def expurger(v, cle=""):
    """Expurge récursivement : valeurs des clés sensibles masquées, motifs de secrets remplacés dans le texte."""
    if isinstance(v, dict):
        return {k: ("‹SECRET›" if (_CLES_SECRETES.search(k) and k not in _CLES_SURES and v2 not in (None, "", False, True))
                    else expurger(v2, k)) for k, v2 in v.items()}
    if isinstance(v, list):
        return [expurger(x, cle) for x in v]
    if isinstance(v, str):
        s = v
        if _redact_commun:
            try:
                s = _redact_commun(s)[0]
            except Exception:  # noqa: BLE001
                pass
        for rx, rep in _MOTIFS_SECRETS:
            s = rx.sub(rep, s)
        return s[:20000]
    return v


class Refus(Exception):
    def __init__(self, msg, code=400):
        super().__init__(msg)
        self.code = code


def maintenant():
    return dt.datetime.now().astimezone()


def iso(t=None):
    return (t or maintenant()).isoformat(timespec="seconds")


# ------------------------------------------------------------------------------------------------------------ espaces
class Espaces:
    def __init__(self, si_root, terminal, journal_dir):
        si_root = Path(si_root)
        prod = si_root / "99_ADMIN" / "production"
        self.journal_dir = Path(journal_dir)
        self.defs = {
            # nom : (racine, inscriptible, exclusions (premier niveau relatif), alias conteneur)
            "jupyter": (prod / "echange", True, ["skills"], "/home/jovyan/echange"),
            "terminal": (Path(terminal), True, [], "/root/echange"),
            "production": (prod, True, [], None),
            "execution": (self.journal_dir, False, [], None),
            "kb": (si_root, False, ["10_BRUT", "60_INDEX", "90_SECRETS", "95_RESTREINT", "depot", "models", "99_ADMIN",
                                    "lost+found"], None),
        }
        # écriture interdite sous ces sous-dossiers (lecture permise)
        self.lecture_seule = {"jupyter": ["skills"], "production": ["echange/skills", "skills-a-relire"]}

    def decrire(self):
        return {n: {"racine": str(r), "ecriture": w, "exclus": ex, "conteneur": a}
                for n, (r, w, ex, a) in self.defs.items()}

    def resoudre(self, chemin, ecriture=False):
        """« espace:relatif » ou chemin absolu → (espace, Path absolu vérifié, relatif)."""
        s = str(chemin or "").strip()
        if not s:
            raise Refus("chemin vide")
        if "\x00" in s or any(ord(c) < 32 for c in s):
            raise Refus("chemin invalide (caractères de contrôle)")
        nom, rel = None, None
        m = re.match(r"^([a-z]+):(?!//)(.*)$", s)
        if m and m.group(1) in self.defs:
            nom, rel = m.group(1), m.group(2).lstrip("/")
        elif s.startswith("/"):
            # alias conteneur puis racines de la station (la plus longue d'abord : production/echange → jupyter)
            for n, (r, _w, _ex, alias) in sorted(self.defs.items(), key=lambda kv: -len(str(kv[1][0]))):
                for base in filter(None, (alias, str(r))):
                    if s == base or s.startswith(base.rstrip("/") + "/"):
                        nom, rel = n, s[len(base):].lstrip("/")
                        break
                if nom:
                    break
            if nom == "kb" and rel.startswith("99_ADMIN/execution"):
                nom, rel = "execution", rel[len("99_ADMIN/execution"):].lstrip("/")
        if not nom:
            raise Refus(f"espace inconnu pour « {s[:120]} » : utiliser kb:, production:, jupyter:, terminal:, execution:")
        racine, inscriptible, exclus, _a = self.defs[nom]
        rel = os.path.normpath(rel) if rel else ""
        if rel in (".", ""):
            rel = ""
        if rel.startswith("..") or os.path.isabs(rel):
            raise Refus("chemin hors de l'espace")
        premier = rel.split("/", 1)[0] if rel else ""
        if premier in exclus or any(p.lower() in ("90_secrets", ".ssh", ".gnupg") for p in rel.split("/")):
            raise Refus(f"{nom}:{rel} : zone exclue du moteur d'exécution", 403)
        if ecriture:
            if not inscriptible:
                raise Refus(f"espace « {nom} » en lecture seule", 403)
            for ro in self.lecture_seule.get(nom, []):
                if rel == ro or rel.startswith(ro + "/"):
                    raise Refus(f"{nom}:{rel} : sous-dossier en lecture seule", 403)
            if "/.versions" in "/" + rel or rel.split("/")[-1].startswith(".si-tmp-"):
                raise Refus("écriture directe dans .versions/ ou fichier temporaire interdite", 403)
        p = (racine / rel) if rel else racine
        reel_racine = racine.resolve()
        # vérifie le parent existant le plus proche (le fichier peut ne pas exister encore)
        q = p
        while not q.exists() and q != racine:
            q = q.parent
        try:
            q.resolve().relative_to(reel_racine)
        except ValueError:
            raise Refus("lien symbolique sortant de l'espace refusé", 403) from None
        if p.exists() and p.is_symlink():
            try:
                p.resolve().relative_to(reel_racine)
            except ValueError:
                raise Refus("lien symbolique sortant de l'espace refusé", 403) from None
        return nom, p, rel


def sha256_fichier(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for bloc in iter(lambda: f.read(1024 * 1024), b""):
            h.update(bloc)
    return h.hexdigest()


def _nom_version(p: Path):
    stem, suf = p.stem, p.suffix
    m = re.match(r"^(.*)-v(\d+)$", stem)
    base, n = (m.group(1), int(m.group(2))) if m else (stem, 1)
    for i in range(n + 1, n + 10000):
        c = p.with_name(f"{base}-v{i}{suf}")
        if not c.exists():
            return c
    raise Refus("trop de versions")


def ecrire_atomique(p: Path, data: bytes, mode="versionner", sha_attendu="", autorise=False):
    """→ dict(chemin_final, sha256, taille, action, archive). Ne détruit jamais une donnée existante."""
    if mode not in ("versionner", "nouveau", "remplacer"):
        raise Refus("mode : versionner (défaut), nouveau ou remplacer")
    if len(data) > MAX_MO * 1024 * 1024:
        raise Refus(f"fichier > {MAX_MO} Mo")
    sha = hashlib.sha256(data).hexdigest()
    if sha_attendu and sha_attendu.lower() != sha:
        raise Refus("empreinte SHA-256 reçue différente de celle annoncée : transfert corrompu, rien n'est écrit", 409)
    if p.exists() and p.is_dir():
        raise Refus("la destination est un dossier existant (terminer par « / » pour y déposer le fichier)")
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".si-tmp-", dir=str(p.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if sha256_fichier(tmp) != sha:
            raise Refus("contrôle après écriture : empreinte différente (disque ?)", 500)
        os.chmod(tmp, 0o660)
        archive, action, cible = None, "cree", p
        if p.exists():
            if sha256_fichier(p) == sha:
                return {"chemin_final": str(p), "sha256": sha, "taille": len(data), "action": "identique",
                        "archive": None}
            if mode == "nouveau":
                raise Refus(f"{p.name} existe déjà (mode « nouveau ») : choisir « versionner » ou un autre nom", 409)
            if mode == "versionner":
                cible, action = _nom_version(p), "versionne"
            else:
                if not autorise:
                    raise Refus("remplacement d'un fichier existant : validation humaine (ou fenêtre de confiance) "
                                "requise — l'outil doit obtenir l'autorisation puis renvoyer autorise=true", 412)
                vdir = p.parent / ".versions"
                vdir.mkdir(exist_ok=True)
                archive = vdir / f"{p.name}.{maintenant().strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"
                os.link(p, archive)          # l'ancienne version reste (lien dur), puis remplacement atomique
                os.replace(tmp, p)
                _fsync_dir(p.parent)
                return {"chemin_final": str(p), "sha256": sha, "taille": len(data), "action": "remplace",
                        "archive": str(archive)}
        # création sans écrasement possible : link() échoue si la cible apparaît entre-temps
        while True:
            try:
                os.link(tmp, cible)
                break
            except FileExistsError:
                if mode == "nouveau":
                    raise Refus(f"{cible.name} existe déjà", 409) from None
                cible, action = _nom_version(cible), "versionne"
        os.unlink(tmp)
        _fsync_dir(cible.parent)
        return {"chemin_final": str(cible), "sha256": sha, "taille": len(data), "action": action, "archive": archive}
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _fsync_dir(d):
    try:
        fd = os.open(str(d), os.O_RDONLY)
        os.fsync(fd)
        os.close(fd)
    except OSError:
        pass


# ------------------------------------------------------------------------------------------------------------ journal
class Journal:
    def __init__(self, dossier: Path):
        self.dossier = Path(dossier)
        self.verrou = threading.Lock()

    def fichier(self, jour=None):
        return self.dossier / f"{(jour or maintenant().date()).isoformat()}.jsonl"

    def ecrire(self, ev: dict):
        ev = expurger(dict(ev))
        ev = {"ts": iso(), **{k: v for k, v in ev.items() if k != "ts"}}
        self.dossier.mkdir(parents=True, exist_ok=True)
        f = self.fichier()
        with self.verrou, open(f, "a+", encoding="utf-8") as h:
            fcntl.flock(h, fcntl.LOCK_EX)
            h.seek(0, os.SEEK_END)
            prec = ""
            if h.tell():
                h.seek(max(0, h.tell() - 65536))
                lignes = h.read().splitlines()
                prec = hashlib.sha256(lignes[-1].encode()).hexdigest() if lignes else ""
            ev["prec"] = prec
            ligne = json.dumps(ev, ensure_ascii=False, sort_keys=False)
            h.write(ligne + "\n")
            h.flush()
            os.fsync(h.fileno())
        return {"ok": True, "fichier": str(f), "sha256": hashlib.sha256(ligne.encode()).hexdigest()}

    def lire(self, jour=None, n=50, tache=""):
        f = self.fichier(dt.date.fromisoformat(jour) if jour else None)
        if not f.exists():
            return []
        out = []
        for ligne in f.read_text(encoding="utf-8").splitlines():
            if tache and f'"{tache}"' not in ligne:
                continue
            try:
                out.append(json.loads(ligne))
            except ValueError:
                continue
        return out[-max(1, min(int(n), 500)):]

    def verifier(self, jour=None):
        f = self.fichier(dt.date.fromisoformat(jour) if jour else None)
        prec = ""
        for i, ligne in enumerate(f.read_text(encoding="utf-8").splitlines() if f.exists() else [], 1):
            if json.loads(ligne).get("prec", "") != prec:
                return {"ok": False, "ligne": i}
            prec = hashlib.sha256(ligne.encode()).hexdigest()
        return {"ok": True}


# ------------------------------------------------------------------------------------------------------------ service
class Moteur:
    def __init__(self, espaces: Espaces, journal: Journal):
        self.e = espaces
        self.j = journal

    def lister(self, c):
        nom, p, rel = self.e.resoudre(c.get("chemin"))
        if not p.exists():
            raise Refus(f"{nom}:{rel} introuvable", 404)
        motif = str(c.get("motif") or "")
        rx = re.compile(_glob_rx(motif)) if motif else None
        racine = self.e.defs[nom][0]
        exclus = set(self.e.defs[nom][2])
        entrees, vus = [], 0
        if p.is_file():
            it = [(str(p.parent), [], [p.name])]
        elif c.get("recursif"):
            it = os.walk(p)
        else:
            noms = sorted(os.listdir(p))
            it = [(str(p), [n for n in noms if (p / n).is_dir()], [n for n in noms if not (p / n).is_dir()])]
        for d, sous, fichiers in it:
            dpath = Path(d)
            relD = os.path.relpath(dpath, racine)
            if relD == ".":
                sous[:] = [s for s in sous if s not in exclus]
            sous[:] = [s for s in sous if not s.startswith(".si-tmp-")]
            if not c.get("recursif"):
                for s in sous:
                    entrees.append({"chemin": f"{nom}:{os.path.normpath(os.path.join(relD, s))}", "type": "dossier"})
            for fn in fichiers:
                vus += 1
                if vus > LISTER_MAX:
                    break
                if fn.startswith(".si-tmp-") or (rx and not rx.search(fn)):
                    continue
                fp = dpath / fn
                try:
                    st = fp.lstat()
                except OSError:
                    continue
                if fp.is_symlink():
                    continue
                entrees.append({"chemin": f"{nom}:{os.path.normpath(os.path.join(relD, fn))}", "type": "fichier",
                                "taille": st.st_size,
                                "modifie": dt.datetime.fromtimestamp(st.st_mtime).astimezone().isoformat(timespec="seconds")})
        tri = c.get("tri") or "nom"
        cle = {"taille": lambda x: -(x.get("taille") or -1), "date": lambda x: x.get("modifie") or "",
               "nom": lambda x: x["chemin"]}.get(tri, lambda x: x["chemin"])
        entrees.sort(key=cle, reverse=(tri == "date"))
        mx = max(1, min(int(c.get("max") or 500), 5000))
        return {"espace": nom, "racine": str(racine), "total": len(entrees), "tronque": len(entrees) > mx,
                "entrees": entrees[:mx]}

    def info(self, c):
        nom, p, rel = self.e.resoudre(c.get("chemin"))
        if not p.is_file():
            raise Refus(f"{nom}:{rel} : fichier introuvable", 404)
        st = p.stat()
        return {"chemin": f"{nom}:{rel}", "station": str(p), "taille": st.st_size, "sha256": sha256_fichier(p),
                "modifie": dt.datetime.fromtimestamp(st.st_mtime).astimezone().isoformat(timespec="seconds")}

    def lire(self, c):
        nom, p, rel = self.e.resoudre(c.get("chemin"))
        if not p.is_file():
            raise Refus(f"{nom}:{rel} : fichier introuvable", 404)
        debut = max(0, int(c.get("debut") or 0))
        taille = max(1, min(int(c.get("taille") or LIRE_MAX), LIRE_MAX))
        with open(p, "rb") as f:
            f.seek(debut)
            data = f.read(taille)
        total = p.stat().st_size
        return {"chemin": f"{nom}:{rel}", "nom": p.name, "taille_totale": total, "debut": debut,
                "fin": debut + len(data) >= total, "base64": base64.b64encode(data).decode(),
                "sha256": sha256_fichier(p)}

    @staticmethod
    def _donnees(c):
        if c.get("base64") is not None:
            try:
                return base64.b64decode(c["base64"], validate=True)
            except Exception:  # noqa: BLE001
                raise Refus("base64 invalide") from None
        if c.get("texte") is not None:
            return str(c["texte"]).encode("utf-8")
        raise Refus("contenu attendu : base64 ou texte")

    def apercu(self, c):
        nom, p, rel = self.e.resoudre(c.get("chemin"), ecriture=True)
        data = self._donnees(c)
        r = {"chemin": f"{nom}:{rel}", "existe": p.is_file(), "taille_apres": len(data),
             "sha256_apres": hashlib.sha256(data).hexdigest()}
        if p.is_file():
            ancien = p.read_bytes()
            r.update(taille_avant=len(ancien), sha256_avant=hashlib.sha256(ancien).hexdigest())
            try:
                a, b = ancien.decode("utf-8").splitlines(), data.decode("utf-8").splitlines()
                diff = list(difflib.unified_diff(a, b, f"{rel} (actuel)", f"{rel} (nouveau)", lineterm="", n=2))
                r["diff"] = "\n".join(diff[:400]) + ("\n… (diff tronqué)" if len(diff) > 400 else "")
            except UnicodeDecodeError:
                r["diff"] = "(fichier binaire : comparer taille et empreinte)"
        return r

    def ecrire(self, c, client="outil"):
        dest = str(c.get("chemin") or "")
        nom, p, rel = self.e.resoudre(dest, ecriture=True)
        data = self._donnees(c)
        if dest.endswith("/"):
            raise Refus("chemin de fichier attendu (pas un dossier)")
        r = ecrire_atomique(p, data, c.get("mode") or "versionner", str(c.get("sha256") or ""), bool(c.get("autorise")))
        r["chemin"] = self._rel(nom, Path(r["chemin_final"]))
        self.j.ecrire({"evenement": "fichier-ecrit", "client": client, "tache": c.get("tache", ""),
                       "chemin": r["chemin"], "action": r["action"], "sha256": r["sha256"], "taille": r["taille"],
                       "archive": r.get("archive"), "motif": str(c.get("motif") or "")[:300],
                       "autorisation": str(c.get("autorisation") or "")[:120]})
        return r

    def copier(self, c, client="outil"):
        snom, sp, srel = self.e.resoudre(c.get("source"))
        if not sp.is_file():
            raise Refus(f"{snom}:{srel} : fichier source introuvable", 404)
        if sp.stat().st_size > MAX_MO * 1024 * 1024:
            raise Refus(f"fichier > {MAX_MO} Mo")
        dest = str(c.get("destination") or "")
        if dest.endswith("/") or dest.endswith(":"):
            dest = dest + sp.name
        dnom, dp, drel = self.e.resoudre(dest, ecriture=True)
        data = sp.read_bytes()
        sha_src = hashlib.sha256(data).hexdigest()
        r = ecrire_atomique(dp, data, c.get("mode") or "versionner", sha_src, bool(c.get("autorise")))
        r["source"] = f"{snom}:{srel}"
        r["chemin"] = self._rel(dnom, Path(r["chemin_final"]))
        r["integrite"] = "ok" if r["sha256"] == sha_src else "ECART"
        self.j.ecrire({"evenement": "fichier-copie", "client": client, "tache": c.get("tache", ""),
                       "source": r["source"], "chemin": r["chemin"], "action": r["action"], "sha256": r["sha256"],
                       "taille": r["taille"], "archive": r.get("archive"), "motif": str(c.get("motif") or "")[:300],
                       "autorisation": str(c.get("autorisation") or "")[:120]})
        return r

    def _rel(self, nom, p: Path):
        return f"{nom}:{os.path.relpath(p, self.e.defs[nom][0])}"


def _glob_rx(motif):
    rx = re.escape(motif).replace(r"\*", ".*").replace(r"\?", ".")
    return "^" + rx + "$" if any(ch in motif for ch in "*?") else re.escape(motif)


def _jeton():
    if os.environ.get("EXEC_JETON"):
        return os.environ["EXEC_JETON"].strip()
    f = os.environ.get("EXEC_JETON_FICHIER", "/etc/si-ia/execution/jeton")
    return Path(f).read_text().strip()


def construire(si_root=None, terminal=None, journal_dir=None):
    si_root = si_root or os.environ.get("SI_ROOT", "/srv/si-kb")
    terminal = terminal or os.environ.get("EXEC_TERMINAL_ECHANGE", "/srv/si-app/terminal/echange")
    journal_dir = journal_dir or os.environ.get("EXEC_JOURNAL_DIR", os.path.join(si_root, "99_ADMIN", "execution"))
    e = Espaces(si_root, terminal, journal_dir)
    return Moteur(e, Journal(Path(journal_dir)))


def gestionnaire(moteur: Moteur, jeton: str):
    class H(BaseHTTPRequestHandler):
        server_version = "si-execution/" + VERSION

        def log_message(self, fmt, *a):  # journal systemd sobre, sans corps
            sys.stderr.write("%s %s\n" % (self.command, self.path.split("?")[0]))

        def _rep(self, code, obj):
            b = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def _auth(self):
            a = self.headers.get("Authorization", "")
            return a.startswith("Bearer ") and hmac.compare_digest(a[7:].strip().encode(), jeton.encode())

        def do_GET(self):  # noqa: N802
            u = urllib.parse.urlparse(self.path)
            if u.path == "/sante":
                return self._rep(200, {"etat": "ok", "version": VERSION, "espaces": sorted(moteur.e.defs)})
            if not self._auth():
                return self._rep(401, {"erreur": "jeton absent ou invalide"})
            q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            try:
                if u.path == "/v1/espaces":
                    return self._rep(200, moteur.e.decrire())
                if u.path == "/v1/journal":
                    return self._rep(200, {"evenements": moteur.j.lire(q.get("date"), q.get("n", 50), q.get("tache", ""))})
                if u.path == "/v1/journal/verifier":
                    return self._rep(200, moteur.j.verifier(q.get("date")))
            except (Refus, ValueError) as e:
                return self._rep(getattr(e, "code", 400), {"erreur": str(e)})
            return self._rep(404, {"erreur": "inconnu"})

        def do_POST(self):  # noqa: N802
            if not self._auth():
                return self._rep(401, {"erreur": "jeton absent ou invalide"})
            n = int(self.headers.get("Content-Length") or 0)
            if n > (MAX_MO * 1024 * 1024 * 4) // 3 + 1_000_000:
                return self._rep(413, {"erreur": f"requête trop grande (fichier > {MAX_MO} Mo)"})
            try:
                c = json.loads(self.rfile.read(n) or b"{}")
                if not isinstance(c, dict):
                    raise Refus("objet JSON attendu")
                client = str(self.headers.get("X-Client") or "outil")[:40]
                p = urllib.parse.urlparse(self.path).path
                if p == "/v1/lister":
                    return self._rep(200, moteur.lister(c))
                if p == "/v1/info":
                    return self._rep(200, moteur.info(c))
                if p == "/v1/lire":
                    return self._rep(200, moteur.lire(c))
                if p == "/v1/apercu":
                    return self._rep(200, moteur.apercu(c))
                if p == "/v1/ecrire":
                    return self._rep(200, moteur.ecrire(c, client))
                if p == "/v1/copier":
                    return self._rep(200, moteur.copier(c, client))
                if p == "/v1/journal":
                    if not c.get("evenement"):
                        raise Refus("evenement obligatoire")
                    return self._rep(200, moteur.j.ecrire({**c, "client": client}))
                return self._rep(404, {"erreur": "inconnu"})
            except Refus as e:
                return self._rep(e.code, {"erreur": str(e)})
            except (ValueError, KeyError, TypeError) as e:
                return self._rep(400, {"erreur": f"requête invalide ({type(e).__name__}: {str(e)[:200]})"})
            except PermissionError as e:
                return self._rep(403, {"erreur": f"droits insuffisants sur la station : {e.filename}"})
            except OSError as e:
                return self._rep(500, {"erreur": f"erreur système : {e.strerror}"})
    return H


def selftest():
    """Contrôles hors ligne dans un dossier temporaire (aucun accès aux vrais espaces)."""
    base = Path(tempfile.mkdtemp(prefix="si-exec-test-"))
    try:
        (base / "kb/20_NORMALISE/docs").mkdir(parents=True)
        (base / "kb/90_SECRETS").mkdir(parents=True)
        (base / "kb/99_ADMIN/production/echange/skills").mkdir(parents=True)
        (base / "term").mkdir()
        (base / "kb/20_NORMALISE/docs/a.md").write_text("alpha\n" * 100)
        (base / "kb/20_NORMALISE/b.md").write_text("b")
        (base / "kb/90_SECRETS/x").write_text("secret")
        os.symlink("/etc", base / "kb/20_NORMALISE/lien")
        m = construire(str(base / "kb"), str(base / "term"), str(base / "kb/99_ADMIN/execution"))
        ok = 0

        def verif(cond, nom):
            nonlocal ok
            print(("  [OK] " if cond else "  [KO] ") + nom)
            ok += 0 if cond else 1

        r = m.lister({"chemin": "kb:20_NORMALISE", "recursif": True, "tri": "taille", "max": 5})
        verif(r["entrees"][0]["chemin"].endswith("a.md") and r["total"] == 2, "lister récursif trié, lien ignoré")
        for mauvais in ("kb:90_SECRETS/x", "kb:../../etc/passwd", "kb:20_NORMALISE/lien/passwd", "/etc/passwd"):
            try:
                m.info({"chemin": mauvais})
                verif(False, f"refus {mauvais}")
            except Refus:
                verif(True, f"refus {mauvais}")
        try:
            m.ecrire({"chemin": "kb:20_NORMALISE/z.md", "texte": "x"})
            verif(False, "kb en lecture seule")
        except Refus:
            verif(True, "kb en lecture seule")
        r1 = m.ecrire({"chemin": "jupyter:t/rapport.csv", "texte": "a;b\n"})
        r2 = m.ecrire({"chemin": "jupyter:t/rapport.csv", "texte": "a;b\n1;2\n"})
        verif(r1["action"] == "cree" and r2["action"] == "versionne" and r2["chemin"].endswith("rapport-v2.csv"),
              "versionnement sans écrasement")
        r3 = m.ecrire({"chemin": "jupyter:t/rapport.csv", "texte": "a;b\n"})
        verif(r3["action"] == "identique", "contenu identique détecté")
        try:
            m.ecrire({"chemin": "jupyter:t/rapport.csv", "texte": "zz", "mode": "remplacer"})
            verif(False, "remplacer sans autorisation refusé")
        except Refus as e:
            verif(e.code == 412, "remplacer sans autorisation refusé")
        ap = m.apercu({"chemin": "jupyter:t/rapport.csv", "texte": "a;c\n"})
        verif("-a;b" in ap["diff"] and "+a;c" in ap["diff"], "aperçu diff")
        r4 = m.ecrire({"chemin": "jupyter:t/rapport.csv", "texte": "a;c\n", "mode": "remplacer", "autorise": True})
        verif(r4["action"] == "remplace" and Path(r4["archive"]).read_text() == "a;b\n", "remplacement archivé")
        try:
            m.ecrire({"chemin": "jupyter:t/x.txt", "texte": "x", "sha256": "0" * 64})
            verif(False, "empreinte annoncée fausse refusée")
        except Refus:
            verif(True, "empreinte annoncée fausse refusée")
        try:
            m.ecrire({"chemin": "jupyter:skills/x.md", "texte": "x"})
            verif(False, "skills en lecture seule")
        except Refus:
            verif(True, "skills en lecture seule")
        c = m.copier({"source": "kb:20_NORMALISE/docs/a.md", "destination": "terminal:entree/"})
        verif(c["integrite"] == "ok" and (base / "term/entree/a.md").exists(), "copie kb → terminal avec contrôle")
        c2 = m.copier({"source": "/root/echange/entree/a.md", "destination": "/home/jovyan/echange/t/"})
        verif(c2["chemin"] == "jupyter:t/a.md", "alias conteneurs")
        lu = m.lire({"chemin": "jupyter:t/a.md", "debut": 0, "taille": 6})
        verif(base64.b64decode(lu["base64"]) == b"alpha\n" and not lu["fin"], "lecture par morceaux")
        m.j.ecrire({"evenement": "test", "commande": "curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz'",
                    "jeton": "abc", "password": "Sup3rS3cret!"})
        txt = m.j.fichier().read_text()
        verif("abcdefghijklmnop" not in txt and "Sup3rS3cret" not in txt, "journal expurgé")
        verif(m.j.verifier()["ok"], "journal chaîné")
        print("selftest :", "OK" if not ok else f"{ok} échec(s)")
        return 0 if not ok else 1
    finally:
        shutil.rmtree(base, ignore_errors=True)


def main():
    os.umask(0o007)
    a = sys.argv[1:] or ["serve"]
    if a[0] == "selftest":
        sys.exit(selftest())
    if a[0] == "serve":
        ecoute = os.environ.get("EXEC_ECOUTE", "127.0.0.1:8106")
        if "--ecoute" in a:
            ecoute = a[a.index("--ecoute") + 1]
        hote, port = ecoute.rsplit(":", 1)
        if hote not in ("127.0.0.1", "::1", "localhost"):
            sys.exit("REFUS : écoute locale seulement (127.0.0.1)")
        m = construire()
        srv = ThreadingHTTPServer((hote, int(port)), gestionnaire(m, _jeton()))
        srv.daemon_threads = True
        print(f"si-execution {VERSION} : {hote}:{port}, espaces {', '.join(m.e.defs)}", flush=True)
        srv.serve_forever()
    sys.exit(__doc__)


if __name__ == "__main__":
    main()
