"""si-import collecte | config | export : import des collectes de configuration et d'exports vers la base SI-IA.

  si-import collecte <archive.zip|dossier> [--diffusion manifeste|local|cloud-ok] [--forcer] [--sans-git]
                     [--exiger-empreinte]
      archive produite par collect/sources/Collect-Tout.ps1 (ou un dossier de collecte avec MANIFEST.json) :
      vérification SHA-256 (archive + chaque fichier du manifeste), dépôt du brut IMMUABLE dans
      10_BRUT/<source>/<AAAA>/<horodatage>/, version expurgée (redact.py + masquage des champs secrets) vers
      20_NORMALISE/…/<date>/, 40_CONFIGURATIONS/EXPURGE/… (en place, commit si dépôt Git) et 50_OBSERVABILITE/….
      Archive « -SECRETS » (zone secrets) : seulement avec sudo, vers $SI_SECRETS/collectes/ (jamais indexée).
  si-import collecte --depot
      traite les archives déposées dans $SI_ROOT/depot/collectes/ (avec leur .sha256) ; utilisé par le minuteur
      si-collecte-import (étape 66) ; archives traitées -> _traites/, refusées -> _rejets/.
  si-import config <fichier|dossier|depot.git> --domaine reseau/aruba [--source oxidized] [--diffusion cloud-ok]
                   [--extension-defaut .cfg] [--sans-git]
      configurations d'équipements (Oxidized, Hide-ArubaSecrets, exports manuels) vers
      40_CONFIGURATIONS/EXPURGE/<domaine>/ (expurgées) ; un dépôt Git nu (Oxidized) est lu à HEAD.
  si-import export <fichier|dossier> --type <type> [--source <nom>] [--diffusion local|cloud-ok]
      exports ponctuels (SIEM, Centreon CLAPI, ESET…) ; types : voir TYPES_EXPORT.

Règles : le brut ne contient jamais de secret (un secret résiduel est masqué au dépôt ; l'original ne va qu'en
$SI_SECRETS, et seulement si la commande est lancée avec sudo) ; rien n'est écrit hors de SI_ROOT/{10_BRUT,
20_NORMALISE,40_CONFIGURATIONS/EXPURGE,50_OBSERVABILITE,99_ADMIN,depot} et $SI_SECRETS. Lancer ensuite « si-ingest ».
"""
import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

from common import CFG, SI_ROOT, read_text, sha256_file
from redact import MASQUE, redact

SECRETS = pathlib.Path(CFG.get("SI_SECRETS", "/srv/si-secrets"))
CONTRAT = "si-ia-collecte/"
ZONES = ("20_NORMALISE/", "40_CONFIGURATIONS/EXPURGE/", "50_OBSERVABILITE/")
DIFFUSIONS = ("local", "cloud-ok", "restreint")
TEXTE = {".json", ".jsonl", ".cfg", ".conf", ".txt", ".xml", ".csv", ".log", ".md", ".yaml", ".yml", ".ini", ".clapi", ".html"}
FRONT = {".cfg", ".conf", ".txt", ".md", ".clapi"}          # fichiers texte qui reçoivent un front-matter « diffusion »
MAX_OCTETS = int(float(CFG.get("COLLECTE_MAX_GO", "20") or 20) * 1024 ** 3)
MAX_FICHIER = 200 * 1024 * 1024
CLE_SECRETE = re.compile(r"(?i)(passw|^pwd$|^pass$|secret|psk|private[-_]?key|passphrase|token|api[-_]?key|community|"
                         r"cpassword|credential|^key$|[-_]key$|^ppk)")
CLES_NON_SECRETES = {"q_origin_key", "keylife", "keylifeseconds", "keylifekbs", "tokengroups", "passwordlastset",
                     "passwordneverexpires", "passwordnotrequired", "passwordexpired", "cannotchangepassword",
                     "allowreversiblepasswordencryption", "reversibleencryptionenabled", "minpasswordlength",
                     "minpasswordage", "maxpasswordage", "passwordhistorycount", "msds-managedpasswordinterval",
                     "ms-mcs-admpwdexpirationtime", "mslaps-passwordexpirationtime", "is_password", "password-policy",
                     "password_policy", "credentialtype"}
SUSPECT = re.compile(r"(?i)ENC |PRIVATE KEY|bearer |eyJ|sk-|gh[pousr]_|password|passwd|mot de passe|mdp|cpassword|secret|"
                     r"psk|community|token|plaintext|sha1 ")
TYPES_EXPORT = {
    # type : (destination, diffusion par défaut, sous-dossier daté)
    "siem-alertes": ("50_OBSERVABILITE/alertes/{source}", "local", True),
    "siem-regles": ("40_CONFIGURATIONS/EXPURGE/infra/siem/{source}", "cloud-ok", False),
    "centreon": ("20_NORMALISE/centreon", "cloud-ok", True),
    "centreon-clapi": ("40_CONFIGURATIONS/EXPURGE/infra/centreon", "cloud-ok", False),
    "centreon-alertes": ("50_OBSERVABILITE/alertes/centreon", "local", True),
    "eset": ("20_NORMALISE/eset", "local", True),
    "veeam": ("20_NORMALISE/veeam", "cloud-ok", True),
    "vcenter": ("20_NORMALISE/vcenter", "cloud-ok", True),
    "ad": ("20_NORMALISE/ad", "local", True),
    "registre-actifs": ("20_NORMALISE/registre-actifs", "cloud-ok", True),
    "graphe": ("20_NORMALISE/graphe", "cloud-ok", False),
    "waf": ("40_CONFIGURATIONS/EXPURGE/infra/waf/{source}", "local", False),
    "nps": ("40_CONFIGURATIONS/EXPURGE/identite/nps", "local", False),
    "divers": ("20_NORMALISE/exports/{source}", "local", True),
}
ROOT = os.geteuid() == 0 if hasattr(os, "geteuid") else False
MAINTENANT = dt.datetime.now().astimezone()


def info(m):
    print(f"  [..]  {m}")


def ok(m):
    print(f"  [OK]  {m}")


def alerte(m):
    print(f"  [!!]  {m}", file=sys.stderr)


def slug(s, n=80):
    s = re.sub(r"[^\w.-]+", "-", str(s), flags=re.U).strip("-").lower()
    return (s or "sans-nom")[:n]


def sha256_octets(b):
    return hashlib.sha256(b).hexdigest()


# --- expurgation ---------------------------------------------------------------------------------------------------

def _cle_secrete(k):
    k = str(k)
    return k.lower() not in CLES_NON_SECRETES and bool(CLE_SECRETE.search(k))


def masquer_json(o, compte):
    """Copie d'un objet JSON : champs secrets masqués, chaînes suspectes passées à redact()."""
    if isinstance(o, dict):
        out = {}
        for k, v in o.items():
            if _cle_secrete(k) and isinstance(v, (str, int, float)) and not isinstance(v, bool) and str(v).strip() \
                    and not str(v).startswith("‹"):
                out[k] = MASQUE
                compte[0] += 1
            else:
                out[k] = masquer_json(v, compte)
        return out
    if isinstance(o, list):
        return [masquer_json(x, compte) for x in o]
    if isinstance(o, str) and SUSPECT.search(o):
        t, n = redact(o)
        compte[0] += n
        return t
    return o


def expurger_texte(texte):
    t, n = redact(texte.replace("\r\n", "\n"))
    return t, n


def avec_diffusion_json(d, diffusion, source, horodatage):
    """Classification portée par le fichier lui-même (lue par si-graph) sans changer le format des données."""
    if isinstance(d, dict):
        d = dict(d)
        d["diffusion"] = diffusion
        return d
    return {"diffusion": diffusion, "source": source, "date_collecte": horodatage, "donnees": d}


def produire(chemin, octets, diffusion, source, horodatage):
    """(contenu expurgé en octets, nb de secrets masqués) pour un fichier destiné à 20/40/50."""
    ext = chemin.suffix.lower()
    texte = octets.decode("utf-8-sig", errors="replace")
    compte = [0]
    if ext == ".json":
        try:
            d = json.loads(texte) if texte.strip() else []
        except json.JSONDecodeError:
            t, n = expurger_texte(texte)
            return t.encode("utf-8"), n
        d = avec_diffusion_json(masquer_json(d, compte), diffusion, source, horodatage)
        return (json.dumps(d, ensure_ascii=False, indent=1) + "\n").encode("utf-8"), compte[0]
    if ext == ".jsonl":
        lignes = []
        for l in texte.splitlines():
            if not l.strip():
                continue
            try:
                lignes.append(json.dumps(masquer_json(json.loads(l), compte), ensure_ascii=False))
            except json.JSONDecodeError:
                t, n = expurger_texte(l)
                compte[0] += n
                lignes.append(json.dumps({"brut": t}, ensure_ascii=False))
        return ("\n".join(lignes) + ("\n" if lignes else "")).encode("utf-8"), compte[0]
    t, n = expurger_texte(texte)
    if ext in FRONT:
        if t.startswith("---\n"):                    # front-matter existant : on (re)pose la diffusion
            fin = t.find("\n---", 3)
            fm = re.sub(r"(?m)^diffusion:.*\n?", "", t[4:fin] + "\n") if fin > 0 else ""
            t = "---\n" + fm.strip("\n") + ("\n" if fm.strip() else "") + f"diffusion: {diffusion}\n---\n" + \
                (t[fin + 4:].lstrip("\n") if fin > 0 else t)
        else:
            t = f"---\ndiffusion: {diffusion}\n---\n" + t
    return t.encode("utf-8"), n


# --- écriture --------------------------------------------------------------------------------------------------------

def ecrire_atomique(cible, octets, mode=0o664):
    cible.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".si-", dir=str(cible.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(octets)
        os.chmod(tmp, mode)
        os.replace(tmp, cible)
    except BaseException:
        pathlib.Path(tmp).unlink(missing_ok=True)
        raise


def manifeste_dossier(dossier, nom, diffusion, source, horodatage, sha_brut):
    """manifest.json (minuscule, lu par si-graph pour la classification ; ignoré par si-drift)."""
    m = dossier / "manifest.json"
    try:
        d = json.loads(read_text(m)) if m.exists() else {}
    except (OSError, ValueError):
        d = {}
    fichiers = d.get("fichiers") if isinstance(d.get("fichiers"), dict) else {}
    fichiers[nom] = {"diffusion": diffusion, "source": source, "collecte": horodatage, "sha256_brut": sha_brut,
                     "importe": MAINTENANT.isoformat(timespec="seconds")}
    d = {"diffusion": "cloud-ok" if fichiers and all(f.get("diffusion") == "cloud-ok" for f in fichiers.values()) else "local",
         "outil": "si-import (si_collect_import.py)", "fichiers": fichiers}
    ecrire_atomique(m, (json.dumps(d, ensure_ascii=False, indent=1) + "\n").encode("utf-8"))


def lecture_seule(racine):
    for p in sorted(racine.rglob("*"), key=lambda x: len(x.parts), reverse=True):
        if p.is_file():
            os.chmod(p, 0o444)
        elif p.is_dir():
            os.chmod(p, 0o555)
    os.chmod(racine, 0o555)


def depot_secret(rel, octets):
    if not ROOT:
        return None
    p = SECRETS / rel
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    ecrire_atomique(p, octets, 0o600)
    return p


def git_commit(chemins, message, sans_git):
    if sans_git or not shutil.which("git") or not chemins:
        return None
    base = SI_ROOT / "40_CONFIGURATIONS" / "EXPURGE"
    try:
        top = subprocess.run(["git", "-c", "safe.directory=*", "-C", str(base), "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                             check=True).stdout.strip()
    except (subprocess.CalledProcessError, OSError):
        return None
    rels = [str(pathlib.Path(c).resolve().relative_to(pathlib.Path(top).resolve())) for c in chemins]
    env = dict(os.environ, GIT_AUTHOR_NAME="si-collecte", GIT_AUTHOR_EMAIL="si-collecte@localhost",
               GIT_COMMITTER_NAME="si-collecte", GIT_COMMITTER_EMAIL="si-collecte@localhost")
    subprocess.run(["git", "-c", "safe.directory=*", "-C", top, "add", "--"] + rels, check=False, env=env)
    r = subprocess.run(["git", "-c", "safe.directory=*", "-C", top, "diff", "--cached", "--quiet"], env=env)
    if r.returncode == 0:
        return "aucun changement"
    subprocess.run(["git", "-c", "safe.directory=*", "-C", top, "commit", "-q", "-m", message], check=False, env=env)
    return "commit"


def journal_collecte(evt):
    d = SI_ROOT / "99_ADMIN" / "collectes"
    d.mkdir(parents=True, exist_ok=True)
    evt = {"horodatage": MAINTENANT.isoformat(timespec="seconds"), "utilisateur": os.environ.get("SUDO_USER") or
           os.environ.get("USER", "?"), **evt}
    with open(d / "journal.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(evt, ensure_ascii=False) + "\n")
    if evt.get("source"):
        ecrire_atomique(d / f"derniere-{slug(evt['source'])}.json", (json.dumps(evt, ensure_ascii=False, indent=1) + "\n").encode())


class Verrou:
    def __enter__(self):
        d = SI_ROOT / "99_ADMIN" / "collectes"
        d.mkdir(parents=True, exist_ok=True)
        self.f = open(d / ".verrou", "w")
        try:
            fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            sys.exit("Un autre import est en cours (99_ADMIN/collectes/.verrou)")
        return self

    def __exit__(self, *a):
        fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


# --- archives --------------------------------------------------------------------------------------------------------

def verifier_empreinte(archive, exiger):
    e = archive.with_name(archive.name + ".sha256")
    if not e.exists():
        if exiger:
            raise ValueError(f"empreinte absente : {e.name}")
        alerte(f"{archive.name} : pas de fichier .sha256 (intégrité du transfert non vérifiée)")
        return None
    attendu = read_text(e).split()[0].lower()
    obtenu = sha256_file(archive)
    if attendu != obtenu:
        raise ValueError(f"empreinte SHA-256 différente ({archive.name}) : transfert corrompu ou fichier modifié")
    ok(f"empreinte vérifiée ({obtenu[:16]}…)")
    return obtenu


def extraire(archive, dest):
    """Extraction sûre : pas de chemin absolu, pas de « .. », pas de lien, taille bornée ; « \\ » converti en « / »."""
    total = 0
    with zipfile.ZipFile(archive) as z:
        for i in z.infolist():
            nom = i.filename.replace("\\", "/")
            if i.is_dir() or nom.endswith("/"):
                continue
            parts = pathlib.PurePosixPath(nom).parts
            if nom.startswith("/") or re.match(r"^[A-Za-z]:", nom) or ".." in parts or not parts:
                raise ValueError(f"chemin refusé dans l'archive : {nom}")
            if stat.S_ISLNK(i.external_attr >> 16):
                raise ValueError(f"lien symbolique refusé : {nom}")
            total += i.file_size
            if total > MAX_OCTETS:
                raise ValueError(f"archive trop volumineuse (> {MAX_OCTETS // 1024 ** 3} Go décompressés)")
            cible = dest.joinpath(*parts)
            cible.parent.mkdir(parents=True, exist_ok=True)
            with z.open(i) as src, open(cible, "wb") as out:
                shutil.copyfileobj(src, out, 1 << 20)
    return dest


# --- collecte --------------------------------------------------------------------------------------------------------

def _dest_valide(d):
    d = str(d).replace("\\", "/").strip("/")
    if ".." in d.split("/") or not d.startswith(ZONES):
        raise ValueError(f"destination refusée : {d}")
    return d


def traiter_manifeste(man, opts):
    base = man.parent
    m = json.loads(read_text(man))
    if not str(m.get("contrat", "")).startswith(CONTRAT):
        raise ValueError(f"{man} : contrat inconnu ({m.get('contrat')})")
    source = slug(m.get("source") or "inconnu")
    debut = str(m.get("debut") or MAINTENANT.isoformat())
    horo = m.get("horodatage") or debut[:16].replace("T", "_").replace(":", "")
    horo = slug(horo)
    annee, jour = debut[:4], debut[:10]
    # 1. intégrité : chaque fichier du manifeste
    for f in m.get("fichiers") or []:
        p = base / f["chemin"]
        if not p.is_file():
            raise ValueError(f"{source} : fichier du manifeste absent : {f['chemin']}")
        if f.get("sha256") and sha256_file(p) != str(f["sha256"]).lower():
            raise ValueError(f"{source} : empreinte différente pour {f['chemin']} (archive altérée)")
    # 2. zone secrets
    if m.get("zone") == "secrets":
        if not ROOT:
            alerte(f"{source} {horo} : collecte de ZONE SECRETS ignorée — relancer « sudo si-import collecte <archive> »")
            return {"source": source, "horodatage": horo, "statut": "ignore-secrets"}
        dest = SECRETS / "collectes" / source / annee / horo
        if dest.exists() and not opts.forcer:
            info(f"{source} {horo} : zone secrets déjà importée ({dest})")
            return {"source": source, "horodatage": horo, "statut": "deja-importe"}
        for p in base.rglob("*"):
            if p.is_file():
                depot_secret(pathlib.Path("collectes", source, annee, horo, p.relative_to(base)), p.read_bytes())
        ok(f"{source} {horo} : zone secrets -> {dest} (root, 0600, jamais indexée)")
        journal_collecte({"action": "collecte-secrets", "source": source, "collecte": horo, "dest": str(dest)})
        return {"source": source, "horodatage": horo, "statut": "secrets"}
    # 3. brut immuable (expurgé si un secret résiduel est détecté)
    brut = SI_ROOT / "10_BRUT" / source / annee / horo
    if brut.exists() and not opts.forcer:
        info(f"{source} {horo} : déjà importé ({brut})")
        return {"source": source, "horodatage": horo, "statut": "deja-importe"}
    if brut.exists():
        for p in [brut] + list(brut.rglob("*")):
            os.chmod(p, 0o755 if p.is_dir() else 0o644)
        shutil.rmtree(brut)
    residuels = []
    for p in sorted(base.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(base)
        octets = p.read_bytes()
        if p.suffix.lower() in TEXTE and len(octets) <= MAX_FICHIER:
            t, n = expurger_texte(octets.decode("utf-8-sig", errors="replace"))
            if n and p.name != "MANIFEST.json":
                residuels.append(str(rel))
                orig = depot_secret(pathlib.Path("brut-residuel", source, annee, horo, rel), octets)
                alerte(f"{source} : {n} secret(s) résiduel(s) dans {rel} -> masqués dans le brut"
                       + (f" ; original en zone secrets ({orig})" if orig else " ; original NON conservé (lancer avec sudo pour le garder en zone secrets)"))
                octets = t.encode("utf-8")
        cible = brut / rel
        cible.parent.mkdir(parents=True, exist_ok=True)
        cible.write_bytes(octets)
    (brut / "MANIFEST-depot.json").write_text(json.dumps({
        "depose": MAINTENANT.isoformat(timespec="seconds"), "source": source, "collecte": horo,
        "archive": opts.archive_nom, "sha256_archive": opts.archive_sha, "expurges_au_depot": residuels},
        ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    lecture_seule(brut)
    # 4. versions expurgées vers 20 / 40 / 50
    n_dest = n_sec = 0
    git_chemins = []
    for f in m.get("fichiers") or []:
        dests = f.get("destination") or []
        dests = [dests] if isinstance(dests, str) else dests
        if not dests:
            continue
        diff = (f.get("diffusion") or "local") if opts.diffusion == "manifeste" else opts.diffusion
        if diff not in DIFFUSIONS:
            diff = "local"
        if diff == "restreint":
            info(f"{f['chemin']} : diffusion « restreint » -> brut seulement")
            continue
        p = base / f["chemin"]
        cible_rel = str(f.get("cible") or p.name).replace("\\", "/")
        if ".." in cible_rel.split("/") or cible_rel.startswith("/"):
            raise ValueError(f"cible refusée : {cible_rel}")
        contenu, n = produire(pathlib.PurePosixPath(cible_rel), p.read_bytes(), diff, source, horo)
        n_sec += n
        for d in dests:
            d = _dest_valide(d)
            racine = SI_ROOT / d
            if not d.startswith("40_CONFIGURATIONS/"):
                racine = racine / jour
            cible = racine / cible_rel
            ecrire_atomique(cible, contenu)
            manifeste_dossier(cible.parent, cible.name, diff, source, horo, f.get("sha256"))
            if d.startswith("40_CONFIGURATIONS/"):
                git_chemins += [cible, cible.parent / "manifest.json"]
            n_dest += 1
    g = git_commit(git_chemins, f"collecte {source} {horo} ({m.get('collecteur')} {m.get('version_collecteur')})", opts.sans_git)
    ko = [c.get("nom") for c in m.get("controles") or [] if not c.get("ok") and not c.get("indicatif")]
    statut = m.get("statut", "?")
    (ok if statut == "complet" and not ko else alerte)(
        f"{source} {horo} : statut {statut}, {len(m.get('fichiers') or [])} fichier(s), {n_dest} dépôt(s) expurgé(s), "
        f"{n_sec} secret(s) masqué(s) à l'import, contrôles en écart : {', '.join(ko) or 'aucun'}"
        + (f", Git : {g}" if g else "") + (f", erreurs collecte : {len(m.get('erreurs') or [])}" if m.get("erreurs") else ""))
    evt = {"action": "collecte", "source": source, "collecte": horo, "statut": statut, "controles_ko": ko,
           "erreurs": len(m.get("erreurs") or []), "depots": n_dest, "secrets_import": n_sec, "residuels": residuels,
           "brut": str(brut.relative_to(SI_ROOT)), "collecteur": m.get("collecteur"), "version": m.get("version_collecteur")}
    journal_collecte(evt)
    return evt


def collecte(opts):
    src = pathlib.Path(opts.source).resolve()
    if not src.exists():
        sys.exit(f"Introuvable : {src}")
    opts.archive_nom, opts.archive_sha = src.name, None
    travail = None
    try:
        if src.is_file():
            opts.archive_sha = verifier_empreinte(src, opts.exiger_empreinte)
            travail = pathlib.Path(tempfile.mkdtemp(prefix="si-collecte-"))
            extraire(src, travail)
            racine = travail
        else:
            racine = src
        mans = sorted(racine.rglob("MANIFEST.json"))
        if not mans:
            sys.exit("Aucun MANIFEST.json : ce n'est pas une collecte au contrat si-ia-collecte/1 (voir « si-import export »)")
        res = []
        for man in mans:
            try:
                res.append(traiter_manifeste(man, opts))
            except (ValueError, OSError, json.JSONDecodeError) as e:
                alerte(f"{man.parent.name} : REFUSÉ — {e}")
                res.append({"source": man.parent.name, "statut": "refuse", "erreur": str(e)})
                journal_collecte({"action": "refus", "source": man.parent.name, "erreur": str(e), "archive": src.name})
        return res
    finally:
        if travail:
            shutil.rmtree(travail, ignore_errors=True)


def depot(opts):
    d = SI_ROOT / "depot" / "collectes"
    (d / "_traites").mkdir(parents=True, exist_ok=True)
    (d / "_rejets").mkdir(parents=True, exist_ok=True)
    n = 0
    for z in sorted(d.glob("*.zip")):
        if MAINTENANT.timestamp() - z.stat().st_mtime < 120:
            info(f"{z.name} : copie peut-être en cours (< 2 min), traité au prochain passage")
            continue
        if not z.with_name(z.name + ".sha256").exists():
            info(f"{z.name} : en attente de son .sha256")
            continue
        if z.name.endswith("-SECRETS.zip") and not ROOT:
            alerte(f"{z.name} : archive de zone secrets -> « sudo si-import collecte {z} »")
            continue
        info(f"Archive {z.name}")
        o = argparse.Namespace(**vars(opts))
        o.source, o.exiger_empreinte = str(z), True
        try:
            res = collecte(o)
            refus = [r for r in res if r.get("statut") == "refuse"]
        except (ValueError, OSError, zipfile.BadZipFile) as e:
            alerte(f"{z.name} : REFUSÉE — {e}")
            refus = [1]
        cible = d / ("_rejets" if refus else "_traites")
        for f in (z, z.with_name(z.name + ".sha256")):
            if f.exists():
                shutil.move(str(f), str(cible / f.name))
        n += 1
    # rétention des archives traitées : 30 jours (le brut immuable reste dans 10_BRUT)
    for f in (d / "_traites").glob("*"):
        if MAINTENANT.timestamp() - f.stat().st_mtime > 30 * 86400:
            f.unlink(missing_ok=True)
    ok(f"{n} archive(s) traitée(s) dans {d}")


# --- config ----------------------------------------------------------------------------------------------------------

def fichiers_config(src, exts):
    """[(chemin relatif, octets)] depuis un fichier, un dossier ou un dépôt Git nu (lu à HEAD, sans le modifier)."""
    if src.is_file():
        return [(src.name, src.read_bytes())]
    if (src / "HEAD").is_file() and (src / "objects").is_dir():
        git = ["git", "-c", "safe.directory=*", "--git-dir", str(src)]
        noms = subprocess.run(git + ["ls-tree", "-r", "--name-only", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.splitlines()
        return [(n, subprocess.run(git + ["show", f"HEAD:{n}"], capture_output=True, check=True).stdout)
                for n in noms if n and not n.startswith(".")]
    out = []
    for p in sorted(src.rglob("*")):
        if p.is_file() and not p.name.startswith((".", "_")) and ".git" not in p.parts and \
                (not exts or p.suffix.lower() in exts or not p.suffix):
            out.append((str(p.relative_to(src)), p.read_bytes()))
    return out


def config(opts):
    if not re.fullmatch(r"(reseau|identite|infra)/[a-z0-9._/-]+", opts.domaine) or ".." in opts.domaine.split("/"):
        sys.exit("--domaine attendu : reseau/<…>, identite/<…> ou infra/<…> (minuscules), ex. reseau/aruba")
    src = pathlib.Path(opts.source).resolve()
    if not src.exists():
        sys.exit(f"Introuvable : {src}")
    exts = {e if e.startswith(".") else "." + e for e in opts.extensions.split(",") if e} if opts.extensions else set()
    fam = "config-" + slug(opts.domaine.replace("/", "-"))
    horo = MAINTENANT.strftime("%Y-%m-%d_%H%M")
    brut = SI_ROOT / "10_BRUT" / fam / MAINTENANT.strftime("%Y") / horo
    dest = SI_ROOT / "40_CONFIGURATIONS" / "EXPURGE" / opts.domaine
    fichiers = fichiers_config(src, exts)
    if not fichiers:
        sys.exit("Aucun fichier de configuration trouvé")
    n_sec, ecrits, man = 0, [], []
    for rel, octets in fichiers:
        relp = pathlib.PurePosixPath(rel.replace("\\", "/"))
        if ".." in relp.parts:
            continue
        if not relp.suffix and opts.extension_defaut:
            relp = relp.with_name(relp.name + opts.extension_defaut)
        if len(octets) > MAX_FICHIER:
            alerte(f"{rel} : trop volumineux, ignoré")
            continue
        contenu, n = produire(relp, octets, opts.diffusion, opts.source_nom, horo)
        if n:
            orig = depot_secret(pathlib.Path("configs", fam, horo, *relp.parts), octets)
            info(f"{relp} : {n} secret(s) masqué(s)" + (f" ; original complet en zone secrets ({orig})" if orig else
                                                         " ; original complet NON conservé (sudo pour la zone secrets)"))
        n_sec += n
        b = brut / relp
        b.parent.mkdir(parents=True, exist_ok=True)
        b.write_bytes(expurger_texte(octets.decode("utf-8-sig", errors="replace"))[0].encode("utf-8") if n else octets)
        cible = dest / relp
        ecrire_atomique(cible, contenu)
        manifeste_dossier(cible.parent, cible.name, opts.diffusion, opts.source_nom, horo, sha256_octets(octets))
        ecrits += [cible, cible.parent / "manifest.json"]
        man.append({"fichier": str(relp), "sha256_origine": sha256_octets(octets), "secrets_masques": n})
    (brut / "MANIFEST-depot.json").write_text(json.dumps({"depose": MAINTENANT.isoformat(timespec="seconds"),
                                                          "source": opts.source_nom, "domaine": opts.domaine,
                                                          "origine": str(src), "fichiers": man},
                                                         ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    lecture_seule(brut)
    g = git_commit(ecrits, f"config {opts.domaine} ({opts.source_nom}) {horo}", opts.sans_git)
    journal_collecte({"action": "config", "source": opts.source_nom, "domaine": opts.domaine, "collecte": horo,
                      "fichiers": len(man), "secrets_import": n_sec})
    ok(f"{len(man)} configuration(s) -> 40_CONFIGURATIONS/EXPURGE/{opts.domaine} ({n_sec} secret(s) masqué(s)"
       + (f", Git : {g}" if g else "") + f") ; brut : {brut}")


# --- export ----------------------------------------------------------------------------------------------------------

def export(opts):
    if opts.type not in TYPES_EXPORT:
        sys.exit(f"--type parmi : {', '.join(sorted(TYPES_EXPORT))}")
    src = pathlib.Path(opts.source).resolve()
    if not src.exists():
        sys.exit(f"Introuvable : {src}")
    if src.is_dir() and any(src.rglob("MANIFEST.json")):
        sys.exit("Ce dossier contient un MANIFEST.json : utiliser « si-import collecte »")
    gabarit, diff_def, date_dir = TYPES_EXPORT[opts.type]
    nom_src = slug(opts.source_nom or opts.type)
    destr = _dest_valide(gabarit.format(source=nom_src))
    diff = opts.diffusion or diff_def
    horo = MAINTENANT.strftime("%Y-%m-%d_%H%M")
    brut = SI_ROOT / "10_BRUT" / f"export-{slug(opts.type)}" / MAINTENANT.strftime("%Y") / horo
    dest = SI_ROOT / destr / (MAINTENANT.strftime("%Y-%m-%d") if date_dir else "")
    fichiers = [src] if src.is_file() else sorted(p for p in src.rglob("*") if p.is_file() and not p.name.startswith("."))
    n_sec, ecrits, man = 0, [], []
    for p in fichiers:
        rel = pathlib.PurePosixPath(p.name if src.is_file() else str(p.relative_to(src)).replace("\\", "/"))
        octets = p.read_bytes()
        if p.suffix.lower() not in TEXTE or len(octets) > MAX_FICHIER:
            alerte(f"{rel} : format non texte ou trop volumineux, ignoré (convertir d'abord)")
            continue
        contenu, n = produire(rel, octets, diff, nom_src, horo)
        if n:
            depot_secret(pathlib.Path("exports", slug(opts.type), horo, *rel.parts), octets)
        n_sec += n
        b = brut / rel
        b.parent.mkdir(parents=True, exist_ok=True)
        b.write_bytes(expurger_texte(octets.decode("utf-8-sig", errors="replace"))[0].encode("utf-8") if n else octets)
        cible = dest / rel
        ecrire_atomique(cible, contenu)
        manifeste_dossier(cible.parent, cible.name, diff, nom_src, horo, sha256_octets(octets))
        ecrits += [cible, cible.parent / "manifest.json"]
        man.append({"fichier": str(rel), "sha256_origine": sha256_octets(octets), "secrets_masques": n})
    if not man:
        sys.exit("Aucun fichier importé")
    (brut / "MANIFEST-depot.json").write_text(json.dumps({"depose": MAINTENANT.isoformat(timespec="seconds"),
                                                          "type": opts.type, "source": nom_src, "fichiers": man},
                                                         ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    lecture_seule(brut)
    g = git_commit(ecrits, f"export {opts.type} ({nom_src}) {horo}", opts.sans_git) if destr.startswith("40_") else None
    journal_collecte({"action": "export", "type": opts.type, "source": nom_src, "collecte": horo,
                      "fichiers": len(man), "secrets_import": n_sec})
    ok(f"{len(man)} fichier(s) -> {dest.relative_to(SI_ROOT)} (diffusion {diff}, {n_sec} secret(s) masqué(s)"
       + (f", Git : {g}" if g else "") + f") ; brut : {brut}")
    if diff == "cloud-ok":
        alerte("diffusion cloud-ok : relire (données personnelles, chemins d'attaque) avant si-ingest, sinon --diffusion local")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="si-import", description=__doc__.split("\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    sp = ap.add_subparsers(dest="cmd", required=True)
    c = sp.add_parser("collecte", help="archive ou dossier de Collect-Tout.ps1 (MANIFEST.json)")
    c.add_argument("source", nargs="?")
    c.add_argument("--depot", action="store_true", help="traiter $SI_ROOT/depot/collectes/*.zip")
    c.add_argument("--diffusion", default="manifeste", choices=("manifeste", "local", "cloud-ok"))
    c.add_argument("--forcer", action="store_true", help="réimporter une collecte déjà présente dans 10_BRUT")
    c.add_argument("--sans-git", action="store_true")
    c.add_argument("--exiger-empreinte", action="store_true")
    g = sp.add_parser("config", help="configurations d'équipements vers 40_CONFIGURATIONS/EXPURGE/<domaine>")
    g.add_argument("source")
    g.add_argument("--domaine", required=True)
    g.add_argument("--source", dest="source_nom", default="manuel")
    g.add_argument("--diffusion", default="local", choices=("local", "cloud-ok"))
    g.add_argument("--extensions", default=".cfg,.conf,.txt,.json,.xml")
    g.add_argument("--extension-defaut", default=".cfg", help="extension ajoutée aux fichiers sans extension (Oxidized)")
    g.add_argument("--sans-git", action="store_true")
    e = sp.add_parser("export", help="exports ponctuels (SIEM, Centreon, ESET…)")
    e.add_argument("source")
    e.add_argument("--type", required=True, choices=sorted(TYPES_EXPORT))
    e.add_argument("--source", dest="source_nom", default="")
    e.add_argument("--diffusion", default="", choices=("", "local", "cloud-ok"))
    e.add_argument("--sans-git", action="store_true")
    a = ap.parse_args(argv)
    if not SI_ROOT.is_dir():
        sys.exit(f"Base absente : {SI_ROOT}")
    with Verrou():
        if a.cmd == "collecte":
            if a.depot:
                depot(a)
            elif a.source:
                res = collecte(a)
                if any(r.get("statut") == "refuse" for r in res):
                    sys.exit(2)
            else:
                ap.error("collecte : <archive|dossier> ou --depot")
        elif a.cmd == "config":
            config(a)
        else:
            export(a)
    print("Étape suivante : si-ingest (indexation) ; si-graph construire / si-drift (graphe et écarts)")


if __name__ == "__main__":
    main()
