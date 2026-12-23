"""si_ingestion : ingestion documentaire (PDF, DOCX, TXT, MD, images) vers le RAG existant (collection Qdrant « si_rag »).

09/12/2026 (demande de l’administrateur).  installe dans /opt/si-ia/kb/ par installer-ingestion.sh apres go.

Se RACCORDE au pipeline existant (si_rag.py) au lieu de le dupliquer : meme collection (si_rag, creee par si_rag.assurer_collection
si elle n'existe pas), memes embeddings (bge-m3 via common.embed), meme decoupage (si_rag.fragments : titres Markdown + fil
d'Ariane, ~1800 car., recouvrement 200), meme format de point (id uuid5, payload text/corpus/rel/titre/ariane/date/diffusion/chunk/sha),
meme expurgation (redact.redact) : les documents ingeres sont donc immediatement interrogeables par si-rag (rag_chercher).
Ils sont ranges dans un corpus dedie « ingestion » (declare INACTIF dans /etc/si-ia/rag/corpus.json : si-rag-ingest ne le
touche jamais, mais rag_corpus le compte).

Extraction (aucun paquet a installer : tout est deja sur la station) :
  .txt .md .rst  lecture directe (front-matter lu : « restreint » = jamais indexe) ;
  .docx          python-docx (titres -> #, tableaux -> lignes « a | b ») ;
  .pdf           pdftotext (poppler) ; si trop de pages sans texte : ocrmypdf --skip-text (tesseract fra+eng), CPU, nice ;
  images         tesseract fra+eng (png jpg jpeg tif tiff bmp webp gif) apres controle Pillow ;
  .pptx .odt .xlsx .doc .rtf  conversion par si_convert (Docling, deja expurge).

Garde-fous : LOCAL uniquement (127.0.0.1) ; ADDITIF : aucun code de suppression, de recreation ou de vidage de collection
(upsert de points a id deterministe seulement) ; chaque version d'un fichier (sha different) est un nouveau document, l'ancien
est conserve ; les fichiers sources ne sont jamais modifies ni supprimes ; racines confinees (SI_INGEST_ROOTS), liens
symboliques refuses, chemins interdits (common.DENY + si_rag.EXTRA_DENY) ; expurgation du texte entier PUIS de chaque fragment ;
fichier ecarte en entier a partir de SEUIL secrets ; diffusion « local » par defaut ; embeddings SERIALISES (verrou partage
avec si-rag-ingest, lots de 8, pause) ; mode simulation par defaut : extrait/OCR et compte les fragments, sans Ollama ni ecriture.

Le texte extrait n'est jamais renvoye ni journalise : seulement des comptes et des metadonnees.
"""
import argparse
import contextlib
import datetime as dt
import fcntl
import json
import os
import pathlib
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from common import CFG, DENY, EMBED, SI_ROOT, embed, journal, qdrant, sha256_file, read_text  # noqa: E402
from redact import redact  # noqa: E402
import si_rag  # noqa: E402  (collection, graine d'id, decoupage, motifs interdits : un seul pipeline)

CORPUS = os.environ.get("SI_INGEST_CORPUS", "ingestion")
COLLECTION = si_rag.COLLECTION
ETAT = SI_ROOT / "99_ADMIN" / "ingestion.sqlite"
VERROU = si_rag.VERROU                       # meme verrou que si-rag-ingest : jamais deux flux d'embeddings en parallele
RACINES = [pathlib.Path(r) for r in os.environ.get("SI_INGEST_ROOTS", "/srv/si-kb/rag/ingestion:/home/utilisateur/ingestion").split(":") if r]
DEPOT_DEFAUT = RACINES[0]
LOT = int(os.environ.get("SI_INGEST_LOT", "8"))                 # fragments par appel d'embeddings (petit : GPU partage)
PAUSE = float(os.environ.get("SI_INGEST_PAUSE", "0.3"))         # secondes entre deux lots
SEUIL = si_rag.SEUIL_SECRETS
TAILLE_MAX = int(os.environ.get("SI_INGEST_TAILLE_MAX_MO", "50")) * 1048576
MAX_CAR = int(os.environ.get("SI_INGEST_MAX_CARS", "3000000"))
LANGUES = re.sub(r"[^a-z+_]", "", CFG.get("DOCS_OCR_LANGUES", "") or "fra+eng") or "fra+eng"
OCR_JOBS = max(1, min(4, int(CFG.get("DOCS_OCR_JOBS", "2") or 2)))
OCR_DELAI = int(CFG.get("DOCS_OCR_TIMEOUT", "600") or 600)
OCR_PAGES = int(CFG.get("DOCS_OCR_MAX_PAGES", "300") or 300)

EXT_TEXTE = {".txt", ".md", ".rst"}
EXT_IMAGE = {".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".webp", ".gif"}
EXT_CONV = {".pptx", ".odt", ".xlsx", ".doc", ".rtf"}
EXT_OK = EXT_TEXTE | EXT_IMAGE | EXT_CONV | {".pdf", ".docx"}
DIFFUSIONS_OK = ("local", "cloud-ok")


class Refus(Exception):
    """Fichier ecarte (raison lisible) : ce n'est pas une panne."""


# ---------------------------------------------------------------- chemins
def _nettoyer(s, n=80):
    return re.sub(r"[^\w.\- ]", "_", s)[:n].strip() or "document"


def chemin_autorise(chemin):
    """Path absolu valide ou Refus. Racines confinees, aucun lien symbolique dans le chemin, motifs interdits."""
    brut = str(chemin).strip()
    if not brut or "\x00" in brut:
        raise Refus("chemin vide ou invalide")
    p = pathlib.Path(brut)
    if not p.is_absolute():
        p = DEPOT_DEFAUT / p
    norm = pathlib.Path(os.path.abspath(p))
    reel = pathlib.Path(os.path.realpath(p))
    if norm != reel:
        raise Refus("lien symbolique dans le chemin : refuse")
    if not any(reel == r or reel.is_relative_to(os.path.realpath(r)) for r in RACINES):
        raise Refus("hors des dossiers de depot autorises : " + ", ".join(str(r) for r in RACINES))
    s = str(reel)
    if DENY.search(s + "/") or si_rag.EXTRA_DENY.search(s + "/"):
        raise Refus("chemin interdit (motif de secret ou zone restreinte)")
    return reel


# ---------------------------------------------------------------- extraction
def _run(cmd, delai, env_extra=None):
    env = dict(os.environ, **(env_extra or {}))
    return subprocess.run(["nice", "-n", "15"] + cmd, capture_output=True, timeout=delai, env=env)


def _propre(t):
    t = t.replace("\x0c", "\n\n").replace("\r\n", "\n").replace("\r", "\n")
    t = re.sub(r"[\x00-\x08\x0b\x0e-\x1f]", "", t)
    t = re.sub(r"[ \t]+\n", "\n", t)
    t = re.sub(r"\n{3,}", "\n\n", t)
    return t.strip()


def extraire_docx(p):
    import docx
    from docx.table import Table
    from docx.text.paragraph import Paragraph
    d = docx.Document(str(p))
    out = []
    for el in d.element.body.iterchildren():
        tag = el.tag.rsplit("}", 1)[-1]
        if tag == "p":
            par = Paragraph(el, d)
            t = par.text.strip()
            if not t:
                out.append("")
                continue
            m = re.match(r"(?i)(?:heading|titre)\s*(\d)", par.style.name if par.style is not None else "")
            out.append(("#" * max(1, min(6, int(m.group(1)))) + " " + t) if m else t)
        elif tag == "tbl":
            for row in Table(el, d).rows:
                cells = []
                for c in row.cells:
                    if not cells or c.text.strip() != cells[-1]:    # cellules fusionnees : une seule fois
                        cells.append(c.text.strip().replace("\n", " "))
                out.append(" | ".join(cells))
            out.append("")
    return _propre("\n".join(out)), {"methode": "python-docx", "ocr": False}


def _pdftotext(p):
    r = _run(["pdftotext", "-enc", "UTF-8", str(p), "-"], 300)
    if r.returncode != 0:
        raise RuntimeError("pdftotext code %d : %s" % (r.returncode, r.stderr.decode("utf-8", "replace").strip()[-160:]))
    return r.stdout.decode("utf-8", "replace")


def extraire_pdf(p):
    brut = _pdftotext(p)
    pages = max(1, brut.count("\x0c"))
    vides = sum(1 for pg in brut.split("\x0c")[:pages] if len(pg.strip()) < 25)
    meta = {"methode": "pdftotext", "ocr": False, "pages": pages}
    if vides / pages < 0.3:
        return _propre(brut), meta
    # trop de pages sans texte : PDF scanne -> OCR (seules les pages sans texte sont reconnues)
    if not shutil.which("ocrmypdf"):
        raise Refus("PDF scanne et ocrmypdf absent")
    if pages > OCR_PAGES:
        raise Refus("PDF scanne de %d pages > %d (DOCS_OCR_MAX_PAGES)" % (pages, OCR_PAGES))
    with tempfile.TemporaryDirectory(prefix="si-ingestion-") as tmp:
        sortie = pathlib.Path(tmp) / "ocr.pdf"
        r = _run(["ocrmypdf", "-l", LANGUES, "--jobs", str(OCR_JOBS), "--skip-text", "--output-type", "pdf",
                  "--optimize", "0", "--tesseract-timeout", "120", str(p), str(sortie)], OCR_DELAI,
                 {"OMP_THREAD_LIMIT": "1"})
        if r.returncode != 0 or not sortie.exists():
            raise RuntimeError("ocrmypdf code %d : %s" % (r.returncode, r.stderr.decode("utf-8", "replace").strip()[-200:]))
        texte = _pdftotext(sortie)                       # le PDF OCR est jetable (dossier prive supprime ensuite)
    return _propre(texte), {"methode": "ocrmypdf+tesseract(" + LANGUES + ")", "ocr": True, "pages": pages}


def extraire_image(p):
    if not shutil.which("tesseract"):
        raise Refus("tesseract absent")
    from PIL import Image
    Image.MAX_IMAGE_PIXELS = 90_000_000                  # garde anti-bombe de decompression (Pillow leve une erreur au-dela x2)
    with tempfile.TemporaryDirectory(prefix="si-ingestion-") as tmp:
        png = pathlib.Path(tmp) / "page.png"
        with Image.open(p) as im:
            im.seek(0)
            im.convert("L").save(png)                    # niveaux de gris, 1re image : webp/gif/tiff normalises
        r = _run(["tesseract", str(png), "stdout", "-l", LANGUES, "--psm", "3"], 300, {"OMP_THREAD_LIMIT": "2"})
    if r.returncode != 0:
        raise RuntimeError("tesseract code %d : %s" % (r.returncode, r.stderr.decode("utf-8", "replace").strip()[-160:]))
    return _propre(r.stdout.decode("utf-8", "replace")), {"methode": "tesseract(" + LANGUES + ")", "ocr": True, "pages": 1}


def extraire_conv(p):
    import si_convert
    c = si_convert.convertir(p, sha=None)
    if not c["texte"]:
        raise Refus("conversion sans texte : " + "; ".join((c.get("avertissements") or [])[:2]))
    return c["texte"], {"methode": "si_convert/" + (c.get("convertisseur") or "?"), "ocr": False, "deja_expurge": c.get("secrets") or 0}


def extraire(p):
    ext = p.suffix.lower()
    if ext in EXT_TEXTE:
        return read_text(p), {"methode": "texte", "ocr": False}
    if ext == ".docx":
        return extraire_docx(p)
    if ext == ".pdf":
        return extraire_pdf(p)
    if ext in EXT_IMAGE:
        return extraire_image(p)
    if ext in EXT_CONV:
        return extraire_conv(p)
    raise Refus("type non pris en charge : " + (ext or "sans extension"))


# ---------------------------------------------------------------- etat et verrou
@contextlib.contextmanager
def session(appliquer, attente=20):
    """Ouvre l'etat (lecture seule en simulation). En ecriture : verrou exclusif PARTAGE avec si-rag-ingest (serialise les embeddings)."""
    verrou = db = None
    try:
        if appliquer:
            VERROU.parent.mkdir(parents=True, exist_ok=True)
            verrou = open(VERROU, "w")
            fin = time.time() + attente
            while True:
                try:
                    fcntl.flock(verrou, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.time() > fin:
                        raise Refus("occupe : une autre ingestion (si-rag-ingest ou si-ingestion) tient le verrou ; reessayer plus tard")
                    time.sleep(1)
            db = sqlite3.connect(ETAT)
            db.execute("create table if not exists docs(sha text primary key, rel text, nom text, chemin text, type text, "
                       "methode text, ocr int, pages int, chunks int, secrets int, diffusion text, date text, statut text, "
                       "raison text, ingere_le text)")
            db.commit()
        elif ETAT.exists():
            db = sqlite3.connect("file:%s?mode=ro" % ETAT, uri=True)
        yield db
    finally:
        if db is not None:
            db.close()
        if verrou is not None:
            verrou.close()


def _connu(db, sha):
    if db is None:
        return None
    try:
        return db.execute("select rel, statut, raison from docs where sha=?", (sha,)).fetchone()
    except sqlite3.Error:
        return None


def _doublon_collection(sha):
    """Meme contenu deja present dans la collection (autre corpus, ex. depot-rag de si-rag-ingest) : lecture seule."""
    if qdrant("GET", "/collections/" + COLLECTION) is None:
        return 0
    r = qdrant("POST", "/collections/%s/points/count" % COLLECTION,
               {"exact": True, "filter": {"must": [{"key": "sha", "match": {"value": sha}}]}}) or {}
    return int(r.get("count", 0))


# ---------------------------------------------------------------- ecriture additive
def _ecrire(points):
    """Embeddings puis upsert, par petits lots, un lot a la fois (GPU partage). Aucune suppression, aucune recreation."""
    for i in range(0, len(points), LOT):
        lot = points[i:i + LOT]
        for essai in (1, 2, 3):
            try:
                vecs = embed([p["payload"]["text"] for p in lot])
                break
            except Exception:                            # noqa : Ollama occupe ou charge un modele : on patiente
                if essai == 3:
                    raise
                time.sleep(5 * essai)
        if len(vecs) != len(lot):
            raise RuntimeError("embeddings : %d vecteurs pour %d fragments" % (len(vecs), len(lot)))
        si_rag.assurer_collection(len(vecs[0]))          # cree la collection SEULEMENT si elle n'existe pas (meme schema que si-rag)
        qdrant("PUT", "/collections/%s/points?wait=true" % COLLECTION,
               {"points": [{"id": p["id"], "vector": v, "payload": p["payload"]} for p, v in zip(lot, vecs)]})
        time.sleep(PAUSE)


# ---------------------------------------------------------------- un fichier
def traiter(chemin, appliquer, db, diffusion="local", max_chunks=1500, forcer=False, front_matter_diffusion=False):
    """Renvoie un dict de compte rendu (jamais le texte). Leve Refus / autres exceptions geres par l'appelant."""
    p = chemin_autorise(chemin)
    if not p.is_file():
        raise Refus("fichier introuvable")
    ext = p.suffix.lower()
    if ext not in EXT_OK:
        raise Refus("type non pris en charge : " + (ext or "sans extension"))
    st = p.stat()
    if st.st_size > TAILLE_MAX:
        raise Refus("fichier > %d Mo" % (TAILLE_MAX // 1048576))
    if st.st_size == 0:
        raise Refus("fichier vide")
    h = sha256_file(p)
    cr = {"fichier": p.name, "type": ext.lstrip("."), "sha12": h[:12]}
    ancien = _connu(db, h)
    if ancien and (ancien[1] == "ingere" or (ancien[1] == "ecarte" and not forcer)):
        cr.update(statut="doublon" if ancien[1] == "ingere" else "ecarte", rel=ancien[0],
                  raison="deja ingere (meme contenu)" if ancien[1] == "ingere" else "deja ecarte : " + (ancien[2] or "") + " (--forcer pour reessayer)")
        return cr
    if _doublon_collection(h):
        cr.update(statut="doublon", raison="meme contenu deja dans la collection %s (autre corpus)" % COLLECTION)
        return cr
    texte, meta = extraire(p)
    cr.update({k: meta[k] for k in ("methode", "ocr", "pages") if k in meta})
    if len(texte) > MAX_CAR:
        texte = texte[:MAX_CAR]
        cr["tronque"] = True
    fm, corps = ({}, texte)
    if ext in EXT_TEXTE:
        fm, corps = si_rag.front_matter(texte)
    div = str(fm.get("diffusion") or "").lower()
    if div and div not in DIFFUSIONS_OK:
        raise Refus("diffusion « %s » dans le front-matter : jamais indexe" % div)
    if div == "cloud-ok" and front_matter_diffusion:
        diffusion = "cloud-ok"                           # promotion par front-matter : CLI seulement, jamais via l'outil MCP
    if diffusion not in DIFFUSIONS_OK:
        raise Refus("diffusion invalide : %s" % diffusion)
    corps, n_sec = redact(corps)                         # 1) texte entier (blocs multi-lignes : cles privees, configs)
    cr["caracteres"] = len(corps)
    if len(corps.strip()) < 40:
        raise Refus("aucun texte exploitable (%s)" % meta.get("methode", ""))
    frags = []
    for ariane, txt in si_rag.fragments(corps):
        txt, k = redact(txt)                             # 2) chaque fragment (empreintes connues, motifs cle=valeur)
        n_sec += k
        frags.append((ariane, txt))
    cr.update(fragments=len(frags), secrets_expurges=n_sec)
    if n_sec >= SEUIL:
        cr.update(statut="ecarte", raison="%d secrets detectes (seuil %d) : non vectorise" % (n_sec, SEUIL))
        if appliquer:
            _noter(db, h, "", p, ext, meta, 0, n_sec, diffusion, "", "ecarte", cr["raison"])
        return cr
    if not frags:
        raise Refus("aucun fragment exploitable")
    if appliquer and len(frags) > max_chunks:
        raise Refus("%d fragments > --max-chunks %d : relancer avec une limite plus haute (CLI)" % (len(frags), max_chunks))
    date = str(fm.get("date") or dt.datetime.fromtimestamp(st.st_mtime).date().isoformat())
    titre = str(fm.get("titre") or fm.get("title") or p.stem)[:200]
    rel = "ingestion/%s/%s" % (h[:12], _nettoyer(p.name))
    cr["rel"] = rel
    if not appliquer:
        cr["statut"] = "simule"
        return cr
    maintenant = dt.datetime.now().astimezone().isoformat(timespec="seconds")
    points = []
    for i, (ariane, txt) in enumerate(frags):
        entete = "[%s%s] (%s)\n" % (titre, " › " + ariane if ariane else "", date)
        points.append({"id": str(uuid.uuid5(si_rag.NS, "%s:%s#%d" % (CORPUS, rel, i))), "payload": {
            "text": entete + txt, "corpus": CORPUS, "rel": rel, "titre": titre, "ariane": ariane, "date": date,
            "diffusion": diffusion, "chunk": i, "sha": h,
            "outil": "si-ingestion", "type": ext.lstrip("."), "methode": meta.get("methode", ""), "ocr": bool(meta.get("ocr")),
            "nom_source": p.name, "chemin_source": str(p), "ingere_le": maintenant}})
    _ecrire(points)
    _noter(db, h, rel, p, ext, meta, len(frags), n_sec, diffusion, date, "ingere", "")
    cr["statut"] = "ingere"
    return cr


def _noter(db, h, rel, p, ext, meta, chunks, secrets, diffusion, date, statut, raison):
    db.execute("insert or replace into docs values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
               (h, rel, p.name, str(p), ext.lstrip("."), meta.get("methode", ""), int(bool(meta.get("ocr"))), meta.get("pages") or 0,
                chunks, secrets, diffusion, date, statut, raison, dt.datetime.now().astimezone().isoformat(timespec="seconds")))
    db.commit()


# ---------------------------------------------------------------- points d'entree (CLI et MCP)
def _garde(fn, *a, **k):
    try:
        return fn(*a, **k)
    except Refus as e:
        return {"statut": "ecarte", "raison": str(e)}
    except subprocess.TimeoutExpired:
        return {"statut": "echec", "raison": "delai depasse (OCR/extraction)"}
    except Exception as e:                               # noqa : jamais de trace avec contenu : type + debut du message
        return {"statut": "echec", "raison": "%s : %s" % (type(e).__name__, str(e)[:200])}


def ingest_fichier(chemin, appliquer=False, diffusion="local", max_chunks=1500, forcer=False, attente=20, fm_diff=False):
    try:
        with session(appliquer, attente) as db:
            cr = _garde(traiter, chemin, appliquer, db, diffusion, max_chunks, forcer, fm_diff)
    except Refus as e:
        cr = {"statut": "occupe", "raison": str(e)}
    cr.setdefault("fichier", os.path.basename(str(chemin)))
    cr["mode"] = "appliquer" if appliquer else "simulation"
    if appliquer:
        journal({"outil": "si-ingestion", "action": "fichier", "fichier": cr.get("fichier"), "statut": cr.get("statut"),
                 "fragments": cr.get("fragments"), "sha12": cr.get("sha12")})
    return cr


def lister_dossier(chemin, recursif=True):
    racine = chemin_autorise(chemin)
    if not racine.is_dir():
        raise Refus("dossier introuvable")
    fichiers, ignores = [], 0
    for dossier, sous, noms in os.walk(racine, followlinks=False):
        sous[:] = sorted(d for d in sous if recursif and not d.startswith(".")
                         and not (DENY.search(dossier + "/" + d + "/") or si_rag.EXTRA_DENY.search(dossier + "/" + d + "/")))
        for n in sorted(noms):
            q = pathlib.Path(dossier) / n
            if q.is_symlink() or not q.is_file():
                continue
            if q.suffix.lower() in EXT_OK and not (DENY.search(str(q)) or si_rag.EXTRA_DENY.search(str(q))):
                fichiers.append(q)
            else:
                ignores += 1
    return fichiers, ignores


def ingest_dossier(chemin, appliquer=False, diffusion="local", max_chunks=1500, max_fichiers=50, forcer=False,
                   attente=20, recursif=True, fm_diff=False):
    rep = {"mode": "appliquer" if appliquer else "simulation", "dossier": str(chemin), "resultats": []}
    try:
        fichiers, ignores = lister_dossier(chemin, recursif)
    except Refus as e:
        return {**rep, "statut": "ecarte", "raison": str(e)}
    rep.update(fichiers_trouves=len(fichiers), ignores_type_ou_interdit=ignores)
    lot, rep["restants"] = fichiers[:max_fichiers], max(0, len(fichiers) - max_fichiers)
    try:
        with session(appliquer, attente) as db:
            for q in lot:
                cr = _garde(traiter, str(q), appliquer, db, diffusion, max_chunks, forcer, fm_diff)
                cr.setdefault("fichier", q.name)
                rep["resultats"].append(cr)
                if cr.get("statut") == "echec" and ("Connect" in cr.get("raison", "") or "Timeout" in cr.get("raison", "")):
                    rep["interrompu"] = "Ollama/Qdrant injoignable : arret (aucun nouvel essai en boucle)"
                    break
    except Refus as e:
        return {**rep, "statut": "occupe", "raison": str(e)}
    cpt = {}
    for r in rep["resultats"]:
        cpt[r["statut"]] = cpt.get(r["statut"], 0) + 1
    rep["bilan"] = cpt
    rep["fragments_total"] = sum(r.get("fragments", 0) for r in rep["resultats"] if r["statut"] in ("ingere", "simule"))
    if appliquer:
        journal({"outil": "si-ingestion", "action": "dossier", "dossier": os.path.basename(str(chemin)), "bilan": cpt,
                 "fragments": rep["fragments_total"]})
    return rep


def statut():
    res = {"collection": COLLECTION, "corpus": CORPUS, "modele_embeddings": EMBED, "racines": [str(r) for r in RACINES],
           "outils": {"tesseract": bool(shutil.which("tesseract")), "ocrmypdf": bool(shutil.which("ocrmypdf")),
                      "pdftotext": bool(shutil.which("pdftotext")), "langues_ocr": LANGUES}}
    try:
        c = qdrant("GET", "/collections/" + COLLECTION)
        res["collection_existe"] = c is not None
        res["points_collection"] = (c or {}).get("points_count", 0)
        if c is not None:
            n = qdrant("POST", "/collections/%s/points/count" % COLLECTION,
                       {"exact": True, "filter": {"must": [{"key": "corpus", "match": {"value": CORPUS}}]}}) or {}
            res["points_corpus"] = n.get("count", 0)
    except Exception as e:                               # noqa
        res["qdrant"] = "injoignable : %s" % type(e).__name__
    if ETAT.exists():
        try:
            with sqlite3.connect("file:%s?mode=ro" % ETAT, uri=True) as db:
                res["documents"] = dict(db.execute("select statut, count(*) from docs group by statut"))
                res["dernier"] = (db.execute("select max(ingere_le) from docs").fetchone() or [None])[0]
        except sqlite3.Error:
            pass
    else:
        res["documents"] = {}
    try:
        if not VERROU.exists():                          # statut en lecture pure : ne cree pas le fichier de verrou
            raise OSError("pas de verrou")
        with open(VERROU, "r") as f:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                res["verrou"] = "libre"
            except BlockingIOError:
                res["verrou"] = "pris (une ingestion tourne)"
    except OSError:
        res["verrou"] = "inconnu"
    return res


def lister(motif="", limite=30):
    if not ETAT.exists():
        return {"documents": [], "total": 0}
    with sqlite3.connect("file:%s?mode=ro" % ETAT, uri=True) as db:
        like = "%" + re.sub(r"[%_]", "", motif) + "%"
        total = db.execute("select count(*) from docs where nom like ?", (like,)).fetchone()[0]
        rows = db.execute("select nom, type, methode, ocr, pages, chunks, secrets, diffusion, date, statut, rel, ingere_le "
                          "from docs where nom like ? order by ingere_le desc limit ?", (like, max(1, min(200, int(limite))))).fetchall()
    cles = ("nom", "type", "methode", "ocr", "pages", "fragments", "secrets", "diffusion", "date", "statut", "rel", "ingere_le")
    return {"total": total, "documents": [dict(zip(cles, r)) for r in rows]}


# ---------------------------------------------------------------- CLI
def main():
    ap = argparse.ArgumentParser(prog="si-ingestion", description="Ingestion documentaire vers le RAG si_rag (Qdrant, bge-m3). "
                                 "Simulation par defaut : n'appelle ni Ollama ni Qdrant en ecriture.")
    ap.add_argument("action", choices=["fichier", "dossier", "statut", "lister"])
    ap.add_argument("chemin", nargs="?", default=None)
    ap.add_argument("--simuler", action="store_true", help="(defaut) extrait/OCR et compte les fragments, n'ecrit rien")
    ap.add_argument("--appliquer", action="store_true")
    ap.add_argument("--diffusion", default="local", choices=DIFFUSIONS_OK, help="defaut local ; cloud-ok = visible de Claude (decision humaine)")
    ap.add_argument("--front-matter", action="store_true", help="un front-matter « diffusion: cloud-ok » (.md/.txt) est pris en compte")
    ap.add_argument("--max-chunks", type=int, default=1500)
    ap.add_argument("--max-fichiers", type=int, default=500)
    ap.add_argument("--forcer", action="store_true", help="reessaie un fichier deja ecarte (secrets)")
    ap.add_argument("--non-recursif", action="store_true")
    ap.add_argument("--motif", default="")
    ap.add_argument("--limite", type=int, default=30)
    a = ap.parse_args()
    appliquer = a.appliquer and not a.simuler
    if a.action == "statut":
        sortie = statut()
    elif a.action == "lister":
        sortie = lister(a.motif, a.limite)
    elif not a.chemin:
        ap.error("chemin requis")
    elif a.action == "fichier":
        sortie = ingest_fichier(a.chemin, appliquer, a.diffusion, a.max_chunks, a.forcer, 60, a.front_matter)
    else:
        sortie = ingest_dossier(a.chemin, appliquer, a.diffusion, a.max_chunks, a.max_fichiers, a.forcer, 60,
                                not a.non_recursif, a.front_matter)
    print(json.dumps(sortie, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
