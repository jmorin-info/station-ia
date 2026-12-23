"""si-convert : conversion de documents bureautiques en Markdown EXPURGÉ, pour l'indexation.

  si-convert <fichier> [--sortie f.md] [--sans-cache]   convertit et affiche (ou écrit) le Markdown expurgé
  si-convert --verifier                                outils de conversion présents (Docling, LibreOffice, pandoc…)
  si-convert --purger JOURS                            supprime les conversions en cache non utilisées depuis JOURS jours
  si-convert --oublier-echecs                          efface les échecs mémorisés (nouvel essai au prochain si-ingest)
  si-convert --retraiter-scannes                       oublie seulement les PDF ignorés faute de texte (OCR ajouté depuis)

Formats : PDF, DOCX/DOC, XLSX/XLSM/XLS, PPTX/PPT, ODT/ODS/ODP, RTF, MSG, EML, VSDX.
Chaîne : Docling (local, modèles téléchargés une fois par l'étape 62) puis replis LibreOffice headless,
pdftotext, pandoc ; PDF scannés : OCR ocrmypdf + tesseract fra/eng en dernier recours (DOCS_OCR=yes, délai
DOCS_OCR_TIMEOUT, au plus DOCS_OCR_MAX_PAGES pages). Les tableurs sont rendus feuille par feuille (tableau Markdown ou bloc CSV, avec limites).

Sécurité : chaque conversion tourne dans un sous-processus (délai maximal) qui EXPURGE le texte (redact.py)
avant de le rendre ; le texte non expurgé n'est jamais écrit sur disque (les fichiers intermédiaires de
LibreOffice sont dans un dossier temporaire privé, supprimé). Le cache 60_INDEX/conversions ne contient que du
Markdown expurgé (il est ré-expurgé à l'indexation, ce qui applique les empreintes « si-secret » ajoutées depuis).
Les zones interdites (secrets, restreint, clés) sont refusées.
"""
import datetime as dt
import email
import email.policy
import html
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import CFG, SI_ROOT, sha256_file  # noqa: E402
from redact import redact  # noqa: E402

VERSION = "1"                                   # à incrémenter si la conversion change (invalide le cache)
CONV_EXT = {".pdf", ".docx", ".doc", ".xlsx", ".xlsm", ".xls", ".pptx", ".ppt", ".odt", ".ods", ".odp",
            ".rtf", ".msg", ".eml", ".vsdx"}
# Zones dont les binaires sont convertis par si-ingest (jamais 10_BRUT, 90_SECRETS, 95_RESTREINT…)
ZONES_CONVERSION = ("20_NORMALISE/", "30_DOCUMENTATION/", "40_CONFIGURATIONS/EXPURGE/", "50_OBSERVABILITE/")
_SECRETS = re.escape(CFG.get("SI_SECRETS", "/srv/si-secrets").rstrip("/"))
INTERDIT = re.compile(r"(90_SECRETS|95_RESTREINT|si-restreint|si-secrets|" + _SECRETS + r"|/\.ssh/|/\.gnupg/|"
                      r"/etc/si-ia/vault|/var/lib/si-vault|\.(key|pem|p12|pfx|kdbx|bin|keytab|ovpn)$)", re.I)


def _int(nom, defaut):
    try:
        return int(CFG.get(nom, "") or defaut)
    except ValueError:
        return defaut


DOC_MAX_BYTES = _int("DOC_MAX_MO", 100) * 1024 * 1024   # au-delà : ignoré (signalé)
DOC_TIMEOUT = _int("DOC_TIMEOUT", 900)                   # secondes par document
DOC_MAX_CARS = _int("DOC_MAX_CARS", 2_000_000)           # Markdown produit tronqué au-delà
XLSX_MAX_LIGNES = _int("XLSX_MAX_LIGNES", 5000)          # par feuille
XLSX_MAX_COLS = _int("XLSX_MAX_COLS", 60)
XLSX_MAX_CARS = _int("XLSX_MAX_CARS", 300_000)           # par feuille
DOCLING = CFG.get("DOCLING", "yes").lower() != "no"
DOCLING_DEVICE = CFG.get("DOCLING_DEVICE", "cpu").lower()   # cpu | auto | cuda (ROCm se présente comme « cuda »)
DOCLING_OCR = CFG.get("DOCLING_OCR", "no").lower() == "yes"
DOCLING_THREADS = _int("DOCLING_THREADS", 8)
DOCS_OCR = CFG.get("DOCS_OCR", "no").lower() == "yes"          # repli ocrmypdf pour les PDF sans texte
DOCS_OCR_LANGUES = re.sub(r"[^a-z+_]", "", CFG.get("DOCS_OCR_LANGUES", "") or "fra+eng") or "fra+eng"
DOCS_OCR_TIMEOUT = _int("DOCS_OCR_TIMEOUT", 600)                # secondes par PDF (toujours < DOC_TIMEOUT)
DOCS_OCR_MAX_PAGES = _int("DOCS_OCR_MAX_PAGES", 300)
DOCS_OCR_JOBS = _int("DOCS_OCR_JOBS", 2)                        # cœurs : l'OCR tourne la nuit, en priorité basse
DOCLING_ARTIFACTS = pathlib.Path(CFG.get("DOCLING_ARTIFACTS", "") or SI_ROOT / "models" / "docling")
CACHE = SI_ROOT / "60_INDEX" / "conversions"


# ----------------------------------------------------------------------------------------------------------
# Outils externes
# ----------------------------------------------------------------------------------------------------------
def _run(cmd, timeout=300):
    r = subprocess.run(cmd, capture_output=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(f"{pathlib.Path(cmd[0]).name} code {r.returncode} : "
                           f"{r.stderr.decode('utf-8', 'replace').strip()[-300:]}")
    return r.stdout.decode("utf-8", "replace")


def soffice(src, fmt, tmp):
    """LibreOffice headless : convertit src vers fmt (docx, xlsx, pptx, pdf…) dans tmp ; renvoie le chemin."""
    exe = shutil.which("soffice") or shutil.which("libreoffice")
    if not exe:
        raise RuntimeError("LibreOffice absent (étape 62)")
    profil = pathlib.Path(tmp) / "profil-lo"                 # profil jetable : pas de conflit avec une session ouverte
    sortie = pathlib.Path(tmp) / f"lo-{fmt}"
    sortie.mkdir(exist_ok=True)
    _run([exe, "--headless", "--norestore", "--nologo", f"-env:UserInstallation=file://{profil}",
          "--convert-to", fmt, "--outdir", str(sortie), str(src)], timeout=DOC_TIMEOUT)
    res = sorted(sortie.glob(f"*.{fmt.split(':')[0]}"))
    if not res:
        raise RuntimeError(f"LibreOffice n'a rien produit ({fmt})")
    return res[0]


def pdftotext(src):
    if not shutil.which("pdftotext"):
        raise RuntimeError("pdftotext absent (poppler-utils, étape 62)")
    return _run(["pdftotext", "-layout", "-enc", "UTF-8", str(src), "-"], timeout=DOC_TIMEOUT)


def ocr_actif():
    return DOCS_OCR and bool(shutil.which("ocrmypdf"))


def ocrmypdf(src, tmp):
    """PDF scanné → texte par ocrmypdf (tesseract) ; PDF de sortie jetable (dossier privé), seul le texte est gardé."""
    if not ocr_actif():
        raise RuntimeError("OCR désactivé (DOCS_OCR=no) ou ocrmypdf absent (étape 64)")
    try:
        info = subprocess.run(["pdfinfo", str(src)], capture_output=True, timeout=30).stdout
        pages = int(re.search(rb"(?m)^Pages:\s+(\d+)", info).group(1))
    except (OSError, AttributeError, ValueError, subprocess.TimeoutExpired):
        pages = 0
    if pages > DOCS_OCR_MAX_PAGES:
        raise RuntimeError(f"{pages} pages > DOCS_OCR_MAX_PAGES ({DOCS_OCR_MAX_PAGES})")
    sortie, texte = pathlib.Path(tmp) / "ocr.pdf", pathlib.Path(tmp) / "ocr.txt"
    delai = max(30, min(DOCS_OCR_TIMEOUT, DOC_TIMEOUT - 30))
    r = subprocess.run(["nice", "-n", "15", "ocrmypdf", "-l", DOCS_OCR_LANGUES, "--jobs", str(DOCS_OCR_JOBS),
                        "--skip-text", "--rotate-pages", "--deskew", "--output-type", "pdf", "--sidecar", str(texte),
                        "--quiet", str(src), str(sortie)], capture_output=True, timeout=delai,
                       env={**os.environ, "OMP_THREAD_LIMIT": "1"})
    if r.returncode not in (0, 6):
        raise RuntimeError(f"ocrmypdf code {r.returncode} : {r.stderr.decode('utf-8', 'replace').strip()[-200:]}")
    return texte.read_text(encoding="utf-8", errors="replace") if texte.exists() else ""


def pandoc(src, fmt):
    if not shutil.which("pandoc"):
        raise RuntimeError("pandoc absent (étape 62)")
    return _run(["pandoc", "-f", fmt, "-t", "gfm", "--wrap=none", str(src)], timeout=DOC_TIMEOUT)


def docling(src):
    """Docling (en mémoire). PDF : mise en page + tableaux ; OCR seulement si DOCLING_OCR=yes."""
    if not DOCLING:
        raise RuntimeError("Docling désactivé (DOCLING=no)")
    from docling.datamodel.base_models import InputFormat
    from docling.datamodel.pipeline_options import PdfPipelineOptions
    from docling.document_converter import DocumentConverter, PdfFormatOption
    try:
        from docling.datamodel.accelerator_options import AcceleratorDevice, AcceleratorOptions
    except ImportError:                                       # versions plus anciennes de Docling
        from docling.datamodel.pipeline_options import AcceleratorDevice, AcceleratorOptions
    opts = PdfPipelineOptions()
    opts.do_ocr = DOCLING_OCR
    if DOCLING_OCR and shutil.which("tesseract"):              # tesseract (fra/eng) plutôt qu'EasyOCR : aucun modèle à télécharger
        try:
            from docling.datamodel.pipeline_options import TesseractCliOcrOptions
            opts.ocr_options = TesseractCliOcrOptions(lang=DOCS_OCR_LANGUES.split("+"))
        except ImportError:
            pass
    opts.do_table_structure = True
    dev = {"auto": AcceleratorDevice.AUTO, "cuda": AcceleratorDevice.CUDA}.get(DOCLING_DEVICE, AcceleratorDevice.CPU)
    opts.accelerator_options = AcceleratorOptions(num_threads=DOCLING_THREADS, device=dev)
    if DOCLING_ARTIFACTS.is_dir() and any(DOCLING_ARTIFACTS.iterdir()):
        opts.artifacts_path = str(DOCLING_ARTIFACTS)          # modèles pré-téléchargés : aucun accès réseau
    conv = DocumentConverter(format_options={InputFormat.PDF: PdfFormatOption(pipeline_options=opts)})
    md = conv.convert(str(src), max_file_size=DOC_MAX_BYTES).document.export_to_markdown()
    return re.sub(r"<!-- image -->\n*", "", md)


# ----------------------------------------------------------------------------------------------------------
# Convertisseurs internes (tableurs, messagerie, Visio)
# ----------------------------------------------------------------------------------------------------------
def _cellule(v):
    if v is None:
        return ""
    if isinstance(v, (dt.datetime, dt.date)):
        return v.isoformat()
    return re.sub(r"\s+", " ", str(v)).strip()


def _ouvrir_classeur_compatible(src):
    """Tolère le seul attribut de mise en page superflu émis par Purple Knight.

    L'archive source reste intacte ; les cellules et toutes les autres entrées
    sont conservées dans une copie en mémoire, jamais exécutées.
    """
    import io
    import openpyxl
    # Le lecteur read_only parse les propriétés au premier iter_rows, pas au
    # load_workbook. Inspecter seulement l'en-tête XML jusqu'aux cellules.
    needs_compatibility = False
    with zipfile.ZipFile(src) as archive:
        for name in archive.namelist():
            if not name.startswith('xl/worksheets/') or not name.endswith('.xml'):
                continue
            with archive.open(name) as stream:
                for _, element in ET.iterparse(stream, events=('start',)):
                    if element.tag == '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}sheetFormatPr':
                        needs_compatibility |= 'defaultColWidthPt' in element.attrib
                    if element.tag == '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}sheetData':
                        break
    if not needs_compatibility:
        return openpyxl.load_workbook(str(src), read_only=True, data_only=True), 0
    buffer = io.BytesIO()
    retired = 0
    with zipfile.ZipFile(src) as original, zipfile.ZipFile(buffer, 'w') as compatible:
        if sum(entry.file_size for entry in original.infolist()) > 200 * 1024 * 1024:
            raise ValueError('Archive XLSX décompressée supérieure à 200 Mio.')
        for entry in original.infolist():
            data = original.read(entry.filename)
            if entry.filename.startswith('xl/worksheets/') and entry.filename.endswith('.xml'):
                tree = ET.fromstring(data)
                changed = False
                for element in tree.iter('{http://schemas.openxmlformats.org/spreadsheetml/2006/main}sheetFormatPr'):
                    if 'defaultColWidthPt' in element.attrib:
                        del element.attrib['defaultColWidthPt']
                        retired += 1
                        changed = True
                if changed:
                    data = ET.tostring(tree, encoding='utf-8', xml_declaration=True)
            compatible.writestr(entry, data)
    buffer.seek(0)
    return openpyxl.load_workbook(buffer, read_only=True, data_only=True), retired


def classeur(src):
    """XLSX/XLSM : une section par feuille ; tableau Markdown (≤ 12 colonnes) sinon bloc CSV ; limites de taille."""
    import csv
    import io

    wb, adaptations = _ouvrir_classeur_compatible(src)   # valeurs calculées, pas de macro
    out = ([f'> Compatibilité XLSX : {adaptations} attribut(s) de mise en page non standard ignoré(s) en mémoire ; source et cellules inchangées.\n']
           if adaptations else [])
    try:
        for ws in wb.worksheets:
            lignes, tronque = [], ""
            for i, row in enumerate(ws.iter_rows(values_only=True)):
                if i >= XLSX_MAX_LIGNES:
                    tronque = f"lignes limitées à {XLSX_MAX_LIGNES}"
                    break
                cells = [_cellule(v) for v in row[:XLSX_MAX_COLS]]
                if len(row) > XLSX_MAX_COLS:
                    tronque = tronque or f"colonnes limitées à {XLSX_MAX_COLS}"
                lignes.append(cells)
            while lignes and not any(lignes[-1]):                 # lignes vides en fin de feuille
                lignes.pop()
            lignes = [l for l in lignes if any(l)]
            if not lignes:
                continue
            n = max(len(l) for l in lignes)
            while n and not any(len(l) >= n and l[n - 1] for l in lignes):   # colonnes vides à droite
                n -= 1
            lignes = [(l + [""] * n)[:n] for l in lignes]
            etat = getattr(ws, "sheet_state", "visible")
            titre = f"## Feuille « {ws.title} »" + (" (masquée)" if etat != "visible" else "")
            if n <= 12:
                esc = [[c.replace("|", "\\|") for c in l] for l in lignes]
                corps = "| " + " | ".join(esc[0]) + " |\n| " + " | ".join(["---"] * n) + " |\n"
                corps += "".join("| " + " | ".join(l) + " |\n" for l in esc[1:])
            else:
                buf = io.StringIO()
                csv.writer(buf, delimiter=";", lineterminator="\n").writerows(lignes)
                corps = "```csv\n" + buf.getvalue() + "```\n"
            if len(corps) > XLSX_MAX_CARS:
                corps = corps[:XLSX_MAX_CARS].rsplit("\n", 1)[0] + "\n"
                corps += "```\n" if n > 12 else ""
                tronque = tronque or f"feuille limitée à {XLSX_MAX_CARS} caractères"
            out.append(titre + "\n\n" + corps + (f"\n> Tronqué : {tronque}.\n" if tronque else ""))
    finally:
        wb.close()
    return "\n".join(out)


def _sans_html(t):
    t = re.sub(r"(?is)<(script|style).*?</\1>", " ", t)
    t = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>", "\n", t)
    return re.sub(r"[ \t]+", " ", html.unescape(re.sub(r"<[^>]+>", " ", t)))


def courriel_eml(src):
    msg = email.message_from_bytes(pathlib.Path(src).read_bytes(), policy=email.policy.default)
    tete = [f"- **{k}** : {msg.get(c, '')}" for k, c in (("De", "From"), ("À", "To"), ("Cc", "Cc"),
                                                          ("Date", "Date"), ("Objet", "Subject")) if msg.get(c)]
    corps = msg.get_body(preferencelist=("plain", "html"))
    texte = ""
    if corps is not None:
        texte = corps.get_content()
        if corps.get_content_type() == "text/html":
            texte = _sans_html(texte)
    pj = [a.get_filename() or "(sans nom)" for a in msg.iter_attachments()]
    return (f"# {msg.get('Subject', 'Courriel')}\n\n" + "\n".join(tete) + "\n\n" + texte.strip() + "\n" +
            (("\n## Pièces jointes (non converties)\n" + "\n".join(f"- {p}" for p in pj) + "\n") if pj else ""))


def courriel_msg(src):
    import extract_msg                                          # GPL-3.0, usage interne (voir docs/documents.md)
    m = extract_msg.openMsg(str(src))
    try:
        tete = [f"- **{k}** : {v}" for k, v in (("De", m.sender), ("À", m.to), ("Cc", m.cc), ("Date", m.date),
                                                 ("Objet", m.subject)) if v]
        texte = m.body or ""
        if not texte.strip() and getattr(m, "htmlBody", None):
            hb = m.htmlBody
            texte = _sans_html(hb.decode("utf-8", "replace") if isinstance(hb, bytes) else hb)
        pj = [getattr(a, "longFilename", None) or getattr(a, "shortFilename", None) or "(sans nom)"
              for a in m.attachments]
        return (f"# {m.subject or 'Courriel'}\n\n" + "\n".join(tete) + "\n\n" + texte.strip() + "\n" +
                (("\n## Pièces jointes (non converties)\n" + "\n".join(f"- {p}" for p in pj) + "\n") if pj else ""))
    finally:
        m.close()


def visio(src):
    """VSDX : textes des formes, page par page (les liens et la géométrie ne sont pas rendus)."""
    ns = "{http://schemas.microsoft.com/office/visio/2012/main}"
    out = []
    with zipfile.ZipFile(src) as z:
        noms = {}
        if "visio/pages/pages.xml" in z.namelist():
            for i, pg in enumerate(ET.fromstring(z.read("visio/pages/pages.xml")).iter(f"{ns}Page"), 1):
                noms[i] = pg.get("NameU") or pg.get("Name") or f"Page {i}"
        pages = sorted((n for n in z.namelist() if re.fullmatch(r"visio/pages/page\d+\.xml", n)),
                       key=lambda n: int(re.search(r"(\d+)", n.rsplit("/", 1)[1]).group(1)))
        for n in pages:
            if z.getinfo(n).file_size > 50 * 1024 * 1024:
                continue
            num = int(re.search(r"(\d+)\.xml$", n).group(1))
            textes = []
            for t in ET.fromstring(z.read(n)).iter(f"{ns}Text"):
                s = re.sub(r"\s+", " ", "".join(t.itertext())).strip()
                if s and s not in textes:
                    textes.append(s)
            if textes:
                out.append(f"## {noms.get(num, f'Page {num}')}\n\n" + "\n".join(f"- {s}" for s in textes) + "\n")
    if out:
        out.insert(0, "> Schéma Visio : seuls les textes des formes sont extraits (pas les liaisons).\n")
    return "\n".join(out)


# ----------------------------------------------------------------------------------------------------------
# Chaînes de conversion par format (essayées dans l'ordre ; la première qui produit du texte gagne)
# ----------------------------------------------------------------------------------------------------------
def _via(fmt, suite):
    """Passe par LibreOffice (fmt) puis applique « suite » au fichier produit."""
    def f(src, tmp):
        return suite(soffice(src, fmt, tmp), tmp)
    f.__name__ = f"libreoffice>{fmt}>{suite.__name__}"
    return f


def _docling(src, tmp):
    return docling(src)


def _pdftotext(src, tmp):
    return pdftotext(src)


def _ocrmypdf(src, tmp):
    return ocrmypdf(src, tmp)


def _pandoc_docx(src, tmp):
    return pandoc(src, "docx")


def _pandoc_odt(src, tmp):
    return pandoc(src, "odt")


def _classeur(src, tmp):
    return classeur(src)


def _eml(src, tmp):
    return courriel_eml(src)


def _msg(src, tmp):
    return courriel_msg(src)


def _visio(src, tmp):
    return visio(src)


_docling.__name__, _pdftotext.__name__, _classeur.__name__ = "docling", "pdftotext", "openpyxl"
_pandoc_docx.__name__, _pandoc_odt.__name__, _ocrmypdf.__name__ = "pandoc", "pandoc", "ocrmypdf"
_eml.__name__, _msg.__name__, _visio.__name__ = "email", "extract-msg", "vsdx-xml"

CHAINES = {
    ".pdf": [_docling, _pdftotext, _ocrmypdf],          # ocrmypdf : seulement si les deux premiers rendent un texte vide
    ".docx": [_docling, _pandoc_docx],
    ".doc": [_via("docx", _docling), _via("docx", _pandoc_docx)],
    ".odt": [_via("docx", _docling), _pandoc_odt],
    ".rtf": [_via("docx", _docling), _via("docx", _pandoc_docx)],
    ".pptx": [_docling, _via("pdf", _pdftotext)],
    ".ppt": [_via("pptx", _docling), _via("pdf", _pdftotext)],
    ".odp": [_via("pptx", _docling), _via("pdf", _pdftotext)],
    ".xlsx": [_classeur, _docling],
    ".xlsm": [_classeur],
    ".xls": [_via("xlsx", _classeur)],
    ".ods": [_via("xlsx", _classeur)],
    ".eml": [_eml],
    ".msg": [_msg],
    ".vsdx": [_visio, _via("pdf", _pdftotext)],
}


def _travail(src):
    """Exécuté dans le sous-processus : conversion + EXPURGATION ; renvoie un dict (texte déjà expurgé)."""
    ext, avert = src.suffix.lower(), []
    ocr_tente = False
    with tempfile.TemporaryDirectory(prefix="si-convert-") as tmp:
        os.chmod(tmp, 0o700)
        for f in CHAINES.get(ext, []):
            if f is _ocrmypdf:
                if not ocr_actif():
                    continue
                ocr_tente = True
            try:
                md = f(src, tmp) or ""
            except Exception as e:                                   # noqa: BLE001 – on passe au repli suivant
                avert.append(f"{f.__name__} : {type(e).__name__} {str(e)[:200]}")
                continue
            if len(md.strip()) < 20:
                avert.append(f"{f.__name__} : texte vide")
                continue
            if len(md) > DOC_MAX_CARS:
                md = md[:DOC_MAX_CARS] + f"\n\n> Tronqué à {DOC_MAX_CARS} caractères.\n"
                avert.append("tronqué")
            md, n = redact(md)
            avert = [redact(a)[0] for a in avert]
            return {"texte": md, "secrets": n, "convertisseur": f.__name__, "avertissements": avert,
                    "ocr_tente": ocr_tente}
    if ext == ".pdf":
        avert.append("PDF sans texte (scanné ?) : OCR " + ("tenté sans résultat" if ocr_tente else
                     "non disponible – DOCS_OCR=yes + étape 64 (docs/production.md §3)"))
    return {"texte": "", "secrets": 0, "convertisseur": "", "avertissements": [redact(a)[0] for a in avert],
            "ocr_tente": ocr_tente}


def _worker(src):
    """Mode sous-processus : tout ce que les bibliothèques écrivent sur la sortie standard part vers stderr ;
    seul le JSON final (expurgé) est écrit sur le descripteur d'origine."""
    fd = os.dup(1)
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    try:
        res = _travail(pathlib.Path(src))
    except Exception as e:                                           # noqa: BLE001
        res = {"texte": "", "secrets": 0, "convertisseur": "", "avertissements": [f"erreur : {type(e).__name__}"]}
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write(json.dumps(res, ensure_ascii=False))


# ----------------------------------------------------------------------------------------------------------
# API utilisée par si_ingest et si_import
# ----------------------------------------------------------------------------------------------------------
def autorise(p):
    return not INTERDIT.search(str(pathlib.Path(p).resolve()))


def _cle(sha):
    return f"{sha}-v{VERSION}{'-ocr' if DOCLING_OCR else ''}"


def convertir(p, sha=None, cache=True):
    """Renvoie {texte (expurgé), secrets, convertisseur, avertissements, cache, sha} ; texte vide en cas d'échec."""
    p = pathlib.Path(p)
    if p.suffix.lower() not in CONV_EXT:
        raise ValueError(f"format non pris en charge : {p.suffix}")
    if not autorise(p):
        raise PermissionError(f"zone interdite à la conversion : {p}")
    if p.stat().st_size > DOC_MAX_BYTES:
        return {"texte": "", "secrets": 0, "convertisseur": "", "cache": False, "sha": sha or "",
                "avertissements": [f"fichier > {DOC_MAX_BYTES // 1048576} Mo (DOC_MAX_MO)"]}
    sha = sha or sha256_file(p)
    d = CACHE / sha[:2]
    md, meta, echec = d / f"{_cle(sha)}.md", d / f"{_cle(sha)}.json", d / f"{_cle(sha)}.echec.json"
    if cache and md.exists() and meta.exists():
        os.utime(md)                                                 # date d'usage (pour --purger)
        info = json.loads(meta.read_text(encoding="utf-8"))
        return {**info, "texte": md.read_text(encoding="utf-8"), "cache": True, "sha": sha}
    if cache and echec.exists():
        info = json.loads(echec.read_text(encoding="utf-8"))
        # PDF ignoré faute de texte avant l'activation de l'OCR : nouvel essai (une fois) avec ocrmypdf
        if not (p.suffix.lower() == ".pdf" and ocr_actif() and not info.get("ocr_tente")):
            return {**info, "texte": "", "cache": True, "sha": sha}
    env = dict(os.environ)
    if DOCLING_ARTIFACTS.is_dir() and any(DOCLING_ARTIFACTS.iterdir()):
        env.update(HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1")   # la nuit : jamais de téléchargement
    env.setdefault("OMP_NUM_THREADS", str(DOCLING_THREADS))
    try:
        r = subprocess.run([sys.executable, str(pathlib.Path(__file__).resolve()), "--travail", str(p)],
                           capture_output=True, timeout=DOC_TIMEOUT + 60, env=env)
        try:
            res = json.loads(r.stdout.decode("utf-8", "replace")) if r.stdout else {}
        except ValueError:
            res = {}
        if not res:
            res = {"texte": "", "secrets": 0, "convertisseur": "",
                   "avertissements": [f"sous-processus code {r.returncode}"]}
    except subprocess.TimeoutExpired:
        res = {"texte": "", "secrets": 0, "convertisseur": "", "avertissements": [f"délai dépassé ({DOC_TIMEOUT} s)"]}
    d.mkdir(parents=True, exist_ok=True)
    infos = {k: res.get(k) for k in ("secrets", "convertisseur", "avertissements", "ocr_tente")}
    infos.update(nom=p.name, converti=dt.datetime.now().isoformat(timespec="seconds"), version=VERSION)
    if res.get("texte"):
        md.write_text(res["texte"], encoding="utf-8")
        meta.write_text(json.dumps(infos, ensure_ascii=False, indent=1), encoding="utf-8")
        echec.unlink(missing_ok=True)
    elif "délai" not in " ".join(res.get("avertissements") or []):   # un délai dépassé sera retenté
        echec.write_text(json.dumps(infos, ensure_ascii=False, indent=1), encoding="utf-8")
    return {**infos, "texte": res.get("texte", ""), "cache": False, "sha": sha}


def verifier():
    lignes = []
    for nom in ("soffice", "pdftotext", "pandoc", "ocrmypdf", "tesseract"):
        lignes.append(f"{nom:<12} {'OK ' + shutil.which(nom) if shutil.which(nom) else 'ABSENT'}")
    for mod in ("docling", "openpyxl", "extract_msg", "torch"):
        try:
            m = __import__(mod)
            lignes.append(f"{mod:<12} OK {getattr(m, '__version__', '')}")
        except Exception as e:                                       # noqa: BLE001
            lignes.append(f"{mod:<12} ABSENT ({type(e).__name__})")
    try:
        import torch
        lignes.append(f"{'gpu torch':<12} {'oui' if torch.cuda.is_available() else 'non'} (DOCLING_DEVICE={DOCLING_DEVICE})")
    except Exception:                                                # noqa: BLE001
        pass
    lignes.append(f"{'ocr':<12} {'actif' if ocr_actif() else 'inactif'} (DOCS_OCR={'yes' if DOCS_OCR else 'no'}, "
                  f"langues {DOCS_OCR_LANGUES}, {DOCS_OCR_TIMEOUT} s, {DOCS_OCR_MAX_PAGES} pages ; "
                  f"DOCLING_OCR={'yes' if DOCLING_OCR else 'no'})")
    ok = DOCLING_ARTIFACTS.is_dir() and any(DOCLING_ARTIFACTS.iterdir())
    lignes.append(f"{'modèles':<12} {'OK ' if ok else 'ABSENTS '}{DOCLING_ARTIFACTS}")
    lignes.append(f"{'cache':<12} {CACHE} ({sum(1 for _ in CACHE.rglob('*.md')) if CACHE.exists() else 0} conversions)")
    return "\n".join(lignes)


def main():
    a = sys.argv[1:]
    if len(a) == 2 and a[0] == "--travail":
        _worker(a[1])
        return
    if not a or a[0] in ("-h", "--help"):
        sys.exit(__doc__)
    if a[0] == "--verifier":
        print(verifier())
        return
    if a[0] == "--purger" and len(a) == 2:
        limite, n = time.time() - int(a[1]) * 86400, 0
        for f in CACHE.rglob("*.md") if CACHE.exists() else []:
            if f.stat().st_mtime < limite:
                f.unlink()
                f.with_suffix(".json").unlink(missing_ok=True)
                n += 1
        print(f"{n} conversion(s) supprimée(s) du cache")
        return
    if a[0] == "--oublier-echecs":
        n = 0
        for f in CACHE.rglob("*.echec.json") if CACHE.exists() else []:
            f.unlink()
            n += 1
        print(f"{n} échec(s) oublié(s)")
        return
    if a[0] == "--retraiter-scannes":
        n = 0
        for f in CACHE.rglob("*.echec.json") if CACHE.exists() else []:
            try:
                info = json.loads(f.read_text(encoding="utf-8"))
            except ValueError:
                continue
            if "sans texte" in " ".join(info.get("avertissements") or []) or str(info.get("nom", "")).lower().endswith(".pdf"):
                f.unlink()
                n += 1
                print(f"  {info.get('nom', f.name)}")
        print(f"{n} PDF à retraiter au prochain si-ingest" + ("" if ocr_actif() else
              " (ATTENTION : OCR inactif – DOCS_OCR=yes et étape 64)"))
        return
    src = pathlib.Path(a[0])
    try:
        r = convertir(src, cache="--sans-cache" not in a)
    except (ValueError, PermissionError) as e:                       # format non pris en charge, clé, zone interdite
        sys.exit(f"Refusé : {e}")
    for av in r.get("avertissements") or []:
        print(f"[!!] {av}", file=sys.stderr)
    if not r["texte"]:
        sys.exit(f"Échec de conversion : {src}")
    print(f"[OK] {src.name} : {r['convertisseur']}{' (cache)' if r['cache'] else ''}, "
          f"{r['secrets']} secret(s) expurgé(s)", file=sys.stderr)
    if "--sortie" in a and a.index("--sortie") + 1 < len(a):
        pathlib.Path(a[a.index("--sortie") + 1]).write_text(r["texte"], encoding="utf-8")
    else:
        print(r["texte"])


if __name__ == "__main__":
    main()
