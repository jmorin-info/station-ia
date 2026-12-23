"""si-docs : production de documents (DOCX, XLSX, CSV, PPTX, PDF, Markdown), conversion et OCR (étape 64).

  si-docs verifier                 outils présents (python-docx, openpyxl, python-pptx, LibreOffice, ocrmypdf…)
  si-docs selftest [--dossier D]   crée chaque type de fichier dans un dossier temporaire et le relit
  si-docs purger [JOURS]           supprime les fichiers produits plus anciens que JOURS (PRODUCTION_RETENTION_JOURS)
  si-docs lister [JOURS]           derniers fichiers produits

Bibliothèque utilisée par le serveur MCP « si-docs » (si_mcp_docs.py, publié par mcpo pour Open WebUI et déclaré dans
Claude Code) ; docs/production.md.

Garde-fous :
- écriture UNIQUEMENT sous PRODUCTION_DIR (défaut $SI_ROOT/99_ADMIN/production, non indexé) : <date>/ pour le client
  local (Open WebUI), claude/<date>/ pour le client claude ; noms assainis (ASCII, 80 caractères), jamais d'écrasement
  (suffixe -2, -3…), écriture atomique, liens symboliques refusés ;
- tailles maximales (contenu reçu PRODUCTION_MAX_CARS, fichier produit PRODUCTION_MAX_MO, lignes, feuilles, diapositives) ;
- texte EXPURGÉ (redact.py) avant écriture : aucun secret reconnu ne sort dans un document produit ;
- formules Excel limitées à une liste blanche de fonctions (pas de WEBSERVICE, HYPERLINK, DDE, appels externes) ;
  CSV protégé contre l'injection de formules ; HTML nettoyé (scripts, ressources distantes) avant conversion PDF ;
- conversions LibreOffice / ocrmypdf en sous-processus, priorité basse, délai maximal, profil LibreOffice jetable.
"""
import base64
import csv
import datetime as dt
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unicodedata
import xml.etree.ElementTree as ET

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import CFG, SI_ROOT  # noqa: E402
from redact import redact  # noqa: E402


def _int(nom, defaut):
    try:
        return int(os.environ.get(nom) or CFG.get(nom, "") or defaut)
    except ValueError:
        return defaut


PROD_DIR = pathlib.Path(os.environ.get("SI_DOCS_DIR") or CFG.get("PRODUCTION_DIR", "")
                        or SI_ROOT / "99_ADMIN" / "production")
MAX_CARS = _int("PRODUCTION_MAX_CARS", 1_000_000)          # contenu reçu (Markdown, JSON…)
MAX_OCTETS = _int("PRODUCTION_MAX_MO", 20) * 1024 * 1024    # fichier produit, fichier lu (conversion, OCR, contenu)
MAX_LIGNES = _int("PRODUCTION_MAX_LIGNES", 100_000)         # XLSX / CSV, toutes feuilles
MAX_COLS = 200
MAX_FEUILLES = 50
MAX_DIAPOS = _int("PRODUCTION_MAX_DIAPOS", 150)
DELAI = _int("PRODUCTION_DELAI", 300)                       # LibreOffice, secondes
OCR_DELAI = _int("PRODUCTION_OCR_DELAI", 900)
OCR_MAX_PAGES = _int("PRODUCTION_OCR_MAX_PAGES", 200)
OCR_JOBS = _int("PRODUCTION_OCR_JOBS", 2)
OCR_LANGUES = CFG.get("PRODUCTION_OCR_LANGUES", "") or "fra+eng"
RETENTION = _int("PRODUCTION_RETENTION_JOURS", 90)
ORGANISATION = CFG.get("PRODUCTION_ORGANISATION", "") or "Exemple Corp"
POLICE = os.environ.get("SI_DOCS_POLICE", "Aptos")                 # police principale EXEMPLE (01/11/2026)
POLICE_TITRES = os.environ.get("SI_DOCS_POLICE_TITRES", "Aptos Display")
CLASSIF_DEFAUT = CFG.get("PRODUCTION_CLASSIFICATION", "") or "Diffusion interne"
EXTENSIONS = {"docx", "xlsx", "csv", "pptx", "pdf", "md", "odt", "ods", "odp", "html", "txt", "drawio"}
IMAGES = {".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".webp"}
MIME = {
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "pdf": "application/pdf", "csv": "text/csv", "md": "text/markdown", "txt": "text/plain", "html": "text/html",
    "odt": "application/vnd.oasis.opendocument.text", "ods": "application/vnd.oasis.opendocument.spreadsheet",
    "odp": "application/vnd.oasis.opendocument.presentation",
    "drawio": "application/vnd.jgraph.mxfile",
    "svg": "image/svg+xml", "png": "image/png",
}


class Refus(ValueError):
    """Demande refusée par un garde-fou (message destiné au modèle et à l'utilisateur)."""


# ----------------------------------------------------------------------------------------------------------
# Chemins et noms
# ----------------------------------------------------------------------------------------------------------
def nom_sain(nom, ext, defaut="document"):
    """Nom de fichier ASCII sûr (lettres, chiffres, . _ -), 80 caractères au plus, extension imposée."""
    base = pathlib.PurePosixPath(str(nom or "").replace("\\", "/")).name
    if base.lower().endswith("." + ext):
        base = base[: -len(ext) - 1]
    base = unicodedata.normalize("NFKD", base).encode("ascii", "ignore").decode()
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", base).strip(".-_")
    base = re.sub(r"-{2,}", "-", base)[:80].strip(".-_") or defaut
    return f"{base}.{ext}"


def racine_client(client):
    return PROD_DIR / "claude" if client == "claude" else PROD_DIR


def _dossier_du_jour(client):
    racine = PROD_DIR.resolve()
    d = racine_client(client) / dt.date.today().isoformat()
    for p in (racine_client(client), d):
        if p.is_symlink():
            raise Refus(f"lien symbolique refusé : {p}")
    # The service forbids explicitly setting SUID/SGID bits. The production
    # parent already supplies its group and inherited directory SGID/ACL.
    d.mkdir(parents=True, exist_ok=True, mode=0o770)
    if not d.resolve().is_relative_to(racine):
        raise Refus("dossier de production hors de PRODUCTION_DIR")
    return d


def deposer(tmp, nom, client):
    """Range le fichier temporaire tmp sous <racine client>/<date>/nom (sans écraser) ; renvoie le Path final."""
    tmp = pathlib.Path(tmp)
    taille = tmp.stat().st_size
    if taille > MAX_OCTETS:
        tmp.unlink(missing_ok=True)
        raise Refus(f"fichier produit trop volumineux ({taille // 1048576} Mo > PRODUCTION_MAX_MO)")
    d = _dossier_du_jour(client)
    racine, ext = nom.rsplit(".", 1)
    for i in range(1, 1000):
        cible = d / (nom if i == 1 else f"{racine}-{i}.{ext}")
        try:
            os.link(tmp, cible)                  # atomique, échoue si le nom existe déjà : jamais d'écrasement
        except FileExistsError:
            continue
        except OSError:                          # système de fichiers sans liens durs : réservation exclusive
            try:
                fd = os.open(cible, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o660)
            except FileExistsError:
                continue
            os.close(fd)
            shutil.copyfile(tmp, cible)
        tmp.unlink(missing_ok=True)
        os.chmod(cible, 0o660)
        return cible
    raise Refus("trop de fichiers du même nom aujourd'hui")


def _tmp(ext, client):
    d = _dossier_du_jour(client)
    fd, p = tempfile.mkstemp(prefix=".tmp-", suffix="." + ext, dir=d)
    os.close(fd)
    return pathlib.Path(p)


def reference(p):
    return str(pathlib.Path(p).resolve().relative_to(PROD_DIR.resolve()))


def resultat(p, extra=None):
    p = pathlib.Path(p)
    ext = p.suffix.lstrip(".").lower()
    r = {"ok": True, "reference": reference(p), "chemin": str(p), "nom": p.name, "taille": p.stat().st_size,
         "type": MIME.get(ext, "application/octet-stream"),
         "message": f"Fichier {p.name} créé ({p.stat().st_size // 1024 + 1} Ko), rangé dans {p.parent}."}
    r.update(extra or {})
    return r


def fichier_produit(ref, client="local"):
    """Path d'un fichier produit (référence relative à PRODUCTION_DIR) ; refuse tout ce qui sort du dossier."""
    racine = racine_client(client).resolve()
    p = (PROD_DIR / str(ref).lstrip("/")).resolve() if not os.path.isabs(str(ref)) else pathlib.Path(ref).resolve()
    if not p.is_relative_to(racine) or not p.is_file() or p.name.startswith(".tmp-"):
        raise Refus(f"fichier introuvable dans le dossier de production : {ref}")
    if p.stat().st_size > MAX_OCTETS:
        raise Refus("fichier trop volumineux (PRODUCTION_MAX_MO)")
    return p


def contenu_base64(ref, client="local"):
    p = fichier_produit(ref, client)
    ext = p.suffix.lstrip(".").lower()
    return {"ok": True, "reference": reference(p), "nom": p.name, "taille": p.stat().st_size,
            "type": MIME.get(ext, "application/octet-stream"), "base64": base64.b64encode(p.read_bytes()).decode()}


def _texte(s, nom="contenu"):
    s = "" if s is None else str(s)
    if len(s) > MAX_CARS:
        raise Refus(f"{nom} trop long ({len(s)} caractères > PRODUCTION_MAX_CARS={MAX_CARS})")
    return redact(s.replace("\r\n", "\n"))[0]


def json_tolerant(brut, nom="json"):
    """json.loads tolérant aux défauts typiques des petits modèles (crochets/accolades fermants manquants,
    virgule finale, bloc ```json) ; lève Refus si le texte reste illisible."""
    if not isinstance(brut, str):
        return brut
    s = brut.strip()
    if s.startswith("```"):
        s = re.sub(r"^```[a-zA-Z]*\s*|\s*```$", "", s)
    try:
        return json.loads(s)
    except ValueError as e:
        erreur = e
    pile, chaine, echap = [], False, False
    for c in s:
        if chaine:
            if echap:
                echap = False
            elif c == "\\":
                echap = True
            elif c == '"':
                chaine = False
            continue
        if c == '"':
            chaine = True
        elif c in "[{":
            pile.append("]" if c == "[" else "}")
        elif c in "]}" and pile and pile[-1] == c:
            pile.pop()
    repare = re.sub(r",\s*([\]}])", r"\1", s.rstrip().rstrip(",") + ('"' if chaine else "") + "".join(reversed(pile)))
    try:
        return json.loads(repare)
    except ValueError:
        raise Refus(f"{nom} : JSON invalide ({erreur})") from erreur

# ----------------------------------------------------------------------------------------------------------
# Markdown simplifié → blocs (commun à DOCX, PPTX, PDF, XLSX)
# ----------------------------------------------------------------------------------------------------------
_LISTE = re.compile(r"^(\s*)([-*+•]|\d+[.)])\s+(.*)$")
_TITRE = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_SEP_TABLE = re.compile(r"^\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$")


def _cellules(ligne):
    ligne = ligne.strip()
    if ligne.startswith("|"):
        ligne = ligne[1:]
    if ligne.endswith("|") and not ligne.endswith("\\|"):
        ligne = ligne[:-1]
    return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", ligne)]


def blocs_markdown(md):
    """Liste de blocs : (titre, niveau, texte) (para, texte) (liste, [(niveau, numerote, texte)]) (table, [[...]])
    (code, texte) (citation, texte) (regle,) (saut,)."""
    lignes, blocs, i = md.split("\n"), [], 0
    para = []

    def fin_para():
        if para:
            blocs.append(("para", " ".join(x.strip() for x in para)))
            para.clear()

    while i < len(lignes):
        l = lignes[i]
        s = l.strip()
        if s.startswith("```") or s.startswith("~~~"):
            fin_para()
            borne, code = s[:3], []
            i += 1
            while i < len(lignes) and not lignes[i].strip().startswith(borne):
                code.append(lignes[i])
                i += 1
            blocs.append(("code", "\n".join(code)))
            i += 1
            continue
        if not s:
            fin_para()
            i += 1
            continue
        if s in ("\\pagebreak", "<!-- saut -->", "<!-- pagebreak -->"):
            fin_para()
            blocs.append(("saut",))
            i += 1
            continue
        m = _TITRE.match(s)
        if m:
            fin_para()
            blocs.append(("titre", len(m.group(1)), m.group(2)))
            i += 1
            continue
        if re.fullmatch(r"(-{3,}|\*{3,}|_{3,})", s):
            fin_para()
            blocs.append(("regle",))
            i += 1
            continue
        if s.startswith("|") and i + 1 < len(lignes) and _SEP_TABLE.match(lignes[i + 1].strip()):
            fin_para()
            table = [_cellules(s)]
            i += 2
            while i < len(lignes) and lignes[i].strip().startswith("|"):
                table.append(_cellules(lignes[i]))
                i += 1
            blocs.append(("table", table))
            continue
        if s.startswith(">"):
            fin_para()
            cit = []
            while i < len(lignes) and lignes[i].strip().startswith(">"):
                cit.append(lignes[i].strip()[1:].strip())
                i += 1
            blocs.append(("citation", " ".join(cit)))
            continue
        m = _LISTE.match(l)
        if m:
            fin_para()
            items = []
            while i < len(lignes):
                m = _LISTE.match(lignes[i])
                if m:
                    ind = len(m.group(1).expandtabs(4))
                    items.append([min(ind // 2, 2), m.group(2)[0].isdigit(), m.group(3)])
                    i += 1
                elif lignes[i].startswith("  ") and lignes[i].strip() and items:   # suite de l'élément
                    items[-1][2] += " " + lignes[i].strip()
                    i += 1
                else:
                    break
            blocs.append(("liste", [tuple(x) for x in items]))
            continue
        para.append(l)
        i += 1
    fin_para()
    return blocs


_INLINE = re.compile(r"(\*\*\*.+?\*\*\*|\*\*.+?\*\*|__.+?__|(?<![\w*])\*(?!\s).+?(?<!\s)\*(?!\w)|(?<!\w)_(?!\s).+?(?<!\s)_(?!\w)"
                     r"|`[^`]+`|\[[^\]]+\]\([^)\s]+\))")


def segments(texte):
    """Découpe le texte inline en (texte, gras, italique, code)."""
    out = []
    for part in _INLINE.split(texte):
        if not part:
            continue
        if part.startswith("***") and part.endswith("***") and len(part) > 6:
            out.append((part[3:-3], True, True, False))
        elif (part.startswith("**") and part.endswith("**") or part.startswith("__") and part.endswith("__")) \
                and len(part) > 4:
            out.append((part[2:-2], True, False, False))
        elif part[0] in "*_" and part[-1] == part[0] and len(part) > 2:
            out.append((part[1:-1], False, True, False))
        elif part.startswith("`") and part.endswith("`") and len(part) > 2:
            out.append((part[1:-1], False, False, True))
        elif part.startswith("[") and "](" in part:
            txt, url = part[1:-1].split("](", 1)
            out.append((f"{txt} ({url})" if url.startswith(("http", "mailto")) else txt, False, False, False))
        else:
            out.append((part, False, False, False))
    return out


def texte_brut(texte):
    return "".join(s[0] for s in segments(texte))


# ----------------------------------------------------------------------------------------------------------
# DOCX
# ----------------------------------------------------------------------------------------------------------
def _champ(run, code):
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    for typ, txt in (("begin", None), (None, code), ("separate", None), (None, "1"), ("end", None)):
        if typ:
            e = OxmlElement("w:fldChar")
            e.set(qn("w:fldCharType"), typ)
        elif txt == code:
            e = OxmlElement("w:instrText")
            e.set(qn("xml:space"), "preserve")
            e.text = code
        else:
            e = OxmlElement("w:t")
            e.text = txt
        run._r.append(e)


def _ombre(cellule, couleur):
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    sh = OxmlElement("w:shd")
    sh.set(qn("w:val"), "clear")
    sh.set(qn("w:color"), "auto")
    sh.set(qn("w:fill"), couleur)
    cellule._tc.get_or_add_tcPr().append(sh)


def _runs(par, texte, taille=None):
    from docx.shared import Pt
    for txt, gras, ital, code in segments(texte):
        r = par.add_run(txt)
        r.bold, r.italic = gras or None, ital or None
        if code:
            r.font.name = "Consolas"
            r.font.size = Pt(9)
        elif taille:
            r.font.size = Pt(taille)


def _style(doc, nom, defaut="Normal"):
    try:
        doc.styles[nom]
        return nom
    except KeyError:
        return defaut


def docx_document(titre, contenu, entete=True, classification="", auteur="", reference_doc="", version="",
                  sommaire=False):
    """Construit un python-docx Document à partir de Markdown simplifié."""
    from docx import Document
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
    from docx.oxml.ns import qn
    from docx.shared import Pt, RGBColor
    doc = Document()
    st = doc.styles["Normal"]
    st.font.name, st.font.size = POLICE, Pt(11)
    st.element.rPr.rFonts.set(qn("w:eastAsia"), POLICE)
    for nom_style in ("Title", "Heading 1", "Heading 2", "Heading 3", "Heading 4"):
        if nom_style in [x.name for x in doc.styles]:
            doc.styles[nom_style].font.name = POLICE_TITRES
    for part in doc.part.package.iter_parts():             # thème : polices majeure/mineure (tableaux, styles liés)
        if str(part.partname).endswith("/theme1.xml"):
            part._blob = (part.blob.replace(b'latin typeface="Cambria"', f'latin typeface="{POLICE_TITRES}"'.encode())
                          .replace(b'latin typeface="Calibri"', f'latin typeface="{POLICE}"'.encode()))
    cp = doc.core_properties
    cp.title, cp.author = titre[:250], (auteur or ORGANISATION)[:250]
    cp.comments = f"Produit par si-docs (station IA {ORGANISATION})"
    cp.category = classification or CLASSIF_DEFAUT
    sec = doc.sections[0]
    if entete:
        h = sec.header.paragraphs[0]
        h.text = ""
        r = h.add_run(ORGANISATION)
        r.bold = True
        r.font.color.rgb = RGBColor(0x1F, 0x3A, 0x5F)
        h.add_run("\t" + (reference_doc or "") + "\t" + (classification or CLASSIF_DEFAUT)).font.size = Pt(9)
        f = sec.footer.paragraphs[0]
        f.text = ""
        f.alignment = WD_ALIGN_PARAGRAPH.CENTER
        rr = f.add_run(f"{titre[:80]}{' – v' + version if version else ''} – page ")
        rr.font.size = Pt(8)
        r2 = f.add_run()
        r2.font.size = Pt(8)
        _champ(r2, "PAGE")
        r3 = f.add_run(" / ")
        r3.font.size = Pt(8)
        r4 = f.add_run()
        r4.font.size = Pt(8)
        _champ(r4, "NUMPAGES")
    if titre:
        doc.add_heading(titre, 0)
        if reference_doc or version or auteur:
            meta = " – ".join(x for x in (reference_doc, f"version {version}" if version else "", auteur,
                                          dt.date.today().strftime("%d/%m/%Y")) if x)
            p = doc.add_paragraph()
            r = p.add_run(meta)
            r.italic = True
            r.font.size = Pt(9)
    if sommaire:
        p = doc.add_paragraph()
        p.add_run("Sommaire").bold = True
        r = doc.add_paragraph().add_run()
        _champ(r, 'TOC \\o "1-3" \\h \\z \\u')        # mis à jour à l'ouverture (F9) ou par la conversion PDF
        doc.add_paragraph()
    for b in blocs_markdown(contenu):
        k = b[0]
        if k == "titre":
            doc.add_heading(texte_brut(b[2]), min(b[1], 4))
        elif k == "para":
            _runs(doc.add_paragraph(), b[1])
        elif k == "liste":
            for niv, num, txt in b[1]:
                base = "List Number" if num else "List Bullet"
                _runs(doc.add_paragraph(style=_style(doc, base + ("" if niv == 0 else f" {niv + 1}"), base)), txt)
        elif k == "table":
            rows = b[1][:2000]
            ncol = min(max(len(r) for r in rows), MAX_COLS)
            t = doc.add_table(rows=0, cols=ncol)
            t.style = _style(doc, "Table Grid", None)
            t.alignment = WD_TABLE_ALIGNMENT.CENTER
            for j, row in enumerate(rows):
                cells = t.add_row().cells
                for c in range(ncol):
                    par = cells[c].paragraphs[0]
                    _runs(par, row[c] if c < len(row) else "", 10)
                    if j == 0:
                        for r in par.runs:
                            r.bold = True
                        _ombre(cells[c], "D9E2F3")
            doc.add_paragraph()
        elif k == "code":
            for ligne in (b[1] or " ").split("\n"):
                p = doc.add_paragraph()
                p.paragraph_format.space_after = Pt(0)
                r = p.add_run(ligne or " ")
                r.font.name, r.font.size = "Consolas", Pt(9)
        elif k == "citation":
            _runs(doc.add_paragraph(style=_style(doc, "Quote")), b[1])
        elif k == "regle":
            doc.add_paragraph("_" * 60).alignment = WD_ALIGN_PARAGRAPH.CENTER
        elif k == "saut":
            doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
    return doc


def creer_docx(titre, contenu, nom="", client="local", **opts):
    titre, contenu = _texte(titre, "titre")[:300], _texte(contenu)
    doc = docx_document(titre, contenu, **opts)
    tmp = _tmp("docx", client)
    doc.save(tmp)
    return resultat(deposer(tmp, nom_sain(nom or titre, "docx"), client))


# ----------------------------------------------------------------------------------------------------------
# XLSX / CSV
# ----------------------------------------------------------------------------------------------------------
FONCTIONS_OK = {
    "SUM", "AVERAGE", "MIN", "MAX", "COUNT", "COUNTA", "COUNTBLANK", "COUNTIF", "COUNTIFS", "SUMIF", "SUMIFS",
    "AVERAGEIF", "AVERAGEIFS", "IF", "IFS", "IFERROR", "AND", "OR", "NOT", "ROUND", "ROUNDUP", "ROUNDDOWN", "ABS",
    "INT", "MOD", "MEDIAN", "STDEV", "PRODUCT", "VLOOKUP", "HLOOKUP", "XLOOKUP", "INDEX", "MATCH", "CONCATENATE",
    "CONCAT", "TEXTJOIN", "LEFT", "RIGHT", "MID", "LEN", "UPPER", "LOWER", "TRIM", "TEXT", "VALUE", "TODAY", "NOW",
    "DATE", "YEAR", "MONTH", "DAY", "DATEDIF", "NETWORKDAYS", "WEEKDAY", "EOMONTH", "EDATE", "PERCENTAGE", "RANK",
    "LARGE", "SMALL", "SUBTOTAL", "UNIQUE", "FILTER", "SORT", "ISBLANK", "ISNUMBER", "ISTEXT", "ISERROR",
}
_FONCTION = re.compile(r"([A-Za-z][A-Za-z0-9_.]*)\s*\(")


def formule_sure(v):
    """True si la formule n'utilise que des fonctions de la liste blanche, sans référence externe ni DDE."""
    if not isinstance(v, str) or not v.startswith("=") or len(v) > 2000:
        return False
    corps = re.sub(r'"[^"]*"', '""', v[1:])
    if re.search(r"[\[\]{}|@\\]|://", corps):      # [classeur externe], DDE « | », tableaux {}, URL
        return False
    return all(f.upper() in FONCTIONS_OK for f in _FONCTION.findall(corps))


_NOMBRE = re.compile(r"^-?(0|[1-9]\d{0,2}(?:[  ]\d{3})+|[1-9]\d*)(?:[.,]\d+)?$|^-?0[.,]\d+$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def valeur_cellule(v):
    """Convertit les nombres et dates écrits en texte ; formules non sûres → texte."""
    if isinstance(v, (int, float)) or v is None:
        return v
    if isinstance(v, (list, dict)):
        return json.dumps(v, ensure_ascii=False)
    s = redact(str(v))[0].strip()
    if s.startswith("="):
        return s if formule_sure(s) else "'" + s
    if _NOMBRE.match(s):
        t = s.replace(" ", "").replace(" ", "").replace(",", ".")
        try:
            return int(t) if re.fullmatch(r"-?\d+", t) else float(t)
        except ValueError:
            return s
    if _DATE.match(s):
        try:
            return dt.date.fromisoformat(s)
        except ValueError:
            return s
    return s


def _feuilles(feuilles, contenu=""):
    """Normalise la description des feuilles : liste de {nom, entetes, lignes, formats, largeurs}."""
    out = []
    if feuilles:
        d = feuilles
        if isinstance(d, str):
            _texte(d, "feuilles")
            try:
                d = json_tolerant(d, "feuilles")
            except Refus:
                if not contenu:              # repli : les tableaux Markdown de « contenu » suffisent
                    raise
                d = []
        if isinstance(d, dict) and ("lignes" in d or "entetes" in d):
            d = [d]
        if isinstance(d, dict):
            d = [{"nom": k, **(v if isinstance(v, dict) else {"lignes": v})} for k, v in d.items()]
        if not isinstance(d, list):
            raise Refus("feuilles : liste ou objet JSON attendu")
        for i, f in enumerate(d, 1):
            if not isinstance(f, dict):
                raise Refus("feuilles : chaque feuille est un objet {nom, entetes, lignes}")
            out.append({"nom": str(f.get("nom") or f"Feuille{i}"), "entetes": list(f.get("entetes") or []),
                        "lignes": [list(r) if isinstance(r, (list, tuple)) else [r] for r in (f.get("lignes") or [])],
                        "formats": dict(f.get("formats") or {}), "largeurs": dict(f.get("largeurs") or {}),
                        "total": bool(f.get("total"))})
    if contenu:
        nom = None
        for b in blocs_markdown(_texte(contenu)):
            if b[0] == "titre":
                nom = texte_brut(b[2])
            elif b[0] == "table":
                out.append({"nom": nom or f"Feuille{len(out) + 1}", "entetes": [texte_brut(c) for c in b[1][0]],
                            "lignes": [[texte_brut(c) for c in r] for r in b[1][1:]], "formats": {}, "largeurs": {},
                            "total": False})
                nom = None
    if not out:
        raise Refus("aucune donnée : fournir « feuilles » (JSON) ou des tableaux Markdown dans « contenu »")
    if len(out) > MAX_FEUILLES:
        raise Refus(f"trop de feuilles (> {MAX_FEUILLES})")
    if sum(len(f["lignes"]) for f in out) > MAX_LIGNES:
        raise Refus(f"trop de lignes (> PRODUCTION_MAX_LIGNES={MAX_LIGNES})")
    return out


def _nom_feuille(nom, pris):
    n = re.sub(r"[\[\]:*?/\\']", "-", nom).strip()[:31] or "Feuille"
    base, i = n, 2
    while n.lower() in pris:
        n = f"{base[:28]}-{i}"
        i += 1
    pris.add(n.lower())
    return n


def creer_xlsx(feuilles="", contenu="", nom="", titre="", client="local"):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter
    fs = _feuilles(feuilles, contenu)
    wb = Workbook()
    wb._fonts[0] = Font(name=POLICE, size=11)          # police par défaut du classeur
    wb.remove(wb.active)
    pris = set()
    wb.properties.title = _texte(titre, "titre")[:250] or None
    wb.properties.creator = ORGANISATION
    for f in fs:
        ws = wb.create_sheet(_nom_feuille(f["nom"], pris))
        ent = [str(redact(str(e))[0]) for e in f["entetes"]][:MAX_COLS]
        if ent:
            ws.append(ent)
            for c in ws[1]:
                c.font = Font(name=POLICE, bold=True, color="FFFFFF")
                c.fill = PatternFill("solid", fgColor="1F3A5F")
                c.alignment = Alignment(vertical="center", wrap_text=True)
            ws.freeze_panes = "A2"
        for r in f["lignes"]:
            ws.append([valeur_cellule(v) for v in r[:MAX_COLS]])
        ncol = max([len(ent)] + [min(len(r), MAX_COLS) for r in f["lignes"]] + [1])
        nlig = ws.max_row
        if f["total"] and nlig > 1:
            ligne = ["Total"] + [None] * (ncol - 1)
            for c in range(2, ncol + 1):
                col = get_column_letter(c)
                if any(isinstance(ws[f"{col}{r}"].value, (int, float)) for r in range(2, nlig + 1)):
                    ligne[c - 1] = f"=SUM({col}2:{col}{nlig})"
            ws.append(ligne)
            for c in ws[ws.max_row]:
                c.font = Font(name=POLICE, bold=True)
        for c in range(1, ncol + 1):
            col = get_column_letter(c)
            for cell in ws[col][1 if ent else 0:]:
                if isinstance(cell.value, dt.date):
                    cell.number_format = "DD/MM/YYYY"
        for cle, fmt in f["formats"].items():               # {"B": "#,##0.00 €"} ou {"Montant": "0%"}
            col = cle if re.fullmatch(r"[A-Z]{1,3}", str(cle)) else (
                get_column_letter(ent.index(cle) + 1) if cle in ent else None)
            if col:
                for cell in ws[col][1 if ent else 0:]:
                    cell.number_format = str(fmt)[:60]
        for c in range(1, ncol + 1):
            col = get_column_letter(c)
            lg = f["largeurs"].get(col) or f["largeurs"].get(ent[c - 1] if c - 1 < len(ent) else "")
            if not lg:
                lg = min(60, max(8, max((len(str(x.value)) for x in ws[col][:500] if x.value is not None),
                                        default=8) + 2))
            ws.column_dimensions[col].width = float(lg)
        if ent and nlig > 1:
            ws.auto_filter.ref = f"A1:{get_column_letter(ncol)}{nlig}"
    tmp = _tmp("xlsx", client)
    wb.save(tmp)
    return resultat(deposer(tmp, nom_sain(nom or titre or fs[0]["nom"], "xlsx"), client),
                    {"feuilles": [ws.title for ws in wb.worksheets]})


def cellule_csv(v):
    s = "" if v is None else (json.dumps(v, ensure_ascii=False) if isinstance(v, (list, dict)) else str(v))
    s = redact(s)[0]
    if s[:1] in ("=", "+", "-", "@", "\t", "\r") and not _NOMBRE.match(s):
        s = "'" + s                              # neutralise l'injection de formules à l'ouverture dans un tableur
    return s


def creer_csv(entetes=None, lignes=None, contenu="", nom="", separateur=";", client="local"):
    if isinstance(entetes, str):
        entetes = json_tolerant(entetes, "entetes") if entetes.strip().startswith("[") else [x.strip() for x in entetes.split(",") if x.strip()]
    if isinstance(lignes, str):
        _texte(lignes, "lignes")
        try:
            lignes = json_tolerant(lignes, "lignes")
        except Refus:
            if not contenu:
                raise
            lignes = []
    if not lignes and contenu:
        f = _feuilles("", contenu)[0]
        entetes, lignes = f["entetes"], f["lignes"]
    lignes = lignes or []
    if len(lignes) > MAX_LIGNES:
        raise Refus(f"trop de lignes (> {MAX_LIGNES})")
    sep = {";": ";", ",": ",", "tab": "\t", "\\t": "\t", "\t": "\t", "|": "|"}.get(separateur or ";", ";")
    tmp = _tmp("csv", client)
    with open(tmp, "w", encoding="utf-8-sig", newline="") as fh:   # BOM : accents corrects dans Excel
        w = csv.writer(fh, delimiter=sep, quoting=csv.QUOTE_MINIMAL)
        if entetes:
            w.writerow([cellule_csv(e) for e in entetes][:MAX_COLS])
        for r in lignes:
            w.writerow([cellule_csv(v) for v in (r if isinstance(r, (list, tuple)) else [r])][:MAX_COLS])
    return resultat(deposer(tmp, nom_sain(nom or "donnees", "csv"), client), {"separateur": sep})


# ----------------------------------------------------------------------------------------------------------
# PPTX
# ----------------------------------------------------------------------------------------------------------
def diapositives(contenu):
    """Markdown → [{titre, blocs, notes}] : chaque titre « # » ou « ## » ouvre une diapositive ; « Notes : » et les
    citations « > » vont dans les notes de l'orateur ; « --- » sépare aussi deux diapositives."""
    out, cur = [], None
    for b in blocs_markdown(contenu):
        if b[0] == "titre" and b[1] <= 2 or b[0] in ("regle", "saut"):
            cur = {"titre": texte_brut(b[2]) if b[0] == "titre" else "", "blocs": [], "notes": []}
            out.append(cur)
            continue
        if cur is None:
            cur = {"titre": "", "blocs": [], "notes": []}
            out.append(cur)
        if b[0] == "citation" or b[0] == "para" and re.match(r"(?i)^notes?\s*:", b[1]):
            cur["notes"].append(re.sub(r"(?i)^notes?\s*:\s*", "", texte_brut(b[1])))
        else:
            cur["blocs"].append(b)
    return [d for d in out if d["titre"] or d["blocs"] or d["notes"]]


def _puces(tf, items, premiere=True):
    from pptx.util import Pt
    for niv, _num, txt in items:
        p = tf.paragraphs[0] if premiere else tf.add_paragraph()
        premiere = False
        p.level = niv
        for t, gras, ital, code in segments(txt):
            r = p.add_run()
            r.text = t
            r.font.bold, r.font.italic = gras or None, ital or None
            r.font.name = "Consolas" if code else POLICE
        p.font.size = Pt(20 - 2 * niv)
    return premiere


def creer_pptx(titre, contenu, nom="", sous_titre="", entete=True, client="local"):
    from pptx import Presentation
    from pptx.dml.color import RGBColor
    from pptx.util import Inches, Pt
    titre, contenu = _texte(titre, "titre")[:300], _texte(contenu)
    diapos = diapositives(contenu)
    if len(diapos) > MAX_DIAPOS:
        raise Refus(f"trop de diapositives ({len(diapos)} > PRODUCTION_MAX_DIAPOS={MAX_DIAPOS})")
    prs = Presentation()
    prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)          # 16:9
    prs.core_properties.title, prs.core_properties.author = titre, ORGANISATION

    def pied(s):
        if entete:
            tb = s.shapes.add_textbox(Inches(0.4), Inches(7.0), Inches(8), Inches(0.4))
            r = tb.text_frame.paragraphs[0].add_run()
            r.text = f"{ORGANISATION} – {titre[:60]}"
            r.font.size, r.font.color.rgb = Pt(10), RGBColor(0x60, 0x60, 0x60)

    s = prs.slides.add_slide(prs.slide_layouts[0])
    s.shapes.title.text = titre
    s.placeholders[1].text = sous_titre or f"{ORGANISATION} – {dt.date.today().strftime('%d/%m/%Y')}"
    for d in diapos:
        tables = [b for b in d["blocs"] if b[0] == "table"]
        s = prs.slides.add_slide(prs.slide_layouts[5 if tables else 1])
        s.shapes.title.text = d["titre"] or titre
        if tables:
            rows = tables[0][1][:25]
            ncol = min(max(len(r) for r in rows), 12)
            haut = Inches(1.6)
            reste = [b for b in d["blocs"] if b[0] != "table"]
            if reste:
                tb = s.shapes.add_textbox(Inches(0.6), Inches(1.4), Inches(12), Inches(1))
                tb.text_frame.word_wrap = True
                items = [(0, False, texte_brut(b[1])) for b in reste if b[0] == "para"] + \
                        [x for b in reste if b[0] == "liste" for x in b[1]]
                _puces(tb.text_frame, items[:6])
                haut = Inches(2.5)
            shp = s.shapes.add_table(len(rows), ncol, Inches(0.6), haut, Inches(12.1), Inches(0.4) * len(rows))
            for i, r in enumerate(rows):
                for j in range(ncol):
                    c = shp.table.cell(i, j)
                    c.text = texte_brut(r[j]) if j < len(r) else ""
                    for p in c.text_frame.paragraphs:
                        p.font.size = Pt(14 if len(rows) < 10 else 11)
        else:
            corps = s.placeholders[1]
            tf = corps.text_frame
            tf.word_wrap = True
            premiere = True
            for b in d["blocs"]:
                if b[0] == "liste":
                    premiere = _puces(tf, b[1], premiere)
                elif b[0] in ("para", "citation"):
                    premiere = _puces(tf, [(0, False, b[1])], premiere)
                elif b[0] == "titre":
                    premiere = _puces(tf, [(0, False, f"**{b[2]}**")], premiere)
                elif b[0] == "code":
                    premiere = _puces(tf, [(1, False, f"`{x}`") for x in b[1].split("\n")[:12] if x.strip()],
                                      premiere)
        if d["notes"]:
            s.notes_slide.notes_text_frame.text = "\n".join(d["notes"])[:5000]
        pied(s)
    tmp = _tmp("pptx", client)
    prs.save(tmp)
    return resultat(deposer(tmp, nom_sain(nom or titre, "pptx"), client), {"diapositives": len(prs.slides)})


# ----------------------------------------------------------------------------------------------------------
# LibreOffice (PDF et conversions de format)
# ----------------------------------------------------------------------------------------------------------
def _bas_niveau():
    try:
        os.nice(10)
    except OSError:
        pass


def soffice(src, fmt, dossier):
    exe = shutil.which("soffice") or shutil.which("libreoffice")
    if not exe:
        raise Refus("LibreOffice absent (étape 62)")
    dossier = pathlib.Path(dossier)
    profil = dossier / "profil-lo"
    sortie = dossier / "sortie"
    sortie.mkdir(exist_ok=True)
    env = {**os.environ, "HOME": str(dossier), "SAL_USE_VCLPLUGIN": "svp"}
    try:
        r = subprocess.run([exe, "--headless", "--norestore", "--nologo", "--nolockcheck",
                            f"-env:UserInstallation=file://{profil}", "--convert-to", fmt, "--outdir", str(sortie),
                            str(src)], capture_output=True, timeout=DELAI, env=env, preexec_fn=_bas_niveau)
    except subprocess.TimeoutExpired as e:
        raise Refus(f"LibreOffice : délai dépassé ({DELAI} s)") from e
    res = sorted(sortie.glob(f"*.{fmt.split(':')[0]}"))
    if r.returncode != 0 or not res:
        raise Refus(f"LibreOffice n'a rien produit ({fmt}) : {r.stderr.decode('utf-8', 'replace')[-200:]}")
    return res[0]


_HTML_DANGER = re.compile(r"(?is)<(script|iframe|object|embed|link|meta|base|frame|frameset|form)\b.*?(</\1\s*>|/?>)")
_HTML_DISTANT = re.compile(r"""(?i)\b(src|href|srcset|background|poster|data)\s*=\s*(["']?)\s*(https?:|ftp:|file:|//|\\\\)[^"'\s>]*\2""")


def html_sur(html):
    """Retire scripts, cadres, liens et ressources distantes ou locales (LibreOffice ne doit rien aller chercher)."""
    html = _HTML_DANGER.sub("", html)
    html = re.sub(r"(?is)@import[^;]+;", "", html)
    html = re.sub(r"(?i)url\(\s*['\"]?\s*(https?:|file:|//)[^)]*\)", "none", html)
    return _HTML_DISTANT.sub(r'\1=""', html)


def creer_pdf(titre, contenu, nom="", source="markdown", client="local", **opts):
    titre, contenu = _texte(titre, "titre")[:300], _texte(contenu)
    with tempfile.TemporaryDirectory(prefix="si-docs-") as t:
        if source == "html":
            src = pathlib.Path(t) / "document.html"
            corps = html_sur(contenu)
            if "<html" not in corps.lower():
                corps = (f"<!DOCTYPE html><html lang='fr'><head><meta charset='utf-8'><title>{titre}</title></head>"
                         f"<body>{corps}</body></html>")
            src.write_text(corps, encoding="utf-8")
            pdf = soffice(src, "pdf:writer_web_pdf_Export", t)
        else:
            src = pathlib.Path(t) / "document.docx"
            docx_document(titre, contenu, **opts).save(src)
            pdf = soffice(src, "pdf:writer_pdf_Export", t)
        tmp = _tmp("pdf", client)
        shutil.copyfile(pdf, tmp)
    return resultat(deposer(tmp, nom_sain(nom or titre, "pdf"), client))


def creer_markdown(titre, contenu, nom="", client="local"):
    titre, contenu = _texte(titre, "titre")[:300], _texte(contenu)
    texte = (f"# {titre}\n\n" if titre and not contenu.lstrip().startswith("# ") else "") + contenu.rstrip() + "\n"
    tmp = _tmp("md", client)
    tmp.write_text(texte, encoding="utf-8")
    return resultat(deposer(tmp, nom_sain(nom or titre, "md"), client))


_TYPES_DRAWIO = {
    "process": ("rounded=1;", "#dae8fc", "#6c8ebf"),
    "decision": ("rhombus;", "#fff2cc", "#d6b656"),
    "start": ("ellipse;", "#d5e8d4", "#82b366"),
    "end": ("ellipse;", "#f8cecc", "#b85450"),
    "data": ("parallelogram;", "#e1d5e7", "#9673a6"),
    "document": ("shape=document;", "#fff2cc", "#d6b656"),
}


def _source_drawio(noeuds, liens, orientation, dimensions, dpi=96):
    """Même graphe pour géométrie éditable et aperçu ; attributs exclusivement cités."""
    formes={'process':'box','decision':'diamond','start':'ellipse','end':'ellipse',
            'data':'parallelogram','document':'note'}
    q=lambda v:json.dumps(str(v),ensure_ascii=False)
    dot=['digraph G {',
         f'graph [rankdir={orientation}, nodesep=0.65, ranksep=0.9, outputorder=edgesfirst, bgcolor="white", pad=0.35, dpi={dpi:.3f}];',
         'node [fixedsize=true, style=filled, fontname="DejaVu Sans", fontsize=10.5, fontcolor="#1F2937", penwidth=1.125];',
         'edge [fontname="DejaVu Sans", fontsize=9, color="#475569", fontcolor="#334155", penwidth=1.125, arrowsize=.75];']
    for ident,texte,typ,x,y,couleur in noeuds:
        w,h,label=dimensions[ident]
        _,fond,bord=_TYPES_DRAWIO[typ]
        dot.append(f'{q(ident)} [width={w/96}, height={h/96}, shape={formes[typ]}, fillcolor={q(couleur or fond)}, color={q(bord)}, label={q(label)}];')
    for de,vers,texte in liens:
        dot.append(f'{q(de)} -> {q(vers)} [label={q(texte)}];')
    dot.append('}')
    return '\n'.join(dot)


def _disposition_drawio(noeuds, liens, orientation='TB'):
    """Compute editable geometry from topology; labels never become DOT code."""
    dimensions = {}
    try:
        from PIL import ImageFont
        font=ImageFont.truetype('DejaVuSans.ttf',14)
        mesurer=lambda line:font.getlength(line)
    except (ImportError,OSError):
        mesurer=lambda line:len(line)*10  # marge conservatrice si police absente
    for ident, texte, typ, x, y, couleur in noeuds:
        lines = [part for line in texte.splitlines() for part in textwrap.wrap(line, width=24 if typ=='decision' else 30)] or ['']
        largeur_texte=max(mesurer(line) for line in lines)
        width = max(220, int(largeur_texte+29))
        height = max(76, len(lines)*19+28)
        if typ=='decision':
            height=max(130,len(lines)*27+40)
            # Le losange se rétrécit hors du centre : dimensionner chaque ligne.
            width=max(260, int(max((mesurer(line)+28)/(1-abs((i-(len(lines)-1)/2)*38)/height)
                                   for i,line in enumerate(lines)))+1)
        elif typ=='data':
            width=max(260,int(largeur_texte+85))
        elif typ in ('start','end'):
            width=max(240,int(max((mesurer(line)+28)/(1-((i-(len(lines)-1)/2)*38/height)**2)**.5
                                  for i,line in enumerate(lines)))+1)
        dimensions[ident]=(width,height,'\n'.join(lines))
    if all(node[3] is not None for node in noeuds):
        return {n[0]:(n[3],n[4],*dimensions[n[0]]) for n in noeuds}
    dot=_source_drawio(noeuds,liens,orientation,dimensions)
    try:
        run=subprocess.run(['dot','-Tjson'],input=dot,capture_output=True,text=True,timeout=15,check=True)
        graph=json.loads(run.stdout);top=float(graph['bb'].split(',')[3])
        positions={node['name']:tuple(float(v) for v in node['pos'].split(',')) for node in graph.get('objects',[]) if 'pos' in node}
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as exc:
        raise Refus('Disposition automatique indisponible : vérifier Graphviz dot.') from exc
    result={}
    for ident,texte,typ,x,y,couleur in noeuds:
        width,height,label=dimensions[ident]
        if x is None:
            px,py=positions[ident];x=round(px*96/72-width/2+40);y=round((top-py)*96/72-height/2+80)
        result[ident]=(x,y,width,height,label)
    return result


def _apercus_drawio(titre, noeuds, liens, positions, nom, client, orientation='TB'):
    """Aperçus Graphviz locaux ; le routage diffère du rendu natif diagrams.net."""
    if any(n[3] is not None for n in noeuds):
        raise Refus('Les aperçus Graphviz exigent un placement automatique sans coordonnées imposées.')
    largeur=max(p[0]+p[2] for p in positions.values())-min(p[0] for p in positions.values())+100
    hauteur=max(p[1]+p[3] for p in positions.values())-min(p[1] for p in positions.values())+160
    # Borner le raster avant lancement ; conserver le SVG vectoriel pour zoomer.
    dpi=min(96, 96*5500/max(largeur,hauteur), 96*(14000000/(largeur*hauteur))**.5)
    source=_source_drawio(noeuds,liens,orientation,{k:v[2:] for k,v in positions.items()},dpi).encode('utf-8')
    apercus=[]
    for ext in ('svg','png'):
        run=subprocess.run(['dot','-T'+ext],input=source,capture_output=True,timeout=20,check=True)
        if not run.stdout or len(run.stdout)>MAX_OCTETS:
            raise Refus('Aperçu '+ext+' vide ou trop volumineux')
        tmp=_tmp(ext,client)
        try:
            tmp.write_bytes(run.stdout)
            apercus.append(resultat(deposer(tmp,nom_sain(nom or titre,ext,'diagramme'),client)))
        finally:
            tmp.unlink(missing_ok=True)
    return apercus


def creer_drawio(titre, elements_json, nom="", client="local"):
    """Crée un diagramme diagrams.net éditable à partir de noeuds et de liaisons JSON validés."""
    titre = _texte(titre, "titre")[:180] or "Diagramme"
    brut = _texte(elements_json, "elements_json")
    try:
        spec = json_tolerant(brut, "elements_json")
    except Refus as exc:
        raise Refus("elements_json doit être un objet JSON valide") from exc
    if not isinstance(spec, dict) or set(spec) - {"noeuds", "liaisons", "orientation"}:
        raise Refus("schéma attendu : {noeuds: [...], liaisons: [...]}")
    noeuds, liens = spec.get("noeuds"), spec.get("liaisons", [])
    orientation=spec.get('orientation','TB')
    if orientation not in ('TB','LR'):
        raise Refus('orientation attendue : TB ou LR')
    if not isinstance(noeuds, list) or not 1 <= len(noeuds) <= 120:
        raise Refus("fournir de 1 à 120 noeuds")
    if not isinstance(liens, list) or len(liens) > 240:
        raise Refus("fournir au plus 240 liaisons")
    ids, valeurs = set(), []
    for i, n in enumerate(noeuds):
        if not isinstance(n, dict) or set(n) - {"id", "texte", "type", "x", "y", "couleur"}:
            raise Refus(f"noeud {i + 1} : champs invalides")
        ident, texte = n.get("id"), n.get("texte")
        typ = n.get("type", "process")
        if not isinstance(ident, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,39}", ident) or ident in ids:
            raise Refus(f"noeud {i + 1} : id invalide ou dupliqué")
        if not isinstance(texte, str) or not texte.strip() or len(texte) > 240:
            raise Refus(f"noeud {ident} : texte obligatoire, 240 caractères maximum")
        if typ not in _TYPES_DRAWIO:
            raise Refus(f"noeud {ident} : type attendu parmi {', '.join(_TYPES_DRAWIO)}")
        couleur = n.get("couleur")
        if couleur is not None and (not isinstance(couleur, str) or not re.fullmatch(r"#[0-9A-Fa-f]{6}", couleur)):
            raise Refus(f"noeud {ident} : couleur hexadécimale invalide")
        x, y = n.get("x"), n.get("y")
        if (x is None) != (y is None):
            raise Refus(f"noeud {ident} : x et y doivent être fournis ensemble")
        if x is not None and any(type(v) is not int or v < 0 or v > 5000 for v in (x, y)):
            raise Refus(f"noeud {ident} : coordonnées entières entre 0 et 5000 requises")
        ids.add(ident)
        valeurs.append((ident, redact(texte.strip())[0], typ, x, y, couleur))
    liens_valides = []
    for i, l in enumerate(liens):
        if not isinstance(l, dict) or set(l) - {"de", "vers", "texte"}:
            raise Refus(f"liaison {i + 1} : champs invalides")
        de, vers, txt = l.get("de"), l.get("vers"), l.get("texte", "")
        if de not in ids or vers not in ids or not isinstance(txt, str) or len(txt) > 160:
            raise Refus(f"liaison {i + 1} : noeud source/cible inconnu ou texte invalide")
        liens_valides.append((de, vers, redact(txt.strip())[0]))

    positions=_disposition_drawio(valeurs,liens_valides,orientation)

    mxfile = ET.Element("mxfile", {"host": "app.diagrams.net", "modified": dt.datetime.now(dt.timezone.utc).isoformat(),
                                    "agent": "si-docs", "version": "24.7.17", "type": "device"})
    diagram = ET.SubElement(mxfile, "diagram", {"id": "si-diagram-1", "name": titre})
    model = ET.SubElement(diagram, "mxGraphModel", {"dx": "1200", "dy": "800", "grid": "1", "gridSize": "10",
                            "guides": "1", "tooltips": "1", "connect": "1", "arrows": "1", "fold": "1",
                            "page": "1", "pageScale": "1", "pageWidth": "1169", "pageHeight": "827",
                            "math": "0", "shadow": "0"})
    root = ET.SubElement(model, "root")
    model.set('pageWidth',str(max(1169,max(v[0]+v[2] for v in positions.values())+80)))
    model.set('pageHeight',str(max(827,max(v[1]+v[3] for v in positions.values())+80)))
    ET.SubElement(root, "mxCell", {"id": "0"})
    ET.SubElement(root, "mxCell", {"id": "1", "parent": "0"})
    for ident, texte, typ, x, y, couleur in valeurs:
        x,y,width,height,texte=positions[ident]
        forme, fond, bord = _TYPES_DRAWIO[typ]
        fond = couleur or fond
        cell = ET.SubElement(root, "mxCell", {"id": ident, "value": texte,
            "style": f"{forme}whiteSpace=wrap;html=0;fillColor={fond};strokeColor={bord};fontColor=#1F2937;fontSize=14;spacing=12;align=center;verticalAlign=middle;strokeWidth=1.5;",
            "vertex": "1", "parent": "1"})
        ET.SubElement(cell, "mxGeometry", {"x": str(x), "y": str(y), "width": str(width), "height": str(height), "as": "geometry"})
    for i, (de, vers, texte) in enumerate(liens_valides, 1):
        cell = ET.SubElement(root, "mxCell", {"id": f"edge-{i}", "value": texte,
            "style": "edgeStyle=orthogonalEdgeStyle;rounded=1;orthogonalLoop=1;jettySize=auto;html=0;endArrow=block;endFill=1;strokeColor=#475569;strokeWidth=1.5;fontSize=12;labelBackgroundColor=#FFFFFF;",
            "edge": "1", "parent": "1", "source": de, "target": vers})
        ET.SubElement(cell, "mxGeometry", {"relative": "1", "as": "geometry"})
    contenu = ET.tostring(mxfile, encoding="utf-8", xml_declaration=True)
    try:
        ET.fromstring(contenu)
    except ET.ParseError as exc:
        raise Refus("génération XML invalide") from exc
    tmp = _tmp("drawio", client)
    tmp.write_bytes(contenu)
    final=resultat(deposer(tmp, nom_sain(nom or titre, "drawio", "diagramme"), client),
                   {"noeuds": len(valeurs), "liaisons": len(liens_valides), "format": "diagrams.net éditable"})
    final['apercus_rendu']='Graphviz : mêmes libellés et topologie, placement des noeuds conservé ; formes et connecteurs peuvent différer du rendu natif diagrams.net.'
    try:
        final['apercus']=_apercus_drawio(titre,valeurs,liens_valides,positions,nom,client,orientation)
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        # Le fichier éditable reste disponible même si le moteur d'aperçu manque.
        final['apercus']=[]
        final['avertissement_apercus']=('Aperçus réservés au placement automatique sans coordonnées imposées.' if any(n[3] is not None for n in valeurs) else 'Aperçus indisponibles ('+type(exc).__name__+').')+' Le fichier Draw.io éditable a été conservé.'
    return final


CONVERSIONS = {
    "pdf": "pdf", "docx": "docx:MS Word 2007 XML", "odt": "odt", "xlsx": "xlsx:Calc MS Excel 2007 XML", "ods": "ods",
    "pptx": "pptx:Impress MS PowerPoint 2007 XML", "odp": "odp", "html": "html", "txt": "txt:Text (encoded):UTF8",
    "csv": "csv:Text - txt - csv (StarCalc):59,34,76,1",
}


def convertir_format(src, cible, client="local"):
    """Conversion de format par LibreOffice (le contenu n'est pas modifié) ; Markdown source : rendu DOCX d'abord."""
    src = pathlib.Path(src)
    cible = cible.lower().lstrip(".")
    if cible not in CONVERSIONS:
        raise Refus(f"format cible non pris en charge : {cible} ({', '.join(sorted(CONVERSIONS))} ou md)")
    with tempfile.TemporaryDirectory(prefix="si-docs-") as t:
        entree = src
        if src.suffix.lower() in (".md", ".markdown"):
            entree = pathlib.Path(t) / (src.stem + ".docx")
            docx_document(src.stem, _texte(src.read_text(encoding="utf-8", errors="replace"))).save(entree)
            if cible == "docx":
                tmp = _tmp("docx", client)
                shutil.copyfile(entree, tmp)
                return resultat(deposer(tmp, nom_sain(src.stem, "docx"), client))
        elif src.suffix.lower() in (".html", ".htm"):
            entree = pathlib.Path(t) / (src.stem + ".html")
            entree.write_text(html_sur(src.read_text(encoding="utf-8", errors="replace")), encoding="utf-8")
        else:                                   # copie privée : LibreOffice n'écrit jamais à côté de la source
            entree = pathlib.Path(t) / nom_sain(src.stem, src.suffix.lstrip(".").lower() or "bin")
            shutil.copyfile(src, entree)
        out = soffice(entree, CONVERSIONS[cible], t)
        tmp = _tmp(cible, client)
        shutil.copyfile(out, tmp)
    return resultat(deposer(tmp, nom_sain(src.stem, cible), client))


# ----------------------------------------------------------------------------------------------------------
# OCR (ocrmypdf + tesseract fra/eng)
# ----------------------------------------------------------------------------------------------------------
def pages_pdf(p):
    try:
        r = subprocess.run(["pdfinfo", str(p)], capture_output=True, timeout=30)
        m = re.search(rb"(?m)^Pages:\s+(\d+)", r.stdout)
        return int(m.group(1)) if m else 0
    except (OSError, subprocess.TimeoutExpired):
        return 0


def ocr(src, langues="", client="local", forcer=False):
    """PDF scanné ou image → PDF interrogeable (texte sélectionnable) + texte brut ; renvoie aussi un extrait
    EXPURGÉ du texte reconnu."""
    src = pathlib.Path(src)
    langues = re.sub(r"[^a-z+_]", "", (langues or OCR_LANGUES).lower()) or "fra+eng"
    ext = src.suffix.lower()
    if ext != ".pdf" and ext not in IMAGES:
        raise Refus("OCR : PDF ou image (png, jpg, tif, bmp, webp) attendu")
    if ext == ".pdf" and pages_pdf(src) > OCR_MAX_PAGES:
        raise Refus(f"PDF trop long pour l'OCR (> PRODUCTION_OCR_MAX_PAGES={OCR_MAX_PAGES} pages)")
    env = {**os.environ, "OMP_THREAD_LIMIT": "1"}
    with tempfile.TemporaryDirectory(prefix="si-ocr-") as t:
        sortie, texte = pathlib.Path(t) / "ocr.pdf", pathlib.Path(t) / "ocr.txt"
        if shutil.which("ocrmypdf"):
            cmd = ["ocrmypdf", "-l", langues, "--jobs", str(OCR_JOBS), "--output-type", "pdf", "--sidecar",
                   str(texte), "--rotate-pages", "--deskew", "--quiet"]
            cmd += ["--force-ocr"] if forcer else ["--skip-text"]
            if ext in IMAGES:
                cmd += ["--image-dpi", "300"]
            try:
                r = subprocess.run(cmd + [str(src), str(sortie)], capture_output=True, timeout=OCR_DELAI, env=env,
                                   preexec_fn=_bas_niveau)
            except subprocess.TimeoutExpired as e:
                raise Refus(f"OCR : délai dépassé ({OCR_DELAI} s)") from e
            if r.returncode not in (0, 6) or not sortie.exists():   # 6 : déjà du texte (--skip-text)
                raise Refus(f"ocrmypdf code {r.returncode} : {r.stderr.decode('utf-8', 'replace')[-300:]}")
        elif shutil.which("tesseract") and ext in IMAGES:
            try:
                subprocess.run(["tesseract", str(src), str(sortie.with_suffix("")), "-l", langues, "pdf", "txt"],
                               capture_output=True, timeout=OCR_DELAI, env=env, preexec_fn=_bas_niveau, check=True)
            except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as e:
                raise Refus(f"tesseract en échec : {type(e).__name__}") from e
        else:
            raise Refus("OCR non installé : ocrmypdf et tesseract-ocr-fra sont installés par l'étape 64 "
                        "(PRODUCTION_OCR=yes)")
        brut = texte.read_text(encoding="utf-8", errors="replace") if texte.exists() else ""
        tmp = _tmp("pdf", client)
        shutil.copyfile(sortie, tmp)
        pdf = deposer(tmp, nom_sain(src.stem + "-ocr", "pdf"), client)
        txt_tmp = _tmp("txt", client)
        txt_tmp.write_text(redact(brut)[0], encoding="utf-8")
        txt = deposer(txt_tmp, nom_sain(src.stem + "-ocr", "txt"), client)
    extrait = redact(brut)[0].strip()
    return resultat(pdf, {"texte_reference": reference(txt), "caracteres_reconnus": len(brut),
                          "extrait": extrait[:4000] + ("\n… [tronqué]" if len(extrait) > 4000 else "")})


# ----------------------------------------------------------------------------------------------------------
# Maintenance, vérification, auto-test
# ----------------------------------------------------------------------------------------------------------
def lister(jours=7, client="local"):
    racine = racine_client(client)
    limite = time.time() - jours * 86400
    fichiers = [p for p in racine.rglob("*") if p.is_file() and not p.name.startswith(".")
                and p.stat().st_mtime >= limite and (client == "claude" or "claude" not in p.relative_to(racine).parts[:1])]
    fichiers.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return [{"reference": reference(p), "taille": p.stat().st_size,
             "date": dt.datetime.fromtimestamp(p.stat().st_mtime).isoformat(timespec="minutes")} for p in fichiers[:100]]


def purger(jours=RETENTION):
    limite, n = time.time() - jours * 86400, 0
    for p in PROD_DIR.rglob("*"):
        if p.is_file() and not p.is_symlink() and p.stat().st_mtime < limite and "echange" not in \
                p.relative_to(PROD_DIR).parts[:1] and "pour-claude" not in p.relative_to(PROD_DIR).parts[:2]:
            p.unlink()
            n += 1
    for d in sorted((x for x in PROD_DIR.rglob("*") if x.is_dir()), key=lambda x: len(x.parts), reverse=True):
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", d.name) and not any(d.iterdir()):
            d.rmdir()
    return n


def verifier():
    lignes = []
    for mod in ("docx", "openpyxl", "pptx"):
        try:
            m = __import__(mod)
            lignes.append(f"{mod:<10} OK {getattr(m, '__version__', '')}")
        except ImportError:
            lignes.append(f"{mod:<10} ABSENT (pip install -r production/requirements-production.txt)")
    for exe in ("soffice", "pdfinfo", "ocrmypdf", "tesseract"):
        lignes.append(f"{exe:<10} {'OK ' + shutil.which(exe) if shutil.which(exe) else 'ABSENT'}")
    if shutil.which("tesseract"):
        r = subprocess.run(["tesseract", "--list-langs"], capture_output=True, text=True)
        lignes.append(f"{'langues':<10} {' '.join(x for x in r.stdout.split() if len(x) <= 8 and ':' not in x)}")
    lignes.append(f"{'dossier':<10} {PROD_DIR} ({'présent' if PROD_DIR.is_dir() else 'ABSENT'})")
    lignes.append(f"{'limites':<10} {MAX_OCTETS // 1048576} Mo/fichier, {MAX_CARS} caractères, {MAX_LIGNES} lignes, "
                  f"{MAX_DIAPOS} diapositives, OCR {OCR_MAX_PAGES} pages / {OCR_DELAI} s")
    return "\n".join(lignes)


EXEMPLE_MD = """## Contexte
Document **de test** produit par *si-docs* ; mot de passe : CanariProd2610x

## Constats
- Sauvegarde Veeam : `VBR01` OK
  - 12 jobs actifs
- 1 VM sans job
1. Corriger
2. Vérifier

| Site | VM | Couverture |
|---|---|---|
| Site A | 42 | 97,5 |
| Site B | 12 | 100 |

> Notes : à présenter en comité SMSI.

```
Get-VBRJob | Select Name
```
"""


def selftest(dossier=None):
    """Crée chaque type de fichier dans un dossier TEMPORAIRE et le relit (python-docx, openpyxl, python-pptx)."""
    global PROD_DIR
    rc, ancien = 0, PROD_DIR
    tmpd = tempfile.mkdtemp(prefix="si-docs-test-", dir=dossier)
    PROD_DIR = pathlib.Path(tmpd)

    def ok(cond, msg):
        nonlocal rc
        print(f"  [{'OK' if cond else 'KO'}]  {msg}")
        rc |= 0 if cond else 1

    try:
        r = creer_docx("Rapport de test", EXEMPLE_MD, nom="../../etc/passwd", reference_doc="PRO_TEST_01",
                       version="1.0", sommaire=True)
        from docx import Document
        d = Document(r["chemin"])
        txt = "\n".join(p.text for p in d.paragraphs)
        ok(r["nom"] == "passwd.docx" and pathlib.Path(r["chemin"]).parent.parent == PROD_DIR,
           f"DOCX : nom assaini et rangé sous <date>/ ({r['reference']})")
        ok("Constats" in txt and len(d.tables) == 1 and d.tables[0].cell(1, 0).text == "Site A",
           "DOCX relu : titres, tableau")
        ok("CanariProd2610x" not in txt, "DOCX : secret expurgé")
        ok(ORGANISATION in d.sections[0].header.paragraphs[0].text, "DOCX : en-tête EXEMPLE")
        r2 = creer_docx("Rapport de test", "x", nom="passwd")
        ok(r2["nom"] == "passwd-2.docx", "jamais d'écrasement (suffixe -2)")

        r = creer_xlsx(json.dumps([{"nom": "Couverture/2026", "entetes": ["Site", "VM", "Taux", "Date"],
                                    "lignes": [["Site A", "42", "97,5", "2026-10-25"], ["Site B", 12, 1.0, ""],
                                               ["Calcul", "=SUM(B2:B3)", "=WEBSERVICE(\"http://x\")", ""]],
                                    "formats": {"C": "0.0%"}, "total": True}]), contenu=EXEMPLE_MD, titre="Test")
        from openpyxl import load_workbook
        wb = load_workbook(r["chemin"])
        ws = wb.worksheets[0]
        ok(ws.title == "Couverture-2026" and ws["B2"].value == 42 and ws["C2"].value == 97.5,
           "XLSX relu : feuille, nombres convertis")
        ok(ws["B4"].value == "=SUM(B2:B3)" and str(ws["C4"].value).startswith("'="),
           "XLSX : formule sûre conservée, WEBSERVICE neutralisée")
        ok(ws.freeze_panes == "A2" and ws["A1"].font.bold and isinstance(ws["D2"].value, dt.datetime),
           "XLSX : en-têtes figés, gras, dates")
        ok(len(wb.worksheets) == 2 and wb.worksheets[1]["A2"].value == "Site A", "XLSX : tableau Markdown → feuille")

        r = creer_csv(["Nom", "Valeur"], [["a", "=1+1"], ["b", "-5"], ["c", "é"]], nom="test")
        raw = pathlib.Path(r["chemin"]).read_bytes()
        ok(raw.startswith(b"\xef\xbb\xbf") and b"'=1+1" in raw and b";-5" in raw, "CSV : BOM, « ; », injection neutralisée")

        r = creer_pptx("Comité SMSI", "# Ordre du jour\n- Point 1\n  - détail\n- Point 2\n> Notes : parler lentement\n"
                       "## Chiffres\n| A | B |\n|---|---|\n| 1 | 2 |\n")
        from pptx import Presentation
        p = Presentation(r["chemin"])
        ok(len(p.slides) == 3 and p.slides[1].has_notes_slide and "lentement" in
           p.slides[1].notes_slide.notes_text_frame.text, "PPTX relu : 3 diapositives, notes")
        ok(any(s.has_table for s in p.slides[2].shapes), "PPTX : tableau")

        r = creer_markdown("Note", "Texte **gras**")
        ok(pathlib.Path(r["chemin"]).read_text().startswith("# Note"), "Markdown")

        r = creer_drawio("Flux de test", json.dumps({"noeuds": [
            {"id": "debut", "texte": "Départ <test>", "type": "start"},
            {"id": "choix", "texte": "Décision", "type": "decision"},
            {"id": "fin", "texte": "Fin", "type": "end"}],
            "liaisons": [{"de": "debut", "vers": "choix", "texte": "entrée"},
                          {"de": "choix", "vers": "fin", "texte": "oui"}]}), nom="flux")
        arbre = ET.parse(r["chemin"])
        ok(r["nom"] == "flux.drawio" and len(arbre.findall(".//mxCell[@vertex='1']")) == 3
           and len(arbre.findall(".//mxCell[@edge='1']")) == 2,
           "Draw.io : XML valide, 3 noeuds, 2 liaisons")
        b64 = contenu_base64(r["reference"])
        ok(b64["ok"] and b64["type"] == "application/vnd.jgraph.mxfile"
           and "Départ &lt;test&gt;" in pathlib.Path(r["chemin"]).read_text(encoding="utf-8"),
           "Draw.io : MIME de pièce jointe et échappement XML")

        ok(not formule_sure("=HYPERLINK(\"http://x\")") and not formule_sure("=[1]Feuil1!A1")
           and formule_sure("=IF(A1>0,SUM(B:B),0)") and formule_sure("=Feuille2!A1"), "liste blanche des formules")
        ok("http" not in html_sur('<img src="https://x/y.png"><script>alert(1)</script><p>ok</p>')
           and "<p>ok</p>" in html_sur("<p>ok</p>"), "nettoyage HTML")
        try:
            fichier_produit("../../etc/passwd")
            ok(False, "sortie du dossier refusée")
        except Refus:
            ok(True, "sortie du dossier refusée (contenu_base64)")
        if shutil.which("soffice"):
            try:
                r = creer_pdf("Rapport PDF", EXEMPLE_MD)
                ok(pathlib.Path(r["chemin"]).read_bytes()[:5] == b"%PDF-", "PDF (DOCX → LibreOffice)")
                r = creer_pdf("HTML", "<h1>Titre</h1><p>Paragraphe</p><img src='http://exemple.invalid/x.png'>",
                              source="html")
                ok(pathlib.Path(r["chemin"]).read_bytes()[:5] == b"%PDF-", "PDF (HTML nettoyé → LibreOffice)")
                src = PROD_DIR / dt.date.today().isoformat() / "passwd.docx"
                r = convertir_format(src, "odt")
                ok(r["nom"].endswith(".odt"), "conversion DOCX → ODT")
            except Refus as e:
                ok(False, f"LibreOffice : {e}")
        else:
            print("  [..]  LibreOffice absent : PDF et conversions non testés")
        if shutil.which("ocrmypdf"):
            print("  [..]  ocrmypdf présent : tester avec « si-docs ocr <fichier> » (docs/production.md)")
        else:
            print("  [..]  ocrmypdf absent : OCR non testé (installé par l'étape 64)")
    finally:
        PROD_DIR = ancien
        if dossier is None:
            shutil.rmtree(tmpd, ignore_errors=True)
        else:
            print(f"  [..]  fichiers de test conservés dans {tmpd}")
    return rc



def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"):
        sys.exit(__doc__)
    if a[0] == "verifier":
        print(verifier())
    elif a[0] == "selftest":
        sys.exit(selftest(a[a.index("--dossier") + 1] if "--dossier" in a else None))
    elif a[0] == "purger":
        print(f"{purger(int(a[1]) if len(a) > 1 else RETENTION)} fichier(s) supprimé(s) de {PROD_DIR}")
    elif a[0] == "lister":
        for f in lister(int(a[1]) if len(a) > 1 else 7):
            print(f"{f['date']}  {f['taille']:>10}  {f['reference']}")
    elif a[0] == "ocr" and len(a) > 1:
        print(json.dumps(ocr(a[1]), ensure_ascii=False, indent=1))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
