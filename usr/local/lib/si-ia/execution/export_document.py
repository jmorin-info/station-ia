#!/opt/si-ia/venv/bin/python
"""Export DOCX depuis Markdown, avec rendu local et borné des blocs Graphviz/DOT."""
import hashlib
import re
import resource
import subprocess
import sys
import tempfile
from pathlib import Path

from docx import Document
from docx.image.image import Image as DocxImage
from docx.shared import Cm, Pt
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from markdown_it import MarkdownIt

INLINE = MarkdownIt()


def render_inline(paragraph, text):
    """Conserver la mise en forme Markdown sans charger de ressource distante."""
    bold = italic = 0
    links = []
    for token in INLINE.parseInline(text)[0].children or []:
        if token.type == 'strong_open':
            bold += 1
        elif token.type == 'strong_close':
            bold = max(0, bold - 1)
        elif token.type == 'em_open':
            italic += 1
        elif token.type == 'em_close':
            italic = max(0, italic - 1)
        elif token.type == 'link_open':
            links.append(token.attrGet('href') or '')
        elif token.type == 'link_close':
            url = links.pop() if links else ''
            if url:
                paragraph.add_run(' (' + url + ')')
        elif token.type == 'hardbreak':
            paragraph.add_run().add_break()
        else:
            content = ' ' if token.type == 'softbreak' else token.content
            run = paragraph.add_run(content)
            if bold:
                run.bold = True
            if italic:
                run.italic = True
            if token.type == 'code_inline':
                run.font.name = 'Consolas'


def render_dot(source: str, work: Path) -> Path:
    """Rend un diagramme DOT sans shell, accès réseau ni inclusion de fichiers."""
    if len(source.encode("utf-8")) > 64 * 1024:
        raise ValueError("diagramme DOT supérieur à 64 Kio")
    # Les attributs permettant de charger des ressources externes ou de créer
    # des liens sont refusés. Seul le texte DOT fourni dans ce bloc est utilisé.
    forbidden = re.compile(r"(?i)\b(image|shapefile|stylesheet|href|URL|imagepath)\s*=")
    if forbidden.search(source) or re.search(r"(?i)\b(include|load)\s*\(", source):
        raise ValueError("attribut DOT externe ou lien refusé")
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()[:16]
    target = work / (digest + ".png")
    def limites():
        resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
        resource.setrlimit(resource.RLIMIT_AS, (768 * 1024 * 1024, 768 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024 * 1024, 8 * 1024 * 1024))
    run = subprocess.run(
        ["/usr/bin/dot", "-Tpng", "-o", str(target)], input=source,
        capture_output=True, text=True, timeout=20, check=False,
        cwd=str(work), env={"PATH": "/usr/bin:/bin", "HOME": str(work), "LANG": "C.UTF-8"},
        preexec_fn=limites,
    )
    if run.returncode or not target.is_file() or target.stat().st_size > 8 * 1024 * 1024:
        target.unlink(missing_ok=True)
        raise ValueError((run.stderr or "rendu DOT indisponible")[-500:])
    return target


def table_cells(line: str) -> list[str]:
    protected = line.replace(r"\|", "\u0000")
    cells = protected.strip().strip("|").split("|")
    return [cell.replace("\u0000", "|").strip() for cell in cells]


def table_separator(line: str) -> list[str] | None:
    cells = table_cells(line)
    if len(cells) < 2 or any(not re.fullmatch(r":?-{3,}:?", cell.replace(" ", "")) for cell in cells):
        return None
    return cells


def table_alignment(separator: str) -> int:
    cell = separator.replace(" ", "")
    if cell.startswith(":") and cell.endswith(":"):
        return 1
    if cell.endswith(":"):
        return 2
    return 0


def plain_cell(value: str) -> str:
    value = re.sub(r"\[([^]]+)\]\([^)]*\)", r"\1", value)
    value = re.sub(r"[*_]{1,2}([^*_]+)[*_]{1,2}", r"\1", value)
    return value.replace("`", "").strip()


source, destination = sys.argv[1:3]
template = Path(sys.argv[3]) if len(sys.argv) > 3 else None
text = Path(source).read_text(encoding="utf-8")
d = Document(str(template)) if template else Document()
insertion_index = None
layout_section = d.sections[-1]
original_elements = set()
template_table = None
if template:
    body = d._element.body
    anchors = [p for p in d.paragraphs if p.text.strip() == "{{SI_AUTO_CONTENU}}"]
    if len(anchors) > 1:
        raise ValueError("Le modèle doit contenir un seul repère {{SI_AUTO_CONTENU}}.")
    if d.tables:
        # Le tableau le plus proche du repère fournit le style et les proportions,
        # avant toute suppression du corps d’un modèle simple.
        template_table = (min(d.tables, key=lambda table: abs(body.index(table._tbl) - body.index(anchors[0]._p)))
                          if anchors else d.tables[0])
    if anchors:
        # Preserve the template's paragraphs and section breaks. Generated blocks
        # are moved to the anchor after rendering, including tables and pictures.
        anchor = anchors[0]._p
        if anchor.getparent() is not body:
            raise ValueError("Le repère doit être un paragraphe du corps du document.")
        if anchor.xpath("./w:pPr/w:sectPr"):
            raise ValueError("Placer le repère dans un paragraphe distinct du saut de section.")
        insertion_index = body.index(anchor)
        # La section se termine par son sectPr ; le repère peut précéder d'autres sections.
        for element in list(body)[insertion_index:]:
            endings = [element] if element.tag == qn('w:sectPr') else element.xpath('./w:pPr/w:sectPr')
            if endings:
                layout_section = next(section for section in d.sections if section._sectPr is endings[0])
                break
        body.remove(anchor)
        original_elements = set(body)
    else:
        if len(d.sections) > 1:
            raise ValueError("Modèle à plusieurs sections : ajouter un paragraphe {{SI_AUTO_CONTENU}} à l'emplacement du contenu généré.")
        for child in list(body):
            if child.tag != qn("w:sectPr"):
                body.remove(child)
if not template:
    section = d.sections[0]
    section.top_margin = section.bottom_margin = section.left_margin = section.right_margin = Cm(2.5)
    style = d.styles["Normal"]
    style.font.name = "Times New Roman"
    style.font.size = Pt(12)
    style.paragraph_format.line_spacing = 1.5
    props = style.element.get_or_add_rPr()
    lang = OxmlElement("w:lang")
    lang.set(qn("w:val"), "fr-FR")
    props.append(lang)

paragraph = []
fence = None
code = []
lines = text.splitlines()
with tempfile.TemporaryDirectory(prefix="si-docx-dot-") as temp:
    work = Path(temp)

    def flush():
        if paragraph:
            render_inline(d.add_paragraph(), " ".join(paragraph))
            paragraph.clear()

    def flush_code(language, lines):
        body = "\n".join(lines)
        if language.lower() in {"dot", "graphviz"}:
            try:
                image = render_dot(body, work)
                flush()
                p = d.add_paragraph()
                p.alignment = 1
                probe = DocxImage.from_file(str(image))
                max_width = min(Cm(15.5), layout_section.page_width - layout_section.left_margin - layout_section.right_margin)
                max_height = layout_section.page_height - layout_section.top_margin - layout_section.bottom_margin - Cm(2)
                if max_width <= 0 or max_height <= 0:
                    raise ValueError('marges du modèle sans espace disponible pour le schéma')
                # Conserver la taille naturelle des petits schémas et borner les grands sur les deux axes.
                scale = min(1.0, max_width / probe.width, max_height / probe.height)
                p.add_run().add_picture(str(image), width=int(probe.width * scale), height=int(probe.height * scale))
                return
            except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
                d.add_paragraph("[Diagramme DOT non rendu : " + str(exc)[:240] + "]", style="Quote")
                return
        for line in lines:
            p = d.add_paragraph()
            p.paragraph_format.line_spacing = 1.0
            run = p.add_run(line or " ")
            run.font.name = "Consolas"
            run.font.size = Pt(9)

    def add_table(rows, alignments):
        if not rows:
            return
        columns = len(rows[0])
        table = d.add_table(rows=0, cols=columns)
        if template_table is not None:
            table.style = template_table.style
        elif not template:
            try:
                table.style = "Table Grid"
            except KeyError:
                pass
        table.autofit = False
        available = layout_section.page_width - layout_section.left_margin - layout_section.right_margin
        weights = ([int(column.width or 0) for column in template_table.columns]
                   if template_table is not None and len(template_table.columns) == columns else [])
        if len(weights) != columns or any(weight <= 0 for weight in weights):
            weights = [1] * columns
        widths = [available * weight // sum(weights) for weight in weights]
        widths[-1] += available - sum(widths)
        for column, width in zip(table.columns, widths):
            column.width = width
        for row_index, values in enumerate(rows):
            row = table.add_row()
            tr_pr = row._tr.get_or_add_trPr()
            tr_pr.append(OxmlElement("w:cantSplit"))
            for column_index, cell in enumerate(row.cells):
                cell.width = widths[column_index]
                cell.text = ""
                if not template:
                    cell.vertical_alignment = 1
                p = cell.paragraphs[0]
                p.alignment = alignments[column_index]
                if not template:
                    p.paragraph_format.space_after = Pt(0)
                render_inline(p, values[column_index])
                if not template:
                    for run in p.runs:
                        run.font.name = "Arial"
                        run.font.size = Pt(9)
                        if row_index == 0:
                            run.bold = True
                    if row_index == 0:
                        tc_pr = cell._tc.get_or_add_tcPr()
                        shading = OxmlElement("w:shd")
                        shading.set(qn("w:fill"), "D9EAF7")
                        tc_pr.append(shading)
        header_props = table.rows[0]._tr.get_or_add_trPr()
        repeat_header = OxmlElement("w:tblHeader")
        repeat_header.set(qn("w:val"), "true")
        header_props.append(repeat_header)

    index = 0
    while index < len(lines):
        if fence is None and index + 1 < len(lines) and "|" in lines[index]:
            separator = table_separator(lines[index + 1])
            if separator is not None:
                flush()
                header = table_cells(lines[index])
                if len(header) == len(separator):
                    rows = [header]
                    alignments = [table_alignment(x) for x in separator]
                    index += 2
                    while index < len(lines) and "|" in lines[index]:
                        cells = table_cells(lines[index])
                        if len(cells) != len(header):
                            break
                        rows.append(cells)
                        index += 1
                    add_table(rows, alignments)
                    continue
        raw = lines[index]
        index += 1
        line = raw.rstrip()
        fm = re.match(r"^\s*```\s*([\w+-]*)\s*$", line)
        if fm:
            if fence is None:
                flush()
                fence = fm.group(1) or "text"
                code = []
            else:
                flush_code(fence, code)
                fence, code = None, []
            continue
        if fence is not None:
            code.append(line)
            continue
        line = line.strip()
        if not line:
            flush()
            continue
        m = re.match(r"^(#{1,6})\s+(.+)$", line)
        if m:
            flush()
            render_inline(d.add_heading('', min(len(m.group(1)), 4)), m.group(2))
            continue
        if line.startswith("- "):
            flush()
            render_inline(d.add_paragraph(style="List Bullet"), line[2:])
            continue
        numbered = re.match(r"^\d+[.)]\s+(.+)$", line)
        if numbered:
            flush()
            render_inline(d.add_paragraph(style="List Number"), numbered.group(1))
            continue
        if line.startswith("> "):
            flush()
            render_inline(d.add_paragraph(style="Quote"), line[2:])
            continue
        paragraph.append(line)
    if fence is not None:
        flush_code(fence, code)
    flush()
    if insertion_index is not None:
        body = d._element.body
        generated = [element for element in body if element not in original_elements]
        for offset, element in enumerate(generated):
            body.remove(element)
            body.insert(insertion_index + offset, element)
    d.save(destination)
