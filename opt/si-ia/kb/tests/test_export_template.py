"""Tests d'intégration : ouvrir les DOCX réellement exportés et vérifier leur structure."""
import subprocess
import tempfile
import unittest
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.shared import Cm

PYTHON = '/opt/si-ia/venv/bin/python'
EXPORTER = '/usr/local/lib/si-ia/execution/export_document.py'


class TemplateExportTests(unittest.TestCase):
    def test_inline_styles_links_and_numbered_lists(self):
        self.source.write_text(
            '# Titre **important**\n\n'
            'Texte **en gras** et *italique* et `commande` avec \\*étoiles\\*.\n\n'
            '1. Premier **élément**\n2. Deuxième élément\n\n'
            '[Source](https://example.org/article)\n\n'
            '| Champ | Valeur |\n|---|---|\n| **Libellé** | *Description* |\n')
        result = subprocess.run([PYTHON, '-I', EXPORTER, str(self.source), str(self.output)],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        doc = Document(self.output)
        text = next(p for p in doc.paragraphs if p.text.startswith('Texte '))
        self.assertTrue(next(r for r in text.runs if r.text == 'en gras').bold)
        self.assertTrue(next(r for r in text.runs if r.text == 'italique').italic)
        self.assertEqual(next(r for r in text.runs if r.text == 'commande').font.name, 'Consolas')
        self.assertIn('*étoiles*', text.text)
        numbered = [p for p in doc.paragraphs if p.style.name == 'List Number']
        self.assertEqual(len(numbered), 2)
        self.assertEqual(numbered[0].text, 'Premier élément')
        self.assertTrue(next(r for r in numbered[0].runs if r.text == 'élément').bold)
        self.assertIn('Source (https://example.org/article)', [p.text for p in doc.paragraphs])
        self.assertEqual(doc.tables[0].cell(1, 0).text, 'Libellé')
        self.assertTrue(next(r for r in doc.tables[0].cell(1, 0).paragraphs[0].runs if r.text).bold)
        self.assertTrue(next(r for r in doc.tables[0].cell(1, 1).paragraphs[0].runs if r.text).italic)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='si-template-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'source.md'
        self.template = self.root / 'modele.docx'
        self.output = self.root / 'resultat.docx'
        self.source.write_text('# Contenu produit\n\n| A | B |\n|---|---|\n| 1 | OK |\n\n```dot\ndigraph G { A -> B; }\n```\n')

    def export(self):
        return subprocess.run([PYTHON, '-I', EXPORTER, str(self.source), str(self.output), str(self.template)],
                              capture_output=True, text=True, timeout=30)

    def model(self, anchor=True):
        doc = Document()
        doc.sections[0].left_margin = Cm(3)
        doc.sections[0].header.paragraphs[0].text = 'COUVERTURE'
        doc.add_paragraph('PAGE DE GARDE')
        section = doc.add_section(WD_SECTION.NEW_PAGE)
        section.left_margin = Cm(2)
        section.header.is_linked_to_previous = False
        section.header.paragraphs[0].text = 'CORPS'
        doc.add_paragraph('{{SI_AUTO_CONTENU}}' if anchor else 'Sans repère')
        doc.add_paragraph('ANNEXE MODELE')
        doc.save(self.template)
        return Document(self.template)

    def test_anchor_preserves_sections_layout_and_places_all_blocks(self):
        before = self.model()
        run = self.export()
        self.assertEqual(run.returncode, 0, run.stderr)
        after = Document(self.output)
        self.assertEqual(len(after.sections), 2)
        self.assertEqual([s.left_margin for s in after.sections], [s.left_margin for s in before.sections])
        self.assertEqual([s.header.paragraphs[0].text for s in after.sections], ['COUVERTURE', 'CORPS'])
        texts = [p.text for p in after.paragraphs]
        self.assertNotIn('{{SI_AUTO_CONTENU}}', texts)
        self.assertLess(texts.index('PAGE DE GARDE'), texts.index('Contenu produit'))
        self.assertLess(texts.index('Contenu produit'), texts.index('ANNEXE MODELE'))
        self.assertEqual(len(after.tables), 1)
        self.assertEqual(after.tables[0].cell(1, 1).text, 'OK')
        self.assertEqual(len(after.inline_shapes), 1)
        body = list(after._element.body)
        annex = next(p._p for p in after.paragraphs if p.text == 'ANNEXE MODELE')
        self.assertLess(body.index(after.tables[0]._tbl), body.index(annex))
        image_paragraph = after.inline_shapes[0]._inline.xpath('ancestor::w:p')[0]
        self.assertLess(body.index(image_paragraph), body.index(annex))

    def test_multisection_without_anchor_is_not_silently_flattened(self):
        self.model(anchor=False)
        run = self.export()
        self.assertNotEqual(run.returncode, 0)
        self.assertIn('plusieurs sections', run.stderr)
        self.assertFalse(self.output.exists())

    def test_single_section_without_anchor_keeps_previous_export_behavior(self):
        doc = Document()
        doc.add_paragraph('ANCIEN CORPS')
        doc.save(self.template)
        run = self.export()
        self.assertEqual(run.returncode, 0, run.stderr)
        after = Document(self.output)
        self.assertEqual(len(after.sections), 1)
        self.assertNotIn('ANCIEN CORPS', [p.text for p in after.paragraphs])
        self.assertEqual(len(after.tables), 1)

    def test_vertical_diagram_fits_the_usable_page(self):
        doc=Document();doc.sections[0].left_margin=Cm(4);doc.sections[0].right_margin=Cm(4);doc.save(self.template)
        self.source.write_text('```dot\ndigraph G { A -> B -> C -> D -> E -> F -> G -> H -> I -> J; }\n```\n')
        run=self.export();self.assertEqual(run.returncode,0,run.stderr)
        after=Document(self.output);section=after.sections[0];shape=after.inline_shapes[0]
        self.assertLessEqual(shape.width,section.page_width-section.left_margin-section.right_margin)
        self.assertLessEqual(shape.height,section.page_height-section.top_margin-section.bottom_margin-Cm(2))

    def test_anchor_uses_its_section_margins_even_before_later_sections(self):
        doc=Document();first=doc.sections[0];first.left_margin=Cm(5);first.right_margin=Cm(5)
        doc.add_paragraph('{{SI_AUTO_CONTENU}}')
        later=doc.add_section(WD_SECTION.NEW_PAGE);later.left_margin=Cm(1);later.right_margin=Cm(1)
        doc.add_paragraph('ANNEXE');doc.save(self.template)
        run=self.export();self.assertEqual(run.returncode,0,run.stderr)
        after=Document(self.output);first=after.sections[0]
        self.assertLessEqual(sum(c.width for c in after.tables[0].columns),first.page_width-first.left_margin-first.right_margin)
        self.assertLessEqual(after.inline_shapes[0].width,first.page_width-first.left_margin-first.right_margin)


if __name__ == '__main__':
    unittest.main()
