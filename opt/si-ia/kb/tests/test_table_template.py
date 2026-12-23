import subprocess,tempfile,unittest
from pathlib import Path
from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.style import WD_STYLE_TYPE
from docx.shared import Pt
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
import os
EXPORTER=os.environ.get('SI_TEST_EXPORTER','/usr/local/lib/si-ia/execution/export_document.py')
class TablesModele(unittest.TestCase):
 def test_table_style_and_typography_follow_template(self):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td);model=root/'modele.docx';md=root/'texte.md';out=root/'resultat.docx'
   document=Document();document.styles['Normal'].font.name='Liberation Serif';document.styles['Normal'].font.size=Pt(11)
   custom=document.styles.add_style('EXEMPLE Tableau',WD_STYLE_TYPE.TABLE);custom.font.name='Liberation Serif';custom.font.size=Pt(11)
   shd=OxmlElement('w:shd');shd.set(qn('w:fill'),'E2F0D9')
   properties=OxmlElement('w:tblPr');properties.append(shd);custom.element.append(properties)
   sample=document.add_table(rows=2,cols=2);sample.style=custom;sample.columns[0].width=1000000;sample.columns[1].width=3000000;sample.cell(0,0).text='Entête modèle';sample.cell(1,0).text='Corps modèle'
   document.add_paragraph('{{SI_AUTO_CONTENU}}');document.save(model)
   md.write_text('# Validation\n\n| Objet | Valeur |\n|---|---|\n| Texte **important** | 42 |\n')
   result=subprocess.run(['/opt/si-ia/venv/bin/python','-I',EXPORTER,str(md),str(out),str(model)],capture_output=True,text=True,timeout=30)
   self.assertEqual(result.returncode,0,result.stderr)
   output=Document(out);generated=output.tables[-1]
   self.assertEqual(generated.style.name,'EXEMPLE Tableau')
   self.assertAlmostEqual(generated.columns[1].width/generated.columns[0].width,3,delta=0.01)
   self.assertEqual(generated.cell(1,0).text,'Texte important')
   self.assertNotIn('Arial',generated._tbl.xml)
   self.assertNotIn('D9EAF7',generated._tbl.xml)
   self.assertFalse(any(run.font.size==Pt(9) for row in generated.rows for cell in row.cells for paragraph in cell.paragraphs for run in paragraph.runs))
   self.assertTrue(next(run for run in generated.cell(1,0).paragraphs[0].runs if run.text=='important').bold)
 def test_template_without_example_uses_word_default(self):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td);model=root/'modele.docx';md=root/'texte.md';out=root/'resultat.docx';document=Document()
   document.styles['Normal'].font.name='Liberation Serif';document.styles['Normal'].font.size=Pt(11);document.save(model)
   md.write_text('| Objet | Valeur |\n|---|---|\n| Texte | 42 |\n')
   result=subprocess.run(['/opt/si-ia/venv/bin/python','-I',EXPORTER,str(md),str(out),str(model)],capture_output=True,text=True,timeout=30)
   self.assertEqual(result.returncode,0,result.stderr);table=Document(out).tables[0]
   self.assertNotIn('Arial',table._tbl.xml);self.assertNotIn('D9EAF7',table._tbl.xml)
 def test_default_header_has_one_shading_per_cell_body_none(self):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td);md=root/'texte.md';out=root/'resultat.docx'
   md.write_text('| **Objet** témoin | Valeur |\n|---|---|\n| Texte | 42 |\n')
   result=subprocess.run(['/opt/si-ia/venv/bin/python','-I',EXPORTER,str(md),str(out)],capture_output=True,text=True,timeout=30)
   self.assertEqual(result.returncode,0,result.stderr);table=Document(out).tables[0]
   for cell in table.rows[0].cells:self.assertEqual(len(cell._tc.xpath('./w:tcPr/w:shd')),1)
   for cell in table.rows[1].cells:self.assertEqual(len(cell._tc.xpath('./w:tcPr/w:shd')),0)
 def test_nearest_example_to_anchor_is_selected(self):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td);model=root/'modele.docx';md=root/'texte.md';out=root/'resultat.docx';document=Document()
   cover=document.add_table(rows=1,cols=2);cover.style='Table Grid';document.add_paragraph('Couverture')
   document.add_section(WD_SECTION.NEW_PAGE)
   custom=document.styles.add_style('Style Tableau Corps',WD_STYLE_TYPE.TABLE)
   body=document.add_table(rows=1,cols=2);body.style=custom
   document.add_paragraph('{{SI_AUTO_CONTENU}}');document.save(model)
   md.write_text('| Objet | Valeur |\n|---|---|\n| Texte | 42 |\n')
   result=subprocess.run(['/opt/si-ia/venv/bin/python','-I',EXPORTER,str(md),str(out),str(model)],capture_output=True,text=True,timeout=30)
   self.assertEqual(result.returncode,0,result.stderr);output=Document(out)
   self.assertEqual(output.tables[0].style.name,'Table Grid');self.assertEqual(output.tables[-1].style.name,'Style Tableau Corps')
if __name__=='__main__':unittest.main(verbosity=2)
