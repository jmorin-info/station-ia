import json,sys,tempfile,unittest,subprocess
from PIL import Image,ImageFont
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree as ET
sys.path.insert(0,'/opt/si-ia/kb')
import si_docs as docs

class DrawioLayout(unittest.TestCase):
    def nodes(self):
        return [('start','Demande','start',None,None,None),
                ('decision','Validation nécessaire avant toute modification de production','decision',None,None,None),
                ('yes','Appliquer puis vérifier le résultat et conserver les preuves','process',None,None,None),
                ('no','Diagnostic de lecture uniquement','process',None,None,None)]
    def links(self):return [('start','decision',''),('decision','yes','Oui'),('decision','no','Non')]
    def test_topology_and_no_overlap(self):
        positions=docs._disposition_drawio(self.nodes(),self.links(),'TB')
        self.assertLess(positions['start'][1],positions['decision'][1])
        self.assertLess(positions['decision'][1],positions['yes'][1])
        boxes=list(positions.values())
        for i,a in enumerate(boxes):
            for b in boxes[i+1:]:
                overlap=min(a[0]+a[2],b[0]+b[2])>max(a[0],b[0]) and min(a[1]+a[3],b[1]+b[3])>max(a[1],b[1])
                self.assertFalse(overlap)
    def test_long_labels_and_pinned_positions(self):
        nodes=[('a','Texte long à lire sans être coupé. '*6,'process',20,35,None)]
        box=docs._disposition_drawio(nodes,[])['a']
        self.assertEqual(box[:2],(20,35))
        self.assertGreater(box[3],76)
        self.assertIn('\n',box[4])
    def test_drawio_xml_remains_editable(self):
        payload={'noeuds':[dict(zip(('id','texte','type','x','y','couleur'),node)) for node in self.nodes()],
                 'liaisons':[{'de':a,'vers':b,'texte':t} for a,b,t in self.links()]}
        with tempfile.TemporaryDirectory() as root,patch.object(docs,'PROD_DIR',Path(root)):
            result=docs.creer_drawio('Validation du flux',json.dumps(payload),'flux')
            tree=ET.parse(result['chemin'])
            self.assertEqual(len(tree.findall('.//mxCell[@vertex="1"]')),4)
            self.assertEqual(len(tree.findall('.//mxCell[@edge="1"]')),3)
            decision=tree.find('.//mxCell[@id="decision"]/mxGeometry')
            self.assertGreaterEqual(float(decision.get('height')),130)

    def test_previews_match_nodes_links_labels_and_positions(self):
        ns={'s':'http://www.w3.org/2000/svg'}
        for orientation in ('TB','LR'):
            with self.subTest(orientation=orientation), tempfile.TemporaryDirectory() as root,patch.object(docs,'PROD_DIR',Path(root)):
                payload={'orientation':orientation,'noeuds':[dict(zip(('id','texte','type','x','y','couleur'),node)) for node in self.nodes()],
                         'liaisons':[{'de':a,'vers':b,'texte':t} for a,b,t in self.links()]}
                result=docs.creer_drawio('Validation',json.dumps(payload),'flux')
                self.assertEqual({p['type'] for p in result['apercus']},{'image/png','image/svg+xml'})
                previews={Path(p['chemin']).suffix:p for p in result['apercus']}
                svg=ET.parse(previews['.svg']['chemin'])
                graph=ET.parse(result['chemin'])
                nodes={c.get('id'):c for c in graph.findall('.//mxCell[@vertex="1"]')}
                snodes=svg.findall('.//s:g[@class="node"]',ns)
                self.assertEqual(len(snodes),len(nodes))
                offsets=[]
                for g in snodes:
                    ident=g.find('s:title',ns).text
                    self.assertEqual([t.text for t in g.findall('s:text',ns)],nodes[ident].get('value').splitlines())
                    ellipse=g.find('s:ellipse',ns); polygon=g.find('s:polygon',ns)
                    if ellipse is not None:
                        x=float(ellipse.get('cx'));y=float(ellipse.get('cy'))
                    else:
                        points=[tuple(map(float,p.split(','))) for p in polygon.get('points').split()]
                        x=(min(v[0] for v in points)+max(v[0] for v in points))/2
                        y=(min(v[1] for v in points)+max(v[1] for v in points))/2
                    geo=nodes[ident].find('mxGeometry')
                    offsets.append((x-(float(geo.get('x'))+float(geo.get('width'))/2)*.75,
                                    y-(float(geo.get('y'))+float(geo.get('height'))/2)*.75))
                self.assertLess(max(x[0] for x in offsets)-min(x[0] for x in offsets),2)
                self.assertLess(max(x[1] for x in offsets)-min(x[1] for x in offsets),2)
                self.assertEqual(len(svg.findall('.//s:g[@class="edge"]',ns)),len(self.links()))
                with Image.open(previews['.png']['chemin']) as image:
                    self.assertEqual(image.format,'PNG');self.assertLessEqual(max(image.size),6000);image.verify()

    def test_measured_labels_have_horizontal_padding(self):
        nodes=[('group','Regrouper avec provenance de chaque fichier','process',None,None,None)]
        box=docs._disposition_drawio(nodes,[])['group']
        font=ImageFont.truetype('DejaVuSans.ttf',14)
        self.assertGreaterEqual(box[2],max(font.getlength(line) for line in box[4].splitlines())+28)

    def test_preview_failure_preserves_editable_file(self):
        with tempfile.TemporaryDirectory() as root,patch.object(docs,'PROD_DIR',Path(root)),patch.object(docs,'_apercus_drawio',side_effect=OSError('synthetic renderer unavailable')):
            result=docs.creer_drawio('Validation',json.dumps({'noeuds':[{'id':'a','texte':'Test'}]}),'flux')
            self.assertTrue(Path(result['chemin']).is_file())
            self.assertEqual(result['apercus'],[])
            self.assertIn('avertissement_apercus',result)

    def test_pinned_geometry_preserved_without_misleading_preview(self):
        with tempfile.TemporaryDirectory() as root,patch.object(docs,'PROD_DIR',Path(root)):
            result=docs.creer_drawio('Validation',json.dumps({'noeuds':[{'id':'a','texte':'Test','x':40,'y':90}]}),'flux')
            geo=ET.parse(result['chemin']).find('.//mxCell[@id="a"]/mxGeometry')
            self.assertEqual((geo.get('x'),geo.get('y')),('40','90'))
            self.assertEqual(result['apercus'],[])
            self.assertIn('coordonnées',result['avertissement_apercus'])

    def test_markup_labels_remain_plain_data(self):
        text='<script>alert("test")</script> ; a -> b'
        with tempfile.TemporaryDirectory() as root,patch.object(docs,'PROD_DIR',Path(root)):
            result=docs.creer_drawio('Validation',json.dumps({'noeuds':[{'id':'a','texte':text}]}),'flux')
            svg=ET.parse(next(p['chemin'] for p in result['apercus'] if p['type']=='image/svg+xml'))
            ns={'s':'http://www.w3.org/2000/svg'}
            self.assertEqual(len(svg.findall('.//s:g[@class="node"]',ns)),1)
            self.assertEqual(svg.findall('.//s:script',ns),[])
            self.assertIn('alert', ''.join(t.text or '' for t in svg.findall('.//s:text',ns)))

if __name__=='__main__':unittest.main()
