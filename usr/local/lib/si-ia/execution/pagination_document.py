#!/opt/si-ia/venv/bin/python
"""Mesure une variante compacte sans modifier texte, tableaux ou médias."""
import hashlib,json,re,shutil,subprocess,sys,tempfile,zipfile
from pathlib import Path
from xml.etree import ElementTree as ET
from docx import Document

def content_fingerprint(path):
    with zipfile.ZipFile(path) as archive:
        tree=ET.fromstring(archive.read('word/document.xml'))
        return ([node.text for node in tree.iter('{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t')],
                {name:hashlib.sha256(archive.read(name)).hexdigest() for name in archive.namelist() if name.startswith('word/media/')},
                len(list(tree.iter('{http://schemas.openxmlformats.org/wordprocessingml/2006/main}tbl'))))

def fit(source,target,destination):
    if not 1<=target<=500: raise ValueError('Cible de 1 à 500 pages requise')
    source=Path(source);destination=Path(destination);destination.mkdir(parents=True,exist_ok=True)
    fingerprint=content_fingerprint(source)
    tolerance=max(1,round(target*.04));trials=[];low,high=1.0,1.5;best=None
    with tempfile.TemporaryDirectory(prefix='pagination-',dir=destination) as temporary:
        work=Path(temporary)
        for index in range(8):
            spacing=1.1 if index==0 else round((low+high)/2,4)
            document=Document(source);document.styles['Normal'].paragraph_format.line_spacing=spacing
            candidate=work/f'candidate-{index}.docx';document.save(candidate)
            if content_fingerprint(candidate)!=fingerprint:raise RuntimeError('Le contenu DOCX a changé')
            profile=work/f'profile-{index}'
            run=subprocess.run(['/usr/bin/libreoffice','-env:UserInstallation='+profile.as_uri(),'--headless','--convert-to','pdf','--outdir',str(work),str(candidate)],capture_output=True,text=True,timeout=60)
            pdf=candidate.with_suffix('.pdf')
            if run.returncode or not pdf.is_file():raise RuntimeError('Conversion PDF de la variante impossible')
            info=subprocess.run(['/usr/bin/pdfinfo',str(pdf)],capture_output=True,text=True,check=True,timeout=15)
            match=re.search(r'^Pages:\s+(\d+)',info.stdout,re.M)
            if not match:raise RuntimeError('Pagination non mesurable')
            pages=int(match[1]);trials.append({'interligne':spacing,'pages':pages})
            if best is None or abs(pages-target)<abs(best['pages']-target):
                best={'pages':pages,'cible':target,'interligne':spacing,'dans_tolerance':abs(pages-target)<=tolerance,'contenu_conserve':True}
                shutil.copy2(candidate,work/'best.docx');shutil.copy2(pdf,work/'best.pdf')
            if pages==target:break
            if pages>target:high=spacing
            else:low=spacing
        best['essais']=trials
        if best['dans_tolerance']:
            for ext in ('docx','pdf'):
                path=destination/('variante.'+ext)
                if path.exists():raise ValueError('Destination existante')
                shutil.copy2(work/('best.'+ext),path);best[ext]=str(path)
        return best

if __name__=='__main__':print(json.dumps(fit(sys.argv[1],int(sys.argv[2]),sys.argv[3]),ensure_ascii=False))
