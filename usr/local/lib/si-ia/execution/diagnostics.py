#!/usr/bin/python3
"""Diagnostics root préautorisés en lecture seule. Aucune commande fournie n'est exécutée."""
import base64,fnmatch,json,os,re,sys,time
from pathlib import Path
def rechercher(encoded):
 d=json.loads(base64.b64decode(encoded,validate=True))
 root=Path(str(d.get('racine','/'))).resolve(strict=True)
 motif=str(d.get('motif','')).strip()
 if not root.is_dir() or not root.is_absolute() or not motif or len(motif)>200:raise ValueError('racine et motif de nom requis')
 limit=max(1,min(int(d.get('limite',20)),200))
 results=[];errors=[];visited=0;start=time.monotonic();partial=False
 for current,dirs,files in os.walk(root,topdown=True,onerror=lambda e:errors.append(str(e)[:120]),followlinks=False):
  visited+=1
  dirs[:]=sorted(x for x in dirs if (Path(current)/x).as_posix() not in ('/proc','/sys','/dev','/run') and not (Path(current)/x).is_mount())
  for name in sorted(files+dirs):
   if fnmatch.fnmatchcase(name.lower(),motif.lower()):
    results.append(str(Path(current)/name))
    if len(results)>=limit:partial=True;break
  if partial or time.monotonic()-start>15 or visited>=100000:
   partial=True;break
 while len(json.dumps(results,ensure_ascii=False))>8000:
  results.pop();partial=True
 return {'statut':'recherche_effectuee','uid_effectif':os.geteuid(),'racine':str(root),'motif':motif,
         'resultats':results,'nombre':len(results),'partiel':partial,'repertoires_parcourus':visited,
         'duree_s':round(time.monotonic()-start,3),'lecture_seule':True,
         'note':'Recherche de noms uniquement ; /proc, /sys, /dev, /run et sous-montages ignorés. Aucun contenu secret lu.'}
if __name__=='__main__':
 try:print(json.dumps(rechercher(sys.argv[1]),ensure_ascii=False))
 except Exception as e:print(json.dumps({'erreur':str(e)}));sys.exit(1)
