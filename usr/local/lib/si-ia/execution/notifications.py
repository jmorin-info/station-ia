#!/usr/bin/python3
"""Livraison persistante de fichiers et d'état dans la conversation propriétaire."""
import base64,datetime,fcntl,hashlib,importlib.util,json,os,re,subprocess,sys,time
from pathlib import Path
ROOT=Path('/var/lib/si-ia/execution-notifications')
HERE=Path(__file__).resolve().parent
WORK=Path('/srv/si-kb/99_ADMIN/production/echange/travaux')
FINAL={'termine','reussie','echec','arrete','arretee','interrompu','interrompue','delai_depasse','sortie_limitee'}
def atomique(p,d):
 t=p.with_suffix('.tmp');t.write_text(json.dumps(d,ensure_ascii=False));os.replace(t,p)
def etat(ident):
 name='documents' if ident.startswith('doc-') else 'orchestration' if ident.startswith('plan-') else 'taches'
 spec=importlib.util.spec_from_file_location('moteur_notification_'+name,HERE/(name+'.py'))
 m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 return m.status(ident) if name=='documents' else m.livraison(ident) if name=='orchestration' else m.etat(ident)
def enregistrer(encoded):
 d=json.loads(base64.b64decode(encoded,validate=True))
 if not re.fullmatch(r'(?:doc|plan|job)-[0-9a-f]{24}',str(d.get('id',''))):raise ValueError('identifiant invalide')
 for key in ('utilisateur','chat_id','message_id'):
  if not re.fullmatch(r'[A-Za-z0-9-]{1,80}',str(d.get(key,''))):raise ValueError('conversation sauvegardée requise')
 s=etat(d['id'])
 if s.get('utilisateur')!=d['utilisateur']:raise ValueError('tâche appartenant à une autre identité')
 ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
 key=hashlib.sha256((d['id']+d['chat_id']+d['message_id']).encode()).hexdigest()
 p=ROOT/(key+'.json')
 if not p.exists():atomique(p,{**d,'statut':'en_attente','pieces':{},'cree':datetime.datetime.now().astimezone().isoformat()})
 actuel=json.loads(p.read_text())
 return {'notification':actuel.get('statut','en_attente'),'id':d['id'],'conversation':d['chat_id'],'pieces':list(actuel.get('pieces',{}).values())}
REMOTE=(HERE/'notification_webui.py').read_text()
def appeler(payload):
 r=subprocess.run(['/usr/bin/docker','exec','-i','si-ia-open-webui-1','python','-c',REMOTE],input=json.dumps(payload),capture_output=True,text=True,timeout=120)
 if r.returncode:raise RuntimeError('Livraison Open WebUI indisponible : '+r.stderr[-400:])
 return json.loads(r.stdout.splitlines()[-1])
def normaliser_fichiers(files,owner):
 result=[]
 if not files:return result
 base=(WORK/owner).resolve(strict=True)
 for entry in files[:8]:
  if isinstance(entry,str):entry={'chemin':entry}
  if not isinstance(entry,dict):raise ValueError('description de fichier invalide')
  description=dict(entry);ref=description.get('chemin','')
  if not ref.startswith('production:echange/travaux/'):raise ValueError('fichier hors espace de travail')
  file=(WORK.parent/ref[len('production:echange/'):]).resolve(strict=True)
  if base not in file.parents or not file.is_file() or file.stat().st_size>20*1024*1024:
   raise ValueError('fichier hors espace ou trop volumineux')
  sha=hashlib.sha256(file.read_bytes()).hexdigest()
  if description.get('sha256') and description['sha256']!=sha:raise ValueError('empreinte du fichier modifiée')
  description.update(nom=file.name,taille=file.stat().st_size,sha256=sha)
  result.append(description)
 return result
def traiter(p):
 d=json.loads(p.read_text())
 s=dict(etat(d['id']))
 if s.get('statut') not in FINAL:return
 source_manifeste=hashlib.sha256(json.dumps(s.get('fichiers',[])[:8],sort_keys=True,ensure_ascii=False).encode()).hexdigest()
 if d['statut']=='livree' and d.get('resultat')==s.get('statut') and d.get('source_manifeste',d.get('manifeste'))==source_manifeste:return
 s['fichiers']=normaliser_fichiers(s.get('fichiers',[]),d['utilisateur'])
 manifeste=hashlib.sha256(json.dumps(s.get('fichiers',[])[:8],sort_keys=True,ensure_ascii=False).encode()).hexdigest()
 if d['statut']=='livree' and d.get('resultat')==s.get('statut') and d.get('manifeste')==manifeste:return
 vides=[]
 apercu=''
 for fichier in s.get('fichiers',[])[:8]:
  ref=fichier.get('chemin','')
  if ref.startswith('production:echange/travaux/') and ref.endswith('.md'):
   candidate=(WORK.parent/ref[len('production:echange/'):]).resolve(strict=True)
   base=(WORK/d['utilisateur']).resolve(strict=True)
   if base in candidate.parents and candidate.is_file() and candidate.stat().st_size<4*1024*1024:
    contenu=candidate.read_bytes()
    if not fichier.get('sha256') or hashlib.sha256(contenu).hexdigest()==fichier['sha256']:
     apercu=contenu.decode('utf-8','replace')[:50000];break
 for f in s.get('fichiers',[])[:8]:
  ref=f.get('chemin','')
  if not ref.startswith('production:echange/travaux/'):continue
  file=(WORK.parent/ref[len('production:echange/'):]).resolve(strict=True)
  owner_root=(WORK/d['utilisateur']).resolve(strict=True)
  if owner_root not in file.parents or not file.is_file() or file.stat().st_size>20*1024*1024:raise ValueError('fichier hors espace ou trop volumineux')
  content=file.read_bytes();sha=hashlib.sha256(content).hexdigest()
  if f.get('sha256') and f['sha256']!=sha:raise ValueError('empreinte du fichier modifiée')
  if not content:
   vides.append(file.name)
   continue
  key=hashlib.sha256((d['id']+d['chat_id']+d['message_id']+ref+sha).encode()).hexdigest()
  if key in d['pieces']:continue
  payload={**{k:d[k] for k in ('utilisateur','chat_id','message_id')},'fichier':True,'nom':file.name,'taille':len(content),'contenu':base64.b64encode(content).decode(),'cle':key,'apercu_texte':apercu}
  d['pieces'][key]=appeler(payload);atomique(p,d)
 description=f"SI-AUTO : {d['id']} — {s['statut']}, {len(d['pieces'])} fichier(s) récupérable(s)."
 if vides:description+=' Fichiers vides non joints : '+', '.join(vides)+'.'
 appeler({**{k:d[k] for k in ('utilisateur','chat_id','message_id')},'description':description,
          'liens':list(d['pieces'].values()),'tache_id':d['id'],'etat_final':s['statut'],'apercu_texte':apercu})
 d.pop('derniere_erreur',None)
 d.update(statut='livree',resultat=s['statut'],manifeste=manifeste,source_manifeste=source_manifeste,fichiers_vides=vides,livre=datetime.datetime.now().astimezone().isoformat());atomique(p,d)
def passage():
 ROOT.mkdir(parents=True,mode=0o700,exist_ok=True)
 with (ROOT/'verrou').open('a') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX)
  for p in ROOT.glob('*.json'):
   try:traiter(p)
   except Exception as e:
    d=json.loads(p.read_text());d['derniere_erreur']=str(e)[:500];atomique(p,d)
if __name__=='__main__':
 os.umask(0o077)
 if sys.argv[1]=='enregistrer':print(json.dumps(enregistrer(sys.argv[2])))
 elif sys.argv[1]=='passage':passage()
 elif sys.argv[1]=='demon':
  while True:passage();time.sleep(10)
