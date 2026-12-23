#!/usr/bin/python3
"""Mise à jour stable Open WebUI, sauvegarde froide et validation avant exposition."""
import argparse,datetime,fcntl,hashlib,json,os,re,shutil,sqlite3,subprocess,sys,tempfile,time,urllib.request
from pathlib import Path

CONTAINER='si-ia-open-webui-1'
COMPOSE=Path('/opt/si-ia/compose/docker-compose.yml')
ENV=Path('/etc/si-ia/si-ia.env')
DATA=Path('/srv/si-app/openwebui')
KEY=Path('/etc/si-ia/openwebui/webui_secret_key')
ROOT=Path('/var/lib/si-ia/sauvegardes/openwebui-updates')
PROBE=Path('/usr/local/lib/si-ia/ops/si_openwebui_probe.py')
STATE=Path('/var/lib/si-ia/sante/openwebui-update.json')
REPO='ghcr.io/open-webui/open-webui'
FINAL={'reussie','reussi','echec','arretee','annulee','interrompue','delai_depasse','sortie_limitee'}

class Deferred(Exception):pass
class ReportedFailure(Exception):pass
FAILURES=Path('/var/lib/si-ia/sante/openwebui-update-echecs.json')

def run(args,timeout=120,check=True,input=None):
    cp=subprocess.run([str(x) for x in args],input=input,capture_output=True,text=True,timeout=timeout)
    if check and cp.returncode:
        # Les détails bruts de docker/env ne sont pas retournés dans le journal.
        raise RuntimeError('Commande '+Path(str(args[0])).name+' échouée (code '+str(cp.returncode)+')')
    return cp

def save(path,obj):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_name(path.name+'.tmp')
    with tmp.open('w') as f:json.dump(obj,f,ensure_ascii=False,indent=2);f.flush();os.fsync(f.fileno())
    tmp.chmod(0o600);os.replace(tmp,path)

def report(status,**kw):
    d={'statut':status,'date':datetime.datetime.now().astimezone().isoformat(),**kw}
    save(STATE,d);print(json.dumps(d,ensure_ascii=False),flush=True);return d

def fetch(url):
    with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'SI-IA-OpenWebUI-Updater','Accept':'application/vnd.github+json'}),timeout=30) as r:return json.load(r)

def version_tuple(v):
    if not re.fullmatch(r'\d+\.\d+\.\d+',v):raise ValueError('Version stable x.y.z requise')
    return tuple(map(int,v.split('.')))

def latest():
    d=fetch('https://api.github.com/repos/open-webui/open-webui/releases/latest')
    if d.get('draft') or d.get('prerelease'):raise ValueError('Publication non stable')
    v=d['tag_name'].removeprefix('v');version_tuple(v);return v

def api_version():return fetch('http://127.0.0.1:3000/api/version')['version']

def inspect():return json.loads(run(['docker','inspect',CONTAINER]).stdout)[0]

def probe(container,url,token=None,witness=None):
    run(['docker','cp',PROBE,container+':/tmp/si-update-probe.py'])
    if token:run(['docker','cp',token,container+':/tmp/si-update-auth-token'])
    else:run(['docker','exec',container,'python','-c','from pathlib import Path;Path("/tmp/si-update-auth-token").unlink(missing_ok=True)'])
    cp=run(['docker','exec',container,'python','/tmp/si-update-probe.py',url]+([witness] if witness else []),timeout=90)
    rows=[x for x in cp.stdout.splitlines() if x.startswith('@@SI_UPDATE@@')]
    if not rows:raise RuntimeError('Sonde authentifiée sans résultat')
    return json.loads(rows[-1].removeprefix('@@SI_UPDATE@@'))

def busy(snapshot):
    reasons=[]
    if snapshot.get('tasks'):reasons.append('taches_openwebui')
    for root in ['execution-taches','execution-plans','documents']:
        for p in (Path('/var/lib/si-ia')/root).glob('*/etat.json'):
            try:
                d=json.loads(p.read_text());s=d.get('statut')
                if s in {'prepare','preparee','en_cours','preparation','running','queued'}:reasons.append(root);break
            except (OSError,ValueError):reasons.append('etat_illisible_'+root);break
    try:
        q=fetch('http://127.0.0.1:8188/queue')
        if q.get('queue_running') or q.get('queue_pending'):reasons.append('comfyui')
    except Exception:pass # ComfyUI est facultatif et ne conditionne pas la MAJ de l'interface.
    return sorted(set(reasons))

def db_snapshot(path):
    c=sqlite3.connect('file:'+str(path)+'?mode=ro',uri=True)
    if c.execute('pragma integrity_check').fetchone()[0]!='ok':raise RuntimeError('Intégrité SQLite invalide')
    result={}
    for table in ['user','auth','chat','file','tool','function','model','config']:
        cols=[x[1] for x in c.execute('pragma table_info("'+table+'")')]
        pk='key' if table=='config' else 'id'
        result[table]={}
        for row in c.execute('select * from "'+table+'" order by "'+pk+'"'):
            obj=dict(zip(cols,row));ident=obj[pk]
            # Compatibilité avec de nouvelles colonnes : les valeurs des colonnes
            # existantes doivent être conservées. Aucun contenu n'est journalisé.
            result[table][ident]=obj
    c.close();return result

def compare_db(old,new):
    checks={}
    for table,rows in old.items():
        checks[table+'_anciens_ids']=set(rows).issubset(new[table])
        if table!='config':checks[table+'_nombre']=len(rows)==len(new[table])
        if table in ['tool','function','model','config','auth','chat','file']:
            checks[table+'_valeurs_preservees']=all(all(new[table].get(k,{}).get(col)==v for col,v in row.items()) for k,row in rows.items())
    if not all(checks.values()):raise RuntimeError('Conservation des données non vérifiée : '+','.join(k for k,v in checks.items() if not v))
    return checks

def semantic_snapshot(snapshot):
    # Les horodatages de lecture/création des nouveaux défauts diffèrent entre
    # deux démarrages. Les contenus, identités et réglages restent comparés.
    ignored={'updated_at','created_at','last_active_at','last_read_at'}
    return {table:{ident:{k:v for k,v in row.items() if k not in ignored} for ident,row in rows.items()} for table,rows in snapshot.items()}

def write_snapshot(path, automation_state=None):
    """Empreinte de TOUTES les tables pour détecter les écritures avant restauration.

    Les tables hors des huit invariants principaux (notes, automations, mémoire,
    canaux...) ne doivent jamais être oubliées par la décision de retour arrière.
    """
    connection=sqlite3.connect('file:'+str(path)+'?mode=ro',uri=True)
    snapshot={}
    ignored={'updated_at','created_at','last_active_at','last_read_at'}
    try:
        tables=connection.execute("select name from sqlite_master where type='table' and name not like 'sqlite_%' order by name").fetchall()
        for (table,) in tables:
            quoted='"'+table.replace('"','""')+'"'
            columns=[row[1] for row in connection.execute('pragma table_info('+quoted+')')]
            rows=[]
            for record in connection.execute('select * from '+quoted):
                row=dict(zip(columns,record))
                if table=='automation' and automation_state is not None and row.get('id') in automation_state:
                    row['is_active']=automation_state[row['id']]
                row={key:value for key,value in row.items() if key not in ignored}
                rows.append(hashlib.sha256(json.dumps(row,sort_keys=True,default=str).encode()).hexdigest())
            snapshot[table]=sorted(rows)
        return snapshot
    finally:
        connection.close()

def uploaded_manifest(root):
    c=sqlite3.connect('file:'+str(root/'webui.db')+'?mode=ro',uri=True);result={}
    for ident,path in c.execute('select id,path from file'):
        if not path:result[ident]={'etat':'sans_chemin'};continue
        if not path.startswith('/app/backend/data/'):
            result[ident]={'etat':'hors_volume_local'};continue
        file=root/path.removeprefix('/app/backend/data/')
        if not file.resolve().is_relative_to(root.resolve()):raise RuntimeError('Fichier hors racine de données')
        if not file.is_file():result[ident]={'etat':'absent_avant_mise_a_jour'};continue
        with file.open('rb') as stream:digest=hashlib.file_digest(stream,'sha256').hexdigest()
        result[ident]={'etat':'present','octets':file.stat().st_size,'sha256':digest}
    c.close();return result

def change_image(ref):
    if not re.fullmatch(re.escape(REPO)+r'@sha256:[0-9a-f]{64}',ref):raise ValueError('Image officielle épinglée requise')
    original=ENV.read_text();new,count=re.subn(r'^OPENWEBUI_IMAGE=.*$','OPENWEBUI_IMAGE='+ref,original,flags=re.M)
    if count!=1:raise ValueError('Réglage OPENWEBUI_IMAGE absent ou ambigu')
    st=ENV.stat();fd,tmp=tempfile.mkstemp(prefix='.si-ia-env-',dir=ENV.parent)
    try:
        with os.fdopen(fd,'w') as f:f.write(new);f.flush();os.fsync(f.fileno());os.fchmod(f.fileno(),st.st_mode&0o7777);os.fchown(f.fileno(),st.st_uid,st.st_gid)
        os.replace(tmp,ENV)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def compose(*args):return run(['docker','compose','-p','si-ia','-f',COMPOSE,*args],timeout=180)

def wait_ready(url,seconds=180):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        try:
            if fetch(url+'/health').get('status'):return
        except Exception:pass
        time.sleep(2)
    raise RuntimeError('Délai de disponibilité HTTP dépassé')

def make_backup(b):
    for p in [ENV,COMPOSE,KEY]:shutil.copy2(p,b/p.name);(b/p.name).chmod(0o600)
    source=sqlite3.connect('file:'+str(DATA/'webui.db')+'?mode=ro',uri=True);target=sqlite3.connect(b/'webui.db');source.backup(target);source.close();target.close();(b/'webui.db').chmod(0o600)
    run(['tar','--acls','--xattrs','-cpf',b/'openwebui-data.tar','-C',DATA.parent,DATA.name],timeout=600)
    tar=b/'openwebui-data.tar';tar.chmod(0o600)
    with tar.open('rb') as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
    save(b/'sauvegarde.json',{'archive':tar.name,'octets':tar.stat().st_size,'sha256':digest})

def start_validation(image,info,b,canary):
    name='si-openwebui-validation-'+b.name
    argv=['docker','run','-d','--name',name,'--network','none','--cap-drop','ALL','--security-opt','no-new-privileges:true','--memory','4g','--cpus','4','--pids-limit','512',
          '-v',str(canary)+':/app/backend/data','-v',str(KEY)+':/app/backend/.webui_secret_key:ro']
    # Env transmis par fichier0600 : jamais de valeur sensible dans argv.
    env=dict(x.split('=',1) for x in info['Config']['Env']);env.update(HOST='127.0.0.1',PORT='8080')
    # Garder les défauts propres à l'image cible, pas ceux de l'ancienne image.
    baseline=dict(x.split('=',1) for x in json.loads(run(['docker','image','inspect',info['Config']['Image']]).stdout)[0]['Config'].get('Env',[]))
    override={k:v for k,v in env.items() if k not in baseline or baseline[k]!=v}
    override.update(HOST='127.0.0.1',PORT='8080')
    envfile=b/'validation.env'
    if any('\n' in v or '\r' in v for v in override.values()):raise ValueError('Environnement multiligne non pris en charge')
    envfile.write_text(''.join(k+'='+v+'\n' for k,v in override.items()));envfile.chmod(0o600)
    argv+=['--env-file',str(envfile),image]
    run(argv,timeout=60);return name

def stop_validation(name):
    if name:run(['docker','rm','-f',name],timeout=60,check=False)

def rollback(b,old_image,stage):
    stop_validation(stage);compose('stop','open-webui')
    # Toujours conserver l'état ayant échoué, y compris toute écriture tardive.
    failed=DATA.with_name(DATA.name+'.echec-'+b.name)
    if DATA.exists():os.rename(DATA,failed)
    run(['tar','--acls','--xattrs','-xpf',b/'openwebui-data.tar','-C',DATA.parent],timeout=600)
    change_image(old_image);compose('up','-d','--no-deps','open-webui');wait_ready('http://127.0.0.1:3000')
    return str(failed)

def perform(version=None,check_only=False,retry=False):
    current=api_version();target=version or latest();version_tuple(target)
    if version_tuple(target)<=version_tuple(current):return report('a_jour',version=current,cible=target)
    failures=json.loads(FAILURES.read_text()) if FAILURES.exists() else {}
    if target in failures and not retry:return report('differee',raisons=['version_precedemment_en_echec'],version=current,cible=target)
    pre=probe(CONTAINER,'http://127.0.0.1:3000')
    reasons=busy(pre)
    if reasons:return report('differee',raisons=reasons,version=current,cible=target)
    if check_only:return report('disponible',version=current,cible=target)
    free=shutil.disk_usage(DATA).free
    size=int(run(['du','-sb',DATA]).stdout.split()[0])
    if free<3*size+10*1024**3:raise Deferred('Espace libre insuffisant pour image et sauvegardes cohérentes')
    tag=REPO+':v'+target;run(['docker','pull',tag],timeout=900)
    info=inspect();manifest=json.loads(run(['docker','image','inspect',tag]).stdout)[0]
    ref=next(x for x in manifest['RepoDigests'] if x.startswith(REPO+'@'))
    raw=run(['docker','run','--rm','--network','none','--entrypoint','python',ref,'-c','import json,pathlib;print(json.loads(pathlib.Path("/app/package.json").read_text())["version"])']).stdout.strip()
    if raw!=target:raise ValueError('La version de l’image ne correspond pas à la publication')
    # Le téléchargement ne donne pas le droit d'interrompre une requête apparue entre-temps.
    pre=probe(CONTAINER,'http://127.0.0.1:3000');reasons=busy(pre)
    if reasons:return report('differee',raisons=reasons,version=current,cible=target)
    old_image=info['Config']['Image']
    if not old_image.startswith(REPO+'@sha256:'):raise ValueError('Image de départ non épinglée ; sauvegarde manuelle requise')
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    b=ROOT/(datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+target);b.mkdir(mode=0o700)
    save(b/'transition.json',{'ancienne_image':old_image,'nouvelle_image':ref,'version_avant':current,'version_cible':target})
    run(['docker','cp',CONTAINER+':/tmp/si-update-auth-token',b/'token']);(b/'token').chmod(0o600)
    stage=None;backed=False;stopped=False;exposed=False;canary_snapshot=None;expected_writes=None
    try:
        report('en_cours',phase='sauvegarde_froide',version=current,cible=target)
        compose('stop','open-webui');stopped=True
        old=db_snapshot(DATA/'webui.db');files_before=uploaded_manifest(DATA);save(b/'fichiers-avant.json',files_before);make_backup(b);backed=True
        canary_parent=b/'canary';canary_parent.mkdir(mode=0o700)
        run(['tar','--acls','--xattrs','-xpf',b/'openwebui-data.tar','-C',canary_parent],timeout=600)
        canary=canary_parent/DATA.name
        cc=sqlite3.connect(canary/'webui.db')
        automation_state=dict(cc.execute('select id,is_active from automation'))
        disabled=sum(bool(value) for value in automation_state.values())
        cc.execute('update automation set is_active=0');cc.commit();cc.close()
        save(b/'canary-isolation.json',{'network':'none','donnees':'copie privée','automatisations_copie_desactivees':disabled})
        report('en_cours',phase='validation_copie_isolee',version=current,cible=target)
        stage=start_validation(ref,info,b,canary)
        end=time.monotonic()+180
        while time.monotonic()<end:
            cp=run(['docker','exec',stage,'python','-c','import urllib.request;urllib.request.urlopen("http://127.0.0.1:8080/health",timeout=2).read()'],timeout=10,check=False)
            if cp.returncode==0:break
            time.sleep(2)
        else:raise RuntimeError('Canary indisponible')
        post=probe(stage,'http://127.0.0.1:8080',b/'token',pre.get('fichier_test',{}).get('id'))
        if post['version']!=target or post['tool_ids']!=pre['tool_ids'] or post['terminal']!=pre['terminal']:raise RuntimeError('Version, outils ou terminal non conservés')
        if post.get('fichier_test')!=pre.get('fichier_test'):raise RuntimeError('Fichier témoin non conservé')
        canary_snapshot=db_snapshot(canary/'webui.db')
        expected_writes=write_snapshot(canary/'webui.db',automation_state)
        checks=compare_db(old,canary_snapshot)
        if uploaded_manifest(canary)!=files_before:raise RuntimeError('Fichiers canary différents de la sauvegarde')
        checks['fichiers_conserves']=True
        actual=run(['docker','exec',stage,'cat','/app/backend/.webui_secret_key']).stdout
        if actual!=KEY.read_text():raise RuntimeError('Clé de session non conservée')
        stop_validation(stage);stage=None
        report('en_cours',phase='bascule_production',version=current,cible=target)
        change_image(ref);compose('up','-d','--no-deps','open-webui');exposed=True;wait_ready('http://127.0.0.1:3000')
        final=probe(CONTAINER,'http://127.0.0.1:3000',b/'token',pre.get('fichier_test',{}).get('id'))
        checks_prod={'api_authentifiee':True,'fichier_temoin_conserve':final.get('fichier_test')==pre.get('fichier_test'), 'outils_conserves':final.get('tool_ids')==pre.get('tool_ids'), 'terminal_conserve':final.get('terminal')==pre.get('terminal')}
        if not all(checks_prod.values()):raise RuntimeError('Contrôle API final non conforme')
        if final['version']!=target:raise RuntimeError('Version finale incorrecte')
        run(['docker','exec',CONTAINER,'python','-c','from pathlib import Path;Path("/tmp/si-update-auth-token").unlink(missing_ok=True)'])
        save(b/'validation.json',{'avant':pre,'apres':final,'checks_canary':checks,'checks_production':checks_prod,'cle_preservee':True})
        return report('reussie',version=target,image=ref,sauvegarde=str(b))
    except BaseException as exc:
        stop_validation(stage)
        if stopped:
            if backed:
                if exposed:
                    compose('stop','open-webui')
                    try:changed=expected_writes is None or write_snapshot(DATA/'webui.db')!=expected_writes or uploaded_manifest(DATA)!=files_before
                    except Exception:changed=True
                    if changed:
                        failures[target]={'date':datetime.datetime.now().astimezone().isoformat(),'image':ref,'erreur_type':type(exc).__name__};save(FAILURES,failures)
                        report('echec_donnees_conservees',sauvegarde=str(b),raison='Écritures ou différences après exposition : aucune restauration destructive automatique',erreur_type=type(exc).__name__)
                        raise ReportedFailure() from exc
                try:failed=rollback(b,old_image,None)
                except Exception as rollback_error:
                    report('echec_restauration',sauvegarde=str(b),erreur_type=type(rollback_error).__name__)
                    raise ReportedFailure() from rollback_error
                save(b/'rollback.json',{'effectue':True,'donnees_echec_conservees':failed,'erreur_type':type(exc).__name__})
                failures[target]={'date':datetime.datetime.now().astimezone().isoformat(),'image':ref,'erreur_type':type(exc).__name__};save(FAILURES,failures)
                report('retour_arriere',version=current,cible=target,sauvegarde=str(b),donnees_echec_conservees=failed,erreur_type=type(exc).__name__)
                raise ReportedFailure() from exc
            else:
                compose('up','-d','--no-deps','open-webui');wait_ready('http://127.0.0.1:3000')
        raise

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--version');p.add_argument('--verifier',action='store_true');p.add_argument('--retenter',action='store_true');args=p.parse_args()
    os.umask(0o077)
    if os.geteuid()!=0:raise SystemExit('Root requis pour maintenance Docker et sauvegarde privée')
    lock=Path('/run/lock/si-openwebui-update.lock').open('a')
    try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:report('differee',raisons=['mise_a_jour_deja_active']);return
    try:perform(args.version,args.verifier,args.retenter)
    except Deferred as e:report('differee',raisons=[str(e)])
    except ReportedFailure:raise SystemExit(1)
    except Exception as e:
        # Aucun stdout/stderr de sous-processus susceptible de contenir un secret.
        report('erreur',erreur_type=type(e).__name__);raise SystemExit(1)

if __name__=='__main__':main()
