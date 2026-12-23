"""Sonde d'administration interne : ne publie jamais de jeton ou de secret."""
import asyncio,datetime,hashlib,json,os,sqlite3,sys
from pathlib import Path
os.environ['WEBUI_SECRET_KEY']=Path('/app/backend/.webui_secret_key').read_text().strip()
sys.path.insert(0,'/app/backend')
import httpx
from open_webui.utils.auth import create_token
from open_webui.utils.mfa import get_auth

async def main():
    db=sqlite3.connect('/app/backend/data/webui.db')
    admins=db.execute("select id from user where role='admin' order by created_at").fetchall()
    if not admins:raise RuntimeError('Administrateur absent')
    uid=admins[0][0]
    path=Path('/tmp/si-update-auth-token')
    if path.exists():token=path.read_text()
    else:
        auth=await get_auth(uid)
        token=create_token({'id':uid,'typ':'automation','session_stamp':auth.session_stamp},expires_delta=datetime.timedelta(hours=2))
        path.write_text(token);path.chmod(0o600)
    async with httpx.AsyncClient(base_url=sys.argv[1],headers={'Authorization':'Bearer '+token},trust_env=False,timeout=30) as c:
        checks={};info={}
        for name,url in [('health','/health'),('version','/api/version'),('tasks','/api/tasks'),('model','/api/v1/models/model?id=routeur.si-auto'),('tool','/api/v1/tools/id/si_executer')]:
            r=await c.get(url);r.raise_for_status();d=r.json()
            if name=='version':info['version']=d['version']
            elif name=='tasks':info['tasks']=d.get('tasks',[])
            elif name=='model':info['tool_ids']=d.get('meta',{}).get('toolIds',[]);info['terminal']=d.get('meta',{}).get('terminalId')
            elif name=='tool':checks['outil']=d.get('id')=='si_executer'
            else:checks['health']=r.status_code==200
        # Une lecture de fichier authentifiée vérifie aussi le stockage persistant.
        row=(db.execute('select id from file where user_id=? and id=?',(uid,sys.argv[2])).fetchone() if len(sys.argv)>2 and sys.argv[2] else db.execute('select id from file where user_id=? order by created_at desc limit 1',(uid,)).fetchone())
        if row:
            r=await c.get('/api/v1/files/'+row[0]+'/content');r.raise_for_status()
            info['fichier_test']={'id':row[0],'sha256':hashlib.sha256(r.content).hexdigest()}
        assert all(checks.values())
        info['checks']=checks
        print('@@SI_UPDATE@@'+json.dumps(info))

asyncio.run(main())
