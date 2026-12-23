
import os,sys,json,asyncio,datetime,base64,mimetypes,httpx
from pathlib import Path
sys.path.insert(0,'/app/backend')
os.environ['WEBUI_SECRET_KEY']=Path('/app/backend/.webui_secret_key').read_text().strip()
from open_webui.utils.auth import create_token
from open_webui.utils.mfa import get_auth
from open_webui.models.users import Users
from open_webui.models.chats import Chats
from open_webui.models.files import Files
async def main():
 d=json.load(sys.stdin)
 user=await Users.get_user_by_id(d['utilisateur'])
 if not user or user.role!='admin':raise ValueError('identité administrative révoquée ou absente')
 chat=await Chats.get_chat_by_id_and_user_id(d['chat_id'],user.id)
 if not chat:raise ValueError('conversation absente ou identité incorrecte')
 auth=await get_auth(user.id)
 token=create_token({'id':user.id,'typ':'automation','session_stamp':auth.session_stamp},expires_delta=datetime.timedelta(minutes=2))
 async with httpx.AsyncClient(base_url='http://127.0.0.1:3000',headers={'Authorization':'Bearer '+token},timeout=90,trust_env=False) as client:
  if d.get('fichier'):
   prior=None
   for f in await Files.get_files_by_user_id(user.id):
    meta=f.meta or {};extra=meta.get('data') or {}
    if extra.get('si_auto_cle')==d['cle'] or meta.get('si_auto_cle')==d['cle']:prior=f;break
   if prior:fid=prior.id
   else:
    meta={'source':'si-auto-notification','chat_id':d['chat_id'],'message_id':d['message_id'],'si_auto_cle':d['cle']}
    response=await client.post('/api/v1/files/?process=false',data={'metadata':json.dumps(meta)},files={'file':(d['nom'],base64.b64decode(d['contenu']),mimetypes.guess_type(d['nom'])[0] or ({'.docx':'application/vnd.openxmlformats-officedocument.wordprocessingml.document','.md':'text/markdown','.log':'text/plain'}.get(Path(d['nom']).suffix.lower(),'application/octet-stream')))})
    response.raise_for_status();fid=response.json()['id']
   if d.get('apercu_texte'):
    await Files.update_file_data_by_id(fid,{'content':d['apercu_texte']})
   await Chats.insert_chat_files(chat_id=d['chat_id'],message_id=d['message_id'],file_ids=[fid],user_id=user.id)
   piece={'type':'file','id':fid,'url':fid,'name':d['nom'],'size':d['taille']}
   response=await client.post('/api/v1/chats/'+d['chat_id']+'/messages/'+d['message_id']+'/event',json={'type':'files','data':{'files':[piece]}})
   response.raise_for_status();print(json.dumps({'fichier_id':fid,'nom':d['nom']}))
  else:
   response=await client.post('/api/v1/chats/'+d['chat_id']+'/messages/'+d['message_id']+'/event',json={'type':'status','data':{'description':d['description'],'done':True}})
   response.raise_for_status()
   if d.get('liens'):
    history=(chat.chat or {}).get('history') or {}
    message=(history.get('messages') or {}).get(d['message_id']) or {}
    texte=message.get('content') or ''
    marker='<!-- SI-AUTO-RESULTAT:'+d['tache_id']+':DEBUT -->'
    end='<!-- SI-AUTO-RESULTAT:'+d['tache_id']+':FIN -->'
    import re
    texte=re.sub(re.escape(marker)+r'.*?'+re.escape(end),'',texte,flags=re.S)
    while texte.endswith(chr(92)+"n"): texte=texte[:-2]
    bloc='\n\n'+marker+'\n**Résultat du traitement : '+d['etat_final']+'**\n\n'
    for f in d['liens']:
     nom=f['nom'].replace('[','(').replace(']',')')
     bloc+='- [Télécharger '+nom+'](/api/v1/files/'+f['fichier_id']+'/content?attachment=true)\n'
    bloc+=end
    if d.get('apercu_texte'):
     for piece in d['liens']:
      await Files.update_file_data_by_id(piece['fichier_id'],{'content':d['apercu_texte']})
    ident_bloc='msg_si_auto_resultat_'+d['tache_id']
    sorties=[x for x in (message.get('output') or []) if x.get('id')!=ident_bloc]
    sorties.append({'type':'message','id':ident_bloc,'status':'completed','role':'assistant',
                    'content':[{'type':'output_text','text':bloc.strip()}]})
    await Chats.upsert_message_to_chat_by_id_and_message_id(d['chat_id'],d['message_id'],{'content':texte+bloc,'output':sorties})
    response=await client.post('/api/v1/chats/'+d['chat_id']+'/messages/'+d['message_id'],json={'content':texte+bloc})
    response.raise_for_status()
    response=await client.post('/api/v1/chats/'+d['chat_id']+'/messages/'+d['message_id']+'/event',json={'type':'chat:message',
                    'data':{'id':d['message_id'],'content':texte+bloc,'output':sorties}})
    response.raise_for_status()
   print(json.dumps({'statut':'notifie'}))
asyncio.run(main())
