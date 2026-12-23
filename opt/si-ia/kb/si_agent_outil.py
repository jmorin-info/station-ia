"""
title: si-agent (exécution encadrée de la station)
author: Service informatique Exemple Corp
version: 1.0.0
description: Lecture immédiate (N1) et actions validées dans le chat (N3 : bouton Valider, code TOTP selon la
  criticité), actions pré-approuvées (N4), par le service si-agent 127.0.0.1:8100 (docs/agent.md).
"""
# Installation (docs/agent.md §6.1) : Open WebUI → Espace de travail → Outils → « + » → coller ce fichier →
# Enregistrer ; roue dentée (Valves) : JETON_CLIENT = sudo cat /etc/si-ia/agent/jetons/client-local ;
# JETON_CANAL = sudo cat /etc/si-ia/agent/jetons/canal-openwebui. Puis Espace de travail → Modèles → si-assistant
# (et si-reflexion…) → Outils : cocher « si-agent ». Outil PRIVÉ (accès : ton seul compte) ; Code Interpreter en
# moteur « pyodide » (navigateur) ou désactivé : jamais un moteur serveur qui pourrait lire les Valves.
#
# Pourquoi un outil Python et pas seulement mcpo : seuls les outils Python reçoivent __event_call__, qui affiche dans le
# navigateur de l'humain une boîte « Confirmer / Annuler » (type « confirmation ») ou un champ (type « input », code
# TOTP). Le modèle ne voit ni ne produit la réponse : il reçoit seulement le résultat final. La validation est
# envoyée au service avec l'identité Open WebUI (__user__.email), comparée à politique.yaml → validateurs.
import asyncio
import json
import re

import httpx
from pydantic import BaseModel, Field

FINAUX = ("executee", "echec", "refusee", "expiree", "annulee", "retour-arriere")


def _bloc(t):
    return "```\n" + str(t).replace("```", "ˋˋˋ")[:1500] + "\n```"


class Tools:
    class Valves(BaseModel):
        URL: str = Field(default="http://127.0.0.1:8100", description="service si-agent (127.0.0.1)")
        JETON_CLIENT: str = Field(default="", description="sudo cat /etc/si-ia/agent/jetons/client-local")
        JETON_CANAL: str = Field(default="", description="sudo cat /etc/si-ia/agent/jetons/canal-openwebui")
        ATTENTE_S: int = Field(default=240, description="attente maximale du résultat après validation")

    def __init__(self):
        self.valves = self.Valves()

    async def _api(self, methode, chemin, corps=None, canal=False):
        jeton = self.valves.JETON_CANAL if canal else self.valves.JETON_CLIENT
        if not jeton:
            return {"refus": "outil si-agent non configuré (Valves : JETON_CLIENT / JETON_CANAL)"}
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(400, connect=3), trust_env=False) as c:
                r = await c.request(methode, self.valves.URL.rstrip("/") + chemin, json=corps,
                                    headers={"Authorization": f"Bearer {jeton}"})
                return r.json()
        except httpx.ConnectError:
            return {"refus": "service si-agent arrêté (sudo systemctl status si-agent) ou kill switch actif"}
        except Exception as e:  # noqa: BLE001
            return {"refus": f"si-agent : réponse invalide ({type(e).__name__})"}

    @staticmethod
    async def _statut(em, texte, fini=False):
        if em:
            await em({"type": "status", "data": {"description": texte, "done": fini}})

    async def agent_catalogue(self) -> str:
        """Ce que l'agent peut faire : actions de la station (lecture / écriture), actions N4 pré-approuvées, hôtes actifs."""
        return json.dumps(await self._api("GET", "/v1/catalogue"), ensure_ascii=False)[:8000]

    async def agent_lire(self, cible: str, commande: str, focus: str = "", __event_emitter__=None) -> str:
        """LECTURE immédiate. cible = "station" ou un hôte de l'inventaire. Exemples : ("station", "systemctl status
        si-ingest"), ("station", "docker ps"), ("SQL-01-VM", "Get-Service MSSQLSERVER"), ("fw01",
        "get system status"). Une commande d'écriture est refusée : utiliser agent_executer."""
        await self._statut(__event_emitter__, f"Lecture {cible} : {commande[:60]}")
        r = await self._api("POST", "/v1/lire", {"cible": cible, "commande": commande, "focus": focus,
                                                  "origine": "openwebui-outil"})
        await self._statut(__event_emitter__, "Lecture terminée", True)
        if "refus" in r:
            return "REFUS : " + str(r["refus"])
        return f"[{r.get('id')} code {r.get('code')}]\n{r.get('sortie', '')}"

    async def agent_executer(self, cible: str, commande: str, motif: str, controle: str = "",
                             controle_attendu: str = "", retour_arriere: str = "", __user__: dict = None,
                             __event_emitter__=None, __event_call__=None) -> str:
        """Exécute une commande d'ÉCRITURE APRÈS VALIDATION de l'humain dans le chat (bouton, et code TOTP si la
        criticité l'exige). motif : pourquoi (≥ 10 caractères). controle : commande de LECTURE vérifiée après ;
        controle_attendu : expression régulière attendue dans sa sortie ; retour_arriere : commande exécutée si
        l'action ou le contrôle échoue. Une seule action par appel. Ne jamais annoncer l'action faite avant le résultat."""
        corps = {"etapes": [{"cible": cible, "commande": commande}], "motif": motif, "origine": "openwebui-outil",
                 "retour_arriere": [{"cible": cible, "commande": retour_arriere}] if retour_arriere else []}
        if controle:
            corps["controle"] = {"cible": cible, "commande": controle, "attendu": controle_attendu}
        # Le shell libre passe par le moteur générique et garde la validation serveur.
        if cible.lower() in ('station','localhost','si-ia','locale') and (
                re.search('[;&|`$<>\n]',commande) or
                re.match('^(?:/?(?:usr/)?bin/)?(?:bash|sh|python3?|pwsh|find|rg|grep|ls|cat)\\b',commande.strip())):
            from open_webui.models.tools import Tools as OutilsDB
            objet=await OutilsDB.get_tool_by_id('si_executer')
            if not objet:
                return "Moteur shell générique indisponible ; aucune commande exécutée."
            espace={'__name__':'si_executer_broker'}
            exec(compile(objet.content,'si_executer_broker','exec'),espace)
            moteur=espace['Tools']()
            moteur.valves=moteur.Valves(**(await OutilsDB.get_tool_valves_by_id('si_executer') or {}))
            return await moteur.shell_local(code=commande,langage='bash',mode='administration',motif=motif,
                __user__=__user__,__event_emitter__=__event_emitter__,__event_call__=__event_call__)
        r = await self._api("POST", "/v1/proposer", corps)
        if "refus" in r:
            return "REFUS : " + str(r["refus"])
        if r.get("niveau") == "N1":
            return "Lecture (exécutée sans validation) :\n" + "\n".join(x.get("sortie", "") for x in r.get("resultats", []))
        d = r["demande"]
        return await self._valider_et_suivre(d, __user__, __event_emitter__, __event_call__)

    async def _valider_et_suivre(self, d, user, em, appel):
        ident = d["id"]
        if appel is None:
            return (f"Demande {ident} en attente de validation humaine (aucune session navigateur pour confirmer ici) : "
                    "page Agent de l'interface de gestion (TOTP) ou « sudo si-agent valider " + ident + " ».")
        lignes = [f"**Demande {ident}** — criticité **{d['criticite']}**"
                  + (" — **code TOTP requis**" if d.get("totp") else "")
                  + (f" — **{d['validations_requises']} validateurs**" if d.get("validations_requises", 1) > 1 else ""), ""]
        for i, e in enumerate(d.get("etapes", []), 1):
            lignes.append(f"{i}. cible `{e['cible']}` :")
            lignes.append(_bloc(e["commande"]))
        if d.get("controle"):
            lignes += ["Contrôle après :", _bloc(f"{d['controle']['commande']}   (attendu : {d['controle'].get('attendu') or 'code 0'})")]
        for e in d.get("retour_arriere") or []:
            lignes += ["Retour arrière automatique en cas d'échec :", _bloc(e["commande"])]
        lignes += ["Aperçu (simulation, rien n'a été modifié) :", _bloc("\n".join(d.get("apercu") or []))]
        lignes += [f"Motif (rédigé par le modèle, à relire) : {str(d.get('motif'))[:400]}", "",
                   f"Empreinte : `{d['empreinte'][:16]}…` — **Confirmer = exécuter exactement ceci.**"]
        approbation=await self._collecter_approbation(d,user,appel)
        identite=(user or {}).get('email') or (user or {}).get('name') or ''
        if approbation.get('decision')=='refuser':
            await self._api('POST',f"/v1/demandes/{ident}/valider",
                {'identite':identite,'empreinte':d.get('empreinte'),'decision':'refuser','commentaire':'refus explicite dans le dialogue'},canal=True)
            return f"Demande {ident} refusée explicitement ; aucune commande exécutée."
        if approbation.get('attente'):
            return f"Demande {ident} toujours en attente ; reprendre cette demande, ne pas la recréer."
        code=approbation.get('totp','')
        v = await self._api("POST", f"/v1/demandes/{ident}/valider",
                            {"identite": identite, "empreinte": d["empreinte"], "totp": code.strip()}, canal=True)
        if "refus" in v or "erreur" in v:
            return f"Validation de {ident} refusée par le service : {v.get('refus') or v.get('erreur')}"
        if v.get("statut") == "en_attente":
            return f"Demande {ident} : première validation enregistrée ; un SECOND validateur doit confirmer."
        await self._statut(em, f"Exécution de {ident}…")
        t = 0
        while v.get("statut") not in FINAUX and t < self.valves.ATTENTE_S:
            await asyncio.sleep(2)
            t += 2
            v = await self._api("GET", f"/v1/demandes/{ident}", canal=True)
        await self._statut(em, f"{ident} : {v.get('statut')}", True)
        return json.dumps({"id": ident, "statut": v.get("statut"), "resultat": v.get("resultat")}, ensure_ascii=False)[:8000]

    async def agent_etat(self, id: str) -> str:  # noqa: A002
        """État et résultat d'une demande (en_attente, en_cours, executee, echec, retour-arriere, refusee, expiree)."""
        return json.dumps(await self._api("GET", f"/v1/demandes/{id}"), ensure_ascii=False)[:8000]

    async def agent_valider_attente(self, __user__: dict = None, __event_emitter__=None, __event_call__=None) -> str:
        """Présente à l'humain, pour validation dans le chat, les demandes en attente (par exemple proposées par la boucle
        de fond ou par un autre modèle). À appeler seulement si l'utilisateur le demande."""
        r = await self._api("GET", "/v1/demandes?statut=en_attente", canal=True)
        if "refus" in r:
            return "REFUS : " + str(r["refus"])
        out = []
        for d in r.get("demandes", [])[:5]:
            out.append(await self._valider_et_suivre(d, __user__, __event_emitter__, __event_call__))
        return "\n\n".join(out) or "Aucune demande en attente."

    async def agent_n4(self, action: str, parametres: dict) -> str:
        """Action N4 PRÉ-APPROUVÉE, sans validation (catalogue n4 de agent_catalogue, paramètres de sa liste fermée,
        plafonds appliqués). Exemple : ("relancer-service-station", {"unite": "si-ingest.service"})."""
        r = await self._api("POST", "/v1/n4", {"action": action, "parametres": parametres, "origine": "openwebui-outil"})
        if "refus" in r:
            return "REFUS : " + str(r["refus"])
        return json.dumps(r, ensure_ascii=False)[:6000]

    def _message_approbation(self, d):
        import html
        ident=html.escape(str(d.get('id','')))
        motif=html.escape(str(d.get('motif',''))[:500])
        contenu='\n\n'.join(d.get('apercu') or [])
        if not contenu:
            contenu='\n'.join(str(e.get('commande','')) for e in d.get('etapes',[]))
        for key,label in [('controle','Contrôle après exécution')]:
            if d.get(key):contenu+='\n\n'+label+': '+str(d[key])
        if d.get('retour_arriere'):contenu+='\n\nRetour arrière: '+str(d['retour_arriere'])
        return ('<p><strong>'+ident+'</strong> — criticité '+html.escape(str(d.get('criticite','')))+
            (' — TOTP requis' if d.get('totp') else '')+'</p><p>'+motif+'</p>'+
            '<p>Commande et aperçu exacts à vérifier :</p><pre style="max-height:35vh;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px">'+
            html.escape(contenu)+'</pre><p>Empreinte : <code>'+html.escape(str(d.get('empreinte',''))[:24])+
            '</code></p><p><strong>Confirmer autorise exactement cette demande. Annuler refuse l’exécution.</strong></p>')

    async def _appel_approbation(self, appel, evenement, ident):
        # Un refus explicite reste un refus ; ne jamais le convertir en confirmation.
        # Ce journal ne conserve ni code TOTP, ni jeton, ni contenu de document.
        retour=await appel(evenement)
        if evenement.get('type')=='confirmation':
            import logging
            logging.getLogger('si-approbations').info('demande=%s retour_type=%s decision=%s',
                ident,type(retour).__name__,retour if isinstance(retour,bool) else 'non_booleen')
        return retour


    async def _collecter_approbation(self, d, user, appel):
        import asyncio, builtins, re
        if not hasattr(builtins,'_si_approbation_verrous'):
            builtins._si_approbation_verrous={}
        cle=str((user or {}).get('id') or (user or {}).get('email') or 'local')
        verrou=builtins._si_approbation_verrous.setdefault(cle,asyncio.Lock())
        totp=bool(d.get('totp'))
        message=self._message_approbation(d)
        if totp:
            data={'title':'Autorisation root — code TOTP et confirmation',
                'message':message+'<p>Saisir ici le code TOTP, puis cliquer Confirmer. Ne pas envoyer le code dans le chat.</p>',
                'placeholder':'Code à 6 chiffres','value':'','input':{'type':'password'}}
        else:
            data={'title':'Autorisation de la demande '+str(d.get('id','')),
                'message':message,'value':'autoriser',
                'input':{'type':'select','options':[{'label':'Autoriser cette demande exacte','value':'autoriser'},
                                                  {'label':'Refuser','value':'refuser'}]}}
        async with verrou:
            try:
                resultat=await asyncio.wait_for(appel({'type':'input','data':data}),timeout=300)
            except asyncio.TimeoutError:
                return {'attente':True}
        if resultat is False or resultat=='refuser':
            return {'decision':'refuser'}
        if totp and isinstance(resultat,str) and re.fullmatch(r'\d{6}',resultat.strip()):
            return {'decision':'valider','totp':resultat.strip()}
        if not totp and resultat=='autoriser':
            return {'decision':'valider','totp':''}
        return {'attente':True}

