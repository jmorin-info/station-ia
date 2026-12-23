"""
title: Claude (Claude Code de la station)
author: Service informatique Exemple Corp
version: 0.2.0
description: Modèles Claude servis par le Claude Code officiel de la station (abonnement de l'utilisateur, sans clé d'API)
  via le pont local si-claude-pont (127.0.0.1:8099). Lecture seule : base de connaissances cloud-ok, graphe,
  dossiers de la cellule SI, recherche web. Chaque conversation Open WebUI = une session Claude Code.
"""
# Installation (docs/claude-pont.md §4) : Open WebUI → Panneau d'administration → Fonctions → « + » → coller ce
# fichier → Enregistrer ; roue dentée (Valves) : JETON = contenu de /etc/si-ia/pont/api.token (sudo cat) ;
# activer la fonction. Puis Admin → Paramètres → Modèles : passer chaque modèle « Claude … » en accès PRIVÉ
# (visible de ton seul compte). Tâches annexes (titres, étiquettes) : modèle de tâche = modèle local.
# Dépendances : httpx (déjà présent dans l'image Open WebUI).
# Validation dans le chat des actions proposées par Claude (si-agent, docs/agent.md §6.2) : Valves AGENT_JETON_CANAL =
# sudo cat /etc/si-ia/agent/jetons/canal-openwebui. Après la réponse, chaque demande que Claude vient de proposer est
# présentée dans une boîte « Confirmer / Annuler » du navigateur (code TOTP demandé si la criticité l'exige) ;
# Claude ne voit pas la réponse de l'humain, il lira le résultat par agent_etat au tour suivant.
import asyncio
import datetime as dt
import json

import httpx
from pydantic import BaseModel, Field


class Pipe:
    class Valves(BaseModel):
        URL: str = Field(default="http://127.0.0.1:8099", description="pont local si-claude-pont")
        JETON: str = Field(default="", description="contenu de /etc/si-ia/pont/api.token")
        PREFIXE: str = Field(default="", description="préfixe affiché devant le nom des modèles")
        DELAI_S: int = Field(default=960, description="attente maximale d'une réponse (le pont coupe à 900 s)")
        AGENT_URL: str = Field(default="http://127.0.0.1:8100", description="service si-agent (étape 81)")
        AGENT_JETON_CANAL: str = Field(default="", description="vide = pas de validation dans le chat ; sinon "
                                       "contenu de /etc/si-ia/agent/jetons/canal-openwebui")
        AGENT_ATTENTE_S: int = Field(default=180, description="attente du résultat après validation")

    def __init__(self):
        self.type = "manifold"
        self.valves = self.Valves()

    def _entetes(self, extra=None):
        return {"Authorization": f"Bearer {self.valves.JETON}", **(extra or {})}

    def pipes(self):
        if not self.valves.JETON:
            return [{"id": "claude-sonnet", "name": f"{self.valves.PREFIXE}Claude (JETON à renseigner)"}]
        try:
            r = httpx.get(self.valves.URL.rstrip("/") + "/v1/models", headers=self._entetes(), timeout=5)
            r.raise_for_status()
            return [{"id": m["id"], "name": f"{self.valves.PREFIXE}{m.get('name') or m['id']}"}
                    for m in r.json().get("data", [])]
        except Exception as e:  # le pont est arrêté : garder les modèles visibles, l'erreur s'affichera à l'usage
            print(f"claude_pipe : pont injoignable ({e})")
            return [{"id": i, "name": f"{self.valves.PREFIXE}Claude {n} (Claude Code)"}
                    for i, n in (("claude-opus", "Opus"), ("claude-sonnet", "Sonnet"), ("claude-haiku", "Haiku"))]

    async def _statut(self, emetteur, texte, fini=False):
        if emetteur:
            await emetteur({"type": "status", "data": {"description": texte, "done": fini}})

    async def _agent(self, methode, chemin, corps=None):
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(60, connect=3), trust_env=False) as c:
                r = await c.request(methode, self.valves.AGENT_URL.rstrip("/") + chemin, json=corps,
                                    headers={"Authorization": f"Bearer {self.valves.AGENT_JETON_CANAL}"})
                return r.json()
        except Exception as e:  # noqa: BLE001
            return {"refus": f"si-agent injoignable ({type(e).__name__})"}

    async def _valider_propositions(self, depuis, user, appel, emetteur):
        """Demandes en attente créées par Claude pendant ce tour → confirmation de l'humain dans le navigateur."""
        if not self.valves.AGENT_JETON_CANAL or appel is None:
            return ""
        r = await self._agent("GET", f"/v1/demandes?statut=en_attente&client=claude&depuis={depuis}")
        sorties = []
        for d in (r.get("demandes") or [])[:3]:
            cmd = "\n".join(f"- `{e['cible']}` : `{str(e['commande']).replace('`', 'ˋ')[:300]}`" for e in d["etapes"])
            message = (f"**{d['id']}** — criticité **{d['criticite']}**" + (" — **TOTP**" if d.get("totp") else "")
                       + f"\n\n{cmd}\n\nAperçu :\n```\n" + "\n".join(d.get("apercu") or [])[:1200].replace("```", "ˋˋˋ")
                       + f"\n```\nMotif (rédigé par Claude) : {str(d.get('motif'))[:300]}\n\nConfirmer = exécuter exactement ceci.")
            ok = await appel({"type": "confirmation", "data": {"title": "Claude propose une action : valider ?",
                                                                 "message": message}})
            identite = (user or {}).get("email") or ""
            if ok is not True:
                if ok is False:
                    await self._agent("POST", f"/v1/demandes/{d['id']}/valider", {"identite": identite, "decision": "refuser",
                                      "empreinte": d["empreinte"], "commentaire": "refusé dans le chat (pont)"})
                    sorties.append(f"{d['id']} : refusée, rien n'est exécuté.")
                else:
                    sorties.append(f"{d['id']} : non confirmée, toujours en attente (page Agent / iPhone).")
                continue
            code = ""
            if d.get("totp"):
                code = await appel({"type": "input", "data": {"title": "Code TOTP", "placeholder": "123456",
                                                              "message": f"{d['id']} : code à 6 chiffres"}})
                if not isinstance(code, str) or not code.strip():
                    sorties.append(f"{d['id']} : code TOTP non saisi, toujours en attente.")
                    continue
            v = await self._agent("POST", f"/v1/demandes/{d['id']}/valider",
                                  {"identite": identite, "empreinte": d["empreinte"], "totp": code.strip()})
            if "refus" in v:
                sorties.append(f"{d['id']} : validation refusée par le service ({v['refus']}).")
                continue
            t = 0
            while v.get("statut") not in ("executee", "echec", "retour-arriere", "refusee", "expiree", "annulee", "en_attente") \
                    and t < self.valves.AGENT_ATTENTE_S:
                await asyncio.sleep(2)
                t += 2
                v = await self._agent("GET", f"/v1/demandes/{d['id']}")
            res = v.get("resultat") or {}
            etapes = "\n".join(f"  {e.get('cible')} `{e.get('commande')}` → code {e.get('code')}" for e in res.get("etapes", []))
            sorties.append(f"{d['id']} : **{v.get('statut')}**\n{etapes}")
        if emetteur and sorties:
            await self._statut(emetteur, "Validation si-agent terminée", True)
        return ("\n\n---\n**si-agent**\n\n" + "\n\n".join(sorties)) if sorties else ""

    async def pipe(self, body: dict, __user__: dict = None, __chat_id__: str = None, __task__=None,
                   __event_emitter__=None, __event_call__=None):
        depuis = dt.datetime.now().astimezone().isoformat(timespec="seconds")
        if not self.valves.JETON:
            yield "Jeton du pont non configuré (Valves de la fonction : JETON = sudo cat /etc/si-ia/pont/api.token)."
            return
        modele = str(body.get("model") or "").rsplit(".", 1)[-1]   # « claude_pipe.claude-opus » → « claude-opus »
        entetes = {"X-SI-Outils": "statut",
                   "X-SI-Utilisateur": str((__user__ or {}).get("email") or (__user__ or {}).get("name") or "")[:80]}
        if __chat_id__ and not str(__chat_id__).startswith("local:"):
            entetes["X-SI-Chat-Id"] = str(__chat_id__)
        if __task__:
            entetes["X-SI-Tache"] = str(__task__)       # titres, étiquettes… : réponse locale du pont, sans Claude
        corps = {"model": modele, "messages": body.get("messages") or [], "stream": True}
        url = self.valves.URL.rstrip("/") + "/v1/chat/completions"
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(self.valves.DELAI_S, connect=5)) as client:
                async with client.stream("POST", url, headers=self._entetes(entetes), json=corps) as r:
                    if r.status_code != 200:
                        await r.aread()
                        try:
                            msg = r.json()["error"]["message"]
                        except Exception:
                            msg = r.text[:300]
                        yield f"Pont Claude : {msg} (HTTP {r.status_code})"
                        return
                    outil_affiche = False
                    async for ligne in r.aiter_lines():
                        if not ligne.startswith("data: "):
                            continue
                        if ligne.strip() == "data: [DONE]":
                            break
                        try:
                            d = json.loads(ligne[6:])
                        except ValueError:
                            continue
                        if d.get("si_statut"):
                            outil_affiche = True
                            await self._statut(__event_emitter__, d["si_statut"])
                            continue
                        texte = ((d.get("choices") or [{}])[0].get("delta") or {}).get("content")
                        if texte:
                            if outil_affiche:
                                await self._statut(__event_emitter__, "Claude rédige…", True)
                                outil_affiche = False
                            yield texte
                    if outil_affiche:
                        await self._statut(__event_emitter__, "Terminé", True)
            if not __task__:
                fin = await self._valider_propositions(depuis, __user__, __event_call__, __event_emitter__)
                if fin:
                    yield fin
        except httpx.ConnectError:
            yield "Pont Claude injoignable : sudo systemctl status si-claude-pont (étape 76)."
        except httpx.ReadTimeout:
            yield f"\n\nPas de réponse du pont depuis {self.valves.DELAI_S} s."
