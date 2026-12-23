"""
title: Cellule SI (équipe multi-agents locale)
author: Service informatique Exemple Corp
version: 0.2.0
description: Soumet la demande à la cellule SI locale (si-team, 127.0.0.1:8091), affiche l'avancement des rôles et
  renvoie la synthèse du dossier de décision. Aucune action n'est exécutée sur le SI.
"""

# Installation : Open WebUI → Panneau d'administration → Fonctions → « + » → coller ce fichier → Enregistrer, puis
# roue dentée (Valves) : JETON = contenu de /etc/si-ia/team/api.token (sudo cat). Activer la fonction : le modèle
# « Cellule SI » apparaît dans la liste. Bibliothèque standard uniquement (aucune dépendance à installer).
import asyncio
import json
import urllib.error
import urllib.request

from pydantic import BaseModel, Field


class Pipe:
    class Valves(BaseModel):
        URL_API: str = Field(
            default="http://127.0.0.1:8091", description="API locale de la cellule SI"
        )
        JETON: str = Field(
            default="", description="contenu de /etc/si-ia/team/api.token"
        )
        RAPIDE: bool = Field(
            default=False,
            description="modèle rapide pour tous les rôles, sans révision",
        )
        RECHERCHE_WEB: bool = Field(
            default=False,
            description="collecte : au plus 3 requêtes web publiques, assainies "
            "par si-web (étape 63) ; extraits balisés « contenu externe »",
        )
        DELAI_MAX_S: int = Field(
            default=2700, description="attente maximale d'un dossier"
        )
        INTERVALLE_S: int = Field(default=5, description="intervalle de suivi")

    def __init__(self):
        self.valves = self.Valves()

    def _appel(self, methode, chemin, corps=None):
        donnees = json.dumps(corps).encode("utf-8") if corps is not None else None
        req = urllib.request.Request(
            self.valves.URL_API.rstrip("/") + chemin,
            data=donnees,
            method=methode,
            headers={
                "Authorization": f"Bearer {self.valves.JETON}",
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode("utf-8"))

    async def _statut(self, emetteur, texte, fini=False):
        if emetteur:
            await emetteur(
                {"type": "status", "data": {"description": texte, "done": fini}}
            )

    async def pipe(
        self, body: dict, __user__: dict = None, __event_emitter__=None
    ) -> str:
        msgs = [m for m in body.get("messages") or [] if isinstance(m, dict)]
        der = next((m for m in reversed(msgs) if m.get("role") == "user"), None)
        contenu = der.get("content") if der else ""
        if isinstance(contenu, list):
            contenu = "\n".join(
                str(x.get("text") or "") for x in contenu if isinstance(x, dict)
            )
        demande = str(contenu or "").strip()
        if not demande:
            return "Aucune demande."
        if not self.valves.JETON:
            return "Jeton d'API non configuré (Valves de la fonction : JETON)."
        utilisateur = (
            (__user__ or {}).get("email") or (__user__ or {}).get("name") or "openwebui"
        )
        try:
            r = await asyncio.to_thread(
                self._appel,
                "POST",
                "/v1/decisions",
                {
                    "demande": demande[:8000],
                    "demandeur": f"openwebui:{utilisateur}"[:80],
                    "rapide": self.valves.RAPIDE,
                    "web": bool(self.valves.RECHERCHE_WEB),
                    "diffusion": "local",
                },
            )
        except urllib.error.HTTPError as e:
            return f"Refus de l'API de la cellule SI ({e.code}) : {e.read().decode('utf-8', 'replace')[:300]}"
        except (urllib.error.URLError, OSError) as e:
            return (
                f"API de la cellule SI injoignable ({e}) : systemctl status si-team-api"
            )
        ident = r.get("id")
        await self._statut(__event_emitter__, f"Dossier {ident} soumis à la cellule SI")
        phase, attente = "", 0
        while attente < self.valves.DELAI_MAX_S:
            await asyncio.sleep(self.valves.INTERVALLE_S)
            attente += self.valves.INTERVALLE_S
            try:
                v = await asyncio.to_thread(
                    self._appel, "GET", f"/v1/decisions/{ident}"
                )
            except (urllib.error.URLError, OSError):
                continue
            if v.get("phase") and v["phase"] != phase:
                phase = v["phase"]
                await self._statut(__event_emitter__, f"{ident} : {phase}")
            if v.get("statut") == "termine":
                await self._statut(__event_emitter__, f"Dossier {ident} rédigé", True)
                texte = v.get("restitution") or "Dossier rédigé."
                res = v.get("resultat") or {}
                if self.valves.RECHERCHE_WEB and "Recherche web :" not in texte:
                    texte += (
                        f"\n\nRecherche web : {int(res.get('sources_web') or 0)} source(s) web utilisée(s) "
                        "(contenu externe, extraits non vérifiés)."
                    )
                return texte
            if v.get("statut") == "echec":
                await self._statut(__event_emitter__, f"Dossier {ident} en échec", True)
                return f"Échec de l'instruction : {v.get('erreur')}. Reprise sur la station : si-team reprendre {ident}"
        await self._statut(
            __event_emitter__, "Délai d'attente dépassé (le dossier continue)", True
        )
        return f"Le dossier {ident} est toujours en cours : le consulter plus tard dans l'interface de gestion."
