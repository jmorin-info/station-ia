"""
title: si-docs (documents Word, Excel, PowerPoint, PDF, CSV, OCR)
author: Service informatique Exemple Corp
version: 1.1.0
description: Crée des documents bureautiques et diagrammes Draw.io avec le serveur si-docs de la station (mcpo 127.0.0.1) et les JOINT à la
  réponse : aperçu et téléchargement dans la conversation (docs/production.md).
"""
# Installation (docs/production.md §2.2) : Open WebUI → Espace de travail → Outils → « + » → coller ce fichier →
# Enregistrer ; roue dentée (Valves) : CLE_MCPO = sudo cat /etc/si-ia/mcpo/api.key. Puis Espace de travail → Modèles →
# si-assistant (et si-reflexion, routeur…) → Outils : cocher « si-docs ». Outil PRIVÉ (accès : administrateurs).
#
# Pourquoi un outil Python en plus du serveur d'outils mcpo /si-docs : un serveur d'outils OpenAPI ne peut renvoyer que
# du texte (ou des images) au modèle ; seul un outil Python reçoit __request__, __user__, __metadata__ et
# __event_emitter__, et peut donc (comme la génération d'images d'Open WebUI 0.12.3, routers/images.py upload_image) :
#   1. téléverser le fichier dans le stockage d'Open WebUI au nom de l'UTILISATEUR (upload_file_handler, process=False :
#      pas d'indexation RAG) ;
#   2. le rattacher à la conversation (Chats.insert_chat_files) ;
#   3. émettre l'événement « files » : la réponse affiche la pièce jointe (FileItem → aperçu DOCX/XLSX/PPTX/PDF et
#      téléchargement par /api/v1/files/<id>/content), enregistrée dans l'historique de la conversation.
# Le fichier est lu par la route mcpo /si-docs-fichiers (outil docs_contenu, base64) : le conteneur Open WebUI n'a pas
# accès à /srv/si-kb. L'original reste rangé sur la station dans 99_ADMIN/production/<date>/.
import base64
import io
import hashlib
import json

import httpx
from pydantic import BaseModel, Field


class Tools:
    def _verrou_jointure(self, user, metadata):
        """Verrou par message, commun aux outils SI et à tous les workers Linux."""
        from contextlib import asynccontextmanager
        import asyncio
        import fcntl
        import hashlib
        import json
        import os
        import time
        from pathlib import Path

        @asynccontextmanager
        async def verrou():
            meta = metadata or {}
            chat_id, message_id = meta.get('chat_id'), meta.get('message_id')
            if not chat_id or not message_id or str(chat_id).startswith(('temporary:', 'local:', 'channel:')):
                yield
                return
            # 256 stripes fixes : pas de noms privés ni d'accumulation par conversation.
            key = hashlib.sha256(json.dumps([(user or {}).get('id'), chat_id, message_id]).encode()).hexdigest()
            root = Path('/app/backend/data/cache/si-jointures-verrous')
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(root / (key[:2] + '.lock'), os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
            acquired = False
            try:
                deadline = time.monotonic() + 120
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        acquired = True
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError('Jointure simultanée en cours ; réessayer dans le même message.')
                        await asyncio.sleep(0.05)
                yield
            finally:
                if acquired:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

        return verrou()

    async def _joindre(self, reference, __request__, __user__, __metadata__, __event_emitter__):
        try:
            async with self._verrou_jointure(__user__, __metadata__):
                return await self._joindre_sans_verrou(reference, __request__, __user__, __metadata__, __event_emitter__)
        except (TimeoutError, OSError) as exc:
            return None, 'Jointure temporairement indisponible (' + type(exc).__name__ + ') ; réessayer dans le même message.'

    class Valves(BaseModel):
        URL_MCPO: str = Field(default="http://127.0.0.1:8097", description="passerelle mcpo de la station (127.0.0.1)")
        CLE_MCPO: str = Field(default="", description="sudo cat /etc/si-ia/mcpo/api.key")
        MAX_MO: int = Field(default=20, description="taille maximale d'un fichier joint (Mo)")
        DELAI_S: int = Field(default=900, description="délai maximal d'un appel (OCR long : jusqu'à 15 min)")

    def __init__(self):
        self.valves = self.Valves()
        self.citation = False

    # ------------------------------------------------------------------------------------------------------------
    async def _mcpo(self, route, outil, corps):
        if not self.valves.CLE_MCPO:
            return {"ok": False, "refus": "outil si-docs non configuré (Valves : CLE_MCPO)"}
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(self.valves.DELAI_S, connect=5), trust_env=False) as c:
                r = await c.post(f"{self.valves.URL_MCPO.rstrip('/')}/{route}/{outil}", json=corps,
                                 headers={"Authorization": f"Bearer {self.valves.CLE_MCPO}"})
            d = r.json()
        except httpx.ConnectError:
            return {"ok": False, "refus": "passerelle mcpo arrêtée (sudo systemctl status si-mcpo)"}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "refus": f"si-docs : réponse invalide ({type(e).__name__})"}
        if isinstance(d, str):
            try:
                d = json.loads(d)
            except ValueError:
                d = {"ok": False, "refus": d[:300]}
        if r.status_code >= 400:
            return {"ok": False, "refus": f"mcpo HTTP {r.status_code} : {str(d)[:300]}"}
        return d if isinstance(d, dict) else {"ok": False, "refus": str(d)[:300]}

    @staticmethod
    async def _statut(em, texte, fini=False):
        if em:
            await em({"type": "status", "data": {"description": texte, "done": fini}})

    async def _joindre_sans_verrou(self, reference, __request__, __user__, __metadata__, __event_emitter__):
        """Téléverse le fichier produit dans Open WebUI au nom de l'utilisateur et l'affiche en pièce jointe."""
        from fastapi import UploadFile
        from open_webui.models.chats import Chats
        from open_webui.models.users import Users
        from open_webui.routers.files import upload_file_handler

        d = await self._mcpo("si-docs-fichiers", "docs_contenu", {"reference": reference})
        if not d.get("ok"):
            return None, d.get("refus") or d.get("erreur") or "fichier illisible"
        data = base64.b64decode(d["base64"])
        if len(data) > self.valves.MAX_MO * 1024 * 1024:
            return None, f"fichier > {self.valves.MAX_MO} Mo : récupérable sur la station ({reference})"
        user = await Users.get_user_by_id((__user__ or {}).get("id", ""))
        if not user or __request__ is None:
            return None, "contexte Open WebUI indisponible (utilisateur ou requête)"
        meta = __metadata__ or {}
        chat_id, message_id = meta.get("chat_id"), meta.get("message_id")
        try:
            from open_webui.utils.chat_id import is_saved_chat_id
        except ImportError:
            def is_saved_chat_id(c):
                return bool(c) and not str(c).startswith(("temporary:", "local:", "channel:"))
        if message_id and is_saved_chat_id(chat_id):
            owner_chat = await Chats.get_chat_by_id_and_user_id(chat_id, user.id)
            owner_message = await Chats.get_message_by_id_and_message_id(chat_id, message_id) if owner_chat else None
            if not owner_chat or not owner_message:
                return None, 'Conversation ou message propriétaire absent ; aucune jointure effectuée.'
        content_sha256 = hashlib.sha256(data).hexdigest()
        if message_id and is_saved_chat_id(chat_id):
            for existing in owner_message.get('files', []):
                if existing.get('type') != 'file' or existing.get('name') != d["nom"] or existing.get('sha256') != content_sha256:
                    continue
                from open_webui.models.files import Files
                stored = await Files.get_file_by_id_and_user_id(existing.get('id'), user.id)
                if not stored:
                    continue
                piece = dict(existing)
                piece['download_url'] = '/api/v1/files/' + piece['id'] + '/content?attachment=true'
                if __event_emitter__:
                    try:
                        await __event_emitter__({'type':'chat:message:files', 'data':{'files':owner_message['files']}})
                    except Exception:
                        piece['avertissement'] = 'Pièce jointe déjà enregistrée ; recharger la conversation.'
                return piece, None
        fichier = UploadFile(file=io.BytesIO(data), filename=d["nom"], headers={"content-type": d["type"]})
        item = await upload_file_handler(__request__, file=fichier,
                                         metadata={"source": "si-docs", "reference": reference,
                                                   **({"chat_id": chat_id, "message_id": message_id}
                                                      if is_saved_chat_id(chat_id) else {})},
                                         process=False, user=user)
        fid = item.id if hasattr(item, "id") else item.get("id")
        piece = {"type": "file", "id": fid, "url": fid, "name": d["nom"], "size": d["taille"], "content_type": d["type"]}
        piece['sha256'] = content_sha256
        piece['download_url'] = '/api/v1/files/' + fid + '/content?attachment=true'
        persisted_files = None
        if message_id and is_saved_chat_id(chat_id):
            try:
                await Chats.insert_chat_files(chat_id=chat_id, message_id=message_id, file_ids=[fid], user_id=user.id)
                persisted_files = await Chats.add_message_files_by_id_and_message_id(chat_id, message_id, [piece])
                if not persisted_files or not any(f.get('id') == fid for f in persisted_files):
                    return None, 'Fichier téléversé mais non attaché au message ; reprendre la jointure. Identifiant : ' + fid
                checked = await Chats.get_message_by_id_and_message_id(chat_id, message_id)
                if not checked or not any(f.get('id') == fid for f in checked.get('files', [])):
                    return None, 'Persistance de la pièce jointe non vérifiée ; identifiant : ' + fid
            except Exception as exc:
                return None, 'Échec de persistance de la pièce jointe (' + type(exc).__name__ + ') ; identifiant : ' + fid
        if __event_emitter__:
            try:
                await __event_emitter__({'type': 'chat:message:files' if persisted_files else 'files',
                                         'data': {'files': persisted_files or [piece]}})
            except Exception as exc:
                if persisted_files:
                    piece['avertissement'] = 'Pièce jointe enregistrée ; affichage immédiat indisponible, recharger la conversation.'
                else:
                    return None, 'Affichage de la pièce jointe impossible (' + type(exc).__name__ + ')'
        elif not persisted_files:
            return None, 'Fichier téléversé mais aucun message sauvegardé ni canal d’affichage ; identifiant : ' + fid
        return piece, None

    async def _produire(self, outil, corps, __request__, __user__, __metadata__, __event_emitter__):
        await self._statut(__event_emitter__, f"si-docs : {outil.replace('docs_', '').replace('_', ' ')}…")
        r = await self._mcpo("si-docs", outil, corps)
        if not r.get("ok"):
            await self._statut(__event_emitter__, "si-docs : refus", True)
            return json.dumps({"statut": "refus", "detail": r.get("refus") or r.get("erreur")}, ensure_ascii=False)
        piece, err = await self._joindre(r["reference"], __request__, __user__, __metadata__, __event_emitter__)
        await self._statut(__event_emitter__, f"si-docs : {r['nom']} " + ("joint" if piece else "créé"), True)
        sortie = {"statut": "ok" if piece else "cree_non_joint", "reference": r["reference"], "fichier": r["nom"], "taille_octets": r["taille"],
                  "rangement_station": f"99_ADMIN/production/{r['reference']}"}
        for k in ("feuilles", "diapositives", "extrait", "caracteres_reconnus", "convertisseur"):
            if r.get(k) is not None:
                sortie[k] = r[k]
        if piece:
            sortie["download_url"] = piece["download_url"]
            sortie["message"] = ("Le fichier est DÉJÀ joint à ta réponse (aperçu et téléchargement en un clic) : ne "
                                 "pas recopier son contenu ni inventer de lien ; le présenter en une ou deux phrases.")
        else:
            sortie["message"] = f"Fichier créé sur la station mais non joint : {err}"
        previews = []
        for preview in r.get('apercus') or []:
            if not preview.get('ok') or not preview.get('reference'):
                continue
            attached, problem = await self._joindre(preview['reference'], __request__, __user__, __metadata__, __event_emitter__)
            previews.append({'nom':preview.get('nom'),'reference':preview['reference'],
                             'joint':bool(attached),'download_url':attached.get('download_url') if attached else None,
                             'detail':problem})
        if previews:
            sortie['apercus'] = previews
        for field in ('apercus_rendu','avertissement_apercus'):
            if r.get(field):
                sortie[field] = r[field]
        if any(not p['joint'] for p in previews):
            sortie['avertissement_livraison'] = 'Le fichier principal et les aperçus ont des états de jointure distincts ; vérifier le détail.'
        return json.dumps(sortie, ensure_ascii=False)

    # ------------------------------------------------------------------------------------------------------------
    async def creer_diagramme_drawio(self, titre: str, elements_json: str, nom_fichier: str = "",
                                      __request__=None, __user__=None, __metadata__=None,
                                      __event_emitter__=None) -> str:
        """Crée un diagramme diagrams.net éditable (.drawio) et le joint avec ses aperçus PNG/SVG pour le placement automatique. Les aperçus Graphviz ne sont pas un rendu natif diagrams.net.

        Fournis TOUJOURS les trois arguments de la fonction : titre, elements_json et nom_fichier (ce dernier peut
        être une chaîne vide). elements_json doit être une CHAÎNE JSON avec les clés racine "noeuds" et
        "liaisons", et éventuellement "orientation" ("TB" haut-bas par défaut ou "LR" gauche-droite). Exemple valide :
        {"noeuds":[{"id":"node1","texte":"Départ","type":"start"},
        {"id":"node2","texte":"Traitement","type":"process"}],
        "liaisons":[{"de":"node1","vers":"node2","texte":"suite"}]}.

        Chaque noeud doit avoir un id unique commençant par une lettre (puis lettres, chiffres, _, . ou - ; 1 à
        40 caractères), et un texte non vide de 240 caractères maximum. Le type est facultatif et vaut process par
        défaut ; valeurs admises : process, decision, start, end, data, document. Chaque liaison utilise les clés
        de et vers dont les valeurs sont des ids existants ; texte est facultatif. x et y doivent être fournis
        ensemble, en pixels. Sans coordonnées, le placement suit les liaisons et les dimensions s’adaptent au texte.
        Préférer ce placement automatique; x/y servent à imposer une position. Maximum : 120 noeuds et 240 liaisons.
        """
        return await self._produire("docs_creer_drawio", {"titre": titre, "elements_json": elements_json,
                                                           "nom_fichier": nom_fichier},
                                    __request__, __user__, __metadata__, __event_emitter__)

    async def creer_document_word(self, titre: str, contenu_markdown: str, nom_fichier: str = "",
                                  reference_doc: str = "", version: str = "", classification: str = "",
                                  sommaire: bool = False, __request__=None, __user__=None, __metadata__=None,
                                  __event_emitter__=None) -> str:
        """
        Crée un document Word (.docx) professionnel et le joint à la réponse.
        :param titre: titre du document (page de titre)
        :param contenu_markdown: corps en Markdown : ## titres, listes « - » ou « 1. », tableaux « | a | b | » avec ligne
            « |---|---| », **gras**, `code`, blocs ```, > citation, \\pagebreak pour un saut de page
        :param nom_fichier: nom souhaité (sans chemin), facultatif
        :param reference_doc: référence documentaire SMSI (ex. PRO_SAUV_03, POL_SSI_01), facultatif
        :param version: version (ex. 1.0), facultatif
        :param classification: ex. « Diffusion interne » (défaut), « Confidentiel »
        :param sommaire: true pour une table des matières
        """
        return await self._produire("docs_creer_docx", {
            "titre": titre, "contenu": contenu_markdown, "nom_fichier": nom_fichier, "reference_doc": reference_doc,
            "version": version, "classification": classification, "sommaire": sommaire},
            __request__, __user__, __metadata__, __event_emitter__)

    async def creer_classeur_excel(self, feuilles_json: str = "", contenu_markdown: str = "", nom_fichier: str = "",
                                   titre: str = "", __request__=None, __user__=None, __metadata__=None,
                                   __event_emitter__=None) -> str:
        """
        Crée un classeur Excel (.xlsx) et le joint à la réponse.
        :param feuilles_json: JSON : [{"nom": "Feuille", "entetes": ["Col1", "Col2"], "lignes": [["a", 1]],
            "formats": {"B": "#,##0.00"}, "total": true}] ; formules « =SUM(B2:B9) » permises (fonctions courantes)
        :param contenu_markdown: variante : tableaux Markdown, un titre ## avant chaque tableau = nom de la feuille
        :param nom_fichier: nom souhaité, facultatif
        :param titre: titre du classeur, facultatif
        """
        return await self._produire("docs_creer_xlsx", {"feuilles": feuilles_json, "contenu": contenu_markdown,
                                                        "nom_fichier": nom_fichier, "titre": titre},
                                    __request__, __user__, __metadata__, __event_emitter__)

    async def creer_fichier_csv(self, entetes_json: str = "", lignes_json: str = "", contenu_markdown: str = "",
                                nom_fichier: str = "", separateur: str = ";", __request__=None, __user__=None,
                                __metadata__=None, __event_emitter__=None) -> str:
        """
        Crée un fichier CSV (UTF-8, séparateur « ; » pour Excel en français) et le joint à la réponse.
        :param entetes_json: JSON ["Nom", "Valeur"]
        :param lignes_json: JSON [["a", 1], ["b", 2]]
        :param contenu_markdown: variante : un tableau Markdown
        :param nom_fichier: nom souhaité, facultatif
        :param separateur: ; (défaut) , tab ou |
        """
        return await self._produire("docs_creer_csv", {"entetes": entetes_json, "lignes": lignes_json,
                                                       "contenu": contenu_markdown, "nom_fichier": nom_fichier,
                                                       "separateur": separateur},
                                    __request__, __user__, __metadata__, __event_emitter__)

    async def creer_presentation(self, titre: str, contenu_markdown: str, nom_fichier: str = "", sous_titre: str = "",
                                 __request__=None, __user__=None, __metadata__=None, __event_emitter__=None) -> str:
        """
        Crée une présentation PowerPoint (.pptx 16:9) et la joint à la réponse.
        :param titre: titre de la présentation (diapositive de titre)
        :param contenu_markdown: chaque « ## Titre » ouvre une diapositive ; listes « - » (3 à 6 puces, une idée par
            diapositive) ; un tableau Markdown par diapositive ; « > Notes : … » = notes de l'orateur
        :param nom_fichier: nom souhaité, facultatif
        :param sous_titre: sous-titre de la diapositive de titre, facultatif
        """
        return await self._produire("docs_creer_pptx", {"titre": titre, "contenu": contenu_markdown,
                                                        "nom_fichier": nom_fichier, "sous_titre": sous_titre},
                                    __request__, __user__, __metadata__, __event_emitter__)

    async def creer_pdf(self, titre: str, contenu: str, source: str = "markdown", nom_fichier: str = "",
                        reference_doc: str = "", version: str = "", classification: str = "", __request__=None,
                        __user__=None, __metadata__=None, __event_emitter__=None) -> str:
        """
        Crée un PDF et le joint à la réponse.
        :param titre: titre du document
        :param contenu: Markdown (défaut, même mise en page que Word) ou HTML autonome si source=html
        :param source: markdown ou html
        :param nom_fichier: nom souhaité, facultatif
        :param reference_doc: référence documentaire, facultatif
        :param version: version, facultatif
        :param classification: classification, facultatif
        """
        return await self._produire("docs_creer_pdf", {"titre": titre, "contenu": contenu, "source": source,
                                                       "nom_fichier": nom_fichier, "reference_doc": reference_doc,
                                                       "version": version, "classification": classification},
                                    __request__, __user__, __metadata__, __event_emitter__)

    async def creer_markdown(self, titre: str, contenu: str, nom_fichier: str = "", __request__=None, __user__=None,
                             __metadata__=None, __event_emitter__=None) -> str:
        """
        Crée un fichier Markdown (.md) et le joint à la réponse.
        :param titre: titre
        :param contenu: texte Markdown
        :param nom_fichier: nom souhaité, facultatif
        """
        return await self._produire("docs_creer_markdown", {"titre": titre, "contenu": contenu,
                                                            "nom_fichier": nom_fichier},
                                    __request__, __user__, __metadata__, __event_emitter__)

    async def convertir_fichier(self, chemin: str, format_cible: str, __request__=None, __user__=None,
                                __metadata__=None, __event_emitter__=None) -> str:
        """
        Convertit un fichier de la station et joint le résultat.
        :param chemin: référence d'un fichier produit (ex. 2026-10-25/rapport.docx), du dossier d'échange (echange/…)
            ou document de la base (ex. 30_DOCUMENTATION/procedures/x.pdf)
        :param format_cible: pdf, docx, odt, xlsx, ods, pptx, html, txt, csv, ou md (texte Markdown expurgé)
        """
        return await self._produire("docs_convertir", {"chemin": chemin, "format_cible": format_cible},
                                    __request__, __user__, __metadata__, __event_emitter__)

    async def ocr_document(self, chemin: str, langues: str = "fra+eng", __request__=None, __user__=None,
                           __metadata__=None, __event_emitter__=None) -> str:
        """
        OCR d'un PDF scanné ou d'une image de la station : joint un PDF interrogeable et renvoie le début du texte.
        :param chemin: référence du fichier (production, echange/… ou base)
        :param langues: fra+eng (défaut)
        """
        return await self._produire("docs_ocr", {"chemin": chemin, "langues": langues},
                                    __request__, __user__, __metadata__, __event_emitter__)

    async def joindre_fichier(self, reference: str, __request__=None, __user__=None, __metadata__=None,
                              __event_emitter__=None) -> str:
        """
        Joint à la réponse un fichier déjà présent dans le dossier de production de la station, par exemple un fichier
        écrit par le Code Interpreter dans /home/jovyan/echange (référence « echange/<nom> »).
        :param reference: référence relative à 99_ADMIN/production (ex. echange/graphique.png, 2026-10-25/note.docx)
        """
        piece, err = await self._joindre(reference, __request__, __user__, __metadata__, __event_emitter__)
        if piece:
            return json.dumps({"statut": "ok", "fichier": piece["name"], "download_url": piece["download_url"], "message": "Fichier joint à la réponse."},
                              ensure_ascii=False)
        return json.dumps({"statut": "refus", "detail": err}, ensure_ascii=False)
