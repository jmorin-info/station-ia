"""
title: Duo SI (modèle local + Claude)
author: Service informatique Exemple Corp
version: 0.1.0
description: si-assistant (LOCAL, toutes données lisibles sauf « restreint ») instruit la question avec les outils de la
  station puis transmet à Claude (abonnement, pont si-claude-pont) un DOSSIER synthétique, anonymisé et expurgé, affiché
  à l'utilisateur. Questions simples : réponse locale sans quota Claude. Quota épuisé / pont en erreur : synthèse locale.
"""
# Installation (docs/duo.md §4) : Open WebUI → Panneau d'administration → Fonctions → « + » → coller ce fichier →
# Enregistrer ; Valves : JETON_PONT = sudo cat /etc/si-ia/pont/api.token ; CLE_MCPO = sudo cat /etc/si-ia/mcpo/api.key ;
# activer ; rendre les modèles « Duo SI » PRIVÉS (Admin → Paramètres → Modèles), comme les modèles Claude.
# Aucun service supplémentaire : la fonction appelle Ollama, mcpo et le pont, tous en 127.0.0.1 (réseau hôte).
# Dépendances : httpx, pydantic (présents dans l'image Open WebUI). Aucune donnée n'est écrite hors du journal.
import asyncio
import datetime as dt
import hashlib
import json
import re
import time

import httpx
from pydantic import BaseModel, Field

# ------------------------------------------------------------------------------------------------ expurgation
# Copie conforme des motifs de kb/redact.py (le conteneur Open WebUI n'a pas accès au package) ; parité vérifiée
# par duo/tests/test_duo.py. Les sorties des outils mcpo sont déjà expurgées par si-mcp : ceci est une 2e barrière.
MASQUE = "‹SECRET-EXPURGÉ›"
_SUBS = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S), MASQUE),
    (re.compile(r"(?im)^(\s*set\s+(?:password|passwd|psksecret|secret|key|private-key|passphrase|auth-password|"
                r"priv-password|radius-secret|sso-password|ldap-password|server-key)\s+).*$"), r"\1" + MASQUE),
    (re.compile(r"(?i)(\b(?:plaintext|sha1|sha256|encrypted-key|encrypted)\s+)(\"?)(?!‹)[^\s\"]+\2"), r"\1" + MASQUE),
    (re.compile(r"(?im)^(\s*(?:radius-server|tacacs-server)\b.*?\bkey\s+)(\"?)[^\s\"]+\2"), r"\1" + MASQUE),
    (re.compile(r"(?im)^(\s*snmp-server\s+community\s+)(\"?)[^\s\"]+\2"), r"\1" + MASQUE),
    (re.compile(r"(?i)(-(?:Pwd|Password|Passwd|Secret|Token|ApiKey|ClientSecret)\s+)([\"'])(.+?)\2"), r"\1\2" + MASQUE + r"\2"),
    (re.compile(r"(?i)(ConvertTo-SecureString\s+)([\"'])(.+?)\2"), r"\1\2" + MASQUE + r"\2"),
    (re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{16,}"), r"\1" + MASQUE),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), MASQUE),
    (re.compile(r"\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}|gh[pousr]_[A-Za-z0-9]{30,}|"
                r"xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})\b"), MASQUE),
    (re.compile(r"(?i)(\bcpassword\s*=\s*\")[^\"]+\""), r"\1" + MASQUE + "\""),
    (re.compile(r"(?i)\b(password|passwd|pwd|mdp|mot de passe|secret|token|api[_-]?key|apikey|client[_-]?secret|"
                r"psk|passphrase|community)\b(\s*(?:[:=]|est|is|:=)?\s*)([\"']?)(?!‹)([^\s\"',;<>‹›]{6,})\3"),
     r"\1\2\3" + MASQUE + r"\3"),
]
_TOKEN = re.compile(r"[^\s\"'`,;()<>\[\]{}]{8,}")


def redact(text, empreintes=frozenset()):
    """Équivalent de kb/redact.redact : (texte expurgé, nombre de remplacements)."""
    n = 0
    for rx, rep in _SUBS:
        text, k = rx.subn(rep, text)
        n += k
    if empreintes:
        def _k(m):
            nonlocal n
            t = m.group(0)
            for cand in (t, t.rstrip(".,:;!?)"), t.strip("'\"")):
                if hashlib.sha256(cand.encode("utf-8")).hexdigest() in empreintes:
                    n += 1
                    return t.replace(cand, MASQUE)
            return t
        text = _TOKEN.sub(_k, text)
    return text, n


# Motifs propres au Duo (texte destiné à Claude uniquement)
_IP_INTERNE = re.compile(r"\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|"
                         r"169\.254(?:\.\d{1,3}){2})(?:/\d{1,2})?\b")
_IP_TOUTE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b")
_COMPTES = [
    re.compile(r"\b[A-Za-z][\w.-]{1,30}\\[A-Za-z0-9._$-]{2,}"),                           # DOMAINE\compte
    re.compile(r"\b[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b"),                         # adresses / UPN
    re.compile(r"(?i)\b(?:adm|admin|svc|srv|tst|ext)[-_.][A-Za-z0-9._-]{2,}\b"),      # comptes de service/admin
    re.compile(r"(?i)\bS-1-5-21(?:-\d+){3,4}\b"),                                          # SID
]
_COMPTE_VALEUR = re.compile(r"(?i)\b(utilisateur|user(?:name)?|login|identifiant|compte|account|samaccountname|upn|"
                            r"owner|propriétaire)\b(\s*[:=]\s*)([\"']?)([^\s\"',;]{2,})\3")
_HOTE = re.compile(r"\b(?:SA|SB|SC|SD)-[A-Z0-9][A-Z0-9-]{1,}\b", re.I)
_MOT = re.compile(r"\w+", re.U)


def ngrammes(texte, n):
    mots = [m.lower() for m in _MOT.findall(texte)]
    return {hash(" ".join(mots[i:i + n])) for i in range(0, max(0, len(mots) - n + 1))}


def assainir(texte, extraits_bruts=(), ip="internes", comptes=True, hotes=False, termes=(), copie_mots=10,
             empreintes=frozenset()):
    """Expurgation mécanique d'un texte destiné à Claude. Renvoie (texte, statistiques).
    1. secrets (motifs de kb/redact + empreintes connues) ; 2. IP internes (ou toutes) ; 3. comptes (DOMAINE\\x, UPN,
    préfixes adm/svc…, « utilisateur: x », SID) ; 4. noms d'hôtes (option) ; 5. termes imposés (valve) ;
    6. anti-recopie : toute ligne qui reprend mot pour mot ≥ copie_mots mots d'une sortie d'outil local est retirée."""
    st = {"secrets": 0, "ip": 0, "comptes": 0, "hotes": 0, "termes": 0, "lignes_retirees": 0}
    texte, st["secrets"] = redact(texte, empreintes)
    if ip in ("internes", "toutes"):
        texte, st["ip"] = (_IP_TOUTE if ip == "toutes" else _IP_INTERNE).subn("‹IP›", texte)
    if comptes:
        texte, k = _COMPTE_VALEUR.subn(lambda m: m.group(1) + m.group(2) + "‹COMPTE›", texte)
        st["comptes"] += k
        for rx in _COMPTES:
            texte, k = rx.subn("‹COMPTE›", texte)
            st["comptes"] += k
    if hotes:
        texte, st["hotes"] = _HOTE.subn("‹HÔTE›", texte)
    for t in termes:
        if t:
            texte, k = re.subn(re.escape(t), "‹MASQUÉ›", texte, flags=re.I)
            st["termes"] += k
    if copie_mots and extraits_bruts:
        bruts = set()
        for e in extraits_bruts:
            bruts |= ngrammes(e, copie_mots)
        lignes = []
        for l in texte.split("\n"):
            if bruts and ngrammes(l, copie_mots) & bruts:
                st["lignes_retirees"] += 1
                lignes.append("- [ligne retirée : recopie d'un extrait brut local]")
            else:
                lignes.append(l)
        texte = "\n".join(lignes)
    return texte, st


# ------------------------------------------------------------------------------------------------ consignes
CONSIGNE_TRIAGE = """Tu tries les questions posées à l'assistant informatique d'EXEMPLE. Réponds UNIQUEMENT en JSON :
{"type": "simple" | "complexe", "confiance": 0.0-1.0}
simple : salutation, définition ou connaissance générale, calcul, reformulation, question courte dont la réponse tient
en quelques lignes (y compris une recherche ponctuelle dans la base documentaire : « quelle est la version de X ? »).
complexe : analyse, diagnostic croisant plusieurs sources, conception, comparaison d'options, plan d'action ou de
migration, rédaction longue, décision, revue de sécurité ou de conformité."""

CONSIGNE_LOCALE = """Tu es si-assistant, le modèle LOCAL de la station IA d'Exemple Corp. Réponds en français à
utilisateur (administrateur). Utilise tes outils (lecture seule) si la question porte sur le SI
d'EXEMPLE ; au plus {n} appels. Cite les sources (chemin du document ou outil). Distingue constat et hypothèse.
N'affiche jamais de secret. Sois concis."""

CONSIGNE_DOSSIER = """Tu es si-assistant, le modèle LOCAL de la station IA d'Exemple Corp, en binôme avec Claude
(modèle externe, dans le cloud). Ta mission : rassembler avec tes outils (lecture seule ; au plus {n} appels) les
faits utiles pour répondre à la question, puis rédiger un DOSSIER destiné à Claude.

RÈGLE DE CONFIDENTIALITÉ ABSOLUE : le dossier SORT de la station. Les données de la base classées « local » ne doivent
jamais en sortir telles quelles. Donc dans le dossier :
- AUCUN extrait brut (pas de citation, de configuration, de journal, de tableau ou de liste recopiés) ;
- aucun secret, mot de passe, clé, jeton ; aucun nom de compte, d'utilisateur ou de personne ; aucune adresse IP ;
- seulement des constats SYNTHÉTIQUES, agrégés ou anonymisés (ex. « 3 jobs de sauvegarde sur 41 en échec cette
  semaine, tous vers le même dépôt » plutôt que leurs noms) ;
- si une information utile est trop sensible pour être généralisée, indique seulement qu'elle existe localement.

Quand tu as assez d'éléments, réponds UNIQUEMENT par le dossier, en Markdown, 600 mots au plus, ainsi :
## Faits
- constat synthétique [n]
## Sources
- [n] chemin du document ou nom de l'outil (date si connue)
## Incertitudes
- ce qui manque, est contradictoire ou à vérifier
## Détails gardés en local
- nature des informations non transmises (sans leur contenu)"""

CONSIGNE_CLAUDE = """[Duo SI] Tu travailles en binôme avec si-assistant, le modèle LOCAL de la station, qui a accès à
toutes les données du SI, y compris celles classées « local » qui ne doivent pas sortir de la station. Il a instruit la
question et préparé le dossier ci-dessous : constats synthétiques et anonymisés ; les éléments notés ‹…› sont masqués
volontairement, ne cherche pas à les reconstituer. Tu gardes tes outils habituels (données cloud-ok). S'il te manque un
détail, tu peux interroger le modèle local (local_ask, local_summarize, local_extract) : {n} appel(s) au plus au total,
seulement si c'est indispensable. Réponds en français, directement à la question de l'utilisateur, de façon structurée et
concise ; signale ce qui reste incertain. N'ajoute pas de section « sources » : elle est ajoutée automatiquement."""

CONSIGNE_REPLI = """Tu es si-assistant, le modèle LOCAL de la station IA d'Exemple Corp. Claude n'est pas
disponible : rédige toi-même la réponse complète à la question de l'utilisateur, en français, structurée, à partir des
résultats d'outils et du dossier ci-dessous. Cite les sources [n] / chemins. Distingue constat et hypothèse, signale
les incertitudes. N'affiche jamais de secret."""

OUTILS_WEB = {"web_search", "web_read", "veille_latest"}           # contenu public : exclu de l'anti-recopie
OUTILS_INTERDITS = {"doc_propose", "si_team_decide"}               # écriture / instruction lourde : jamais
MARQUE_OUTIL = "🔧"


def _texte(contenu):
    if isinstance(contenu, list):
        return "\n".join(str(x.get("text") or "") for x in contenu if isinstance(x, dict))
    return str(contenu or "")


def _sans_details(t):
    """Retire des messages précédents les blocs repliables (dossier affiché) et la section de répartition."""
    t = re.sub(r"<details\b.*?</details>", "", t, flags=re.S)
    return re.sub(r"\n---\n\*\*Sources et répartition\*\*.*$", "", t, flags=re.S).strip()


def _fence(t):
    return "```text\n" + t.replace("```", "'''") + "\n```"


class Pipe:
    class Valves(BaseModel):
        URL_OLLAMA: str = Field(default="http://127.0.0.1:11434", description="Ollama (local)")
        MODELE_LOCAL: str = Field(default="si-assistant:latest", description="modèle local (gpt-oss:20b)")
        NUM_CTX: int = Field(default=0, description="contexte local ; 0 = celui du modèle (évite un rechargement)")
        URL_MCPO: str = Field(default="http://127.0.0.1:8097", description="outils de la station (client LOCAL)")
        CLE_MCPO: str = Field(default="", description="contenu de /etc/si-ia/mcpo/api.key")
        OUTILS_LOCAUX: str = Field(
            default="kb_search,kb_read,audit_summary,docker_status,graph_impact,graph_path,graph_backup_coverage,"
                    "drift_latest,web_search,web_read,veille_latest,connecteurs_etat,veeam_jobs_etat,"
                    "veeam_echecs_recents,veeam_depots,vcenter_hotes,vcenter_datastores,vcenter_alarmes,"
                    "fortigate_etat,fmg_etat_synchro,eset_couverture,centreon_etat,centreon_alertes",
            description="outils mcpo proposés au modèle local (liste, ou * = tous sauf doc_propose)")
        URL_PONT: str = Field(default="http://127.0.0.1:8099", description="pont si-claude-pont")
        JETON_PONT: str = Field(default="", description="contenu de /etc/si-ia/pont/api.token")
        TRIAGE: bool = Field(default=True, description="tri local simple/complexe avant d'engager Claude")
        SEUIL_SIMPLE: float = Field(default=0.7, description="confiance minimale pour répondre localement")
        MAX_TOURS_LOCAUX: int = Field(default=6, description="appels d'outils max. du modèle local (phase dossier)")
        MAX_TOURS_SIMPLE: int = Field(default=3, description="appels d'outils max. pour une réponse locale directe")
        MAX_ALLERS_RETOURS: int = Field(default=2, description="appels de Claude au modèle local (local_ask…)")
        MAX_OUTILS_CLAUDE: int = Field(default=10, description="outils de Claude au-delà desquels la réponse est coupée")
        MASQUER_IP: str = Field(default="internes", description="internes | toutes | aucune")
        MASQUER_COMPTES: bool = Field(default=True, description="DOMAINE\\compte, UPN, adm-/svc-, SID, « utilisateur: x »")
        MASQUER_HOTES: bool = Field(default=False, description="noms d'hôtes SA-/SB-/SC-/SD-…")
        TERMES_MASQUES: str = Field(default="", description="termes à toujours masquer (virgules : noms, clients…)")
        COPIE_MOTS: int = Field(default=10, description="anti-recopie : n mots consécutifs repris d'un outil = ligne retirée")
        DOSSIER_MAX: int = Field(default=8000, description="taille max. du dossier envoyé (caractères)")
        HISTORIQUE_CLAUDE: int = Field(default=2, description="questions précédentes (expurgées) transmises à Claude")
        CONFIRMER_ENVOI: bool = Field(default=False, description="demander une confirmation avant chaque envoi à Claude")
        FICHIER_EMPREINTES: str = Field(default="", description="copie facultative de secrets-connus.sha256 "
                                        "(ex. /app/backend/data/duo/secrets-connus.sha256)")
        JOURNAL: str = Field(default="", description="fichier JSONL facultatif (ex. /app/backend/data/duo/journal.jsonl) ; "
                             "toujours aussi dans le journal d'Open WebUI (DUO_JOURNAL)")
        DELAI_LOCAL_S: int = Field(default=300, description="délai d'un appel au modèle local")
        BUDGET_LOCAL_S: int = Field(default=420, description="au-delà, plus d'outil : le modèle local conclut")
        DELAI_PONT_S: int = Field(default=960, description="attente maximale du pont")
        CITATIONS: bool = Field(default=True, description="afficher les sorties d'outils locaux en citations (local)")

    def __init__(self):
        self.type = "manifold"
        self.valves = self.Valves()
        self._outils = None          # (horodatage, schémas Ollama, nom → chemin mcpo)

    def pipes(self):
        return [{"id": "duo-sonnet", "name": "Duo SI (Claude Sonnet)"},
                {"id": "duo-opus", "name": "Duo SI (Claude Opus)"}]

    # ----------------------------------------------------------------------------------------- utilitaires
    async def _statut(self, em, texte, fini=False):
        if em:
            await em({"type": "status", "data": {"description": texte, "done": fini}})

    def _empreintes(self):
        try:
            with open(self.valves.FICHIER_EMPREINTES, encoding="utf-8") as f:
                return frozenset(l.strip().lower() for l in f if re.fullmatch(r"\s*[0-9a-fA-F]{64}\s*", l))
        except (OSError, TypeError):
            return frozenset()

    def _assainir(self, texte, bruts=()):
        v = self.valves
        return assainir(texte, bruts, ip=v.MASQUER_IP, comptes=v.MASQUER_COMPTES, hotes=v.MASQUER_HOTES,
                        termes=[t.strip() for t in v.TERMES_MASQUES.split(",") if t.strip()],
                        copie_mots=v.COPIE_MOTS, empreintes=self._empreintes())

    def _journal(self, entree):
        entree = {"horodatage": dt.datetime.now().astimezone().isoformat(timespec="seconds"), **entree}
        ligne = json.dumps(entree, ensure_ascii=False)
        print("DUO_JOURNAL " + ligne)
        if self.valves.JOURNAL:
            try:
                import os
                os.makedirs(os.path.dirname(self.valves.JOURNAL), exist_ok=True)
                with open(self.valves.JOURNAL, "a", encoding="utf-8") as f:
                    f.write(ligne + "\n")
            except OSError as e:
                print(f"duo_pipe : journal non écrit ({e})")

    async def _ollama(self, client, messages, think="low", outils=None, fmt=None, num_predict=2048):
        corps = {"model": self.valves.MODELE_LOCAL, "messages": messages, "stream": False, "think": think,
                 "options": {"num_predict": num_predict, "temperature": 0.2}}
        if self.valves.NUM_CTX:
            corps["options"]["num_ctx"] = self.valves.NUM_CTX
        if outils:
            corps["tools"] = outils
        if fmt:
            corps["format"] = fmt
        r = await client.post(self.valves.URL_OLLAMA.rstrip("/") + "/api/chat", json=corps,
                              timeout=httpx.Timeout(self.valves.DELAI_LOCAL_S, connect=5))
        r.raise_for_status()
        return r.json().get("message") or {}

    async def _ollama_flux(self, client, messages, think="high", num_predict=6000):
        corps = {"model": self.valves.MODELE_LOCAL, "messages": messages, "stream": True, "think": think,
                 "options": {"num_predict": num_predict, "temperature": 0.3}}
        if self.valves.NUM_CTX:
            corps["options"]["num_ctx"] = self.valves.NUM_CTX
        async with client.stream("POST", self.valves.URL_OLLAMA.rstrip("/") + "/api/chat", json=corps,
                                 timeout=httpx.Timeout(self.valves.DELAI_LOCAL_S * 2, connect=5)) as r:
            r.raise_for_status()
            async for ligne in r.aiter_lines():
                if not ligne.strip():
                    continue
                try:
                    d = json.loads(ligne)
                except ValueError:
                    continue
                t = (d.get("message") or {}).get("content")
                if t:
                    yield t
                if d.get("done"):
                    break

    # ----------------------------------------------------------------------------------------- outils mcpo
    async def _catalogue(self, client):
        """Schémas Ollama des outils autorisés, construits depuis l'OpenAPI de chaque serveur mcpo (cache 10 min)."""
        if self._outils and time.monotonic() - self._outils[0] < 600:
            return self._outils[1], self._outils[2]
        voulus = {t.strip() for t in self.valves.OUTILS_LOCAUX.split(",") if t.strip()}
        schemas, chemins = [], {}
        base = self.valves.URL_MCPO.rstrip("/")
        h = {"Authorization": f"Bearer {self.valves.CLE_MCPO}"}
        try:
            racine = (await client.get(base + "/openapi.json", headers=h, timeout=5)).json()
            serveurs = [p.strip("/").split("/")[0] for p in racine.get("paths", {})] or []
        except (httpx.HTTPError, ValueError):
            serveurs = []
        serveurs = [s for s in dict.fromkeys(serveurs) if s] or ["si-local", "si-graph", "si-web", "si-connecteurs"]
        for srv in serveurs:
            try:
                api = (await client.get(f"{base}/{srv}/openapi.json", headers=h, timeout=5)).json()
            except (httpx.HTTPError, ValueError):
                continue
            comp = (api.get("components") or {}).get("schemas") or {}
            for chemin, ops in (api.get("paths") or {}).items():
                nom = chemin.strip("/")
                op = ops.get("post") or {}
                if not op or nom in OUTILS_INTERDITS or ("*" not in voulus and nom not in voulus) or nom in chemins:
                    continue
                ref = (((op.get("requestBody") or {}).get("content") or {}).get("application/json") or {}).get(
                    "schema", {}).get("$ref", "")
                sch = comp.get(ref.rsplit("/", 1)[-1], {}) if ref else {}
                props = {}
                for k, p in (sch.get("properties") or {}).items():
                    typ = p.get("type") or next((a.get("type") for a in p.get("anyOf") or []
                                                 if a.get("type") not in (None, "null")), "string")
                    props[k] = {"type": typ, "description": p.get("description") or p.get("title") or k}
                schemas.append({"type": "function", "function": {
                    "name": nom, "description": (op.get("description") or op.get("summary") or nom)[:600],
                    "parameters": {"type": "object", "properties": props, "required": sch.get("required") or []}}})
                chemins[nom] = f"{base}/{srv}/{nom}"
        self._outils = (time.monotonic(), schemas, chemins)
        return schemas, chemins

    async def _appel_outil(self, client, chemins, nom, args):
        if nom not in chemins:
            return f"Outil inconnu ou non autorisé : {nom}"
        try:
            r = await client.post(chemins[nom], json=args if isinstance(args, dict) else {},
                                  headers={"Authorization": f"Bearer {self.valves.CLE_MCPO}"},
                                  timeout=httpx.Timeout(180, connect=5))
            if r.status_code != 200:
                return f"Erreur de l'outil {nom} (HTTP {r.status_code}) : {r.text[:300]}"
            d = r.json()
        except (httpx.HTTPError, ValueError) as e:
            return f"Erreur de l'outil {nom} : {type(e).__name__}"
        if isinstance(d, dict) and "result" in d:
            d = d["result"]
        return d if isinstance(d, str) else json.dumps(d, ensure_ascii=False)

    async def _agent(self, client, em, messages, max_tours, think, bilan):
        """Boucle d'appel d'outils du modèle local. Renvoie le texte final ; remplit bilan (outils, sorties)."""
        schemas, chemins = await self._catalogue(client)
        tours, debut = 0, time.monotonic()
        while True:
            if time.monotonic() - debut > self.valves.BUDGET_LOCAL_S and tours < max_tours:
                tours = max_tours
                bilan["budget_depasse"] = True
                messages.append({"role": "user", "content": "Temps écoulé : conclus avec ce que tu as, sans autre outil."})
            outils = schemas if tours < max_tours and schemas else None
            msg = await self._ollama(client, messages, think=think, outils=outils, num_predict=4096)
            appels = msg.get("tool_calls") or []
            if appels and outils:
                messages.append({"role": "assistant", "content": msg.get("content") or "", "tool_calls": appels})
                for a in appels:
                    f = a.get("function") or {}
                    nom, args = str(f.get("name") or ""), f.get("arguments") or {}
                    if isinstance(args, str):
                        try:
                            args = json.loads(args)
                        except ValueError:
                            args = {}
                    tours += 1
                    await self._statut(em, f"{MARQUE_OUTIL} local : {nom}…")
                    sortie = (await self._appel_outil(client, chemins, nom, args))[:8000]
                    bilan["outils"].append(nom)
                    bilan["sorties"].append((nom, sortie))
                    if self.valves.CITATIONS and em:
                        await em({"type": "citation", "data": {
                            "document": [redact(sortie)[0][:3000]],
                            "metadata": [{"source": f"local : {nom}", "name": f"local : {nom}"}],
                            "source": {"name": f"Local : {nom}"}}})
                    messages.append({"role": "tool", "tool_name": nom, "content": sortie})
                continue
            texte = re.sub(r"<think>.*?</think>\s*", "", msg.get("content") or "", flags=re.S).strip()
            if texte or bilan.get("relance"):
                bilan["tours"] = tours
                return texte
            bilan["relance"] = True        # gpt-oss rend parfois un contenu vide après les outils : une relance
            messages.append({"role": "user", "content": "Rédige maintenant ta réponse finale, sans autre outil."})
            tours = max_tours

    async def _triage(self, client, question):
        q = question.strip()
        if q.lower().startswith("!local"):
            return {"type": "simple", "confiance": 1.0, "force": True}
        if q.lower().startswith("!duo"):
            return {"type": "complexe", "confiance": 1.0, "force": True}
        if not self.valves.TRIAGE:
            return {"type": "complexe", "confiance": 0.0}
        msg = await self._ollama(client, [{"role": "system", "content": CONSIGNE_TRIAGE},
                                          {"role": "user", "content": q[:2000]}],
                                 think="low", fmt="json", num_predict=1200)
        brut = msg.get("content") or ""
        try:
            d = json.loads(re.search(r"\{.*\}", brut, re.S).group(0))
            return {"type": str(d.get("type", "complexe")).lower(), "confiance": float(d.get("confiance", 0))}
        except (AttributeError, ValueError, TypeError):
            return {"type": "complexe", "confiance": 0.0, "illisible": True}

    # ----------------------------------------------------------------------------------------- pipe
    async def pipe(self, body: dict, __user__: dict = None, __task__=None, __event_emitter__=None,
                   __event_call__=None):
        em = __event_emitter__
        t0 = time.monotonic()
        modele = str(body.get("model") or "").rsplit(".", 1)[-1]
        claude = "claude-opus" if modele.endswith("opus") else "claude-sonnet"
        nom_claude = "Claude Opus" if claude == "claude-opus" else "Claude Sonnet"
        msgs = [m for m in body.get("messages") or [] if isinstance(m, dict)]
        j = {"modele": modele, "mode": None, "repli": False}

        async with httpx.AsyncClient() as client:
            # Tâches annexes d'Open WebUI (titres, étiquettes…) : modèle local, jamais Claude.
            if __task__:
                try:
                    m = await self._ollama(client, [{"role": x.get("role", "user"), "content": _texte(x.get("content"))}
                                                    for x in msgs][-6:], think="low", num_predict=1500)
                    yield (m.get("content") or "").strip()
                except httpx.HTTPError:
                    yield ""
                self._journal({**j, "mode": "tache", "duree_s": round(time.monotonic() - t0, 2)})
                return

            question = next((_texte(m.get("content")) for m in reversed(msgs) if m.get("role") == "user"), "").strip()
            if not question:
                yield "Aucune question."
                return
            question_nette = re.sub(r"^!(local|duo)\b\s*", "", question, flags=re.I)
            contexte = [{"role": m.get("role"), "content": _sans_details(_texte(m.get("content")))[:6000]}
                        for m in msgs[:-1][-6:] if m.get("role") in ("user", "assistant")]

            # a. Triage
            if not re.match(r"\s*!(local|duo)\b", question, re.I) and self.valves.TRIAGE:
                await self._statut(em, "Tri de la question (local)…")
            t = time.monotonic()
            try:
                tri = await self._triage(client, question)
            except httpx.HTTPError as e:
                tri = {"type": "complexe", "confiance": 0.0, "erreur": type(e).__name__}
            j["triage"] = {**tri, "duree_s": round(time.monotonic() - t, 2)}
            simple = tri["type"] == "simple" and tri["confiance"] >= self.valves.SEUIL_SIMPLE

            bilan = {"outils": [], "sorties": []}
            if simple:
                j["mode"] = "local"
                await self._statut(em, "Question simple : réponse locale (aucun quota Claude)")
                try:
                    texte = await self._agent(
                        client, em, [{"role": "system", "content": CONSIGNE_LOCALE.format(n=self.valves.MAX_TOURS_SIMPLE)},
                                     *contexte, {"role": "user", "content": question_nette}],
                        self.valves.MAX_TOURS_SIMPLE, "medium", bilan)
                except httpx.HTTPError as e:
                    texte = f"Modèle local indisponible ({type(e).__name__}) : systemctl status ollama"
                    j["erreur"] = type(e).__name__
                yield texte or "(réponse locale vide)"
                yield (f"\n\n---\n_Répondu localement (si-assistant{', ' + str(len(bilan['outils'])) + ' outil(s)' if bilan['outils'] else ''})"
                       " — aucun quota Claude consommé. Préfixer « !duo » pour solliciter Claude._")
                await self._statut(em, "Répondu localement", True)
                j.update({"outils_locaux": len(bilan["outils"]), "noms_outils": sorted(set(bilan["outils"])),
                          "duree_s": round(time.monotonic() - t0, 2)})
                self._journal(j)
                return

            # b. Phase locale : dossier
            j["mode"] = "duo"
            await self._statut(em, "Phase locale : si-assistant instruit la question…")
            t = time.monotonic()
            dossier_brut = ""
            try:
                dossier_brut = await self._agent(
                    client, em, [{"role": "system", "content": CONSIGNE_DOSSIER.format(n=self.valves.MAX_TOURS_LOCAUX)},
                                 *contexte, {"role": "user", "content": question_nette}],
                    self.valves.MAX_TOURS_LOCAUX, "medium", bilan)
            except httpx.HTTPError as e:
                j["erreur_locale"] = type(e).__name__
            j["local"] = {"duree_s": round(time.monotonic() - t, 2), "outils": len(bilan["outils"]),
                          "noms_outils": sorted(set(bilan["outils"])), "relance": bool(bilan.get("relance")),
                          "budget_depasse": bool(bilan.get("budget_depasse"))}
            if not dossier_brut:
                yield (f"⚠️ Phase locale sans dossier ({j.get('erreur_locale') or 'réponse vide'}) : Claude répondra "
                       "avec ses seules données cloud-ok.\n\n")
                dossier_brut = "## Faits\n- (phase locale indisponible ou sans résultat : aucun dossier)"
            bruts = [s for n, s in bilan["sorties"] if n not in OUTILS_WEB]
            dossier, st = self._assainir(dossier_brut, bruts)
            if len(dossier) > self.valves.DOSSIER_MAX:
                dossier = dossier[:self.valves.DOSSIER_MAX] + "\n[… dossier tronqué]"
            q_claude, st_q = self._assainir(question_nette)
            histo = [self._assainir(_texte(m.get("content")))[0][:1500]
                     for m in msgs[:-1] if m.get("role") == "user"][-self.valves.HISTORIQUE_CLAUDE:] \
                if self.valves.HISTORIQUE_CLAUDE > 0 else []
            envoi = CONSIGNE_CLAUDE.format(n=self.valves.MAX_ALLERS_RETOURS)
            if histo:
                envoi += "\n\n## Questions précédentes de l'utilisateur (expurgées)\n" + "\n".join(f"- {h}" for h in histo)
            envoi += f"\n\n## Question\n{q_claude}\n\n## Dossier du modèle local\n{dossier}"
            masques = sum(st.values()) + sum(st_q.values()) - st["lignes_retirees"] - st_q["lignes_retirees"]
            j["dossier"] = {"octets": len(dossier.encode()), "masquages": masques,
                            "lignes_retirees": st["lignes_retirees"]}
            yield (f"<details>\n<summary>Dossier transmis à {nom_claude} — {len(envoi.encode())} octets, "
                   f"{masques} masquage(s), {st['lignes_retirees']} ligne(s) retirée(s), "
                   f"{len(bilan['outils'])} outil(s) local(aux)</summary>\n\n{_fence(envoi)}\n\n</details>\n\n")

            # Confirmation facultative
            if self.valves.CONFIRMER_ENVOI:
                ok = False
                if __event_call__:
                    try:
                        r = await __event_call__({"type": "confirmation", "data": {
                            "title": "Envoyer le dossier à Claude ?",
                            "message": f"{len(envoi.encode())} octets (contenu affiché dans « Dossier transmis »)."}})
                        ok = r is True or (isinstance(r, dict) and not r.get("error")
                                           and bool(r.get("confirmed", r.get("value", False))))
                    except Exception:  # noqa: BLE001 — pas de confirmation = pas d'envoi
                        ok = False
                if not ok:
                    async for x in self._repli(client, em, question_nette, contexte, bilan, dossier_brut,
                                               "envoi à Claude non confirmé", j, t0):
                        yield x
                    return

            # c. Phase Claude
            async for x in self._phase_claude(client, em, claude, nom_claude, envoi, question_nette, contexte,
                                              bilan, dossier_brut, j, t0, __user__):
                yield x

    async def _phase_claude(self, client, em, claude, nom_claude, envoi, question, contexte, bilan, dossier_brut,
                            j, t0, user):
        await self._statut(em, f"Phase Claude : {nom_claude} raisonne sur le dossier…")
        t = time.monotonic()
        jc = {"octets_envoyes": len(envoi.encode()), "outils": 0, "allers_retours": 0, "statut": "ok"}
        j["claude"] = jc
        entetes = {"Authorization": f"Bearer {self.valves.JETON_PONT}", "X-SI-Outils": "statut",
                   "X-SI-Utilisateur": ("duo:" + str((user or {}).get("email") or (user or {}).get("name") or ""))[:80]}
        # Pas de X-SI-Chat-Id : chaque tour est une session Claude neuve qui ne reçoit QUE ce message (l'historique
        # Open WebUI, qui contient des réponses locales, n'est jamais rejoué vers Claude par le pont).
        corps = {"model": claude, "stream": True, "messages": [{"role": "user", "content": envoi}]}
        recu, outils_c, erreur = [], [], None
        if not self.valves.JETON_PONT:
            erreur = "jeton du pont non configuré (valve JETON_PONT)"
        else:
            try:
                async with client.stream("POST", self.valves.URL_PONT.rstrip("/") + "/v1/chat/completions",
                                         headers=entetes, json=corps,
                                         timeout=httpx.Timeout(self.valves.DELAI_PONT_S, connect=5)) as r:
                    if r.status_code != 200:
                        await r.aread()
                        try:
                            erreur = r.json()["error"]["message"]
                        except Exception:  # noqa: BLE001
                            erreur = r.text[:300]
                        erreur = f"{erreur} (HTTP {r.status_code})"
                    else:
                        entete_emise = False
                        async for ligne in r.aiter_lines():
                            if not ligne.startswith("data: "):
                                continue
                            if ligne.strip() == "data: [DONE]":
                                break
                            try:
                                d = json.loads(ligne[6:])
                            except ValueError:
                                continue
                            if d.get("usage"):
                                jc["jetons"] = d["usage"]
                            if d.get("si_statut"):
                                note = str(d["si_statut"])
                                await self._statut(em, f"Claude : {note}")
                                if note.startswith(MARQUE_OUTIL):
                                    nom = note.lstrip(MARQUE_OUTIL).strip().rstrip("…").strip()
                                    outils_c.append(nom)
                                    jc["outils"] = len(outils_c)
                                    jc["allers_retours"] = sum(1 for o in outils_c if o.startswith("local_"))
                                    if (jc["allers_retours"] > self.valves.MAX_ALLERS_RETOURS + 1
                                            or len(outils_c) > self.valves.MAX_OUTILS_CLAUDE):
                                        erreur = "limite d'outils / d'allers-retours dépassée : réponse coupée"
                                        jc["statut"] = "coupe"
                                        break      # fermer le flux : le pont tue le processus claude
                                continue
                            txt = ((d.get("choices") or [{}])[0].get("delta") or {}).get("content")
                            if not txt:
                                continue
                            if txt.startswith("\n\n⚠️"):      # avis d'erreur du pont (quota, délai, échec)
                                erreur = txt.strip().lstrip("⚠️").strip()
                                break
                            if not entete_emise:
                                yield f"**Réponse de {nom_claude}** (à partir du dossier local)\n\n"
                                await self._statut(em, f"{nom_claude} rédige…")
                                entete_emise = True
                            recu.append(txt)
                            yield txt
            except httpx.ConnectError:
                erreur = "pont Claude injoignable (systemctl status si-claude-pont)"
            except httpx.ReadTimeout:
                erreur = f"pas de réponse du pont depuis {self.valves.DELAI_PONT_S} s"
            except httpx.HTTPError as e:
                erreur = f"erreur de communication avec le pont ({type(e).__name__})"
        jc["duree_s"] = round(time.monotonic() - t, 2)
        jc["noms_outils"] = sorted(set(outils_c))
        texte_claude = "".join(recu)
        if erreur:
            jc["statut"] = jc["statut"] if jc["statut"] == "coupe" else (
                "quota" if re.search(r"quota|limit|429", erreur, re.I) else "erreur")
            j["raison_repli"] = jc["statut"]
            if len(texte_claude) < 400:
                async for x in self._repli(client, em, question, contexte, bilan, dossier_brut,
                                           f"Claude indisponible — {erreur}", j, t0):
                    yield x
                return
            yield f"\n\n⚠️ Réponse de Claude interrompue : {erreur}"
        loc = sorted(set(bilan["outils"]))
        yield ("\n\n---\n**Sources et répartition**\n"
               f"- Local (si-assistant) : {len(bilan['outils'])} appel(s) d'outils"
               f"{' (' + ', '.join(loc) + ')' if loc else ''} ; dossier synthétique de {j['dossier']['octets']} octets "
               f"transmis ({j['dossier']['masquages']} masquage(s), {j['dossier']['lignes_retirees']} ligne(s) retirée(s)).\n"
               f"- {nom_claude} : raisonnement et rédaction ; {len(outils_c)} outil(s) cloud-ok"
               f"{' (' + ', '.join(sorted(set(outils_c))) + ')' if outils_c else ''}, dont {jc['allers_retours']} "
               "question(s) au modèle local.\n"
               "- Données « local » : restées sur la station (seuls des constats anonymisés sont sortis) ; "
               "« restreint » : jamais lu.")
        await self._statut(em, "Terminé", True)
        j["duree_s"] = round(time.monotonic() - t0, 2)
        self._journal(j)

    async def _repli(self, client, em, question, contexte, bilan, dossier_brut, raison, j, t0):
        """e. Synthèse locale (think high) quand Claude est indisponible ou non autorisé."""
        j["repli"] = True
        await self._statut(em, "Repli : synthèse locale (si-assistant, raisonnement approfondi)…")
        yield f"⚠️ {raison}. **Repli : synthèse par le modèle local** (aucune donnée envoyée en plus).\n\n"
        resultats = "\n\n".join(f"[{i}] outil {n} :\n{redact(s)[0][:4000]}" for i, (n, s) in enumerate(bilan["sorties"], 1))
        messages = [{"role": "system", "content": CONSIGNE_REPLI}, *contexte,
                    {"role": "user", "content": f"Question : {question}\n\nRésultats des outils locaux :\n"
                                                f"{resultats[:40000] or '(aucun)'}\n\nDossier préparé :\n{dossier_brut}"}]
        t = time.monotonic()
        n = 0
        try:
            async for x in self._ollama_flux(client, messages, think="high"):
                n += len(x)
                yield x
        except httpx.HTTPError as e:
            yield f"\n\nModèle local indisponible lui aussi ({type(e).__name__}). Dossier local :\n\n{redact(dossier_brut)[0]}"
            j["erreur_repli"] = type(e).__name__
        yield (f"\n\n---\n**Sources et répartition**\n- Local (si-assistant) : {len(bilan['outils'])} appel(s) "
               f"d'outils{' (' + ', '.join(sorted(set(bilan['outils']))) + ')' if bilan['outils'] else ''} et "
               "synthèse finale (repli).\n- Claude : non utilisé pour cette réponse.")
        await self._statut(em, "Terminé (repli local)", True)
        j["repli_duree_s"] = round(time.monotonic() - t, 2)
        j["repli_caracteres"] = n
        j["duree_s"] = round(time.monotonic() - t0, 2)
        self._journal(j)
