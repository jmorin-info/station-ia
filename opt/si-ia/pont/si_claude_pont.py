#!/usr/bin/env python3
"""
si-claude-pont — pont local entre Open WebUI et le Claude Code OFFICIEL de l'utilisateur (abonnement, sans clé d'API).

Principe (docs/claude-pont.md) :
  * le service tourne sous le compte de l'utilisateur (utilisateur) et n'écoute que sur 127.0.0.1 ;
  * chaque requête lance le binaire officiel « claude » en mode non interactif documenté
    (claude -p --output-format stream-json --verbose …) : c'est Claude Code qui gère sa connexion (/login) ;
    le pont ne lit JAMAIS ~/.claude/.credentials.json, n'appelle JAMAIS l'API Anthropic et n'ajoute aucun en-tête ;
  * API compatible OpenAI : GET /v1/models, POST /v1/chat/completions (SSE si stream=true), jeton local obligatoire ;
  * chaque conversation Open WebUI est associée à une session Claude Code (--session-id puis --resume) ;
    repli : nouvelle session avec l'historique renvoyé dans la demande ;
  * outils en LECTURE SEULE : MCP si-local / si-graph / si-team (client « claude » : cloud-ok seulement),
    plus si-agent (lecture N1 et PROPOSITION d'actions validées par l'humain, docs/agent.md),
    WebSearch / WebFetch en option ; tout le reste est refusé (--permission-mode dontAsk + liste blanche) ;
  * une requête à la fois par conversation, au plus PONT_PARALLELE exécutions simultanées, délai maximal,
    annulation (processus tué si le client se déconnecte), journal JSONL sans contenu.

Configuration par variables d'environnement (fixées par l'unité systemd, étape 76) : voir CONFIG ci-dessous.
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import os
import re
import shutil
import signal
import sqlite3
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse


def _env(nom, defaut=""):
    v = os.environ.get(nom)
    return v if v not in (None, "") else defaut


# --------------------------------------------------------------------------------------------------- configuration
CONFIG = {
    "hote": _env("PONT_HOTE", "127.0.0.1"),
    "port": int(_env("PONT_PORT", "8099")),
    "jeton": _env("PONT_JETON_FICHIER", "/etc/si-ia/pont/api.token"),
    "donnees": Path(_env("PONT_DONNEES", "/srv/si-kb/99_ADMIN/pont")),
    "claude": _env("PONT_CLAUDE", ""),                       # vide = ~/.local/bin/claude puis « command -v claude »
    "mcp": _env("PONT_MCP_CONFIG", "/etc/si-ia/pont/mcp.json"),
    "delai": int(_env("PONT_DELAI_S", "900")),              # durée maximale d'une réponse
    "parallele": int(_env("PONT_PARALLELE", "2")),           # exécutions de claude simultanées
    "file": int(_env("PONT_FILE_ATTENTE", "4")),             # requêtes en attente au-delà : 429
    "attente": int(_env("PONT_ATTENTE_S", "300")),           # attente maximale dans la file
    "web": _env("PONT_WEB", "yes") == "yes",                 # WebSearch / WebFetch autorisés
    "restreint": _env("PONT_RESTREINT", "yes") == "yes",     # --restricted (réglages utilisateur ignorés, pas de Bash)
    "histo_max": int(_env("PONT_HISTO_MAX_CARS", "60000")),  # historique renvoyé en repli
    "modeles": _env("PONT_MODELES", "claude-opus=opus,claude-sonnet=sonnet,claude-haiku=haiku"),
    "options": _env("PONT_OPTIONS_EXTRA", ""),               # options supplémentaires (séparées par des espaces)
    "outils_extra": _env("PONT_OUTILS_EXTRA", ""),           # outils en lecture supplémentaires (virgules)
}

# Outils autorisés : LECTURE SEULE. Tout outil absent de cette liste est refusé automatiquement (dontAsk),
# y compris un futur outil d'écriture ajouté à un serveur MCP.
OUTILS_MCP = [
    "mcp__si-local__kb_search", "mcp__si-local__kb_read", "mcp__si-local__local_summarize",
    "mcp__si-local__local_ask", "mcp__si-local__local_extract", "mcp__si-local__local_status",
    "mcp__si-local__audit_summary", "mcp__si-local__docker_status",
    "mcp__si-graph__graph_impact", "mcp__si-graph__graph_path", "mcp__si-graph__graph_backup_coverage",
    "mcp__si-graph__drift_latest",
    "mcp__si-team__si_team_liste", "mcp__si-team__si_team_dossier",
    # si-agent (étape 81, docs/agent.md) : lecture N1 immédiate et PROPOSITION d'actions ; aucune n'exécute une écriture
    # sans validation humaine (le jeton « client » de Claude ne peut pas valider ; pas d'agent_n4 pour Claude).
    "mcp__si-agent__agent_catalogue", "mcp__si-agent__agent_lire", "mcp__si-agent__agent_proposer",
    "mcp__si-agent__agent_etat", "mcp__si-agent__agent_attente", "mcp__si-agent__agent_annuler",
]
OUTILS_WEB = ["WebSearch", "WebFetch"]
# Refus explicites (prioritaires sur toute autorisation) : écriture, exécution, sous-agents, outils MCP qui écrivent.
OUTILS_INTERDITS = [
    "Bash", "PowerShell", "Edit", "MultiEdit", "Write", "NotebookEdit", "Task", "Agent",
    "mcp__si-local__doc_propose", "mcp__si-team__si_team_decide", "mcp__si-ps", "mcp__si-forti", "mcp__si-runner",
    "mcp__si-agent__agent_n4",
]

CONSIGNE = """\
Contexte : tu réponds à l'administrateur depuis l'interface
Open WebUI de la station IA locale EXEMPLE, par l'intermédiaire de Claude Code en mode non interactif.
Règles de cette interface :
- Accès en LECTURE SEULE. Outils disponibles : base de connaissances (MCP si-local : kb_search, kb_read,
  local_summarize…), graphe du SI et écarts (si-graph), dossiers de la cellule SI (si-team : liste, lecture)
  et, si activée, la recherche web. Seules les données classées « cloud-ok » te sont accessibles.
- Tu ne peux ni lancer de shell, ni modifier de fichier. Pour agir, uniquement l'agent d'exécution encadrée
  (MCP si-agent, s'il est installé) : agent_lire pour une LECTURE (station : systemctl/journalctl/docker traduits ;
  hôtes de l'inventaire s'ils sont ouverts), agent_proposer pour une ÉCRITURE avec motif, contrôle et retour arrière.
  Une proposition n'est PAS une exécution : l'utilisateur la valide (bouton dans ce chat après ta réponse, ou page Agent /
  iPhone avec code TOTP) ; ne dis jamais qu'une action est faite avant que agent_etat indique « executee ».
  Interdits EXEMPLE : refus définitif, ne pas contourner. Sans si-agent : rédige le plan et la commande et renvoie
  utilisateur vers Claude Code en terminal (ou Remote Control), où chaque action est validée.
- Ne demande, n'affiche ni ne répète jamais de secret (mot de passe, jeton, clé).
- Réponds en français, de façon concise. Les quotas de l'abonnement Claude sont partagés avec le terminal :
  privilégie les outils locaux (kb_search, local_summarize) plutôt que de longues lectures."""

MARQUE_OUTIL = "🔧"


def modeles() -> dict[str, str]:
    r = {}
    for paire in CONFIG["modeles"].split(","):
        if "=" in paire:
            k, v = paire.split("=", 1)
            r[k.strip()] = v.strip()
    return r


def binaire_claude() -> str:
    if CONFIG["claude"]:
        return CONFIG["claude"]
    local = Path.home() / ".local" / "bin" / "claude"
    if os.access(local, os.X_OK):
        return str(local)
    return shutil.which("claude") or "claude"


def lire_jeton() -> str:
    try:
        return Path(CONFIG["jeton"]).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


# --------------------------------------------------------------------------------------------------- stockage
class Registre:
    """Association conversation Open WebUI → session Claude Code (SQLite)."""

    def __init__(self, chemin: Path):
        chemin.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(chemin, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("""CREATE TABLE IF NOT EXISTS conversations (
            cle TEXT PRIMARY KEY, session_id TEXT NOT NULL, empreinte TEXT NOT NULL,
            modele TEXT, tours INTEGER DEFAULT 0, cree REAL, maj REAL)""")
        self.db.commit()

    def lire(self, cle):
        r = self.db.execute("SELECT session_id, empreinte, tours FROM conversations WHERE cle=?", (cle,)).fetchone()
        return {"session_id": r[0], "empreinte": r[1], "tours": r[2]} if r else None

    def ecrire(self, cle, session_id, empreinte, modele, tours):
        t = time.time()
        self.db.execute("""INSERT INTO conversations (cle, session_id, empreinte, modele, tours, cree, maj)
            VALUES (?,?,?,?,?,?,?) ON CONFLICT(cle) DO UPDATE SET session_id=excluded.session_id,
            empreinte=excluded.empreinte, modele=excluded.modele, tours=excluded.tours, maj=excluded.maj""",
                        (cle, session_id, empreinte, modele, tours, t, t))
        self.db.commit()

    def supprimer(self, cle):
        self.db.execute("DELETE FROM conversations WHERE cle=?", (cle,))
        self.db.commit()


def journaliser(entree: dict):
    d = CONFIG["donnees"] / "journal"
    d.mkdir(parents=True, exist_ok=True)
    entree = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z")} | entree
    with open(d / f"{time.strftime('%Y-%m')}.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(entree, ensure_ascii=False) + "\n")


# --------------------------------------------------------------------------------------------------- messages
def texte_de(contenu) -> str:
    if isinstance(contenu, str):
        return contenu
    morceaux = []
    for p in contenu or []:
        if isinstance(p, dict):
            if p.get("type") == "text":
                morceaux.append(str(p.get("text") or ""))
            elif p.get("type") in ("image_url", "input_image", "file"):
                morceaux.append("[pièce jointe non transmise par le pont]")
    return "\n".join(morceaux)


def normaliser(t: str) -> str:
    lignes = [l for l in t.splitlines() if MARQUE_OUTIL not in l]   # notes d'outils insérées par le pont
    return re.sub(r"\s+", " ", "\n".join(lignes)).strip()


def empreinte(messages: list[dict], avec_assistant: bool) -> str:
    h = hashlib.sha256()
    for m in messages:
        role = m.get("role")
        if role == "assistant" and not avec_assistant:
            h.update(b"A|")
            continue
        h.update(f"{role}|{normaliser(texte_de(m.get('content')))}\x1e".encode("utf-8"))
    return h.hexdigest()


def prompt_rejeu(anterieurs: list[dict], demande: str) -> str:
    """Repli : nouvelle session, l'historique Open WebUI est renvoyé dans la demande (le plus récent d'abord gardé)."""
    blocs, total = [], 0
    for m in reversed(anterieurs):
        t = texte_de(m.get("content")).strip()
        if not t:
            continue
        role = {"user": "Utilisateur", "assistant": "Assistant", "system": "Consignes de l'interface"}.get(
            m.get("role"), m.get("role"))
        bloc = f"[{role}]\n{t}"
        if total + len(bloc) > CONFIG["histo_max"]:
            blocs.append("[… début de l'historique tronqué …]")
            break
        blocs.append(bloc)
        total += len(bloc)
    if not blocs:
        return demande
    return ("Historique de la conversation Open WebUI (reprise sans session existante) :\n\n"
            + "\n\n".join(reversed(blocs)) + "\n\n---\nNouvelle demande :\n" + demande)


TACHES = [("title", '{"title": "Conversation Claude"}'), ("follow_ups", '{"follow_ups": []}'),
          ("tags", '{"tags": []}'), ("queries", '{"queries": []}')]


def reponse_tache(demande: str, tache: str | None) -> str | None:
    """Tâches annexes d'Open WebUI (titre, étiquettes, suites…) : jamais envoyées à Claude (quota)."""
    if not tache and not demande.lstrip().startswith("### Task:"):
        return None
    cle = (tache or "") + " " + demande[:3000]
    for mot, rep in TACHES:
        if mot in cle:
            return rep
    return ""


# --------------------------------------------------------------------------------------------------- exécution
class Execution:
    """Une exécution de « claude -p » ; produit des événements (texte, outil, statut) puis un bilan."""

    def __init__(self, modele: str, prompt: str, session: str, reprise: bool):
        self.modele, self.prompt, self.session, self.reprise = modele, prompt, session, reprise
        self.proc: asyncio.subprocess.Process | None = None
        self.bilan: dict = {"outils": [], "refus": [], "texte_emis": False}
        self.erreur_stderr = ""

    def commande(self) -> list[str]:
        autorises = list(OUTILS_MCP) + [o.strip() for o in CONFIG["outils_extra"].split(",") if o.strip()]
        integres = OUTILS_WEB if CONFIG["web"] else []
        if CONFIG["web"]:
            autorises += OUTILS_WEB
        c = [binaire_claude(), "-p", "--output-format", "stream-json", "--verbose", "--include-partial-messages",
             "--model", self.modele,
             "--permission-mode", "dontAsk",
             f"--tools={','.join(integres)}",
             f"--allowedTools={','.join(autorises)}",
             f"--disallowedTools={','.join(OUTILS_INTERDITS)}",
             "--strict-mcp-config", f"--mcp-config={CONFIG['mcp']}",
             "--append-system-prompt", CONSIGNE]
        if CONFIG["restreint"]:
            c.append("--restricted")
        c += ["--resume", self.session] if self.reprise else ["--session-id", self.session]
        c += [o for o in CONFIG["options"].split() if o]
        return c

    @staticmethod
    def environnement() -> dict:
        env = dict(os.environ)
        # Abonnement uniquement : aucune clé ni passerelle d'API ne doit être utilisée par Claude Code.
        for v in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_USE_BEDROCK",
                  "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY"):
            env.pop(v, None)
        env.update({"DISABLE_AUTOUPDATER": "1", "ENABLE_CLAUDEAI_MCP_SERVERS": "false", "NO_COLOR": "1"})
        return env

    async def demarrer(self):
        travail = CONFIG["donnees"] / "travail"
        travail.mkdir(parents=True, exist_ok=True)
        self.proc = await asyncio.create_subprocess_exec(
            *self.commande(), stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE, cwd=travail, env=self.environnement(), start_new_session=True,
            limit=32 * 1024 * 1024)
        self.proc.stdin.write(self.prompt.encode("utf-8"))
        await self.proc.stdin.drain()
        self.proc.stdin.close()
        self._t_err = asyncio.create_task(self._lire_stderr())

    async def _lire_stderr(self):
        with contextlib.suppress(Exception):
            while True:
                l = await self.proc.stderr.readline()
                if not l:
                    break
                if len(self.erreur_stderr) < 4000:
                    self.erreur_stderr += l.decode("utf-8", "replace")

    async def tuer(self):
        p = self.proc
        if not p or p.returncode is not None:
            return
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(p.pid, signal.SIGTERM)
        try:
            await asyncio.wait_for(p.wait(), 5)
        except asyncio.TimeoutError:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(p.pid, signal.SIGKILL)
            with contextlib.suppress(Exception):
                await asyncio.wait_for(p.wait(), 5)

    async def evenements(self, echeance: float):
        """Convertit le stream-json de Claude Code en événements (« texte », x) / (« outil », nom)."""
        partiel = False          # des deltas de texte (stream_event) ont été reçus : ignorer les blocs complets
        apres_outil = False
        while True:
            reste = echeance - time.monotonic()
            if reste <= 0:
                self.bilan["statut"] = "delai_depasse"
                await self.tuer()
                return
            try:
                ligne = await asyncio.wait_for(self.proc.stdout.readline(), reste)
            except asyncio.TimeoutError:
                continue
            if not ligne:
                break
            try:
                ev = json.loads(ligne)
            except ValueError:
                continue
            t = ev.get("type")
            if t == "system" and ev.get("subtype") == "init":
                self.bilan["session_id"] = ev.get("session_id") or self.session
                self.bilan["modele_reel"] = ev.get("model")
                self.bilan["mcp"] = {s.get("name"): s.get("status") for s in ev.get("mcp_servers") or []}
            elif t == "stream_event":
                e = ev.get("event") or {}
                if e.get("type") == "content_block_delta" and (e.get("delta") or {}).get("type") == "text_delta":
                    morceau = e["delta"].get("text") or ""
                    if morceau:
                        partiel = True
                        if apres_outil:
                            morceau, apres_outil = "\n\n" + morceau.lstrip("\n"), False
                        self.bilan["texte_emis"] = True
                        yield "texte", morceau
            elif t == "rate_limit_event":
                # état du quota de l'abonnement (fenêtres five_hour / seven_day), partagé avec le terminal
                rl = ev.get("rate_limit_info") or {}
                self.bilan["quota"] = {"statut": rl.get("status"), "type": rl.get("rateLimitType"),
                                       "reinit": rl.get("resetsAt"),
                                       "utilisation": {k: (v or {}).get("utilization")
                                                       for k, v in (rl.get("unifiedWindows") or {}).items()}}
            elif t == "assistant":
                msg = ev.get("message") or {}
                # sous-agents, et message « <synthetic> » = avis d'erreur du CLI (quota…) relayé par message_fin
                if ev.get("parent_tool_use_id") or msg.get("model") == "<synthetic>":
                    continue
                for bloc in msg.get("content") or []:
                    if bloc.get("type") == "text" and not partiel and bloc.get("text"):
                        texte = bloc["text"]
                        if apres_outil or self.bilan["texte_emis"]:
                            texte = "\n\n" + texte
                        apres_outil = False
                        self.bilan["texte_emis"] = True
                        yield "texte", texte
                    elif bloc.get("type") == "tool_use":
                        nom = str(bloc.get("name") or "?")
                        self.bilan["outils"].append(nom)
                        apres_outil = True
                        yield "outil", nom
            elif t == "result":
                self.bilan["resultat"] = {k: ev.get(k) for k in (
                    "subtype", "is_error", "duration_ms", "duration_api_ms", "num_turns", "total_cost_usd",
                    "usage", "session_id", "stop_reason", "terminal_reason", "api_error", "api_error_status")}
                self.bilan["session_id"] = ev.get("session_id") or self.bilan.get("session_id")
                self.bilan["refus"] = [str(d.get("tool_name")) for d in ev.get("permission_denials") or []
                                       if isinstance(d, dict)]
                if ev.get("api_error") == "usage_limit_reached" or ev.get("api_error_status") == 429:
                    self.bilan["quota_atteint"] = True
                if ev.get("is_error") or ev.get("subtype") != "success":
                    self.bilan["erreur"] = str(ev.get("result") or ev.get("subtype") or "erreur")[:500]
                elif not self.bilan["texte_emis"] and ev.get("result"):
                    self.bilan["texte_emis"] = True
                    yield "texte", str(ev["result"])
        with contextlib.suppress(Exception):
            await asyncio.wait_for(self.proc.wait(), 10)
        with contextlib.suppress(Exception):
            await asyncio.wait_for(self._t_err, 2)
        self.bilan["code"] = self.proc.returncode
        if self.proc.returncode and "erreur" not in self.bilan and self.bilan.get("statut") != "delai_depasse":
            self.bilan["erreur"] = (self.erreur_stderr.strip().splitlines() or ["Claude Code a échoué"])[-1][:500]
        self.bilan.setdefault("statut", "ok" if self.proc.returncode == 0 and "erreur" not in self.bilan
                              else "erreur")


def nom_outil_court(nom: str) -> str:
    return nom.split("__")[-1] if nom.startswith("mcp__") else nom


# --------------------------------------------------------------------------------------------------- application
REGISTRE: Registre | None = None
VERROUS: dict[str, asyncio.Lock] = {}
ETAT = {"en_attente": 0}
SEMAPHORE: asyncio.Semaphore | None = None


@contextlib.asynccontextmanager
async def _cycle(_app):
    global REGISTRE, SEMAPHORE
    REGISTRE = Registre(CONFIG["donnees"] / "sessions.sqlite")
    SEMAPHORE = asyncio.Semaphore(max(1, CONFIG["parallele"]))
    (CONFIG["donnees"] / "travail").mkdir(parents=True, exist_ok=True)
    yield


app = FastAPI(title="si-claude-pont", docs_url=None, redoc_url=None, openapi_url=None, lifespan=_cycle)


def erreur(code: int, message: str, type_="invalid_request_error"):
    return JSONResponse({"error": {"message": message, "type": type_, "code": code}}, status_code=code)


def autorise(req: Request) -> bool:
    jeton = lire_jeton()
    fourni = req.headers.get("authorization", "")
    fourni = fourni[7:].strip() if fourni.lower().startswith("bearer ") else ""
    return bool(jeton) and hmac.compare_digest(fourni.encode(), jeton.encode())


@app.get("/sante")
async def sante():
    return {"ok": True}


@app.get("/v1/models")
async def liste_modeles(req: Request):
    if not autorise(req):
        return erreur(401, "jeton absent ou invalide", "authentication_error")
    t = int(time.time())
    return {"object": "list", "data": [{"id": k, "object": "model", "created": t, "owned_by": "claude-code-local",
                                        "name": f"Claude {v.capitalize()} (Claude Code)"}
                                       for k, v in modeles().items()]}


def bloc_sse(ident, modele, delta=None, fin=None, extra=None):
    d = {"id": ident, "object": "chat.completion.chunk", "created": int(time.time()), "model": modele,
         "choices": [{"index": 0, "delta": delta or {}, "finish_reason": fin}]}
    if extra:
        d.update(extra)
    return f"data: {json.dumps(d, ensure_ascii=False)}\n\n"


@app.post("/v1/chat/completions")
async def completions(req: Request):
    if not autorise(req):
        return erreur(401, "jeton absent ou invalide", "authentication_error")
    try:
        corps = await req.json()
    except ValueError:
        return erreur(400, "corps JSON invalide")
    nom_modele = str(corps.get("model") or "").rsplit(".", 1)[-1]
    alias = modeles().get(nom_modele)
    if not alias:
        return erreur(404, f"modèle inconnu : {nom_modele} (disponibles : {', '.join(modeles())})")
    messages = [m for m in corps.get("messages") or [] if isinstance(m, dict)]
    if not messages or messages[-1].get("role") != "user":
        return erreur(400, "le dernier message doit venir de l'utilisateur")
    demande = texte_de(messages[-1].get("content")).strip()
    if not demande:
        return erreur(400, "demande vide")
    anterieurs = messages[:-1]
    flux = bool(corps.get("stream"))
    ident = f"chatcmpl-{uuid.uuid4().hex[:24]}"
    statut_outils = req.headers.get("x-si-outils", "") == "statut"
    utilisateur = req.headers.get("x-si-utilisateur", "")[:80]
    chat_id = (req.headers.get("x-si-chat-id") or str((corps.get("metadata") or {}).get("chat_id") or "")
               or str(corps.get("chat_id") or ""))[:120]
    t0 = time.monotonic()

    # Tâches annexes d'Open WebUI : réponse locale immédiate, aucun appel à Claude.
    rep_tache = reponse_tache(demande, req.headers.get("x-si-tache"))
    if rep_tache is not None:
        journaliser({"requete": ident, "modele": nom_modele, "statut": "tache_locale", "duree_s": 0,
                     "utilisateur": utilisateur})
        if flux:
            async def gen_tache():
                yield bloc_sse(ident, nom_modele, {"role": "assistant", "content": rep_tache})
                yield bloc_sse(ident, nom_modele, {}, "stop")
                yield "data: [DONE]\n\n"
            return StreamingResponse(gen_tache(), media_type="text/event-stream")
        return {"id": ident, "object": "chat.completion", "created": int(time.time()), "model": nom_modele,
                "choices": [{"index": 0, "message": {"role": "assistant", "content": rep_tache},
                             "finish_reason": "stop"}]}

    # Continuité : chat_id transmis par la fonction Open WebUI, sinon empreinte de l'historique.
    if chat_id:
        mode, cle = "chat_id", "chat:" + chat_id
        emp_avant = empreinte(anterieurs, avec_assistant=False)
        ligne = REGISTRE.lire(cle)
        session = ligne["session_id"] if ligne and ligne["empreinte"] == emp_avant else None
    else:
        mode = "empreinte"
        emp_avant = empreinte(anterieurs, avec_assistant=True)
        cle = "emp:" + emp_avant
        ligne = REGISTRE.lire(cle) if anterieurs else None
        session = ligne["session_id"] if ligne else None

    verrou = VERROUS.setdefault(cle, asyncio.Lock())
    if verrou.locked():
        return erreur(409, "une réponse est déjà en cours pour cette conversation : attendre sa fin", "conflict")
    if ETAT["en_attente"] >= CONFIG["file"] and SEMAPHORE.locked():
        return erreur(429, "file d'attente pleine (quota partagé avec le terminal) : réessayer plus tard",
                      "rate_limit_error")

    info = {"requete": ident, "modele": nom_modele, "alias": alias, "continuite": mode,
            "conversation": hashlib.sha256(cle.encode()).hexdigest()[:16], "utilisateur": utilisateur,
            "taille_demande": len(demande), "messages": len(messages)}

    courant: dict = {}          # exécution en cours (pour l'annulation par la surveillance du client)

    async def deroule():
        """Événements bruts : ('statut', txt) | ('texte', txt) | ('outil', nom) | ('fin', bilan)."""
        await verrou.acquire()
        exe = None
        try:
            ETAT["en_attente"] += 1
            try:
                if SEMAPHORE.locked():
                    yield "statut", "En file d'attente (Claude est déjà occupé)…"
                await asyncio.wait_for(SEMAPHORE.acquire(), CONFIG["attente"])
            except asyncio.TimeoutError:
                yield "fin", {"statut": "file_expiree", "erreur": "attente trop longue dans la file"}
                return
            finally:
                ETAT["en_attente"] -= 1
            try:
                echeance = time.monotonic() + CONFIG["delai"]
                essais = [("reprise", session, demande)] if session else []
                essais.append(("rejeu" if anterieurs else "nouvelle", str(uuid.uuid4()),
                               prompt_rejeu(anterieurs, demande)))
                texte = []
                for type_essai, sid, prompt in essais:
                    exe = Execution(alias, prompt, sid, type_essai == "reprise")
                    courant["exe"] = exe
                    if courant.get("annulee"):
                        break
                    await exe.demarrer()
                    async for genre, val in exe.evenements(echeance):
                        if genre == "texte":
                            texte.append(val)
                        yield genre, val
                    b = exe.bilan
                    b["continuite_type"] = type_essai
                    # Reprise impossible (session absente, purgée…) avant tout texte : repli sur le rejeu.
                    session_absente = not b.get("resultat") or re.search(
                        r"no conversation found|session.*not found", b.get("erreur") or exe.erreur_stderr, re.I)
                    if (type_essai == "reprise" and b.get("statut") == "erreur" and not b["texte_emis"]
                            and session_absente and not courant.get("annulee")):
                        info["reprise_echouee"] = (b.get("erreur") or exe.erreur_stderr)[:200]
                        continue
                    break
                b = exe.bilan
                if courant.get("annulee"):
                    b["statut"] = "annulee"
                if b.get("statut") == "ok":
                    sid = b.get("session_id") or exe.session
                    n_user = sum(1 for m in messages if m.get("role") == "user")
                    if mode == "chat_id":
                        # état attendu au prochain tour : messages actuels + la réponse (contenu non comparé)
                        REGISTRE.ecrire(cle, sid, empreinte(messages + [{"role": "assistant"}], avec_assistant=False),
                                        nom_modele, n_user)
                    else:
                        suite = messages + [{"role": "assistant", "content": "".join(texte)}]
                        REGISTRE.ecrire("emp:" + empreinte(suite, avec_assistant=True), sid, "-", nom_modele, n_user)
                        if ligne:
                            REGISTRE.supprimer(cle)
                yield "fin", b
            finally:
                SEMAPHORE.release()
        finally:
            if exe:
                await exe.tuer()
            verrou.release()

    def conclure(bilan: dict, statut_force: str | None = None):
        r = bilan.get("resultat") or {}
        u = r.get("usage") or {}
        journaliser(info | {
            "statut": statut_force or bilan.get("statut"), "duree_s": round(time.monotonic() - t0, 2),
            "type": bilan.get("continuite_type"), "session": bilan.get("session_id"),
            "modele_reel": bilan.get("modele_reel"), "tours_claude": r.get("num_turns"),
            "jetons": {k: u.get(k) for k in ("input_tokens", "output_tokens", "cache_read_input_tokens",
                                             "cache_creation_input_tokens") if u.get(k) is not None},
            "cout_estime_usd": r.get("total_cost_usd"), "duree_api_ms": r.get("duration_api_ms"),
            "outils": bilan.get("outils", []), "refus": bilan.get("refus", []),
            "mcp": bilan.get("mcp"), "quota": bilan.get("quota"), "taille_reponse": len(bilan.get("texte_complet", "")),
            "erreur": (bilan.get("erreur") or "")[:300] or None, "code": bilan.get("code")})
        return u

    def message_fin(bilan: dict) -> str:
        s = bilan.get("statut")
        if s == "delai_depasse":
            return f"\n\n⚠️ Délai maximal dépassé ({CONFIG['delai']} s) : réponse interrompue."
        if bilan.get("quota_atteint"):
            q = bilan.get("quota") or {}
            quand = time.strftime("%H:%M", time.localtime(q["reinit"])) if q.get("reinit") else "plus tard"
            return (f"\n\n⚠️ Quota de l'abonnement Claude atteint (fenêtre {q.get('type') or '?'}, partagée avec "
                    f"Claude Code en terminal) : réinitialisation vers {quand}. En attendant : modèle local si-assistant.")
        if s in ("erreur", "file_expiree"):
            e = bilan.get("erreur") or "Claude Code a échoué (journalctl -u si-claude-pont)"
            if re.search(r"log ?in|authenticat|credential|/login", e, re.I):
                e += " — Claude Code n'est peut-être pas connecté : lancer « claude » puis /login en terminal."
            if re.search(r"limit|quota|usage", e, re.I):
                e += " — quota de l'abonnement atteint (partagé avec le terminal)."
            return f"\n\n⚠️ {e}"
        if bilan.get("refus"):
            return (f"\n\n_{MARQUE_OUTIL} outil(s) refusé(s) depuis Open WebUI : "
                    + ", ".join(sorted(set(map(nom_outil_court, bilan["refus"]))))
                    + " (lecture seule ; utiliser Claude Code en terminal pour toute action)_")
        return ""

    if not flux:
        texte, bilan = [], {}
        async for genre, val in deroule():
            if genre == "texte":
                texte.append(val)
            elif genre == "outil" and not statut_outils:
                texte.append(f"\n\n_{MARQUE_OUTIL} {nom_outil_court(val)}…_\n")
            elif genre == "fin":
                bilan = val
        bilan["texte_complet"] = "".join(texte)
        u = conclure(bilan)
        contenu = "".join(texte) + message_fin(bilan)
        return {"id": ident, "object": "chat.completion", "created": int(time.time()), "model": nom_modele,
                "choices": [{"index": 0, "message": {"role": "assistant", "content": contenu},
                             "finish_reason": "stop"}],
                "usage": {"prompt_tokens": u.get("input_tokens", 0), "completion_tokens": u.get("output_tokens", 0),
                          "total_tokens": u.get("input_tokens", 0) + u.get("output_tokens", 0)}}

    async def sse():
        envoye, bilan, termine = [], {}, False
        tache_iter = deroule()
        surveillance = None

        async def surveiller():
            while True:
                await asyncio.sleep(1)
                if await req.is_disconnected():
                    courant["annulee"] = True
                    if courant.get("exe"):
                        await courant["exe"].tuer()
                    return

        try:
            yield bloc_sse(ident, nom_modele, {"role": "assistant", "content": ""})
            surveillance = asyncio.create_task(surveiller())
            async for genre, val in tache_iter:
                if genre == "texte":
                    envoye.append(val)
                    yield bloc_sse(ident, nom_modele, {"content": val})
                elif genre == "outil":
                    note = f"{MARQUE_OUTIL} {nom_outil_court(val)}…"
                    if statut_outils:
                        yield bloc_sse(ident, nom_modele, {}, extra={"si_statut": note})
                    else:
                        envoye.append(f"\n\n_{note}_\n")
                        yield bloc_sse(ident, nom_modele, {"content": f"\n\n_{note}_\n"})
                elif genre == "statut":
                    if statut_outils:
                        yield bloc_sse(ident, nom_modele, {}, extra={"si_statut": val})
                elif genre == "fin":
                    bilan = val
            bilan["texte_complet"] = "".join(envoye)
            u = conclure(bilan)
            fin = message_fin(bilan)
            if fin:
                yield bloc_sse(ident, nom_modele, {"content": fin})
            yield bloc_sse(ident, nom_modele, {}, "stop", extra={"usage": {
                "prompt_tokens": u.get("input_tokens", 0), "completion_tokens": u.get("output_tokens", 0),
                "total_tokens": u.get("input_tokens", 0) + u.get("output_tokens", 0)}})
            yield "data: [DONE]\n\n"
            termine = True
        finally:
            if surveillance:
                surveillance.cancel()
            if not termine:
                # client parti (bouton « Arrêter », onglet fermé) : le processus claude est tué par deroule()
                with contextlib.suppress(Exception):
                    await tache_iter.aclose()
                bilan["texte_complet"] = "".join(envoye)
                conclure(bilan, "annulee")

    return StreamingResponse(sse(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


def main():
    import ipaddress
    import uvicorn
    if not ipaddress.ip_address(CONFIG["hote"]).is_loopback:
        raise SystemExit(f"PONT_HOTE={CONFIG['hote']} refusé : le pont n'écoute que sur la boucle locale")
    if not lire_jeton():
        raise SystemExit(f"Jeton absent ou illisible : {CONFIG['jeton']}")
    uvicorn.run(app, host=CONFIG["hote"], port=CONFIG["port"], log_level=_env("PONT_LOG", "warning"),
                access_log=False)


if __name__ == "__main__":
    main()
