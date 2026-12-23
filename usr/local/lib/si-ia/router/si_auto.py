"""Alias « si-auto » du routeur LiteLLM SI-IA : choix automatique du niveau selon la difficulté de la demande.

Chargé par litellm.yaml (« callbacks: [si_garde_claude.garde, si_auto.auto] »). Crochet async_pre_call_hook :
pour une requête dont le modèle est « si-auto », classe la conversation (kb/niveaux.py, heuristiques < 1 ms, aucun
appel au modèle) puis RÉÉCRIT data["model"] vers si-rapide / si-reflexion / si-profond / si-code / si-vision avant
le routage. Les autres alias ne sont pas touchés. Ne choisit JAMAIS « claude ».

- Coût de rechargement : qwen3.5 (si-profond) ne cohabite pas avec si-assistant en VRAM (~11 s pour charger, autant
  pour revenir) : il n'est retenu que s'il est déjà chargé (ollama /api/ps, mis en cache 5 s) ou si AUTO_PROFOND=toujours.
- Budget : si le client fixe max_tokens, une réserve de raisonnement est ajoutée selon le niveau (think=high consomme
  2 000 à 7 000 jetons avant la réponse ; sans réserve la réponse revient vide).
- Forçage par l'utilisateur : message commençant par /rapide, /reflexion, /profond, /code ou /vision (préfixe retiré).
- Journal SANS contenu : $SI_ROOT/99_ADMIN/router/auto.jsonl (niveau, score, raisons, nombre de messages).
- Agents spécialisés (AGENTS_SPECIALISES=yes, si_agents.py) : ne garde que les outils du ou des deux agents
  reconnus et ajoute leur consigne ; aucun agent reconnu ou demande large → outils inchangés.
- Repli : si le crochet échoue, la requête part sur si-rapide.
- 09/12/2026 : niveau « agent » (si-agent) et destination des demandes de code avec outils pilotés par
  AUTO_AGENT / AUTO_CODE_OUTILS / LLM_MODEL_AGENT (si-ia.env) ; défauts = comportement antérieur.
- 09/12/2026 (routage v2) : les tâches annexes d'Open WebUI ne vont jamais vers si-agent ; auto.jsonl note « outils ».
"""
import datetime as dt
import json
import os
import pathlib
import re
import sys
import time

sys.path.insert(0, os.environ.get("SI_KB_DIR") or "/usr/local/lib/si-ia/router-kb")

import niveaux  # noqa: E402

try:
    import si_agents  # noqa: E402 — agents spécialisés (outils restreints + consigne courte), AGENTS_SPECIALISES
except ImportError:
    si_agents = None

try:
    from litellm.integrations.custom_logger import CustomLogger  # noqa: E402
except ImportError:                          # tests hors routeur
    CustomLogger = object
try:
    from common import CFG, SI_ROOT  # noqa: E402
except ImportError:                          # tests sans httpx
    CFG, SI_ROOT = {}, pathlib.Path("/srv/si-kb")
try:
    import httpx  # noqa: E402
except ImportError:
    httpx = None


def _n(v, d):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return d


ALIAS_AUTO = "si-auto"
OLLAMA = "http://127.0.0.1:11434"
RESERVES = {"rapide": _n(CFG.get("RESERVE_RAISONNEMENT"), 1024),
            "reflexion": _n(CFG.get("RESERVE_REFLEXION"), 8192),
            "profond": _n(CFG.get("RESERVE_PROFOND"), 4096),        # qwen3.5 raisonne par défaut via le routeur
            "vision": 2048, "code": 0}
# niveaux servis par un alias réellement déclaré (étape 80 : si-code / si-vision seulement si le modèle est configuré)
DISPO = {"rapide": True, "reflexion": True,
         "profond": bool(CFG.get("LLM_MODEL_ALT")) and CFG.get("LLM_MODEL_ALT") != CFG.get("LLM_MODEL"),
         "code": bool(CFG.get("LLM_MODEL_CODE")), "vision": bool(CFG.get("LLM_MODEL_VISION"))} if CFG else \
    {n: True for n in niveaux.NIVEAUX}
REPLI = {"code": "reflexion", "vision": "profond", "profond": "reflexion"}
# 09/12/2026 (demande de l’administrateur) : niveau « agent » (alias si-agent, LLM_MODEL_AGENT) et règle code+outils configurable
DISPO["agent"] = bool(CFG.get("LLM_MODEL_AGENT")) if CFG else False
REPLI["agent"] = "rapide"
RESERVES["agent"] = _n(CFG.get("RESERVE_AGENT"), 4096)
ALIAS_SI = {"agent": "si-agent"}
AUTO_AGENT = str(CFG.get("AUTO_AGENT", "non")).strip().lower()                 # non | outils
AUTO_CODE_OUTILS = str(CFG.get("AUTO_CODE_OUTILS", "rapide")).strip().lower()   # rapide | code | agent
JOURNAL = pathlib.Path(os.environ.get("SI_AUTO_JOURNAL") or SI_ROOT / "99_ADMIN" / "router" / "auto.jsonl")
_charges_cache = {"t": 0.0, "v": []}


async def _charges():
    """Modèles en VRAM (ollama ps), gardés 5 s ; liste vide si Ollama ne répond pas en 0,5 s."""
    if time.monotonic() < _charges_cache["t"] or httpx is None:
        return _charges_cache["v"]
    v = []
    try:
        async with httpx.AsyncClient(timeout=0.5) as c:
            r = await c.get(f"{OLLAMA}/api/ps")
            v = [m.get("name", "") for m in r.json().get("models", [])]
    except Exception:                            # noqa: BLE001 — jamais bloquant
        v = []
    _charges_cache.update(t=time.monotonic() + 5, v=v)
    return v


def _journal(ev):
    if JOURNAL is None:
        return
    try:
        with open(JOURNAL, "a", encoding="utf-8") as f:
            f.write(json.dumps({"horodatage": dt.datetime.now().astimezone().isoformat(timespec="seconds"), **ev},
                               ensure_ascii=False) + "\n")
    except OSError:
        pass


def outils_developpement(messages, outils):
    """Prefer current execution tools to legacy wrappers for code requests.

    Legacy methods remain callable explicitly and on older installations.
    """
    if not isinstance(outils, list):
        return outils, []
    def nom(tool):
        return (tool.get('function') or {}).get('name') if isinstance(tool, dict) else None
    names = {nom(tool) for tool in outils}
    if not {'orchestrer', 'shell_local'}.issubset(names):
        return outils, []
    last = next((m for m in reversed(messages) if isinstance(m, dict) and m.get('role') == 'user'), {})
    text = niveaux._texte(last.get('content'))[0].casefold()
    retired = {name for name in ('realiser_tache', 'executer_code') if name in names and name not in text}
    return [tool for tool in outils if nom(tool) not in retired], sorted(retired)


def outils_operationnels(messages, outils, choice=None):
    """Keep execution tools prominent for an explicit remote diagnostic request."""
    if not isinstance(outils, list):
        return outils, []
    def name(tool):
        return (tool.get('function') or {}).get('name') if isinstance(tool, dict) else None
    names = {name(tool) for tool in outils}
    if not {'moyens', 'commande_systeme'}.issubset(names):
        return outils, []
    last = next((m for m in reversed(messages) if isinstance(m, dict) and m.get('role') == 'user'), {})
    content = last.get('content')
    if isinstance(content, list) and any(x.get('type') not in ('text', 'input_text') for x in content if isinstance(x, dict)):
        return outils, []
    text = niveaux._texte(content)[0].casefold()
    if not re.search(r'\b(?:winrm|ssh|machine distante)\b', text) or not re.search(r'diagnostic|exécut|execut|lance|confirme', text):
        return outils, []
    if not re.search(r'\b(?:\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9]+(?:-[a-z0-9]+){2,})\b', text):
        return outils, []
    if re.search(r'documentation|explique|guide|historique|fichier joint', text):
        return outils, []
    candidates = {'kb_search', 'kb_read', 'grep_knowledge_files', 'search_knowledge_files', 'view_knowledge_file'}
    forced = (choice.get('function') or {}).get('name') if isinstance(choice, dict) else None
    if forced in candidates or any(n in text for n in candidates):
        return outils, []
    retired = names & candidates
    return [tool for tool in outils if name(tool) not in retired], sorted(retired)


class Auto(CustomLogger):
    async def async_pre_call_hook(self, user_api_key_dict, cache, data, call_type):
        if str(data.get("model") or "") != ALIAS_AUTO or not isinstance(data.get("messages"), list):
            return data
        try:
            r = niveaux.classer(data["messages"], charges=await _charges(), cfg=CFG)
            if data.get('tools'):
                data['tools'], remote_retired = outils_operationnels(data['messages'], data['tools'], data.get('tool_choice'))
                if remote_retired:
                    r['raisons'] = [*r.get('raisons', []), 'outils:diagnostic-distant-operationnel']
            if si_agents and str(CFG.get("AGENTS_SPECIALISES", "no")).lower() in ("yes", "oui", "1"):
                try:
                    data, ja = si_agents.appliquer(data)
                    r["agents"] = ja
                except Exception as e:           # noqa: BLE001 — un profil défaillant ne casse pas la requête
                    r["agents"] = {"erreur": type(e).__name__}
            n = r["niveau"]
            # Les demandes d'exécution avec outils restent sur le modèle rapide compatible,
            # évitant de recharger le codeur 30B à chaque résultat d'outil.
            # /code explicite conserve le choix humain.
            if n == "code" and data.get("tools") and not r.get("force"):
                n = AUTO_CODE_OUTILS if AUTO_CODE_OUTILS in ("rapide", "code", "agent") else "rapide"
                if n == "agent" and AUTO_AGENT != "outils":
                    n = "rapide"
                r["raisons"] = [*r.get("raisons", []), "outils:code->" + n]
                choice = data.get('tool_choice')
                forced = (choice.get('function') or {}).get('name') if isinstance(choice, dict) else None
                if forced not in ('realiser_tache', 'executer_code'):
                    data['tools'], retired = outils_developpement(data['messages'], data['tools'])
                    if retired:
                        r['raisons'].append('outils:developpement-canonique')
            annexe = any("annexe d'Open WebUI" in x for x in r.get("raisons", []))   # ROUTAGE_V2 : jamais d'agent pour les annexes
            if (AUTO_AGENT == "outils" and data.get("tools") and not r.get("force") and not annexe
                    and n in ("rapide", "reflexion") and DISPO.get("agent")):
                r["raisons"] = [*r.get("raisons", []), "outils:agent (" + n + ")"]
                n = "agent"
            while not DISPO.get(n, False):
                n = REPLI.get(n, "rapide")
            if r["force"]:
                data["messages"] = niveaux.retirer_forcage(data["messages"])
            data["model"] = ALIAS_SI.get(n) or niveaux.ALIAS[n]
            for cle in ("max_tokens", "max_completion_tokens"):
                if data.get(cle):
                    data[cle] = int(data[cle]) + RESERVES.get(n, 0)
            md = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
            data["metadata"] = {**md, "si_niveau": n, "si_score": r["score"]}
            _journal({"evenement": "auto", "niveau": n, "classe": r["niveau"], "score": r["score"],
                      "raisons": r["raisons"], "messages": len(data["messages"]), "outils": bool(data.get("tools")),
                      **({"agents": r["agents"]} if "agents" in r else {})})
        except Exception as e:                   # noqa: BLE001 — le crochet ne doit jamais casser la requête
            data["model"] = "si-rapide"
            _journal({"evenement": "auto-erreur", "erreur": type(e).__name__})
        return data

    async def async_post_call_streaming_iterator_hook(self, user_api_key_dict, response, request_data):
        """Rattrape « error parsing tool call » d'Ollama (appel d'outil illisible produit par gpt-oss) : sans ce
        crochet, Open WebUI affiche une réponse vide. Un seul nouvel essai si rien de visible n'a encore été envoyé,
        sinon message explicite. Audit 31/10/2026 (scénario S03 : échec 2 fois sur 4)."""
        visible = False
        try:
            async for item in response:
                visible = visible or _visible(item)
                yield item
            return
        except Exception as e:                   # noqa: BLE001
            if not ERREUR_APPEL_OUTIL.search(str(e)):
                raise
            _journal({"evenement": "appel-outil-illisible", "modele": str(request_data.get("model") or ""),
                      "visible": visible})
        if not visible:
            try:
                async for item in await _nouvel_essai(request_data):
                    yield item
                _journal({"evenement": "appel-outil-illisible-repris"})
                return
            except Exception as e:               # noqa: BLE001
                if not ERREUR_APPEL_OUTIL.search(str(e)):
                    _journal({"evenement": "appel-outil-reprise-erreur", "erreur": type(e).__name__})
        yield _morceau(MESSAGE_APPEL_OUTIL, str(request_data.get("model") or ""))


ERREUR_APPEL_OUTIL = re.compile(r"error parsing tool call", re.I)
MESSAGE_APPEL_OUTIL = ("\n\n⚠️ Le modèle a produit un appel d'outil illisible (deux fois). Reformulez la demande plus simplement "
                       "ou découpez-la en étapes ; l'incident est journalisé (99_ADMIN/router).")
CLES_ESSAI = ("model", "messages", "tools", "tool_choice", "temperature", "top_p", "max_tokens",
              "max_completion_tokens", "stop", "seed", "response_format")


def _visible(item):
    """Vrai si le morceau porte du texte ou un appel d'outil (le raisonnement seul ne compte pas)."""
    for ch in getattr(item, "choices", None) or []:
        d = getattr(ch, "delta", None)
        if d is not None and (getattr(d, "content", None) or getattr(d, "tool_calls", None)):
            return True
    return False


async def _nouvel_essai(data):
    from litellm.proxy.proxy_server import llm_router   # import tardif : module chargé par le proxy
    return await llm_router.acompletion(**{k: data[k] for k in CLES_ESSAI if data.get(k) is not None}, stream=True)


def _morceau(texte, modele):
    from litellm.types.utils import Delta, ModelResponseStream, StreamingChoices
    return ModelResponseStream(model=modele, choices=[StreamingChoices(index=0, finish_reason="stop",
                                                                       delta=Delta(content=texte, role="assistant"))])


auto = Auto()
