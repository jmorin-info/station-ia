"""Garde-fou du routeur LiteLLM SI-IA (chargé par litellm.yaml : « callbacks: si_garde_claude.garde »).

Toutes les requêtes : journal SANS contenu (alias, modèle, jetons, durée, résultat) dans
$SI_ROOT/99_ADMIN/router/journal.jsonl.

Alias « claude » (API Anthropic, présent seulement si ROUTER_CLAUDE=yes) : filtre OBLIGATOIRE avant tout envoi.
  1. seul /v1/chat/completions est admis (pas d'embeddings, pas de route « pass-through ») ;
  2. la requête doit être déclarée cloud-ok : champ de corps « metadata »: {"diffusion": "cloud-ok",
     "sources": ["30_DOCUMENTATION/…", …]} ou en-tête « x-si-diffusion: cloud-ok ». Sans déclaration : refus 403
     (Open WebUI et la cellule si-team ne la font pas : l'alias claude leur est donc fermé) ;
  3. chaque source déclarée doit être un fichier de la base classé diffusion: cloud-ok (common.diffusion_de) ;
  4. contenu texte uniquement ; refus si marqueur de donnée locale ou restreinte (front-matter « diffusion: local »
     ou « restreint », 95_RESTREINT, canari CANARI-LOCAL) ou bloc de clé privée ;
  5. expurgation redact.py de chaque message : seul le texte expurgé part chez Anthropic ;
  6. budget mensuel ROUTER_CLAUDE_BUDGET_USD (registre 99_ADMIN/router/claude-AAAAMM.json) : atteint = refus 429 ;
  7. paramètres d'échantillonnage retirés (refusés par les modèles Claude récents), max_tokens plafonné.
  09/12/2026 : CLAUDE_REPLI_LOCAL=oui -> au point 6 (budget atteint) la requête est réécrite vers CLAUDE_REPLI_ALIAS
  (défaut si-profond, puis les replis litellm.yaml) au lieu d'un 429. Jamais de repli local -> claude.
Copie appartenant à root (/usr/local/lib/si-ia/router/) ; common.py et redact.py en copies root
(/usr/local/lib/si-ia/router-kb/) : l'utilisateur ne peut pas affaiblir le filtre.
"""
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.environ.get("SI_KB_DIR") or "/usr/local/lib/si-ia/router-kb")

from fastapi import HTTPException  # noqa: E402
from litellm.integrations.custom_logger import CustomLogger  # noqa: E402

from common import CFG, SI_ROOT, diffusion_de, oui, resolve  # noqa: E402
from redact import redact  # noqa: E402

ALIAS_CLOUD = {"claude"}
CLAUDE_ACTIF = oui(CFG.get("ROUTER_CLAUDE"), False)
# 09/12/2026 (demande de l’administrateur) : budget épuisé -> repli local automatique (jamais local -> cloud)
REPLI_LOCAL = oui(CFG.get("CLAUDE_REPLI_LOCAL"), False)
REPLI_ALIAS = str(CFG.get("CLAUDE_REPLI_ALIAS") or "si-profond").strip() or "si-profond"


def _f(v, d):
    try:
        return float(str(v).strip())
    except (TypeError, ValueError):
        return d


BUDGET = _f(CFG.get("ROUTER_CLAUDE_BUDGET_USD"), 20.0)
PRIX_E = _f(CFG.get("ROUTER_CLAUDE_PRIX_ENTREE"), 4.0)      # $ par million de jetons lus
PRIX_S = _f(CFG.get("ROUTER_CLAUDE_PRIX_SORTIE"), 20.0)     # $ par million de jetons générés
MAX_TOK = int(_f(CFG.get("ROUTER_CLAUDE_MAX_TOKENS"), 8000))
MAX_CAR = int(_f(CFG.get("ROUTER_CLAUDE_MAX_CAR"), 200000))
DOSSIER = SI_ROOT / "99_ADMIN" / "router"
INTERDITS = re.compile(r"(?im)^\s*diffusion:\s*[\"']?(local|restreint)\b|95_RESTREINT|CANARI-LOCAL|"
                       r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
ECHANTILLONNAGE = ("temperature", "top_p", "top_k", "presence_penalty", "frequency_penalty", "seed", "logit_bias")


def _maintenant():
    return dt.datetime.now().astimezone()


def _journal(ev):
    ev = {"horodatage": _maintenant().isoformat(timespec="seconds"), **ev}
    try:
        with open(DOSSIER / "journal.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    except OSError:
        pass


def _registre():
    return DOSSIER / f"claude-{_maintenant():%Y%m}.json"


def _depense():
    try:
        return float(json.loads(_registre().read_text(encoding="utf-8")).get("cout_usd", 0.0))
    except (OSError, ValueError, AttributeError):
        return 0.0


def _ajouter_depense(cout, jin, jout):
    try:
        with open(DOSSIER / "claude.lock", "a") as verrou:
            fcntl.flock(verrou, fcntl.LOCK_EX)
            p = _registre()
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                d = {}
            d = {"mois": f"{_maintenant():%Y-%m}", "budget_usd": BUDGET,
                 "cout_usd": round(float(d.get("cout_usd", 0)) + cout, 6), "requetes": int(d.get("requetes", 0)) + 1,
                 "jetons_entree": int(d.get("jetons_entree", 0)) + jin, "jetons_sortie": int(d.get("jetons_sortie", 0)) + jout}
            tmp = p.with_suffix(".tmp")
            tmp.write_text(json.dumps(d, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")
            os.replace(tmp, p)
    except OSError:
        pass


def _refus(code, raison):
    raise HTTPException(status_code=code, detail=f"si-routeur (alias claude) : {raison}")


class Garde(CustomLogger):

    def _texte(self, t, etat):
        if INTERDITS.search(t):
            _refus(403, "contenu marqué local/restreint, canari ou clé privée : envoi interdit")
        t2, n = redact(t)
        etat["expurges"] += n
        etat["car"] += len(t2)
        etat["empreinte"].update(t2.encode("utf-8", "replace"))
        return t2

    def _filtrer(self, data, call_type):
        if not CLAUDE_ACTIF:
            _refus(403, "désactivé (ROUTER_CLAUDE=no)")
        if call_type not in ("completion", "acompletion"):
            _refus(403, f"seules les complétions de chat sont admises (reçu : {call_type})")
        meta = {}
        for c in ("metadata", "litellm_metadata"):
            if isinstance(data.get(c), dict):
                meta.update(data[c])
        entetes = {str(k).lower(): v for k, v in ((data.get("proxy_server_request") or {}).get("headers") or {}).items()}
        diffusion = str(meta.get("diffusion") or entetes.get("x-si-diffusion") or "").strip().lower()
        if diffusion != "cloud-ok":
            _refus(403, "requête non déclarée « cloud-ok » (metadata.diffusion ou en-tête x-si-diffusion)")
        sources = meta.get("sources") or []
        sources = [sources] if isinstance(sources, str) else list(sources)[:50]
        for s in sources:
            try:
                d = diffusion_de(resolve(str(s)))
            except (PermissionError, OSError, ValueError):
                d = "refus"
            if d != "cloud-ok":
                _refus(403, f"source non cloud-ok ou hors base : {str(s)[:120]}")
        msgs = data.get("messages")
        if not isinstance(msgs, list) or not msgs:
            _refus(400, "messages absents")
        etat = {"expurges": 0, "car": 0, "empreinte": hashlib.sha256()}
        for m in msgs:
            c = m.get("content") if isinstance(m, dict) else None
            if isinstance(c, str):
                m["content"] = self._texte(c, etat)
            elif isinstance(c, list):
                for part in c:
                    if not isinstance(part, dict) or part.get("type") != "text" or not isinstance(part.get("text"), str):
                        _refus(403, "contenu non textuel (image, fichier…) refusé")
                    part["text"] = self._texte(part["text"], etat)
            elif c is not None:
                _refus(403, "format de message non pris en charge")
        if data.get("tools") and INTERDITS.search(json.dumps(data["tools"], ensure_ascii=False)):
            _refus(403, "définition d'outil marquée local/restreint")
        if etat["car"] > MAX_CAR:
            _refus(413, f"requête trop volumineuse ({etat['car']} > {MAX_CAR} caractères)")
        dep = _depense()
        if dep >= BUDGET:
            _refus(429, f"budget mensuel atteint ({dep:.2f} / {BUDGET:.2f} USD) : repli sur si-profond")
        for p in ECHANTILLONNAGE:
            data.pop(p, None)
        demande = data.pop("max_completion_tokens", None) or data.get("max_tokens") or MAX_TOK
        try:
            data["max_tokens"] = max(1, min(int(demande), MAX_TOK))
        except (TypeError, ValueError):
            data["max_tokens"] = MAX_TOK
        _journal({"evenement": "claude-accepte", "sources": [str(s)[:200] for s in sources], "caracteres": etat["car"],
                  "expurgations": etat["expurges"], "empreinte_sha256": etat["empreinte"].hexdigest(),
                  "depense_mois_usd": round(dep, 4), "budget_usd": BUDGET, "max_tokens": data["max_tokens"]})

    async def async_pre_call_hook(self, user_api_key_dict, cache, data, call_type):
        if call_type == "pass_through_endpoint" or "pass_through" in str(call_type):
            _journal({"evenement": "refus", "raison": "route pass-through interdite"})
            _refus(403, "routes « pass-through » interdites sur ce routeur")
        if str(data.get("model") or "") not in ALIAS_CLOUD:
            return data
        try:
            self._filtrer(data, call_type)
        except HTTPException as e:
            _journal({"evenement": "claude-refuse", "code": e.status_code, "raison": str(e.detail)[:300]})
            if REPLI_LOCAL and e.status_code == 429 and "budget mensuel" in str(e.detail):
                data["model"] = REPLI_ALIAS          # requête déjà validée cloud-ok / expurgée : traitée en local
                _journal({"evenement": "claude-repli-local", "vers": REPLI_ALIAS, "cause": "budget"})
                return data
            raise
        return data

    def _fin(self, kwargs, reponse, debut, fin, resultat):
        lp = kwargs.get("litellm_params") or {}
        meta = lp.get("metadata") or {}
        alias = str(meta.get("model_group") or kwargs.get("model") or "?")
        usage = getattr(reponse, "usage", None)
        if usage is None and isinstance(reponse, dict):
            usage = reponse.get("usage")
        lire = (lambda k: int(getattr(usage, k, 0) or 0)) if usage is not None and not isinstance(usage, dict) \
            else (lambda k: int((usage or {}).get(k) or 0))
        jin, jout = lire("prompt_tokens"), lire("completion_tokens")
        nuage = alias in ALIAS_CLOUD or str(kwargs.get("custom_llm_provider") or "") == "anthropic"
        cout = (jin * PRIX_E + jout * PRIX_S) / 1e6 if nuage else 0.0
        if nuage and resultat == "ok":
            _ajouter_depense(cout, jin, jout)
        try:
            duree = round((fin - debut).total_seconds(), 2)
        except (TypeError, AttributeError):
            duree = None
        _journal({"evenement": "appel", "resultat": resultat, "alias": alias, "modele": str(kwargs.get("model") or ""),
                  "jetons_entree": jin, "jetons_sortie": jout, "cout_usd": round(cout, 6), "duree_s": duree,
                  "appelant": str(meta.get("user_api_key_alias") or meta.get("user_api_key_user_id") or "cle-maitre")[:80]})

    async def async_log_success_event(self, kwargs, response_obj, start_time, end_time):
        self._fin(kwargs, response_obj, start_time, end_time, "ok")

    async def async_log_failure_event(self, kwargs, response_obj, start_time, end_time):
        self._fin(kwargs, response_obj, start_time, end_time, "echec")


garde = Garde()
