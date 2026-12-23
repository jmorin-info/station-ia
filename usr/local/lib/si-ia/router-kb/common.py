"""Fonctions communes SI-IA : configuration, chemins autorisés, appels Ollama / Qdrant / reclassement / routeur,
journal d'audit."""
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import time

import httpx


def load_env(path="/etc/si-ia/si-ia.env"):
    env = {}
    if not os.path.exists(path):
        return env
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = re.sub(r"\s+#.*$", "", v).strip().strip('"').strip("'")
        env[k.strip()] = v
    return env


def oui(v, defaut=False):
    """Interprète yes/no/oui/non/true/false/1/0 (valeur vide : défaut)."""
    s = str(v if v is not None else "").strip().lower()
    if not s:
        return defaut
    return s in ("yes", "oui", "true", "1", "on", "o", "y")


def _nombre(v, defaut, typ=int):
    try:
        return typ(str(v).strip())
    except (TypeError, ValueError):
        return defaut


CFG = load_env()
SI_ROOT = pathlib.Path(CFG.get("SI_ROOT", "/srv/si-kb"))
OLLAMA = "http://127.0.0.1:11434"
QDRANT = "http://127.0.0.1:6333"
COLLECTION = "si_kb"
LLM = CFG.get("ASSISTANT_NAME", "si-assistant")
LLM_ALT = CFG.get("LLM_MODEL_ALT", "")
EMBED = CFG.get("EMBED_MODEL", "bge-m3")
CTX = int(CFG.get("LLM_CTX", "32768") or 32768)
# gpt-oss raisonne toujours (« think » n'accepte que low/medium/high, false est ignoré) : niveau le plus bas et
# marge de jetons, sinon le raisonnement consomme tout le budget et la réponse revient vide.
RESERVE_RAISONNEMENT = int(CFG.get("RESERVE_RAISONNEMENT", "1024") or 1024)
# Niveau « reflexion » (think=high) : 2 000 à 7 000 jetons de raisonnement avant la réponse (mesuré le 24/10 :
# ≈ 2 300 pour un diagnostic AD, ≈ 6 600 pour une énigme logique) → réserve dédiée, sinon réponse vide.
RESERVE_REFLEXION = int(CFG.get("RESERVE_REFLEXION", "8192") or 8192)
LLM_CODE = CFG.get("LLM_MODEL_CODE", "")
LLM_VISION = CFG.get("LLM_MODEL_VISION", "")
# Niveaux (kb/niveaux.py, docs/intelligence.md §3) : rapide (défaut), moyen, reflexion → même modèle chargé,
# think low/medium/high ; profond, code, vision → autre modèle (rechargement en VRAM) ; auto → kb/niveaux.classer.
NIVEAUX_THINK = {"rapide": "low", "moyen": "medium", "reflexion": "high"}


def raisonne_toujours(model=None):
    m = model or LLM
    return m.startswith("gpt-oss") or (m in (LLM, "si-rapide", "si-reflexion", "si-auto")
                                       and CFG.get("LLM_MODEL", "").startswith("gpt-oss"))


def reglage_raisonnement(model, budget, niveau=None):
    """(valeur de « think », budget de jetons) adaptés au modèle et au niveau (None = rapide, comportement historique).
    gpt-oss : low / medium / high + réserve ; autres modèles : false, ou true + réserve pour « reflexion »."""
    n = str(niveau or "rapide")
    if raisonne_toujours(model):
        reserve = {"reflexion": RESERVE_REFLEXION, "moyen": 2 * RESERVE_RAISONNEMENT}.get(n, RESERVE_RAISONNEMENT)
        return NIVEAUX_THINK.get(n, "low"), int(budget) + reserve
    if n == "reflexion":
        return True, int(budget) + RESERVE_REFLEXION
    return False, int(budget)


def modele_niveau(niveau):
    """Modèle Ollama servant un niveau (repli sur le modèle de travail si le profil n'est pas configuré)."""
    return {"profond": LLM_ALT or LLM, "code": LLM_CODE or LLM,
            "vision": LLM_VISION or LLM_ALT or LLM}.get(str(niveau or "rapide"), LLM)


def modeles_charges():
    """Noms des modèles en VRAM (ollama ps) ; liste vide si Ollama ne répond pas vite."""
    try:
        return [m.get("name", "") for m in httpx.get(f"{OLLAMA}/api/ps", timeout=1).json().get("models", [])]
    except (httpx.HTTPError, ValueError, OSError):
        return []


def choisir_niveau(messages):
    """Classement automatique (kb/niveaux.py) : dict niveau/alias/score/raisons/force ; « rapide » si indisponible."""
    try:
        import niveaux
    except ImportError:
        return {"niveau": "rapide", "alias": "si-rapide", "score": 0, "raisons": ["kb/niveaux.py absent"], "force": False}
    return niveaux.classer(messages, charges=modeles_charges(), cfg=CFG)

# Reclassement (service si-rerank, 127.0.0.1, étape 80) et routeur de modèles (LiteLLM, 127.0.0.1, étape 80)
RERANK_ON = oui(CFG.get("RERANK"), True)
RERANK_URL = f"http://127.0.0.1:{_nombre(CFG.get('RERANK_PORT'), 8093)}"
RERANK_TIMEOUT = _nombre(CFG.get("RERANK_TIMEOUT"), 20.0, float)
RERANK_CANDIDATS = max(5, min(100, _nombre(CFG.get("RERANK_CANDIDATS"), 30)))
MULTI_REQUETES = oui(CFG.get("MULTI_REQUETES"), False)
ROUTEUR = f"http://127.0.0.1:{_nombre(CFG.get('ROUTER_PORT'), 4000)}"
ROUTER_CLAUDE = oui(CFG.get("ROUTER_CLAUDE"), False)

# Zones indexées et lisibles par le modèle (jamais 10_BRUT ni les secrets)
INDEX_DIRS = ["00_LISEZMOI", "20_NORMALISE", "30_DOCUMENTATION", "40_CONFIGURATIONS/EXPURGE",
              "50_OBSERVABILITE", "80_MEMOIRE_OPERATIONNELLE"]
DENY = re.compile(
    r"(90_SECRETS|95_RESTREINT|si-restreint|si-secrets|/etc/si-ia/vault|/var/lib/si-vault|/var/log/si-ia-vault|/10_BRUT/|/\.ssh/|/\.gnupg/|/\.aws/|/\.kube/|\.credentials\.json$|/\.claude\.json$|"
    r"\.(key|pem|p12|pfx|kdbx|bin|keytab|ovpn)$|/etc/shadow|id_(rsa|ed25519|ecdsa))", re.I)


# Classe de diffusion visible selon le client du serveur MCP (dossier d'intégration §1.1) :
#   claude (défaut, instance déclarée dans Claude Code) → cloud-ok seulement ;
#   local  (instance du modèle local / Open WebUI)       → cloud-ok + local ; « restreint » n'est jamais lisible.
CLIENT = os.environ.get("SI_MCP_CLIENT", "claude").strip().lower() or "claude"
DIFFUSIONS = {"claude": ["cloud-ok"], "local": ["cloud-ok", "local"]}.get(CLIENT, ["cloud-ok"])


def diffusion_de(p):
    """Classe de diffusion d'un fichier (front-matter « diffusion: ») ; sans front-matter : « local » (prudence)."""
    try:
        tete = read_text(p, 16384)
    except OSError:
        return "local"
    if tete.startswith("---"):
        fin = tete.find("\n---", 3)
        m = re.search(r"(?m)^diffusion:\s*[\"']?([\w-]+)", tete[:fin] if fin > 0 else tete)
        if m:
            return m.group(1).lower()
    return "local"


def verifier_diffusion(p):
    """Lève PermissionError si le fichier n'est pas transmissible au client courant du serveur MCP."""
    d = diffusion_de(p)
    if d not in DIFFUSIONS:
        raise PermissionError(f"donnée « {d} » non transmissible à ce client ({CLIENT}) : consulter dans Open WebUI "
                              "(modèle local)")
    return d


def read_roots():
    roots = [SI_ROOT / d for d in INDEX_DIRS]
    roots += [pathlib.Path(p) for p in CFG.get("SUMMARIZE_EXTRA_ROOTS", "").split(":") if p]
    return roots


def resolve(path):
    """Accepte un chemin relatif à SI_ROOT ou absolu ; renvoie un Path résolu ou lève PermissionError."""
    p = pathlib.Path(path)
    if not p.is_absolute():
        p = SI_ROOT / p
    p = p.resolve()
    if DENY.search(str(p)) or not any(p.is_relative_to(r.resolve()) for r in read_roots() if r.exists()):
        raise PermissionError(f"Chemin non autorisé pour l'IA : {path}")
    return p


def read_text(p, limit=None):
    raw = pathlib.Path(p).read_bytes()[: limit or None]
    for enc in ("utf-8-sig", "utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else ("utf-8-sig", "cp1252"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def embed(texts):
    r = httpx.post(f"{OLLAMA}/api/embed", json={"model": EMBED, "input": texts}, timeout=900)
    r.raise_for_status()
    return r.json()["embeddings"]


def chat_detail(messages, fmt=None, num_predict=1200, model=None, niveau=None):
    """Appel du modèle local avec compteurs : texte, jetons lus/générés, vitesses (tokens/s), durées.
    niveau (facultatif) : rapide | moyen | reflexion | profond | code | vision | auto ; sans niveau ni modèle :
    comportement historique (si-assistant, think=low). « model » explicite reste prioritaire sur le niveau."""
    raisons = None
    if niveau == "auto":
        c = choisir_niveau(messages)
        niveau, raisons = c["niveau"], c["raisons"]
        if c.get("force"):
            import niveaux
            messages = niveaux.retirer_forcage(messages)
    model = model or (modele_niveau(niveau) if niveau else LLM)
    think, num_predict = reglage_raisonnement(model, num_predict, niveau)
    body = {"model": model, "messages": messages, "stream": False, "think": think,
            "options": {"num_ctx": CTX, "num_predict": num_predict, "temperature": 0.2}}
    if fmt:
        body["format"] = fmt
    t0 = time.monotonic()
    r = httpx.post(f"{OLLAMA}/api/chat", json=body, timeout=1800)
    r.raise_for_status()
    d = r.json()
    out = re.sub(r"<think>.*?</think>\s*", "", (d.get("message") or {}).get("content") or "", flags=re.S).strip()
    ev, ed = int(d.get("eval_count") or 0), int(d.get("eval_duration") or 0)
    pe, pd = int(d.get("prompt_eval_count") or 0), int(d.get("prompt_eval_duration") or 0)
    res = {"texte": out, "modele": body["model"], "niveau": niveau or "rapide", "tokens_entree": pe, "tokens_sortie": ev,
           "tokens_s": round(ev / (ed / 1e9), 1) if ed else 0.0,
           "lecture_tokens_s": round(pe / (pd / 1e9), 1) if pd else 0.0,
           "chargement_s": round(int(d.get("load_duration") or 0) / 1e9, 2),
           "duree_s": round(time.monotonic() - t0, 2),
           "raisonnement_car": len((d.get("message") or {}).get("thinking") or "")}
    if raisons is not None:
        res["raisons"] = raisons
    return res


def chat(messages, fmt=None, num_predict=1200, model=None, niveau=None):
    return chat_detail(messages, fmt=fmt, num_predict=num_predict, model=model, niveau=niveau)["texte"]


_rerank_muet_jusqua = 0.0


def rerank(query, textes):
    """Scores de pertinence (question, passage) par le service local si-rerank (bge-reranker-v2-m3, CPU).
    Renvoie une liste de flottants alignée sur « textes », ou None si le service est absent, lent ou en erreur
    (repli transparent : l'appelant garde l'ordre hybride). Après un échec, le service est ignoré 30 s."""
    global _rerank_muet_jusqua
    if not textes or time.monotonic() < _rerank_muet_jusqua:
        return None
    try:
        r = httpx.post(f"{RERANK_URL}/rerank", json={"query": query, "documents": list(textes)},
                       timeout=httpx.Timeout(RERANK_TIMEOUT, connect=1.0))
        r.raise_for_status()
        s = r.json().get("scores")
        if isinstance(s, list) and len(s) == len(textes):
            return [float(x) for x in s]
    except (httpx.HTTPError, ValueError, TypeError, OSError):
        pass
    _rerank_muet_jusqua = time.monotonic() + 30
    return None


def rerank_etat():
    """État du service de reclassement (pour local_status / selftest) : chaîne courte."""
    try:
        d = httpx.get(f"{RERANK_URL}/sante", timeout=2).json()
        if d.get("pret"):
            return f"prêt ({d.get('modele')}, {d.get('threads')} threads)"
        return f"en chargement ou en erreur ({d.get('erreur') or 'chargement'})"
    except (httpx.HTTPError, ValueError, OSError):
        return "absent (repli : classement hybride)"


_REGLES = None


def routage(tache, diffusion="local"):
    """Alias du routeur (LiteLLM 127.0.0.1) conseillé pour un type de tâche (router/regles.yaml).
    L'alias « claude » n'est renvoyé que si ROUTER_CLAUDE=yes ET diffusion == cloud-ok ; sinon repli local."""
    global _REGLES
    if _REGLES is None:
        import yaml
        _REGLES = {}
        for f in (pathlib.Path("/etc/si-ia/router/regles.yaml"),
                  pathlib.Path(CFG.get("SI_APP", "/opt/si-ia")) / "router" / "regles.yaml"):
            if f.exists():
                try:
                    _REGLES = yaml.safe_load(read_text(f)) or {}
                except yaml.YAMLError:
                    _REGLES = {}
                break
    alias = str((_REGLES.get("taches") or {}).get(str(tache), _REGLES.get("defaut") or "si-rapide"))
    if alias == "claude" and not (ROUTER_CLAUDE and str(diffusion).lower() == "cloud-ok"):
        alias = str((_REGLES.get("replis") or {}).get(str(tache)) or _REGLES.get("repli_local") or "si-profond")
    return alias


def qdrant(method, path, body=None):
    r = httpx.request(method, f"{QDRANT}{path}", json=body, timeout=300)
    if r.status_code == 404:
        return None
    r.raise_for_status()
    return r.json().get("result")


def journal(event):
    """Journal d'audit append-only des appels d'outils (remontable au SIEM)."""
    event = {"horodatage": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
             "utilisateur": os.environ.get("USER", "?"), **event}
    f = SI_ROOT / "99_ADMIN" / "journal-mcp.jsonl"
    try:
        with open(f, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, ensure_ascii=False) + "\n")
    except OSError:
        pass
