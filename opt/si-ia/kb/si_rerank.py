"""si-rerank : service LOCAL de reclassement (cross-encoder BAAI/bge-reranker-v2-m3) sur CPU, 127.0.0.1:8093.

  si-rerank serve      service HTTP (lancé par systemd : si-rerank.service, étape 80)
  si-rerank sante      état du service (modèle chargé, threads)
  si-rerank bench      mesure de latence : 30 passages de ~1 500 caractères (comme une recherche réelle)

API (127.0.0.1 uniquement, aucune donnée conservée hors d'un cache mémoire de scores) :
  GET  /sante   → {"ok", "pret", "modele", "threads", "bf16", "requetes", "erreur"}
  POST /rerank  {"query": str, "documents": [str, …], "top_k"?: int} → {"scores": [float…], "ordre": [i…], "duree_s"}

Choix technique : sentence-transformers CrossEncoder + PyTorch CPU (roues « cpu » officielles, ni CUDA ni ROCm :
le GPU reste au LLM). bge-reranker-v2-m3 n'est pas proposé tel quel par fastembed/ONNX ; un export ONNX int8
maison serait plus rapide mais ajoute une chaîne de conversion non vérifiable ici. Le modèle est téléchargé une
fois par l'étape 80 (fichiers safetensors seulement, révision RERANK_REVISION) dans $SI_ROOT/models/rerank/ ; le
service tourne hors ligne (HF_HUB_OFFLINE=1, IPAddressDeny=any). Threads limités (RERANK_THREADS, défaut 6 sur
16 cœurs) et une seule inférence à la fois : le LLM (GPU, et CPU quand le modèle profond déborde) n'est pas gêné.
Passages tronqués à RERANK_MAX_CHARS (1 500) et RERANK_MAX_TOKENS (512) ; cache LRU des scores (question, passage).
Bibliothèque standard + sentence-transformers/torch (venv dédié $SI_APP/venv-rerank) ; n'importe pas common.py.
"""
import collections
import hashlib
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _env(path="/etc/si-ia/si-ia.env"):
    d = {}
    try:
        with open(path, encoding="utf-8") as f:
            for ligne in f:
                ligne = ligne.strip()
                if ligne and not ligne.startswith("#") and "=" in ligne:
                    k, v = ligne.split("=", 1)
                    d[k.strip()] = re.sub(r"\s+#.*$", "", v).strip().strip('"').strip("'")
    except OSError:
        pass
    return d


def _int(v, defaut):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return defaut


CFG = _env()
PORT = _int(CFG.get("RERANK_PORT"), 8093)
THREADS = max(1, min(16, _int(CFG.get("RERANK_THREADS"), 6)))
MAX_CHARS = max(200, min(8000, _int(CFG.get("RERANK_MAX_CHARS"), 1500)))
MAX_LEN = max(128, min(1024, _int(CFG.get("RERANK_MAX_TOKENS"), 512)))
MODELE = CFG.get("RERANK_MODEL") or "BAAI/bge-reranker-v2-m3"
BF16 = (CFG.get("RERANK_BF16") or "no").strip().lower()          # no | yes | auto (si le CPU a avx512_bf16)
SI_ROOT = CFG.get("SI_ROOT") or "/srv/si-kb"
CHEMIN = os.environ.get("SI_RERANK_DIR") or os.path.join(SI_ROOT, "models", "rerank", MODELE.split("/")[-1])
MAX_DOCS, LOT, MAX_CORPS, MAX_CACHE = 100, 8, 4 * 1024 * 1024, 8192

ETAT = {"pret": False, "erreur": "", "bf16": False, "requetes": 0, "debut": time.time()}
MODELE_CE = None
CALCUL = threading.Lock()            # une seule inférence à la fois (threads torch déjà parallèles)
CACHE = collections.OrderedDict()
CACHE_VERROU = threading.Lock()


def _bf16_dispo():
    if BF16 in ("yes", "oui", "true", "1"):
        return True
    if BF16 != "auto":
        return False
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            return "avx512_bf16" in f.read()
    except OSError:
        return False


def charger():
    """Chargement du modèle en arrière-plan : /sante répond pendant ce temps (pret=false)."""
    global MODELE_CE
    try:
        import torch
        torch.set_num_threads(THREADS)
        try:
            torch.set_num_interop_threads(max(1, min(2, THREADS // 2)))
        except RuntimeError:
            pass
        from sentence_transformers import CrossEncoder
        if not os.path.isfile(os.path.join(CHEMIN, "config.json")):
            raise FileNotFoundError(f"modèle absent : {CHEMIN} (sudo ./install.sh 80)")
        m = CrossEncoder(CHEMIN, max_length=MAX_LEN, device="cpu")
        ETAT["bf16"] = _bf16_dispo()
        MODELE_CE = m
        _predire([("chauffe", "chauffe")])
        ETAT["pret"] = True
    except Exception as e:  # noqa: BLE001
        ETAT["erreur"] = f"{type(e).__name__} : {e}"[:300]


def _predire(paires):
    import torch
    with torch.inference_mode():
        if ETAT["bf16"]:
            with torch.autocast(device_type="cpu", dtype=torch.bfloat16):
                sc = MODELE_CE.predict(paires, batch_size=LOT, show_progress_bar=False, convert_to_numpy=True)
        else:
            sc = MODELE_CE.predict(paires, batch_size=LOT, show_progress_bar=False, convert_to_numpy=True)
    return [float(x) for x in list(sc.reshape(-1))]


def noter(question, documents):
    q = question[:2000]
    res, a_faire = [None] * len(documents), []
    for i, d in enumerate(documents):
        d = d[:MAX_CHARS]
        cle = hashlib.sha256((q + "\0" + d).encode("utf-8", "replace")).hexdigest()
        with CACHE_VERROU:
            s = CACHE.get(cle)
            if s is not None:
                CACHE.move_to_end(cle)
        if s is None:
            a_faire.append((i, cle, d))
        else:
            res[i] = s
    if a_faire:
        with CALCUL:
            scores = _predire([(q, d) for _, _, d in a_faire])
        with CACHE_VERROU:
            for (i, cle, _), s in zip(a_faire, scores):
                res[i] = s
                CACHE[cle] = s
            while len(CACHE) > MAX_CACHE:
                CACHE.popitem(last=False)
    return res


class Service(BaseHTTPRequestHandler):
    server_version = "si-rerank"

    def log_message(self, *args):      # aucun contenu journalisé
        pass

    def _repondre(self, code, obj):
        corps = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(corps)))
        self.end_headers()
        self.wfile.write(corps)

    def do_GET(self):
        if self.path.rstrip("/") == "/sante":
            return self._repondre(200, {"ok": True, "pret": ETAT["pret"], "modele": MODELE, "threads": THREADS,
                                        "bf16": ETAT["bf16"], "requetes": ETAT["requetes"], "erreur": ETAT["erreur"],
                                        "max_chars": MAX_CHARS, "max_tokens": MAX_LEN})
        return self._repondre(404, {"erreur": "inconnu"})

    def do_POST(self):
        if self.headers.get("Origin"):                    # navigateur : refus (service réservé aux outils locaux)
            return self._repondre(403, {"erreur": "origine refusée"})
        if self.path.rstrip("/") != "/rerank":
            return self._repondre(404, {"erreur": "inconnu"})
        n = _int(self.headers.get("Content-Length"), 0)
        if n <= 0 or n > MAX_CORPS:
            return self._repondre(413, {"erreur": f"corps vide ou > {MAX_CORPS} octets"})
        try:
            d = json.loads(self.rfile.read(n).decode("utf-8"))
            q, docs = d.get("query"), d.get("documents")
            assert isinstance(q, str) and q.strip(), "query"
            assert isinstance(docs, list) and 0 < len(docs) <= MAX_DOCS and all(isinstance(x, str) for x in docs), "documents"
        except (ValueError, AssertionError, AttributeError) as e:
            return self._repondre(400, {"erreur": f"requête invalide ({e})"})
        if not ETAT["pret"]:
            return self._repondre(503, {"erreur": ETAT["erreur"] or "modèle en chargement"})
        t0 = time.monotonic()
        try:
            scores = noter(q, docs)
        except Exception as e:  # noqa: BLE001
            return self._repondre(500, {"erreur": type(e).__name__})
        ETAT["requetes"] += 1
        ordre = sorted(range(len(scores)), key=lambda i: scores[i], reverse=True)
        k = _int(d.get("top_k"), len(ordre)) or len(ordre)
        return self._repondre(200, {"scores": scores, "ordre": ordre[:k], "duree_s": round(time.monotonic() - t0, 3),
                                    "modele": MODELE})


def _appel(chemin, corps=None, delai=120):
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{chemin}", method="POST" if corps is not None else "GET",
                                 data=json.dumps(corps).encode("utf-8") if corps is not None else None,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=delai) as r:
        return json.loads(r.read().decode("utf-8"))


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "serve":
        threading.Thread(target=charger, daemon=True).start()
        ThreadingHTTPServer(("127.0.0.1", PORT), Service).serve_forever()
        return 0
    try:
        if cmd == "sante":
            print(json.dumps(_appel("/sante", delai=5), ensure_ascii=False))
            return 0
        if cmd == "bench":
            base = ("Le commutateur SW-ACC-04 (198.18.20.5) porte le VLAN 920 des maquettes ; version YC.16.10.0000. "
                    "La règle FortiGate autorise le flux SSH depuis le VLAN 910 d'administration. ")
            docs = [(f"[document {i}] " + base * 12)[:MAX_CHARS] for i in range(30)]
            r1 = _appel("/rerank", {"query": f"Quel VLAN pour les maquettes ? ({time.time()})", "documents": docs})
            r2 = _appel("/rerank", {"query": "Version du switch SW-ACC-04 ?", "documents": docs[:10] + ["texte sans rapport"]})
            print(f"30 passages de {MAX_CHARS} caractères : {r1['duree_s']} s ; 11 passages : {r2['duree_s']} s "
                  f"(passage sans rapport classé {r2['ordre'].index(10) + 1}e/11)")
            return 0
    except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
        print(f"si-rerank injoignable ou en erreur : {e} (systemctl status si-rerank)")
        return 1
    print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main())
