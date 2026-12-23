"""Mesures pour si-bench : temps de recherche (embedding + Qdrant) et latence du serveur MCP si-local (stdio).

Lancé avec le Python du venv : python bench_mcp.py --kb /opt/si-ia/kb [--mcp /usr/local/bin/si-mcp] [--sans-mcp]
Sortie : un objet JSON {mesure: valeur} sur la sortie standard (valeurs en millisecondes sauf mention).
Lecture seule : seuls les outils kb_search et local_status (lecture) sont appelés ; client MCP « claude ».
"""
import argparse
import json
import os
import selectors
import statistics
import subprocess
import sys
import time

QUESTIONS = [
    "VLAN 910 administration IT",
    "sauvegarde Veeam des contrôleurs de domaine",
    "règle FortiGate VPN IPsec segmentation",
    "GPO durcissement postes Windows 11",
    "ESET PROTECT agents non inscrits",
]


def recherche(kb, n):
    sys.path.insert(0, kb)
    import si_mcp  # noqa: E402  (import tardif : dépend de --kb)
    temps, nb = [], 0
    si_mcp._recherche("préchauffage", 3)  # charge le modèle d'embeddings
    for q in QUESTIONS[:n]:
        t0 = time.perf_counter()
        nb += len(si_mcp._recherche(q, 8))
        temps.append((time.perf_counter() - t0) * 1000)
    return {"recherche_ms_mediane": round(statistics.median(temps), 1), "recherche_ms_max": round(max(temps), 1),
            "recherche_resultats_moyens": round(nb / len(temps), 1)}


def mcp(cmd, delai):
    env = {**os.environ, "SI_MCP_CLIENT": "claude"}
    p = subprocess.Popen([cmd], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
    sel = selectors.DefaultSelector()
    sel.register(p.stdout, selectors.EVENT_READ)
    tampon = b""

    def envoyer(o):
        p.stdin.write((json.dumps(o) + "\n").encode())
        p.stdin.flush()

    def attendre(ident):
        nonlocal tampon
        fin = time.monotonic() + delai
        while True:
            while b"\n" in tampon:
                ligne, tampon = tampon.split(b"\n", 1)
                try:
                    m = json.loads(ligne)
                except ValueError:
                    continue
                if m.get("id") == ident:
                    if "error" in m:
                        raise RuntimeError(f"erreur MCP : {m['error']}")
                    return m
            reste = fin - time.monotonic()
            if reste <= 0 or not sel.select(reste):
                raise TimeoutError(f"pas de réponse MCP (id {ident}) en {delai} s")
            d = os.read(p.stdout.fileno(), 65536)
            if not d:
                raise RuntimeError("le serveur MCP s'est arrêté")
            tampon += d

    res = {}
    try:
        t0 = time.perf_counter()
        envoyer({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                 "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                            "clientInfo": {"name": "si-bench", "version": "1"}}})
        attendre(1)
        res["mcp_demarrage_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        envoyer({"jsonrpc": "2.0", "method": "notifications/initialized"})
        t0 = time.perf_counter()
        r = attendre_appel(envoyer, attendre, 2, "tools/list", {})
        res["mcp_liste_outils_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        res["mcp_nb_outils"] = len(r.get("result", {}).get("tools", []))
        for ident, (outil, args) in enumerate([("local_status", {}),
                                               ("kb_search", {"query": "VLAN 910 administration", "k": 5})], start=3):
            t0 = time.perf_counter()
            r = attendre_appel(envoyer, attendre, ident, "tools/call", {"name": outil, "arguments": args})
            res[f"mcp_{outil}_ms"] = round((time.perf_counter() - t0) * 1000, 1)
            if r.get("result", {}).get("isError"):
                res[f"mcp_{outil}_erreur"] = 1
    finally:
        try:
            p.stdin.close()
            p.terminate()
            p.wait(timeout=5)
        except Exception:  # noqa: BLE001
            p.kill()
    return res


def attendre_appel(envoyer, attendre, ident, methode, params):
    envoyer({"jsonrpc": "2.0", "id": ident, "method": methode, "params": params})
    return attendre(ident)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kb", default="/opt/si-ia/kb")
    ap.add_argument("--mcp", default="/usr/local/bin/si-mcp")
    ap.add_argument("--questions", type=int, default=5)
    ap.add_argument("--sans-mcp", action="store_true")
    ap.add_argument("--sans-recherche", action="store_true")
    ap.add_argument("--delai", type=int, default=120)
    a = ap.parse_args()
    out = {}
    if not a.sans_recherche:
        try:
            out.update(recherche(a.kb, max(1, min(a.questions, len(QUESTIONS)))))
        except Exception as e:  # noqa: BLE001
            out["recherche_erreur"] = str(e)[:200]
    if not a.sans_mcp:
        try:
            out.update(mcp(a.mcp, a.delai))
        except Exception as e:  # noqa: BLE001
            out["mcp_erreur"] = str(e)[:200]
    print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()
