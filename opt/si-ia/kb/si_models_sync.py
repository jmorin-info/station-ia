#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# si-models-sync : integration automatique des modeles Ollama dans le registre
#   /etc/si-ia/agent-models.conf (alias|modele|ctx|effort|description)
# 10/12/2026 (demande de l’administrateur). Stdlib seule. Simulation par defaut : n'ecrit RIEN.
#
# Principe (conservateur) :
#  - les lignes AU-DESSUS du marqueur AUTO sont MANUELLES : jamais touchees.
#    (c'est la que se trouve le modele par defaut -> l'auto NE le change JAMAIS)
#  - le bloc SOUS le marqueur est regenere a chaque passage : decouverte +
#    mesure des modeles presents, ajout additif. Idempotent.
#  - --simuler (defaut) : affiche le diff, n'ecrit rien. --appliquer : sauvegarde + ecrit.
import argparse, csv, difflib, json, os, re, sys, time, urllib.request

API = "http://127.0.0.1:11434"
MARQUEUR = "# === AUTO si-models-sync (ne rien editer a la main sous cette ligne) ==="
CTX_CANDIDATS = [98304, 65536, 32768]   # testes du + grand au + petit : on garde le + grand qui tient ~100% GPU
GPU_MIN = 97                            # % de VRAM sur GPU pour considerer que le ctx "tient"

def http(chemin, corps=None, delai=900):
    data = json.dumps(corps).encode() if corps is not None else None
    req = urllib.request.Request(API + chemin, data=data,
                                 headers={"Content-Type": "application/json"} if data else {})
    with urllib.request.urlopen(req, timeout=delai) as r:
        return json.loads(r.read())

def decharger_tout():
    for m in http("/api/tags")["models"]:
        pass
    for m in http("/api/ps").get("models", []):
        try: http("/api/generate", {"model": m["name"], "keep_alive": 0, "prompt": ""})
        except Exception: pass
    time.sleep(2)

def liste_modeles():
    return [m["name"] for m in http("/api/tags")["models"]]

def norm(nom):
    # Ollama renvoie 'x:latest' ; le registre peut ecrire 'x' tout court -> on aligne
    return nom if ":" in nom else nom + ":latest"

def est_candidat(nom):
    base, _, tag = nom.partition(":")
    if tag.startswith("avant-"):                      return False   # snapshot / retour arriere
    if re.search(r"(^|[-/])bge|embed", base, re.I):   return False   # embeddings
    if base.endswith("-open") and not base.startswith("si-"): return False  # import de base intermediaire
    return True

PROMPT_GEN = "Ecris une courte fonction Python qui agrege les refus d'un journal pare-feu par IP source. Commente."
def prompt_long():
    bloc = "Contexte EXEMPLE : DC01 replique C:\\Donnees vers AD02 et SB, journaux vers Graylog. "
    return (bloc * 40 + "\nResume en 3 lignes.") * 12
OUTILS = [{"type": "function", "function": {"name": "lire_fichier",
           "description": "Lit un fichier texte", "parameters": {"type": "object",
           "properties": {"chemin": {"type": "string"}}, "required": ["chemin"]}}}]

def mesurer(modele, ctx, timeout):
    """Retourne dict mesure a un ctx donne, ou None si echec/chargement impossible."""
    decharger_tout()
    try:
        g = http("/api/generate", {"model": modele, "prompt": PROMPT_GEN, "stream": False,
                                   "think": False, "options": {"num_ctx": ctx, "num_predict": 200,
                                   "temperature": 0}}, timeout)
        gen = round(g["eval_count"] / (g["eval_duration"] / 1e9), 1)
        ps = [x for x in http("/api/ps")["models"] if x["name"] == modele]
        if not ps: return None
        vram, total = ps[0]["size_vram"], ps[0]["size"]
        gpu = round(100 * vram / total) if total else 0
        g2 = http("/api/generate", {"model": modele, "prompt": prompt_long(), "stream": False,
                                    "think": False, "options": {"num_ctx": ctx, "num_predict": 40,
                                    "temperature": 0}}, timeout)
        pr = round(g2["prompt_eval_count"] / (g2["prompt_eval_duration"] / 1e9), 1)
        try:
            c = http("/api/chat", {"model": modele, "stream": False, "think": False, "tools": OUTILS,
                     "messages": [{"role": "user", "content": "Lis /etc/hostname avec l'outil."}],
                     "options": {"num_ctx": ctx, "temperature": 0}}, timeout)
            tc = c.get("message", {}).get("tool_calls") or []
            outil = bool(tc and tc[0]["function"]["name"] == "lire_fichier")
        except Exception:
            outil = False
        return {"ctx": ctx, "gen_tok_s": gen, "prompt_tok_s": pr,
                "vram_go": round(vram/1e9, 1), "gpu_pct": gpu, "outil_ok": outil}
    except Exception as e:
        sys.stderr.write(f"  [mesure {modele}@{ctx}] {str(e)[:120]}\n")
        return None

def profiler(modele, cache, timeout):
    """Choisit le + grand ctx qui tient (gpu>=GPU_MIN) et renvoie la mesure retenue."""
    if modele in cache:
        return cache[modele]
    retenue = None
    for ctx in CTX_CANDIDATS:
        m = mesurer(modele, ctx, timeout)
        if m is None:
            continue
        if m["gpu_pct"] >= GPU_MIN:
            retenue = m
            break            # + grand ctx qui tient : on s'arrete
        retenue = m          # sinon on garde le dernier mesurable (deborde CPU)
    if retenue:
        cache[modele] = retenue
    return retenue

def alias_pour(modele, pris):
    base = re.sub(r"[^a-z0-9]+", "-", modele.partition(":")[0].lower()).strip("-")
    a = base
    if a in pris:
        tag = re.sub(r"[^a-z0-9]+", "-", modele.partition(":")[2].lower()).strip("-")
        a = f"{base}-{tag}" if tag else base + "-2"
    return a

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--appliquer", action="store_true", help="ecrit le registre (defaut: simulation)")
    ap.add_argument("--registre", default="/etc/si-ia/agent-models.conf")
    ap.add_argument("--cache", default="/var/lib/si-ia/models-sync/mesures.json")
    ap.add_argument("--timeout", type=int, default=600)
    args = ap.parse_args()

    with open(args.registre, encoding="utf-8") as f:
        contenu = f.read()
    # section manuelle = tout ce qui precede le marqueur (ou tout le fichier si absent)
    if MARQUEUR in contenu:
        manuel = contenu.split(MARQUEUR)[0].rstrip("\n")
    else:
        manuel = contenu.rstrip("\n")
    modeles_manuels = set()
    for l in manuel.splitlines():
        s = l.strip()
        if s and not s.startswith("#") and "|" in s:
            modeles_manuels.add(norm(s.split("|")[1].strip()))

    cache = {}
    if os.path.exists(args.cache):
        try: cache = json.load(open(args.cache, encoding="utf-8"))
        except Exception: cache = {}

    presents = [m for m in liste_modeles() if est_candidat(m)]
    nouveaux = sorted(m for m in presents if norm(m) not in modeles_manuels)

    sys.stderr.write(f"Modeles presents retenus : {len(presents)} ; deja manuels : "
                     f"{len(modeles_manuels)} ; a profiler : {len(nouveaux)}\n")

    pris = set()
    for l in manuel.splitlines():
        s = l.strip()
        if s and not s.startswith("#") and "|" in s:
            pris.add(s.split("|")[0].strip())

    lignes_auto = [MARQUEUR,
                   "# genere par si-models-sync - ADDITIF, ne change jamais le modele "
                   "par defaut (section manuelle ci-dessus). Re-ecrit seulement si le contenu change."]
    def sauver_cache():
        try:
            os.makedirs(os.path.dirname(args.cache), exist_ok=True)
            json.dump(cache, open(args.cache, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
        except Exception as e:
            sys.stderr.write(f"cache non ecrit : {e}\n")

    for modele in nouveaux:
        m = profiler(modele, cache, args.timeout)
        sauver_cache()   # incremental : jamais de mesure perdue si interruption
        if not m:
            lignes_auto.append(f"# (ecarte) {modele} : non chargeable / non mesurable")
            continue
        a = alias_pour(modele, pris); pris.add(a)
        desc = (f"[auto] {m['gen_tok_s']} tok/s, {m['vram_go']} Go VRAM, "
                f"{m['gpu_pct']}% GPU, lecture {m['prompt_tok_s']} tok/s, "
                f"outil {'ok' if m['outil_ok'] else 'NON'}")
        lignes_auto.append(f"{a}|{modele}|{m['ctx']}|-|{desc}")

    cible = manuel + "\n\n" + "\n".join(lignes_auto) + "\n"
    sauver_cache()

    if not args.appliquer:
        print("===== SIMULATION (aucune ecriture du registre) =====\n")
        diff = list(difflib.unified_diff(contenu.splitlines(), cible.splitlines(),
                    "agent-models.conf (actuel)", "agent-models.conf (propose)", lineterm=""))
        print("\n".join(diff) if diff else "(aucun changement)")
        print("\n----- registre PROPOSE en entier -----\n")
        print(cible)
        return

    if cible == contenu:
        print("Aucun changement : registre inchange, rien ecrit (pas de sauvegarde).")
        return

    hor = time.strftime("%Y%m%d-%H%M%S")
    sauv = f"/var/lib/si-ia/sauvegardes/chantier-20261210/models-sync/agent-models.conf.avant-{hor}"
    os.makedirs(os.path.dirname(sauv), exist_ok=True)
    with open(sauv, "w", encoding="utf-8") as f: f.write(contenu)
    with open(args.registre, "w", encoding="utf-8") as f: f.write(cible)
    print(f"APPLIQUE. Sauvegarde : {sauv}")

if __name__ == "__main__":
    main()
