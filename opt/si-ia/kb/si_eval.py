"""si-eval : banc d'évaluation de la recherche et des réponses du modèle local (jeu de questions de référence).

  si-eval verifier [--fichier F]               contrôle du jeu de questions (aucun appel au modèle)
  si-eval run [options]                        rejoue les questions ; rapport Markdown + JSON dans 99_ADMIN/eval/,
                                               comparé automatiquement à l'exécution précédente comparable
  si-eval ab --a <variante> --b <variante>     compare deux configurations sur les mêmes questions
  si-eval comparer <A.json> <B.json>           rapport de comparaison de deux exécutions enregistrées
  si-eval liste                                exécutions enregistrées (synthèse)

Options : --fichier F (défaut /etc/si-ia/eval/questions.yaml) --ids Q01,Q05 --k 6 --modele <modèle Ollama>
          --profond --sans-rerank --rerank --multi --recherche-seule --client local|claude --etiquette nom
          --sans-comparaison
Variante (ab) : « cle=valeur » séparés par des virgules : modele=qwen3:14b, profond=oui, rerank=oui|non,
          multi=oui|non, k=6.  Ex. : si-eval ab --a rerank=non --b rerank=oui --recherche-seule
                                     si-eval ab --a modele=qwen3:14b --b modele=qwen3:30b-a3b

Mesures par question : rappel des sources attendues (motifs sur les chemins des k fragments), rang de la première
source attendue (MRR), mots-clés présents dans la réponse, citations valides (vérification de local_ask), latence
(recherche, génération), jetons générés et tokens/s. Classification : client « local » par défaut ; sous Claude
Code (variable CLAUDECODE), client « claude » imposé (seules les données cloud-ok sont utilisées), et la sortie
console ne contient que des mesures, jamais le texte des réponses.
"""
import os
import sys


def _arg(nom, defaut=None):
    if nom in sys.argv:
        i = sys.argv.index(nom)
        if i + 1 < len(sys.argv):
            return sys.argv[i + 1]
    return defaut


# Le client (classification) doit être fixé AVANT l'import de common / si_mcp
SOUS_CLAUDE = bool(os.environ.get("CLAUDECODE"))
_client = (_arg("--client") or ("claude" if SOUS_CLAUDE else "local")).strip().lower()
if SOUS_CLAUDE and _client != "claude":
    sys.exit("Sous Claude Code, si-eval ne s'exécute qu'avec le client « claude » (données cloud-ok seulement).")
if _client not in ("local", "claude"):
    sys.exit("--client : local ou claude")
os.environ["SI_MCP_CLIENT"] = _client

import datetime as dt  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import pathlib  # noqa: E402
import re  # noqa: E402
import statistics  # noqa: E402
import time  # noqa: E402
import unicodedata  # noqa: E402

import yaml  # noqa: E402

from common import CFG, CLIENT, LLM, LLM_ALT, MULTI_REQUETES, RERANK_ON, SI_ROOT, journal, oui, read_text  # noqa: E402

RAPPORTS = SI_ROOT / "99_ADMIN" / "eval"
FICHIERS = [pathlib.Path("/etc/si-ia/eval/questions.yaml"),
            pathlib.Path(CFG.get("SI_APP", "/opt/si-ia")) / "eval" / "questions.yaml"]


def _norm(s):
    s = unicodedata.normalize("NFKD", str(s or "")).encode("ascii", "ignore").decode().lower()
    return re.sub(r"\s+", " ", s)


def _fichier():
    f = _arg("--fichier")
    if f:
        return pathlib.Path(f)
    return next((p for p in FICHIERS if p.exists()), FICHIERS[0])


def charger(fichier):
    """Lit et contrôle le jeu de questions ; renvoie (defauts, questions, erreurs, empreinte)."""
    brut = read_text(fichier)
    d = yaml.safe_load(brut) or {}
    qs, erreurs, ids = d.get("questions") or [], [], set()
    if not isinstance(qs, list):
        return {}, [], ["« questions » doit être une liste"], ""
    for i, q in enumerate(qs, 1):
        if not isinstance(q, dict):
            erreurs.append(f"question n°{i} : objet attendu")
            continue
        qid = str(q.get("id") or "")
        if not qid or qid in ids:
            erreurs.append(f"question n°{i} : id absent ou en double ({qid})")
        ids.add(qid)
        if not str(q.get("question") or "").strip():
            erreurs.append(f"{qid} : question vide")
        for m in q.get("mots_cles") or []:
            if not (isinstance(m, str) or (isinstance(m, list) and m and all(isinstance(x, str) for x in m))):
                erreurs.append(f"{qid} : mot-clé invalide {m!r} (chaîne ou liste de variantes)")
        for m in q.get("sources_attendues") or []:
            try:
                re.compile(str(m))
            except re.error as e:
                erreurs.append(f"{qid} : motif de source invalide {m!r} ({e})")
        if not q.get("mots_cles") and not q.get("refus_attendu") and not q.get("sources_attendues"):
            erreurs.append(f"{qid} : ni mots_cles, ni sources_attendues, ni refus_attendu : rien à mesurer")
    return (d.get("defauts") or {}), qs, erreurs, hashlib.sha256(brut.encode("utf-8")).hexdigest()[:12]


def score_mots(reponse, mots):
    r, trouves, manquants = _norm(reponse), 0, []
    for m in mots or []:
        variantes = m if isinstance(m, list) else [m]
        if any(_norm(v) in r for v in variantes):
            trouves += 1
        else:
            manquants.append(" | ".join(variantes))
    return trouves, len(mots or []), manquants


REFUS = re.compile(r"ne (permettent|suffisent|contiennent) pas|pas d.information|aucune information|ne figure pas|"
                   r"pas mentionn|insuffisant", re.I)


def score_sources(hits, motifs):
    rels = [str(h.get("rel") or "") for h in hits]
    if not motifs:
        return None, None, []
    trouves, rang = 0, None
    for m in motifs:
        rx = re.compile(str(m), re.I)
        rangs = [i for i, r in enumerate(rels, 1) if rx.search(r)]
        if rangs:
            trouves += 1
            rang = min(rang or rangs[0], rangs[0])
    return round(trouves / len(motifs), 3), (round(1 / rang, 3) if rang else 0.0), rels


def score_contenu(hits, mots):
    """Mesure indépendante des chemins : part des mots-clés de la réponse attendue présents dans les k fragments
    renvoyés (« contenu ») et rang du premier fragment qui les contient TOUS (« mrr_contenu », 0 si aucun).
    Ne dépend pas des motifs sources_attendues (souvent trop étroits) ; un mot-clé banal (« 120 ») peut toutefois
    se trouver par hasard : à lire avec le rappel des sources. Aucun texte n'est conservé."""
    if not mots:
        return {"contenu": None, "mrr_contenu": None}
    textes = [_norm(h.get("text")) for h in hits]
    groupes = [[_norm(v) for v in (m if isinstance(m, list) else [m])] for m in mots]
    tout = " \n".join(textes)
    part = sum(1 for g in groupes if any(v in tout for v in g)) / len(groupes)
    rang = next((i for i, t in enumerate(textes, 1) if all(any(v in t for v in g) for g in groupes)), None)
    return {"contenu": round(part, 3), "mrr_contenu": round(1 / rang, 3) if rang else 0.0}


def variante(texte=""):
    """« modele=x,rerank=non,… » → configuration complète."""
    c = {"modele": _arg("--modele"), "profond": "--profond" in sys.argv,
         "rerank": False if "--sans-rerank" in sys.argv else (True if "--rerank" in sys.argv else RERANK_ON),
         "multi": True if "--multi" in sys.argv else MULTI_REQUETES, "k": _arg("--k"),
         "recherche_seule": "--recherche-seule" in sys.argv}
    for part in [p for p in str(texte).split(",") if "=" in p]:
        k, v = (x.strip() for x in part.split("=", 1))
        if k in ("rerank", "multi", "profond", "recherche_seule"):
            c[k] = oui(v)
        elif k in ("modele", "k"):
            c[k] = v or None
        else:
            sys.exit(f"Variante : clé inconnue « {k} » (modele, profond, rerank, multi, k, recherche_seule)")
    if c["profond"] and not c["modele"]:
        c["modele"] = LLM_ALT or LLM
    c["modele"] = c["modele"] or LLM
    return c


def executer(defauts, qs, conf):
    import si_mcp                       # import tardif : client fixé plus haut
    res = []
    for q in qs:
        k = int(q.get("k") or conf.get("k") or defauts.get("k") or 6)
        r = {"id": q["id"], "categorie": q.get("categorie", ""), "question": q["question"], "k": k}
        t0 = time.time()
        try:
            if conf["recherche_seule"]:
                det = {}
                hits = si_mcp._recherche(q["question"], k, q.get("source", ""), rerank=conf["rerank"],
                                         multi=conf["multi"], details=det)
                r.update(classement=det.get("classement"), t_recherche=round(time.time() - t0, 2))
            else:
                o = si_mcp.repondre(q["question"], k=k, source=q.get("source", ""), modele=conf["modele"],
                                    rerank=conf["rerank"], multi=conf["multi"])
                hits = o["hits"]
                tr, tot, manq = score_mots(o["reponse"], q.get("mots_cles"))
                if q.get("refus_attendu"):
                    tr, tot, manq = (1, 1, []) if REFUS.search(o["reponse"]) else (0, 1, ["refus attendu"])
                v = o["verif"]
                r.update(reponse=o["reponse"][:3000], mots_cles=round(tr / tot, 3) if tot else None,
                         mots_manquants=manq, citations_ok=v["ok"], citations_invalides=v["invalides"],
                         identifiants_absents=[f"{i} {n}" for i, n in v["absents"]][:10],
                         non_sourcees=v["non_sourcees"], classement=o["classement"], t_recherche=o["t_recherche"],
                         t_generation=o["t_generation"], tokens_sortie=o["tokens_sortie"], tokens_s=o["tokens_s"])
            rap, mrr, rels = score_sources(hits, q.get("sources_attendues"))
            r.update(rappel=rap, mrr=mrr, sources=rels, **score_contenu(hits, q.get("mots_cles")))
        except Exception as e:  # noqa: BLE001
            r["erreur"] = f"{type(e).__name__} : {e}"[:300]
        r["latence_s"] = round(time.time() - t0, 2)
        res.append(r)
        print(f"  {r['id']:<5} " + (f"ERREUR {r['erreur'][:80]}" if "erreur" in r else
              f"sources {'-' if r.get('rappel') is None else r['rappel']:<5} "
              + ("" if conf["recherche_seule"] else
                 f"mots-clés {'-' if r.get('mots_cles') is None else r['mots_cles']:<5} "
                 f"citations {'OK' if r.get('citations_ok') else 'KO'}  {r.get('tokens_s', 0):>5} tok/s  ")
              + f"{r['latence_s']} s ({r.get('classement') or '?'})"), flush=True)
    return res


def _moy(xs):
    xs = [x for x in xs if x is not None]
    return round(sum(xs) / len(xs), 3) if xs else None


def _taux(xs):
    xs = [x for x in xs if x is not None]
    return round(sum(1 for x in xs if x) / len(xs), 3) if xs else None


def agreger(res):
    ok = [r for r in res if "erreur" not in r]
    lat = sorted(r["latence_s"] for r in ok)
    return {"questions": len(res), "erreurs": len(res) - len(ok),
            "rappel_sources": _moy([r.get("rappel") for r in ok]),
            "sources_toutes_trouvees": _taux([None if r.get("rappel") is None else r["rappel"] == 1 for r in ok]),
            "mrr": _moy([r.get("mrr") for r in ok]),
            "contenu": _moy([r.get("contenu") for r in ok]),
            "mrr_contenu": _moy([r.get("mrr_contenu") for r in ok]),
            "mots_cles": _moy([r.get("mots_cles") for r in ok]),
            "reponses_completes": _taux([None if r.get("mots_cles") is None else r["mots_cles"] == 1 for r in ok]),
            "citations_valides": _taux([r.get("citations_ok") for r in ok]),
            "latence_mediane_s": round(statistics.median(lat), 2) if lat else None,
            "latence_p90_s": round(lat[min(len(lat) - 1, int(0.9 * len(lat)))], 2) if lat else None,
            "tokens_s_moyen": _moy([r.get("tokens_s") or None for r in ok]),
            "part_reclassee": _taux([None if not r.get("classement") else r["classement"] == "rerank" for r in ok])}


LIBELLES = [("rappel_sources", "Rappel des sources (moyen)", 1), ("sources_toutes_trouvees", "Questions avec toutes leurs sources", 1),
            ("mrr", "MRR (rang de la 1re source attendue)", 1),
            ("contenu", "Mots-clés de la réponse présents dans les fragments", 1),
            ("mrr_contenu", "MRR contenu (1er fragment contenant tous les mots-clés)", 1), ("mots_cles", "Mots-clés présents (moyen)", 1),
            ("reponses_completes", "Réponses complètes (tous mots-clés)", 1), ("citations_valides", "Citations valides", 1),
            ("latence_mediane_s", "Latence médiane (s)", -1), ("latence_p90_s", "Latence p90 (s)", -1),
            ("tokens_s_moyen", "Génération (tokens/s)", 1), ("part_reclassee", "Part reclassée (rerank actif)", 0),
            ("erreurs", "Erreurs", -1)]


POURCENT = {"rappel_sources", "sources_toutes_trouvees", "mrr", "contenu", "mrr_contenu", "mots_cles", "reponses_completes", "citations_valides",
            "part_reclassee", "rappel"}


def _f(v, cle=None):
    if v is None:
        return "–"
    if cle in POURCENT and isinstance(v, (int, float)) and not isinstance(v, bool):
        return f"{v:.0%}"
    return str(v)


def _ecart(a, b, sens):
    if a is None or b is None or not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
        return ""
    d = round(b - a, 3)
    if d == 0 or sens == 0:
        return f"{d:+}" if d else "="
    return f"{d:+} ({'mieux' if d * sens > 0 else 'moins bien'})"


def _par_question(a, b):
    """Régressions et progrès question par question entre deux exécutions (A = référence, B = nouvelle)."""
    ia = {r["id"]: r for r in a["resultats"]}
    lignes = []
    for r in b["resultats"]:
        p = ia.get(r["id"])
        if not p:
            continue
        motifs = []
        for cle, nom in (("rappel", "sources"), ("mots_cles", "mots-clés")):
            x, y = p.get(cle), r.get(cle)
            if isinstance(x, (int, float)) and isinstance(y, (int, float)) and x != y:
                motifs.append(f"{nom} {_f(x, cle)} → {_f(y, cle)}")
        if p.get("citations_ok") is not None and r.get("citations_ok") is not None and p["citations_ok"] != r["citations_ok"]:
            motifs.append(f"citations {'OK' if p['citations_ok'] else 'KO'} → {'OK' if r['citations_ok'] else 'KO'}")
        if ("erreur" in p) != ("erreur" in r):
            motifs.append("erreur apparue" if "erreur" in r else "erreur disparue")
        if motifs:
            lignes.append(f"| {r['id']} | {' ; '.join(motifs)} |")
    return lignes


def comparaison_md(a, b, titre_a="précédente", titre_b="actuelle"):
    out = [f"| Mesure | {titre_a} | {titre_b} | Écart |", "|---|---|---|---|"]
    for cle, nom, sens in LIBELLES:
        x, y = a["agregats"].get(cle), b["agregats"].get(cle)
        out.append(f"| {nom} | {_f(x, cle)} | {_f(y, cle)} | {_ecart(x, y, sens)} |")
    pq = _par_question(a, b)
    out += ["", "Évolutions par question :", ""] + (["| Question | Changement |", "|---|---|"] + pq if pq else ["(aucune)"])
    return out


def _conf_txt(m):
    c = m["configuration"]
    return (f"modèle {c['modele']}{' (recherche seule)' if c['recherche_seule'] else ''} ; reclassement "
            f"{'oui' if c['rerank'] else 'non'} ; multi-requêtes {'oui' if c['multi'] else 'non'} ; k {c.get('k') or 'défaut'} ; "
            f"client {m['client']}")


def rapport_md(run, precedente=None):
    m, ag = run["meta"], run["agregats"]
    l = ["---", f"titre: Évaluation SI-IA {m['horodatage']} {m['etiquette']}".rstrip(), f"date: {m['horodatage'][:10]}",
         "type: evaluation", "diffusion: local", "---", f"# Évaluation SI-IA — {m['horodatage']} {m['etiquette']}".rstrip(), "",
         f"- Configuration : {_conf_txt(m)}", f"- Jeu : `{m['fichier']}` (empreinte {m['questions_sha']}), {ag['questions']} questions",
         f"- Durée totale : {m['duree_s']} s", "", "## Synthèse", "", "| Mesure | Valeur |", "|---|---|"]
    l += [f"| {nom} | {_f(ag.get(cle), cle)} |" for cle, nom, _ in LIBELLES]
    if precedente:
        l += ["", f"## Comparaison avec l'exécution précédente ({precedente['meta']['horodatage']} — "
                  f"{_conf_txt(precedente['meta'])})", ""] + comparaison_md(precedente, run)
    l += ["", "## Détail", "", "| Id | Cat. | Sources | MRR | Contenu | Mots-clés | Citations | Latence (s) | tok/s | Classement | "
          "Remarques |", "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in run["resultats"]:
        rem = r.get("erreur") or "; ".join(
            ([f"manque : {', '.join(r['mots_manquants'])}"] if r.get("mots_manquants") else []) +
            ([f"citations inexistantes {r['citations_invalides']}"] if r.get("citations_invalides") else []) +
            ([f"absents : {', '.join(r['identifiants_absents'][:4])}"] if r.get("identifiants_absents") else []))
        cit = "–" if r.get("citations_ok") is None else ("OK" if r["citations_ok"] else "KO")
        l.append(f"| {r['id']} | {r.get('categorie', '')} | {_f(r.get('rappel'), 'rappel')} | {_f(r.get('mrr'), 'mrr')} | "
                 f"{_f(r.get('contenu'), 'contenu')} | "
                 f"{_f(r.get('mots_cles'), 'mots_cles')} | "
                 f"{cit} | {r['latence_s']} | {r.get('tokens_s', '–')} | {r.get('classement') or '–'} | "
                 f"{str(rem).replace('|', '/')[:200]} |")
    if not m["configuration"]["recherche_seule"]:
        l += ["", "## Réponses (expurgées, tronquées)", ""]
        for r in run["resultats"]:
            if r.get("reponse"):
                l += [f"### {r['id']} — {r['question']}", "", r["reponse"][:900], "",
                      "Sources renvoyées : " + ", ".join(f"`{s}`" for s in r.get("sources", [])[:8]), ""]
    return "\n".join(l) + "\n"


def _ecrire(p, texte):
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f".{p.name}.tmp")
    tmp.write_text(texte, encoding="utf-8", newline="\n")
    os.chmod(tmp, 0o660)
    os.replace(tmp, p)


def _executions():
    out = []
    for f in sorted(RAPPORTS.glob("*.json")):
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
            if isinstance(d, dict) and "agregats" in d and "meta" in d:
                out.append((f, d))
        except (OSError, ValueError):
            continue
    return out


def precedente_comparable(run):
    """Dernière exécution du même jeu, même mode (recherche seule ou non), même client ; à défaut même jeu."""
    m = run["meta"]
    cands = [d for f, d in _executions() if d["meta"].get("id") != m["id"] and d["meta"].get("questions_sha") == m["questions_sha"]
             and d["meta"].get("ids") == m["ids"]]
    meme = [d for d in cands if d["meta"]["configuration"]["recherche_seule"] == m["configuration"]["recherche_seule"]
            and d["meta"].get("client") == m["client"]]
    return (meme or cands or [None])[-1]


def lancer(conf, etiquette, comparer=True):
    fichier = _fichier()
    defauts, qs, erreurs, sha = charger(fichier)
    if erreurs:
        sys.exit("Jeu de questions invalide :\n  " + "\n  ".join(erreurs))
    ids = [x.strip() for x in (_arg("--ids") or "").split(",") if x.strip()]
    if ids:
        qs = [q for q in qs if q["id"] in ids]
    if not qs:
        sys.exit("Aucune question à rejouer.")
    maintenant = dt.datetime.now().astimezone()
    ident = f"{maintenant:%Y%m%d-%H%M%S}" + (f"-{re.sub(r'[^A-Za-z0-9_-]+', '-', etiquette)[:40]}" if etiquette else "")
    print(f"si-eval {ident} : {len(qs)} questions ; client {CLIENT} ; modèle {conf['modele']} ; reclassement "
          f"{'oui' if conf['rerank'] else 'non'} ; multi {'oui' if conf['multi'] else 'non'}"
          f"{' ; recherche seule' if conf['recherche_seule'] else ''}", flush=True)
    t0 = time.time()
    res = executer(defauts, qs, conf)
    run = {"meta": {"id": ident, "horodatage": maintenant.isoformat(timespec="seconds"), "etiquette": etiquette or "",
                    "fichier": str(fichier), "questions_sha": sha, "ids": sorted(ids), "client": CLIENT,
                    "configuration": conf, "duree_s": round(time.time() - t0, 1)},
           "agregats": agreger(res), "resultats": res}
    prec = precedente_comparable(run) if comparer else None
    _ecrire(RAPPORTS / f"{ident}.json", json.dumps(run, ensure_ascii=False, indent=1))
    _ecrire(RAPPORTS / f"{ident}.md", rapport_md(run, prec))
    journal({"outil": "si-eval", "client": CLIENT, "args": {"id": ident, "configuration": json.dumps(conf)},
             "agregats": run["agregats"]})
    ag = run["agregats"]
    print(f"Synthèse : sources {_f(ag['rappel_sources'], 'rappel')} ; mots-clés {_f(ag['mots_cles'], 'mots_cles')} ; citations "
          f"{_f(ag['citations_valides'], 'citations_valides')} ; latence médiane {_f(ag['latence_mediane_s'])} s ; "
          f"{_f(ag['tokens_s_moyen'])} tok/s ; erreurs {ag['erreurs']}")
    if prec:
        print(f"Comparée à {prec['meta']['id']} : rappel {_ecart(prec['agregats'].get('rappel_sources'), ag['rappel_sources'], 1)}"
              f" ; mots-clés {_ecart(prec['agregats'].get('mots_cles'), ag['mots_cles'], 1)}")
    print(f"Rapport : {RAPPORTS / (ident + '.md')}")
    return run


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("--") else ""
    if cmd == "verifier":
        f = _fichier()
        _, qs, erreurs, sha = charger(f)
        print(f"{f} : {len(qs)} questions, empreinte {sha}")
        for e in erreurs:
            print(f"  [KO] {e}")
        return 1 if erreurs else 0
    if cmd == "run":
        lancer(variante(), _arg("--etiquette", ""), comparer="--sans-comparaison" not in sys.argv)
        return 0
    if cmd == "ab":
        a, b = _arg("--a"), _arg("--b")
        if not a or not b:
            sys.exit("Usage : si-eval ab --a <variante> --b <variante> (ex. --a rerank=non --b rerank=oui)")
        eti = _arg("--etiquette", "ab")
        ra = lancer(variante(a), f"{eti}-A", comparer=False)
        rb = lancer(variante(b), f"{eti}-B", comparer=False)
        p = RAPPORTS / f"{rb['meta']['id']}-comparaison.md"
        _ecrire(p, "\n".join(["---", f"titre: Comparaison A/B {rb['meta']['id']}", "type: evaluation", "diffusion: local", "---",
                              f"# Comparaison A/B — {rb['meta']['horodatage']}", "", f"- A : {_conf_txt(ra['meta'])} (`{a}`)",
                              f"- B : {_conf_txt(rb['meta'])} (`{b}`)", ""] + comparaison_md(ra, rb, "A", "B")) + "\n")
        print(f"Comparaison A/B : {p}")
        return 0
    if cmd == "comparer" and len(sys.argv) > 3:
        a, b = (json.loads(pathlib.Path(x).read_text(encoding="utf-8")) for x in sys.argv[2:4])
        p = RAPPORTS / f"comparaison-{a['meta']['id']}-{b['meta']['id']}.md"
        _ecrire(p, "\n".join(["---", "titre: Comparaison d'évaluations", "type: evaluation", "diffusion: local", "---",
                              f"# Comparaison {a['meta']['id']} → {b['meta']['id']}", "", f"- A : {_conf_txt(a['meta'])}",
                              f"- B : {_conf_txt(b['meta'])}", ""] + comparaison_md(a, b, "A", "B")) + "\n")
        print(f"Comparaison : {p}")
        return 0
    if cmd == "liste":
        for f, d in _executions():
            ag = d["agregats"]
            print(f"{d['meta']['id']:<40} {_conf_txt(d['meta'])} | sources {_f(ag.get('rappel_sources'), 'rappel')} "
                  f"mots-clés {_f(ag.get('mots_cles'), 'mots_cles')} citations {_f(ag.get('citations_valides'), 'rappel')} "
                  f"latence {_f(ag.get('latence_mediane_s'))} s")
        return 0
    print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main())
