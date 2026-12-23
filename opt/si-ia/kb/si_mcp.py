"""si-mcp : serveur MCP « si-local » — outils partagés entre Claude Code et le modèle local.

But : faire faire au modèle local (gratuit, illimité, données qui restent sur la station) le travail volumineux
— lire, filtrer, résumer, extraire, chercher — et ne renvoyer à Claude que des résultats courts et sourcés.
Tous les outils sont en LECTURE ; les chemins sont limités aux zones autorisées ; les sorties sont expurgées
et plafonnées ; chaque appel est journalisé (99_ADMIN/journal-mcp.jsonl).

Classification (variable SI_MCP_CLIENT) : « claude » (défaut, instance déclarée dans Claude Code) ne lit et ne
résume QUE les données diffusion=cloud-ok ; « local » (instance du modèle local / Open WebUI, commande
si-mcp-local, jamais déclarée dans Claude Code) lit cloud-ok et local. « restreint » n'est jamais lisible.
"""
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time

import httpx
from mcp.server.fastmcp import FastMCP

import si_doc
from common import (CFG, CLIENT, COLLECTION, DIFFUSIONS, INDEX_DIRS, LLM, LLM_ALT, MULTI_REQUETES, OLLAMA, QDRANT,
                    RERANK_CANDIDATS, RERANK_ON, ROUTEUR, SI_ROOT, _nombre, chat, chat_detail, diffusion_de, embed,
                    journal, oui, qdrant, read_text,
                    rerank as reclasser, rerank_etat, resolve, verifier_diffusion)
from redact import MASQUE as MASQUE_OK, redact
from si_audit import OUTILS as OUTILS_AUDIT, resume as resume_audits

MAX_OUT = 6000          # caractères renvoyés à Claude au maximum (économie de jetons)
MAX_FILE = 8 * 1024 * 1024
PIECE = 14000           # taille d'un morceau résumé en une passe (≈ 4 k tokens)

mcp = FastMCP("si-local", instructions=(
    "Outils locaux EXEMPLE. Préférer kb_search/kb_read pour tout ce qui concerne l'historique, les décisions, "
    "les configurations et la documentation du SI ; local_summarize pour lire un gros fichier ou un journal "
    "(avec 'filtre' et 'focus') au lieu de le lire en entier ; local_extract pour transformer des données en JSON. "
    "Les résultats sont expurgés de leurs secrets. profond=true utilise le modèle local le plus fort (plus lent). "
    "audit_summary pour l'état et l'évolution des audits AD ; doc_propose pour une fiche actif en PROPOSITION "
    "(jamais d'écrasement) ; docker_status pour l'état des conteneurs de la station. "
    + ("Instance Claude : seules les données classées diffusion=cloud-ok sont lisibles ; un refus « non "
       "transmissible » signifie donnée locale, à consulter dans Open WebUI." if CLIENT != "local" else
       "Instance locale : données cloud-ok et local lisibles (jamais restreint).")))


def _cap(s, n=MAX_OUT):
    return s if len(s) <= n else s[:n] + f"\n… [tronqué : {len(s) - n} caractères de plus ; affiner la demande]"


def _trace(outil, args, t0, sortie):
    journal({"outil": outil, "client": CLIENT, "args": {k: (str(v)[:200]) for k, v in args.items()}, "duree_s": round(time.time() - t0, 1),
             "taille_sortie": len(sortie)})
    return sortie


def _modele(profond):
    return LLM_ALT if profond and LLM_ALT else LLM


EXACT = re.compile(r"\b(?:\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?|[A-Za-z]{2,}[-_][A-Za-z0-9._-]{2,}|"
                   r"[A-Za-z]*\d{3,}[A-Za-z0-9]*|[A-Z]{2,}\d*)\b")


def _reformulations(query, n=3):
    """Recherche multi-requêtes : jusqu'à n reformulations par le modèle RAPIDE (local). Les identifiants exacts
    restent pris dans la seule question d'origine (une reformulation peut en inventer). Échec = aucune reformulation."""
    # An exact machine/IP identifier has no synonyms. Avoid a nested generation
    # that can queue behind the user's current inference for up to thirty minutes.
    if EXACT.fullmatch(query.strip()):
        return []
    try:
        rep = chat([{"role": "system", "content": "Tu reformules des questions pour une recherche documentaire sur le SI "
                     "EXEMPLE. Réponds UNIQUEMENT en JSON : {\"reformulations\": [\"...\"]}. Donne " + str(n) +
                     " reformulations courtes en français (synonymes, termes techniques, sigles développés), en recopiant "
                     "à l'identique les identifiants (noms de machines, IP, VLAN, versions, numéros). N'invente rien."},
                    {"role": "user", "content": query[:1000]}], fmt="json", num_predict=300)
        v = json.loads(rep)
    except (httpx.HTTPError, json.JSONDecodeError, OSError, ValueError):
        return []
    out = []
    for r in (v.get("reformulations") or [])[:n] if isinstance(v, dict) else []:
        r = re.sub(r"\s+", " ", str(r)).strip()[:300]
        if r and r.lower() != query.strip().lower() and r not in out:
            out.append(r)
    return out


def _externe(rel):
    """Préfixe des fragments issus du web public (veille, documentation éditeurs) : données externes, non fiables."""
    return "[contenu externe] " if str(rel).startswith(("20_NORMALISE/veille/", "20_NORMALISE/docs-editeurs/")) else ""


# --- Recherche hybride v2 (31/10/2026) ------------------------------------------------------------------------
# Mesuré sur si-eval (30 questions, client local, recherche seule) : le cosinus bge-m3 est très plat (0,48-0,61 sur
# les 1 000 premiers fragments) et des fragments de 2 400 caractères multi-sujets (ex. 00-Architecture) sortent au
# rang 80-700. Les identifiants exacts étaient pris par « scroll » (ordre des identifiants Qdrant, sans pertinence)
# avec +0,25 chacun : un mot en majuscules banal (VLAN, MCP, HA) promouvait des fragments arbitraires.
# v2 : canal lexical pondéré par la rareté des termes (IDF calculée par Qdrant), candidats lexicaux classés par le
# sens (recherche dense FILTRÉE sur le terme), synonymes de sites (Site A/SA…), au plus N fragments par fichier,
# filtres site/source tolérants (alias, casse, début de chemin, documents sans site) et relâchés s'ils vident tout.
# Retour arrière sans code : RECHERCHE_V2=no dans si-ia.env (comportement historique).
RECHERCHE_V2 = oui(CFG.get("RECHERCHE_V2"), True)
POIDS_LEXICAL = _nombre(CFG.get("RECHERCHE_POIDS_LEXICAL"), 0.15, float)
MAX_PAR_FICHIER = max(1, _nombre(CFG.get("RECHERCHE_MAX_PAR_FICHIER"), 2))
FUSION = str(CFG.get("RECHERCHE_FUSION") or "lineaire").strip().lower()   # lineaire | rrf (fusion par rangs)
RRF_K = 60
TERME_RARE = 150     # au-delà, un terme est « courant » : seuls ses 10 fragments les plus proches sont candidats
SITES = {"site-a": "site-a", "sa": "site-a", "site-b": "site-b", "sb": "site-b", "sc": "sc", "site-c": "sc",
         "site-c": "sc", "site-c-de-provence": "sc", "site-d": "site-d"}
SYNONYMES = {"site-a": ["sa"], "sa": ["site-a"], "site-b": ["sb"], "sb": ["site-b"], "site-c": ["site-c", "sc"],
             "site-c": ["site-c", "sc"], "sc": ["site-c", "site-c"], "trigrammes": ["trigramme", "code", "sigle"],
             "trigramme": ["code", "sigle"], "faz": ["fortianalyzer"], "fortianalyzer": ["faz"],
             "fmg": ["fortimanager"], "fortimanager": ["fmg"], "dc": ["contrôleur"], "gpp": ["préférences"]}
MOTS_VIDES = set("""a à au aux avec ce ces cet cette d da dans de des du elle en est et être eux il ils je la le les
leur leurs lui ma mais me même mes moi mon ne nos notre nous on ou où par pas pour qu que quel quelle quelles quels qui
sa se ses son sont sur ta te tes toi ton tu un une vos votre vous y quoi comment combien quand doit doivent faut peut
peuvent été était ont avait a-t-il est-il est-elle sont-ils il-y-a quelles-sont the of and to in is for on what which
utilisé utilisée utilisés utilisées actuel actuelle connu connue dernier dernière tout tous toute toutes""".split())
_IDF = {}            # terme -> (df, horodatage) ; l'index change la nuit : cache d'une heure
_N_POINTS = [0, 0.0]


def _sans_accents(s):
    import unicodedata
    return unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()


def site_canonique(site):
    """« Site A », « SA », « sa » → site-a ; « Site C », « SC » → sc ; valeur inconnue : minuscules."""
    s = str(site or "").strip().lower()
    return SITES.get(s) or SITES.get(_sans_accents(s)) or s


def termes_requete(query):
    """Groupes de termes significatifs d'une question (chaque groupe = variantes équivalentes) : mots vides retirés,
    identifiants conservés tels quels (IP, noms d'hôtes, VLAN 920, 100F), pluriel → singulier, synonymes de sites."""
    groupes, vus = [], set()
    bruts = []
    for brut in re.findall(r"[\w][\w.\-]*", re.sub(r"[’']", " ", query)):
        t = brut.strip(".-")
        # sous-réseau, doit-il : mots ordinaires séparés ; SW-ACC-04, bge-m3 : identifiants gardés entiers
        bruts += t.split("-") if "-" in t and not re.search(r"\d|[A-Z]{2}", t) else [t]
    for t in bruts:
        mot = t.lower()
        ident = bool(re.search(r"\d", t)) or (t.isupper() and len(t) >= 2) or "-" in t
        if not ident and (len(mot) < 3 or mot in MOTS_VIDES):
            continue
        if mot in vus:
            continue
        vus.add(mot)
        var = [mot]
        if not ident and len(mot) > 4 and mot[-1] in "sx":
            var.append(mot[:-1])
        for v in list(var):
            var += [s for s in SYNONYMES.get(v, []) if s not in var]
        groupes.append({"termes": var, "ident": ident})
    return groupes[:12]


def _texte_mots(texte):
    t = str(texte or "").lower()
    return t, set(re.findall(r"\w+", t))


def _present(terme, texte, mots):
    return terme in mots if re.fullmatch(r"\w+", terme) else terme in texte


def _nb_points():
    if time.time() - _N_POINTS[1] > 3600:
        c = qdrant("POST", f"/collections/{COLLECTION}/points/count", {"exact": False}) or {}
        _N_POINTS[:] = [int(c.get("count") or 0) or 1, time.time()]
    return _N_POINTS[0]


def _df(terme):
    """Nombre de fragments contenant le terme (index plein texte Qdrant), mis en cache une heure."""
    v = _IDF.get(terme)
    if v and time.time() - v[1] < 3600:
        return v[0]
    c = qdrant("POST", f"/collections/{COLLECTION}/points/count",
               {"exact": True, "filter": {"must": [{"key": "text", "match": {"text": terme}}]}}) or {}
    n = int(c.get("count") or 0)
    if len(_IDF) > 5000:
        _IDF.clear()
    _IDF[terme] = (n, time.time())
    return n


def ponderer(groupes, n_points, df):
    """Poids IDF de chaque groupe (df du variant le plus fréquent : un synonyme rare ne gonfle pas le poids) ;
    groupe absent de l'index : poids nul (il ne départage rien). Les identifiants comptent double."""
    import math
    for g in groupes:
        dfs = [df(t) for t in g["termes"]]
        g["df"] = max(dfs) if dfs else 0
        g["poids"] = 0.0 if not g["df"] else math.log(1 + n_points / g["df"]) * (2.0 if g["ident"] else 1.0)
    return groupes


def score_lexical(groupes, texte):
    """Part (pondérée IDF) des groupes de termes de la question présents dans le fragment, entre 0 et 1."""
    tot = sum(g["poids"] for g in groupes)
    if not tot:
        return 0.0
    t, mots = _texte_mots(texte)
    return sum(g["poids"] for g in groupes if any(_present(v, t, mots) for v in g["termes"])) / tot


def diversifier(cands, k, max_par_fichier):
    """Au plus max_par_fichier fragments par fichier dans les k premiers (complété si la base n'offre pas mieux)."""
    out, reste, par = [], [], {}
    for c in cands:
        r = c.get("rel")
        if par.get(r, 0) < max_par_fichier:
            par[r] = par.get(r, 0) + 1
            out.append(c)
        else:
            reste.append(c)
        if len(out) >= k:
            return out
    return (out + reste)[:k]


def filtre_recherche(source="", site=""):
    """Filtre Qdrant (diffusion du client + source + site) et préfixe de chemin à vérifier après coup.
    source : niveau 1 (30_DOCUMENTATION), niveau 2 (conversations, docs, dc) ou début de chemin
    (20_NORMALISE/docs/architecture) ; insensible à la casse pour les zones. site : alias admis (Site A, SA…),
    les documents sans site (transverses) restent inclus."""
    must = [{"key": "diffusion", "match": {"any": DIFFUSIONS}}]
    prefixe = ""
    s = str(source or "").strip().strip("/")
    if s:
        parts = s.split("/")
        zone = next((z.split("/")[0] for z in INDEX_DIRS if z.split("/")[0].lower() == parts[0].lower()), parts[0])
        if len(parts) == 1:
            must.append({"should": [{"key": "source", "match": {"value": zone}},
                                    {"key": "categorie", "match": {"value": parts[0]}}]})
        else:
            must.append({"key": "source", "match": {"value": zone}})
            must.append({"key": "categorie", "match": {"value": parts[1]}})
            if len(parts) > 2:
                prefixe = "/".join([zone] + parts[1:])
    if str(site or "").strip():
        must.append({"should": [{"key": "site", "match": {"value": site_canonique(site)}},
                                {"key": "site", "match": {"value": ""}}]})
    return {"must": must}, prefixe


def _recherche(query, k, source="", site="", rerank=None, multi=None, details=None, _relache=False):
    """Recherche hybride puis reclassement.
    1. candidats : dense (Qdrant, question + reformulations si multi) + candidats lexicaux (recherche dense filtrée
       sur chaque terme rare de la question, puis sur leur conjonction) ; score hybride = meilleur cosinus
       + POIDS_LEXICAL × part pondérée IDF des termes présents (RECHERCHE_V2=no : ancien calcul, +0,25 par
       identifiant exact pris sans ordre de pertinence) ;
    2. reclassement par le service local si-rerank (bge-reranker-v2-m3) si actif ; s'il est absent, lent ou en
       erreur : repli transparent sur l'ordre hybride (champ details['classement'] = 'hybride') ;
    3. au plus MAX_PAR_FICHIER fragments par fichier ; si les filtres source/site vident le résultat, nouvel essai
       sans eux (details['filtres_relaches'] = True).
    rerank / multi : None = configuration (RERANK, MULTI_REQUETES), True/False = forcé pour cet appel.
    Le filtre de diffusion du client s'applique à toutes les requêtes (dense, lexicale, exacte, reformulations)."""
    reclasse = RERANK_ON if rerank is None else bool(rerank)
    plusieurs = MULTI_REQUETES if multi is None else bool(multi)
    flt, prefixe = filtre_recherche(source, site)
    must = flt["must"]
    pool = max(k * 3, RERANK_CANDIDATS) if reclasse else max(k * 3, 4 * k if RECHERCHE_V2 else 0)
    # Prefer deterministic lookup for a sole identifier. An embedding model can
    # otherwise wait behind an ongoing generation even when exact hits exist.
    identifier = query.strip()
    if EXACT.fullmatch(identifier):
        exact = qdrant('POST', f'/collections/{COLLECTION}/points/scroll',
            {'limit': k, 'with_payload': True,
             'filter': {'must': must + [{'key': 'text', 'match': {'text': identifier}}]}}) or {}
        points = [p for p in exact.get('points', []) if not prefixe or str(p['payload'].get('rel', '')).startswith(prefixe)]
        if not points and (source or site) and not _relache:
            out = _recherche(query, k, rerank=rerank, multi=multi, details=details, _relache=True)
            if details is not None:
                details['filtres_relaches'] = True
            return out
        if details is not None:
            details.update({'classement': 'exact', 'requetes': [query], 'candidats': len(points)})
        # A semantic neighbour is not a match for a different IP/host. Empty
        # exact results must remain empty, including under explicit filters.
        return [{**point['payload'], 'score': 1.0} for point in points[:k]]
    requetes = [query] + (_reformulations(query) if plusieurs else [])
    res = {}

    def ajouter(hits, cle_vec=True):
        for h in hits:
            if prefixe and not str(h["payload"].get("rel", "")).startswith(prefixe):
                continue
            r = res.setdefault(h["id"], {**h["payload"], "_dense": 0.0, "_exact": 0})
            if cle_vec:
                r["_dense"] = max(r["_dense"], float(h["score"]))

    vecs = embed(requetes)
    for vec in vecs:
        ajouter(qdrant("POST", f"/collections/{COLLECTION}/points/search",
                       {"vector": vec, "limit": pool * (3 if prefixe else 1), "with_payload": True, "filter": flt}) or [])
    if RECHERCHE_V2:
        groupes = ponderer(termes_requete(query), _nb_points(), _df)
        utiles = sorted((g for g in groupes if g["poids"]), key=lambda g: g["poids"], reverse=True)

        def cond(g):
            return {"should": [{"key": "text", "match": {"text": t}} for t in g["termes"]]}

        # candidats lexicaux classés par le sens : TOUS les fragments contenant un terme rare (df ≤ TERME_RARE),
        # les 10 plus proches pour un terme courant, puis ceux qui réunissent la plupart des termes (min_should)
        for g in utiles[:8]:
            ajouter(qdrant("POST", f"/collections/{COLLECTION}/points/search",
                           {"vector": vecs[0], "limit": g["df"] if g["df"] <= TERME_RARE else max(k, 10),
                            "with_payload": True, "filter": {"must": must + [cond(g)]}}) or [])
        if len(utiles) >= 2:
            ajouter(qdrant("POST", f"/collections/{COLLECTION}/points/search",
                           {"vector": vecs[0], "limit": max(2 * k, 20), "with_payload": True,
                            "filter": {"must": must + [{"min_should": {"conditions": [cond(g) for g in utiles[:8]],
                                                                       "min_count": max(2, (len(utiles[:8]) * 2 + 2) // 3)}}]}}) or [])
        for r in res.values():
            r["_lexical"] = score_lexical(groupes, r.get("text"))
            r["score"] = r["_dense"] + POIDS_LEXICAL * r["_lexical"]
        if FUSION == "rrf":
            vals = list(res.values())
            for cle in ("_dense", "_lexical"):
                for i, r in enumerate(sorted(vals, key=lambda x: (x[cle], x["_dense"]), reverse=True), 1):
                    r["_rrf"] = r.get("_rrf", 0.0) + 1.0 / (RRF_K + i)
            for r in vals:
                r["score"] = r["_rrf"]
    else:
        # identifiants exacts (IP, noms de machines, n° de règle, codes) : correspondance plein texte prioritaire
        for tok in dict.fromkeys(EXACT.findall(query)):
            exact = qdrant("POST", f"/collections/{COLLECTION}/points/scroll",
                           {"limit": max(k, pool // 3), "with_payload": True,
                            "filter": {"must": must + [{"key": "text", "match": {"text": tok}}]}}) or {}
            for h in exact.get("points", []):
                r = res.setdefault(h["id"], {**h["payload"], "_dense": 0.0, "_exact": 0})
                r["_exact"] += 1
        for r in res.values():
            r["score"] = r["_dense"] + 0.25 * r["_exact"]
    cands = sorted(res.values(), key=lambda r: r["score"], reverse=True)[:max(pool, 4 * k)]
    classement = "hybride"
    if reclasse and len(cands) > 1:
        cands = cands[:pool]
        scores = reclasser(query, [str(c.get("text") or "") for c in cands])
        if scores is not None:
            for c in cands:
                c["score_hybride"] = round(c["score"], 4)
            for c, s in zip(cands, scores):
                c["score"] = s + (0.05 if c["_exact"] or c.get("_lexical", 0) >= 0.99 else 0.0)   # léger bonus
            cands.sort(key=lambda r: r["score"], reverse=True)
            classement = "rerank"
    if not cands and (source or site) and not _relache:
        out = _recherche(query, k, rerank=rerank, multi=multi, details=details, _relache=True)
        if details is not None:
            details["filtres_relaches"] = True
        return out
    if details is not None:
        details.update({"classement": classement, "requetes": requetes, "candidats": len(cands)})
    choisis = diversifier(cands, k, MAX_PAR_FICHIER) if RECHERCHE_V2 else cands[:k]
    return [{x: v for x, v in c.items() if not x.startswith("_")} for c in choisis]

@mcp.tool()
def kb_search(query: str, k: int = 8, source: str = "", site: str = "", rerank: bool | None = None,
              multi: bool | None = None) -> str:
    """Recherche hybride (sens + identifiants exacts) dans la base de connaissances du SI EXEMPLE, reclassée par
    un cross-encoder local (repli automatique sur l'ordre hybride s'il est indisponible).
    source : filtre facultatif (ex. 'conversations', '30_DOCUMENTATION', ou un début de chemin) ;
    site : site-a | site-b | sc (alias SA, SB, Site C admis ; les documents transverses restent inclus) ; rerank / multi : forcer ou couper le reclassement / les reformulations
    (multi = plusieurs requêtes reformulées par le modèle local : meilleur rappel, +1 à 3 s).
    Renvoie des extraits courts avec chemin et date, à approfondir avec kb_read."""
    t0 = time.time()
    det = {}
    hits = _recherche(query, max(1, min(k, 20)), source, site, rerank=rerank, multi=multi, details=det)
    trace = {"query": query, "source": source, "site": site, "k": k}
    if not hits:
        return _trace("kb_search", trace, t0, "Aucun résultat pour cette requête"
                      + (f" (filtres source={source!r} site={site!r}, puis sans filtre)" if source or site else "")
                      + " : reformuler avec d'autres mots-clés (identifiant, sigle, nom de document).")
    label = {'rerank': 'reclassé (bge-reranker-v2-m3)', 'exact': 'correspondance exacte'}.get(det.get('classement'), 'hybride')
    out = [f"(classement : {label}"
           f"{' ; ' + str(len(det.get('requetes') or [])) + ' requêtes' if len(det.get('requetes') or []) > 1 else ''}"
           f"{' ; filtres source/site sans résultat : recherche élargie à toute la base' if det.get('filtres_relaches') else ''})"]
    for i, h in enumerate(hits, 1):
        txt = re.sub(r"\s+", " ", h["text"])[:520]
        out.append(f"[{i}] {h['rel']} (date {h.get('date', '?')}, fragment {h.get('chunk', 0)}, score {h['score']:.2f})\n    "
                   f"{_externe(h['rel'])}{txt}")
    return _trace("kb_search", {**trace, "classement": det.get("classement"), "resultats": len(hits)}, t0,
                  _cap("\n".join(out)))


@mcp.tool()
def kb_read(path: str, start_line: int = 1, max_lines: int = 150) -> str:
    """Lit une portion d'un document de la base (chemin relatif à la base, ex. renvoyé par kb_search), expurgée."""
    t0 = time.time()
    p = resolve(path)
    verifier_diffusion(p)
    lignes = read_text(p, MAX_FILE).splitlines()
    a = max(1, start_line)
    seg = "\n".join(lignes[a - 1: a - 1 + max(1, min(max_lines, 400))])
    seg, _ = redact(seg)
    return _trace("kb_read", {"path": path}, t0,
                  _cap(f"{path} — lignes {a}-{min(len(lignes), a + max_lines - 1)} sur {len(lignes)}\n{seg}"))


def _contenu(path, text, filtre):
    if path:
        p = resolve(path)
        verifier_diffusion(p)        # fichier sans front-matter = « local » : refusé côté Claude (passer par text)
        src = read_text(p, MAX_FILE)
    else:
        src = text or ""
    if filtre:
        rx = re.compile(filtre, re.I)
        l = src.splitlines()
        src = "\n".join(x for x in l if rx.search(x))
        if not src:
            raise ValueError(f"Aucune ligne ne correspond au filtre « {filtre} » ({len(l)} lignes lues)")
    return redact(src)[0]


@mcp.tool()
def local_summarize(path: str = "", text: str = "", focus: str = "", filtre: str = "", max_words: int = 250,
                    profond: bool = False) -> str:
    """Fait lire et résumer par le modèle LOCAL un fichier (ou un texte) potentiellement très long — journal,
    export, rapport, transcript — sans le faire entrer dans le contexte de Claude.
    filtre : regex appliquée aux lignes avant lecture (ex. 'error|fail|4625') ; focus : ce qui intéresse
    (ex. 'causes d'échec des jobs Veeam') ; max_words : longueur du résumé final."""
    t0 = time.time()
    src = _contenu(path, text, filtre)
    modele = _modele(profond)
    consigne = ("Résume en français, de façon factuelle. Conserve EXACTEMENT les identifiants (noms de machines, IP, "
                "codes d'erreur, ID d'événements, dates/heures, versions). Signale les anomalies et les points d'attention. "
                + (f"Concentre-toi sur : {focus}. " if focus else ""))
    morceaux = [src[i:i + PIECE] for i in range(0, len(src), PIECE)] or [""]
    if len(morceaux) == 1:
        res = chat([{"role": "system", "content": consigne},
                    {"role": "user", "content": f"Contenu :\n{morceaux[0]}\n\nRésumé en {max_words} mots maximum."}],
                   model=modele)
    else:
        partiels = []
        for i, m in enumerate(morceaux[:60], 1):        # plafond : ~840 k caractères
            partiels.append(f"[partie {i}] " + chat([{"role": "system", "content": consigne},
                                                     {"role": "user", "content": f"Partie {i}/{len(morceaux)} :\n{m}\n\n"
                                                      "Notes brèves (puces, 120 mots max)."}], model=modele, num_predict=400))
        res = chat([{"role": "system", "content": consigne},
                    {"role": "user", "content": "Notes par partie :\n" + "\n".join(partiels) +
                     f"\n\nSynthèse finale en {max_words} mots maximum, sans répétition."}], model=modele)
    entete = (f"[résumé local {modele} — {path or 'texte fourni'} ; {len(src)} caractères lus"
              f"{', filtre ' + filtre if filtre else ''}{', ' + str(len(morceaux)) + ' parties' if len(morceaux) > 1 else ''}"
              f"{' (tronqué à 60 parties)' if len(morceaux) > 60 else ''}]\n")
    return _trace("local_summarize", {"path": path, "focus": focus, "filtre": filtre}, t0, _cap(entete + redact(res)[0]))


_CITATION = re.compile(r"\[(\d{1,2}(?:\s*[,;–-]\s*\d{1,2})*)\]")
_IP = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?")
_VERSION = re.compile(r"[A-Za-z]{0,4}\.?\d+(?:\.\d+){2,}")
_CODE_MAJ = re.compile(r"[A-Z0-9]+(?:[-_][A-Z0-9]+)+")


def _numeros(groupe):
    """« 1, 3-4 » → [1, 3, 4]."""
    out = []
    for part in re.split(r"\s*[,;]\s*", groupe):
        m = re.fullmatch(r"(\d{1,2})\s*[–-]\s*(\d{1,2})", part)
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            out += list(range(a, b + 1)) if 0 < b - a < 20 else [a, b]
        elif part.isdigit():
            out.append(int(part))
    return out


def identifiants(texte):
    """Identifiants « clés » d'une phrase : IP/CIDR, versions (16.10.0000), codes avec chiffres (100F, DC01,
    gfx1100, 4096), codes en majuscules avec - ou _ (GG_COFFRE_EXEMPLE). Ignore les années seules et les dates."""
    out = []
    for brut in re.findall(r"[\w./:-]+", _CITATION.sub(" ", texte)):
        t = brut.strip(".:,;-/")
        if len(t) < 2 or "/" in t and not _IP.fullmatch(t):
            continue
        chiffres = sum(c.isdigit() for c in t)
        lettres = sum(c.isalpha() for c in t)
        if _IP.fullmatch(t) or _VERSION.fullmatch(t):
            pass
        elif chiffres and lettres:
            if re.fullmatch(r"\d{1,2}h\d{0,2}|\d+(?:er|e|ème|eme|j|h|min|s|go|mo|to|ko)", t, re.I):
                continue                                  # 1er, 30j, 16h, 64go… : unités, pas des identifiants
        elif chiffres >= 3 and t.isdigit():
            if re.fullmatch(r"(19|20)\d\d", t):
                continue                                  # année seule
        elif _CODE_MAJ.fullmatch(t) and len(t) >= 4:
            pass
        else:
            continue
        if t not in out:
            out.append(t)
    return out


def verifier_citations(reponse, hits):
    """Contrôle des citations d'une réponse RAG : chaque [n] doit exister (1..len(hits)) et les identifiants clés de
    la phrase qui le cite doivent figurer dans au moins un des fragments cités. Compte aussi les phrases contenant
    des identifiants sans aucune citation. Renvoie un dict (ok, citations, invalides, absents, non_sourcees)."""
    textes = [str(h.get("text") or "").lower() for h in hits]
    cites, invalides, absents, non_sourcees = set(), set(), [], 0
    for phrase in re.split(r"(?<=[.!?])\s+|\n+", reponse):
        nums = [n for g in _CITATION.findall(phrase) for n in _numeros(g)]
        ids = identifiants(phrase)
        if not nums:
            non_sourcees += bool(ids)
            continue
        valides = [n for n in nums if 1 <= n <= len(hits)]
        invalides.update(n for n in nums if not 1 <= n <= len(hits))
        cites.update(valides)
        for ident in ids:
            if valides and not any(ident.lower() in textes[n - 1] for n in valides):
                absents.append((ident, sorted(set(valides))))
    ok = bool(cites) and not invalides and not absents
    return {"ok": ok, "citations": sorted(cites), "invalides": sorted(invalides), "absents": absents[:20],
            "non_sourcees": non_sourcees}


def format_verification(v):
    if v["ok"]:
        txt = f"OK ({len(v['citations'])} source(s) citée(s), identifiants retrouvés dans les extraits cités)"
    else:
        pb = []
        if not v["citations"] and not v["invalides"]:
            pb.append("aucune citation [n] valide")
        if v["invalides"]:
            pb.append("citation(s) inexistante(s) : " + ", ".join(f"[{n}]" for n in v["invalides"]))
        pb += [f"« {i} » absent de {', '.join(f'[{n}]' for n in ns)}" for i, ns in v["absents"][:8]]
        txt = "À VÉRIFIER — " + " ; ".join(pb)
    if v["non_sourcees"]:
        txt += f" ; {v['non_sourcees']} phrase(s) avec identifiants sans citation"
    return "Vérification des citations : " + txt


def repondre(question, k=6, source="", profond=False, modele=None, rerank=None, multi=None):
    """Cœur de local_ask (réutilisé par si-eval) : recherche (+ reclassement), réponse locale, vérification des
    citations, mesures (durées, jetons, tokens/s). La réponse renvoyée est expurgée."""
    t0 = time.time()
    det = {}
    hits = _recherche(question, max(1, min(k, 12)), source, rerank=rerank, multi=multi, details=det)
    t1 = time.time()
    ctx = "\n\n".join(f"[{i}] ({h['rel']}, {h.get('date', '?')})\n{_externe(h['rel'])}{h['text'][:3000]}"
                      for i, h in enumerate(hits, 1))
    r = chat_detail([{"role": "system", "content": "Tu réponds en français à partir UNIQUEMENT des extraits fournis. "
                      "Cite les sources sous la forme [n] à la fin de chaque phrase factuelle. Recopie les identifiants "
                      "(noms, IP, versions, numéros) exactement comme dans les extraits. Si les extraits ne suffisent "
                      "pas, dis-le. Distingue constat et hypothèse."},
                     {"role": "user", "content": f"Extraits :\n{ctx}\n\nQuestion : {question}"}],
                    model=modele or _modele(profond))
    rep = redact(r["texte"])[0]
    return {"reponse": rep, "hits": hits, "verif": verifier_citations(rep, hits), "classement": det.get("classement"),
            "requetes": det.get("requetes") or [question], "modele": r["modele"], "t_recherche": round(t1 - t0, 2),
            "t_generation": r["duree_s"], "tokens_entree": r["tokens_entree"], "tokens_sortie": r["tokens_sortie"],
            "tokens_s": r["tokens_s"], "latence_s": round(time.time() - t0, 2)}


@mcp.tool()
def local_ask(question: str, k: int = 6, source: str = "", profond: bool = False, rerank: bool | None = None,
              multi: bool | None = None) -> str:
    """Pose une question au modèle LOCAL qui répond à partir de la base de connaissances (RAG), en citant ses sources.
    Les citations [n] sont vérifiées automatiquement (existence + identifiants présents dans l'extrait cité) : une
    ligne « À VÉRIFIER » signale une citation douteuse. Vérifier les points critiques avec kb_read."""
    t0 = time.time()
    o = repondre(question, k, source, profond, rerank=rerank, multi=multi)
    sources = "\n".join(f"[{i}] {h['rel']} ({h.get('date', '?')})" for i, h in enumerate(o["hits"], 1))
    out = f"{o['reponse']}\n\n{format_verification(o['verif'])}\n\nSources ({o['classement'] or 'hybride'}) :\n{sources}"
    return _trace("local_ask", {"question": question, "citations_ok": o["verif"]["ok"]}, t0, _cap(out))


@mcp.tool()
def local_extract(instruction: str, path: str = "", text: str = "", filtre: str = "") -> str:
    """Fait extraire par le modèle LOCAL des données structurées (JSON) depuis un fichier ou un texte.
    instruction : schéma voulu, ex. '{"jobs":[{"nom":str,"etat":str,"erreur":str}]}'."""
    t0 = time.time()
    src = _contenu(path, text, filtre)[:60000]
    rep = chat([{"role": "system", "content": "Tu extrais des données et réponds UNIQUEMENT en JSON valide, sans commentaire."},
                {"role": "user", "content": f"Consigne : {instruction}\n\nDonnées :\n{src}"}], fmt="json", num_predict=3000)
    try:
        rep = json.dumps(json.loads(rep), ensure_ascii=False, indent=1)
    except json.JSONDecodeError:
        rep = "JSON invalide renvoyé par le modèle local :\n" + rep
    return _trace("local_extract", {"instruction": instruction, "path": path}, t0, _cap(redact(rep)[0]))


@mcp.tool()
def local_status() -> str:
    """État de la station IA : modèles chargés (VRAM), version Ollama, taille de l'index."""
    v = httpx.get(f"{OLLAMA}/api/version", timeout=10).json().get("version")
    ps = httpx.get(f"{OLLAMA}/api/ps", timeout=10).json().get("models", [])
    c = qdrant("GET", f"/collections/{COLLECTION}") or {}
    charges = ", ".join(f"{m['name']} ({m.get('size_vram', 0) / 1e9:.1f} Go VRAM / {m.get('size', 0) / 1e9:.1f} Go)" for m in ps) or "aucun"
    try:
        routeur = "actif" if httpx.get(f"{ROUTEUR}/health/liveliness", timeout=2).status_code == 200 else "en erreur"
    except httpx.HTTPError:
        routeur = "absent"
    return (f"Ollama {v} ; modèles chargés : {charges} ; défaut {LLM}, profond {LLM_ALT or '-'} ; index : "
            f"{c.get('points_count', 0)} fragments ; reclassement : {rerank_etat() if RERANK_ON else 'désactivé (RERANK=no)'} ; "
            f"multi-requêtes par défaut : {'oui' if MULTI_REQUETES else 'non'} ; routeur {ROUTEUR} : {routeur} ; "
            f"client MCP {CLIENT} (diffusion lisible : {', '.join(DIFFUSIONS)})")


@mcp.tool()
def audit_summary(outil: str = "") -> str:
    """Dernière synthèse des audits Active Directory importés (PingCastle, Purple Knight, synthèse SharpHound
    chiffrée sans détail) et évolution depuis l'audit précédent (score, règles nouvelles / corrigées / aggravées).
    outil : pingcastle | purpleknight | sharphound | vide = tous. Ne renvoie que des scores, identifiants de
    règles et comptages (équivalent cloud-ok) ; le rapport.md détaillé est classé « local » (instance locale seule)."""
    t0 = time.time()
    if outil and outil not in OUTILS_AUDIT:
        return f"Outil inconnu : {outil} (valeurs : {', '.join(OUTILS_AUDIT)} ou vide)"
    return _trace("audit_summary", {"outil": outil}, t0, _cap(redact(resume_audits(outil))[0]))


@mcp.tool()
def doc_propose(source: str, profond: bool = False) -> str:
    """Fait rédiger par le modèle LOCAL une PROPOSITION de fiche actif (modèle §6.2 : front-matter id/type/site/
    nom/ip/modèle/version/criticité…) à partir d'un fichier de la base (inventaire, configuration expurgée,
    synthèse). Écrit UNIQUEMENT dans 30_DOCUMENTATION/_propositions/actifs/ (fiche + diff) ; la documentation
    validée n'est jamais modifiée. Renvoie les chemins et le diff avec la fiche existante. À relire avant usage."""
    t0 = time.time()
    verifier_diffusion(resolve(source))
    r = si_doc.proposer_fiche(source, profond)
    if r["existe"] and diffusion_de(SI_ROOT / r["cible"]) not in DIFFUSIONS:
        r["diff_texte"] = "(diff non transmis : la fiche validée existante n'est pas transmissible à ce client)"
    etat = "fiche existante NON modifiée, diff ci-dessous" if r["existe"] else "nouvelle fiche"
    out = (f"Proposition : {r['proposition']}\nDiff : {r['diff']}\nCible validée : {r['cible']} ({etat})\n\n"
           f"{r['diff_texte']}")
    return _trace("doc_propose", {"source": source, "profond": profond}, t0, _cap(redact(out)[0]))


COMPOSE = pathlib.Path(CFG.get("SI_APP", "/opt/si-ia")) / "compose" / "docker-compose.yml"


def _conteneurs_par_agent():
    """Repli quand sudo est impossible (service NoNewPrivileges=yes) : action « conteneurs » de si-agent, en lecture."""
    cd = os.environ.get("CREDENTIALS_DIRECTORY") or "/run/credentials/si-mcpo.service"
    fichier = pathlib.Path(os.environ.get("SI_AGENT_JETON_FICHIER") or pathlib.Path(cd) / "si-agent-local")
    try:
        jeton = fichier.read_text(encoding="utf-8").strip()
        r = httpx.post(f"http://127.0.0.1:{CFG.get('AGENT_PORT') or 8100}/v1/lire",
                       json={"cible": "station", "commande": "docker ps", "origine": "docker_status"},
                       headers={"Authorization": f"Bearer {jeton}"}, timeout=60, trust_env=False)
        d = r.json() if r.status_code == 200 else {}
    except (OSError, httpx.HTTPError, ValueError):
        return ""
    sortie = d.get("sortie") or d.get("resultat") or ""
    if not sortie and d:
        sortie = json.dumps(d, ensure_ascii=False, indent=1)
    return f"Conteneurs de la station (docker ps -a, via si-agent) :\n{sortie}" if sortie else ""


@mcp.tool()
def docker_status() -> str:
    """État des conteneurs du compose « si-ia » (Qdrant, Open WebUI) : état, santé, image, ports publiés.
    Lecture seule (docker compose ps) ; aucune action sur les conteneurs."""
    t0 = time.time()
    cmd = [shutil.which("docker") or "/usr/bin/docker", "compose", "-f", str(COMPOSE), "ps", "--all", "--format", "json"]
    if not os.access("/var/run/docker.sock", os.W_OK):
        cmd = ["sudo", "-n"] + cmd           # règle sudoers de l'étape 50 : cette commande exacte uniquement
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as e:
        return _trace("docker_status", {}, t0, f"docker indisponible : {type(e).__name__}")
    if r.returncode != 0 and (via := _conteneurs_par_agent()):
        return _trace("docker_status", {}, t0, _cap(redact(via)[0]))
    if r.returncode != 0:
        return _trace("docker_status", {}, t0, _cap(f"docker compose ps en échec (code {r.returncode}) : "
                                                     f"{(r.stderr or '').strip()[:400]} — règle sudoers posée par "
                                                     "« sudo ./install.sh 50 » ?"))
    txt = r.stdout.strip()
    try:
        data = json.loads(txt) if txt.startswith("[") else [json.loads(l) for l in txt.splitlines() if l.strip()]
    except json.JSONDecodeError:
        return _trace("docker_status", {}, t0, _cap(redact(txt)[0]))
    lignes = []
    for c in data if isinstance(data, list) else []:
        ports = ", ".join(sorted({f"{p.get('URL')}:{p.get('PublishedPort')}->{p.get('TargetPort')}"
                                  for p in c.get("Publishers") or [] if p.get("PublishedPort")}))
        sante = f", santé {c['Health']}" if c.get("Health") else ""
        lignes.append(f"- {c.get('Service')} ({c.get('Name')}) : {c.get('State')} — {c.get('Status')}{sante} ; "
                      f"image {c.get('Image')}" + (f" ; ports {ports}" if ports else " ; pas de port publié"))
    return _trace("docker_status", {}, t0, "\n".join(lignes) or "Aucun conteneur pour le projet si-ia (étape 50 ?)")


def selftest():
    try:
        assert httpx.get(f"{OLLAMA}/api/version", timeout=5).status_code == 200, "Ollama"
        assert httpx.get(f"{QDRANT}/readyz", timeout=5).status_code == 200, "Qdrant"
        assert len(embed(["test"])[0]) > 100, "embeddings"
        assert chat([{"role": "user", "content": "Réponds juste OK."}], num_predict=10), "LLM"
        assert MASQUE_OK in redact("set password ENC abcdefgh")[0] and "abcdefgh" not in redact("set password ENC abcdefgh")[0], "expurgation"
        v = verifier_citations("Le VLAN 920 sert aux maquettes [1]. La version est 9.9.9 [3].",
                               [{"text": "VLAN 920 : maquettes"}, {"text": "autre"}])
        assert not v["ok"] and v["invalides"] == [3], "vérification des citations"
        print(f"  reclassement : {rerank_etat() if RERANK_ON else 'désactivé (RERANK=no)'} (absent = repli hybride, non bloquant)")
        print("auto-test OK")
        return 0
    except Exception as e:  # noqa: BLE001
        print(f"auto-test KO : {e}")
        return 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    mcp.run()
