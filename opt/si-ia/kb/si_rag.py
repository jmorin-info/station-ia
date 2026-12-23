"""si_rag : bibliotheque + CLI (si-rag-ingest) du RAG par corpus nommes, sur le Qdrant et bge-m3 EXISTANTS.

09/12/2026 (demande de l’administrateur).  installe dans /opt/si-ia/kb/ par installer-multimodal-rag.sh apres go.

Complement de si_ingest.py (qui alimente la collection « si_kb » : 20_NORMALISE, 30_DOCUMENTATION, 40_CONFIGURATIONS/EXPURGE,
50_OBSERVABILITE, 80_MEMOIRE_OPERATIONNELLE) : ici une collection SEPAREE « si_rag » (si_kb n'est jamais modifiee), organisee en
CORPUS nommes declares dans /etc/si-ia/rag/corpus.json (documents deposes par l’administrateur, ou test A/B d'un autre decoupage).
  - decoupage par titres Markdown avec fil d'Ariane (« Titre › Sous-titre »), ~1800 car., recouvrement 200 ;
  - PDF / DOCX / PPTX / ODT / XLSX convertis en Markdown expurge par si_convert (Docling, cache 60_INDEX/conversions) ;
  - embeddings bge-m3 par Ollama (common.embed) ; stockage Qdrant 127.0.0.1:6333 (pas de sqlite-vec : Qdrant est present).
Garde-fous : racines confinees sous SI_ROOT ; chemins interdits (DENY de common + motifs de secrets) ; liens symboliques non suivis ;
expurgation (redact) de CHAQUE fragment avant vectorisation ; fichier ecarte en entier s'il contient >= SEUIL secrets ;
diffusion lue dans le front-matter (« restreint » : jamais indexe ; defaut du corpus sinon « local ») ;
recherche filtree selon SI_MCP_CLIENT (claude : cloud-ok ; local : cloud-ok + local).

CLI :  si-rag-ingest [--simuler] | --appliquer [--corpus NOM] | --stats | --retirer-corpus NOM --appliquer
       --simuler (defaut) : n'ecrit rien, n'appelle ni Ollama ni Qdrant en ecriture.
"""
import argparse
import datetime as dt
import fcntl
import json
import os
import pathlib
import re
import sqlite3
import sys
import time
import uuid

from common import CFG, DENY, DIFFUSIONS, EMBED, SI_ROOT, embed, qdrant, read_text, sha256_file
from redact import redact

COLLECTION = os.environ.get("SI_RAG_COLLECTION", "si_rag")
CONF = pathlib.Path(os.environ.get("SI_RAG_CONF", "/etc/si-ia/rag/corpus.json"))
ETAT = SI_ROOT / "99_ADMIN" / "rag-ingest.sqlite"
VERROU = SI_ROOT / "99_ADMIN" / "rag-ingest.lock"
TAILLE, RECOUVREMENT, LOT = 1800, 200, 16
SEUIL_SECRETS = int(os.environ.get("SI_RAG_SEUIL_SECRETS", "5"))
NS = uuid.UUID("b3a1f0c2-7d54-4e0a-9c1e-5a2f6d8e1c40")
EXT_TEXTE = {".md", ".txt", ".rst"}
EXT_CONV = {".pdf", ".docx", ".pptx", ".odt", ".xlsx"}
# motifs supplementaires, plus stricts que common.DENY : un nom evocateur suffit a ecarter le fichier
EXTRA_DENY = re.compile(r"(?i)(\.env($|\.)|credential|secret|passw|motdepasse|mot-de-passe|\.kdbx$|id_rsa|id_ed25519|"
                        r"\.pfx$|\.p12$|\.pem$|\.key$|/\.ssh/|/vault|/95_RESTREINT/|/10_BRUT/|/99_ADMIN/|sharphound|\.sqlite3?$|\.db$)")


# ---------------------------------------------------------------- configuration
def charger_corpus(seulement=None):
    """Liste de corpus valides. Une racine hors SI_ROOT ou interdite fait refuser le corpus (leve ValueError)."""
    brut = json.loads(CONF.read_text(encoding="utf-8"))
    out = []
    for c in brut.get("corpus", []):
        if seulement and c["nom"] != seulement:
            continue
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,40}", c["nom"]):
            raise ValueError(f"nom de corpus invalide : {c['nom']}")
        racines = []
        for r in c.get("racines", []):
            p = (SI_ROOT / r).resolve() if not os.path.isabs(r) else pathlib.Path(r).resolve()
            if not p.is_relative_to(SI_ROOT.resolve()) or DENY.search(str(p) + "/") or EXTRA_DENY.search(str(p) + "/"):
                raise ValueError(f"racine refusee pour le corpus {c['nom']} : {r}")
            racines.append(p)
        out.append({"nom": c["nom"], "racines": racines, "actif": bool(c.get("actif", True)),
                    "extensions": set(c.get("extensions", [".md", ".txt"])), "convertir": bool(c.get("convertir", False)),
                    "diffusion_defaut": c.get("diffusion_defaut", "local"), "taille_max": int(c.get("taille_max_mo", 20)) * 1048576})
    return out


# ---------------------------------------------------------------- decoupage
def front_matter(texte):
    if texte.startswith("---\n"):
        fin = texte.find("\n---", 4)
        if fin > 0:
            try:
                import yaml
                fm = yaml.safe_load(texte[4:fin]) or {}
                return (fm if isinstance(fm, dict) else {}), texte[fin + 4:].lstrip("\n")
            except Exception:       # noqa : front-matter illisible -> traite comme du texte
                pass
    return {}, texte


def sections(texte):
    """[(fil_d_ariane, texte)] ; les # dans les blocs de code ne sont pas des titres."""
    pile, buf, out, code = [], [], [], False
    for ligne in texte.split("\n"):
        if ligne.lstrip().startswith("```"):
            code = not code
        m = None if code else re.match(r"(#{1,6})\s+(.+?)\s*#*\s*$", ligne)
        if m:
            if "".join(buf).strip():
                out.append((" › ".join(pile), "\n".join(buf)))
            buf = []
            n = len(m.group(1))
            pile = pile[:n - 1] + [m.group(2).strip()]
        else:
            buf.append(ligne)
    if "".join(buf).strip():
        out.append((" › ".join(pile), "\n".join(buf)))
    return out


def fragments(texte):
    """[(fil_d_ariane, fragment)] d'environ TAILLE caracteres, coupes aux paragraphes, avec recouvrement."""
    res = []
    for ariane, corps in sections(texte):
        cur = ""
        for para in re.split(r"\n\s*\n", corps):
            while len(para) > TAILLE:                      # paragraphe trop long : coupe a la ligne ou a la taille
                cut = para.rfind("\n", 0, TAILLE)
                cut = cut if cut > TAILLE // 2 else TAILLE
                if cur.strip():
                    res.append((ariane, cur.strip()))
                    cur = ""
                res.append((ariane, para[:cut].strip()))
                para = para[max(0, cut - RECOUVREMENT):]
            if len(cur) + len(para) > TAILLE and cur.strip():
                res.append((ariane, cur.strip()))
                cur = cur[-RECOUVREMENT:]
            cur += para + "\n\n"
        if cur.strip():
            res.append((ariane, cur.strip()))
    return [(a, t) for a, t in res if len(t) > 40]


# ---------------------------------------------------------------- Qdrant
def assurer_collection(dim):
    if qdrant("GET", f"/collections/{COLLECTION}") is None:
        qdrant("PUT", f"/collections/{COLLECTION}", {"vectors": {"size": dim, "distance": "Cosine"}})
        qdrant("PUT", f"/collections/{COLLECTION}/index",
               {"field_name": "text", "field_schema": {"type": "text", "tokenizer": "word", "lowercase": True,
                                                       "min_token_len": 2, "max_token_len": 40}})
        for f in ("corpus", "rel", "diffusion"):
            qdrant("PUT", f"/collections/{COLLECTION}/index", {"field_name": f, "field_schema": "keyword"})


def supprimer(corpus, rel=None):
    must = [{"key": "corpus", "match": {"value": corpus}}]
    if rel:
        must.append({"key": "rel", "match": {"value": rel}})
    qdrant("POST", f"/collections/{COLLECTION}/points/delete?wait=true", {"filter": {"must": must}})


# ---------------------------------------------------------------- ingestion
def fichiers_du_corpus(c):
    for racine in c["racines"]:
        if not racine.exists():
            continue
        for dossier, sous, noms in os.walk(racine, followlinks=False):
            sous[:] = sorted(d for d in sous if not (DENY.search(dossier + "/" + d + "/") or EXTRA_DENY.search(dossier + "/" + d + "/")))
            for n in sorted(noms):
                p = pathlib.Path(dossier) / n
                if p.is_symlink() or not p.is_file():
                    continue
                yield racine, p


def ingerer(appliquer, corpus_nom=None):
    corpus = [c for c in charger_corpus(corpus_nom) if c["actif"]]
    rapport = {"date": dt.datetime.now().isoformat(timespec="seconds"), "mode": "appliquer" if appliquer else "simulation",
               "modele_embeddings": EMBED, "corpus": {}}
    db = None
    connus = {}
    if appliquer:
        VERROU.parent.mkdir(parents=True, exist_ok=True)
        verrou = open(VERROU, "w")
        try:
            fcntl.flock(verrou, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit("Une ingestion RAG est deja en cours.")
        db = sqlite3.connect(ETAT)
        db.execute("create table if not exists f(corpus text, rel text, sha text, mtime real, chunks int, secrets int, "
                   "primary key(corpus, rel))")
    elif ETAT.exists():
        db = sqlite3.connect(f"file:{ETAT}?mode=ro", uri=True)
    if db is not None:
        connus = {(c, r): (s, m) for c, r, s, m in db.execute("select corpus, rel, sha, mtime from f")}
    pending = []

    def vider():
        nonlocal pending
        if not pending:
            return
        vecs = embed([p["payload"]["text"] for p in pending])
        assurer_collection(len(vecs[0]))
        qdrant("PUT", f"/collections/{COLLECTION}/points?wait=true",
               {"points": [{"id": p["id"], "vector": v, "payload": p["payload"]} for p, v in zip(pending, vecs)]})
        pending = []

    for c in corpus:
        r = {"nouveaux_ou_modifies": 0, "inchanges": 0, "fragments": 0, "secrets_expurges": 0, "ecartes_secrets": [],
             "ecartes_diffusion_restreinte": [], "ecartes_trop_gros": [], "echecs_conversion": [], "supprimes": 0}
        vus = set()
        for racine, p in fichiers_du_corpus(c):
            rel = str(p.relative_to(SI_ROOT))
            ext = p.suffix.lower()
            if ext not in c["extensions"] or (ext in EXT_CONV and not c["convertir"]):
                continue
            if EXTRA_DENY.search(str(p)) or DENY.search(str(p)):
                continue
            vus.add(rel)
            st = p.stat()
            if st.st_size > c["taille_max"]:
                r["ecartes_trop_gros"].append(rel)
                continue
            cle = (c["nom"], rel)
            if cle in connus and connus[cle][1] == st.st_mtime:
                r["inchanges"] += 1
                continue
            h = sha256_file(p)
            if cle in connus and connus[cle][0] == h:
                r["inchanges"] += 1
                if appliquer:
                    db.execute("update f set mtime=? where corpus=? and rel=?", (st.st_mtime, c["nom"], rel))
                continue
            fm, corps, n_sec = {}, "", 0
            if ext in EXT_CONV:
                if not appliquer:                       # la conversion Docling est lourde : seulement comptee en simulation
                    r["nouveaux_ou_modifies"] += 1
                    continue
                import si_convert
                conv = si_convert.convertir(p, sha=h)
                if not conv["texte"]:
                    r["echecs_conversion"].append({"rel": rel, "raisons": (conv.get("avertissements") or [])[:2]})
                    continue
                corps, n_sec = conv["texte"], conv.get("secrets") or 0
            else:
                fm, corps = front_matter(read_text(p))
            diffusion = str(fm.get("diffusion") or c["diffusion_defaut"]).lower()
            if diffusion not in ("cloud-ok", "local"):
                r["ecartes_diffusion_restreinte"].append(rel)
                continue
            date = str(fm.get("date") or dt.datetime.fromtimestamp(st.st_mtime).date().isoformat())
            titre = str(fm.get("titre") or fm.get("title") or p.stem)
            frags = []
            for ariane, txt in fragments(corps):
                txt, k = redact(txt)
                n_sec += k
                frags.append((ariane, txt))
            if n_sec >= SEUIL_SECRETS:                  # trop de secrets : le fichier n'est pas vectorise du tout
                r["ecartes_secrets"].append({"rel": rel, "secrets": n_sec})
                continue
            r["nouveaux_ou_modifies"] += 1
            r["fragments"] += len(frags)
            r["secrets_expurges"] += n_sec
            if not appliquer:
                continue
            if cle in connus:
                supprimer(c["nom"], rel)
            for i, (ariane, txt) in enumerate(frags):
                entete = f"[{titre}{' › ' + ariane if ariane else ''}] ({date})\n"
                pending.append({"id": str(uuid.uuid5(NS, f"{c['nom']}:{rel}#{i}")), "payload": {
                    "text": entete + txt, "corpus": c["nom"], "rel": rel, "titre": titre, "ariane": ariane,
                    "date": date, "diffusion": diffusion, "chunk": i, "sha": h}})
                if len(pending) >= LOT:
                    vider()
            vider()
            db.execute("insert or replace into f values(?,?,?,?,?,?)", (c["nom"], rel, h, st.st_mtime, len(frags), n_sec))
            db.commit()
        for (cn, rel) in [k for k in connus if k[0] == c["nom"] and k[1] not in vus]:
            r["supprimes"] += 1
            if appliquer:
                supprimer(cn, rel)
                db.execute("delete from f where corpus=? and rel=?", (cn, rel))
        if appliquer:
            db.commit()
        rapport["corpus"][c["nom"]] = r
    if appliquer:
        rep = SI_ROOT / "99_ADMIN" / f"rag-ingest-{dt.date.today():%Y%m%d}.json"
        rep.write_text(json.dumps(rapport, ensure_ascii=False, indent=2), encoding="utf-8")
    return rapport


def statistiques():
    c = qdrant("GET", f"/collections/{COLLECTION}")
    res = {"collection": COLLECTION, "existe": c is not None, "points": (c or {}).get("points_count", 0), "corpus": {}}
    if c is not None:
        for cn in [x["nom"] for x in charger_corpus()]:
            n = qdrant("POST", f"/collections/{COLLECTION}/points/count",
                       {"exact": True, "filter": {"must": [{"key": "corpus", "match": {"value": cn}}]}}) or {}
            res["corpus"][cn] = n.get("count", 0)
    return res


# ---------------------------------------------------------------- recherche (utilisee par si_mcp_rag)
def _mots(s):
    return {m for m in re.findall(r"\w{3,}", s.lower())}


def chercher(requete, corpus="", k=6):
    """[(score, payload)] filtres par diffusion du client courant (SI_MCP_CLIENT)."""
    if qdrant("GET", f"/collections/{COLLECTION}") is None:
        return None
    vec = embed([requete])[0]
    must = [{"key": "diffusion", "match": {"any": list(DIFFUSIONS)}}]
    if corpus:
        must.append({"key": "corpus", "match": {"value": corpus}})
    res = qdrant("POST", f"/collections/{COLLECTION}/points/search",
                 {"vector": vec, "limit": max(k * 4, 20), "with_payload": True, "filter": {"must": must}}) or []
    mots = _mots(requete)
    notes = []
    for h in res:
        p = h["payload"]
        lex = len(mots & _mots(p.get("text", ""))) / len(mots) if mots else 0
        notes.append((h["score"] + 0.05 * lex, p))
    notes.sort(key=lambda x: -x[0])
    out, par_fichier = [], {}
    for s, p in notes:                                   # au plus 2 fragments par fichier : diversite des sources
        if par_fichier.get(p["rel"], 0) >= 2:
            continue
        par_fichier[p["rel"]] = par_fichier.get(p["rel"], 0) + 1
        out.append((s, p))
        if len(out) >= k:
            break
    return out


def voisins(corpus, rel, chunk, n=1):
    must = [{"key": "corpus", "match": {"value": corpus}}, {"key": "rel", "match": {"value": rel}},
            {"key": "diffusion", "match": {"any": list(DIFFUSIONS)}}]
    r = qdrant("POST", f"/collections/{COLLECTION}/points/scroll",
               {"filter": {"must": must}, "limit": 500, "with_payload": True, "with_vector": False}) or {}
    pts = [p["payload"] for p in r.get("points", []) if abs(int(p["payload"].get("chunk", -99)) - chunk) <= n]
    return sorted(pts, key=lambda p: p["chunk"])


# ---------------------------------------------------------------- CLI
def main():
    ap = argparse.ArgumentParser(prog="si-rag-ingest", description="Ingestion RAG par corpus (Qdrant, bge-m3).")
    ap.add_argument("--simuler", action="store_true", help="(defaut) n'ecrit rien")
    ap.add_argument("--appliquer", action="store_true")
    ap.add_argument("--stats", action="store_true")
    ap.add_argument("--corpus", default=None)
    ap.add_argument("--retirer-corpus", default=None)
    a = ap.parse_args()
    if a.stats:
        print(json.dumps(statistiques(), ensure_ascii=False, indent=2))
        return
    if a.retirer_corpus:
        if not a.appliquer:
            print(f"[simulation] supprimerait les points du corpus {a.retirer_corpus} dans {COLLECTION} (ajouter --appliquer)")
            return
        supprimer(a.retirer_corpus)
        db = sqlite3.connect(ETAT)
        db.execute("delete from f where corpus=?", (a.retirer_corpus,))
        db.commit()
        print(f"corpus {a.retirer_corpus} retire de {COLLECTION}")
        return
    t0 = time.time()
    rap = ingerer(a.appliquer and not a.simuler, a.corpus)
    rap["duree_s"] = round(time.time() - t0)
    print(json.dumps(rap, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
