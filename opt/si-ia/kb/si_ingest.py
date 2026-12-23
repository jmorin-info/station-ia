"""si-ingest : indexation incrémentale de la base de connaissances dans Qdrant.

  si-ingest            indexe les fichiers nouveaux / modifiés et retire les fichiers supprimés
  si-ingest --full     réindexe tout (après ajout d'empreintes de secrets, changement de modèle d'embeddings)
  si-ingest --stats    état de l'index

Découpage par structure (titres Markdown, blocs), expurgation des secrets AVANT vectorisation,
métadonnées (source, date, site, diffusion) pour le filtrage et la fraîcheur.
Documents bureautiques (PDF, DOCX, XLSX, PPTX, ODT/ODS/ODP, RTF, MSG, EML, VSDX) de 20_NORMALISE, 30_DOCUMENTATION,
40_CONFIGURATIONS/EXPURGE et 50_OBSERVABILITE : convertis en Markdown expurgé par si_convert (cache
60_INDEX/conversions), sauf si un « .md » jumeau existe ; diffusion « local » (pas de front-matter possible :
pour « cloud-ok », passer par « si-import doc »).
"""
import datetime as dt
import fcntl
import html
import json
import re
import sqlite3
import sys
import time
import uuid

import yaml

from common import COLLECTION, EMBED, INDEX_DIRS, SI_ROOT, embed, qdrant, read_text, sha256_file
from redact import redact
from si_convert import CONV_EXT, DOC_MAX_BYTES, ZONES_CONVERSION, autorise, convertir

EXT ={".md", ".txt", ".json", ".jsonl", ".csv", ".ps1", ".psm1", ".psd1", ".sh", ".py", ".xml", ".yaml", ".yml",
       ".conf", ".cfg", ".ini", ".log", ".html", ".htm", ".sql", ".bat", ".cmd", ".reg"}
MAX_BYTES = 5 * 1024 * 1024
CHUNK, OVERLAP, BATCH = 2400, 240, 32
NS = uuid.UUID("6f9d6c1e-3c0b-4b8e-9a52-0d1e5f0a2b77")
# Non indexés : propositions du modèle non relues (évite qu'il se cite lui-même) et JSON d'audit (doublons du .md)
NON_INDEXES = re.compile(r"^(30_DOCUMENTATION/_propositions/|20_NORMALISE/audits/.+\.json$)")


def front_matter(text):
    if text.startswith("---\n"):
        end = text.find("\n---", 4)
        if end > 0:
            try:
                fm = yaml.safe_load(text[4:end]) or {}
                return (fm if isinstance(fm, dict) else {}), text[end + 4:].lstrip("\n")
            except yaml.YAMLError:
                pass
    return {}, text


def pieces(text, ext):
    """Découpe en blocs logiques puis regroupe à ~CHUNK caractères avec recouvrement."""
    if ext in (".html", ".htm"):
        text = html.unescape(re.sub(r"(?s)<(script|style).*?</\1>|<[^>]+>", " ", text))
        text = re.sub(r"[ \t]+", " ", text)
    if ext == ".md":
        blocks = re.split(r"(?m)^(?=#{1,4} )", text)
    else:
        blocks = re.split(r"\n\s*\n", text)
    out, cur, titre = [], "", ""
    for b in blocks:
        m = re.match(r"#{1,4} (.+)", b)
        if m:
            titre = m.group(1).strip()
        while len(b) > CHUNK:                         # bloc trop long : coupe à la ligne
            cut = b.rfind("\n", 0, CHUNK)
            cut = cut if cut > CHUNK // 2 else CHUNK
            out.append((titre, (cur + b[:cut]).strip()))
            cur, b = "", b[max(0, cut - OVERLAP):]
        if len(cur) + len(b) > CHUNK and cur:
            out.append((titre, cur.strip()))
            cur = cur[-OVERLAP:]
        cur += b + "\n\n"
    if cur.strip():
        out.append((titre, cur.strip()))
    return [(t, c) for t, c in out if len(c) > 20]


def a_convertir(p, rel):
    """Binaire bureautique d'une zone autorisée, sans version Markdown jumelle (évite les doublons)."""
    return (p.suffix.lower() in CONV_EXT and rel.startswith(ZONES_CONVERSION) and autorise(p)
            and not p.with_suffix(".md").exists() and not p.with_name(p.name + ".md").exists())


def site_of(rel):
    s = rel.upper()
    for code, nom in (("SA", "site-a"), ("SB", "site-b"), ("SC", "sc"), ("Site D", "site-d")):
        if re.search(rf"(^|[\\/_\-]){code}([\\/_\-]|$)", s):
            return nom
    return ""


def ensure_collection(dim):
    if qdrant("GET", f"/collections/{COLLECTION}") is None:
        qdrant("PUT", f"/collections/{COLLECTION}", {"vectors": {"size": dim, "distance": "Cosine"},
                                                       "optimizers_config": {"default_segment_number": 2}})
        qdrant("PUT", f"/collections/{COLLECTION}/index",
               {"field_name": "text", "field_schema": {"type": "text", "tokenizer": "word", "lowercase": True,
                                                       "min_token_len": 2, "max_token_len": 40}})
        for f in ("rel", "source", "categorie", "site", "diffusion"):
            qdrant("PUT", f"/collections/{COLLECTION}/index", {"field_name": f, "field_schema": "keyword"})


def delete_rel(rel):
    qdrant("POST", f"/collections/{COLLECTION}/points/delete?wait=true",
           {"filter": {"must": [{"key": "rel", "match": {"value": rel}}]}})


def main():
    full, stats = "--full" in sys.argv, "--stats" in sys.argv
    adm = SI_ROOT / "99_ADMIN"
    lock = open(adm / "ingest.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit("Une indexation est déjà en cours.")
    db = sqlite3.connect(adm / "ingest.sqlite")
    db.execute("create table if not exists f(rel text primary key, sha text, mtime real, chunks int, secrets int)")
    if stats:
        c = qdrant("GET", f"/collections/{COLLECTION}")
        n, ch, se = db.execute("select count(*), sum(chunks), sum(secrets) from f").fetchone()
        print(f"Fichiers indexés : {n} ; fragments : {ch} ; secrets expurgés : {se} ; points Qdrant : "
              f"{(c or {}).get('points_count', 0)} ; modèle d'embeddings : {EMBED}")
        return
    if full:
        qdrant("DELETE", f"/collections/{COLLECTION}")
        db.execute("delete from f")
    t0, vus, faits, frag, sec, ignores, echecs, convertis = time.time(), set(), 0, 0, 0, [], [], 0
    connus = {r: (s, m) for r, s, m in db.execute("select rel, sha, mtime from f")}
    pending = []

    def flush():
        nonlocal pending
        if not pending:
            return
        vecs = embed([p["payload"]["text"] for p in pending])
        ensure_collection(len(vecs[0]))
        pts = [{"id": p["id"], "vector": v, "payload": p["payload"]} for p, v in zip(pending, vecs)]
        qdrant("PUT", f"/collections/{COLLECTION}/points?wait=true", {"points": pts})
        pending = []

    for d in INDEX_DIRS:
        base = SI_ROOT / d
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            rel = str(p.relative_to(SI_ROOT))
            binaire = p.suffix.lower() not in EXT and a_convertir(p, rel)
            if p.suffix.lower() not in EXT and not binaire:
                continue
            if NON_INDEXES.match(rel):
                continue
            vus.add(rel)
            st = p.stat()
            if st.st_size > (DOC_MAX_BYTES if binaire else MAX_BYTES):
                ignores.append(rel)
                continue
            if rel in connus and connus[rel][1] == st.st_mtime:
                continue
            h = sha256_file(p)
            if rel in connus and connus[rel][0] == h:
                db.execute("update f set mtime=? where rel=?", (st.st_mtime, rel))
                continue
            conv = None
            if binaire:                       # PDF, DOCX, XLSX… : Markdown expurgé (cache 60_INDEX/conversions)
                conv = convertir(p, sha=h)
                if not conv["texte"]:
                    echecs.append({"rel": rel, "raisons": (conv.get("avertissements") or [])[:3]})
                    continue                  # ancien index conservé s'il existait ; nouvel essai si le fichier change
                convertis += 1
                fm, body = {}, conv["texte"]
            else:
                fm, body = front_matter(read_text(p))
            date = str(fm.get("date") or fm.get("derniere_verification") or
                       dt.datetime.fromtimestamp(st.st_mtime).date().isoformat())
            if rel in connus:
                delete_rel(rel)
            n_sec, chunks = (conv["secrets"] or 0) if conv else 0, pieces(body, ".md" if binaire else p.suffix.lower())
            for i, (titre, txt) in enumerate(chunks):
                txt, k = redact(txt)
                n_sec += k
                entete = f"[{fm.get('titre') or p.stem}{' › ' + titre if titre else ''}] ({date})\n"
                pending.append({"id": str(uuid.uuid5(NS, f"{rel}#{i}")), "payload": {
                    "text": entete + txt, "rel": rel, "source": d.split("/")[0],
                    "categorie": rel.split("/")[1] if rel.count("/") >= 2 else "",
                    "dossier": str(p.parent.relative_to(SI_ROOT)), "date": date, "site": str(fm.get("site") or site_of(rel)),
                    "diffusion": str(fm.get("diffusion") or "local"), "type": str(fm.get("type") or p.suffix.lstrip(".")),
                    "chunk": i}})
                if conv:
                    pending[-1]["payload"]["convertisseur"] = conv["convertisseur"]
                if len(pending) >= BATCH:
                    flush()
            flush()
            db.execute("insert or replace into f values(?,?,?,?,?)", (rel, h, st.st_mtime, len(chunks), n_sec))
            db.commit()
            faits, frag, sec = faits + 1, frag + len(chunks), sec + n_sec
    for rel in set(connus) - vus:                        # fichiers supprimés
        delete_rel(rel)
        db.execute("delete from f where rel=?", (rel,))
    db.commit()
    rapport = {"date": dt.datetime.now().isoformat(timespec="seconds"), "fichiers_traites": faits, "fragments": frag,
               "secrets_expurges": sec, "supprimes": len(set(connus) - vus), "ignores_trop_gros": ignores[:200],
               "documents_convertis": convertis, "conversions_en_echec": echecs[:200],
               "duree_s": round(time.time() - t0)}
    (adm / f"ingest-{dt.date.today():%Y%m%d}.json").write_text(json.dumps(rapport, ensure_ascii=False, indent=2))
    print(json.dumps(rapport, ensure_ascii=False))


if __name__ == "__main__":
    main()
