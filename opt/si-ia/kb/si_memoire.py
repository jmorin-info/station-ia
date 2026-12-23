"""si_memoire : bibliotheque + CLI (si-memoire) de la MEMOIRE LONGUE de l'assistant local, sur le Qdrant et bge-m3 EXISTANTS.

09/12/2026 (demande de l’administrateur).  installe dans /opt/si-ia/kb/ par installer-memoire.sh apres go.

Complement de la memoire d'Open WebUI (memories.context_char_limit=2000) : notes courtes (fait, preference, decision, contexte)
ecrites par l'assistant, relues par recherche semantique. Collection DEDIEE « si_memoire » : si_kb et si_rag ne sont jamais touchees.
Aucune donnee de cybersecurite : uniquement des preferences, decisions de travail et faits d'organisation.

Garde-fous :
  - expurgation (redact) de chaque note ; si UN SEUL secret est detecte, la note est REFUSEE (jamais stockee, meme expurgee) ;
  - note limitee a MAX_CAR caracteres, collection plafonnee a MAX_NOTES ; doublon exact = mise a jour de la meme note ;
  - diffusion : « local » (defaut) ou « cloud-ok ». Le client « claude » ne voit QUE cloud-ok et, par defaut, n'ecrit pas
    (SI_MEMOIRE_CLAUDE_ECRIT=oui : il ecrit alors uniquement en cloud-ok) ; une note « local » n'est jamais visible cote cloud ;
  - provenance : auteur, conversation, client (SI_MCP_CLIENT), horodatage de creation et de mise a jour ;
  - retention : expiration optionnelle par note (expire_jours), purge manuelle ou planifiee (--purger), jamais silencieuse.

CLI : si-memoire --stats | --exporter [--sortie FICHIER] | --purger [--appliquer] | --lister
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import sys
import time
import uuid

from common import CLIENT, DIFFUSIONS, embed, qdrant
from redact import redact

COLLECTION = os.environ.get("SI_MEMOIRE_COLLECTION", "si_memoire")
if COLLECTION in ("si_kb", "si_rag"):
    raise SystemExit("si_memoire : la collection ne doit jamais etre si_kb ni si_rag")
MAX_CAR = int(os.environ.get("SI_MEMOIRE_MAX_CAR", "1200"))
MAX_NOTES = int(os.environ.get("SI_MEMOIRE_MAX_NOTES", "3000"))
SEUIL_SCORE = float(os.environ.get("SI_MEMOIRE_SEUIL", "0.35"))
CLAUDE_ECRIT = os.environ.get("SI_MEMOIRE_CLAUDE_ECRIT", "non").strip().lower() in ("oui", "yes", "1", "true")
EXPORT_DIR = pathlib.Path(os.environ.get("SI_MEMOIRE_EXPORT", "/var/lib/si-ia/memoire/export"))
TYPES = ("fait", "preference", "decision", "contexte")
NS = uuid.UUID("5e0c7a14-2b9d-4f63-8a1e-c4d7b0f3a921")
# motifs supplementaires (au-dela de redact) : une note qui evoque un secret n'est pas stockee
SUSPECT = re.compile(r"(?i)(-----BEGIN [A-Z ]*PRIVATE KEY|\bvault://|\bAKIA[0-9A-Z]{16}\b|\bpsk\s*[:=]|\bcpassword\b)")


def _maintenant():
    return dt.datetime.now().astimezone()


def _ts(d):
    return int(d.timestamp())


def assurer_collection(dim):
    """Cree la collection a la PREMIERE note (jamais a l'installation)."""
    if qdrant("GET", f"/collections/{COLLECTION}") is None:
        qdrant("PUT", f"/collections/{COLLECTION}", {"vectors": {"size": dim, "distance": "Cosine"}})
        for f in ("tags", "type", "diffusion", "auteur"):
            qdrant("PUT", f"/collections/{COLLECTION}/index", {"field_name": f, "field_schema": "keyword"})
        qdrant("PUT", f"/collections/{COLLECTION}/index", {"field_name": "expire_ts", "field_schema": "integer"})
        qdrant("PUT", f"/collections/{COLLECTION}/index", {"field_name": "cree_ts", "field_schema": "integer"})


def existe():
    return qdrant("GET", f"/collections/{COLLECTION}") is not None


def _tags(tags):
    if isinstance(tags, str):
        tags = re.split(r"[,;\s]+", tags)
    out = []
    for t in tags or []:
        t = re.sub(r"[^a-z0-9_-]", "", str(t).strip().lower().replace(" ", "-"))[:32]
        if t and t not in out:
            out.append(t)
    return out[:8]


def _filtre_visible(extra=None):
    must = [{"key": "diffusion", "match": {"any": list(DIFFUSIONS)}}]
    must += extra or []
    return {"must": must, "must_not": [{"key": "expire_ts", "range": {"lt": _ts(_maintenant())}}]}


def noter(texte, type_="fait", tags=None, auteur="", conversation="", expire_jours=0, diffusion="local"):
    """Renvoie (statut, message, id). statut : ok | maj | refus | erreur."""
    texte = (texte or "").strip()
    if len(texte) < 8:
        return "refus", "note trop courte (8 caracteres minimum)", None
    if len(texte) > MAX_CAR:
        return "refus", f"note trop longue ({len(texte)} > {MAX_CAR}) : la resumer", None
    if type_ not in TYPES:
        return "refus", f"type inconnu : {type_} (attendus : {', '.join(TYPES)})", None
    if CLIENT == "claude":
        if not CLAUDE_ECRIT:
            return "refus", "instance claude en lecture seule (ecriture : instance locale uniquement)", None
        diffusion = "cloud-ok"
    if diffusion not in ("local", "cloud-ok"):
        return "refus", "diffusion : local ou cloud-ok", None
    propre, n = redact(texte)
    if n > 0 or SUSPECT.search(texte):
        return "refus", ("SECRET detecte : note NON enregistree. Reformuler sans le secret (ex. « le mot de passe du compte X est "
                         "dans Vaultwarden »)."), None
    compte = qdrant("POST", f"/collections/{COLLECTION}/points/count", {"exact": False}) if existe() else None
    nid = str(uuid.uuid5(NS, re.sub(r"\s+", " ", texte.lower())))
    deja = existe() and qdrant("POST", f"/collections/{COLLECTION}/points", {"ids": [nid], "with_payload": True}) or []
    if compte and compte.get("count", 0) >= MAX_NOTES and not deja:
        return "refus", f"plafond de {MAX_NOTES} notes atteint : oublier ou purger avant d'ajouter", None
    vec = embed([texte])[0]
    assurer_collection(len(vec))
    now = _maintenant()
    exp = _ts(now + dt.timedelta(days=int(expire_jours))) if int(expire_jours or 0) > 0 else None
    p = {"text": texte, "type": type_, "tags": _tags(tags), "diffusion": diffusion,
         "auteur": (auteur or os.environ.get("USER", "?"))[:60], "conversation": (conversation or "")[:80], "client": CLIENT,
         "cree": now.isoformat(timespec="seconds"), "cree_ts": _ts(now), "maj": now.isoformat(timespec="seconds"),
         "sha": hashlib.sha256(texte.encode("utf-8")).hexdigest()[:16]}
    if exp:
        p["expire_ts"] = exp
        p["expire"] = dt.datetime.fromtimestamp(exp).astimezone().isoformat(timespec="seconds")
    statut = "ok"
    if deja:                                            # meme texte : mise a jour, la creation d'origine est conservee
        o = deja[0].get("payload", {})
        p["cree"], p["cree_ts"], statut = o.get("cree", p["cree"]), o.get("cree_ts", p["cree_ts"]), "maj"
        p["tags"] = _tags(list(o.get("tags", [])) + p["tags"])
    qdrant("PUT", f"/collections/{COLLECTION}/points?wait=true", {"points": [{"id": nid, "vector": vec, "payload": p}]})
    return statut, ("note mise a jour" if statut == "maj" else "note enregistree"), nid


def rappeler(requete, k=5, tags=None, type_=""):
    """[(score, id, payload)] visibles pour le client courant ; None si la collection n'existe pas encore."""
    if not existe():
        return None
    extra = [{"key": "tags", "match": {"value": t}} for t in _tags(tags)]
    if type_:
        extra.append({"key": "type", "match": {"value": type_}})
    res = qdrant("POST", f"/collections/{COLLECTION}/points/search",
                 {"vector": embed([requete])[0], "limit": max(1, min(15, k)), "with_payload": True,
                  "score_threshold": SEUIL_SCORE, "filter": _filtre_visible(extra)}) or []
    return [(h["score"], h["id"], h["payload"]) for h in res]


def lister(tags=None, type_="", limite=30):
    if not existe():
        return None
    extra = [{"key": "tags", "match": {"value": t}} for t in _tags(tags)]
    if type_:
        extra.append({"key": "type", "match": {"value": type_}})
    r = qdrant("POST", f"/collections/{COLLECTION}/points/scroll",
               {"filter": _filtre_visible(extra), "limit": 1000, "with_payload": True, "with_vector": False}) or {}
    pts = sorted(r.get("points", []), key=lambda p: -int(p["payload"].get("cree_ts", 0)))
    return [(p["id"], p["payload"]) for p in pts[:max(1, min(100, limite))]]


def oublier(nid):
    """Supprime UNE note visible pour le client (jamais en masse). Renvoie True si supprimee."""
    if not re.fullmatch(r"[0-9a-f-]{36}", str(nid).strip().lower()) or not existe():
        return False
    nid = nid.strip().lower()
    r = qdrant("POST", f"/collections/{COLLECTION}/points/scroll",
               {"filter": {"must": [{"has_id": [nid]}, {"key": "diffusion", "match": {"any": list(DIFFUSIONS)}}]},
                "limit": 1, "with_payload": False, "with_vector": False}) or {}
    if not r.get("points"):
        return False
    if CLIENT == "claude" and not CLAUDE_ECRIT:
        return False
    qdrant("POST", f"/collections/{COLLECTION}/points/delete?wait=true", {"points": [nid]})
    return True


def ligne(i, p, score=None):
    s = f" score {score:.2f}" if score is not None else ""
    exp = f" expire {p['expire'][:10]}" if p.get("expire") else ""
    return (f"[{i}] ({p.get('type')}{', ' + ', '.join(p['tags']) if p.get('tags') else ''}) {p.get('cree', '')[:10]}"
            f" par {p.get('auteur', '?')}{s}{exp}\n{p.get('text', '')}")


# ---------------------------------------------------------------- administration (CLI, jamais un outil du modele)
def _tout():
    r = qdrant("POST", f"/collections/{COLLECTION}/points/scroll", {"limit": 5000, "with_payload": True, "with_vector": False}) or {}
    return r.get("points", [])


def statistiques():
    c = qdrant("GET", f"/collections/{COLLECTION}")
    res = {"collection": COLLECTION, "existe": c is not None, "points": (c or {}).get("points_count", 0), "plafond": MAX_NOTES}
    if c is not None:
        pts = _tout()
        res["par_diffusion"] = {d: sum(1 for p in pts if p["payload"].get("diffusion") == d) for d in ("local", "cloud-ok")}
        res["par_type"] = {t: sum(1 for p in pts if p["payload"].get("type") == t) for t in TYPES}
        res["expirees"] = sum(1 for p in pts if p["payload"].get("expire_ts", 1 << 62) < _ts(_maintenant()))
    return res


def purger(appliquer):
    """Supprime les notes expirees. Simulation par defaut."""
    if not existe():
        return 0, []
    exp = [p for p in _tout() if p["payload"].get("expire_ts", 1 << 62) < _ts(_maintenant())]
    if appliquer and exp:
        qdrant("POST", f"/collections/{COLLECTION}/points/delete?wait=true", {"points": [p["id"] for p in exp]})
    return len(exp), [(p["id"], p["payload"].get("text", "")[:80]) for p in exp]


def exporter(sortie=None):
    """Export Markdown lisible (hors si_kb, hors indexation), 0600. Contient les notes « local » : ne jamais copier vers le cloud."""
    pts = sorted(_tout(), key=lambda p: p["payload"].get("cree_ts", 0))
    EXPORT_DIR.mkdir(parents=True, exist_ok=True)
    f = pathlib.Path(sortie) if sortie else EXPORT_DIR / f"memoire-{_maintenant():%Y%m%d-%H%M}.md"
    out = [f"# Memoire longue de l'assistant (export du {_maintenant():%d/%m/%Y %H:%M})", "",
           "> Contient des notes « local » : ne pas deposer dans une zone cloud-ok ni dans si_kb.", ""]
    for p in pts:
        q = p["payload"]
        out += [f"## {q.get('type')} - {q.get('cree', '')[:10]} - {q.get('diffusion')}",
                f"- id : {p['id']} ; auteur : {q.get('auteur')} ; conversation : {q.get('conversation') or '-'} ; client : {q.get('client')}",
                f"- tags : {', '.join(q.get('tags', [])) or '-'}" + (f" ; expire : {q['expire'][:10]}" if q.get("expire") else ""),
                "", q.get("text", ""), ""]
    fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out))
    return f, len(pts)


def main():
    ap = argparse.ArgumentParser(prog="si-memoire", description="Administration de la memoire longue (collection si_memoire).")
    ap.add_argument("--stats", action="store_true")
    ap.add_argument("--lister", action="store_true")
    ap.add_argument("--exporter", action="store_true")
    ap.add_argument("--sortie", default=None)
    ap.add_argument("--purger", action="store_true", help="notes expirees (simulation sauf --appliquer)")
    ap.add_argument("--appliquer", action="store_true")
    a = ap.parse_args()
    if a.purger:
        n, liste = purger(a.appliquer)
        print(json.dumps({"mode": "appliquer" if a.appliquer else "simulation", "expirees": n, "exemples": liste[:20]}, ensure_ascii=False, indent=2))
    elif a.exporter:
        if not existe():
            sys.exit("Collection absente : aucune note.")
        f, n = exporter(a.sortie)
        print(f"{n} notes exportees : {f}")
    elif a.lister:
        for i, (nid, p) in enumerate(lister(limite=100) or [], 1):
            print(nid, ligne(i, p))
    else:
        print(json.dumps(statistiques(), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
