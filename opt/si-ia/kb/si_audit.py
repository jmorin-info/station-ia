"""si-audit : import des rapports d'audit Active Directory DÉJÀ produits (aucun outil d'audit n'est lancé ici).

  si-audit pingcastle   <ad_hc_<domaine>.xml|.html> [--date AAAA-MM-JJ]
  si-audit purpleknight <rapport.csv|.html> [--date AAAA-MM-JJ] [--score N]
  sudo si-audit sharphound <archive.zip> [--date AAAA-MM-JJ]
  si-audit liste                       audits normalisés disponibles
  si-audit dernier [outil]             dernière synthèse + évolution (texte court, utilisé par l'outil MCP audit_summary)

PingCastle / Purple Knight : l'original est déposé dans 10_BRUT/audits/<outil>/<horodatage>/ (avec empreinte),
puis normalisé (scores, règles, points, catégories) en Markdown + JSON dans 20_NORMALISE/audits/<outil>/<date>/,
et comparé à l'audit précédent (règles nouvelles / corrigées / aggravées / améliorées). Les listes nominatives
des rapports (détails des règles) ne sont pas recopiées dans la version indexée : seulement leur nombre.
Préférer le XML PingCastle et le CSV Purple Knight : l'analyse des HTML est partielle (scores seulement).

SharpHound : c'est une carte d'attaque. L'archive est stockée UNIQUEMENT dans 95_RESTREINT/sharphound/ (root,
non indexée, jamais lisible par le modèle) ; seule une synthèse chiffrée, sans aucun nom ni identifiant
(comptages), est écrite dans 20_NORMALISE/audits/sharphound/<date>/. Import réservé à root (sudo).
"""
import argparse
import csv
import datetime as dt
import html
import io
import json
import os
import pathlib
import re
import shutil
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import deque

from common import SI_ROOT, journal, read_text, sha256_file
from si_import import ecrire, slug

NOW = dt.datetime.now().strftime("%Y%m%d-%H%M")
AUDITS = SI_ROOT / "20_NORMALISE" / "audits"
RESTREINT = SI_ROOT / "95_RESTREINT"
OUTILS = ("pingcastle", "purpleknight", "sharphound")
NOMS = {"pingcastle": "PingCastle", "purpleknight": "Purple Knight", "sharphound": "SharpHound"}
DATE_RX = re.compile(r"^\d{4}-\d{2}-\d{2}$")


# --- utilitaires ------------------------------------------------------------------------------------------------

def _int(s):
    try:
        return int(float(str(s).strip().rstrip("%").replace(",", ".")))
    except (TypeError, ValueError):
        return None


def _s(v):
    return "?" if v is None else str(v)


def date_fichier(p):
    m = re.search(r"(20\d{2})[-_.]?(0[1-9]|1[0-2])[-_.]?(0[1-9]|[12]\d|3[01])", p.name)
    return f"{m.group(1)}-{m.group(2)}-{m.group(3)}" if m else dt.date.fromtimestamp(p.stat().st_mtime).isoformat()


def _proprietaire(p):
    """En root (sudo) : rend les fichiers normalisés à l'utilisateur et au groupe si-ia (sinon l'outil, lancé
    ensuite sous le compte utilisateur, ne pourrait plus les remplacer)."""
    if os.geteuid() != 0:
        return
    base = SI_ROOT / "20_NORMALISE"
    user = os.environ.get("SUDO_USER") or None
    p = pathlib.Path(p)
    for q in [p, *p.parents]:
        if q == base or not q.is_relative_to(base):
            break
        try:
            shutil.chown(q, user=user, group="si-ia")
        except (LookupError, OSError):
            pass


def _texte_html(path):
    t = read_text(path)
    t = re.sub(r"(?s)<(script|style).*?</\1>", " ", t)
    t = html.unescape(re.sub(r"<[^>]+>", " ", t))
    return re.sub(r"\s+", " ", t)


def deposer_brut(src, outil):
    """Copie l'original (immuable) dans 10_BRUT/audits/<outil>/<horodatage>/ avec son empreinte."""
    dest = SI_ROOT / "10_BRUT" / "audits" / outil / NOW
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dest / src.name)
    empreinte = sha256_file(src)
    (dest / "MANIFEST-depot.json").write_text(json.dumps(
        {"fichier": src.name, "sha256": empreinte, "octets": src.stat().st_size, "depose": NOW, "outil": outil},
        indent=2))
    return empreinte, dest


# --- PingCastle ---------------------------------------------------------------------------------------------------

def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _enfant(el, nom):
    if el is None:
        return None
    for c in el:
        if _local(c.tag) == nom:
            return c
    return None


def _val(el, nom, defaut=""):
    c = _enfant(el, nom)
    return c.text.strip() if c is not None and c.text else defaut


def pingcastle_xml(path):
    root = ET.fromstring(pathlib.Path(path).read_bytes())
    if _local(root.tag) != "HealthcheckData":
        raise ValueError("XML non reconnu : élément racine HealthcheckData attendu (fichier ad_hc_<domaine>.xml)")
    regles = []
    rr = _enfant(root, "RiskRules")
    for r in (rr if rr is not None else []):
        det = _enfant(r, "Details")
        regles.append({"id": _val(r, "RiskId"), "titre": _val(r, "Rationale"), "categorie": _val(r, "Category"),
                       "modele": _val(r, "Model"), "points": _int(_val(r, "Points", "0")) or 0,
                       "details_n": len(list(det)) if det is not None else 0})
    scores = {k: _int(_val(root, x)) for k, x in (("objets_obsoletes", "StaleObjectsScore"),
                                                   ("comptes_privilegies", "PrivilegiedGroupScore"),
                                                   ("approbations", "TrustScore"), ("anomalies", "AnomalyScore"))}
    return {"outil": "pingcastle", "sens": "plus_bas_meilleur", "domaine": _val(root, "DomainFQDN"),
            "date_audit": _val(root, "GenerationDate")[:10], "version_outil": _val(root, "EngineVersion"),
            "score_global": _int(_val(root, "GlobalScore")), "scores": scores,
            "maturite": _int(_val(root, "MaturityLevel")), "regles": [r for r in regles if r["id"]], "partiel": False}


CAT_PC = {"A": "Anomalies", "P": "PrivilegedAccounts", "S": "StaleObjects", "T": "Trusts"}


def pingcastle_html(path):
    """Analyse partielle du rapport HTML : score global et identifiants de règles (sans les points)."""
    t = _texte_html(path)
    m = re.search(r"(?i)(?:domain risk level|risk level|score)\D{0,30}?(\d{1,3})\s*/\s*100", t)
    ids = dict.fromkeys(re.findall(r"\b([APST]-[A-Z][A-Za-z0-9-]{2,40})\b", t))
    return {"outil": "pingcastle", "sens": "plus_bas_meilleur", "domaine": "", "date_audit": "",
            "version_outil": "", "score_global": _int(m.group(1)) if m else None, "scores": {}, "maturite": None,
            "regles": [{"id": i, "titre": "", "categorie": CAT_PC.get(i[0], ""), "points": None, "details_n": 0}
                       for i in ids], "partiel": True}


# --- Purple Knight ------------------------------------------------------------------------------------------------

COLS = {"id": ("indicator id", "id"),
        "titre": ("indicator name", "indicator", "name", "indicateur", "nom"),
        "categorie": ("category", "security category", "catégorie", "categorie"),
        "severite": ("severity", "sévérité", "severite", "gravité"),
        "score": ("score", "indicator score", "result score"),
        "statut": ("status", "result", "statut", "résultat"),
        "details_n": ("results found", "objects found", "number of results", "résultats"),
        "domaine": ("domain", "forest", "domaine")}
SEV = {"critical": 4, "critique": 4, "high": 3, "élevée": 3, "elevee": 3, "haute": 3, "medium": 2, "moyenne": 2,
       "low": 1, "faible": 1, "basse": 1, "informational": 0, "info": 0}
OK_STATUT = re.compile(r"(?i)^(pass|passed|ok|réussi|reussi|succès|success|not ?relevant|n/?a)\b")
CAT_PK = ("Account Security", "AD Delegation", "AD Infrastructure Security", "Group Policy Security",
          "Kerberos Security", "Hybrid", "Entra ID")


def _colonnes(entetes):
    norm = {h: re.sub(r"\s+", " ", (h or "").strip().lower()) for h in entetes}
    res, pris = {}, set()
    for cle, cands in COLS.items():
        h = next((h for h, n in norm.items() if n in cands and h not in pris), None)
        if h is None:
            h = next((h for h, n in norm.items() if h not in pris and any(len(c) > 3 and c in n for c in cands)), None)
        if h is not None:
            res[cle] = h
            pris.add(h)
    return res


def _cell(row, col, k):
    return (row.get(col[k]) or "").strip() if k in col else ""


def purpleknight_csv(path, score):
    texte = read_text(path)
    try:
        dialecte = csv.Sniffer().sniff(texte[:4096], delimiters=",;\t")
    except csv.Error:
        dialecte = csv.excel
    lecteur = csv.DictReader(io.StringIO(texte), dialect=dialecte)
    col = _colonnes(lecteur.fieldnames or [])
    if "titre" not in col:
        raise ValueError("CSV Purple Knight non reconnu : colonne du nom d'indicateur introuvable (colonnes : "
                         + ", ".join(lecteur.fieldnames or [])[:300] + ")")
    regles, echecs_cat, total, domaine = [], {}, 0, ""
    for row in lecteur:
        titre = _cell(row, col, "titre")
        if not titre:
            continue
        total += 1
        domaine = domaine or _cell(row, col, "domaine")
        sc, statut, sev = _int(_cell(row, col, "score")), _cell(row, col, "statut"), _cell(row, col, "severite")
        if (statut and OK_STATUT.match(statut)) or (sc is not None and sc >= 100):
            continue                                   # indicateur conforme : hors liste des écarts
        ecart = (100 - sc) if sc is not None else SEV.get(sev.lower(), 1) * 25
        cat = _cell(row, col, "categorie")
        regles.append({"id": _cell(row, col, "id") or slug(titre.lower(), 80), "titre": titre, "categorie": cat,
                       "points": ecart, "severite": sev, "score": sc, "statut": statut,
                       "details_n": _int(_cell(row, col, "details_n")) or 0})
        echecs_cat[cat or "?"] = echecs_cat.get(cat or "?", 0) + 1
    return {"outil": "purpleknight", "sens": "plus_haut_meilleur", "domaine": domaine, "date_audit": "",
            "version_outil": "", "score_global": score, "scores": {}, "echecs_par_categorie": echecs_cat,
            "indicateurs_lus": total, "regles": regles, "partiel": False}


def purpleknight_json(path, score):
    """Rapport HTML Purple Knight 5.x : données embarquées (window.reportJSON + un objet par indicateur).
    Seuls les noms, sévérités, scores et NOMBRES de résultats sont repris (jamais IndicatorReportObjects)."""
    brut = read_text(path)
    m = re.search(r"window\.reportJSON\s*=\s*", brut)
    if not m:
        return None
    dec = json.JSONDecoder()
    d, _ = dec.raw_decode(brut, m.end())
    res = (d.get("reportResultsList") or [{}])[0]
    rr = res.get("ReportResults") or {}
    cats, scores = {}, {}
    for rc in res.get("ReportCategories") or []:
        c = rc.get("Category") or {}
        cats[c.get("ID")] = c.get("Name") or "?"
        if c.get("Score") is not None:
            scores[c.get("Name") or "?"] = _int(c.get("Score"))
    regles, echecs_cat, total = [], {}, 0
    for mi in re.finditer(r'window\["Category_\d+"\]\["[0-9a-fA-F-]+"\]\s*=\s*', brut):
        try:
            o, _ = dec.raw_decode(brut, mi.end())
        except ValueError:
            continue
        ri, ex = o.get("ResIndicator") or {}, o.get("ExecutionResult") or {}
        if not ri.get("Name"):
            continue
        total += 1
        if ri.get("IsPassed") or not ri.get("IsEvaluated", True) or ri.get("IsFailedToRun"):
            continue
        sc, sev, cat = _int(ex.get("Score")), str(ri.get("Severity") or ""), cats.get(ri.get("CategoryID"), "")
        if sc is not None and sc >= 100:
            continue
        regles.append({"id": ri.get("ShortName") or slug(ri["Name"].lower(), 80), "titre": ri["Name"], "categorie": cat,
                       "points": (100 - sc) if sc is not None else SEV.get(sev.lower(), 1) * 25, "severite": sev,
                       "score": sc, "statut": str(ex.get("Status") or ""),
                       "details_n": _int(o.get("TotalResultsCount")) or 0})
        echecs_cat[cat or "?"] = echecs_cat.get(cat or "?", 0) + 1
    if score is None:
        score = _int(rr.get("TotalScore"))
    if score is None and not regles:
        return None
    return {"outil": "purpleknight", "sens": "plus_haut_meilleur", "domaine": res.get("ForestName") or "",
            "date_audit": str(rr.get("GeneratedOn") or "")[:10], "version_outil": str(d.get("AppVersion") or ""),
            "score_global": score, "scores": scores, "echecs_par_categorie": echecs_cat, "indicateurs_lus": total,
            "regles": regles, "partiel": False}


def purpleknight_html(path, score):
    """Analyse partielle du rapport HTML : score global et scores par catégorie (pas les indicateurs).
    Purple Knight 5.x : les données sont embarquées en JSON (purpleknight_json, analyse complète)."""
    try:
        j = purpleknight_json(path, score)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        j = None
    if j:
        return j
    t = _texte_html(path)
    if score is None:
        m = re.search(r"(?i)(?:overall|global)[^%]{0,80}?(\d{1,3})\s*%", t)
        score = _int(m.group(1)) if m else None
    scores = {}
    for c in CAT_PK:
        m = re.search(re.escape(c) + r"\D{0,40}?(\d{1,3})\s*%", t, re.I)
        if m:
            scores[c] = _int(m.group(1))
    return {"outil": "purpleknight", "sens": "plus_haut_meilleur", "domaine": "", "date_audit": "",
            "version_outil": "", "score_global": score, "scores": scores, "regles": [], "partiel": True}


# --- historique et comparaison ------------------------------------------------------------------------------------

def charger(outil):
    """Audits normalisés d'un outil, du plus ancien au plus récent."""
    res = []
    for f in (AUDITS / outil).glob("*/*.json"):
        if f.name not in ("rapport.json", "synthese.json"):
            continue
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(d, dict):
            d.setdefault("dossier", str(f.parent.relative_to(SI_ROOT)))
            res.append(d)
    return sorted(res, key=lambda d: (str(d.get("date_audit")), str(d.get("import"))))


def precedent(d):
    """Audit le plus récent antérieur à d (un ré-import du même fichier n'est pas une référence)."""
    cle = (str(d.get("date_audit")), str(d.get("import")))
    cands = [c for c in charger(d["outil"]) if c.get("sha256") != d.get("sha256")
             and (str(c.get("date_audit")), str(c.get("import"))) < cle]
    return cands[-1] if cands else None


def comparer(prec, cour):
    if not prec:
        return None
    a = {r["id"]: r for r in prec.get("regles", []) if r.get("id")}
    b = {r["id"]: r for r in cour.get("regles", []) if r.get("id")}

    def pts(r):
        return r.get("points") or 0
    communes = set(a) & set(b)
    ev = {"reference": {"date_audit": prec.get("date_audit"), "dossier": prec.get("dossier")},
          "nouvelles": sorted(set(b) - set(a)), "corrigees": sorted(set(a) - set(b)),
          "aggravees": sorted(k for k in communes if pts(b[k]) > pts(a[k])),
          "ameliorees": sorted(k for k in communes if pts(b[k]) < pts(a[k])),
          "score_precedent": prec.get("score_global"), "score_actuel": cour.get("score_global")}
    sa, sb = ev["score_precedent"], ev["score_actuel"]
    if isinstance(sa, int) and isinstance(sb, int):
        delta = sb - sa
        meilleur = delta < 0 if cour.get("sens") == "plus_bas_meilleur" else delta > 0
        ev["delta_score"] = delta
        ev["tendance"] = "stable" if delta == 0 else ("amélioration" if meilleur else "dégradation")
    if prec.get("partiel") or cour.get("partiel"):
        ev["avertissement"] = "un des rapports est un HTML partiellement analysé : comparaison des règles indicative"
    return ev


def markdown_audit(d):
    ev = d.get("evolution")
    sens = "0 = meilleur, 100 = pire" if d.get("sens") == "plus_bas_meilleur" else "100 % = meilleur"
    L = [f"# Audit {NOMS[d['outil']]} — {d.get('domaine') or 'domaine ?'} — {d['date_audit']}", "",
         f"- Score global : **{_s(d.get('score_global'))}** ({sens})"]
    for k, v in (d.get("scores") or {}).items():
        L.append(f"- {k} : {_s(v)}")
    if d.get("maturite") is not None:
        L.append(f"- Niveau de maturité : {d['maturite']}")
    for k, v in (d.get("echecs_par_categorie") or {}).items():
        L.append(f"- Écarts « {k} » : {v}")
    L.append(f"- Règles / indicateurs en écart : {len(d['regles'])} ; source `{d['fichier_source']}` "
             f"(sha256 {d['sha256'][:16]}…, original dans {d['brut']})")
    if d.get("partiel"):
        L.append("- **Analyse partielle** (rapport HTML) : importer l'export XML (PingCastle) ou CSV (Purple Knight) "
                 "pour le détail des règles.")
    L += ["", "## Évolution depuis l'audit précédent", ""]
    if not ev:
        L.append("Premier audit importé pour cet outil : pas de comparaison.")
    else:
        tend = f" ({ev['tendance']}, {ev['delta_score']:+d})" if "delta_score" in ev else ""
        L.append(f"Référence : audit du {ev['reference']['date_audit']} ; score {_s(ev['score_precedent'])} → "
                 f"{_s(ev['score_actuel'])}{tend}")
        L.append("")
        for cle, lib in (("nouvelles", "Nouvelles"), ("corrigees", "Corrigées"), ("aggravees", "Aggravées"),
                         ("ameliorees", "Améliorées")):
            L.append(f"- {lib} ({len(ev[cle])}) : " + (", ".join(ev[cle][:60]) or "—"))
        if ev.get("avertissement"):
            L.append(f"- NB : {ev['avertissement']}")
    unite = "Points" if d["outil"] == "pingcastle" else "Écart (100 - score, ou sévérité)"
    L += ["", "## Règles en écart", "", f"| Règle | Catégorie | {unite} | Constat |", "|---|---|---|---|"]
    for r in sorted(d["regles"], key=lambda r: -(r.get("points") or 0)):
        constat = re.sub(r"\s+", " ", r.get("titre") or "").replace("|", "/")[:180]
        if r.get("severite"):
            constat += f" [sévérité {r['severite']}]"
        if r.get("details_n"):
            constat += f" ({r['details_n']} éléments, détail dans l'original)"
        L.append(f"| {r['id']} | {r.get('categorie', '')} | {_s(r.get('points'))} | {constat} |")
    return "\n".join(L) + "\n"


def ecrire_audit(d, src, empreinte, brut):
    outil, date = d["outil"], d["date_audit"]
    dossier = AUDITS / outil / date
    ancien = dossier / "rapport.json"
    if ancien.exists():
        try:
            meme = json.loads(ancien.read_text(encoding="utf-8")).get("sha256") == empreinte
        except (OSError, json.JSONDecodeError):
            meme = False
        if not meme:                                   # deux audits différents le même jour : on garde les deux
            dossier = AUDITS / outil / f"{date}_{NOW[-4:]}"
    d.update({"sha256": empreinte, "fichier_source": src.name, "brut": str(brut.relative_to(SI_ROOT)), "import": NOW,
              "dossier": str(dossier.relative_to(SI_ROOT))})
    d["evolution"] = comparer(precedent(d), d)
    dossier.mkdir(parents=True, exist_ok=True)
    (dossier / "rapport.json").write_text(json.dumps(d, ensure_ascii=False, indent=1), encoding="utf-8")
    rel = str((dossier / "rapport.md").relative_to(SI_ROOT / "20_NORMALISE"))
    ecrire(rel, {"titre": f"Audit {NOMS[outil]} {d.get('domaine') or ''} {date}".replace("  ", " "), "type": "audit",
                 "outil": outil, "date": date, "domaine": d.get("domaine", ""), "score_global": d.get("score_global"),
                 "diffusion": "local"}, markdown_audit(d))
    for f in (dossier / "rapport.json", dossier / "rapport.md"):
        _proprietaire(f)
    return dossier


def importer(outil, fichier, date_forcee, score):
    src = pathlib.Path(fichier).resolve()
    if not src.is_file():
        sys.exit(f"Fichier introuvable : {src}")
    ext = src.suffix.lower()
    formats = {"pingcastle": {".xml": pingcastle_xml, ".html": pingcastle_html, ".htm": pingcastle_html},
               "purpleknight": {".csv": purpleknight_csv, ".html": purpleknight_html, ".htm": purpleknight_html}}
    fn = formats[outil].get(ext)
    if not fn:
        sys.exit(f"{NOMS[outil]} : format {ext or '?'} non pris en charge ({', '.join(formats[outil])})")
    try:
        d = fn(src) if outil == "pingcastle" else fn(src, score)
    except (ValueError, ET.ParseError) as e:
        sys.exit(f"{src.name} : {e}")
    d["date_audit"] = date_forcee or (d.get("date_audit") if DATE_RX.match(d.get("date_audit") or "") else "") \
        or date_fichier(src)
    empreinte, brut = deposer_brut(src, outil)
    dossier = ecrire_audit(d, src, empreinte, brut)
    ev = d.get("evolution")
    journal({"outil": "si-audit", "commande": outil, "fichier": src.name, "sha256": empreinte,
             "dossier": str(dossier.relative_to(SI_ROOT))})
    print(f"{NOMS[outil]} du {d['date_audit']} : score {_s(d.get('score_global'))}, {len(d['regles'])} règles en écart"
          f"{' (analyse HTML partielle)' if d.get('partiel') else ''}")
    if ev:
        print(f"Depuis le {ev['reference']['date_audit']} : {len(ev['nouvelles'])} nouvelles, {len(ev['corrigees'])} "
              f"corrigées, {len(ev['aggravees'])} aggravées, {len(ev['ameliorees'])} améliorées")
    else:
        print("Premier audit importé pour cet outil (pas de comparaison).")
    print(f"Normalisé : {dossier}  (original : {brut})")


# --- SharpHound ---------------------------------------------------------------------------------------------------

# Groupes cibles (suffixe de SID) : Domain Admins, Schema Admins, Enterprise Admins, Administrators
PRIV_SUFFIXES = ("-512", "-518", "-519", "-544")
# Droits d'ACL donnant le contrôle de l'objet visé (approximation des arêtes BloodHound)
DROITS = {"GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns", "AddMember", "AddSelf",
          "ForceChangePassword", "AllExtendedRights", "AddKeyCredentialLink", "WriteSPN", "WriteAccountRestrictions",
          "AddAllowedToAct", "DCSync", "GetChangesAll", "ReadLAPSPassword", "ReadGMSAPassword", "WriteGPLink"}
LIB_SH = {"utilisateurs_actifs": "Utilisateurs actifs",
          "utilisateurs_avec_chemin_vers_admins_domaine": "Utilisateurs actifs avec un chemin vers Domain Admins (estimation)",
          "dont_non_membres_groupes_privilegies": "… dont non membres d'un groupe à privilèges",
          "chemin_universel": "Chemin ouvert à tous les utilisateurs (Everyone / Authenticated Users)",
          "kerberoastables": "Comptes utilisateurs actifs kerberoastables (SPN, hors krbtgt)",
          "kerberoastables_privilegies": "… dont comptes à privilèges",
          "asrep_roastables": "Comptes sans pré-authentification Kerberos (AS-REP)",
          "delegations_non_contraintes_ordinateurs_hors_dc": "Ordinateurs (hors DC) en délégation non contrainte",
          "delegations_non_contraintes_utilisateurs": "Utilisateurs en délégation non contrainte",
          "comptes_privilegies_actifs": "Comptes à privilèges actifs (groupes à privilèges ou adminCount)",
          "comptes_privilegies_sans_protection": "… sans protection (ni Protected Users, ni « sensible, non délégable »)",
          "comptes_privilegies_mdp_sans_expiration": "… avec mot de passe sans expiration"}


def _liste(x):
    return x if isinstance(x, list) else []


def _resultats(x):
    """Champ SharpHound « {Results: [...], Collected: bool} » ou liste simple."""
    return _liste(x.get("Results")) if isinstance(x, dict) else _liste(x)


def _oid(x, cle="ObjectIdentifier"):
    v = x.get(cle) if isinstance(x, dict) else x
    return str(v).upper() if isinstance(v, str) and v else None


def _props(o):
    return o.get("Properties") or {}


def analyser_sharphound(dossier):
    """Calcule des COMPTAGES à partir des JSON SharpHound (aucun nom n'est conservé)."""
    objets, versions = {}, set()
    for f in dossier.rglob("*.json"):
        try:
            j = json.loads(read_text(f))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(j, dict):
            continue
        meta = j.get("meta") or {}
        typ = str(meta.get("type", "")).lower()
        if not typ:
            continue
        if meta.get("version") is not None:
            versions.add(str(meta["version"]))
        donnees = j["data"] if isinstance(j.get("data"), list) else _liste(j.get(typ))
        objets.setdefault(typ, []).extend(x for x in donnees if isinstance(x, dict))
    if not objets:
        raise ValueError("aucun fichier JSON SharpHound reconnu dans l'archive (champ meta.type absent)")

    arcs, membres = {}, {}          # cible -> {sources} : graphe complet / appartenance seule

    def arc(src, cible, graphe=arcs):
        if src and cible and src != cible:
            graphe.setdefault(cible, set()).add(src)

    cibles, groupes_priv, protected, domaines, dc = set(), set(), set(), set(), set()
    utilisateurs, ordinateurs = {}, {}
    for typ, liste in objets.items():
        for o in liste:
            oid = _oid(o)
            if not oid:
                continue
            for a in _liste(o.get("Aces")):
                if isinstance(a, dict) and a.get("RightName") in DROITS:
                    arc(_oid(a, "PrincipalSID"), oid)
            for c in _liste(o.get("ChildObjects")):
                arc(oid, _oid(c))
            for lien in _liste(o.get("Links")):
                arc(_oid(lien, "GUID"), oid)
            for d in _liste(o.get("AllowedToDelegate")):
                arc(oid, _oid(d))
            for d in _liste(o.get("AllowedToAct")):
                arc(_oid(d), oid)
            if o.get("PrimaryGroupSID"):
                arc(oid, _oid(o, "PrimaryGroupSID"))
                arc(oid, _oid(o, "PrimaryGroupSID"), membres)
            if typ == "groups":
                for m in _liste(o.get("Members")):
                    arc(_oid(m), oid)
                    arc(_oid(m), oid, membres)
                if oid.endswith(PRIV_SUFFIXES):
                    cibles.add(oid)
                    groupes_priv.add(oid)
                if oid.endswith("-525"):
                    protected.add(oid)
            elif typ == "domains":
                cibles.add(oid)
                domaines.add(oid)
            elif typ == "users":
                utilisateurs[oid] = o
            elif typ == "computers":
                ordinateurs[oid] = o
                for r in _resultats(o.get("LocalAdmins")):
                    arc(_oid(r), oid)
                for g in _liste(o.get("LocalGroups")):
                    if (_oid(g) or "").endswith("-544"):
                        for r in _resultats(g.get("Results")):
                            arc(_oid(r), oid)
                for champ in ("Sessions", "PrivilegedSessions", "RegistrySessions"):
                    for s in _resultats(o.get(champ)):
                        arc(oid, _oid(s, "UserSID"))
                if str(o.get("PrimaryGroupSID", "")).endswith("-516"):
                    dc.add(oid)
    for c in dc:                                    # contrôler un DC = contrôler le domaine
        for d in domaines:
            arc(c, d)

    def remonter(depart, graphe):
        vus, file = set(depart), deque(depart)
        while file:
            n = file.popleft()
            for s in graphe.get(n, ()):
                if s not in vus:
                    vus.add(s)
                    file.append(s)
        return vus

    atteints = remonter(cibles, arcs)
    membres_priv = remonter(groupes_priv, membres)
    membres_proteges = remonter(protected, membres)
    universel = any(n.endswith(("S-1-1-0", "S-1-5-11")) for n in atteints)
    actifs = {k: u for k, u in utilisateurs.items() if _props(u).get("enabled")}
    avec_chemin = set(actifs) if universel else {k for k in actifs if k in atteints}
    admins = {k for k, u in actifs.items() if k in membres_priv or _props(u).get("admincount")}
    kerb = {k for k, u in actifs.items() if _props(u).get("hasspn")
            and not str(_props(u).get("name", "")).upper().startswith("KRBTGT")}
    comptages = {
        "utilisateurs_actifs": len(actifs),
        "utilisateurs_avec_chemin_vers_admins_domaine": len(avec_chemin),
        "dont_non_membres_groupes_privilegies": len(avec_chemin - admins),
        "chemin_universel": universel,
        "kerberoastables": len(kerb),
        "kerberoastables_privilegies": len(kerb & admins),
        "asrep_roastables": sum(1 for u in actifs.values() if _props(u).get("dontreqpreauth")),
        "delegations_non_contraintes_ordinateurs_hors_dc": sum(
            1 for k, o in ordinateurs.items() if k not in dc and _props(o).get("unconstraineddelegation")
            and _props(o).get("enabled", True)),
        "delegations_non_contraintes_utilisateurs": sum(1 for u in actifs.values()
                                                        if _props(u).get("unconstraineddelegation")),
        "comptes_privilegies_actifs": len(admins),
        "comptes_privilegies_sans_protection": sum(1 for k in admins if k not in membres_proteges
                                                   and not _props(actifs[k]).get("sensitive")),
        "comptes_privilegies_mdp_sans_expiration": sum(1 for k in admins if _props(actifs[k]).get("pwdneverexpires")),
    }
    noms_dom = sorted(str(_props(o).get("name", "")) for o in objets.get("domains", []) if _props(o).get("name"))
    return {"outil": "sharphound", "domaine": ", ".join(noms_dom), "version_format": sorted(versions),
            "objets": {t: len(v) for t, v in sorted(objets.items())}, "comptages": comptages,
            "methode": "estimation simplifiée (appartenance, ACL de contrôle, admin local, sessions, délégations, "
                       "liens GPO, contenance) : à confirmer dans BloodHound sur l'archive restreinte"}


def markdown_sh(d):
    ev = d.get("evolution") or {}
    deltas = ev.get("deltas", {})
    L = [f"# Synthèse SharpHound — {d.get('domaine') or 'domaine ?'} — {d['date_audit']}", "",
         "> Synthèse chiffrée SANS détail exploitable (aucun nom de compte, de machine ni de chemin). L'archive "
         "d'origine est une carte d'attaque : elle reste en zone restreinte (root, non indexée) et s'analyse "
         "hors ligne dans BloodHound.", "",
         f"- Méthode : {d['methode']}",
         f"- Objets lus : " + ", ".join(f"{k} {v}" for k, v in d["objets"].items()),
         f"- Référence de comparaison : {ev['reference']['date_audit'] if ev else 'aucune (premier import)'}", "",
         "| Indicateur | Valeur | Évolution |", "|---|---|---|"]
    for k, v in d["comptages"].items():
        val = ("oui" if v else "non") if isinstance(v, bool) else str(v)
        dv = deltas.get(k)
        L.append(f"| {LIB_SH.get(k, k)} | {val} | {f'{dv:+d}' if isinstance(dv, int) and dv else '—'} |")
    return "\n".join(L) + "\n"


def sharphound(fichier, date_forcee):
    if os.geteuid() != 0:
        sys.exit("SharpHound = carte d'attaque : import réservé à root → sudo si-audit sharphound <archive.zip>")
    src = pathlib.Path(fichier).resolve()
    if not src.is_file() or src.suffix.lower() != ".zip":
        sys.exit(f"Archive SharpHound .zip introuvable : {src}")
    ancien_umask = os.umask(0o077)
    try:
        if not RESTREINT.exists():
            RESTREINT.mkdir(mode=0o750)
            try:
                shutil.chown(RESTREINT, user="root", group="si-ia")
            except (LookupError, OSError):
                pass
        zone = RESTREINT / "sharphound" / NOW
        zone.mkdir(parents=True, exist_ok=True)
        os.chmod(RESTREINT / "sharphound", 0o700)
        shutil.copy2(src, zone / src.name)
        os.chmod(zone / src.name, 0o600)
        empreinte = sha256_file(src)
        (zone / "MANIFEST-depot.json").write_text(json.dumps(
            {"fichier": src.name, "sha256": empreinte, "octets": src.stat().st_size, "depose": NOW}, indent=2))
        work = pathlib.Path(tempfile.mkdtemp(prefix="si-audit-sh-"))
        try:
            try:
                shutil.unpack_archive(str(src), str(work), "zip")
            except Exception as e:  # noqa: BLE001 (archive chiffrée, corrompue…)
                sys.exit(f"Archive illisible (chiffrée avec --zippassword ? corrompue ?) : {type(e).__name__}. "
                         f"Elle est néanmoins conservée en zone restreinte : {zone}")
            d = analyser_sharphound(work)
        except ValueError as e:
            sys.exit(f"{src.name} : {e} (archive conservée en zone restreinte : {zone})")
        finally:
            shutil.rmtree(work, ignore_errors=True)
    finally:
        os.umask(ancien_umask)
    d["date_audit"] = date_forcee or date_fichier(src)
    dossier = AUDITS / "sharphound" / d["date_audit"]
    if (dossier / "synthese.json").exists():
        try:
            meme = json.loads((dossier / "synthese.json").read_text(encoding="utf-8")).get("sha256") == empreinte
        except (OSError, json.JSONDecodeError):
            meme = False
        if not meme:
            dossier = AUDITS / "sharphound" / f"{d['date_audit']}_{NOW[-4:]}"
    d.update({"sha256": empreinte, "import": NOW, "dossier": str(dossier.relative_to(SI_ROOT)),
              "zone_restreinte": str(zone.relative_to(SI_ROOT))})
    prec = precedent(d)
    if prec:
        a = prec.get("comptages", {})
        d["evolution"] = {"reference": {"date_audit": prec.get("date_audit"), "dossier": prec.get("dossier")},
                          "deltas": {k: v - a[k] for k, v in d["comptages"].items()
                                     if type(v) is int and type(a.get(k)) is int}}
    else:
        d["evolution"] = None
    dossier.mkdir(parents=True, exist_ok=True)
    (dossier / "synthese.json").write_text(json.dumps(d, ensure_ascii=False, indent=1), encoding="utf-8")
    rel = str((dossier / "synthese.md").relative_to(SI_ROOT / "20_NORMALISE"))
    ecrire(rel, {"titre": f"Synthèse SharpHound {d['date_audit']}", "type": "audit", "outil": "sharphound",
                 "date": d["date_audit"], "domaine": d.get("domaine", ""), "diffusion": "local"}, markdown_sh(d))
    for f in (dossier / "synthese.json", dossier / "synthese.md"):
        _proprietaire(f)
    journal({"outil": "si-audit", "commande": "sharphound", "sha256": empreinte, "dossier": d["dossier"]})
    c = d["comptages"]
    print(f"SharpHound du {d['date_audit']} : {c['utilisateurs_avec_chemin_vers_admins_domaine']} utilisateurs avec "
          f"chemin vers DA (estimation), {c['kerberoastables']} kerberoastables, "
          f"{c['delegations_non_contraintes_ordinateurs_hors_dc']} délégations non contraintes (hors DC), "
          f"{c['comptes_privilegies_sans_protection']} comptes à privilèges sans protection")
    print(f"Archive en zone restreinte : {zone}  ;  synthèse indexable : {dossier}")


# --- consultation -------------------------------------------------------------------------------------------------

def resume(outil=""):
    """Texte court : dernier audit de chaque outil + évolution (utilisé par l'outil MCP audit_summary)."""
    blocs = []
    for o in ([outil] if outil else OUTILS):
        hist = charger(o)
        if not hist:
            blocs.append(f"{NOMS[o]} : aucun audit importé (si-audit {o} <fichier>).")
            continue
        d, ev = hist[-1], hist[-1].get("evolution") or {}
        if o == "sharphound":
            L = [f"{NOMS[o]} du {d.get('date_audit')} — {d.get('domaine') or 'domaine ?'} (synthèse sans détail ; "
                 f"archive en zone restreinte, analyse détaillée dans BloodHound hors ligne) :"]
            for k, v in (d.get("comptages") or {}).items():
                dv = (ev.get("deltas") or {}).get(k)
                val = ("oui" if v else "non") if isinstance(v, bool) else v
                L.append(f"  - {LIB_SH.get(k, k)} : {val}" + (f" ({dv:+d})" if isinstance(dv, int) and dv else ""))
            if ev:
                L.append(f"  évolution calculée depuis le {ev['reference']['date_audit']}")
        else:
            unite = "/100 (0 = meilleur)" if d.get("sens") == "plus_bas_meilleur" else " % (100 = meilleur)"
            L = [f"{NOMS[o]} du {d.get('date_audit')} — {d.get('domaine') or 'domaine ?'} : score "
                 f"{_s(d.get('score_global'))}{unite} ; {len(d.get('regles', []))} règles en écart"
                 f"{' (analyse HTML partielle)' if d.get('partiel') else ''}"]
            L.append("  historique : " + " ; ".join(f"{h.get('date_audit')} = {_s(h.get('score_global'))}"
                                                    for h in hist[-6:]))
            top = sorted(d.get("regles", []), key=lambda r: -(r.get("points") or 0))[:8]
            if top:
                L.append("  principaux écarts : " + " ; ".join(f"{r['id']} ({_s(r.get('points'))})" for r in top))
            if ev:
                tend = f" ; tendance {ev['tendance']} ({ev['delta_score']:+d})" if "delta_score" in ev else ""
                L.append(f"  depuis le {ev['reference']['date_audit']} : {len(ev['nouvelles'])} nouvelles, "
                         f"{len(ev['corrigees'])} corrigées, {len(ev['aggravees'])} aggravées, "
                         f"{len(ev['ameliorees'])} améliorées{tend}")
                for k in ("nouvelles", "corrigees", "aggravees"):
                    if ev[k]:
                        L.append(f"    {k} : {', '.join(ev[k][:15])}")
            L.append(f"  détail (diffusion local) : {d.get('dossier')}/rapport.md")
        blocs.append("\n".join(L))
    return "\n\n".join(blocs)


def liste():
    for o in OUTILS:
        for d in charger(o):
            n = (f"{len(d.get('regles', []))} règles" if o != "sharphound"
                 else f"{(d.get('comptages') or {}).get('utilisateurs_avec_chemin_vers_admins_domaine', '?')} chemins")
            print(f"{o:13} {d.get('date_audit')}  score {_s(d.get('score_global')):>4}  {n:>12}  {d.get('dossier')}")


def main():
    ap = argparse.ArgumentParser(prog="si-audit", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("commande", choices=["pingcastle", "purpleknight", "sharphound", "liste", "dernier"])
    ap.add_argument("fichier", nargs="?", default="", help="rapport à importer (ou outil pour « dernier »)")
    ap.add_argument("--date", default="", help="date de l'audit AAAA-MM-JJ (sinon lue dans le rapport ou le nom)")
    ap.add_argument("--score", type=int, help="Purple Knight : score global (%%) s'il n'est pas dans l'export")
    a = ap.parse_args()
    if a.date and not DATE_RX.match(a.date):
        sys.exit("--date : format AAAA-MM-JJ attendu")
    if a.commande == "liste":
        liste()
    elif a.commande == "dernier":
        if a.fichier and a.fichier not in OUTILS:
            sys.exit(f"Outil inconnu : {a.fichier} ({', '.join(OUTILS)})")
        print(resume(a.fichier))
    elif not a.fichier:
        sys.exit(f"Fichier à importer manquant : si-audit {a.commande} <fichier>")
    elif a.commande == "sharphound":
        sharphound(a.fichier, a.date)
    else:
        importer(a.commande, a.fichier, a.date, a.score)
        print("Étape suivante : si-ingest")


if __name__ == "__main__":
    main()
