"""si-trier : tri automatique du dossier « Éléments supplémentaires » vers la base de connaissances.

  si-trier [dossier]                 SIMULATION (par défaut) : affiche le plan de rangement, ne modifie rien dans la
                                     base (seuls le rapport et le cache de conversion expurgée sont écrits)
  si-trier [dossier] --appliquer     exécute le plan (imports), puis lancer « si-ingest »
  si-trier --etat                    dernier rapport et fichiers « à classer »

Dossier par défaut : $SI_ROOT/depot/elements-supplementaires (y copier le dossier « Elements supplementaires »
alimenté au fil de l'eau par l’administrateur). Chaque fichier est reconnu puis confié à l'import adapté :
conversations Claude / claude.ai / ChatGPT, corpus C:\\Donnees, collectes du SI, audits PingCastle / Purple Knight,
documents (PDF, Office, Markdown, texte : catégorie proposée par le modèle local), configurations, schémas.
Les originaux ne sont jamais modifiés ni supprimés ; un fichier déjà traité (même empreinte) est ignoré.
Les fichiers sensibles (clés, certificats, coffres, sauvegardes de configuration complètes) sont REFUSÉS
et signalés : ils vont dans la zone secrets à la main, jamais dans la base.
Rapport : 99_ADMIN/tri/rapport-<date>.md ; état : 99_ADMIN/tri/etat.sqlite.
"""
import datetime as dt
import json
import pathlib
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import zipfile

from common import SI_ROOT, chat, read_text, sha256_file

DEPOT = SI_ROOT / "depot" / "elements-supplementaires"
ADM = SI_ROOT / "99_ADMIN" / "tri"
CATEGORIES = ["architecture", "actifs", "procedures", "decisions", "incidents", "evolutions", "conformite", "divers"]
SENSIBLE = re.compile(r"\.(pem|key|p12|pfx|kdbx|keytab|ovpn|bin|jks|ppk)$|(^|[\\/])id_(rsa|ed25519|ecdsa)$|\.credentials", re.I)
# un nom évoquant un secret n'est pas refusé d'office (ex. « Politique mots de passe.docx ») : vérification humaine
A_VERIFIER = re.compile(r"mot[s]?[-_ ]de[-_ ]passe|password|passwd|secret|identifiants|credentials|psk|cl[ée]s?[-_ ]api", re.I)
DOCS = {".pdf", ".docx", ".doc", ".odt", ".rtf", ".xlsx", ".xls", ".ods", ".pptx", ".ppt", ".odp", ".md", ".txt",
        ".html", ".htm", ".msg", ".eml", ".csv", ".vsdx"}
CONFIG = {".conf", ".cfg", ".cli", ".rsc"}
SCHEMAS = {".png", ".jpg", ".jpeg", ".gif", ".svg", ".drawio", ".vsd", ".bmp", ".webp"}
SCRIPTS = {".ps1", ".psm1", ".psd1", ".sh", ".py", ".bat", ".cmd", ".sql", ".yml", ".yaml", ".json", ".xml", ".reg"}


def noms_archive(p):
    """Liste des fichiers d'une archive zip/tar (sans l'extraire)."""
    try:
        if zipfile.is_zipfile(p):
            with zipfile.ZipFile(p) as z:
                return [n.replace("\\", "/") for n in z.namelist()]
        if tarfile.is_tarfile(p):
            with tarfile.open(p) as t:
                return t.getnames()
    except (OSError, zipfile.BadZipFile, tarfile.TarError):
        pass
    return []


def lire_dans_archive(p, nom, limite=200000):
    try:
        if zipfile.is_zipfile(p):
            with zipfile.ZipFile(p) as z:
                vrai = next(n for n in z.namelist() if n.replace("\\", "/") == nom)
                with z.open(vrai) as f:
                    return f.read(limite).decode("utf-8", "replace")
        with tarfile.open(p) as t:
            f = t.extractfile(nom)
            return f.read(limite).decode("utf-8", "replace") if f else ""
    except (OSError, StopIteration, KeyError, zipfile.BadZipFile, tarfile.TarError):
        return ""


def classer_archive(p):
    noms = noms_archive(p)
    bas = [n.lower() for n in noms]
    base = lambda n: n.rsplit("/", 1)[-1]
    if any(base(n) == "MANIFEST.json" for n in noms):
        return "collecte", ["si-import", "collecte", str(p)], "archive Collect-Tout (MANIFEST.json)"
    if any(b.endswith("conversations.json") for b in bas):
        nom = next(n for n in noms if n.lower().endswith("conversations.json"))
        tete = lire_dans_archive(p, nom, 20000)
        if '"chat_messages"' in tete:
            return "claude-ai", ["si-import", "claude-ai", str(p)], "export claude.ai"
        if '"mapping"' in tete:
            return "chatgpt", ["si-import", "chatgpt", str(p)], "export ChatGPT"
    if any(base(b) == "manifest.json" for b in bas) and any("/projects/" in b or b.startswith("projects/") or "/.claude/" in b for b in bas):
        return "claude-code", ["si-import", "claude", str(p)], "collecte Claude Code (Collect-ClaudeData)"
    if any(re.search(r"(^|/)dc/", b) for b in bas) and "dc-corpus" in p.name.lower():
        return "dc", ["si-import", "dc", str(p)], "corpus C:\\Donnees (Collect-DC-Corpus)"
    if any(re.search(r"_(computers|users|groups|domains)\.json$", b) for b in bas):
        return "sharphound", ["sudo", "si-audit", "sharphound", str(p)], "collecte SharpHound → zone restreinte (sudo)"
    return "a-classer", None, f"archive non reconnue ({len(noms)} fichiers)"


def classer(p):
    """Renvoie (type, commande ou None, motif)."""
    n, ext = p.name.lower(), p.suffix.lower()
    if SENSIBLE.search(str(p)):
        return "refuse", None, "fichier sensible (clé, certificat, coffre) : zone secrets à la main, jamais dans la base"
    if A_VERIFIER.search(p.name):
        return "a-verifier", None, "nom évoquant un secret : vérifier à la main (politique = OK via « si-import doc », liste de mots de passe = zone secrets)"
    if n.endswith((".zip", ".tar.gz", ".tgz", ".tar")):
        return classer_archive(p)
    if re.match(r"ad_hc_.*\.(xml|html)$", n) or "pingcastle" in n:
        return "pingcastle", ["si-audit", "pingcastle", str(p)], "rapport PingCastle"
    if "purple" in n and ext in {".csv", ".html", ".htm", ".pdf"}:
        return "purpleknight", ["si-audit", "purpleknight", str(p)], "rapport Purple Knight"
    if ext in CONFIG or re.search(r"running-config|\.conf\.txt$", n):
        return "configuration", ["si-import", "config", str(p)], "configuration d'équipement (expurgée à l'import)"
    if ext in SCHEMAS:
        return "schema", None, "schéma / image : copié dans depot/schemas (non indexé ; décrire dans un .md à côté si utile)"
    if ext in DOCS or ext in SCRIPTS:
        return "document", None, "document à indexer (catégorie proposée par le modèle local)"
    return "a-classer", None, f"type inconnu ({ext or 'sans extension'})"


def categorie(p):
    """Catégorie documentaire : mots-clés d'abord, modèle local ensuite (réponse contrainte)."""
    n = p.name.lower()
    regles = [("procedures", r"proc[ée]dure|mode[-_ ]op|guide|tuto|how[-_ ]?to|installation|checklist"),
              ("incidents", r"incident|panne|post[-_ ]?mortem|rex|crash"),
              ("conformite", r"iso|27001|soa|audit|rgpd|conformit|politique|pssi|charte"),
              ("architecture", r"archi|sch[ée]ma|topolog|r[ée]seau|vlan|plan[-_ ]adress"),
              ("decisions", r"d[ée]cision|adr|arbitrage|compte[-_ ]rendu|cr[-_ ]"),
              ("evolutions", r"projet|roadmap|[ée]volution|migration|plan[-_ ]d.action"),
              ("actifs", r"inventaire|registre|fiche|serveur|switch|firewall|fortigate|aruba|esxi")]
    for cat, rx in regles:
        if re.search(rx, n):
            return cat, "nom de fichier"
    extrait = ""
    if p.suffix.lower() in {".md", ".txt", ".csv", ".html", ".htm"} | SCRIPTS:
        extrait = read_text(p, 4000)[:2500]
    else:
        # PDF, Office… : sans extrait, le modèle ne voit que le nom et répond au hasard. Conversion expurgée mise en
        # cache (60_INDEX/conversions, par empreinte) : « si-import doc » la réutilise ensuite sans reconvertir.
        try:
            import si_convert
            if p.suffix.lower() in si_convert.CONV_EXT and si_convert.autorise(p):
                extrait = si_convert.convertir(p)["texte"][:2500]
        except Exception:  # noqa: BLE001 - conversion impossible : classement sur le nom seul
            pass
    try:
        rep = chat([{"role": "system", "content": "Tu classes des documents d'un service informatique. Réponds par UN seul mot parmi : "
                     + ", ".join(CATEGORIES) + "."},
                    {"role": "user", "content": f"Nom : {p.name}\nExtrait :\n{extrait or '(binaire, pas d’extrait)'}"}],
                   num_predict=8).strip().lower()
        # « Procédures. » → procedures (les catégories sont sans accent)
        mot = re.sub(r"[^a-z]", "", rep.split()[0].replace("é", "e").replace("è", "e")) if rep else ""
        if mot in CATEGORIES:
            return mot, "modèle local"
    except Exception:  # noqa: BLE001 - modèle indisponible : repli
        pass
    return "divers", "défaut"


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    appliquer, etat = "--appliquer" in sys.argv, "--etat" in sys.argv
    ADM.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(ADM / "etat.sqlite")
    db.execute("create table if not exists f(sha text primary key, chemin text, type text, resultat text, date text)")
    if etat:
        derniers = sorted(ADM.glob("rapport-*.md"))
        print(derniers[-1].read_text(encoding="utf-8") if derniers else "Aucun rapport.")
        return
    racine = pathlib.Path(args[0]) if args else DEPOT
    if not racine.exists():
        sys.exit(f"Dossier introuvable : {racine}")
    lignes, compte = [], {}
    for p in sorted(x for x in racine.rglob("*") if x.is_file() and not x.name.startswith(("~$", ".")) and x.suffix != ".sha256"):
        h = sha256_file(p)
        deja = db.execute("select type, resultat from f where sha=?", (h,)).fetchone()
        if deja and deja[1].startswith("ok"):
            compte["deja"] = compte.get("deja", 0) + 1
            continue
        typ, cmd, motif = classer(p)
        if typ == "document":
            cat, source = categorie(p)
            cmd = ["si-import", "doc", str(p), "--categorie", cat]
            motif += f" → {cat} ({source})"
        compte[typ] = compte.get(typ, 0) + 1
        resultat = "simulation"
        if appliquer:
            if typ == "schema":
                dest = SI_ROOT / "depot" / "schemas" / p.relative_to(racine)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, dest)
                resultat = f"ok copié dans {dest.relative_to(SI_ROOT)}"
            elif cmd and cmd[0] == "sudo":
                resultat = "en attente : commande root à lancer à la main → " + " ".join(cmd)
            elif cmd:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=7200)
                # dernière ligne utile (le bilan), pas « Étape suivante : si-ingest » ; les échecs partiels de
                # conversion (« [!!] », code 0) sont signalés aussi
                bilan = [l for l in r.stdout.strip().splitlines() if not l.startswith("Étape suivante")] or [""]
                alertes = " ".join(l for l in r.stderr.splitlines() if l.startswith("[!!]"))[-200:]
                resultat = ("ok " if r.returncode == 0 else f"échec (code {r.returncode}) ") + bilan[-1][:200] + \
                           (" " + r.stderr.strip()[-200:] if r.returncode else (" " + alertes if alertes else ""))
            else:
                resultat = "à classer à la main"
            db.execute("insert or replace into f values(?,?,?,?,?)",
                       (h, str(p), typ, resultat, dt.datetime.now().isoformat(timespec="seconds")))
            db.commit()
        lignes.append(f"| `{p.relative_to(racine)}` | {typ} | {motif} | {' '.join(cmd) if cmd else '—'} | {resultat} |")
    titre = "Plan de tri (SIMULATION — rien n'a été modifié)" if not appliquer else "Tri appliqué"
    rapport = (f"---\ntitre: {titre}\ndate: {dt.date.today()}\ndiffusion: local\n---\n# {titre} — {racine}\n\n"
               f"Synthèse : {json.dumps(compte, ensure_ascii=False)}\n\n"
               "| Fichier | Type | Motif | Commande | Résultat |\n|---|---|---|---|---|\n" + "\n".join(lignes) + "\n\n"
               + ("Étape suivante : `si-ingest`.\n" if appliquer else "Pour exécuter : `si-trier --appliquer`.\n")
               + "Fichiers « refuse » : ne jamais les mettre dans la base ; zone secrets (`$SI_SECRETS`) à la main si besoin.\n")
    f = ADM / f"rapport-{dt.datetime.now():%Y%m%d-%H%M}.md"
    f.write_text(rapport, encoding="utf-8")
    print(rapport)
    print(f"Rapport : {f}")


if __name__ == "__main__":
    main()
