"""si-import : import des données collectées vers la base (brut immuable + version normalisée expurgée).

  si-import claude   <archive|dossier>   données Claude Code d'une machine (Collect-ClaudeData.ps1 / collect-claude-data.sh)
  si-import claude-ai <archive|dossier>  export claude.ai (Paramètres > Confidentialité > Exporter les données)
  si-import chatgpt  <archive|dossier>   export ChatGPT (Paramètres > Gestion des données > Exporter)
  si-import dc       <archive|dossier>   corpus C:\\Donnees (Collect-DC-Corpus.ps1)
  si-import doc      <fichier|dossier> [--categorie procedures|architecture|actifs|decisions|incidents|evolutions|
                     conformite|constructeurs|divers] [--diffusion local|cloud-ok] [--site sa|sb|sc|site-d] [--titre "…"]
                     documents PDF/DOCX/XLSX/PPTX/ODT/ODS/ODP/RTF/MSG/EML/VSDX, et texte (MD, TXT, CSV, scripts…) :
                     brut dans 10_BRUT/docs,
                     Markdown expurgé avec front-matter dans 20_NORMALISE/docs/<categorie>/ (docs/documents.md)

L'archive d'origine est déposée intacte dans 10_BRUT (avec empreinte), puis convertie en Markdown expurgé
dans 20_NORMALISE. Lancer ensuite « si-ingest ».
"""
import atexit
import datetime as dt
import json
import pathlib
import re
import shutil
import sys
import tempfile

from common import SI_ROOT, read_text, sha256_file
from redact import redact

NOW = dt.datetime.now().strftime("%Y%m%d-%H%M")
TEXTE = {".md", ".txt", ".json", ".csv", ".ps1", ".psm1", ".psd1", ".sh", ".py", ".xml", ".yaml", ".yml", ".log",
         ".html", ".htm", ".sql", ".bat", ".cmd", ".reg", ".ini", ".cfg"}


def slug(s, n=80):
    s = re.sub(r"[^\w.-]+", "-", str(s), flags=re.U).strip("-")
    return (s or "sans-titre")[:n]


def deposer(src, famille):
    """Copie l'archive brute dans 10_BRUT/<famille>/<date>/ et renvoie un dossier de travail décompressé."""
    src = pathlib.Path(src).resolve()
    dest = SI_ROOT / "10_BRUT" / famille / NOW
    dest.mkdir(parents=True, exist_ok=True)
    if src.is_file():
        shutil.copy2(src, dest / src.name)
        (dest / "MANIFEST-depot.json").write_text(json.dumps(
            {"fichier": src.name, "sha256": sha256_file(src), "octets": src.stat().st_size, "depose": NOW}, indent=2))
        work = pathlib.Path(tempfile.mkdtemp(prefix="si-import-"))
        atexit.register(shutil.rmtree, work, True)   # copie décompressée NON expurgée : supprimée en fin d'import
        shutil.unpack_archive(str(src), str(work))
        # les zip de Windows PowerShell 5.1 (Compress-Archive) stockent les chemins avec « \ » : on reconstruit l'arborescence
        for f in list(work.iterdir()):
            if "\\" in f.name:
                cible = work.joinpath(*[x for x in f.name.split("\\") if x])
                cible.parent.mkdir(parents=True, exist_ok=True)
                f.rename(cible)
        return work, dest
    shutil.copytree(src, dest / src.name, dirs_exist_ok=True)
    return src, dest


def ecrire(rel, entete, corps):
    texte, n = redact(corps)
    p = SI_ROOT / "20_NORMALISE" / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    fm = "---\n" + "".join(f"{k}: {json.dumps(v, ensure_ascii=False)}\n" for k, v in entete.items()) + "---\n\n"
    p.write_text(fm + texte, encoding="utf-8")
    return n


def bloc_texte(c, lim_outil=600):
    """Rend le contenu d'un message (chaîne ou liste de blocs Anthropic)."""
    if isinstance(c, str):
        return c
    out = []
    for b in c or []:
        t = b.get("type")
        if t == "text":
            out.append(b.get("text", ""))
        elif t == "tool_use":
            out.append(f"🔧 `{b.get('name')}` {json.dumps(b.get('input'), ensure_ascii=False)[:lim_outil]}")
        elif t == "tool_result":
            r = b.get("content")
            r = r if isinstance(r, str) else " ".join(x.get("text", "") for x in r or [] if isinstance(x, dict))
            out.append(f"↳ résultat : {r[:lim_outil]}{' …' if len(r) > lim_outil else ''}")
    return "\n".join(out)


def claude_code(src):
    work, dest = deposer(src, "claude-code")
    man = next(work.rglob("manifest.json"), None)
    hote = json.loads(read_text(man)).get("hote", "inconnu") if man else "inconnu"
    n_conv = n_sec = n_mem = 0
    for f in work.rglob("*.jsonl"):
        if "projects" not in f.parts:
            continue
        projet = f.parent.name
        lignes, debut, titre = [], None, ""
        for l in read_text(f).splitlines():
            try:
                e = json.loads(l)
            except json.JSONDecodeError:
                continue
            if e.get("type") == "summary" and not titre:
                titre = e.get("summary", "")
            if e.get("type") not in ("user", "assistant") or e.get("isSidechain"):
                continue
            m = e.get("message") or {}
            txt = bloc_texte(m.get("content")).strip()
            if not txt:
                continue
            debut = debut or e.get("timestamp", "")
            qui = "Utilisateur" if e["type"] == "user" else "Claude"
            lignes.append(f"### {qui} — {e.get('timestamp', '')[:19]}\n{txt}\n")
        if not lignes:
            continue
        n_sec += ecrire(f"conversations/claude-code/{slug(hote)}/{slug(projet)}/{f.stem}.md",
                        {"titre": titre or f"Session Claude Code {f.stem[:8]}", "type": "conversation",
                         "outil": "claude-code", "hote": hote, "projet": projet, "date": (debut or "")[:10],
                         "diffusion": "local"}, "\n".join(lignes))
        n_conv += 1
    for f in work.rglob("*.md"):
        if "memory" in f.parts or f.name.upper() == "CLAUDE.MD" or {"agents", "commands", "skills"} & set(f.parts):
            sous = "memoire-claude" if "memory" in f.parts else "consignes-claude"
            proj = f.parent.parent.name if "memory" in f.parts else f.parent.name
            n_sec += ecrire(f"{sous}/{slug(hote)}/{slug(proj)}/{f.name}",
                            {"titre": f.stem, "type": sous, "hote": hote, "diffusion": "local"}, read_text(f))
            n_mem += 1
    return f"{n_conv} conversations, {n_mem} fiches mémoire/consignes, {n_sec} secrets expurgés (brut : {dest})"


def claude_ai(src):
    work, dest = deposer(src, "claude-ai")
    n = sec = 0
    for f in work.rglob("conversations.json"):
        for c in json.loads(read_text(f)):
            msgs = []
            for m in c.get("chat_messages", []):
                t = m.get("text") or bloc_texte(m.get("content"))
                if t:
                    msgs.append(f"### {'Utilisateur' if m.get('sender') == 'human' else 'Claude'} — {m.get('created_at', '')[:19]}\n{t}\n")
            if msgs:
                d = (c.get("created_at") or "")[:10]
                sec += ecrire(f"conversations/claude-ai/{d[:7]}/{d}_{slug(c.get('name'))}_{c.get('uuid', '')[:8]}.md",
                              {"titre": c.get("name") or "Sans titre", "type": "conversation", "outil": "claude.ai",
                               "date": d, "diffusion": "local"}, "\n".join(msgs))
                n += 1
    return f"{n} conversations claude.ai, {sec} secrets expurgés (brut : {dest})"


def chatgpt(src):
    work, dest = deposer(src, "chatgpt")
    n = sec = 0
    for f in work.rglob("conversations.json"):
        for c in json.loads(read_text(f)):
            mp, node, fil = c.get("mapping") or {}, c.get("current_node"), []
            while node and node in mp:                  # fil principal : du dernier message vers la racine
                fil.append(mp[node])
                node = mp[node].get("parent")
            msgs = []
            for nd in reversed(fil):
                m = nd.get("message") or {}
                role = (m.get("author") or {}).get("role")
                parts = [p for p in (m.get("content") or {}).get("parts") or [] if isinstance(p, str) and p.strip()]
                if role in ("user", "assistant") and parts:
                    ts = dt.datetime.fromtimestamp(m.get("create_time") or 0).isoformat(timespec="seconds")
                    msgs.append(f"### {'Utilisateur' if role == 'user' else 'ChatGPT'} — {ts}\n" + "\n".join(parts) + "\n")
            if msgs:
                d = dt.datetime.fromtimestamp(c.get("create_time") or 0).date().isoformat()
                sec += ecrire(f"conversations/chatgpt/{d[:7]}/{d}_{slug(c.get('title'))}.md",
                              {"titre": c.get("title") or "Sans titre", "type": "conversation", "outil": "chatgpt",
                               "date": d, "diffusion": "local"}, "\n".join(msgs))
                n += 1
    return f"{n} conversations ChatGPT, {sec} secrets expurgés (brut : {dest})"


def corpus_dc(src):
    work, dest = deposer(src, "dc")
    n = sec = 0
    racine = next((p for p in work.rglob("DC") if p.is_dir()), work)
    for f in racine.rglob("*"):
        if f.is_file() and f.suffix.lower() in TEXTE and f.stat().st_size <= 5 * 1024 * 1024:
            rel = f.relative_to(racine)
            sec += ecrire(f"dc/{rel.with_suffix(rel.suffix + '.md') if f.suffix.lower() != '.md' else rel}",
                          {"titre": f.name, "type": "fichier-dc", "chemin_origine": f"C:\\Donnees\\{rel}".replace("/", "\\"),
                           "date": dt.date.fromtimestamp(f.stat().st_mtime).isoformat(), "diffusion": "local"},
                          read_text(f) if f.suffix.lower() == ".md" else f"```{f.suffix.lstrip('.')}\n{read_text(f)}\n```")
            n += 1
    return f"{n} fichiers de C:\\Donnees normalisés, {sec} secrets expurgés (brut : {dest})"


CATEGORIES = ("procedures", "architecture", "actifs", "decisions", "incidents", "evolutions", "conformite",
              "constructeurs", "divers")


def documents(argv):
    import argparse

    import si_convert
    ap = argparse.ArgumentParser(prog="si-import doc")
    ap.add_argument("source")
    ap.add_argument("--categorie", default="divers", choices=CATEGORIES)
    ap.add_argument("--diffusion", default="local", choices=("local", "cloud-ok"))
    ap.add_argument("--site", default="", choices=("", "sa", "sb", "sc", "site-d"))
    ap.add_argument("--titre", default="")
    a = ap.parse_args(argv)
    src = pathlib.Path(a.source).resolve()
    if not src.exists():
        sys.exit(f"Introuvable : {src}")
    fichiers = [src] if src.is_file() else sorted(f for f in src.rglob("*") if f.is_file())
    retenus, ignores = [], []
    for f in fichiers:
        # bureautique (si_convert) ou texte (Markdown, .txt, scripts… : proposés par si-trier), jamais une zone interdite
        if (f.suffix.lower() in si_convert.CONV_EXT | TEXTE and si_convert.autorise(f)
                and not (f.suffix.lower() in TEXTE and f.stat().st_size > 5 * 1024 * 1024)):
            retenus.append(f)
        else:
            ignores.append(f.name)
    if not retenus:
        sys.exit(f"Aucun document convertible (formats : {', '.join(sorted(si_convert.CONV_EXT | TEXTE))})")
    racine = src if src.is_dir() else src.parent
    dest = SI_ROOT / "10_BRUT" / "docs" / NOW
    dest.mkdir(parents=True, exist_ok=True)
    manifeste, n_ok, n_sec, deja, echecs = [], 0, 0, 0, []
    site = {"sa": "site-a", "sb": "site-b", "sc": "sc", "site-d": "site-d"}.get(a.site, "")
    for f in retenus:
        h = sha256_file(f)
        rel_src = f.relative_to(racine)
        date = dt.date.fromtimestamp(f.stat().st_mtime).isoformat()
        nom = f"{date}_{slug(f.stem.lower())}.md"
        cible = SI_ROOT / "20_NORMALISE" / "docs" / a.categorie / nom
        if cible.exists():
            tete = read_text(cible, 4096)
            if f'sha256: "{h}"' in tete:
                deja += 1
                continue
            nom = f"{date}_{slug(f.stem.lower())}_{h[:8]}.md"  # même nom, contenu différent
        brut = dest / rel_src                                  # brut immuable (seulement les fichiers retenus)
        brut.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(f, brut)
        manifeste.append({"fichier": str(rel_src), "sha256": h, "octets": f.stat().st_size})
        if f.suffix.lower() in TEXTE:                          # texte : expurgé par ecrire(), pas de conversion
            t = read_text(f)
            if f.suffix.lower() == ".md":
                t = re.sub(r"\A---\n.*?\n---\n", "", t, flags=re.S)   # front-matter d'origine remplacé par le nôtre
            elif f.suffix.lower() in (".html", ".htm"):       # rapport HTML : texte lisible, pas de balises dans l'index
                import html as _html
                t = _html.unescape(re.sub(r"(?is)<(script|style).*?</\1>|<[^>]+>", " ", t))
                t = re.sub(r"[ \t]+", " ", t)
                t = re.sub(r"\n\s*\n(\s*\n)+", "\n\n", t).strip()
            elif f.suffix.lower() != ".txt":
                t = f"```{f.suffix.lstrip('.').lower()}\n{t}\n```"
            r = {"texte": t if t.strip() else "", "secrets": 0, "convertisseur": "texte", "avertissements": ["fichier vide"]}
        else:
            r = si_convert.convertir(f, sha=h)
        if not r["texte"]:
            echecs.append(f"{f.name} : {'; '.join(r.get('avertissements') or ['échec'])}")
            continue
        entete = {"titre": a.titre if a.titre and len(retenus) == 1 else f.stem, "type": "document",
                  "categorie": a.categorie, "format": f.suffix.lower().lstrip("."), "date": date,
                  "derniere_verification": dt.date.today().isoformat(), "diffusion": a.diffusion,
                  "source_brut": str(brut.relative_to(SI_ROOT)), "sha256": h, "convertisseur": r["convertisseur"],
                  "importe": NOW}
        if site:
            entete["site"] = site
        n_sec += (r.get("secrets") or 0) + ecrire(f"docs/{a.categorie}/{nom}", entete, r["texte"])
        n_ok += 1
    # si-trier lance un import par fichier, souvent dans la même minute (même dossier) : on complète le manifeste
    ancien = dest / "MANIFEST-depot.json"
    if ancien.exists():
        try:
            manifeste = json.loads(read_text(ancien)).get("fichiers", []) + manifeste
        except ValueError:
            pass
    ancien.write_text(json.dumps({"depose": NOW, "source": src.name, "fichiers": manifeste},
                                 ensure_ascii=False, indent=2))
    for e in echecs:
        print(f"[!!] {e}", file=sys.stderr)
    if a.diffusion == "cloud-ok" and n_ok:
        print("[!!] diffusion cloud-ok : RELIRE les fichiers produits (données personnelles, chemins d'attaque) "
              "avant si-ingest ; sinon les repasser en « local ».", file=sys.stderr)
    return (f"{n_ok} document(s) converti(s) dans 20_NORMALISE/docs/{a.categorie}/, {deja} déjà importé(s), "
            f"{len(echecs)} échec(s), {len(ignores)} fichier(s) ignoré(s), {n_sec} secret(s) expurgé(s) (brut : {dest})")


def main():
    if len(sys.argv) >= 2 and sys.argv[1] in ("collecte", "config", "export"):
        # collectes des sources du SI (étape 66) : aiguillage interne, indépendant du lanceur /usr/local/bin/si-import
        import si_collect_import
        return si_collect_import.main(sys.argv[1:])
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    if sys.argv[1] == "doc":
        print(documents(sys.argv[2:]))
        print("Étape suivante : si-ingest")
        return
    fn = {"claude": claude_code, "claude-ai": claude_ai, "chatgpt": chatgpt, "dc": corpus_dc}.get(sys.argv[1])
    if not fn:
        sys.exit(__doc__)
    print(fn(sys.argv[2]))
    print("Étape suivante : si-ingest")


if __name__ == "__main__":
    main()
