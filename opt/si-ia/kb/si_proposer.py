"""si-proposer : boucle d'amélioration par PROPOSITIONS — branche ia/* + pull request dans le Gitea de la station.

  si-proposer ouvrir --depot <org/dépôt> --sujet <sujet> --titre <titre>
                     (--dossier <dossier> [--cible <sous-dossier>] | --patch <fichier.diff>) [--supprimer <chemin>]…
                     [--description <texte> | --description-fichier <fichier|->] [--motif <texte>] [--source <réf>]…
                     [--auteur <nom>] [--base main] [--simulation] [--json]
        clone la branche de base, applique le dossier (fichiers ajoutés / remplacés, rien n'est supprimé sauf
        --supprimer) ou le patch (git apply), contrôle (secrets, taille, chemins), commite au nom du bot, pousse la
        branche ia/<sujet>-<AAAAMMJJ-HHMMSS> et ouvre une pull request décrite. --simulation : rien n'est poussé.
  si-proposer liste [--depot <org/dépôt>] [--json]     pull requests ouvertes (lecture)
  si-proposer etat                                     Gitea joignable ? jeton du bot lisible ?
  si-proposer selftest                                 dépôt git nu + faux serveur d'API Gitea (127.0.0.1), hors ligne

Garanties : seul le compte bot (GITEA_BOT) est utilisé ; seule une branche ia/* est poussée (jamais main, protégée côté
Gitea de toute façon) ; aucune fusion ; dépôts limités à GITEA_DEPOTS ; journal JSONL de chaque proposition
(99_ADMIN/journal-propositions.jsonl). Le contenu proposé est traité comme des DONNÉES ; un secret détecté dans les
lignes ajoutées fait refuser la proposition (rien n'est poussé).
"""
import argparse
import base64
import datetime as dt
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
try:
    import redact as _redact
except ImportError:  # pragma: no cover (redact.py est livré à côté)
    _redact = None

ENV = "/etc/si-ia/si-ia.env"
DEPOTS_DEFAUT = "si-ia/package si-kb/documentation si-kb/configurations si-kb/outils"
CLE_PRIVEE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")


class Refus(Exception):
    """Proposition refusée (rien n'a été poussé)."""


class RienAProposer(Exception):
    """Les modifications sont identiques à la branche de base."""


def _env_fichier(path):
    env = {}
    try:
        lignes = open(path, encoding="utf-8").read().splitlines()
    except OSError:
        return env
    for l in lignes:
        l = l.strip()
        if l and not l.startswith("#") and "=" in l:
            k, v = l.split("=", 1)
            env[k.strip()] = re.sub(r"\s+#.*$", "", v).strip().strip('"').strip("'")
    return env


def charger_conf(**surcharges):
    """Réglages : /etc/si-ia/si-ia.env, puis variables SI_PROPOSER_* (tests), puis surcharges explicites."""
    e = _env_fichier(os.environ.get("SI_PROPOSER_ENV", ENV))
    port = e.get("GITEA_PORT") or "3001"
    si_root = e.get("SI_ROOT") or "/srv/si-kb"
    c = {
        "url": os.environ.get("SI_PROPOSER_URL") or f"http://127.0.0.1:{port}",
        "git_base": os.environ.get("SI_PROPOSER_GIT_BASE") or "",      # vide = <url>/<dépôt>.git
        "jeton_fichier": os.environ.get("SI_PROPOSER_JETON_FICHIER") or "/etc/si-ia/gitea/bot.jeton",
        "bot": e.get("GITEA_BOT") or "si-ia-bot",
        "depots": (os.environ.get("SI_PROPOSER_DEPOTS") or e.get("GITEA_DEPOTS") or DEPOTS_DEFAUT).split(),
        "journal": os.environ.get("SI_PROPOSER_JOURNAL") or f"{si_root}/99_ADMIN/journal-propositions.jsonl",
        "max_octets": int(float(e.get("GITEA_PROPOSITION_MAX_MO") or 5) * 1024 * 1024),
        "jeton": None,
    }
    c.update({k: v for k, v in surcharges.items() if v is not None})
    return c


def _jeton(c):
    if c.get("jeton"):
        return c["jeton"]
    try:
        t = pathlib.Path(c["jeton_fichier"]).read_text(encoding="utf-8").strip()
    except OSError as err:
        raise Refus(f"jeton du bot illisible ({c['jeton_fichier']} : {err.strerror}) — étape 84 faite ? "
                    "utilisateur dans le groupe si-ia ?") from None
    if not t:
        raise Refus(f"jeton du bot vide ({c['jeton_fichier']})")
    c["jeton"] = t
    return t


def _journal(c, ev):
    ev = {"horodatage": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
          "utilisateur": os.environ.get("USER", "?"), "outil": "si-proposer", **ev}
    try:
        p = pathlib.Path(c["journal"])
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(ev, ensure_ascii=False) + "\n")
    except OSError:
        pass


def api(c, methode, chemin, corps=None, delai=20):
    """Appel de l'API Gitea (/api/v1) avec le jeton du bot. Renvoie le JSON décodé (ou None)."""
    donnees = json.dumps(corps).encode() if corps is not None else None
    req = urllib.request.Request(c["url"].rstrip("/") + "/api/v1" + chemin, data=donnees, method=methode,
                                 headers={"Authorization": f"token {_jeton(c)}", "Accept": "application/json",
                                          "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=delai) as r:
            brut = r.read()
    except urllib.error.HTTPError as err:
        detail = err.read().decode("utf-8", "replace")[:300]
        raise Refus(f"API Gitea {methode} {chemin} : HTTP {err.code} {detail}") from None
    except (urllib.error.URLError, OSError) as err:
        raise Refus(f"Gitea injoignable ({c['url']}) : {getattr(err, 'reason', err)}") from None
    return json.loads(brut) if brut.strip() else None


def disponible(c=None):
    """True si le jeton du bot est lisible et Gitea répond (utilisé par si-doc en mode DOC_MR=auto)."""
    c = c or charger_conf()
    try:
        _jeton(c)
        api(c, "GET", "/version", delai=3)
        return True
    except Refus:
        return False


def _slug(s, n=48):
    s = unicodedata.normalize("NFKD", str(s)).encode("ascii", "ignore").decode().lower()
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-")
    return (s[:n].strip("-")) or "proposition"


def _git(cwd, *args, env=None, entree=None):
    e = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1", **(env or {})}
    r = subprocess.run(["git", "-c", "safe.directory=*", "-c", "core.hooksPath=/dev/null", *args], cwd=cwd,
                       capture_output=True, env=e, input=entree)
    if r.returncode:
        msg = r.stderr.decode("utf-8", "replace").strip()
        raise Refus(f"git {args[0]} : {_masquer(msg)[:400]}")
    return r.stdout.decode("utf-8", "replace")


def _masquer(texte):
    return re.sub(r"(Authorization: \w+ )\S+", r"\1***", texte)


def _env_auth(c):
    """Authentification HTTP du bot pour git (variables d'environnement : jamais sur la ligne de commande)."""
    if (c.get("git_base") or "").startswith(("file://", "/")):
        return {}
    b = base64.b64encode(f"{c['bot']}:{_jeton(c)}".encode()).decode()
    return {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.extraHeader",
            "GIT_CONFIG_VALUE_0": f"Authorization: Basic {b}"}


def _url_git(c, depot):
    base = (c.get("git_base") or c["url"]).rstrip("/")
    return f"{base}/{depot}.git"


def _chemin_relatif(s, quoi):
    p = pathlib.PurePosixPath(str(s).replace("\\", "/").strip("/")) if s else pathlib.PurePosixPath("")
    if p.is_absolute() or ".." in p.parts or ".git" in p.parts:
        raise Refus(f"{quoi} invalide : {s!r} (relatif, sans « .. » ni .git)")
    return p


def _copier_dossier(src, dest_racine, cible):
    src = pathlib.Path(src)
    if not src.is_dir():
        raise Refus(f"dossier de modifications introuvable : {src}")
    n = 0
    for f in sorted(src.rglob("*")):
        rel = f.relative_to(src)
        if ".git" in rel.parts:
            continue
        if f.is_symlink():
            raise Refus(f"lien symbolique refusé dans le dossier de modifications : {rel}")
        if f.is_dir():
            continue
        d = dest_racine / cible / rel
        d.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(f, d)
        n += 1
    if not n:
        raise Refus(f"dossier de modifications vide : {src}")
    return n


def _secrets_ajoutes(diff, depot):
    """Lignes ajoutées contenant un secret probable → liste des fichiers (jamais la valeur)."""
    subs = []
    if _redact is not None:
        # dépôt de code : le motif générique « clé=valeur » produirait trop de faux positifs (token = os.environ…)
        subs = _redact._SUBS[:-1] if depot == "si-ia/package" else _redact._SUBS
    fichier, trouves = "?", []
    for l in diff.splitlines():
        if l.startswith("+++ "):
            fichier = l[6:] if l.startswith("+++ b/") else l[4:]
            continue
        if not l.startswith("+"):
            continue
        t = l[1:]
        if CLE_PRIVEE.search(t) or any(rx.search(t) for rx, _ in subs):
            trouves.append(fichier)
            continue
        if _redact is not None and _redact._load_known():
            if any(_redact.sha(m) in _redact._load_known() for m in _redact._TOKEN.findall(t)):
                trouves.append(fichier)
    return sorted(set(trouves))


def _corps_pr(p):
    L = ["> **Proposition de l'IA — à relire.** Rien n'est fusionné automatiquement : seul le relecteur humain "
         "approuve et fusionne ; fermer la pull request = rejet.", "",
         f"- **Auteur** : {p['auteur']} (via `si-proposer`, compte `{p['bot']}`)",
         f"- **Branche** : `{p['branche']}` → `{p['base']}` (base `{p['base_sha'][:10]}`)"]
    if p.get("motif"):
        L.append(f"- **Motif** : {p['motif']}")
    L += ["", "## Description", "", p.get("description") or "_(aucune description fournie)_", ""]
    if p.get("sources"):
        L += ["## Sources citées", ""] + [f"- `{s}`" for s in p["sources"]] + [""]
    L += ["## Fichiers modifiés", "", "```", p["fichiers"].strip() or "(aucun)", "```", "",
          "## Contrôles passés", "",
          f"- application ({p['mode']}) sur `{p['base']}` à jour : OK",
          "- chemins confinés au dépôt (pas de `..`, ni `.git`, ni lien symbolique) : OK",
          f"- taille par fichier ≤ {p['max_mo']} Mo : OK",
          "- recherche de secrets dans les lignes ajoutées (motifs + empreintes `si-secret`) : aucun", "",
          "## Relecture", "",
          "Onglet **Fichiers modifiés** → commenter, *Approuver* puis *Fusionner* ; ou *Fermer* pour rejeter.",
          "Pour corriger avant fusion : modifier les fichiers directement sur la branche `ia/*` (crayon dans Gitea).",
          "Après fusion dans un dépôt `si-kb/*` : `sudo si-gitea deployer <dépôt>` recopie `main` sur la station."]
    return "\n".join(L)


def ouvrir(depot, sujet, titre, dossier=None, patch=None, cible="", supprimer=(), description="", motif="",
           sources=(), auteur=None, base="main", simulation=False, conf=None):
    """Crée la branche ia/<sujet>-<date>, la pousse avec le jeton du bot et ouvre la pull request. Renvoie un dict."""
    c = conf or charger_conf()
    auteur = auteur or os.environ.get("SI_PROPOSER_AUTEUR") or os.environ.get("USER") or "agent"
    ev = {"depot": depot, "sujet": sujet, "titre": titre, "auteur": auteur, "simulation": bool(simulation)}
    try:
        if depot not in c["depots"]:
            raise Refus(f"dépôt non autorisé : {depot} (autorisés : {', '.join(c['depots'])})")
        if bool(dossier) == bool(patch):
            raise Refus("indiquer soit --dossier, soit --patch")
        if not str(titre).strip():
            raise Refus("titre vide")
        if not re.fullmatch(r"[A-Za-z0-9._/-]{1,100}", base) or base.startswith("ia/"):
            raise Refus(f"branche de base invalide : {base}")
        cible_p = _chemin_relatif(cible, "--cible")
        now = dt.datetime.now()
        branche = f"ia/{_slug(sujet)}-{now:%Y%m%d-%H%M%S}"
        url = _url_git(c, depot)
        envg = {} if simulation and not c.get("jeton") and not os.path.exists(c["jeton_fichier"]) else _env_auth(c)
        if _redact is not None:
            description = _redact.redact(description or "")[0]
            motif = _redact.redact(motif or "")[0]
        with tempfile.TemporaryDirectory(prefix="si-proposer-") as tmp:
            w = pathlib.Path(tmp) / "w"
            _git(tmp, "clone", "--quiet", "--depth", "1", "--single-branch", "--branch", base, "--", url, str(w), env=envg)
            base_sha = _git(w, "rev-parse", "HEAD").strip()
            if _git(w, "ls-remote", "--heads", "origin", branche, env=envg).strip():
                branche += "-2"
            if dossier:
                n = _copier_dossier(dossier, w, cible_p)
                mode = f"dossier, {n} fichier(s)"
            else:
                pf = pathlib.Path(patch).resolve()
                if not pf.is_file():
                    raise Refus(f"patch introuvable : {patch}")
                opts = ["--whitespace=nowarn"] + ([f"--directory={cible_p}"] if str(cible_p) not in ("", ".") else [])
                _git(w, "apply", "--check", "--index", *opts, str(pf))
                _git(w, "apply", "--index", *opts, str(pf))
                mode = "patch git apply"
            for s in supprimer or ():
                sp = _chemin_relatif(s, "--supprimer")
                if not (w / sp).exists():
                    raise Refus(f"--supprimer : {sp} absent de {base}")
                _git(w, "rm", "-r", "-q", "--", str(sp))
            _git(w, "add", "-A")
            fichiers = _git(w, "diff", "--cached", "--name-status", "-M")
            if not fichiers.strip():
                raise RienAProposer("aucune différence avec " + base)
            for l in fichiers.splitlines():
                chemin = l.split("\t")[-1]
                if ".git" in pathlib.PurePosixPath(chemin).parts:
                    raise Refus(f"chemin interdit : {chemin}")
                f = w / chemin
                if f.is_file() and f.stat().st_size > c["max_octets"]:
                    raise Refus(f"fichier trop gros ({f.stat().st_size // 1048576} Mo > "
                                f"{c['max_octets'] // 1048576} Mo) : {chemin}")
            diff = _git(w, "diff", "--cached", "-U0", "--no-color")
            secrets = _secrets_ajoutes(diff, depot)
            if secrets:
                raise Refus("secret probable dans les lignes ajoutées de : " + ", ".join(secrets)
                            + " — retirer la valeur (référence vault://… ou si-secret), rien n'a été poussé")
            stat = _git(w, "diff", "--cached", "--stat").strip()
            msg = (f"{titre}\n\nProposé-par: {auteur}\nSujet: {sujet}\n" + (f"Motif: {motif}\n" if motif else ""))
            ident = ["-c", f"user.name={c['bot']}", "-c", f"user.email={c['bot']}@noreply.localhost",
                     "-c", "commit.gpgsign=false"]
            _git(w, *ident, "commit", "-q", "-F", "-", entree=msg.encode())
            if not branche.startswith("ia/"):
                raise Refus("garde-fou : seule une branche ia/* peut être poussée")
            p = {"depot": depot, "branche": branche, "base": base, "base_sha": base_sha, "auteur": auteur,
                 "bot": c["bot"], "motif": motif, "description": description, "sources": list(sources or ()),
                 "fichiers": fichiers, "mode": mode, "max_mo": c["max_octets"] // 1048576}
            res = {"depot": depot, "branche": branche, "base": base, "fichiers": fichiers.strip().splitlines(),
                   "stat": stat, "simulation": bool(simulation)}
            if simulation:
                res["diff"] = _git(w, "show", "--no-color", "--format=", "HEAD")
                _journal(c, {**ev, "resultat": "simulation", "branche": branche, "fichiers": res["fichiers"]})
                return res
            _git(w, "push", "-q", "origin", f"HEAD:refs/heads/{branche}", env=envg)
        o, r = depot.split("/", 1)
        pr = api(c, "POST", f"/repos/{o}/{r}/pulls",
                 {"head": branche, "base": base, "title": f"[IA] {titre}", "body": _corps_pr(p)}) or {}
        res.update({"numero": pr.get("number"), "url": pr.get("html_url")})
        _journal(c, {**ev, "resultat": "pr", "branche": branche, "numero": res["numero"], "url": res["url"],
                     "fichiers": res["fichiers"]})
        return res
    except RienAProposer as err:
        _journal(c, {**ev, "resultat": "rien", "detail": str(err)})
        raise
    except Refus as err:
        _journal(c, {**ev, "resultat": "refus", "detail": str(err)[:500]})
        raise


def liste(depot=None, conf=None):
    c = conf or charger_conf()
    res = []
    for d in ([depot] if depot else c["depots"]):
        o, r = d.split("/", 1)
        for pr in api(c, "GET", f"/repos/{o}/{r}/pulls?state=open&limit=50") or []:
            res.append({"depot": d, "numero": pr.get("number"), "titre": pr.get("title"),
                        "branche": (pr.get("head") or {}).get("ref"), "auteur": (pr.get("user") or {}).get("login"),
                        "cree": pr.get("created_at"), "url": pr.get("html_url")})
    return res


# --- auto-test : dépôt nu local + faux serveur d'API Gitea -----------------------------------------------------------

def _faux_gitea(racine_git, jeton):
    """Serveur HTTP minimal (127.0.0.1, port libre) imitant POST/GET /api/v1/repos/<o>/<r>/pulls et /version."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    etat = {"pulls": [], "requetes": []}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _rep(self, code, obj):
            b = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def _auth(self):
            etat["requetes"].append((self.command, self.path))
            if self.headers.get("Authorization") != f"token {jeton}":
                self._rep(401, {"message": "token is required"})
                return False
            return True

        def do_GET(self):
            if not self._auth():
                return
            u = urllib.parse.urlparse(self.path)
            if u.path == "/api/v1/version":
                return self._rep(200, {"version": "faux-1.0"})
            m = re.fullmatch(r"/api/v1/repos/([^/]+)/([^/]+)/pulls", u.path)
            if m:
                return self._rep(200, [p for p in etat["pulls"] if p["_depot"] == f"{m[1]}/{m[2]}"])
            self._rep(404, {"message": "not found"})

        def do_POST(self):
            if not self._auth():
                return
            m = re.fullmatch(r"/api/v1/repos/([^/]+)/([^/]+)/pulls", self.path)
            n = int(self.headers.get("Content-Length") or 0)
            corps = json.loads(self.rfile.read(n) or b"{}")
            if not m:
                return self._rep(404, {"message": "not found"})
            nu = pathlib.Path(racine_git) / m[1] / f"{m[2]}.git"
            ok = subprocess.run(["git", "-C", str(nu), "rev-parse", "--verify", "-q", f"refs/heads/{corps.get('head')}"],
                                capture_output=True).returncode == 0
            if not ok or not corps.get("title") or corps.get("base") != "main":
                return self._rep(422, {"message": "head ou base invalide"})
            num = len(etat["pulls"]) + 1
            pr = {"_depot": f"{m[1]}/{m[2]}", "number": num, "title": corps["title"], "body": corps.get("body", ""),
                  "head": {"ref": corps["head"]}, "user": {"login": "si-ia-bot"}, "created_at": "2026-10-24T00:00:00Z",
                  "html_url": f"http://127.0.0.1/{m[1]}/{m[2]}/pulls/{num}"}
            etat["pulls"].append(pr)
            self._rep(201, pr)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, etat


def selftest():
    if not shutil.which("git"):
        print("[KO] git absent")
        return 1
    res = []

    def ok(nom, cond, detail=""):
        res.append(bool(cond))
        print(f"  [{'OK' if cond else 'KO'}] {nom}{(' — ' + str(detail)) if detail and not cond else ''}")

    with tempfile.TemporaryDirectory(prefix="si-proposer-test-") as t:
        t = pathlib.Path(t)
        racine = t / "git"
        nu = racine / "si-kb" / "documentation.git"
        nu.mkdir(parents=True)
        _git(nu, "init", "-q", "--bare", "--initial-branch=main")
        w = t / "init"
        _git(t, "clone", "-q", str(nu), str(w))
        (w / "actifs").mkdir()
        (w / "actifs" / "sw-01.md").write_text("---\ntitre: SW-01\n---\n## Rôle\ncoeur\n", encoding="utf-8")
        (w / "README.md").write_text("# Documentation\n", encoding="utf-8")
        _git(w, "add", "-A")
        _git(w, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "base")
        _git(w, "push", "-q", "origin", "HEAD:refs/heads/main")
        main0 = _git(nu, "rev-parse", "main").strip()
        jeton = "jeton-de-test-" + os.urandom(6).hex()
        srv, etat = _faux_gitea(racine, jeton)
        c = charger_conf(url=f"http://127.0.0.1:{srv.server_address[1]}", git_base=f"file://{racine}",
                         jeton=jeton, journal=str(t / "journal.jsonl"), depots=DEPOTS_DEFAUT.split(),
                         jeton_fichier=str(t / "absent"))
        try:
            mods = t / "mods"
            (mods / "actifs").mkdir(parents=True)
            (mods / "actifs" / "sw-01.md").write_text("---\ntitre: SW-01\n---\n## Rôle\ncoeur de réseau SA\n",
                                                         encoding="utf-8")
            (mods / "actifs" / "fw-srv-01.md").write_text("---\ntitre: FW-SRV-01\n---\n## Rôle\npare-feu\n", encoding="utf-8")
            r = ouvrir("si-kb/documentation", "Fiches réseau SA", "Mise à jour des fiches réseau", dossier=mods,
                       description="Constat : VLAN 20 ajouté.", motif="collecte du 24/10", sources=["40_CONF/aruba"],
                       auteur="selftest", conf=c)
            ok("dossier → branche ia/* poussée", r["branche"].startswith("ia/fiches-reseau-sa-")
               and _git(nu, "rev-parse", "--verify", "-q", f"refs/heads/{r['branche']}").strip(), r)
            ok("pull request créée (faux serveur)", r.get("numero") == 1 and len(etat["pulls"]) == 1
               and etat["pulls"][0]["title"] == "[IA] Mise à jour des fiches réseau")
            corps = etat["pulls"][0]["body"]
            ok("description : motif, sources, contrôles, fichiers", all(x in corps for x in (
                "collecte du 24/10", "40_CONF/aruba", "Contrôles passés", "A\tactifs/fw-srv-01.md", "M\tactifs/sw-01.md")))
            ok("main inchangée", _git(nu, "rev-parse", "main").strip() == main0)
            auteur_commit = _git(nu, "log", "-1", "--format=%an|%B", r["branche"])
            ok("commit au nom du bot + trace de l'auteur", auteur_commit.startswith("si-ia-bot|")
               and "Proposé-par: selftest" in auteur_commit)
            patch = t / "p.diff"
            patch.write_text("--- a/README.md\n+++ b/README.md\n@@ -1 +1,2 @@\n # Documentation\n+Voir aussi actifs/.\n",
                             encoding="utf-8")
            r2 = ouvrir("si-kb/documentation", "readme", "Lien vers les actifs", patch=patch, conf=c)
            ok("patch → 2e pull request", r2.get("numero") == 2 and r2["fichiers"] == ["M\tREADME.md"])
            s = ouvrir("si-kb/documentation", "simu", "Simulation", patch=patch, simulation=True, conf=c)
            ok("simulation : rien de poussé", s["simulation"] and "+Voir aussi" in s.get("diff", "")
               and not _git(nu, "branch", "--list", "ia/simu-*").strip() and len(etat["pulls"]) == 2)
            sec = t / "sec"
            sec.mkdir()
            (sec / "note.md").write_text("Accès : password = Zr8!kq2LmQ\n", encoding="utf-8")
            try:
                ouvrir("si-kb/documentation", "secret", "Fuite", dossier=sec, conf=c)
                ok("secret refusé", False)
            except Refus as e:
                ok("secret refusé (rien poussé)", "secret probable" in str(e) and "Zr8!" not in str(e)
                   and not _git(nu, "branch", "--list", "ia/secret-*").strip())
            for nom, kw in (("dépôt hors liste refusé", {"depot": "autre/x"}),
                            ("--cible avec .. refusée", {"cible": "../x"}),
                            ("--cible .git refusée", {"cible": ".git/hooks"})):
                try:
                    ouvrir(kw.get("depot", "si-kb/documentation"), "x", "x", dossier=mods, cible=kw.get("cible", ""),
                           conf=c)
                    ok(nom, False)
                except Refus:
                    ok(nom, True)
            lien = t / "lien"
            lien.mkdir()
            (lien / "l").symlink_to("/etc/passwd")
            try:
                ouvrir("si-kb/documentation", "lien", "x", dossier=lien, conf=c)
                ok("lien symbolique refusé", False)
            except Refus:
                ok("lien symbolique refusé", True)
        except (Refus, RienAProposer) as e:
            ok("déroulé sans erreur", False, str(e))
        try:
            ident = t / "ident"
            ident.mkdir()
            (ident / "README.md").write_text("# Documentation\n", encoding="utf-8")
            ouvrir("si-kb/documentation", "ident", "x", dossier=ident, conf=c)
            ok("contenu identique à main : rien à proposer", False)
        except RienAProposer:
            ok("contenu identique à main : rien à proposer", True)
        lp = liste("si-kb/documentation", conf=c)
        ok("liste des pull requests ouvertes", [p["numero"] for p in lp][:2] == [1, 2])
        j = [json.loads(l) for l in (t / "journal.jsonl").read_text(encoding="utf-8").splitlines()]
        ok("journal JSONL (pr, simulation, refus, rien)", {"pr", "simulation", "refus", "rien"} <= {e["resultat"] for e in j})
        ok("jeton jamais écrit au journal", jeton not in (t / "journal.jsonl").read_text(encoding="utf-8"))
        mauvais = charger_conf(url=c["url"], jeton="faux", git_base=c["git_base"], journal=c["journal"])
        ok("mauvais jeton : disponible() = False", not disponible(mauvais))
        srv.shutdown()
    print(f"si-proposer selftest : {sum(res)}/{len(res)} OK")
    return 0 if all(res) else 1


def main():
    ap = argparse.ArgumentParser(prog="si-proposer", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    o = sp.add_parser("ouvrir", help="branche ia/* + pull request")
    o.add_argument("--depot", required=True, help="org/dépôt, ex. si-kb/documentation")
    o.add_argument("--sujet", required=True, help="sujet court (nom de branche ia/<sujet>-<date>)")
    o.add_argument("--titre", required=True)
    g = o.add_mutually_exclusive_group(required=True)
    g.add_argument("--dossier", help="dossier dont les fichiers sont ajoutés / remplacés dans le dépôt")
    g.add_argument("--patch", help="patch unifié (git diff / diff -u), appliqué par git apply")
    o.add_argument("--cible", default="", help="sous-dossier du dépôt où appliquer le dossier ou le patch")
    o.add_argument("--supprimer", action="append", default=[], help="chemin à supprimer (répétable)")
    d = o.add_mutually_exclusive_group()
    d.add_argument("--description", default="")
    d.add_argument("--description-fichier", help="fichier Markdown (ou - pour l'entrée standard)")
    o.add_argument("--motif", default="")
    o.add_argument("--source", action="append", default=[], help="source citée (chemin + date), répétable")
    o.add_argument("--auteur", help="agent ou personne à l'origine (défaut : $SI_PROPOSER_AUTEUR ou $USER)")
    o.add_argument("--base", default="main")
    o.add_argument("--simulation", action="store_true", help="tout préparer sans pousser (affiche le diff)")
    o.add_argument("--json", action="store_true")
    li = sp.add_parser("liste", help="pull requests ouvertes")
    li.add_argument("--depot")
    li.add_argument("--json", action="store_true")
    sp.add_parser("etat", help="Gitea joignable et jeton du bot lisible ?")
    sp.add_parser("selftest", help="auto-test hors ligne (dépôt nu + faux serveur d'API)")
    a = ap.parse_args()
    try:
        if a.cmd == "selftest":
            return selftest()
        if a.cmd == "etat":
            c = charger_conf()
            v = api(c, "GET", "/version", delai=5)
            print(f"Gitea {v.get('version')} joignable ({c['url']}), jeton de {c['bot']} lisible ; "
                  f"dépôts autorisés : {', '.join(c['depots'])}")
            return 0
        if a.cmd == "liste":
            prs = liste(a.depot)
            if a.json:
                print(json.dumps(prs, ensure_ascii=False, indent=2))
            else:
                for p in prs:
                    print(f"{p['depot']} #{p['numero']} [{p['branche']}] {p['titre']} — {p['url']}")
                print(f"{len(prs)} pull request(s) ouverte(s)")
            return 0
        desc = a.description
        if a.description_fichier:
            desc = sys.stdin.read() if a.description_fichier == "-" else \
                pathlib.Path(a.description_fichier).read_text(encoding="utf-8")
        r = ouvrir(a.depot, a.sujet, a.titre, dossier=a.dossier, patch=a.patch, cible=a.cible, supprimer=a.supprimer,
                   description=desc, motif=a.motif, sources=a.source, auteur=a.auteur, base=a.base,
                   simulation=a.simulation)
        if a.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        elif a.simulation:
            print(f"SIMULATION (rien n'est poussé) — branche prévue {r['branche']} sur {r['depot']}\n{r['stat']}\n\n{r['diff']}")
        else:
            print(f"Pull request #{r['numero']} ouverte sur {r['depot']} : {r['url']}\nBranche : {r['branche']}\n{r['stat']}")
        return 0
    except RienAProposer as err:
        print(f"Rien à proposer : {err}")
        return 3
    except (Refus, OSError) as err:
        print(f"Refus / erreur : {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
