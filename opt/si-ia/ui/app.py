"""si-ia-gestion : interface web légère de gestion de la station IA (FastAPI + gabarits Jinja2, sans JavaScript).

Tableau de bord (Ollama, Qdrant, cellule SI, minuteurs, indexation), dossiers de décision (lecture, décision humaine
enregistrée avec empreinte, double validation), propositions documentaires (valider / rejeter, sans jamais écrire
dans la documentation validée), rapports, modèles Ollama (décharger, télécharger), boîte de dépôt de fichiers bruts,
soumission de demandes à la cellule SI, validation des actions de l'agent d'exécution si-agent (page « Agent » :
code TOTP toujours exigé, arrêt d'urgence ; docs/agent.md).

Sécurité : écoute 127.0.0.1 seulement (accès par tunnel SSH depuis le réseau d'administration), authentification obligatoire
(comptes locaux scrypt gérés par « sudo si-ui-utilisateur », session signée HMAC 8 h, révoquée dès que le compte
change), jeton CSRF, en-têtes stricts (CSP sans script), hôtes autorisés, rôles admin / lecteur, journal de chaque
action (99_ADMIN/ui/journal-ui.jsonl). Le conteneur ne voit que les dossiers nécessaires (montages minimaux).
"""
import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import pathlib
import re
import secrets
import shutil
import sys
import threading
import time
import urllib.parse

import httpx
import yaml
from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.trustedhost import TrustedHostMiddleware

ICI = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, os.environ.get("SI_KB_DIR", "/app/kb"))
from common import CFG, COLLECTION, DENY, OLLAMA, QDRANT, SI_ROOT, read_text  # noqa: E402
from si_ingest import front_matter  # noqa: E402

UI_ETC = pathlib.Path("/etc/si-ia/ui")
UTIL_F = UI_ETC / "utilisateurs.json"
CLE_F = UI_ETC / "session.key"
JETON_TEAM_F = pathlib.Path("/etc/si-ia/team/api.token")
TEAM_API = f"http://127.0.0.1:{CFG.get('TEAM_API_PORT') or 8091}"
# si-agent (étape 81) : jeton du canal « ui » — il n'ouvre la validation qu'AVEC un code TOTP du validateur
JETON_AGENT_F = pathlib.Path("/etc/si-ia/agent/ui/canal-ui")   # dossier monté en lecture seule (compose team)
AGENT_API = f"http://127.0.0.1:{CFG.get('AGENT_PORT') or 8100}"
IDENTIFIANTS_API = "http://127.0.0.1:8108"
IDENTIFIANTS_JETON_F = pathlib.Path("/etc/si-ia/connecteurs/ui-admin.token")
RX_AGENT_ID = re.compile(r"^agt-\d{8}-\d{6}-[0-9a-f]{4}$")
DECISIONS = SI_ROOT / "80_MEMOIRE_OPERATIONNELLE" / "decisions"
PROP = SI_ROOT / "30_DOCUMENTATION" / "_propositions"
DEPOT = SI_ROOT / "depot"
ADM = SI_ROOT / "99_ADMIN"
UIADM = ADM / "ui"
TRAITEES = UIADM / "propositions-traitees"
SUFFIXE_HUMAIN = ".decision-humaine.md"
RAPPORTS = [("00_LISEZMOI", "*.md"), ("20_NORMALISE/audits", "**/rapport.md"),
            ("50_OBSERVABILITE/syntheses", "**/*.md"), ("30_DOCUMENTATION/_propositions", "obsolescence-*.md")]
DEPOT_MAX = int(CFG.get("UI_DEPOT_MAX_MO") or 2048) * 1024 * 1024
SESSION_S = 8 * 3600
COOKIE = "si_gestion"
SECURE = os.environ.get("UI_COOKIE_SECURE", "false").lower() == "true"
HOTES = [h.strip() for h in (os.environ.get("UI_HOSTS") or "127.0.0.1,localhost").split(",") if h.strip()]
NOM_MODELE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,80}(:[A-Za-z0-9._-]{1,40})?$")
NOM_DOSSIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.md$")
CSP = ("default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; "
       "base-uri 'none'")

app = FastAPI(title="SI-IA gestion", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=HOTES)
app.mount("/static", StaticFiles(directory=ICI / "static"), name="static")
gabarits = Jinja2Templates(directory=str(ICI / "templates"))
_echecs = {}
_telechargements = {}
_verrou = threading.Lock()


# --- outils ------------------------------------------------------------------------------------------------------

def maintenant():
    return dt.datetime.now().astimezone()


def journal(utilisateur, action, objet="", resultat="ok", **extra):
    ev = {"horodatage": maintenant().isoformat(timespec="seconds"), "utilisateur": utilisateur, "action": action,
          "objet": str(objet)[:300], "resultat": resultat, **extra}
    try:
        UIADM.mkdir(parents=True, exist_ok=True)
        with open(UIADM / "journal-ui.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(ev, ensure_ascii=False) + "\n")
    except OSError:
        pass


def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def sur(base, rel, suffixes=(".md",)):
    """Chemin résolu sous base (sans évasion par .. ou lien), extension autorisée, hors chemins sensibles ; sinon None."""
    try:
        p = (base / rel).resolve()
    except (OSError, ValueError):
        return None
    if not p.is_relative_to(base.resolve()) or DENY.search(str(p)) or p.suffix.lower() not in suffixes:
        return None
    return p if p.is_file() else None


def _rel(p):
    return str(pathlib.Path(p).relative_to(SI_ROOT))


def lire_doc(p, limite=2 * 1024 * 1024):
    texte = read_text(p, limite)
    fm, corps = front_matter(texte)
    return fm, corps, texte


def get_json(url, **kw):
    try:
        r = httpx.get(url, timeout=kw.pop("timeout", 4), **kw)
        r.raise_for_status()
        return r.json()
    except (httpx.HTTPError, OSError, ValueError):
        return None


def jeton_team():
    try:
        return JETON_TEAM_F.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def team(methode, chemin, corps=None, timeout=6):
    try:
        r = httpx.request(methode, TEAM_API + chemin, json=corps, timeout=timeout,
                          headers={"Authorization": f"Bearer {jeton_team()}"})
        return r.status_code, (r.json() if r.content else {})
    except (httpx.HTTPError, OSError, ValueError) as e:
        return 0, {"erreur": type(e).__name__}


def agent(methode, chemin, corps=None, timeout=20):
    try:
        jeton = JETON_AGENT_F.read_text(encoding="utf-8").strip()
    except OSError:
        return 0, {"refus": "si-agent non installé (étape 81) ou jeton canal-ui non monté"}
    try:
        r = httpx.request(methode, AGENT_API + chemin, json=corps, timeout=timeout,
                          headers={"Authorization": f"Bearer {jeton}"})
        return r.status_code, (r.json() if r.content else {})
    except (httpx.HTTPError, OSError, ValueError) as e:
        return 0, {"refus": f"si-agent injoignable ({type(e).__name__})"}


# --- authentification ---------------------------------------------------------------------------------------------

class Connexion(Exception):
    pass


class Interdit(Exception):
    pass


@app.exception_handler(Connexion)
async def _vers_connexion(request, exc):
    return RedirectResponse("/login", status_code=303)


@app.exception_handler(Interdit)
async def _interdit(request, exc):
    return HTMLResponse(f"<h1>Refusé</h1><p>{str(exc)[:200]}</p><p><a href='/'>Retour</a></p>", status_code=403)


def utilisateurs():
    try:
        d = json.loads(UTIL_F.read_text(encoding="utf-8"))
        return d.get("utilisateurs", {}) if isinstance(d, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def verifier_mdp(stocke, mdp):
    try:
        algo, n, r, p, sel, h = stocke.split("$")
        if algo != "scrypt":
            return False
        attendu = base64.b64decode(h)
        calc = hashlib.scrypt(mdp.encode("utf-8"), salt=base64.b64decode(sel), n=int(n), r=int(r), p=int(p),
                              maxmem=128 * 1024 * 1024, dklen=len(attendu))
        return hmac.compare_digest(calc, attendu)
    except (ValueError, TypeError):
        return False


def cle_session():
    k = CLE_F.read_bytes().strip()
    if len(k) < 32:
        raise RuntimeError("clé de session absente ou trop courte (étape 75)")
    return k


def signer(d):
    brut = base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":")).encode()).decode()
    return f"{brut}.{hmac.new(cle_session(), brut.encode(), hashlib.sha256).hexdigest()}"


def session(request, role=None):
    v = request.cookies.get(COOKIE, "")
    if "." not in v:
        raise Connexion()
    brut, sig = v.rsplit(".", 1)
    if not hmac.compare_digest(sig, hmac.new(cle_session(), brut.encode(), hashlib.sha256).hexdigest()):
        raise Connexion()
    try:
        d = json.loads(base64.urlsafe_b64decode(brut.encode()))
    except (ValueError, json.JSONDecodeError):
        raise Connexion() from None
    u = utilisateurs().get(d.get("u", ""))
    if not u or u.get("desactive") or d.get("exp", 0) < time.time() or u.get("version", 0) != d.get("v"):
        raise Connexion()
    d["role"] = u.get("role", "lecteur")
    if role == "admin" and d["role"] != "admin":
        raise Interdit("Action réservée au rôle admin.")
    return d


def csrf(s, jeton):
    if not jeton or not hmac.compare_digest(str(jeton), s.get("csrf", "")):
        raise Interdit("Jeton de formulaire invalide (recharger la page).")


@app.middleware("http")
async def entetes(request: Request, call_next):
    if request.method == "POST":
        origine = request.headers.get("origin")
        if origine and origine != "null":
            hote = re.sub(r"^https?://", "", origine).split("/")[0].split(":")[0]
            if hote not in HOTES:
                return Response("Origine refusée", status_code=403)
        if request.url.path == "/depot":
            n = request.headers.get("content-length")
            if not n or not n.isdigit():
                return Response("Content-Length requis", status_code=411)
            if int(n) > DEPOT_MAX + 1024 * 1024:
                return Response(f"Fichier trop gros (max {DEPOT_MAX // (1024 * 1024)} Mo)", status_code=413)
    rep = await call_next(request)
    rep.headers["Content-Security-Policy"] = CSP
    rep.headers["X-Content-Type-Options"] = "nosniff"
    rep.headers["Referrer-Policy"] = "no-referrer"
    rep.headers["X-Frame-Options"] = "DENY"
    rep.headers["Cache-Control"] = "no-store"
    return rep


def page(request, nom, s, **ctx):
    return gabarits.TemplateResponse(request, nom, {"s": s, "maintenant": maintenant().strftime("%Y-%m-%d %H:%M"), **ctx})


@app.get("/sante")
def sante():
    return JSONResponse({"statut": "ok"})


@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request, erreur: str = ""):
    return gabarits.TemplateResponse(request, "login.html", {"erreur": erreur[:100], "s": None})


@app.post("/login")
def login(request: Request, utilisateur: str = Form(...), mdp: str = Form(...)):
    nom = utilisateur.strip().lower()[:64]
    with _verrou:
        n, jusqu = _echecs.get(nom, (0, 0))
    if jusqu > time.time():
        journal(nom, "connexion", resultat="verrouillé")
        return RedirectResponse("/login?erreur=Compte+temporairement+verrouill%C3%A9", status_code=303)
    u = utilisateurs().get(nom)
    if not u or u.get("desactive") or not verifier_mdp(u.get("mdp", ""), mdp):
        with _verrou:
            n += 1
            _echecs[nom] = (n, time.time() + 900 if n >= 5 else 0)
        journal(nom, "connexion", resultat="échec")
        time.sleep(1)
        return RedirectResponse("/login?erreur=Identifiants+invalides", status_code=303)
    with _verrou:
        _echecs.pop(nom, None)
    jeton = signer({"u": nom, "v": u.get("version", 0), "exp": int(time.time()) + SESSION_S,
                    "csrf": secrets.token_urlsafe(24)})
    rep = RedirectResponse("/", status_code=303)
    rep.set_cookie(COOKIE, jeton, max_age=SESSION_S, httponly=True, samesite="strict", secure=SECURE, path="/")
    journal(nom, "connexion")
    return rep


@app.post("/logout")
def logout(request: Request, csrf_jeton: str = Form("")):
    try:
        s = session(request)
        csrf(s, csrf_jeton)
        journal(s["u"], "déconnexion")
    except (Connexion, Interdit):
        pass
    rep = RedirectResponse("/login", status_code=303)
    rep.delete_cookie(COOKIE, path="/")
    return rep


# --- tableau de bord ----------------------------------------------------------------------------------------------

def derniere_indexation():
    f = sorted(ADM.glob("ingest-*.json"))
    try:
        return json.loads(f[-1].read_text(encoding="utf-8")) if f else None
    except (OSError, json.JSONDecodeError):
        return None


def dossiers():
    if not DECISIONS.exists():
        return []
    out = []
    for p in sorted((x for x in DECISIONS.glob("*.md") if not x.name.endswith(SUFFIXE_HUMAIN)),
                    key=lambda x: x.stat().st_mtime, reverse=True)[:300]:
        try:
            fm = front_matter(read_text(p, 64 * 1024))[0]
        except OSError:
            continue
        h = humain(p)[0]
        out.append({"nom": p.name, "id": fm.get("id", ""), "titre": fm.get("titre", p.stem), "date": fm.get("date", ""),
                    "statut": fm.get("statut", ""), "risque": fm.get("niveau_risque", ""),
                    "alertes": fm.get("alertes_bloquantes", 0), "double": fm.get("double_validation", False),
                    "diffusion": fm.get("diffusion", ""), "humain": h.get("decision", "")})
    return out


def propositions():
    if not PROP.exists():
        return []
    out = []
    for p in sorted(PROP.rglob("*.md"), key=lambda x: x.stat().st_mtime, reverse=True)[:300]:
        out.append({"rel": str(p.relative_to(PROP)), "date": dt.date.fromtimestamp(p.stat().st_mtime).isoformat(),
                    "diff": p.with_suffix(".diff").exists(), "taille": p.stat().st_size})
    return out


def fichiers_depot():
    if not DEPOT.exists():
        return []
    out = []
    for p in sorted((x for x in DEPOT.iterdir() if x.is_file() and not x.name.startswith(".")
                     and x.suffix != ".sha256"), key=lambda x: x.stat().st_mtime, reverse=True)[:100]:
        empreinte = p.with_name(p.name + ".sha256")
        out.append({"nom": p.name, "taille_mo": round(p.stat().st_size / 1e6, 1),
                    "date": dt.datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M"),
                    "sha256": empreinte.read_text(encoding="utf-8").split()[0] if empreinte.exists() else ""})
    return out


@app.get("/", response_class=HTMLResponse)
def tableau(request: Request):
    s = session(request)
    version = (get_json(f"{OLLAMA}/api/version") or {}).get("version")
    charges = (get_json(f"{OLLAMA}/api/ps") or {}).get("models", [])
    nb_modeles = len((get_json(f"{OLLAMA}/api/tags") or {}).get("models", []))
    col = (get_json(f"{QDRANT}/collections/{COLLECTION}") or {}).get("result") or {}
    code, etat = team("GET", "/v1/etat")
    dos = dossiers()
    return page(request, "tableau.html", s, ollama={"version": version, "charges": charges, "nb": nb_modeles},
                qdrant={"points": col.get("points_count"), "statut": col.get("status")},
                team={"ok": code == 200, "etat": etat if code == 200 else {}},
                ingest=derniere_indexation(),
                compteurs={"attente": sum(1 for d in dos if not d["humain"] and d["statut"].startswith("en-attente")),
                           "dossiers": len(dos), "propositions": len(propositions()), "depot": len(fichiers_depot())})


# --- dossiers de décision -----------------------------------------------------------------------------------------

def humain(dossier):
    side = dossier.with_name(dossier.name.removesuffix(".md") + SUFFIXE_HUMAIN)
    if not side.exists():
        return {}, side
    try:
        return front_matter(read_text(side, 64 * 1024))[0], side
    except OSError:
        return {}, side


@app.get("/decisions", response_class=HTMLResponse)
def decisions(request: Request):
    s = session(request)
    return page(request, "decisions.html", s, dossiers=dossiers())


@app.get("/decisions/voir", response_class=HTMLResponse)
def decision_voir(request: Request, f: str):
    s = session(request)
    p = sur(DECISIONS, f) if NOM_DOSSIER.match(f or "") and not f.endswith(SUFFIXE_HUMAIN) else None
    if not p:
        raise Interdit("Dossier introuvable.")
    fm, corps, _ = lire_doc(p)
    h, _ = humain(p)
    return page(request, "decision.html", s, nom=p.name, fm=fm, corps=corps, humain=h, empreinte=sha256(p))


@app.post("/decisions/valider")
def decision_valider(request: Request, f: str = Form(...), decision: str = Form(...), commentaire: str = Form(""),
                     empreinte: str = Form(...), alertes_levees: str = Form(""), csrf_jeton: str = Form("")):
    s = session(request, "admin")
    csrf(s, csrf_jeton)
    if decision not in ("approuve", "refuse", "complement"):
        raise Interdit("Décision inconnue.")
    p = sur(DECISIONS, f) if NOM_DOSSIER.match(f or "") and not f.endswith(SUFFIXE_HUMAIN) else None
    if not p:
        raise Interdit("Dossier introuvable.")
    actuelle = sha256(p)
    if not hmac.compare_digest(actuelle, empreinte):
        raise Interdit("Le dossier a changé depuis son affichage : le relire avant de décider.")
    fm, _, _ = lire_doc(p)
    if decision == "approuve" and int(fm.get("alertes_bloquantes") or 0) and alertes_levees != "oui":
        raise Interdit("Alertes bloquantes non levées : cocher la levée explicite (et la motiver en commentaire).")
    if decision == "approuve" and fm.get("statut") == "incomplet":
        raise Interdit("Dossier incomplet : le faire reprendre (si-team reprendre) avant de l'approuver.")
    ancien, side = humain(p)
    approbations = [a for a in (ancien.get("approbations") or []) if isinstance(a, dict)] \
        if ancien.get("empreinte_dossier_sha256") == actuelle else []
    date = maintenant().isoformat(timespec="seconds")
    if decision == "approuve":
        if not any(a.get("validateur") == s["u"] for a in approbations):
            approbations.append({"validateur": s["u"], "date": date})
        requis = 2 if fm.get("double_validation") else 1
        etat = "approuve" if len(approbations) >= requis else f"approbation-partielle-{len(approbations)}-sur-{requis}"
    else:
        approbations, etat = [], decision
    commentaire = commentaire.strip()[:2000]
    entete = {"type": "decision-humaine", "dossier": _rel(p), "id": fm.get("id", ""), "titre": fm.get("titre", ""),
              "decision": etat, "dernier_validateur": s["u"], "date": date, "approbations": approbations,
              "double_validation": bool(fm.get("double_validation")), "empreinte_dossier_sha256": actuelle,
              "alertes_bloquantes_levees": alertes_levees == "oui", "niveau": "N3",
              "diffusion": fm.get("diffusion", "local")}
    libelle = {"approuve": "GO (approuvé)", "refuse": "REFUS", "complement": "COMPLÉMENT DEMANDÉ"}.get(
        etat, f"approbation partielle ({len(approbations)} sur 2)")
    texte =("---\n" + yaml.safe_dump(entete, allow_unicode=True, sort_keys=False, width=1000) + "---\n\n"
             f"# Décision humaine — {fm.get('titre', p.stem)}\n\n- Décision : **{libelle}**\n"
             f"- Dernier validateur : {s['u']} ({date})\n"
             + "".join(f"- Approbation : {a['validateur']} ({a['date']})\n" for a in approbations)
             + f"- Empreinte SHA-256 du dossier : `{actuelle}`\n- Commentaire : {commentaire or '—'}\n\n"
             "> Le runner (N3) n'exécutera que si la décision est « approuve » et que l'empreinte du dossier est "
             "inchangée, étape par étape, avec sauvegarde préalable et contrôle après chaque étape.\n")
    tmp = side.with_name(f".{side.name}.tmp")
    tmp.write_text(texte, encoding="utf-8", newline="\n")
    os.replace(tmp, side)
    with open(UIADM / "validations.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"horodatage": date, "utilisateur": s["u"], "dossier": _rel(p), "decision": etat,
                             "saisie": decision, "empreinte": actuelle, "commentaire": commentaire},
                            ensure_ascii=False) + "\n")
    journal(s["u"], "décision", _rel(p), etat)
    return RedirectResponse(f"/decisions/voir?f={p.name}", status_code=303)


# --- agent d'exécution si-agent (validation des actions proposées par l'IA) -------------------------------------------

@app.get("/agent", response_class=HTMLResponse)
def agent_liste(request: Request, statut: str = "en_attente"):
    s = session(request)
    if statut not in ("en_attente", "executee", "echec", "retour-arriere", "refusee", "expiree", "en_cours", "annulee"):
        statut = "en_attente"
    _, d = agent("GET", f"/v1/demandes?statut={statut}")
    _, sante_ = agent("GET", "/v1/catalogue")
    return page(request, "agent.html", s, demandes=list(reversed(d.get("demandes") or [])), erreur=d.get("refus"),
                statut=statut, kill=bool((sante_ or {}).get("kill_switch")))


@app.get("/agent/voir", response_class=HTMLResponse)
def agent_voir(request: Request, id: str, message: str = ""):  # noqa: A002
    s = session(request)
    if not RX_AGENT_ID.match(id or ""):
        raise Interdit("Identifiant de demande invalide.")
    code, d = agent("GET", f"/v1/demandes/{id}")
    if code != 200:
        raise Interdit(str(d.get("refus") or d.get("erreur") or "demande introuvable"))
    return page(request, "agent_demande.html", s, d=d, message=message[:300],
                resultat=json.dumps(d.get("resultat"), ensure_ascii=False, indent=1) if d.get("resultat") else "")


@app.post("/agent/valider")
def agent_valider(request: Request, id: str = Form(...), decision: str = Form(...), empreinte: str = Form(...),
                  totp: str = Form(""), commentaire: str = Form(""), csrf_jeton: str = Form("")):
    s = session(request, "admin")
    csrf(s, csrf_jeton)
    if not RX_AGENT_ID.match(id or "") or decision not in ("valider", "refuser"):
        raise Interdit("Requête invalide.")
    if decision == "valider" and not re.fullmatch(r"\d{6}", totp.strip()):
        raise Interdit("Code TOTP à 6 chiffres obligatoire sur cette page.")
    code, r = agent("POST", f"/v1/demandes/{id}/valider", {"identite": s["u"], "empreinte": empreinte, "decision": decision,
                                                            "totp": totp.strip(), "commentaire": commentaire[:300]})
    journal(s["u"], f"agent-{decision}", id, "ok" if code == 200 else "refus")
    msg = f"{decision} : statut {r.get('statut')}" if code == 200 else f"refus : {r.get('refus') or r.get('erreur')}"
    return RedirectResponse(f"/agent/voir?id={id}&message={urllib.parse.quote(msg)}", status_code=303)


@app.post("/agent/arret")
def agent_arret(request: Request, motif: str = Form(""), csrf_jeton: str = Form("")):
    s = session(request, "admin")
    csrf(s, csrf_jeton)
    code, r = agent("POST", "/v1/arret", {"identite": s["u"], "motif": motif[:200]})
    journal(s["u"], "agent-arret", "", "ok" if code == 200 else "refus")
    return RedirectResponse("/agent", status_code=303)


# --- propositions documentaires -----------------------------------------------------------------------------------

def cible_probable(rel):
    p = pathlib.PurePosixPath(rel)
    base = re.sub(r"-\d{8}-\d{4,6}$", "", p.stem)
    if p.parts[0] == "actifs":
        return f"30_DOCUMENTATION/actifs/{base}.md"
    return f"30_DOCUMENTATION/{'/'.join(p.parts[:-1]) + '/' if len(p.parts) > 1 else ''}{base}.md"


@app.get("/propositions", response_class=HTMLResponse)
def propositions_liste(request: Request):
    s = session(request)
    return page(request, "propositions.html", s, props=propositions())


@app.get("/propositions/voir", response_class=HTMLResponse)
def proposition_voir(request: Request, f: str):
    s = session(request)
    p = sur(PROP, f)
    if not p:
        raise Interdit("Proposition introuvable.")
    _, _, texte = lire_doc(p)
    d = p.with_suffix(".diff")
    diff = read_text(d, 1024 * 1024) if d.exists() else ""
    return page(request, "proposition.html", s, rel=str(p.relative_to(PROP)), texte=texte, diff=diff,
                cible=cible_probable(str(p.relative_to(PROP))))


@app.post("/propositions/traiter")
def proposition_traiter(request: Request, f: str = Form(...), action: str = Form(...), commentaire: str = Form(""),
                        csrf_jeton: str = Form("")):
    s = session(request, "admin")
    csrf(s, csrf_jeton)
    if action not in ("validee", "rejetee"):
        raise Interdit("Action inconnue.")
    p = sur(PROP, f)
    if not p:
        raise Interdit("Proposition introuvable.")
    rel = p.relative_to(PROP)
    dest = TRAITEES / action / rel.parent
    dest.mkdir(parents=True, exist_ok=True)
    horo = maintenant().strftime("%Y%m%d-%H%M%S")
    empreinte = sha256(p)
    cible = dest / f"{p.stem}.{horo}{p.suffix}"
    shutil.move(str(p), cible)
    d = p.with_suffix(".diff")
    if d.exists():
        shutil.move(str(d), dest / f"{p.stem}.{horo}.diff")
    with open(UIADM / "propositions.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"horodatage": maintenant().isoformat(timespec="seconds"), "utilisateur": s["u"],
                             "proposition": str(rel), "action": action, "empreinte": empreinte,
                             "archive": _rel(cible), "cible_probable": cible_probable(str(rel)),
                             "commentaire": commentaire.strip()[:2000]}, ensure_ascii=False) + "\n")
    journal(s["u"], f"proposition {action}", str(rel))
    return page(request, "traitee.html", s, action=action, rel=str(rel), archive=_rel(cible),
                cible=cible_probable(str(rel)), racine=str(SI_ROOT))


# --- rapports -----------------------------------------------------------------------------------------------------

@app.get("/rapports", response_class=HTMLResponse)
def rapports(request: Request):
    s = session(request)
    liste = []
    for base, motif in RAPPORTS:
        b = SI_ROOT / base
        if b.exists():
            for p in sorted(b.glob(motif), key=lambda x: x.stat().st_mtime, reverse=True)[:60]:
                if p.is_file():
                    liste.append({"rel": _rel(p), "date": dt.date.fromtimestamp(p.stat().st_mtime).isoformat()})
    return page(request, "rapports.html", s, rapports=liste)


@app.get("/rapports/voir", response_class=HTMLResponse)
def rapport_voir(request: Request, f: str):
    s = session(request)
    p = None
    for base, _ in RAPPORTS:
        if f.startswith(base + "/"):
            p = sur(SI_ROOT / base, f[len(base) + 1:])
            break
    if not p:
        raise Interdit("Rapport introuvable.")
    _, _, texte = lire_doc(p)
    return page(request, "voir.html", s, titre=f, texte=texte)


# --- modèles Ollama -----------------------------------------------------------------------------------------------

def _telecharger(nom, utilisateur):
    try:
        with httpx.stream("POST", f"{OLLAMA}/api/pull", json={"model": nom, "stream": True}, timeout=None) as r:
            r.raise_for_status()
            for ligne in r.iter_lines():
                try:
                    d = json.loads(ligne)
                except json.JSONDecodeError:
                    continue
                total, fait = d.get("total") or 0, d.get("completed") or 0
                avance = f" {fait * 100 // total} %" if total else ""
                with _verrou:
                    _telechargements[nom] = f"{d.get('status', '')}{avance}"[:120]
                if d.get("error"):
                    raise RuntimeError(str(d["error"])[:200])
        with _verrou:
            _telechargements[nom] = "terminé"
        journal(utilisateur, "modèle téléchargé", nom)
    except (httpx.HTTPError, OSError, RuntimeError) as e:
        with _verrou:
            _telechargements[nom] = f"échec : {str(e)[:150]}"
        journal(utilisateur, "modèle téléchargé", nom, "échec")


@app.get("/modeles", response_class=HTMLResponse)
def modeles(request: Request):
    s = session(request)
    tags = (get_json(f"{OLLAMA}/api/tags") or {}).get("models", [])
    charges = {m.get("name"): m for m in (get_json(f"{OLLAMA}/api/ps") or {}).get("models", [])}
    with _verrou:
        tel = dict(_telechargements)
    return page(request, "modeles.html", s, tags=tags, charges=charges, telechargements=tel,
                conf={"rapide": CFG.get("TEAM_MODEL_FAST") or CFG.get("ASSISTANT_NAME", "si-assistant"),
                      "profond": CFG.get("TEAM_MODEL_DEEP") or CFG.get("LLM_MODEL_ALT", ""),
                      "embeddings": CFG.get("EMBED_MODEL", "bge-m3")})


@app.post("/modeles/action")
def modele_action(request: Request, nom: str = Form(...), action: str = Form(...), csrf_jeton: str = Form("")):
    s = session(request, "admin")
    csrf(s, csrf_jeton)
    nom = nom.strip()
    if not NOM_MODELE.match(nom):
        raise Interdit("Nom de modèle invalide.")
    if action == "decharger":
        try:
            httpx.post(f"{OLLAMA}/api/generate", json={"model": nom, "keep_alive": 0}, timeout=30)
            journal(s["u"], "modèle déchargé", nom)
        except (httpx.HTTPError, OSError):
            journal(s["u"], "modèle déchargé", nom, "échec")
    elif action == "telecharger":
        with _verrou:
            en_cours = sum(1 for v in _telechargements.values() if v not in ("terminé",) and not v.startswith("échec"))
            if en_cours >= 1:
                raise Interdit("Un téléchargement est déjà en cours.")
            _telechargements[nom] = "démarrage"
        threading.Thread(target=_telecharger, args=(nom, s["u"]), daemon=True).start()
        journal(s["u"], "modèle demandé", nom)
    else:
        raise Interdit("Action inconnue.")
    return RedirectResponse("/modeles", status_code=303)


@app.get("/identifiants", response_class=HTMLResponse)
def identifiants_page(request: Request, message: str = ""):
    s = session(request, "admin")
    rows, apis, erreur = [], [], ""
    try:
        jeton = IDENTIFIANTS_JETON_F.read_text(encoding="utf-8").strip()
        r = httpx.get(IDENTIFIANTS_API + "/v1/credentials", headers={"Authorization": f"Bearer {jeton}"}, timeout=5)
        if r.status_code == 200:
            rows = r.json().get("identifiants", [])
        else:
            erreur = "Le service de coffre a refusé la consultation."
        api_r = httpx.get(IDENTIFIANTS_API + "/v1/apis", headers={"Authorization": f"Bearer {jeton}"}, timeout=5)
        if api_r.status_code == 200:
            apis = api_r.json().get("apis", [])
        else:
            erreur = "La liste des API configurées est indisponible."
    except (OSError, httpx.HTTPError, ValueError):
        erreur = "Le service de coffre est indisponible."
    texte = {"enregistre": "Identifiant chiffré et activation du connecteur demandée.",
             "erreur": "Enregistrement non confirmé ; vérifier l'état des connecteurs.",
             "api-enregistree": "API enregistrée ; le connecteur a été redémarré et sa cible vérifiée.",
             "api-erreur": "API non configurée ou état non confirmé ; consulter les erreurs de configuration."}.get(message, "")
    return page(request, "identifiants.html", s, identifiants=rows, apis=apis, erreur=erreur, message=texte)


@app.post("/identifiants")
def identifiants_enregistrer(request: Request, identifiant: str = Form(...), secret: str = Form(...),
                              csrf_jeton: str = Form("")):
    s = session(request, "admin")
    csrf(s, csrf_jeton)
    identifiant = identifiant.strip()
    if not re.fullmatch(r"si-api-[a-z0-9-]{1,40}", identifiant) or not secret.strip() or len(secret.encode("utf-8")) > 16384:
        journal(s["u"], "credential-api", identifiant[:48], resultat="refus")
        return RedirectResponse("/identifiants?message=erreur", status_code=303)
    try:
        jeton = IDENTIFIANTS_JETON_F.read_text(encoding="utf-8").strip()
        r = httpx.post(IDENTIFIANTS_API + "/v1/credentials",
                       headers={"Authorization": f"Bearer {jeton}"},
                       json={"identifiant": identifiant, "secret": secret}, timeout=60)
        result = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        ok = r.status_code == 200 and result.get("statut") == "enregistre"
    except (OSError, httpx.HTTPError, ValueError):
        ok = False
    secret = ""
    journal(s["u"], "credential-api", identifiant, resultat="enregistre" if ok else "échec")
    return RedirectResponse("/identifiants?message=" + ("enregistre" if ok else "erreur"), status_code=303)


@app.post("/identifiants/api")
def identifiants_api_configurer(request: Request, api_id: str = Form(...), url: str = Form(...),
                                 credential_id: str = Form(...), auth_mode: str = Form(...),
                                 auth_header: str = Form("x-api-key"), routes_json: str = Form(...),
                                 csrf_jeton: str = Form("")):
    s = session(request, "admin")
    csrf(s, csrf_jeton)
    try:
        routes = json.loads(routes_json)
        if not isinstance(routes, list) or not 1 <= len(routes) <= 20 or len(routes_json) > 12000:
            raise ValueError
        jeton = IDENTIFIANTS_JETON_F.read_text(encoding="utf-8").strip()
        r = httpx.post(IDENTIFIANTS_API + "/v1/apis", headers={"Authorization": f"Bearer {jeton}"},
                       json={"identifiant": api_id.strip(), "url": url.strip(),
                             "credential_id": credential_id.strip(), "auth_mode": auth_mode,
                             "auth_header": auth_header.strip(), "routes": routes}, timeout=60)
        data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        ok = r.status_code == 200 and data.get("statut") == "configure"
    except (OSError, httpx.HTTPError, ValueError, TypeError):
        ok = False
    journal(s["u"], "api-interne-configurer", api_id.strip()[:40], resultat="configure" if ok else "échec")
    return RedirectResponse("/identifiants?message=" + ("api-enregistree" if ok else "api-erreur"), status_code=303)


# --- boîte de dépôt -----------------------------------------------------------------------------------------------

@app.get("/depot", response_class=HTMLResponse)
def depot(request: Request):
    s = session(request)
    return page(request, "depot.html", s, fichiers=fichiers_depot(), max_mo=DEPOT_MAX // (1024 * 1024),
                racine=str(DEPOT))


@app.post("/depot")
def depot_envoi(request: Request, fichier: UploadFile = File(...), csrf_jeton: str = Form("")):
    s = session(request, "admin")
    csrf(s, csrf_jeton)
    nom_src = pathlib.PurePath((fichier.filename or "fichier").replace("\\", "/")).name
    sur_nom = re.sub(r"[^A-Za-z0-9._-]+", "_", nom_src).strip("._")[:120] or "fichier"
    nom = f"{maintenant():%Y%m%d-%H%M%S}_{s['u']}_{sur_nom}"
    dest = DEPOT / nom
    h, taille = hashlib.sha256(), 0
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
    try:
        with os.fdopen(fd, "wb") as out:
            while True:
                b = fichier.file.read(1 << 20)
                if not b:
                    break
                taille += len(b)
                if taille > DEPOT_MAX:
                    raise ValueError("trop gros")
                h.update(b)
                out.write(b)
    except (ValueError, OSError) as e:
        dest.unlink(missing_ok=True)
        journal(s["u"], "dépôt", nom, f"échec : {type(e).__name__}")
        raise Interdit(f"Dépôt refusé ({e}).") from None
    (DEPOT / f"{nom}.sha256").write_text(f"{h.hexdigest()}  {nom}\n", encoding="utf-8")
    journal(s["u"], "dépôt", nom, taille=taille, sha256=h.hexdigest())
    return RedirectResponse("/depot", status_code=303)


# --- cellule SI ---------------------------------------------------------------------------------------------------

@app.get("/cellule", response_class=HTMLResponse)
def cellule(request: Request):
    s = session(request)
    code, d = team("GET", "/v1/decisions")
    return page(request, "cellule.html", s, ok=code == 200, travaux=d.get("travaux", []) if code == 200 else [],
                erreur="" if code == 200 else f"API de la cellule SI indisponible ({code or d.get('erreur')})")


@app.post("/cellule")
def cellule_soumettre(request: Request, demande: str = Form(...), titre: str = Form(""), rapide: str = Form(""),
                      escalade: str = Form(""), diffusion: str = Form("local"), csrf_jeton: str = Form("")):
    s = session(request)
    csrf(s, csrf_jeton)
    if not demande.strip():
        raise Interdit("Demande vide.")
    code, d = team("POST", "/v1/decisions", {"demande": demande.strip()[:8000], "titre": titre.strip()[:120],
                                             "rapide": rapide == "oui", "escalade": escalade == "oui",
                                             "diffusion": "cloud-ok" if diffusion == "cloud-ok" else "local",
                                             "demandeur": f"gestion:{s['u']}"}, timeout=15)
    journal(s["u"], "demande cellule SI", d.get("id", ""), "ok" if code == 202 else f"échec {code}")
    if code != 202:
        raise Interdit(f"Soumission refusée ({code} : {d.get('erreur', '')}).")
    return RedirectResponse("/cellule", status_code=303)
