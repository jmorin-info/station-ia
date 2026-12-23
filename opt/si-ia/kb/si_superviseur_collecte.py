#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""si_superviseur_collecte.py : collecteur d'etat du superviseur si-ia (LECTURE SEULE).

Chantier 20261210 - Lot A. Phase preparatoire :  deploye par l'agent principal sur go de l’administrateur.

Produit /var/lib/si-ia/superviseur/etat.json conforme au CONTRAT COMMUN (BRIEF-COMMUN.md), a partir de
toutes les sources en lecture seule de la station :
  - GPU / modeles charges : GET http://127.0.0.1:11434/api/ps (+ VRAM totale via sysfs DRM).
  - Cellule multi-agents si-team : GET http://127.0.0.1:8091/ (jeton requis -> mode degrade "indisponible"
    si 401/erreur ; on NE CHERCHE PAS le jeton). Decisions recentes listees si lisibles (noms + mtime, pas le contenu).
  - Agent local Codex : sessions .../codex-local/sessions/AAAA/MM/JJ/rollout-*.jsonl (mtime = activite) + process
    codex en cours (/proc, lecture seule) ; comptage best-effort des "spawns".
  - mcpo : pour chaque serveur, GET http://127.0.0.1:<port>/<serveur>/openapi.json (200 = vivant).
  - Services / timers si-* : systemctl show / list-timers (subprocess lecture seule).
  - Disque : shutil.disk_usage sur / et sur le dossier des modeles.

GARDE-FOUS (regles du brief, non negociables) :
  - Aucune commande d'ECRITURE/restart/kill cote SI ; uniquement ollama ps, systemctl show/list, ss, curl GET local,
    lecture de /proc et de fichiers. Timeouts courts (~3-5 s). Chaque sonde isolee : une sonde qui echoue ne casse rien.
  - Jamais de secret dans l'etat : on ne lit pas de jeton ; les champs texte libres passent par masquer() (filet).
  - Ecriture ATOMIQUE (tmp + os.replace). Historique leger append-only hist/AAAAMMJJ.jsonl (1 ligne/passage).
  - --simuler : ecrit dans un dossier de test et imprime l'etat (rien dans /var/lib/si-ia).

Compatible Python 3 stdlib seule, lancable `python3 -I`.
"""
import argparse, glob, json, os, re, shutil, socket, subprocess, sys, time, urllib.request, urllib.error
from datetime import datetime

VERSION = "1.0.0"

# ------------------------------------------------------------------ configuration (env > defaut)
def env(k, d):
    return os.environ.get(k, d)

BASE_DEF        = env("SI_SUP_BASE", "/var/lib/si-ia/superviseur")
OLLAMA_URL      = env("SI_SUP_OLLAMA", "http://127.0.0.1:11434")
SITEAM_URL      = env("SI_SUP_SITEAM", "http://127.0.0.1:8091")
MCPO_HOTE       = env("SI_SUP_MCPO_HOTE", "127.0.0.1")
DECISIONS_DIR   = env("SI_SUP_DECISIONS", "/opt/si-ia/team/80_MEMOIRE_OPERATIONNELLE/decisions")
CODEX_SESSIONS  = env("SI_SUP_CODEX_SESSIONS", "/var/lib/si-ia/codex-local/sessions")
MODELES_DIR     = env("SI_SUP_MODELES_DIR", "/srv/si-kb/models")
MCPO_CONF       = env("SI_SUP_MCPO_CONF", "/etc/si-ia/superviseur/mcpo-serveurs.txt")
# Fenetres / seuils (modifiables par env)
HTTP_TIMEOUT    = float(env("SI_SUP_HTTP_TIMEOUT", "4"))
CMD_TIMEOUT     = float(env("SI_SUP_CMD_TIMEOUT", "5"))
CODEX_FENETRE_H = float(env("SI_SUP_CODEX_FENETRE_H", "12"))   # ne lister que les sessions touchees depuis N h
CODEX_ACTIF_S   = float(env("SI_SUP_CODEX_ACTIF_S", "120"))    # mtime < N s -> actif
CODEX_ATTENTE_S = float(env("SI_SUP_CODEX_ATTENTE_S", "900"))  # mtime < N s -> attente, au-dela idle
BOUCLE_WINDOW_S = float(env("SI_SUP_BOUCLE_WINDOW_S", "300"))  # fenetre de detection d'emballement (busy-loop)
BOUCLE_CMD_MIN  = int(env("SI_SUP_BOUCLE_CMD_MIN", "12"))      # nb min de commandes (function_call) sur la fenetre pour evaluer
BOUCLE_REPET    = int(env("SI_SUP_BOUCLE_REPET", "8"))         # repetitions d'une MEME commande (nombres masques) -> emballement
DISK_ATTENTION  = int(env("SI_SUP_DISK_ATTENTION", "90"))
DISK_CRITIQUE   = int(env("SI_SUP_DISK_CRITIQUE", "95"))
GPU_ATTENTION   = int(env("SI_SUP_GPU_ATTENTION", "97"))

# Liste de serveurs mcpo par defaut (FALLBACK) : utilisee seulement si on ne peut pas la deduire du
# fichier de conf ni du --config mcpo. A ajuster sur la station (voir Rapport.md, hypotheses).
MCPO_SERVEURS_DEFAUT = [
    "si-rag", "si-memoire", "si-ingestion", "si-web", "si-graph", "si-docs", "si-docs-fichiers",
    "si-team", "si-forensic-reseau", "si-triage-fichier", "si-vmware", "si-veeam", "si-centreon",
    "si-m365", "si-labops", "si-projet", "si-image", "si-scan", "si-omnisloth", "si-vb365",
    "si-n8n", "si-gitea",
]

# ------------------------------------------------------------------ filet anti-secret (aucun secret ne doit sortir)
MASQUES = [
    (re.compile(r'(?i)\b(pass(?:word|wd|phrase)?|pwd|secret|token|jeton|api[_-]?key|apikey|bearer|'
                r'authorization|credential|cle_\w+|key)(\w*)(\s*[=:]\s*|\s+)("[^"]*"|\'[^\']*\'|[^\s;|&]+)'),
     r'\1\2\3<masque>'),
    (re.compile(r'\b(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|'
                r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})'), '<masque>'),
    (re.compile(r'\b[A-Za-z0-9+/_=-]{48,}\b'), '<masque-long>'),
]

def masquer(s, n=400):
    s = str(s or "")
    for rx, rep in MASQUES:
        s = rx.sub(rep, s)
    return s[:n]

# ------------------------------------------------------------------ utilitaires
def iso_local(epoch=None):
    if epoch is None:
        return datetime.now().astimezone().isoformat(timespec="seconds")
    return datetime.fromtimestamp(epoch).astimezone().isoformat(timespec="seconds")

def iso_to_epoch(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp()
    except Exception:
        # formats systemd "Tue 2026-12-10 15:40:00 CET" -> best effort
        m = re.search(r"(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})", str(s))
        if m:
            try:
                return datetime.fromisoformat(m.group(1) + "T" + m.group(2)).astimezone().timestamp()
            except Exception:
                return None
    return None

def usec_iso(v):
    """Rend lisible une propriete systemd *USec (microsecondes epoch entieres) ou un timestamp deja texte."""
    v = str(v or "").strip()
    if not v or v in ("0", "n/a"):
        return ""
    if v.isdigit():
        try:
            return iso_local(int(v) / 1e6)
        except Exception:
            return ""
    return masquer(v, 60)

def http_get(url, timeout=HTTP_TIMEOUT):
    """GET local -> (code, bytes). Jamais d'entete d'auth, jamais de secret envoye."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.getcode(), r.read()
    except urllib.error.HTTPError as e:
        return e.code, b""
    except Exception:
        return None, b""

def http_json(url, timeout=HTTP_TIMEOUT):
    code, body = http_get(url, timeout)
    if code == 200 and body:
        try:
            return json.loads(body)
        except Exception:
            return None
    return None

def run(cmd, timeout=CMD_TIMEOUT):
    """subprocess lecture seule -> (rc, stdout). N'exceptionne pas."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout
    except Exception:
        return None, ""

# ================================================================== SONDE 1 : GPU / modeles Ollama
def lire_vram_sysfs():
    """VRAM (utilisee, totale) en octets via /sys/class/drm/card*/device/mem_info_vram_* (carte dediee >= 4 Gio)."""
    meilleure = None
    for d in sorted(glob.glob("/sys/class/drm/card*/device")):
        try:
            with open(os.path.join(d, "mem_info_vram_total")) as f:
                total = int(f.read().strip())
            with open(os.path.join(d, "mem_info_vram_used")) as f:
                used = int(f.read().strip())
        except Exception:
            continue
        if total >= 4 * (1 << 30) and (meilleure is None or total > meilleure[1]):
            meilleure = (used, total)
    return meilleure  # (used, total) octets, ou None

def processor_de(size_vram, size):
    if not size:
        return "?"
    if size_vram >= size:
        return "100% GPU"
    if size_vram <= 0:
        return "100% CPU"
    g = round(100 * size_vram / size)
    return "%d%% GPU / %d%% CPU" % (g, 100 - g)

def sonde_gpu(etat, alertes):
    gpu = {"vram_utilisee_go": None, "vram_totale_go": None, "pct": None, "modeles": []}
    ps = http_json(OLLAMA_URL + "/api/ps")
    modeles = (ps or {}).get("models", []) if isinstance(ps, dict) else []
    now = time.time()
    somme_vram = 0
    for m in modeles:
        sv = int(m.get("size_vram") or 0)
        sz = int(m.get("size") or 0)
        somme_vram += sv
        exp = iso_to_epoch(m.get("expires_at"))
        ctx = m.get("context_length")
        gpu["modeles"].append({
            "nom": masquer(m.get("name") or m.get("model") or "?", 120),
            "vram_go": round(sv / 1e9, 2),
            "processor": processor_de(sv, sz),
            "contexte": int(ctx) if isinstance(ctx, (int, float)) else None,
            "expire_s": int(exp - now) if exp else None,
        })
    vt = lire_vram_sysfs()
    if vt:
        used, total = vt
        gpu["vram_utilisee_go"] = round(used / 1e9, 2)
        gpu["vram_totale_go"] = round(total / 1e9, 2)
        gpu["pct"] = round(100 * used / total) if total else None
    else:
        # repli : somme des modeles charges (minorant), total inconnu
        gpu["vram_utilisee_go"] = round(somme_vram / 1e9, 2)
    if gpu.get("pct") is not None and gpu["pct"] >= GPU_ATTENTION:
        alertes.append(alerte("attention", "gpu_saturee", "gpu",
                              "VRAM a %d%%" % gpu["pct"]))
    etat["gpu"] = gpu

# ================================================================== SONDE 2 : cellule si-team (degrade si 401)
def sonde_siteam(etat, agents, alertes):
    code, body = http_get(SITEAM_URL + "/", timeout=HTTP_TIMEOUT)
    if code == 200 and body:
        data = None
        try:
            data = json.loads(body)
        except Exception:
            data = None
        roles = []
        if isinstance(data, dict):
            # on accepte plusieurs formes possibles ; on ne lit QUE des champs d'etat, jamais de contenu
            brut = data.get("roles") or data.get("agents") or data.get("equipe") or []
            if isinstance(brut, dict):
                brut = [dict(v, role=k) if isinstance(v, dict) else {"role": k} for k, v in brut.items()]
            if isinstance(brut, list):
                roles = brut
        if roles:
            for r in roles:
                if not isinstance(r, dict):
                    continue
                role = str(r.get("role") or r.get("nom") or r.get("id") or "?")
                agents.append({
                    "id": "si-team:" + masquer(role, 60),
                    "type": "si-team", "role": masquer(role, 60),
                    "etat": normaliser_etat_agent(r.get("etat") or r.get("statut")),
                    "depuis_s": entier(r.get("depuis_s")),
                    "tache": masquer(r.get("tache") or r.get("objet") or "", 200),
                    "detail": masquer(r.get("detail") or "", 200),
                })
        else:
            agents.append({"id": "si-team", "type": "si-team", "etat": "idle",
                           "detail": "API joignable, aucun role actif"})
    else:
        # 401 / injoignable / service inactif -> mode degrade, on NE CHERCHE PAS le jeton
        motif = "jeton requis (401)" if code == 401 else ("injoignable" if code is None else "HTTP %s" % code)
        agents.append({"id": "si-team", "type": "si-team", "etat": "indisponible",
                       "detail": "cellule non interrogeable : " + motif})
    # decisions recentes (noms + mtime seulement, jamais le contenu)
    try:
        decs = []
        for p in glob.glob(os.path.join(DECISIONS_DIR, "*.md")):
            try:
                decs.append((os.path.getmtime(p), os.path.basename(p)))
            except Exception:
                continue
        decs.sort(reverse=True)
        if decs:
            etat["si_team_decisions"] = [{"fichier": masquer(n, 120), "mtime": iso_local(t)}
                                         for t, n in decs[:5]]
    except Exception:
        pass

def normaliser_etat_agent(v):
    v = str(v or "").lower()
    if v in ("actif", "active", "running", "busy", "en_cours", "working"):
        return "actif"
    if v in ("attente", "waiting", "pending", "queued", "paused"):
        return "attente"
    if v in ("erreur", "error", "failed", "echec"):
        return "erreur"
    if v in ("indisponible", "unavailable", "down", "inactive"):
        return "indisponible"
    return "idle"

def entier(v):
    try:
        return int(v)
    except Exception:
        return None

# ================================================================== SONDE 3 : Codex (sessions + process)
def codex_process_pids():
    """PIDs des process dont la ligne de commande contient 'codex' (lecture /proc, repli ps)."""
    pids = []
    try:
        for d in glob.glob("/proc/[0-9]*/cmdline"):
            try:
                with open(d, "rb") as f:
                    cl = f.read().replace(b"\x00", b" ").decode("utf-8", "replace")
            except Exception:
                continue
            if re.search(r"\bcodex\b", cl) and "si_superviseur" not in cl:
                pids.append(int(d.split("/")[2]))
    except Exception:
        pass
    if not pids:
        rc, out = run(["ps", "-eo", "pid,args"], CMD_TIMEOUT)
        if rc == 0:
            for l in out.splitlines():
                if re.search(r"\bcodex\b", l) and "si_superviseur" not in l:
                    m = re.match(r"\s*(\d+)", l)
                    if m:
                        pids.append(int(m.group(1)))
    return pids

def compter_spawns(path, plafond=262144):
    """Comptage best-effort des sous-taches 'Spawned' dans la fin du rollout (borne, lecture seule)."""
    try:
        sz = os.path.getsize(path)
        with open(path, "rb") as f:
            if sz > plafond:
                f.seek(sz - plafond)
            blob = f.read().decode("utf-8", "replace")
        return len(re.findall(r'(?i)"?spawn(?:ed)?"?', blob))
    except Exception:
        return None

def dernier_sous_type(path, plafond=65536):
    """Dernier libelle d'evenement du rollout (payload.type) : enum structurel (ex. task_complete, exec_command_begin),
    JAMAIS de contenu de conversation. Sert a distinguer un tour termine d'un agent bloque mi-tour. None si inconnu."""
    try:
        sz = os.path.getsize(path)
        with open(path, "rb") as f:
            if sz > plafond:
                f.seek(sz - plafond)
            blob = f.read().decode("utf-8", "replace")
        for l in reversed(blob.splitlines()):
            l = l.strip()
            if not l:
                continue
            try:
                d = json.loads(l)
            except Exception:
                continue
            p = d.get("payload")
            if isinstance(p, dict) and p.get("type"):
                return str(p.get("type"))
            if d.get("type"):
                return str(d.get("type"))
        return None
    except Exception:
        return None

def signal_boucle(path, plafond=262144):
    """Emballement (busy-loop) : une MEME commande repetee en rafale sur une fenetre courte. Empreinte = hash de
    name+arguments avec les nombres masques ('#'), pour que « kill -9 1234 » puis « kill -9 5678 » comptent pareil.
    On NE stocke ni n'affiche JAMAIS la commande, seulement des compteurs. -> (bool, n_commandes, repetition_max)."""
    import collections as _c, hashlib, re as _re
    try:
        sz = os.path.getsize(path)
        with open(path, "rb") as f:
            if sz > plafond:
                f.seek(sz - plafond)
            blob = f.read().decode("utf-8", "replace")
        def _sec(ts):
            try:
                return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
            except Exception:
                return None
        evs = []
        for l in blob.splitlines():
            l = l.strip()
            if not l:
                continue
            try:
                d = json.loads(l)
            except Exception:
                continue
            pay = d.get("payload")
            if isinstance(pay, dict) and pay.get("type") == "function_call":
                brut = str(pay.get("name") or "") + "|" + str(pay.get("arguments") or "")
                sig = hashlib.sha1(_re.sub(r"\d+", "#", brut).encode("utf-8", "replace")).hexdigest()[:12]
                evs.append((_sec(d.get("timestamp")), sig))
        if not evs:
            return (False, 0, 0)
        horo = [s for s, _ in evs if s is not None]
        if horo:
            tref = max(horo)
            sigs = [sig for (s, sig) in evs if (s is None or tref - s <= BOUCLE_WINDOW_S)]
        else:
            sigs = [sig for (_, sig) in evs[-BOUCLE_CMD_MIN * 3:]]
        n = len(sigs)
        if n < BOUCLE_CMD_MIN:
            return (False, n, 0)
        rep = _c.Counter(sigs).most_common(1)[0][1]
        return (rep >= BOUCLE_REPET, n, rep)
    except Exception:
        return (False, 0, 0)

def tache_session(path, plafond=65536):
    """Indice de tache NON sensible : cwd/projet du contexte de session si present. Jamais le prompt utilisateur."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            tete = f.read(plafond)
        for l in tete.splitlines():
            try:
                d = json.loads(l)
            except Exception:
                continue
            for cle in ("cwd", "project", "projet", "workdir"):
                v = _chercher_cle(d, cle)
                if v:
                    return masquer(os.path.basename(str(v).rstrip("/")) or str(v), 120)
    except Exception:
        pass
    return ""

def _chercher_cle(obj, cle, prof=0):
    if prof > 4 or not isinstance(obj, (dict, list)):
        return None
    if isinstance(obj, dict):
        if cle in obj and isinstance(obj[cle], str):
            return obj[cle]
        for v in obj.values():
            r = _chercher_cle(v, cle, prof + 1)
            if r:
                return r
    else:
        for v in obj:
            r = _chercher_cle(v, cle, prof + 1)
            if r:
                return r
    return None

def sonde_codex(etat, agents, alertes):
    pids = codex_process_pids()
    etat["_codex_process"] = len(pids)
    now = time.time()
    cutoff = now - CODEX_FENETRE_H * 3600
    fichiers = []
    for p in glob.glob(os.path.join(CODEX_SESSIONS, "*", "*", "*", "rollout-*.jsonl")):
        try:
            mt = os.path.getmtime(p)
        except Exception:
            continue
        if mt >= cutoff:
            fichiers.append((mt, p))
    fichiers.sort(reverse=True)
    for mt, p in fichiers[:20]:
        age = now - mt
        m = re.search(r"rollout-[\dT:-]+-([0-9a-f-]{36})\.jsonl$", os.path.basename(p))
        uuid = m.group(1) if m else os.path.basename(p)[:-6]
        fin = dernier_sous_type(p)
        if pids and age <= CODEX_ACTIF_S:
            et = "actif"
        elif fin == "task_complete":
            # Dernier evenement = tour termine proprement -> session au repos entre deux tours, pas un blocage.
            # On NE l'alerte PAS, meme si codex tourne encore ailleurs (evite les fausses "attente" de tours finis).
            et = "idle"
        elif pids:
            # Mi-tour (pas de task_complete), log silencieux, un process codex vivant -> vraie attente / blocage
            # possible (choix de l’administrateur 10/12 : rester vigilant). On NE bascule PLUS en "idle" au-dela de CODEX_ATTENTE_S ;
            # la fenetre CODEX_FENETRE_H (12 h) borne le listing, l'escalade CRITIQUE est cote alertes.
            et = "attente"
        else:
            # Aucun process codex vivant : sessions terminees / abandonnees -> idle (pas d'alerte).
            et = "idle"
        rec = {
            "id": "codex:" + uuid, "type": "codex", "etat": et,
            "depuis_s": int(age), "tache": tache_session(p),
            "spawns": compter_spawns(p),
        }
        emb, ncmd, rep = signal_boucle(p)
        if emb:
            rec["boucle"] = True
            rec["boucle_cmd"] = ncmd
            rec["boucle_repet"] = rep
        agents.append(rec)

# ================================================================== SONDE 4 : mcpo (openapi par serveur)
def trouver_port_mcpo():
    """Port mcpo robuste : drop-ins / unite systemd (--port, Environment PORT), puis ss, puis defaut 8000."""
    # 1) unite + drop-ins
    chemins = ["/etc/systemd/system/si-mcpo.service",
               "/lib/systemd/system/si-mcpo.service",
               "/usr/lib/systemd/system/si-mcpo.service"]
    chemins += sorted(glob.glob("/etc/systemd/system/si-mcpo.service.d/*.conf"))
    config_path = None
    for c in chemins:
        try:
            with open(c, encoding="utf-8", errors="replace") as f:
                txt = f.read()
        except Exception:
            continue
        m = re.search(r"--port[= ]+(\d+)", txt)
        if m:
            cfg = re.search(r"--config[= ]+(\S+)", txt)
            if cfg:
                config_path = cfg.group(1)
            return int(m.group(1)), config_path
        m = re.search(r"(?mi)^Environment=.*\bPORT=(\d+)", txt)
        if m:
            cfg = re.search(r"--config[= ]+(\S+)", txt)
            if cfg:
                config_path = cfg.group(1)
            return int(m.group(1)), config_path
        cfg = re.search(r"--config[= ]+(\S+)", txt)
        if cfg:
            config_path = cfg.group(1)
    # 2) ss : port en ecoute du process mcpo/uvicorn
    rc, out = run(["ss", "-ltnp"], CMD_TIMEOUT)
    if rc == 0:
        for l in out.splitlines():
            if "mcpo" in l:
                m = re.search(r":(\d+)\s", l)
                if m:
                    return int(m.group(1)), config_path
    # 3) defaut
    return int(env("SI_SUP_MCPO_PORT", "8000")), config_path

def liste_serveurs_mcpo(config_path):
    """Serveurs mcpo : (1) config JSON mcpo (mcpServers) ; (2) fichier de conf ; (3) liste par defaut."""
    # 1) config mcpo
    for c in [config_path] if config_path else []:
        try:
            with open(c, encoding="utf-8") as f:
                j = json.load(f)
            srv = j.get("mcpServers") or j.get("servers")
            if isinstance(srv, dict) and srv:
                return sorted(srv.keys()), "config mcpo"
        except Exception:
            pass
    # 2) fichier de conf (un serveur par ligne, # commentaire)
    try:
        with open(MCPO_CONF, encoding="utf-8") as f:
            noms = [l.strip() for l in f if l.strip() and not l.strip().startswith("#")]
        if noms:
            return noms, "fichier de conf"
    except Exception:
        pass
    # 3) defaut
    return list(MCPO_SERVEURS_DEFAUT), "liste par defaut"

def sonde_mcpo(etat, alertes):
    port, config_path = trouver_port_mcpo()
    serveurs, source = liste_serveurs_mcpo(config_path)
    ko = []
    for s in serveurs:
        url = "http://%s:%d/%s/openapi.json" % (MCPO_HOTE, port, s)
        code, _ = http_get(url, timeout=HTTP_TIMEOUT)
        if code != 200:
            ko.append(s)
    etat["mcpo"] = {"total": len(serveurs), "ko": ko, "port": port, "source_liste": source}
    if ko:
        alertes.append(alerte("attention", "mcpo_ko", "mcpo",
                              "%d/%d serveur(s) mcpo KO : %s" % (len(ko), len(serveurs), ", ".join(ko[:8]))))

# ================================================================== SONDE 5 : services & timers si-*
def show(unit, props):
    rc, out = run(["systemctl", "show", "-p", ",".join(props), unit], CMD_TIMEOUT)
    d = {}
    if rc == 0:
        for l in out.splitlines():
            if "=" in l:
                k, _, v = l.partition("=")
                d[k] = v
    return d

def sonde_services(etat, alertes):
    rc, out = run(["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--plain", "si-*"],
                  CMD_TIMEOUT)
    noms = []
    if rc == 0:
        for l in out.splitlines():
            m = re.match(r"\s*(si-\S+\.service)", l)
            if m:
                noms.append(m.group(1))
    if not noms:
        rc2, out2 = run(["systemctl", "list-unit-files", "--no-legend", "--plain", "si-*.service"], CMD_TIMEOUT)
        if rc2 == 0:
            noms = [l.split()[0] for l in out2.splitlines() if l.strip().startswith("si-")]
    # Services critiques hors convention si-* a surveiller aussi (actifs attendus).
    for extra in ("ollama.service",):
        if extra not in noms:
            noms.append(extra)
    services, ko = [], 0
    now = time.time()
    for u in sorted(set(noms)):
        p = show(u, ["ActiveState", "SubState", "Result", "Type", "ActiveEnterTimestampMonotonic",
                     "ActiveEnterTimestamp"])
        actif = p.get("ActiveState") in ("active", "activating")
        depuis = None
        ep = iso_to_epoch(p.get("ActiveEnterTimestamp"))
        if ep:
            depuis = int(max(0, now - ep))
        typ = p.get("Type", "")
        res = p.get("Result", "")
        est_ko = (p.get("ActiveState") == "failed") or (res not in ("", "success"))
        # un oneshot inactif avec Result=success est NORMAL (pilote par timer) -> pas KO
        services.append({
            "nom": u, "actif": bool(actif), "sous_etat": p.get("SubState", ""),
            "depuis_s": depuis, "type": typ, "resultat": res,
        })
        if est_ko:
            ko += 1
            alertes.append(alerte("attention" if p.get("ActiveState") != "failed" else "critique",
                                  "service_ko", u,
                                  "%s (etat=%s resultat=%s)" % (u, p.get("ActiveState"), res)))
    etat["services"] = services
    etat["_services_ko"] = ko

def sonde_timers(etat, agents, alertes):
    rc, out = run(["systemctl", "list-timers", "--all", "--no-legend", "si-*"], CMD_TIMEOUT)
    timers = set()
    if rc == 0:
        for l in out.splitlines():
            m = re.search(r"(si-\S+\.timer)", l)
            if m:
                timers.add(m.group(1))
    # repli : unit-files
    if not timers:
        rc2, out2 = run(["systemctl", "list-unit-files", "--no-legend", "--plain", "si-*.timer"], CMD_TIMEOUT)
        if rc2 == 0:
            for l in out2.splitlines():
                if l.strip().startswith("si-"):
                    timers.add(l.split()[0])
    for t in sorted(timers):
        pt = show(t, ["ActiveState", "SubState", "LastTriggerUSec", "NextElapseUSecRealtime"])
        srv = t[:-6] + ".service"
        ps = show(srv, ["Result", "ActiveState", "ExecMainExitTimestamp"])
        res = ps.get("Result", "")
        if ps.get("ActiveState") in ("activating", "running"):
            et = "en_cours"
        elif res in ("", "success"):
            et = "ok"
        else:
            et = "echec"
        agents.append({
            "id": "timer:" + t[:-6], "type": "timer", "etat": et,
            "dernier": usec_iso(pt.get("LastTriggerUSec", "")),
            "prochain": usec_iso(pt.get("NextElapseUSecRealtime", "")),
        })
        if et == "echec":
            alertes.append(alerte("attention", "timer_echec", t,
                                  "%s dernier resultat=%s" % (t, res)))

# ================================================================== SONDE 6 : disque
def sonde_disque(etat, alertes):
    disque = {"racine_pct": None, "modeles_pct": None}
    try:
        du = shutil.disk_usage("/")
        disque["racine_pct"] = round(100 * du.used / du.total)
    except Exception:
        pass
    cible = MODELES_DIR if os.path.isdir(MODELES_DIR) else None
    if cible:
        try:
            du = shutil.disk_usage(cible)
            disque["modeles_pct"] = round(100 * du.used / du.total)
        except Exception:
            pass
    etat["disque"] = disque
    for cle, obj in (("racine_pct", "/"), ("modeles_pct", cible or "modeles")):
        pct = disque.get(cle)
        if pct is None:
            continue
        if pct >= DISK_CRITIQUE:
            alertes.append(alerte("critique", "disque_bas", obj, "%s a %d%%" % (obj, pct)))
        elif pct >= DISK_ATTENTION:
            alertes.append(alerte("attention", "disque_bas", obj, "%s a %d%%" % (obj, pct)))

# ------------------------------------------------------------------ alertes (snapshot ; lot C gere dedup/mail/etats)
def alerte(niveau, code, objet, message, depuis_s=None):
    return {"niveau": niveau, "code": code, "objet": masquer(objet, 120),
            "message": masquer(message, 300), "depuis_s": depuis_s}

# ------------------------------------------------------------------ assemblage + ecriture atomique + historique
def ecrire_atomique(path, obj):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    try:
        os.chmod(tmp, 0o644)
    except Exception:
        pass
    os.replace(tmp, path)

def nettoyer_internes(etat):
    for k in [k for k in etat if k.startswith("_")]:
        etat.pop(k, None)

def alertes_affichees(base, snapshot):
    """Source unique pour la page : prefere la liste deduppliquee du moteur d'alertes (lot C,
    alertes-actives.json) si elle est fraiche (< 5 min), sinon retombe sur le snapshot brut du collecteur.
    Lecture seule, tolerante : toute erreur => snapshot."""
    f = os.path.join(base, "alertes-actives.json")
    try:
        if datetime.now().timestamp() - os.path.getmtime(f) <= 300:
            with open(f, encoding="utf-8") as fh:
                liste = json.load(fh).get("alertes")
            if isinstance(liste, list):
                return liste
    except Exception:
        pass
    return snapshot

def main():
    ap = argparse.ArgumentParser(description="Collecteur d'etat du superviseur si-ia (LECTURE SEULE).")
    ap.add_argument("--simuler", action="store_true",
                    help="ecrit dans un dossier de test et imprime l'etat (rien dans /var/lib/si-ia)")
    ap.add_argument("--base", default=None, help="dossier d'etat (defaut %s)" % BASE_DEF)
    ap.add_argument("--sans-historique", action="store_true", help="n'ecrit pas la ligne d'historique")
    a = ap.parse_args()

    base = a.base or (os.path.join(env("TMPDIR", "/tmp"), "si-superviseur-test") if a.simuler else BASE_DEF)
    etat_f = os.path.join(base, "etat.json")

    etat = {"horodatage": iso_local(), "hote": socket.gethostname(), "version": VERSION}
    agents, alertes = [], []

    for sonde in (
        lambda: sonde_gpu(etat, alertes),
        lambda: sonde_siteam(etat, agents, alertes),
        lambda: sonde_codex(etat, agents, alertes),
        lambda: sonde_mcpo(etat, alertes),
        lambda: sonde_services(etat, alertes),
        lambda: sonde_timers(etat, agents, alertes),
        lambda: sonde_disque(etat, alertes),
    ):
        try:
            sonde()
        except Exception as e:
            alertes.append(alerte("attention", "sonde_echec", getattr(sonde, "__name__", "?"),
                                  "sonde en echec : " + str(e)[:160]))

    etat["agents"] = agents
    # Source unique pour la page : alertes deduppliquees du lot C si fraiches, sinon snapshot du collecteur.
    alertes_aff = alertes_affichees(base, alertes)
    etat["alertes"] = alertes_aff
    agents_actifs = sum(1 for x in agents if x.get("etat") == "actif")
    etat["resume"] = {
        "agents_actifs": agents_actifs,
        "services_ko": etat.get("_services_ko", 0),
        "alertes": len(alertes_aff),
    }
    nettoyer_internes(etat)

    ecrire_atomique(etat_f, etat)
    # Tailscale serve ne suit PAS les liens symboliques : on ecrit un VRAI fichier a cote de la page.
    page_dir = env("SI_SUP_PAGE_DIR", "/srv/si-app/superviseur")
    if not a.simuler and os.path.isdir(page_dir) and os.path.abspath(page_dir) != os.path.abspath(base):
        try:
            ecrire_atomique(os.path.join(page_dir, "etat.json"), etat)
        except Exception:
            pass

    if not a.sans_historique:
        try:
            hist = os.path.join(base, "hist", datetime.now().strftime("%Y%m%d") + ".jsonl")
            os.makedirs(os.path.dirname(hist), exist_ok=True)
            resume = {
                "horodatage": etat["horodatage"],
                "agents_actifs": agents_actifs,
                "services_ko": etat["resume"]["services_ko"],
                "mcpo_ko": len((etat.get("mcpo") or {}).get("ko", [])),
                "gpu_pct": (etat.get("gpu") or {}).get("pct"),
                "vram_utilisee_go": (etat.get("gpu") or {}).get("vram_utilisee_go"),
                "racine_pct": (etat.get("disque") or {}).get("racine_pct"),
                "alertes": len(alertes),
            }
            with open(hist, "a", encoding="utf-8") as f:
                f.write(json.dumps(resume, ensure_ascii=False) + "\n")
            # Timeline de la page : vrai fichier hist.jsonl a cote de la page (dernieres lignes).
            pdir = env("SI_SUP_PAGE_DIR", "/srv/si-app/superviseur")
            if not a.simuler and os.path.isdir(pdir):
                try:
                    with open(hist, encoding="utf-8") as fh:
                        lignes = fh.readlines()[-500:]
                    tmp = os.path.join(pdir, "hist.jsonl.tmp")
                    with open(tmp, "w", encoding="utf-8") as fo:
                        fo.writelines(lignes)
                    os.replace(tmp, os.path.join(pdir, "hist.jsonl"))
                except Exception:
                    pass
        except Exception:
            pass

    if a.simuler:
        print("# SIMULATION - etat ecrit dans : " + etat_f)
        print(json.dumps(etat, ensure_ascii=False, indent=1))
    else:
        print(etat_f)
    return 0

if __name__ == "__main__":
    sys.exit(main())
