#!/usr/bin/env python3
"""si-alertes : récepteur webhook local d'Alertmanager (étape 86, service si-alertes, root, 127.0.0.1).

Pour chaque alerte reçue (POST /alertes, jeton Bearer obligatoire) :
  a) écrit / supprime le fichier /var/lib/si-ia/sante/alertes/am-<alerte>-<empreinte> (même dossier que si-sante,
     qui ignore les fichiers am-* ; « sudo si-sante etat » les affiche) + journal JSONL alertmanager.jsonl ;
  b) notification bureau (notify-send sur la session graphique du compte SI) ;
  c) canaux optionnels : courriel (SANTE_MAIL + commande « mail ») et ntfy auto-hébergé (iPhone), désactivés par défaut.
Les notifications partent d'un fil séparé : Alertmanager reçoit sa réponse sans attendre.
Bibliothèque standard uniquement. Aucun secret journalisé.

Essai hors service : si-alertes.py --essai FICHIER.json --dossier /tmp/x --sans-notif
"""
import argparse
import hashlib
import hmac
import json
import os
import pwd
import queue
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ENV_SI = "/etc/si-ia/si-ia.env"
ENV_ALERTES = "/etc/si-ia/supervision/alertes.env"
JETON_DEFAUT = "/etc/si-ia/supervision/alertmanager/jeton"
DOSSIER_DEFAUT = "/var/lib/si-ia/sante/alertes"
JOURNAL_MAX = 5 * 1024 * 1024
CORPS_MAX = 1024 * 1024
HOTE = socket.gethostname().split(".")[0]


def log(msg):
    print(msg, flush=True)   # journald (SyslogIdentifier=si-alertes)


def lire_env(chemin):
    """KEY=VALUE (commentaires # en fin de ligne tolérés, guillemets retirés). Fichier absent = {}."""
    res = {}
    try:
        with open(chemin, encoding="utf-8") as f:
            for ligne in f:
                ligne = ligne.strip()
                if not ligne or ligne.startswith("#") or "=" not in ligne:
                    continue
                k, v = ligne.split("=", 1)
                k = k.strip().removeprefix("export ").strip()
                if not re.fullmatch(r"[A-Z_][A-Z0-9_]*", k):
                    continue
                v = re.sub(r"\s+#.*$", "", v).strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                    v = v[1:-1]
                res[k] = v
    except OSError:
        pass
    return res


def config():
    c = {"ALERTES_BUREAU": "oui", "ALERTES_UTILISATEUR": "", "ALERTES_MAIL": "oui", "ALERTES_NTFY_URL": "",
         "ALERTES_NTFY_SUJET": "si-ia-alertes", "ALERTES_NTFY_JETON_FICHIER": "/etc/si-ia/supervision/ntfy.jeton",
         "ALERTES_NIVEAU_DISTANT": "critique", "ALERTES_RAPPEL_H": "4", "SANTE_MAIL": "", "SI_ROOT": "/srv/si-kb"}
    si = lire_env(ENV_SI)
    for k in ("SANTE_MAIL", "SI_ROOT"):
        if si.get(k):
            c[k] = si[k]
    c.update({k: v for k, v in lire_env(ENV_ALERTES).items() if k.startswith("ALERTES_")})
    for k in list(c):                       # l'environnement du service prime (essais)
        if os.environ.get(k) is not None:
            c[k] = os.environ[k]
    return c


def nom_fichier(alerte):
    lab = alerte.get("labels", {})
    nom = re.sub(r"[^A-Za-z0-9_.-]", "_", lab.get("alertname", "inconnue"))[:60]
    emp = hashlib.sha1(json.dumps(lab, sort_keys=True).encode()).hexdigest()[:8]
    return f"am-{nom}-{emp}"


def texte(alerte):
    lab, ann = alerte.get("labels", {}), alerte.get("annotations", {})
    sev = lab.get("severite", "avertissement")
    resume = ann.get("resume") or ann.get("summary") or lab.get("alertname", "alerte")
    corps = " ".join(x for x in (ann.get("description") or ann.get("description_fr") or "",
                                 ("Action : " + ann["action"]) if ann.get("action") else "") if x)
    return sev, resume, corps


class Recepteur:
    def __init__(self, dossier, conf, notifier=True):
        self.dossier, self.conf, self.notifier = dossier, conf, notifier
        self.file = queue.Queue(maxsize=500)
        self.verrou = threading.Lock()
        os.makedirs(dossier, mode=0o750, exist_ok=True)
        if notifier:
            threading.Thread(target=self._fil, daemon=True).start()

    # ---------------------------------------------------------------- a) fichiers + journal
    def traiter(self, charge):
        n = 0
        for alerte in charge.get("alerts", [])[:200]:
            if not isinstance(alerte, dict):
                continue
            n += 1
            f = os.path.join(self.dossier, nom_fichier(alerte))
            sev, resume, corps = texte(alerte)
            ligne = f"[{sev}] {resume} — {corps}".strip(" —")
            with self.verrou:
                existe = os.path.exists(f)
                if alerte.get("status") == "resolved":
                    if existe:
                        os.remove(f)
                        self._notifier("resolu", sev, resume, corps)
                    etat = "resolu"
                else:
                    rappel = float(self.conf.get("ALERTES_RAPPEL_H") or 4) * 3600
                    if not existe:
                        self._ecrire(f, ligne)
                        self._notifier("alerte", sev, resume, corps)
                    elif time.time() - os.stat(f).st_mtime >= rappel:
                        self._ecrire(f, ligne)
                        self._notifier("rappel", sev, resume, corps)
                    etat = "active"
            self._journal({"date": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "etat": etat, "fichier": os.path.basename(f),
                           "labels": alerte.get("labels", {}), "resume": resume,
                           "debut": alerte.get("startsAt"), "fin": alerte.get("endsAt")})
        return n

    def _ecrire(self, f, ligne):
        tmp = f"{f}.tmp{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as h:
            h.write(ligne + "\n")
        os.chmod(tmp, 0o640)
        try:
            os.chown(tmp, 0, _gid("si-ia"))
        except (OSError, KeyError):
            pass
        os.replace(tmp, f)

    def _journal(self, entree):
        j = os.path.join(os.path.dirname(self.dossier.rstrip("/")), "alertmanager.jsonl")
        try:
            if os.path.exists(j) and os.path.getsize(j) > JOURNAL_MAX:
                os.replace(j, j + ".1")
            with open(j, "a", encoding="utf-8") as h:
                h.write(json.dumps(entree, ensure_ascii=False) + "\n")
        except OSError as e:
            log(f"journal JSONL impossible : {e}")

    # ---------------------------------------------------------------- b) et c) canaux
    def _notifier(self, type_, sev, resume, corps):
        titre = {"alerte": "ALERTE", "rappel": "RAPPEL", "resolu": "RÉSOLU"}[type_] + f" {resume}"
        log(f"{type_} [{sev}] {resume}")
        if not self.notifier:
            return
        try:
            self.file.put_nowait((type_, sev, titre, corps))
        except queue.Full:
            log("file de notification pleine : notification abandonnée")

    def _fil(self):
        while True:
            type_, sev, titre, corps = self.file.get()
            distant = sev == "critique" or self.conf.get("ALERTES_NIVEAU_DISTANT") == "avertissement"
            for canal, actif in ((self._bureau, self.conf.get("ALERTES_BUREAU") == "oui"),
                                 (self._mail, distant and self.conf.get("ALERTES_MAIL") == "oui" and self.conf.get("SANTE_MAIL")),
                                 (self._ntfy, distant and self.conf.get("ALERTES_NTFY_URL"))):
                if not actif:
                    continue
                try:
                    canal(type_, sev, titre, corps)
                except Exception as e:    # un canal en panne ne bloque jamais les autres
                    log(f"canal {canal.__name__} en échec : {e}")

    def _utilisateur(self):
        u = self.conf.get("ALERTES_UTILISATEUR")
        if not u:
            try:
                u = pwd.getpwuid(os.stat(self.conf.get("SI_ROOT") or "/srv/si-kb").st_uid).pw_name
            except (OSError, KeyError):
                return None
        return None if u == "root" else u

    def _bureau(self, type_, sev, titre, corps):
        u = self._utilisateur()
        if not u or not shutil.which("notify-send"):
            return
        uid = pwd.getpwnam(u).pw_uid
        bus = f"/run/user/{uid}/bus"
        if not os.path.exists(bus):
            return                                   # pas de session graphique ouverte
        urgence = "critical" if (sev == "critique" and type_ != "resolu") else "normal"
        subprocess.run(["runuser", "-u", u, "--", "env", f"DBUS_SESSION_BUS_ADDRESS=unix:path={bus}",
                        "notify-send", "-u", urgence, "-a", "SI-IA", "-i",
                        "dialog-information" if type_ == "resolu" else "dialog-warning", titre, corps[:600]],
                       timeout=10, check=False, capture_output=True)

    def _mail(self, type_, sev, titre, corps):
        if not shutil.which("mail"):
            return
        sujet = f"[SI-IA {HOTE}] {titre}"
        msg = f"{corps}\n\nStation {HOTE}, {time.strftime('%F %T')}\nGrafana : ssh -L 3002:127.0.0.1:3002 {HOTE}\n"
        subprocess.run(["mail", "-s", sujet, self.conf["SANTE_MAIL"]], input=msg.encode(), timeout=30, check=False,
                       capture_output=True)

    def _ntfy(self, type_, sev, titre, corps):
        donnees = {"topic": self.conf.get("ALERTES_NTFY_SUJET") or "si-ia-alertes",
                   "title": f"{HOTE} : {titre}"[:250], "message": corps[:3500] or titre,
                   "priority": 5 if (sev == "critique" and type_ != "resolu") else 3,
                   "tags": ["white_check_mark"] if type_ == "resolu" else (["rotating_light"] if sev == "critique" else ["warning"])}
        req = urllib.request.Request(self.conf["ALERTES_NTFY_URL"].rstrip("/"), data=json.dumps(donnees).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        jf = self.conf.get("ALERTES_NTFY_JETON_FICHIER")
        if jf and os.path.exists(jf):
            with open(jf, encoding="utf-8") as h:
                req.add_header("Authorization", "Bearer " + h.read().strip())
        with urllib.request.urlopen(req, timeout=10) as r:
            r.read(1024)


def _gid(nom):
    import grp
    return grp.getgrnam(nom).gr_gid


def serveur(rec, port, jeton):
    class H(BaseHTTPRequestHandler):
        server_version = "si-alertes"
        sys_version = ""

        def log_message(self, fmt, *a):
            pass

        def _rep(self, code, txt):
            b = (txt + "\n").encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            if self.path == "/sante":
                return self._rep(200, "ok")
            self._rep(404, "inconnu")

        def do_POST(self):
            if not self.client_address[0].startswith("127."):
                return self._rep(403, "local uniquement")
            if self.path != "/alertes":
                return self._rep(404, "inconnu")
            auth = self.headers.get("Authorization", "")
            if not jeton or not hmac.compare_digest(auth.encode(), f"Bearer {jeton}".encode()):
                log(f"requête refusée (jeton absent ou invalide) depuis {self.client_address[0]}")
                return self._rep(401, "jeton invalide")
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = -1
            if n <= 0 or n > CORPS_MAX:
                return self._rep(413, "taille invalide")
            try:
                charge = json.loads(self.rfile.read(n))
                assert isinstance(charge, dict)
            except Exception:
                return self._rep(400, "JSON invalide")
            try:
                k = rec.traiter(charge)
            except OSError as e:
                log(f"écriture impossible : {e}")
                return self._rep(500, "écriture impossible")
            self._rep(200, f"{k} alerte(s)")

    ThreadingHTTPServer.allow_reuse_address = True
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    log(f"si-alertes à l'écoute sur 127.0.0.1:{port}, dossier {rec.dossier}")
    srv.serve_forever()


def main():
    ap = argparse.ArgumentParser(description="Récepteur webhook Alertmanager de la station SI-IA")
    ap.add_argument("--port", type=int, default=int(os.environ.get("SUP_RECEPTEUR_PORT", "9099")))
    ap.add_argument("--dossier", default=DOSSIER_DEFAUT)
    ap.add_argument("--jeton-fichier", default=JETON_DEFAUT)
    ap.add_argument("--essai", metavar="FICHIER_JSON", help="traiter une charge Alertmanager puis quitter (sans serveur)")
    ap.add_argument("--sans-notif", action="store_true", help="aucune notification (essais)")
    a = ap.parse_args()
    conf = config()
    rec = Recepteur(a.dossier, conf, notifier=not a.sans_notif)
    if a.essai:
        with open(a.essai, encoding="utf-8") as h:
            print(f"{rec.traiter(json.load(h))} alerte(s) traitée(s)")
        if not a.sans_notif:
            time.sleep(12)          # laisser partir les notifications
        return 0
    try:
        with open(a.jeton_fichier, encoding="utf-8") as h:
            jeton = h.read().strip()
    except OSError:
        jeton = ""
    if not jeton:
        log(f"jeton absent ({a.jeton_fichier}) : toutes les requêtes seront refusées")
    serveur(rec, a.port, jeton)
    return 0


if __name__ == "__main__":
    sys.exit(main())
