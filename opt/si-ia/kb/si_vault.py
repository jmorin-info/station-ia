"""si-vault : résolution des secrets des connecteurs depuis Vaultwarden (collection « IA-Outils »), côté OUTIL.

Le modèle local et Claude ne voient JAMAIS un secret : ils ne manipulent que des références d'éléments
(« vault://<id-élément>[/<champ>] »). Seul un connecteur qui s'exécute sous le compte système dédié (VAULT_USER,
défaut si-vault) peut obtenir une valeur, en mémoire, pour appeler une API ; il ne la renvoie ni ne l'affiche jamais.

Utilisation par un connecteur (processus lancé sous VAULT_USER, script appartenant à root) :
    from si_vault import secret
    jeton = secret("vault://3f2a…-uuid-de-l-élément/api_token", connecteur="fortigate-sa-lecture")
    mdp = secret("3f2a…-uuid-de-l-élément", connecteur="veeam-lecture")          # champ « password » par défaut

Commandes d'administration (aucune n'affiche de valeur) :
  sudo si-vault init                      saisie masquée des identifiants du compte de service (clé d'API + mot
                                          de passe maître) → /etc/si-ia/vault/bw.json (600, VAULT_USER)
  sudo si-vault statut                    état de la session bw (serveur, compte, verrouillage)
  sudo si-vault liste                     éléments de la collection autorisée (identifiant, nom, champs disponibles)
  sudo si-vault verifier <id> [champ]     l'élément est-il résoluble ? (OK / REFUS + raison)

Garde-fous : refus si le processus ne tourne pas sous VAULT_USER ; refus de tout élément hors de l'organisation
BW_ORG ou rattaché à une autre collection que BW_COLLECTION (défaut IA-Outils, sous-collections « IA-Outils/… »
admises) ; session bw transmise par variable d'environnement (jamais en argument) et verrouillée après chaque
résolution ; chaque accès est journalisé SANS la valeur dans /var/log/si-ia-vault/acces.jsonl (+ syslog, tag
si-vault, pour le SIEM). Bibliothèque standard uniquement : exécuté par /usr/bin/python3 -I depuis une copie
appartenant à root (/usr/local/lib/si-ia/si_vault.py), que l'utilisateur ne peut pas modifier.
"""
import datetime as dt
import getpass
import json
import os
import pwd
import re
import subprocess
import sys

ENV_FILE = "/etc/si-ia/si-ia.env"
CRED_FILE = "/etc/si-ia/vault/bw.json"
JOURNAL = "/var/log/si-ia-vault/acces.jsonl"
REF = re.compile(r"^(?:vault://)?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
                 r"(?:/([\w.-]{1,64}))?$")


def _env(path):
    d = {}
    try:
        with open(path, encoding="utf-8") as f:
            for ligne in f:
                ligne = ligne.strip()
                if ligne and not ligne.startswith("#") and "=" in ligne:
                    k, v = ligne.split("=", 1)
                    d[k.strip()] = re.sub(r"\s+#.*$", "", v).strip().strip('"').strip("'")
    except OSError:
        pass
    return d


CFG = _env(ENV_FILE)
VAULT_USER = CFG.get("VAULT_USER") or "si-vault"
COLL = CFG.get("BW_COLLECTION") or "IA-Outils"
ORG = CFG.get("BW_ORG", "")


class RefusVault(Exception):
    """Accès refusé ou impossible (le message ne contient jamais de valeur secrète)."""


def _journal(**ev):
    ev = {"horodatage": dt.datetime.now().astimezone().isoformat(timespec="seconds"), "uid": os.getuid(),
          "compte": pwd.getpwuid(os.getuid()).pw_name, **ev}
    ligne = json.dumps(ev, ensure_ascii=False)
    try:
        with open(JOURNAL, "a", encoding="utf-8") as f:
            f.write(ligne + "\n")
    except OSError:
        pass
    try:
        subprocess.run(["logger", "-t", "si-vault", "-p", "auth.info", ligne], timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        pass


def _home():
    try:
        return pwd.getpwnam(VAULT_USER).pw_dir
    except KeyError:
        raise RefusVault(f"compte système {VAULT_USER} absent (étape 65 avec INSTALL_BW=yes)") from None


def _verifier_compte():
    nom = pwd.getpwuid(os.getuid()).pw_name
    if nom != VAULT_USER:
        raise RefusVault(f"résolution réservée au compte {VAULT_USER} (processus courant : {nom})")


def _bw(args, session=None, extra=None):
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": _home(), "LANG": "C.UTF-8",
           "BITWARDENCLI_APPDATA_DIR": os.path.join(_home(), "bw")}
    if session:
        env["BW_SESSION"] = session
    env.update(extra or {})
    try:
        r = subprocess.run(["bw", *args, "--nointeraction"], capture_output=True, text=True, env=env,
                           timeout=120, cwd=_home())
    except (OSError, subprocess.SubprocessError) as e:
        raise RefusVault(f"bw indisponible ({type(e).__name__})") from None
    if r.returncode != 0:
        msg = (r.stderr or r.stdout or "").strip().splitlines()
        raise RefusVault(f"bw {args[0]} : échec ({msg[-1][:160] if msg else 'code ' + str(r.returncode)})")
    return r.stdout


def _json(texte, defaut):
    try:
        return json.loads(texte) if texte and texte.strip() else defaut
    except json.JSONDecodeError:
        raise RefusVault("réponse de bw illisible") from None


def _session():
    try:
        with open(CRED_FILE, encoding="utf-8") as f:
            cred = json.load(f)
        cid, csec, mdp = cred["client_id"], cred["client_secret"], cred["mot_de_passe"]
    except (OSError, ValueError, KeyError, TypeError):
        raise RefusVault("identifiants du compte de service absents ou illisibles : sudo si-vault init") from None
    if _json(_bw(["status"]), {}).get("status") == "unauthenticated":
        _bw(["login", "--apikey"], extra={"BW_CLIENTID": cid, "BW_CLIENTSECRET": csec})
    sess = _bw(["unlock", "--passwordenv", "SI_VAULT_MDP", "--raw"], extra={"SI_VAULT_MDP": mdp}).strip()
    if not sess:
        raise RefusVault("déverrouillage impossible")
    _bw(["sync"], session=sess)                      # révocations et retraits de collection pris en compte
    return sess


def _verrouiller(sess):
    if sess:
        try:
            _bw(["lock"])
        except RefusVault:
            pass


def _perimetre(sess):
    """Identifiants de l'organisation BW_ORG et de la collection autorisée (et de ses sous-collections)."""
    orgs = _json(_bw(["list", "organizations"], session=sess), [])
    if ORG:
        orgs = [o for o in orgs if o.get("name") == ORG]
    if len(orgs) != 1:
        raise RefusVault("organisation introuvable ou ambiguë : renseigner BW_ORG (nom exact) dans si-ia.env")
    org = orgs[0]["id"]
    colls = _json(_bw(["list", "collections", "--organizationid", org], session=sess), [])
    ids = {c["id"] for c in colls if c.get("name") == COLL or str(c.get("name", "")).startswith(COLL + "/")}
    if not ids:
        raise RefusVault(f"collection « {COLL} » introuvable ou non accessible au compte de service")
    return org, ids


def _element(sess, item_id):
    org, ids = _perimetre(sess)
    it = _json(_bw(["get", "item", item_id], session=sess), {})
    cols = set(it.get("collectionIds") or [])
    if it.get("organizationId") != org or not cols or not cols <= ids:
        raise RefusVault(f"élément {item_id} hors de la collection autorisée « {COLL} » : refus")
    return it


def _champ(it, champ):
    login = it.get("login") or {}
    if champ in ("password", "username"):
        v = login.get(champ)
    elif champ == "notes":
        v = it.get("notes")
    else:
        v = next((f.get("value") for f in it.get("fields") or [] if f.get("name") == champ), None)
    if not v:
        raise RefusVault(f"champ « {champ} » absent ou vide dans l'élément")
    return v


def secret(reference, connecteur, champ=None):
    """Renvoie la valeur d'un champ d'un élément de la collection autorisée. Réservé aux connecteurs exécutés
    sous VAULT_USER. La valeur ne doit JAMAIS être affichée, journalisée ni renvoyée au modèle."""
    m = REF.match(str(reference).strip())
    if not m:
        raise RefusVault("référence invalide (attendu : identifiant d'élément ou vault://<id>/<champ>)")
    item_id, champ = m.group(1).lower(), champ or m.group(2) or "password"
    ev = {"action": "resolution", "element": item_id, "champ": champ, "connecteur": str(connecteur)[:80]}
    sess = None
    try:
        _verifier_compte()
        sess = _session()
        valeur = _champ(_element(sess, item_id), champ)
        _journal(**ev, resultat="ok")
        return valeur
    except RefusVault as e:
        _journal(**ev, resultat="refus", raison=str(e))
        raise
    except Exception as e:  # noqa: BLE001 (aucun détail susceptible de contenir une valeur)
        _journal(**ev, resultat="erreur", raison=type(e).__name__)
        raise RefusVault(f"erreur {type(e).__name__}") from None
    finally:
        _verrouiller(sess)


# --- administration -----------------------------------------------------------------------------------------------

def init():
    if os.geteuid() != 0:
        sys.exit("À lancer avec sudo : sudo si-vault init")
    try:
        u = pwd.getpwnam(VAULT_USER)
    except KeyError:
        sys.exit(f"Compte {VAULT_USER} absent : sudo ./install.sh 65 (avec INSTALL_BW=yes)")
    print("Identifiants du compte de service Vaultwarden (docs/vaultwarden.md). Les secrets ne s'affichent pas.")
    cid = input("client_id (Paramètres > Sécurité > Clés > Clé d'API, commence par « user. ») : ").strip()
    csec = getpass.getpass("client_secret : ")
    mdp = getpass.getpass("mot de passe maître du compte de service : ")
    if not (cid.startswith("user.") and csec and mdp):
        sys.exit("Saisie incomplète : rien n'est enregistré.")
    rep = os.path.dirname(CRED_FILE)
    os.makedirs(rep, mode=0o700, exist_ok=True)
    os.chown(rep, u.pw_uid, u.pw_gid)
    os.chmod(rep, 0o700)
    tmp = CRED_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"client_id": cid, "client_secret": csec, "mot_de_passe": mdp}, f)
    os.chown(tmp, u.pw_uid, u.pw_gid)
    os.replace(tmp, CRED_FILE)
    _journal(action="init", resultat="ok")
    print(f"Enregistré dans {CRED_FILE} (600, {VAULT_USER}). Contrôle : sudo si-vault statut")


def statut():
    st = _json(_bw(["status"]), {})
    print(f"serveur {st.get('serverUrl') or '?'} ; compte {st.get('userEmail') or '-'} ; état {st.get('status')} ; "
          f"dernière synchro {st.get('lastSync') or '-'} ; collection autorisée « {COLL} » ; organisation "
          f"« {ORG or '(BW_ORG non renseigné)'} »")


def liste():
    sess = _session()
    try:
        _, ids = _perimetre(sess)
        n = 0
        for cid in sorted(ids):
            for it in _json(_bw(["list", "items", "--collectionid", cid], session=sess), []):
                champs = [c for c in ("username", "password") if (it.get("login") or {}).get(c)]
                champs += [f.get("name") for f in it.get("fields") or [] if f.get("name")]
                print(f"{it.get('id')}  {it.get('name')}  champs : {', '.join(champs) or '-'}")
                n += 1
        _journal(action="liste", resultat="ok", elements=n)
        print(f"{n} élément(s) ; référence à utiliser : vault://<id>/<champ>")
    finally:
        _verrouiller(sess)


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "init":
        return init()
    if cmd not in ("statut", "liste", "verifier"):
        print(__doc__)
        return 0
    nom = pwd.getpwuid(os.getuid()).pw_name
    if nom != VAULT_USER:
        if os.geteuid() == 0:                          # sudo : on redescend sous le compte dédié
            _home()
            os.execvp("runuser", ["runuser", "-u", VAULT_USER, "--", "/usr/bin/python3", "-I",
                                  os.path.abspath(__file__), *sys.argv[1:]])
        sys.exit(f"À lancer avec sudo (exécution sous le compte {VAULT_USER}) : sudo si-vault {cmd}")
    try:
        if cmd == "statut":
            statut()
        elif cmd == "liste":
            liste()
        else:
            if len(sys.argv) < 3:
                sys.exit("Usage : sudo si-vault verifier <id-élément> [champ]")
            secret(sys.argv[2], connecteur="verification-manuelle", champ=sys.argv[3] if len(sys.argv) > 3 else None)
            print("OK : élément résoluble par les connecteurs (valeur non affichée)")
    except RefusVault as e:
        print(f"REFUS : {e}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
