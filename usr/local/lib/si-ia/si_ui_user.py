"""si-ui-utilisateur : comptes de l'interface de gestion (/etc/si-ia/ui/utilisateurs.json, root:si-ia 640).

  sudo si-ui-utilisateur ajouter <nom> [--role admin|lecteur]   mot de passe saisi deux fois, masqué (14 car. min.)
  sudo si-ui-utilisateur mdp <nom>                              change le mot de passe (ferme les sessions)
  sudo si-ui-utilisateur desactiver <nom> | activer <nom>       (désactiver ferme les sessions)
  sudo si-ui-utilisateur role <nom> admin|lecteur
  sudo si-ui-utilisateur supprimer <nom>
  sudo si-ui-utilisateur liste

Mots de passe stockés en empreinte scrypt salée (jamais en clair). Bibliothèque standard uniquement : exécuté par
/usr/bin/python3 -I depuis une copie appartenant à root (/usr/local/lib/si-ia/si_ui_user.py).
"""
import base64
import datetime as dt
import getpass
import grp
import hashlib
import json
import os
import re
import sys

FICHIER = "/etc/si-ia/ui/utilisateurs.json"
N, R, P = 2 ** 15, 8, 1
NOM = re.compile(r"^[a-z][a-z0-9._-]{1,31}$")


def empreinte(mdp):
    sel = os.urandom(16)
    h = hashlib.scrypt(mdp.encode("utf-8"), salt=sel, n=N, r=R, p=P, maxmem=128 * 1024 * 1024, dklen=32)
    return f"scrypt${N}${R}${P}${base64.b64encode(sel).decode()}${base64.b64encode(h).decode()}"


def charger():
    try:
        with open(FICHIER, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) and isinstance(d.get("utilisateurs"), dict) else {"utilisateurs": {}}
    except FileNotFoundError:
        return {"utilisateurs": {}}


def sauver(d):
    tmp = FICHIER + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=1)
        f.write("\n")
    try:
        os.chown(tmp, 0, grp.getgrnam("si-ia").gr_gid)
    except KeyError:
        pass
    os.chmod(tmp, 0o640)
    os.replace(tmp, FICHIER)


def saisir():
    m1 = getpass.getpass("  Mot de passe (14 caractères minimum) : ")
    m2 = getpass.getpass("  Confirmation : ")
    if m1 != m2:
        sys.exit("Les deux saisies diffèrent.")
    if len(m1) < 14:
        sys.exit("Mot de passe trop court (14 caractères minimum).")
    return m1


def main():
    if os.geteuid() != 0:
        sys.exit("À lancer avec sudo.")
    a = sys.argv[1:]
    if not a or a[0] not in ("ajouter", "mdp", "desactiver", "activer", "role", "supprimer", "liste"):
        sys.exit(__doc__)
    d = charger()
    u = d["utilisateurs"]
    if a[0] == "liste":
        for nom, x in sorted(u.items()):
            print(f"{nom:<24} {x.get('role', 'lecteur'):<8} {'DÉSACTIVÉ' if x.get('desactive') else 'actif':<10} "
                  f"créé {x.get('cree', '?')}  modifié {x.get('modifie', '?')}")
        return
    if len(a) < 2 or not NOM.match(a[1]):
        sys.exit("Nom invalide (minuscules, chiffres, . _ -, 2 à 32 caractères).")
    nom, auj = a[1], dt.datetime.now().astimezone().isoformat(timespec="seconds")
    if a[0] == "ajouter":
        if nom in u:
            sys.exit(f"{nom} existe déjà (si-ui-utilisateur mdp {nom} pour changer le mot de passe).")
        role = a[a.index("--role") + 1] if "--role" in a and a.index("--role") + 1 < len(a) else "lecteur"
        if role not in ("admin", "lecteur"):
            sys.exit("Rôle : admin ou lecteur.")
        u[nom] = {"role": role, "mdp": empreinte(saisir()), "version": 1, "cree": auj, "modifie": auj}
    elif nom not in u:
        sys.exit(f"{nom} inconnu.")
    elif a[0] == "mdp":
        u[nom].update(mdp=empreinte(saisir()), version=int(u[nom].get("version", 0)) + 1, modifie=auj)
    elif a[0] in ("desactiver", "activer"):
        u[nom].update(desactive=a[0] == "desactiver", version=int(u[nom].get("version", 0)) + 1, modifie=auj)
    elif a[0] == "role":
        if len(a) < 3 or a[2] not in ("admin", "lecteur"):
            sys.exit("Rôle : admin ou lecteur.")
        u[nom].update(role=a[2], version=int(u[nom].get("version", 0)) + 1, modifie=auj)
    elif a[0] == "supprimer":
        del u[nom]
    sauver(d)
    print(f"  [OK]  {a[0]} {nom} (sessions ouvertes de ce compte fermées si besoin)")
    try:
        import subprocess
        subprocess.run(["logger", "-t", "si-ui", "-p", "auth.info", f"si-ui-utilisateur {a[0]} {nom} par "
                        f"{os.environ.get('SUDO_USER', 'root')}"], timeout=5, check=False)
    except OSError:
        pass


if __name__ == "__main__":
    main()
