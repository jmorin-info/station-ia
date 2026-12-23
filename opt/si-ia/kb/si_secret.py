"""si-secret : gestion des empreintes de secrets connus (jamais les valeurs).

  si-secret add            saisie masquée d'un secret à expurger partout (ex. mot de passe collé dans une conversation)
  si-secret count          nombre d'empreintes enregistrées
  si-secret test <fichier> nombre de secrets qui seraient expurgés dans un fichier (sans l'afficher)
"""
import getpass
import sys

from common import read_text
from redact import KNOWN_FILE, redact, sha


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "add":
        v = getpass.getpass("Secret à expurger (non affiché) : ")
        if len(v) < 8:
            sys.exit("Trop court (8 caractères minimum, sinon risque de masquer des mots ordinaires).")
        with open(KNOWN_FILE, "a", encoding="utf-8") as f:
            f.write(sha(v) + "\n")
        print("Empreinte enregistrée. Relancer « si-ingest --full » pour réexpurger l'index existant.")
    elif cmd == "count":
        try:
            print(sum(1 for l in open(KNOWN_FILE) if l.strip()))
        except OSError:
            print(0)
    elif cmd == "test" and len(sys.argv) > 2:
        _, n = redact(read_text(sys.argv[2]))
        print(f"{n} remplacement(s) dans {sys.argv[2]}")
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
