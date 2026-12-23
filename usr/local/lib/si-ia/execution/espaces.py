"""Primitives de répertoire : aucune résolution de lien ni réouverture par chemin.

Les appelants gardent les descripteurs ouverts jusqu'à la fin des opérations
openat/fchmod/fchown. Les droits restent la responsabilité de l'appelant.
"""
from contextlib import contextmanager
import os
from pathlib import Path

_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

def sous_dossier_fd(parent_fd, nom, *, creer=False):
    """Ouvre un enfant direct réel ; retourne un fd à fermer par l'appelant."""
    if not isinstance(nom, str) or not nom or nom in ('.', '..') or '/' in nom or '\x00' in nom:
        raise ValueError('Nom de sous-répertoire simple requis.')
    if creer:
        try:
            os.mkdir(nom, mode=0o770, dir_fd=parent_fd)
        except FileExistsError:
            pass
    return os.open(nom, _FLAGS, dir_fd=parent_fd)

@contextmanager
def dossier_fd(path, *, creer=False):
    """Traverse une chaîne absolue sans suivre de lien et ferme tous les fd."""
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError('Chemin absolu sans remontée requis.')
    current = os.open('/', _FLAGS)
    try:
        for nom in path.parts[1:]:
            child = sous_dossier_fd(current, nom, creer=creer)
            os.close(current)
            current = child
        yield current
    finally:
        os.close(current)
