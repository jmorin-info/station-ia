# Configuration du serveur Jupyter du Code Interpreter (étape 64, docs/production.md §4).
# Écoute sur un SOCKET UNIX (jamais de port TCP, même quand le conteneur a le réseau si-bacs) ; si-jupyter-pont relaie
# 127.0.0.1:JUPYTER_PORT → socket pour Open WebUI. Jeton : variable JUPYTER_TOKEN (fichier /etc/si-ia/jupyter/jupyter.env).
import os

c = get_config()  # noqa: F821 – fourni par Jupyter
c.ServerApp.sock = "/sock/jupyter.sock"
c.ServerApp.sock_mode = "0660"                       # groupe si-ia : le relais hôte (SupplementaryGroups=si-ia)
c.ServerApp.open_browser = False
c.ServerApp.root_dir = "/home/jovyan/echange"        # seul dossier persistant (échange avec la station)
c.ServerApp.allow_remote_access = False
c.ServerApp.terminals_enabled = False                # pas de terminal : seulement des noyaux Python
c.ServerApp.allow_root = True                        # noyau root DANS le conteneur (apt, pip) : capacités réduites,
                                                     # jamais privileged (compose) ; groupe si-ia pour le socket
c.IdentityProvider.token = os.environ.get("JUPYTER_TOKEN", "")
if not c.IdentityProvider.token:
    raise SystemExit("JUPYTER_TOKEN absent : refus de démarrer sans jeton")
c.ContentsManager.allow_hidden = False
c.FileContentsManager.delete_to_trash = False
# Noyaux : Open WebUI en crée un par exécution et le supprime ; filet de sécurité contre les noyaux oubliés
c.MappingKernelManager.cull_idle_timeout = 900
c.MappingKernelManager.cull_interval = 300
c.MappingKernelManager.cull_connected = True
c.MappingKernelManager.cull_busy = False
