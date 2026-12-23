#!/usr/bin/env bash
# ExecStartPre (root, préfixe « + ») de si-router.service : résout la clé API Anthropic depuis le coffre (compte
# si-vault, collection IA-Outils) et l'écrit dans /run/si-router/claude.env (tmpfs, 0600 si-router, supprimé à
# l'arrêt). Jamais affichée, jamais en argument de commande, jamais sur disque persistant.
# En cas d'échec : le routeur démarre quand même (alias locaux) ; l'alias « claude » répondra en erreur.
set -Eeuo pipefail
# shellcheck disable=SC1091
source /etc/si-ia/si-ia.env
f=/run/si-router/claude.env
rm -f "$f"
[[ "${ROUTER_CLAUDE:-no}" == yes ]] || exit 0
VU="${VAULT_USER:-si-vault}"
if ! cle="$(cd / && runuser -u "$VU" -- /usr/bin/python3 -I /usr/local/lib/si-ia/si_router_cle.py)"; then
  echo "si-router : clé Anthropic non résolue depuis le coffre (sudo si-vault statut ; ROUTER_CLAUDE_CLE)" >&2
  exit 0
fi
install -d -m 700 -o si-router -g si-router /run/si-router
( umask 077; printf 'SI_CLAUDE_CLE=%s\n' "$cle" >"$f" )
unset cle
chown si-router:si-router "$f"; chmod 600 "$f"
echo "si-router : clé Anthropic chargée depuis le coffre (valeur non affichée)"
