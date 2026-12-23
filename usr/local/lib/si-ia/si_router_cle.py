"""Résolution de la clé API Anthropic du routeur (alias « claude ») depuis Vaultwarden, collection « IA-Outils ».

Exécuté UNIQUEMENT par si-router-cle.sh (ExecStartPre root de si-router.service) sous le compte VAULT_USER
(si-vault), par /usr/bin/python3 -I depuis une copie root (/usr/local/lib/si-ia/si_router_cle.py).
Référence : ROUTER_CLAUDE_CLE=vault://<id-élément>/<champ> dans /etc/si-ia/si-ia.env (élément créé par l’administrateur).
La valeur est écrite sur la sortie standard (tube vers le script root), jamais affichée ni journalisée ; l'accès est
journalisé SANS valeur par si_vault (/var/log/si-ia-vault/acces.jsonl + syslog).
"""
import sys

sys.path.insert(0, "/usr/local/lib/si-ia")

from si_vault import CFG, RefusVault, secret  # noqa: E402


def main():
    ref = (CFG.get("ROUTER_CLAUDE_CLE") or "").strip()
    if not ref:
        print("ROUTER_CLAUDE_CLE vide dans /etc/si-ia/si-ia.env", file=sys.stderr)
        return 2
    try:
        v = secret(ref, connecteur="routeur-claude")
    except RefusVault as e:
        print(f"REFUS : {e}", file=sys.stderr)
        return 2
    v = v.strip()
    if not v or any(c.isspace() for c in v):
        print("valeur inattendue (vide ou avec espaces) : vérifier le champ de l'élément", file=sys.stderr)
        return 2
    if not v.startswith("sk-ant-"):
        print("avertissement : la valeur ne ressemble pas à une clé API Anthropic (sk-ant-…)", file=sys.stderr)
    sys.stdout.write(v)
    return 0


if __name__ == "__main__":
    sys.exit(main())
