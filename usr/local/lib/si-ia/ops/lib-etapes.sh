#!/usr/bin/env bash
# Aides d'installation communes aux étapes 85, 86 et 87 (sourcé après steps/lib.sh).
# Toute écriture passe par poser() : sauvegarde unique de l'original (retour arrière), écriture seulement si
# le contenu change (idempotence), code retour 0 = modifié, 1 = déjà à jour.
OPS_DIR=/usr/local/lib/si-ia/ops
SAUV_DIR=/var/lib/si-ia/sauvegardes

# Copie root des scripts d'exploitation : ils sont lancés par root (timers), ils ne doivent donc pas vivre
# dans $SI_APP (modifiable par l'utilisateur)
installer_ops() {
  install -d -m 755 /usr/local/lib/si-ia "$OPS_DIR"
  rsync -a --delete --chown=root:root --chmod=D755,F644 "$SI_PKG/ops/" "$OPS_DIR/"
  chmod 755 "$OPS_DIR"/*.sh "$OPS_DIR"/*.py 2>/dev/null || true
  local c
  for c in "si-bench:bench.sh" "si-perf:si-perf-auto.sh etat" "si-sante:si-sante.sh"; do
    printf '#!/usr/bin/env bash\nexec %s/%s "$@"\n' "$OPS_DIR" "${c#*:}" >/usr/local/bin/"${c%%:*}"
    chmod 755 /usr/local/bin/"${c%%:*}"
  done
  install -d -m 755 /var/lib/si-ia
}

# poser SOURCE DEST [MODE] : installe SOURCE en DEST si différent ; sauvegarde l'original une seule fois
poser() {
  local src="$1" dst="$2" mode="${3:-644}" sv
  if [[ -f "$dst" ]] && cmp -s "$src" "$dst"; then return 1; fi
  install -d -m 700 "$SAUV_DIR"
  sv="$SAUV_DIR/$(echo "$dst" | tr '/' '%')"
  if [[ ! -e "$sv" && ! -e "$sv.absent" ]]; then
    if [[ -f "$dst" ]]; then cp -a "$dst" "$sv"; else : >"$sv.absent"; fi
  fi
  install -d "$(dirname "$dst")"
  install -m "$mode" -o root -g root "$src" "$dst"
  return 0
}
# restaurer DEST : remet l'original sauvegardé par poser() (ou supprime DEST s'il n'existait pas)
restaurer() {
  local dst="$1" sv; sv="$SAUV_DIR/$(echo "$dst" | tr '/' '%')"
  if [[ -f "$sv" ]]; then cp -a "$sv" "$dst" && rm -f "$sv"; echo "restauré : $dst"
  elif [[ -e "$sv.absent" ]]; then rm -f "$dst" "$sv.absent"; echo "supprimé : $dst"
  elif [[ -e "$dst" ]]; then echo "inchangé (pas de sauvegarde) : $dst"; fi
  return 0
}
# gabarit SOURCE : remplace les @VARIABLES@ par leur valeur (variables EXPORTÉES par l'étape) → sortie standard
gabarit() {
  python3 - "$1" <<'PY'
import os, re, sys
t = open(sys.argv[1], encoding="utf-8").read()
def r(m):
    v = os.environ.get(m.group(1))
    if v is None:
        sys.exit(f"variable de gabarit absente : {m.group(1)}")
    return v
sys.stdout.write(re.sub(r"@([A-Z][A-Z0-9_]*)@", r, t))
PY
}
# poser_gabarit SOURCE DEST [MODE]
poser_gabarit() {
  local tmp rc=1; tmp="$(mktemp)"
  gabarit "$1" >"$tmp" || { rm -f "$tmp"; die "gabarit $1 en échec"; }
  if poser "$tmp" "$2" "${3:-644}"; then rc=0; fi
  rm -f "$tmp"; return $rc
}
unite_existe() { [[ -n "$(systemctl list-unit-files --no-legend "$1" 2>/dev/null)" ]]; }
