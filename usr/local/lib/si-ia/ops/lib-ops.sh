#!/usr/bin/env bash
# Fonctions communes aux scripts d'exploitation de la station (sourcé, pas exécuté).
# Installé (copie root) dans /usr/local/lib/si-ia/ops par les étapes 85 et 86.
set -Eeuo pipefail
export LC_NUMERIC=C   # nombres avec point décimal (awk, printf) : les timers héritent de LANG=fr_FR (/etc/locale.conf)
# shellcheck disable=SC1091
[[ -r /etc/si-ia/si-ia.env ]] && source /etc/si-ia/si-ia.env
: "${SI_ROOT:=/srv/si-kb}" "${SI_APP:=/opt/si-ia}"
OPS_DIR=/usr/local/lib/si-ia/ops
OLLAMA_API=http://127.0.0.1:11434
ETAT_DIR=/var/lib/si-ia
TEXTFILE_DIR=/var/lib/prometheus/node-exporter
PERF_ETAT=/run/si-ia/perf-etat

ok()   { printf '  [OK]  %s\n' "$*"; }
info() { printf '  [..]  %s\n' "$*"; }
warn() { printf '  [!!]  %s\n' "$*"; }
die()  { printf '  [KO]  %s\n' "$*" >&2; exit 1; }
# journal système (tag par script : si-perf, si-sante, si-bench…)
jlog() { logger -t "${OPS_TAG:-si-ops}" -p "user.${2:-info}" -- "$1" 2>/dev/null || true; }
lire() { cat "$1" 2>/dev/null || true; }
# entier (0 si absent ou non numérique)
lire_int() { local v; v="$(lire "$1")"; v="${v%%[!0-9]*}"; echo "${v:-0}"; }

# Propriétaire de la base = SI_USER de l'installation (les scripts lancés par root en ont besoin)
utilisateur_si() { stat -c %U "$SI_ROOT" 2>/dev/null || echo root; }

# Carte AMD dédiée : le périphérique amdgpu qui a le plus de VRAM (écarte l'iGPU du 7950X)
gpu_dev() {
  local c best="" bestv=0 v
  for c in /sys/class/drm/card*; do
    [[ "$(basename "$c")" =~ ^card[0-9]+$ ]] || continue
    [[ -r "$c/device/mem_info_vram_total" ]] || continue
    [[ "$(basename "$(readlink -f "$c/device/driver" 2>/dev/null)")" == amdgpu ]] || continue
    v="$(lire_int "$c/device/mem_info_vram_total")"
    if (( v > bestv )); then bestv=$v; best="$(readlink -f "$c/device")"; fi
  done
  [[ -n "$best" ]] && echo "$best"
  return 0
}
gpu_hwmon() { local d; d="$(gpu_dev)"; [[ -n "$d" ]] || return 0; ls -d "$d"/hwmon/hwmon* 2>/dev/null | head -1; }
# température d'un capteur amdgpu par son étiquette (edge | junction | mem), en °C entiers
gpu_temp() {
  local h l; h="$(gpu_hwmon)"; [[ -n "$h" ]] || { echo 0; return 0; }
  for l in "$h"/temp*_label; do
    [[ -e "$l" ]] || continue
    if [[ "$(lire "$l")" == "$1" ]]; then echo $(( $(lire_int "${l%_label}_input") / 1000 )); return 0; fi
  done
  echo 0
}
cpu_hwmon() { local h; for h in /sys/class/hwmon/hwmon*; do [[ "$(lire "$h/name")" == k10temp ]] && { echo "$h"; return 0; }; done; return 0; }
cpu_tctl() { local h; h="$(cpu_hwmon)"; [[ -n "$h" ]] || { echo 0; return 0; }; echo $(( $(lire_int "$h/temp1_input") / 1000 )); }

# Profil de puissance amdgpu actif (ligne marquée « * » de pp_power_profile_mode)
gpu_profil_actif() {
  local d; d="$(gpu_dev)"; [[ -n "$d" && -r "$d/pp_power_profile_mode" ]] || { echo "?"; return 0; }
  awk '$2 ~ /\*/ {gsub(/[*:]/, "", $2); print $2; exit}' "$d/pp_power_profile_mode"
}

ollama_ok() { curl -fsS --max-time 3 "$OLLAMA_API/api/version" >/dev/null 2>&1; }
ollama_ps() { curl -fsS --max-time 5 "$OLLAMA_API/api/ps" 2>/dev/null || echo '{"models":[]}'; }

# Contrôle des réglages Ollama effectivement chargés par systemd (flash attention, KV q8, keep_alive, écoute)
ollama_env_verifier() {
  local env; env="$(systemctl show ollama -p Environment --value 2>/dev/null || true)"
  [[ -n "$env" ]] || { warn "Ollama : service absent ou sans variables (étape 40)"; return 0; }
  local v
  v="$(grep -o 'OLLAMA_FLASH_ATTENTION=[^ ]*' <<<"$env" || true)"
  [[ "$v" == *=1 || "$v" == *=true ]] && ok "Ollama : flash attention active" || warn "Ollama : OLLAMA_FLASH_ATTENTION absent ou ≠ 1 (cache KV quantifié inopérant sans lui)"
  v="$(grep -o 'OLLAMA_KV_CACHE_TYPE=[^ ]*' <<<"$env" || true)"
  [[ "$v" == *=q8_0 ]] && ok "Ollama : cache KV q8_0" || warn "Ollama : OLLAMA_KV_CACHE_TYPE=${v#*=} (attendu q8_0, ≈ 2× moins de VRAM qu'en f16)"
  v="$(grep -o 'OLLAMA_KEEP_ALIVE=[^ ]*' <<<"$env" || true)"
  [[ -n "$v" ]] && ok "Ollama : keep_alive ${v#*=}" || warn "Ollama : OLLAMA_KEEP_ALIVE absent (défaut 5 min : rechargements fréquents)"
  v="$(grep -o 'OLLAMA_HOST=[^ ]*' <<<"$env" || true)"
  [[ "$v" == *=127.0.0.1:* ]] && ok "Ollama : écoute ${v#*=}" || warn "Ollama : OLLAMA_HOST=${v#*=} (attendu 127.0.0.1:11434)"
  local par ctx; par="$(grep -o 'OLLAMA_NUM_PARALLEL=[0-9]*' <<<"$env" | cut -d= -f2 || true)"
  ctx="$(grep -o 'OLLAMA_CONTEXT_LENGTH=[0-9]*' <<<"$env" | cut -d= -f2 || true)"
  if [[ -n "$par" && -n "$ctx" ]]; then
    info "Ollama : ${par} requête(s) parallèle(s) × contexte ${ctx} = $(( par * ctx )) jetons de cache KV réservés par modèle chargé"
    (( par * ctx > 49152 )) && info "  → vérifier « 100% GPU » dans ollama ps (si-bench le mesure) ; sinon réduire LLM_CTX ou OLLAMA_NUM_PARALLEL"
  fi
  return 0
}
