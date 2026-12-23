#!/usr/bin/env bash
export LC_NUMERIC=C   # nombres avec point décimal (jq, awk) même sur un système en français
# si-perf-auto : profil de performance automatique de la station selon l'activité d'Ollama.
#   - CPU : power-profiles-daemon (performance / balanced) s'il tourne, sinon EPP amd-pstate direct
#           (performance / balance_performance) ;
#   - GPU : profil de puissance amdgpu COMPUTE pendant l'inférence, retour « auto » au repos (PERF_GPU_PROFIL) ;
#   - garde-fou thermique : jonction GPU ≥ PERF_TEMP_GPU_PROTECTION → profils équilibrés pendant 5 min.
# Usage : si-perf-auto.sh demon            (service si-perf-auto.service, root)
#         si-perf-auto.sh etat             (commande « si-perf » : état des réglages de performance)
#         si-perf-auto.sh appliquer performance|equilibre
# shellcheck disable=SC1091
source "$(dirname "$(readlink -f "$0")")/lib-ops.sh"
OPS_TAG=si-perf

INTERVALLE="${PERF_INTERVALLE_S:-5}"
SEUIL_GPU="${PERF_SEUIL_GPU:-20}"                 # % d'occupation GPU considéré comme « inférence en cours »
SEUIL_CPU="${PERF_SEUIL_CPU_COEURS:-1}"           # cœurs consommés par Ollama (modèle débordant en RAM)
DELAI_RETOUR="${PERF_DELAI_RETOUR_S:-120}"        # inactivité avant retour au mode équilibré
GPU_PROFIL="${PERF_GPU_PROFIL:-compute}"          # compute | auto (laisser le noyau gérer)
EPP_EQUILIBRE="${PERF_EPP_EQUILIBRE:-balance_performance}"
TEMP_GPU_ALERTE="${PERF_TEMP_GPU_ALERTE:-100}"
TEMP_GPU_PROTECTION="${PERF_TEMP_GPU_PROTECTION:-105}"

ppd_actif() { command -v powerprofilesctl >/dev/null && systemctl is-active -q power-profiles-daemon 2>/dev/null; }

cpu_appliquer() {   # performance | equilibre
  if ppd_actif; then
    local p=balanced; [[ "$1" == performance ]] && p=performance
    powerprofilesctl set "$p" 2>/dev/null || jlog "powerprofilesctl set $p refusé (profil dégradé ?)" warning
    return 0
  fi
  local epp="$EPP_EQUILIBRE" f g; [[ "$1" == performance ]] && epp=performance
  for f in /sys/devices/system/cpu/cpu*/cpufreq/energy_performance_preference; do
    [[ -w "$f" ]] || continue
    g="$(dirname "$f")/scaling_governor"
    # en mode actif, le gouverneur « performance » verrouille l'EPP : on passe par « powersave » + EPP
    [[ "$(lire "$g")" == powersave ]] || echo powersave >"$g" 2>/dev/null || true
    [[ "$(lire "$f")" == "$epp" ]] || echo "$epp" >"$f" 2>/dev/null || true
  done
}

gpu_appliquer() {   # performance | equilibre
  local d; d="$(gpu_dev)"; [[ -n "$d" && -w "$d/power_dpm_force_performance_level" ]] || return 0
  if [[ "$1" == performance && "$GPU_PROFIL" == compute && -w "$d/pp_power_profile_mode" ]]; then
    local idx; idx="$(awk '$2 ~ /^COMPUTE/ {print $1; exit}' "$d/pp_power_profile_mode")"
    [[ -n "$idx" ]] || return 0
    [[ "$(lire "$d/power_dpm_force_performance_level")" == manual ]] || echo manual >"$d/power_dpm_force_performance_level" 2>/dev/null || true
    [[ "$(gpu_profil_actif)" == COMPUTE ]] || echo "$idx" >"$d/pp_power_profile_mode" 2>/dev/null || jlog "profil COMPUTE refusé par amdgpu" warning
  else
    # « auto » : le pilote reprend la main (le noyau active déjà COMPUTE pendant les files KFD/ROCm)
    [[ "$(lire "$d/power_dpm_force_performance_level")" == auto ]] || echo auto >"$d/power_dpm_force_performance_level" 2>/dev/null || true
  fi
}

appliquer() { cpu_appliquer "$1"; gpu_appliquer "$1"; }

ollama_ticks() {    # temps CPU cumulé (jiffies) de tous les processus ollama (serveur + runners)
  local p t=0 v
  # Ollama récent nomme les runners « llama-server ». Ne pas compter un
  # programme homonyme lancé hors du service (bureau, tests, autres outils).
  for p in $(pgrep -x 'ollama|llama-server' 2>/dev/null || true); do
    grep -qE '(^|/)ollama[.]service(/|$)' "/proc/$p/cgroup" 2>/dev/null || continue
    v="$(awk '{print $14 + $15}' "/proc/$p/stat" 2>/dev/null || echo 0)"; t=$(( t + ${v:-0} ))
  done
  echo "$t"
}
modeles_charges() { ollama_ps | jq '.models | length' 2>/dev/null || echo 0; }

ecrire_etat() {     # mode occupation coeurs tj tctl
  install -d -m 755 /run/si-ia
  printf 'mode=%s\ngpu_occupation=%s\nollama_coeurs=%s\ngpu_jonction=%s\ncpu_tctl=%s\nprofil_gpu=%s\nhorodatage=%s\n' \
    "$1" "$2" "$3" "$4" "$5" "$(gpu_profil_actif)" "$(date +%s)" >"$PERF_ETAT.tmp" && mv -f "$PERF_ETAT.tmp" "$PERF_ETAT"
}

demon() {
  [[ $EUID -eq 0 ]] || die "à lancer en root (service si-perf-auto)"
  local d hz mode="" cible actif dernier_actif=0 protection_jusqua=0 derniere_alerte=0 prev ticks coeurs busy tj tc now
  d="$(gpu_dev)"; hz="$(getconf CLK_TCK)"; prev="$(ollama_ticks)"
  [[ -n "$d" ]] || jlog "aucune carte amdgpu dédiée trouvée : seul le profil CPU est géré" warning
  trap 'appliquer equilibre; rm -f "$PERF_ETAT"; jlog "arrêt : profils équilibrés rétablis"; exit 0' TERM INT
  jlog "démarrage (seuil GPU ${SEUIL_GPU} %, retour après ${DELAI_RETOUR} s, profil GPU ${GPU_PROFIL}, PPD $(ppd_actif && echo oui || echo non))"
  while :; do
    now="$(date +%s)"
    busy=0; [[ -n "$d" ]] && busy="$(lire_int "$d/gpu_busy_percent")"
    ticks="$(ollama_ticks)"
    coeurs="$(awk -v a="$prev" -v b="$ticks" -v hz="$hz" -v i="$INTERVALLE" 'BEGIN{x=b-a; if (x<0) x=0; printf "%.2f", x/hz/i}')"
    prev="$ticks"
    actif=0
    if (( busy >= SEUIL_GPU )) || awk -v c="$coeurs" -v s="$SEUIL_CPU" 'BEGIN{exit !(c>=s)}'; then
      # le GPU peut travailler pour autre chose (bureau, vidéo) : n'agir que si Ollama a un modèle chargé
      (( $(modeles_charges) > 0 )) && actif=1
    fi
    (( actif )) && dernier_actif=$now
    tj="$(gpu_temp junction)"; tc="$(cpu_tctl)"
    if (( tj >= TEMP_GPU_ALERTE && now - derniere_alerte > 600 )); then
      jlog "température de jonction GPU ${tj} °C (seuil ${TEMP_GPU_ALERTE} °C) ; CPU Tctl ${tc} °C" warning; derniere_alerte=$now
    fi
    (( tj >= TEMP_GPU_PROTECTION )) && protection_jusqua=$(( now + 300 ))
    if (( now < protection_jusqua )); then cible=protection
    elif (( actif )) || [[ "$mode" == performance ]] && (( now - dernier_actif < DELAI_RETOUR )); then cible=performance
    else cible=equilibre; fi
    if [[ "$cible" != "$mode" ]]; then
      case "$cible" in
        performance) appliquer performance ;;
        *)           appliquer equilibre ;;
      esac
      jlog "mode ${mode:-initial} → $cible (GPU ${busy} %, Ollama ${coeurs} cœurs, jonction ${tj} °C)"
      mode="$cible"
    fi
    ecrire_etat "$mode" "$busy" "$coeurs" "$tj" "$tc"
    sleep "$INTERVALLE"
  done
}

etat() {
  local d s; d="$(gpu_dev)"
  echo "== CPU"
  echo "  amd-pstate        : $(lire /sys/devices/system/cpu/amd_pstate/status || true) (attendu : active)"
  echo "  pilote / gouverneur : $(lire /sys/devices/system/cpu/cpu0/cpufreq/scaling_driver) / $(lire /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"
  echo "  EPP (cpu0)        : $(lire /sys/devices/system/cpu/cpu0/cpufreq/energy_performance_preference)"
  if ppd_actif; then echo "  power-profiles    : $(powerprofilesctl get 2>/dev/null)"; else echo "  power-profiles    : absent (EPP écrit directement)"; fi
  echo "  Tctl              : $(cpu_tctl) °C"
  echo "== GPU ${d:-(aucune carte amdgpu dédiée)}"
  if [[ -n "$d" ]]; then
    echo "  occupation        : $(lire_int "$d/gpu_busy_percent") %"
    echo "  VRAM              : $(( $(lire_int "$d/mem_info_vram_used") / 1048576 )) / $(( $(lire_int "$d/mem_info_vram_total") / 1048576 )) Mio"
    echo "  niveau / profil   : $(lire "$d/power_dpm_force_performance_level") / $(gpu_profil_actif)"
    echo "  températures      : bord $(gpu_temp edge) °C, jonction $(gpu_temp junction) °C, mémoire $(gpu_temp mem) °C"
  fi
  echo "== Démon si-perf-auto : $(systemctl is-active si-perf-auto 2>/dev/null || true)"
  [[ -r "$PERF_ETAT" ]] && sed 's/^/  /' "$PERF_ETAT"
  echo "== Mémoire"
  echo "  swappiness=$(sysctl -n vm.swappiness) page-cluster=$(sysctl -n vm.page-cluster) max_map_count=$(sysctl -n vm.max_map_count)"
  zramctl 2>/dev/null | sed 's/^/  /' || true
  swapon --show 2>/dev/null | sed 's/^/  /' || true
  echo "== Disques (ordonnanceur)"
  for s in /sys/block/nvme*/queue/scheduler; do [[ -e "$s" ]] && echo "  $(echo "$s" | cut -d/ -f4) : $(lire "$s")"; done
  echo "  fstrim.timer : $(systemctl is-enabled fstrim.timer 2>/dev/null || true) ; volumes LUKS avec discard : $(dmsetup table --target crypt 2>/dev/null | grep -c allow_discards || true)"
  echo "== Tranches systemd"
  for s in si-interactif.slice si-fond.slice; do
    systemctl show "$s" -p CPUWeight -p IOWeight -p MemoryHigh -p MemoryLow 2>/dev/null | paste -sd' ' | sed "s/^/  $s : /"
    systemd-cgls --no-pager -u "$s" 2>/dev/null | grep -E '\.(service|scope)' | sed 's/^[^a-z]*/      /' | head -12 || true
  done
  echo "== Ollama"
  ollama_env_verifier
  ollama_ps | jq -r '.models[] | "  \(.name) : \((.size_vram / .size * 100) | floor) % en VRAM (\(.size_vram/1e9*10|floor/10) Go / \(.size/1e9*10|floor/10) Go)"' 2>/dev/null || true
}

case "${1:-etat}" in
  demon) demon ;;
  etat) etat ;;
  appliquer) [[ $EUID -eq 0 ]] || die "root requis"; appliquer "${2:?performance|equilibre}" ;;
  *) echo "usage : $0 demon|etat|appliquer performance|equilibre" >&2; exit 2 ;;
esac
