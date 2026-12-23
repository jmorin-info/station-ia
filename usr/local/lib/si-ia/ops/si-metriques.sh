#!/usr/bin/env bash
export LC_NUMERIC=C   # nombres avec point décimal (jq, awk) même sur un système en français
# si-metriques : collecteur « textfile » pour node_exporter (toutes les minutes, root, tranche si-fond).
# GPU AMD lu directement dans sysfs (pas de ROCm ni d'exporteur supplémentaire), Ollama, SMART (cache 10 min),
# timers et services SI, conteneurs, tranches systemd (CPU, mémoire, pression), zram, dernières mesures si-bench.
# Écriture atomique dans /var/lib/prometheus/node-exporter/si_station.prom
# shellcheck disable=SC1091
source "$(dirname "$(readlink -f "$0")")/lib-ops.sh"
OPS_TAG=si-metriques
[[ $EUID -eq 0 ]] || die "root requis"
install -d -m 755 "$TEXTFILE_DIR" "$ETAT_DIR/metriques"
SORTIE="$TEXTFILE_DIR/si_station.prom"; TMP="$(mktemp "$TEXTFILE_DIR/.si_station.XXXXXX")"
trap 'rm -f "$TMP"' EXIT
esc() { local s="${1//\\/\\\\}"; s="${s//\"/\\\"}"; printf '%s' "$s"; }
m() { echo "$1 $2" >>"$TMP"; }   # m 'nom{étiquettes}' valeur

# --- GPU (carte dédiée) : présence d'abord (incident du 24/10 : « amdgpu 0000:03:00.0: device lost from bus! ») ---
# L'adresse PCI de la carte dédiée est mémorisée au 1er passage (ou imposée par SUP_GPU_PCI) : si la carte tombe
# du bus, gpu_dev() se rabattrait sur l'iGPU du 7950X (512 Mo) → on ne s'y fie pas. Lecture sysfs bornée (timeout).
GPU_VRAM_MIN=$(( ${SUP_GPU_VRAM_MIN_GO:-4} * 1073741824 ))
GPU_PCI_F="$ETAT_DIR/metriques/gpu-pci"
pci_gpu="${SUP_GPU_PCI:-$(lire "$GPU_PCI_F")}"; d=""; vt=0
if [[ -n "$pci_gpu" && -e "/sys/bus/pci/devices/$pci_gpu" ]]; then
  vt="$(timeout 5 cat "/sys/bus/pci/devices/$pci_gpu/mem_info_vram_total" 2>/dev/null || true)"; vt="${vt%%[!0-9]*}"; vt="${vt:-0}"
  if (( vt >= GPU_VRAM_MIN )); then d="$(readlink -f "/sys/bus/pci/devices/$pci_gpu")"; fi
else
  d="$(gpu_dev)"; [[ -n "$d" ]] && vt="$(lire_int "$d/mem_info_vram_total")"
  if [[ -n "$d" ]] && (( vt >= GPU_VRAM_MIN )); then
    [[ -n "${SUP_GPU_PCI:-}" ]] || { pci_gpu="$(basename "$d")"; echo "$pci_gpu" >"$GPU_PCI_F"; }
  else d=""; fi
fi
[[ -n "$d" ]] && m si_gpu_present 1 || m si_gpu_present 0

# --- Erreurs amdgpu du journal noyau depuis le démarrage (séries à 0 pour la carte dédiée : increase() exploitable) ---
# perte_bus = carte tombée du bus PCIe ; reinitialisation = GPU reset/recovery ; delai = ring/job timeout ;
# faute_memoire = page fault / VM protection fault ; erreur = autre *ERROR*/failed (LTTPR de l'affichage iGPU ignoré)
timeout 15 journalctl -k -b 0 -o cat --no-pager 2>/dev/null | awk -v p0="$pci_gpu" '
  BEGIN { split("perte_bus reinitialisation delai faute_memoire erreur", T, " "); if (p0 != "") for (i in T) n[T[i] " " p0] = 0 }
  /amdgpu/ && !/LTTPR|lttpr/ {
    t = ""
    if ($0 ~ /lost from bus|fell off the bus/) t = "perte_bus"
    else if ($0 ~ /GPU reset|gpu reset|GPU recovery|reset begin|reset succeeded|reset failed/) t = "reinitialisation"
    else if ($0 ~ /timeout|timed out/) t = "delai"
    else if ($0 ~ /[Pp]age fault|PROTECTION_FAULT|GPU fault/) t = "faute_memoire"
    else if ($0 ~ /\*ERROR\*|[Ff]ailed|[Ee]rror/) t = "erreur"
    if (t == "") next
    p = (p0 != "" ? p0 : "inconnue")   # lignes sans adresse ([drm:amdgpu_job_timedout]…) : carte dédiée
    if (match($0, /[0-9a-f][0-9a-f][0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]\.[0-9]/)) p = substr($0, RSTART, RLENGTH)
    n[t " " p]++
  }
  END { for (k in n) { split(k, a, " "); printf "si_noyau_amdgpu_erreurs_total{type=\"%s\",pci=\"%s\"} %d\n", a[1], a[2], n[k] } }' >>"$TMP" || true
# démarrage précédent : la carte était-elle tombée du bus ? (calculé une fois par démarrage, mis en cache)
bid="$(lire /proc/sys/kernel/random/boot_id)"; PREC="$ETAT_DIR/metriques/noyau-boot-precedent"
if [[ -n "$bid" && "$(sed -n 1p "$PREC" 2>/dev/null || true)" != "$bid" ]]; then
  nb="$(timeout 30 journalctl -k -b -1 -o cat --no-pager 2>/dev/null | grep -c 'amdgpu.*\(lost from bus\|fell off the bus\)' || true)"
  printf '%s\n%s\n' "$bid" "${nb:-0}" >"$PREC"
fi
[[ -r "$PREC" ]] && m si_noyau_amdgpu_perte_bus_boot_precedent "$(sed -n 2p "$PREC" | tr -cd 0-9 | sed 's/^$/0/')"

if [[ -n "$d" ]]; then
  m si_gpu_occupation_pourcent "$(lire_int "$d/gpu_busy_percent")"
  m si_gpu_vram_utilisee_octets "$(lire_int "$d/mem_info_vram_used")"
  m si_gpu_vram_totale_octets "$vt"
  m si_gpu_gtt_utilisee_octets "$(lire_int "$d/mem_info_gtt_used")"
  for c in edge junction mem; do m "si_gpu_temperature_celsius{capteur=\"$c\"}" "$(gpu_temp "$c")"; done
  h="$(gpu_hwmon)"
  if [[ -n "$h" ]]; then
    p="$(lire_int "$h/power1_average")"; (( p > 0 )) || p="$(lire_int "$h/power1_input")"
    m si_gpu_puissance_watts "$(( p / 1000000 ))"
  fi
  [[ "$(gpu_profil_actif)" == COMPUTE ]] && m si_gpu_profil_compute 1 || m si_gpu_profil_compute 0
fi
h="$(cpu_hwmon)"
if [[ -n "$h" ]]; then
  for l in "$h"/temp*_label; do
    [[ -e "$l" ]] || continue
    m "si_cpu_temperature_celsius{capteur=\"$(esc "$(lire "$l" | tr 'A-Z' 'a-z')")\"}" "$(( $(lire_int "${l%_label}_input") / 1000 ))"
  done
fi

# --- Profil de performance (démon si-perf-auto) ---------------------------------------
if [[ -r "$PERF_ETAT" ]]; then
  case "$(sed -n 's/^mode=//p' "$PERF_ETAT")" in performance) v=1 ;; protection) v=2 ;; *) v=0 ;; esac
  m si_perf_mode "$v"
fi

# --- Ollama ------------------------------------------------------------------------
if ollama_ok; then
  m si_ollama_disponible 1
  ollama_ps | jq -r '.models[] | "si_ollama_modele_octets{modele=\"\(.name)\"} \(.size)\nsi_ollama_modele_vram_ratio{modele=\"\(.name)\"} \(if .size>0 then .size_vram/.size else 0 end)"' >>"$TMP" 2>/dev/null || true
else
  m si_ollama_disponible 0
fi
# modèles autorisés à déborder en RAM (même règle que si-sante : SANTE_CPU_TOLERE, défaut le modèle profond)
for t in ${SANTE_CPU_TOLERE:-${LLM_MODEL_ALT:-}}; do
  [[ "$t" == *:* ]] || t="$t:latest"
  m "si_ollama_modele_cpu_tolere{modele=\"$(esc "$t")\"}" 1
done

# --- Points d'accès HTTP locaux (Ollama, Qdrant, Open WebUI, mcpo, si-router…) : 1 = le serveur répond ---------
# « nom=url » ; toute réponse HTTP (même 401/404) prouve que le service écoute ; 000 = refus, délai ou blocage
SONDES="${SUP_SONDES:-ollama=http://127.0.0.1:11434/api/version qdrant=http://127.0.0.1:6333/readyz open-webui=http://127.0.0.1:${OPENWEBUI_PORT:-3000}/health mcpo=http://127.0.0.1:${MCPO_PORT:-8097}/docs si-router=http://127.0.0.1:${ROUTER_PORT:-4000}/health/liveliness} ${SUP_SONDES_EN_PLUS:-}"
for s_ in $SONDES; do
  [[ "$s_" == *=http* ]] || continue
  r_="$(curl -s -o /dev/null -w '%{http_code} %{time_total}' --max-time 4 "${s_#*=}" 2>/dev/null || true)"
  c_="${r_%% *}"; [[ "$c_" =~ ^[1-4][0-9][0-9]$ ]] && v=1 || v=0
  m "si_point_acces_ok{nom=\"$(esc "${s_%%=*}")\"}" "$v"
  (( v )) && m "si_point_acces_duree_secondes{nom=\"$(esc "${s_%%=*}")\"}" "${r_##* }"
done

# --- SMART (cache 10 min : inutile d'interroger les disques chaque minute) ---------------
SMART="$ETAT_DIR/metriques/smart.prom"
if [[ ! -s "$SMART" || $(( $(date +%s) - $(stat -c %Y "$SMART") )) -gt 600 ]] && command -v smartctl >/dev/null; then
  : >"$SMART.tmp"
  while read -r dev mod; do
    out="$(timeout 20 smartctl -j -a "/dev/$dev" 2>/dev/null || true)"
    [[ -n "$out" ]] || continue
    jq -r --arg d "$dev" --arg mo "$(esc "$mod")" '
      def l(n; v): if v == null then empty else "\(n){disque=\"\($d)\",modele=\"\($mo)\"} \(v)" end;
      l("si_smart_ok"; (if .smart_status.passed == null then null elif .smart_status.passed then 1 else 0 end)),
      l("si_smart_temperature_celsius"; .temperature.current),
      l("si_smart_usure_pourcent"; .nvme_smart_health_information_log.percentage_used),
      l("si_smart_erreurs_media"; .nvme_smart_health_information_log.media_errors),
      l("si_smart_avertissement_critique"; .nvme_smart_health_information_log.critical_warning),
      l("si_smart_reserve_pourcent"; .nvme_smart_health_information_log.available_spare),
      l("si_smart_secteurs_realloues"; ([.ata_smart_attributes.table[]? | select(.id == 5) | .raw.value] | first))
    ' <<<"$out" >>"$SMART.tmp" 2>/dev/null || true
  done < <(lsblk -dn -o NAME,TYPE,MODEL | awk '$2 == "disk" && $1 !~ /^(zram|loop)/ {n=$1; $1=""; $2=""; sub(/^ +/, ""); print n, $0}')
  mv -f "$SMART.tmp" "$SMART"
fi
[[ -s "$SMART" ]] && cat "$SMART" >>"$TMP"

# --- Timers et services SI (tolérant : si-veille, si-drift, si-eval, si-rerank… seulement s'ils existent) ---
while read -r t; do
  [[ -n "$t" ]] || continue
  s="${t%.timer}.service"
  declare -A P=()
  while IFS='=' read -r k v; do P[$k]="$v"; done < <(systemctl show --timestamp=unix "$s" -p Result -p ActiveState 2>/dev/null; \
                                                   systemctl show --timestamp=unix "$t" -p LastTriggerUSec -p NextElapseUSecRealtime 2>/dev/null)
  ok_=1; [[ "${P[Result]:-success}" == success && "${P[ActiveState]:-}" != failed ]] || ok_=0
  m "si_timer_resultat_ok{unite=\"$t\"}" "$ok_"
  l="${P[LastTriggerUSec]:-}"; l="${l#@}"; [[ "$l" =~ ^[0-9]+$ ]] && m "si_timer_dernier_lancement_secondes{unite=\"$t\"}" "$l"
  n="${P[NextElapseUSecRealtime]:-}"; n="${n#@}"; [[ "$n" =~ ^[0-9]+$ ]] && m "si_timer_prochain_secondes{unite=\"$t\"}" "$n"
  unset P
done < <(systemctl list-units --all --plain --no-legend 'si-*.timer' 2>/dev/null | awk '{print $1}')
for s in ollama.service docker.service si-team-api.service si-perf-auto.service prometheus-node-exporter.service \
         si-rerank.service litellm.service si-litellm.service searxng.service si-searxng.service si-mcpo.service \
         si-router.service si-web-passerelle.service si-alertes.service tailscaled.service ${SANTE_SERVICES_EN_PLUS:-}; do
  [[ "$s" == *.* ]] || s="$s.service"
  unite_presente="$(systemctl list-unit-files --no-legend "$s" 2>/dev/null | head -1 || true)"   # systemd ≥ 258 : code 1 si l'unité n'existe pas
  [[ -n "$unite_presente" ]] || continue
  systemctl is-active -q "$s" && v=1 || v=0
  m "si_service_actif{unite=\"$s\"}" "$v"
  # attendu = activé au démarrage (un service désactivé à dessein — coupure de l'IA — n'alerte pas)
  [[ "$(systemctl is-enabled "$s" 2>/dev/null || true)" == enabled ]] && m "si_service_attendu{unite=\"$s\"}" 1 || m "si_service_attendu{unite=\"$s\"}" 0
done

# --- Conteneurs (tous projets : si-ia, si-ia-team, si-ia-supervision, routeur, recherche…) ---------
if command -v docker >/dev/null && systemctl is-active -q docker; then
  while IFS='|' read -r nom etat sante projet id; do
    [[ -n "$nom" ]] || continue
    nom="${nom#/}"; lb="nom=\"$(esc "$nom")\",projet=\"$(esc "${projet:-aucun}")\""
    [[ "$etat" == running ]] && m "si_conteneur_actif{$lb}" 1 || m "si_conteneur_actif{$lb}" 0
    [[ -n "$sante" ]] && { [[ "$sante" == healthy ]] && m "si_conteneur_sain{$lb}" 1 || m "si_conteneur_sain{$lb}" 0; }
    [[ "$etat" == running ]] || continue
    cg="$(ls -d /sys/fs/cgroup/*/docker-"$id".scope /sys/fs/cgroup/*/*/docker-"$id".scope 2>/dev/null | head -1 || true)"   # ls : code 2 si un des motifs ne correspond à rien
    if [[ -n "$cg" ]]; then
      m "si_conteneur_memoire_octets{$lb}" "$(lire_int "$cg/memory.current")"
      u="$(awk '$1 == "usage_usec" {print $2}' "$cg/cpu.stat" 2>/dev/null)"
      [[ -n "$u" ]] && m "si_conteneur_cpu_secondes_total{$lb}" "$(awk -v u="$u" 'BEGIN{printf "%.2f", u/1e6}')"
    fi
  done < <(timeout 15 docker ps -aq 2>/dev/null | xargs -r timeout 15 docker inspect --format \
           '{{.Name}}|{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}|{{index .Config.Labels "com.docker.compose.project"}}|{{.Id}}' 2>/dev/null || true)
fi

# --- Tranches systemd : consommation et pression (PSI) ----------------------------------
for t in si-interactif si-fond system user; do
  cg="/sys/fs/cgroup/$t.slice"; [[ -d "$cg" ]] || continue
  m "si_tranche_memoire_octets{tranche=\"$t\"}" "$(lire_int "$cg/memory.current")"
  u="$(awk '$1 == "usage_usec" {print $2}' "$cg/cpu.stat" 2>/dev/null)"
  [[ -n "$u" ]] && m "si_tranche_cpu_secondes_total{tranche=\"$t\"}" "$(awk -v u="$u" 'BEGIN{printf "%.2f", u/1e6}')"
  for r in cpu memory io; do
    v="$(awk '$1 == "some" {sub("avg10=", "", $2); print $2}' "$cg/$r.pressure" 2>/dev/null)"
    [[ -n "$v" ]] && m "si_tranche_pression_pourcent{tranche=\"$t\",ressource=\"$r\"}" "$v"
  done
done

# --- zram ----------------------------------------------------------------------------
if [[ -e /sys/block/zram0/mm_stat ]]; then
  read -r orig compr _ < /sys/block/zram0/mm_stat || true
  m si_zram_donnees_octets "${orig:-0}"; m si_zram_compresse_octets "${compr:-0}"
fi

# --- Dernières mesures si-bench ---------------------------------------------------------
B="$SI_ROOT/99_ADMIN/bench/derniere.prom"
if [[ -r "$B" ]]; then grep -E '^si_bench' "$B" >>"$TMP" || true; fi

m si_metriques_horodatage_secondes "$(date +%s)"
# format texte Prometheus : les échantillons d'une même métrique doivent être contigus → tri (aucun commentaire)
LC_ALL=C sort -o "$TMP" "$TMP"
chmod 644 "$TMP"; mv -f "$TMP" "$SORTIE"; trap - EXIT
