#!/usr/bin/env bash
# si-sante : auto-entretien de la station IA (root).
#   si-sante verifier        (timer 5 min)  services SI plantés → redémarrage BORNÉ (SANTE_MAX_REDEMARRAGES / 24 h),
#                                           alertes locales : modèle basculé sur CPU, VRAM saturée, disque > seuil,
#                                           SMART dégradé, timer SI en échec, températures, mode protection
#   si-sante entretien       (timer quotidien) rétention des rapports/journaux, espace disque, images Docker
#                                           orphelines, liste des modèles Ollama non référencés (SANS les supprimer)
#   si-sante purger-modeles  (manuel, interactif) suppression des modèles non référencés APRÈS confirmation tapée
#   si-sante etat | pause [heures] | reprise
# Les fichiers « am-* » du dossier d'alertes appartiennent à si-alertes (récepteur Alertmanager) : jamais résolus ici.
# Notifications : journal (tag si-sante, remontable au SIEM), notify-send sur la session graphique du compte SI,
# courriel si SANTE_MAIL est renseigné et qu'une commande « mail » est configurée (relais SMTP interne).
# Jamais d'action sur le SI : uniquement la station. Aucun secret lu ni écrit.
# shellcheck disable=SC1091
source "$(dirname "$(readlink -f "$0")")/lib-ops.sh"
OPS_TAG=si-sante

MAX_REDEM="${SANTE_MAX_REDEMARRAGES:-3}"
RELANCE_H="${SANTE_RELANCE_H:-12}"
SEUIL_DISQUE="${SANTE_SEUIL_DISQUE:-85}"
SEUIL_VRAM="${SANTE_SEUIL_VRAM:-97}"
TEMP_GPU="${SANTE_TEMP_GPU:-100}"
TEMP_CPU="${SANTE_TEMP_CPU:-95}"
CPU_TOLERE="${SANTE_CPU_TOLERE:-${LLM_MODEL_ALT:-}}"      # modèles autorisés à déborder en RAM (MoE profond)
SERVICES="${SANTE_SERVICES:-ollama docker si-team-api si-perf-auto prometheus-node-exporter si-rerank litellm si-litellm searxng si-searxng si-alertes} ${SANTE_SERVICES_EN_PLUS:-}"
PROJETS="${SANTE_PROJETS:-si-ia si-ia-team si-ia-supervision} ${SANTE_PROJETS_EN_PLUS:-}"
# rétention : « chemin relatif à SI_ROOT:jours » (zones de connaissance et de mémoire INTERDITES)
RETENTION="${SANTE_RETENTION:-99_ADMIN/sante/rapports:90 99_ADMIN/bench/journaux:180 depot/.partiel:2}"
INTERDITS='^(10_BRUT|20_NORMALISE|30_DOCUMENTATION|40_CONFIGURATIONS|80_MEMOIRE_OPERATIONNELLE|95_RESTREINT|60_INDEX|models)(/|$)'

D="$ETAT_DIR/sante"; ALERTES="$D/alertes"; REDEM="$D/redemarrages"
PAUSE=/run/si-sante.pause
[[ $EUID -eq 0 ]] || die "root requis (sudo si-sante …)"
install -d -m 750 "$D" "$ALERTES" "$REDEM"
U="$(utilisateur_si)"
RAPPORTS="$SI_ROOT/99_ADMIN/sante/rapports"

notifier() {   # niveau titre texte
  local niv="$1" titre="$2" txt="$3" uid bus
  jlog "$titre : $txt" "$([[ $niv == critique ]] && echo crit || echo warning)"
  if [[ "$U" != root ]] && command -v notify-send >/dev/null; then
    uid="$(id -u "$U")"; bus="/run/user/$uid/bus"
    [[ -S "$bus" ]] && timeout 5 runuser -u "$U" -- env DBUS_SESSION_BUS_ADDRESS="unix:path=$bus" \
      notify-send -u "$([[ $niv == critique ]] && echo critical || echo normal)" -a "SI-IA" "$titre" "$txt" 2>/dev/null || true
  fi
  if [[ -n "${SANTE_MAIL:-}" ]] && command -v mail >/dev/null; then
    printf '%s\n\nStation %s, %s\n' "$txt" "$(hostname -s)" "$(date '+%F %T')" | timeout 20 mail -s "[SI-IA $(hostname -s)] $titre" "$SANTE_MAIL" 2>/dev/null || true
  fi
}

declare -A ACTIVES=()
alerte() { ACTIVES["$1"]="$2"; }   # clé message

# redémarrage borné : au plus MAX_REDEM par 24 h et par élément, sinon abandon + alerte
redemarrer() {   # clé commande…
  local cle="$1"; shift
  local f="$REDEM/$cle" now; now="$(date +%s)"
  touch "$f"; awk -v n="$now" '$1 > n - 86400' "$f" >"$f.tmp" && mv -f "$f.tmp" "$f"
  if (( $(wc -l <"$f") >= MAX_REDEM )); then
    alerte "abandon-$cle" "$cle : $MAX_REDEM redémarrages en 24 h, plus de tentative automatique (diagnostic manuel : journalctl / docker logs)"
    return 0
  fi
  echo "$now" >>"$f"
  if "$@" >/dev/null 2>&1; then jlog "$cle redémarré automatiquement ($(wc -l <"$f")/$MAX_REDEM sur 24 h)" warning
  else alerte "redemarrage-$cle" "$cle : redémarrage automatique en échec"; fi
}

verifier_services() {
  local s
  for s in $SERVICES; do
    [[ "$s" == *.* ]] || s="$s.service"
    [[ -n "$(systemctl list-unit-files --no-legend "$s" 2>/dev/null)" ]] || continue
    # seulement les services ACTIVÉS (un service désactivé à dessein — coupure de l'IA — n'est jamais relancé)
    [[ "$(systemctl is-enabled "$s" 2>/dev/null)" == enabled ]] || continue
    systemctl is-active -q "$s" && continue
    [[ "$(systemctl is-active "$s" 2>/dev/null)" == activating ]] && continue
    redemarrer "${s%.service}" bash -c "systemctl reset-failed '$s'; systemctl restart '$s'"
  done
  return 0
}

verifier_conteneurs() {
  command -v docker >/dev/null && systemctl is-active -q docker || return 0
  local p nom etat code sante
  for p in $PROJETS; do
    while IFS='|' read -r nom etat code sante; do
      [[ -n "$nom" ]] || continue; nom="${nom#/}"
      # arrêt volontaire (docker stop : code 0/137/143) respecté ; plantage ou « unhealthy » → redémarrage borné
      if [[ "$sante" == unhealthy ]] || [[ "$etat" =~ ^(exited|dead)$ && ! "$code" =~ ^(0|137|143)$ ]]; then
        redemarrer "conteneur-$nom" docker restart "$nom"
      fi
    done < <(timeout 20 docker ps -aq --filter "label=com.docker.compose.project=$p" 2>/dev/null | xargs -r timeout 20 docker inspect \
             --format '{{.Name}}|{{.State.Status}}|{{.State.ExitCode}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}' 2>/dev/null || true)
  done
  return 0
}

verifier_ollama() {
  ollama_ok || return 0
  local nom ratio base t
  while IFS=$'\t' read -r nom ratio; do
    [[ -n "$nom" ]] || continue
    base="${nom%:latest}"
    for t in $CPU_TOLERE; do [[ "$base" == "${t%:latest}" ]] && continue 2; done
    if awk -v r="$ratio" 'BEGIN{exit !(r < 0.98)}'; then
      alerte "modele-cpu-$base" "le modèle $nom n'est qu'à $(awk -v r="$ratio" 'BEGIN{printf "%d", r*100}') % en VRAM (débordement CPU : 5 à 10× plus lent) — réduire LLM_CTX / OLLAMA_NUM_PARALLEL ou libérer la VRAM"
    fi
  done < <(ollama_ps | jq -r '.models[] | "\(.name)\t\(if .size > 0 then .size_vram / .size else 1 end)"' 2>/dev/null || true)
  return 0
}

verifier_materiel() {
  local d u t pc cible tj tc
  d="$(gpu_dev)"
  if [[ -n "$d" ]]; then
    u="$(lire_int "$d/mem_info_vram_used")"; t="$(lire_int "$d/mem_info_vram_total")"
    if (( t > 0 && u * 100 / t >= SEUIL_VRAM )); then alerte vram "VRAM saturée : $(( u * 100 / t )) % ($(( u / 1048576 )) / $(( t / 1048576 )) Mio)"; fi
    tj="$(gpu_temp junction)"; (( tj >= TEMP_GPU )) && alerte temp-gpu "température de jonction GPU ${tj} °C (seuil ${TEMP_GPU} °C) : vérifier ventilation / poussière"
  fi
  tc="$(cpu_tctl)"; (( tc >= TEMP_CPU )) && alerte temp-cpu "température CPU (Tctl) ${tc} °C (seuil ${TEMP_CPU} °C)"
  [[ -r "$PERF_ETAT" ]] && grep -q '^mode=protection' "$PERF_ETAT" && alerte protection-thermique "si-perf-auto en mode protection thermique (profils équilibrés forcés)"
  # espace disque : système, base, modèles, Docker (un seul contrôle par système de fichiers)
  local vus=" "
  for cible in / "$SI_ROOT" "$SI_ROOT/models" /var/lib/docker /var/lib/si-ia-supervision; do
    [[ -e "$cible" ]] || continue
    read -r mnt pc < <(df --output=target,pcent "$cible" 2>/dev/null | tail -1 | tr -d '%')
    [[ -n "${mnt:-}" && "$vus" != *" $mnt "* ]] || continue; vus+="$mnt "
    (( pc > SEUIL_DISQUE )) && alerte "disque-$(echo "$mnt" | tr '/' '_')" "système de fichiers $mnt rempli à ${pc} % (seuil ${SEUIL_DISQUE} %)"
  done
  # SMART : cache écrit par si-metriques (sinon interrogation directe)
  local smart="$ETAT_DIR/metriques/smart.prom" nom disque v
  if [[ -s "$smart" ]]; then
    local ligne
    while read -r ligne; do
      # valeur = dernier champ (le modèle du disque, entre guillemets, peut contenir des espaces)
      nom="${ligne% *}"; v="${ligne##* }"
      disque="$(sed -n 's/.*disque="\([^"]*\)".*/\1/p' <<<"$nom")"
      case "${nom%%\{*}" in
        si_smart_ok) [[ "$v" == 0 ]] && alerte "smart-$disque" "SMART : $disque déclaré DÉFAILLANT (smartctl -a /dev/$disque)" ;;
        si_smart_avertissement_critique) [[ "$v" != 0 ]] && alerte "smart-crit-$disque" "SMART : avertissement critique $v sur $disque" ;;
        si_smart_usure_pourcent) (( ${v%.*} >= 90 )) && alerte "smart-usure-$disque" "SMART : usure $v % sur $disque (prévoir le remplacement)" ;;
        si_smart_erreurs_media) [[ "$v" != 0 ]] && alerte "smart-media-$disque" "SMART : $v erreur(s) média sur $disque" ;;
      esac
    done <"$smart"
  elif command -v smartctl >/dev/null; then
    for disque in $(lsblk -dn -o NAME,TYPE | awk '$2 == "disk" && $1 !~ /^(zram|loop)/ {print $1}'); do
      smartctl -H "/dev/$disque" >/dev/null 2>&1 || { (( $? & 8 )) && alerte "smart-$disque" "SMART : $disque dégradé (smartctl -H)"; }
    done
  fi
  return 0
}

verifier_timers() {   # services lancés par les timers SI (si-ingest, si-doc-etat, si-veille, si-drift, si-eval… s'ils existent)
  local t s r
  while read -r t; do
    [[ -n "$t" ]] || continue
    s="${t%.timer}.service"
    r="$(systemctl show "$s" -p Result --value 2>/dev/null || true)"
    if [[ -n "$r" && "$r" != success ]] || [[ "$(systemctl is-active "$s" 2>/dev/null)" == failed ]]; then
      alerte "timer-${t%.timer}" "$s en échec (résultat : ${r:-?}) — journalctl -u $s -n 50"
    fi
  done < <(systemctl list-units --all --plain --no-legend 'si-*.timer' 2>/dev/null | awk '{print $1}')
  return 0
}

publier_alertes() {
  local now cle f; now="$(date +%s)"
  for cle in "${!ACTIVES[@]}"; do
    f="$ALERTES/$(tr -c 'A-Za-z0-9_.-' '_' <<<"$cle")"
    if [[ ! -e "$f" ]]; then notifier critique "ALERTE $cle" "${ACTIVES[$cle]}"; echo "${ACTIVES[$cle]}" >"$f"
    elif (( now - $(stat -c %Y "$f") > RELANCE_H * 3600 )); then notifier critique "RAPPEL $cle" "${ACTIVES[$cle]}"; echo "${ACTIVES[$cle]}" >"$f"; fi
  done
  for f in "$ALERTES"/*; do
    [[ -e "$f" ]] || continue
    [[ "$(basename "$f")" == am-* ]] && continue   # alertes Prometheus/Alertmanager : gérées par si-alertes (ops/si-alertes.py)
    local present=0
    for cle in "${!ACTIVES[@]}"; do [[ "$(basename "$f")" == "$(tr -c 'A-Za-z0-9_.-' '_' <<<"$cle")" ]] && present=1; done
    (( present )) || { notifier normal "RÉSOLU $(basename "$f")" "$(cat "$f")"; rm -f "$f"; }
  done
  # métriques (tableau de bord Grafana)
  if [[ -d "$TEXTFILE_DIR" ]]; then
    {
      for f in "$ALERTES"/*; do [[ -e "$f" ]] && echo "si_alerte_active{cle=\"$(basename "$f")\"} 1"; done
      for f in "$REDEM"/*; do [[ -e "$f" ]] && echo "si_sante_redemarrages_24h{cle=\"$(basename "$f")\"} $(awk -v n="$now" '$1 > n - 86400' "$f" | wc -l)"; done
      echo "si_sante_dernier_controle_secondes $now"
    } | LC_ALL=C sort >"$TEXTFILE_DIR/.si_sante.tmp" && chmod 644 "$TEXTFILE_DIR/.si_sante.tmp" && mv -f "$TEXTFILE_DIR/.si_sante.tmp" "$TEXTFILE_DIR/si_sante.prom"
  fi
  return 0
}

verifier() {
  if [[ -e "$PAUSE" ]] && (( $(date +%s) < $(cat "$PAUSE" 2>/dev/null || echo 0) )); then
    jlog "en pause (maintenance) : aucun redémarrage automatique"
  else
    verifier_services; verifier_conteneurs
  fi
  verifier_ollama; verifier_materiel; verifier_timers
  publier_alertes
}

modeles_references() {
  local v
  for v in "${ASSISTANT_NAME:-si-assistant}" "${LLM_MODEL:-}" "${LLM_MODEL_ALT:-}" "${EMBED_MODEL:-}" \
           "${TEAM_MODEL_FAST:-}" "${TEAM_MODEL_DEEP:-}" ${SANTE_MODELES_GARDER:-}; do
    [[ -n "$v" ]] || continue; [[ "$v" == *:* ]] && echo "$v" || echo "$v:latest"
  done | LC_ALL=C sort -u
}
modeles_candidats() {   # nom<TAB>taille_Go des modèles présents mais référencés nulle part dans la configuration
  ollama_ok || return 0
  curl -fsS "$OLLAMA_API/api/tags" | jq -r '.models[] | "\(.name)\t\(.size/1e9*10|floor/10)"' | LC_ALL=C sort -t $'\t' -k1,1 |
    LC_ALL=C join -t $'\t' -v1 - <(modeles_references) || true
}

entretien() {
  install -d -m 2775 -g si-ia "$RAPPORTS" 2>/dev/null || install -d -m 755 "$RAPPORTS"
  local r; r="$RAPPORTS/entretien-$(date +%Y%m%d).md"
  {
    printf -- '---\ntitre: Entretien automatique de la station IA %s\ndate: %s\ntype: rapport-exploitation\ndiffusion: local\n---\n' "$(hostname -s)" "$(date +%F)"
    echo "# Entretien du $(date '+%F %T')"
    echo; echo "## Rétention"
    local e chemin jours n
    for e in $RETENTION; do
      chemin="${e%:*}"; jours="${e##*:}"
      if [[ "$chemin" =~ $INTERDITS || "$chemin" == *..* || ! "$jours" =~ ^[0-9]+$ ]]; then echo "- REFUS : $e (zone protégée ou format invalide)"; continue; fi
      [[ -d "$SI_ROOT/$chemin" ]] || { echo "- $chemin : absent"; continue; }
      n="$(find "$SI_ROOT/$chemin" -xdev -type f -mtime +"$jours" -print -delete 2>/dev/null | wc -l)"
      echo "- $chemin : $n fichier(s) de plus de $jours j supprimé(s)"
    done
    echo; echo "## Espace disque"
    echo '```'; df -h --output=target,size,used,avail,pcent / "$SI_ROOT" "$SI_ROOT/models" /var/lib/docker 2>/dev/null | awk '!vu[$1]++'; echo '```'
    echo "- Modèles Ollama : $(du -sh "$SI_ROOT/models" 2>/dev/null | cut -f1)"
    echo "- Journal systemd : $(journalctl --disk-usage 2>/dev/null | grep -o '[0-9.]*[KMGT]' | head -1)"
    if command -v docker >/dev/null && systemctl is-active -q docker; then
      echo; echo "## Docker"
      echo "- images orphelines supprimées : $(docker image prune -f 2>/dev/null | sed -n 's/^Total reclaimed space: //p')"
      echo "- cache de construction (> 30 j) : $(docker builder prune -f --filter until=720h 2>/dev/null | sed -n 's/^Total:\s*//p')"
      echo '```'; docker system df 2>/dev/null; echo '```'
    fi
    apt-get -qq autoclean 2>/dev/null || true
    echo; echo "## Modèles Ollama non référencés (NON supprimés : « sudo si-sante purger-modeles » après revue)"
    local c; c="$(modeles_candidats)"
    if [[ -n "$c" ]]; then sed 's/\t/ : /; s/$/ Go/; s/^/- /' <<<"$c"; else echo "- aucun"; fi
    echo; echo "## Alertes actives"
    local f; n=0
    for f in "$ALERTES"/*; do [[ -e "$f" ]] && { echo "- $(basename "$f") : $(cat "$f")"; n=$((n+1)); }; done
    (( n )) || echo "- aucune"
  } >"$r"
  chgrp si-ia "$r" 2>/dev/null || true; chmod 640 "$r"
  jlog "entretien terminé : $r"
  echo "Rapport : $r"
}

purger_modeles() {
  [[ -t 0 ]] || die "confirmation interactive requise : lancer « sudo si-sante purger-modeles » dans un terminal"
  local c; c="$(modeles_candidats)"
  [[ -n "$c" ]] || { ok "Aucun modèle non référencé"; return 0; }
  echo "Modèles présents mais absents de /etc/si-ia/si-ia.env (ASSISTANT_NAME, LLM_MODEL, LLM_MODEL_ALT, EMBED_MODEL,"
  echo "TEAM_MODEL_*, SANTE_MODELES_GARDER) :"; sed 's/\t/ : /; s/$/ Go/; s/^/  - /' <<<"$c"
  echo "Un modèle utilisé ailleurs (routeur, rerank, essais) doit être ajouté à SANTE_MODELES_GARDER avant de continuer."
  local rep; read -r -p "Taper SUPPRIMER pour supprimer ces $(wc -l <<<"$c") modèle(s) : " rep
  [[ "$rep" == SUPPRIMER ]] || { info "Abandon : rien supprimé"; return 0; }
  install -d -m 2775 "$SI_ROOT/99_ADMIN/sante" 2>/dev/null || true
  local nom
  while IFS=$'\t' read -r nom _; do
    if ollama rm "$nom" >/dev/null 2>&1; then ok "supprimé : $nom"; echo "$(date -Iseconds) $(logname 2>/dev/null || echo "${SUDO_USER:-root}") suppression $nom" >>"$SI_ROOT/99_ADMIN/sante/purges-modeles.log"; jlog "modèle $nom supprimé après confirmation"
    else warn "échec : $nom"; fi
  done <<<"$c"
}

etat() {
  echo "== Alertes actives"; local f n=0
  for f in "$ALERTES"/*; do [[ -e "$f" ]] && { echo "  $(basename "$f") : $(cat "$f")"; n=$((n+1)); }; done
  (( n )) || echo "  aucune"
  echo "== Redémarrages automatiques (24 h)"
  for f in "$REDEM"/*; do [[ -e "$f" ]] && echo "  $(basename "$f") : $(awk -v x="$(date +%s)" '$1 > x - 86400' "$f" | wc -l)/$MAX_REDEM"; done
  [[ -e "$PAUSE" ]] && echo "== PAUSE jusqu'à $(date -d "@$(cat "$PAUSE")" '+%F %T')"
  echo "== Timers"; systemctl list-timers --all --no-pager 'si-*' 2>/dev/null | sed 's/^/  /'
  echo "== Dernier rapport d'entretien : $(ls -1t "$RAPPORTS"/entretien-*.md 2>/dev/null | head -1)"
}

case "${1:-etat}" in
  verifier) verifier ;;
  entretien) entretien ;;
  purger-modeles) purger_modeles ;;
  etat) etat ;;
  pause) echo $(( $(date +%s) + ${2:-4} * 3600 )) >"$PAUSE"; ok "Redémarrages automatiques suspendus ${2:-4} h (jusqu'au prochain démarrage au plus)" ;;
  reprise) rm -f "$PAUSE"; ok "Redémarrages automatiques réactivés" ;;
  *) echo "usage : si-sante verifier|entretien|purger-modeles|etat|pause [heures]|reprise" >&2; exit 2 ;;
esac
