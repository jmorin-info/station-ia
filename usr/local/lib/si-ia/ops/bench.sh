#!/usr/bin/env bash
export LC_NUMERIC=C   # nombres avec point décimal (jq, awk) même sur un système en français
# si-bench : mesures de performance de la station, historisées dans $SI_ROOT/99_ADMIN/bench/bench.csv
#   - par modèle : temps de chargement, tokens/s en génération, tokens/s en lecture (invite ≈ 1 500 jetons),
#     part du modèle en VRAM (100 % attendu pour le modèle rapide) ;
#   - embeddings : fragments/s ; recherche hybride (embedding + Qdrant) : ms ; serveur MCP si-local : latences.
# Usage : si-bench [--rapide] [--etiquette TEXTE] [--modele M]... [--sans-mcp] [--sans-recherche] [--planifie]
#   --rapide   : modèle rapide seulement, 1 passe (≈ 1 min)        --planifie : timer hebdomadaire (n'interrompt
#   pas un travail en cours : sortie sans mesure si Ollama est occupé)
# Lecture seule vis-à-vis du SI ; n'écrit que dans 99_ADMIN/bench. Lancé en root, se relance sous le compte SI.
# shellcheck disable=SC1091
source "$(dirname "$(readlink -f "$0")")/lib-ops.sh"
OPS_TAG=si-bench

if [[ $EUID -eq 0 ]]; then
  u="$(utilisateur_si)"; [[ "$u" != root ]] && exec runuser -u "$u" -- "$(readlink -f "$0")" "$@"
fi

RAPIDE=0; ETIQ=manuel; PLANIFIE=0; SANS_MCP=0; SANS_RECH=0; MODELES=()
while (( $# )); do
  case "$1" in
    --rapide) RAPIDE=1 ;;
    --etiquette) ETIQ="${2:?}"; shift ;;
    --modele) MODELES+=("${2:?}"); shift ;;
    --sans-mcp) SANS_MCP=1 ;;
    --sans-recherche) SANS_RECH=1 ;;
    --planifie) PLANIFIE=1 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) die "option inconnue : $1" ;;
  esac
  shift
done
ETIQ="$(tr -c 'A-Za-z0-9_.-' '_' <<<"$ETIQ" | sed 's/_$//')"

DIR="$SI_ROOT/99_ADMIN/bench"; CSV="$DIR/bench.csv"
install -d -m 2775 "$DIR" 2>/dev/null || mkdir -p "$DIR"
[[ -s "$CSV" ]] || echo "horodatage,hote,etiquette,categorie,objet,mesure,valeur,unite,ollama,noyau,details" >"$CSV"
ollama_ok || { if (( PLANIFIE )); then jlog "Ollama indisponible : mesure reportée" warning; exit 0; fi; die "Ollama ne répond pas"; }

if (( PLANIFIE )); then
  # ne pas fausser la mesure ni gêner un utilisateur : Ollama doit être au repos
  if [[ -r "$PERF_ETAT" ]] && grep -q '^mode=performance' "$PERF_ETAT"; then
    jlog "Ollama occupé (mode performance) : mesure hebdomadaire sautée"; echo "Ollama occupé : mesure sautée"; exit 0
  fi
fi

H="$(date -Iseconds)"; HOTE="$(hostname -s)"; NOYAU="$(uname -r)"
OV="$(curl -fsS "$OLLAMA_API/api/version" | jq -r .version)"
CTX="${LLM_CTX:-32768}"
LIGNES=()
csv() {  # categorie objet mesure valeur unite [details]
  local det="${6:-}"; det="${det//,/;}"
  echo "$H,$HOTE,$ETIQ,$1,$2,$3,$4,$5,$OV,$NOYAU,$det" >>"$CSV"
  LIGNES+=("$1|$2|$3|$4|$5")
}
mediane() { tr ' ' '\n' | grep -E '^[0-9.]+$' | sort -n | awk '{a[NR]=$1} END{if(NR==0){print 0} else if(NR%2){print a[(NR+1)/2]} else {printf "%.1f", (a[NR/2]+a[NR/2+1])/2}}'; }
gen() {   # modèle json_options prompt -> réponse JSON
  jq -n --arg m "$1" --arg p "$3" --argjson o "$2" '{model:$m, prompt:$p, stream:false, think:false, options:$o}' |
    curl -fsS --max-time 900 "$OLLAMA_API/api/generate" -d @-
}

(( ${#MODELES[@]} )) || { MODELES=("${ASSISTANT_NAME:-si-assistant}"); (( RAPIDE )) || [[ -z "${LLM_MODEL_ALT:-}" ]] || MODELES+=("$LLM_MODEL_ALT"); }
TAGS="$(curl -fsS "$OLLAMA_API/api/tags" | jq -r '.models[].name')"
PASSES=3; (( RAPIDE )) && PASSES=1
PARA="Le contrôleur de domaine réplique l'annuaire, les GPO de durcissement s'appliquent aux postes, le pare-feu segmente les VLAN, la sauvegarde Veeam copie les machines virtuelles chaque nuit et l'EDR remonte les alertes au SIEM. "
LONG=""; for _ in $(seq 1 40); do LONG+="$PARA"; done

echo "== si-bench $ETIQ ($H) : Ollama $OV, noyau $NOYAU, contexte $CTX"
for m in "${MODELES[@]}"; do
  grep -qxF "$m" <<<"$TAGS" || grep -qxF "$m:latest" <<<"$TAGS" || { warn "$m absent d'Ollama : ignoré"; continue; }
  opts="$(jq -cn --argjson c "$CTX" '{num_ctx:$c, temperature:0, seed:42, num_predict:1}')"
  r="$(gen "$m" "$opts" "OK")" || { warn "$m : échec du chargement"; continue; }
  csv modele "$m" chargement_s "$(jq -r '(.load_duration/1e9*10|floor)/10' <<<"$r")" s
  g=""; l=""
  for i in $(seq 1 "$PASSES"); do
    opts="$(jq -cn --argjson c "$CTX" '{num_ctx:$c, temperature:0, seed:42, num_predict:256}')"
    r="$(gen "$m" "$opts" "Essai $i. Explique en 200 mots le rôle du DHCP snooping et de l'ARP inspection sur un commutateur Aruba.")" || continue
    g+=" $(jq -r 'if .eval_duration>0 then (.eval_count/(.eval_duration/1e9)*10|floor)/10 else 0 end' <<<"$r")"
    # invite longue, préfixe unique : pas de réutilisation du cache de contexte entre deux passes
    opts="$(jq -cn --argjson c "$CTX" '{num_ctx:$c, temperature:0, seed:42, num_predict:16}')"
    r="$(gen "$m" "$opts" "Passe $i $(date +%s%N). $LONG Résume ce texte en une phrase.")" || continue
    l+=" $(jq -r 'if .prompt_eval_duration>0 then (.prompt_eval_count/(.prompt_eval_duration/1e9)*10|floor)/10 else 0 end' <<<"$r")"
  done
  csv modele "$m" generation_tps "$(mediane <<<"$g")" tokens/s "passes:${g# }"
  csv modele "$m" lecture_tps "$(mediane <<<"$l")" tokens/s "passes:${l# }"
  ratio="$(ollama_ps | jq -r --arg m "$m" '[.models[] | select(.name==$m or .name==($m+":latest"))][0] | if . == null then "" else ((.size_vram/.size*1000|floor)/10) end')"
  [[ -n "$ratio" ]] && csv modele "$m" part_vram "$ratio" % "$(ollama_ps | jq -r --arg m "$m" '[.models[] | select(.name==$m or .name==($m+":latest"))][0] | "\(.size/1e9*10|floor/10) Go"')"
done

# Embeddings : 32 fragments de ≈ 500 caractères
E="${EMBED_MODEL:-bge-m3}"
corps="$(jq -cn --arg m "$E" --arg t "${PARA}${PARA}" '{model:$m, input:[range(32) | "\(.) \($t)"]}')"
curl -fsS "$OLLAMA_API/api/embed" -d "{\"model\":\"$E\",\"input\":[\"préchauffage\"]}" >/dev/null 2>&1 || true
t="$(curl -fsS -o /dev/null -w '%{time_total}' "$OLLAMA_API/api/embed" -d "$corps" 2>/dev/null || echo 0)"
awk -v t="$t" 'BEGIN{exit !(t>0)}' && csv embeddings "$E" fragments_par_s "$(awk -v t="$t" 'BEGIN{printf "%.1f", 32/t}')" fragments/s "32 x 500 car."

# Recherche + MCP (Python du venv, lecture seule)
if (( ! SANS_RECH || ! SANS_MCP )) && [[ -x "$SI_APP/venv/bin/python" ]]; then
  args=(--kb "$SI_APP/kb"); (( SANS_MCP )) && args+=(--sans-mcp); (( SANS_RECH )) && args+=(--sans-recherche)
  (( RAPIDE )) && args+=(--questions 3)
  j="$("$SI_APP/venv/bin/python" "$OPS_DIR/bench_mcp.py" "${args[@]}" 2>/dev/null | tail -1)" || j='{}'
  while IFS=$'\t' read -r k v; do
    [[ -n "$k" ]] || continue
    case "$k" in
      *_erreur) warn "$k : $v"; csv erreur "${k%_erreur}" erreur 1 - "$v" ;;
      recherche_*) csv recherche hybride "$k" "$v" "$([[ $k == *_ms_* ]] && echo ms || echo nb)" ;;
      mcp_nb_outils) csv mcp si-local nb_outils "$v" nb ;;
      mcp_*) csv mcp si-local "$k" "$v" ms ;;
    esac
  done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' <<<"$j" 2>/dev/null || true)
fi

# Rappel du modèle rapide en VRAM (le modèle profond a pu l'en chasser)
gen "${ASSISTANT_NAME:-si-assistant}" '{"num_predict":1}' "OK" >/dev/null 2>&1 || true

# Exposition des dernières valeurs (si-metriques les copie pour Prometheus)
{
  echo "# HELP si_bench Dernière mesure si-bench (categorie, objet, mesure, unite)"
  echo "# TYPE si_bench gauge"
  for x in "${LIGNES[@]}"; do
    IFS='|' read -r c o me v un <<<"$x"
    [[ "$v" =~ ^[0-9]+(\.[0-9]+)?$ ]] && echo "si_bench{categorie=\"$c\",objet=\"$o\",mesure=\"$me\",unite=\"$un\"} $v"
  done
  echo "si_bench_horodatage_secondes $(date +%s)"
} >"$DIR/derniere.prom.tmp" && mv -f "$DIR/derniere.prom.tmp" "$DIR/derniere.prom"

# Résumé avec comparaison à la mesure précédente de même nature
echo "  catégorie   objet                      mesure                    valeur   (précédente)"
for x in "${LIGNES[@]}"; do
  IFS='|' read -r c o me v un <<<"$x"
  p="$(awk -F, -v h="$H" -v o="$o" -v me="$me" '$1!=h && $5==o && $6==me {v=$7} END{print v}' "$CSV")"
  printf '  %-11s %-26s %-25s %8s %-9s (%s)\n' "$c" "$o" "$me" "$v" "$un" "${p:--}"
done
jlog "mesure $ETIQ terminée : ${#LIGNES[@]} valeurs dans $CSV"
ok "Historique : $CSV"
