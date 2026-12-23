#!/usr/bin/env bash
# si-gitea — administration du Gitea de la station (root seulement ; installé par l'étape 84 en /usr/local/sbin/si-gitea).
#   si-gitea etat                              conteneur, santé, pull requests ouvertes, écarts dossier ↔ main
#   si-gitea importer <dépôt> [--appliquer]    dossier de la station → main (geste HUMAIN, commit au nom de GITEA_ADMIN)
#   si-gitea deployer <dépôt> [--appliquer] [--supprimer]
#                                              main (après fusion) → dossier de la station ; fichiers remplacés gardés
#                                              dans 99_ADMIN/gitea/deploiements/<horodatage>/ ; --supprimer propage les
#                                              suppressions. Sans --appliquer : SIMULATION (liste des changements).
#   si-gitea miroir                            40_CONFIGURATIONS/EXPURGE → si-kb/configurations (compte GITEA_COLLECTE)
#   si-gitea sauvegarde                        gitea dump → GITEA_SAUVEGARDES (rétention 30 j)
#   si-gitea selftest                          contrôles de sécurité (port local, inscription fermée, main protégée,
#                                              le bot ne pousse pas sur main et ne fusionne pas)
# Dépôts : package (si-ia/package), documentation, configurations, outils (si-kb/*). Les jetons ne passent jamais sur
# la ligne de commande (en-têtes dans des fichiers 600 ou variables d'environnement GIT_CONFIG_*).
set -Eeuo pipefail
export LC_ALL=C.UTF-8 GIT_TERMINAL_PROMPT=0
# shellcheck disable=SC1091
source /etc/si-ia/si-ia.env
CONF=/etc/si-ia/gitea
# shellcheck disable=SC1091
[[ -r "$CONF/si-gitea.conf" ]] && source "$CONF/si-gitea.conf"   # SI_USER, SI_PKG (écrit par l'étape 84)
GITEA_PORT="${GITEA_PORT:-3001}"; GITEA_ADMIN="${GITEA_ADMIN:-admin}"; GITEA_BOT="${GITEA_BOT:-si-ia-bot}"
GITEA_COLLECTE="${GITEA_COLLECTE:-si-collecte}"; GITEA_SAUVEGARDES="${GITEA_SAUVEGARDES:-/srv/si-app/gitea-sauvegardes}"
SI_APP="${SI_APP:-/opt/si-ia}"; SI_ROOT="${SI_ROOT:-/srv/si-kb}"
URL="http://127.0.0.1:$GITEA_PORT"
ok()   { printf '  [OK]  %s\n' "$*"; }
info() { printf '  [..]  %s\n' "$*"; }
warn() { printf '  [!!]  %s\n' "$*"; }
die()  { printf '  [KO]  %s\n' "$*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "si-gitea s'utilise avec sudo (jetons d'administration root 600)"
TMPD="$(mktemp -d /tmp/si-gitea.XXXXXX)"; chmod 700 "$TMPD"; trap 'rm -rf "$TMPD"' EXIT
GT_CODE=000

dc() { (cd "$SI_APP/compose" && docker compose -f docker-compose.gitea.yml "$@"); }

# --- jetons -----------------------------------------------------------------------------------------------------
entete() {  # entete <compte> <fichier-jeton> → fichier d'en-tête curl + en-tête git (Basic) pour ce compte
  local u="$1" f="$2"
  [[ -s "$f" ]] || die "Jeton absent : $f (relancer sudo ./install.sh 84)"
  printf 'Authorization: token %s\n' "$(<"$f")" >"$TMPD/h-$u"
  printf 'Authorization: Basic %s' "$(printf '%s:%s' "$u" "$(<"$f")" | base64 -w0)" >"$TMPD/b-$u"
}
git_en() {  # git_en <compte> <args git…> : git authentifié (en-tête par variables d'environnement, jamais en argument)
  local u="$1"; shift
  GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.extraHeader GIT_CONFIG_VALUE_0="$(<"$TMPD/b-$u")" \
    git -c safe.directory='*' -c core.hooksPath=/dev/null "$@"
}
api() {  # api <compte> <méthode> <chemin> [json] → corps dans $TMPD/rep, code dans GT_CODE
  local u="$1" m="$2" p="$3" d="${4:-}"
  local a=(-sS -o "$TMPD/rep" -w '%{http_code}' -X "$m" -H @"$TMPD/h-$u" -H 'Content-Type: application/json')
  [[ -n "$d" ]] && a+=(--data "$d")
  GT_CODE="$(curl "${a[@]}" "$URL/api/v1$p" 2>/dev/null)" || GT_CODE=000
}
entete "$GITEA_ADMIN" "$CONF/admin.jeton"

# --- correspondance dépôt ↔ dossier -------------------------------------------------------------------------------
depot_de() { case "$1" in package) echo si-ia/package;; documentation|configurations|outils) echo "si-kb/$1";;
             si-ia/package|si-kb/documentation|si-kb/configurations|si-kb/outils) echo "$1";;
             *) die "Dépôt inconnu : $1 (package | documentation | configurations | outils)";; esac; }
dossier_de() { case "$1" in
  si-ia/package) echo "${SI_PKG:?SI_PKG inconnu (relancer l étape 84)}";;
  si-kb/documentation) echo "$SI_ROOT/30_DOCUMENTATION";;
  si-kb/configurations) echo "$SI_ROOT/40_CONFIGURATIONS/EXPURGE";;
  si-kb/outils) echo "$SI_ROOT/70_OUTILS";; esac; }
exclusions() {  # fichier d'exclusions rsync propre au dépôt
  { printf '%s\n' '.git/' '__pycache__/' '*.pyc' '.venv/' 'venv/'
    case "$1" in
      si-ia/package) printf '%s\n' 'paquets/*.deb' 'paquets/*.rpm' 'paquets/*.tar.gz' 'paquets/*.zip' 'config.env.orig';;
      si-kb/documentation) printf '%s\n' '_propositions/';;
    esac; } >"$TMPD/excl"
}

cloner() {  # cloner <compte> <dépôt> <dossier> : clone de main (dépôt vide → branche main à naître)
  local u="$1" d="$2" w="$3"
  git_en "$u" clone -q "$URL/$d.git" "$w" 2>"$TMPD/err" || die "Clonage de $d impossible : $(tail -1 "$TMPD/err")"
  git -C "$w" rev-parse -q --verify HEAD >/dev/null || git -C "$w" symbolic-ref HEAD refs/heads/main   # dépôt vide
}

scanner_secrets() {  # scanner_secrets <dossier> : 0 si rien trouvé (gitleaks si présent)
  command -v gitleaks >/dev/null || { info "gitleaks absent : contrôle de secrets limité à l'expurgation déjà faite"; return 0; }
  if gitleaks dir --help >/dev/null 2>&1; then gitleaks dir "$1" --no-banner --redact -l error >"$TMPD/gl" 2>&1
  else gitleaks detect --no-git --source "$1" --no-banner --redact -l error >"$TMPD/gl" 2>&1; fi
}

importer() {  # dossier → main, commit au nom de l'administrateur (geste humain, poussée autorisée sur main)
  local d="$1" appliquer="$2" src w; src="$(dossier_de "$d")"; w="$TMPD/w"
  [[ -d "$src" ]] || die "Dossier source absent : $src"
  cloner "$GITEA_ADMIN" "$d" "$w"; exclusions "$d"
  rsync -a --delete --exclude-from="$TMPD/excl" "$src/" "$w/"
  [[ -n "$(ls -A "$w" | grep -vx .git || true)" ]] || printf '# %s\n\nDépôt de la station IA (si-gitea).\n' "$d" >"$w/README.md"
  git -C "$w" add -A
  if git -C "$w" diff --cached --quiet && git -C "$w" rev-parse -q --verify HEAD >/dev/null; then ok "$d : main déjà identique à $src"; return 0; fi
  git -C "$w" diff --cached --stat | tail -15 | sed 's/^/        /'
  if ! scanner_secrets "$w"; then
    warn "$d : gitleaks signale un secret probable (valeurs masquées) — import REFUSÉ, corriger la source :"
    sed 's/^/        /' "$TMPD/gl" | head -30; return 1
  fi
  if [[ "$appliquer" != yes ]]; then info "SIMULATION : relancer avec --appliquer pour pousser sur main de $d"; return 0; fi
  git -C "$w" -c user.name="$GITEA_ADMIN" -c user.email="${GITEA_ADMIN_MAIL:-$GITEA_ADMIN@noreply.localhost}" \
    -c commit.gpgsign=false commit -q -m "Import depuis $src (si-gitea importer, $(date +%F))"
  git_en "$GITEA_ADMIN" -C "$w" push -q origin HEAD:refs/heads/main 2>"$TMPD/err" || die "Poussée refusée : $(tail -2 "$TMPD/err")"
  ok "$d : $src importé sur main"
}

deployer() {  # main → dossier (après fusion d'une pull request)
  local d="$1" appliquer="$2" supprimer="$3" dst w horo opts; dst="$(dossier_de "$d")"; w="$TMPD/w"
  [[ "$d" == si-kb/configurations ]] && die "si-kb/configurations est un miroir (station → Gitea) : pas de déploiement"
  cloner "$GITEA_ADMIN" "$d" "$w"; exclusions "$d"
  horo="$(date +%Y%m%d-%H%M%S)"
  opts=(-a --checksum --itemize-changes --exclude-from="$TMPD/excl" --chmod=Dg+s,ug+rw --chown="${SI_USER:-root}:si-ia")
  [[ "$supprimer" == yes ]] && opts+=(--delete)
  install -d -m 2770 -g si-ia "$SI_ROOT/99_ADMIN/gitea/deploiements"
  if [[ "$appliquer" != yes ]]; then
    rsync -n "${opts[@]}" "$w/" "$dst/" | grep -v '/$' | sed 's/^/        /' | head -60
    info "SIMULATION$([[ $supprimer == yes ]] && echo ', avec suppressions') : relancer avec --appliquer"; return 0
  fi
  install -d -o "${SI_USER:-root}" -g si-ia "$dst"
  rsync "${opts[@]}" --backup --backup-dir="$SI_ROOT/99_ADMIN/gitea/deploiements/$horo" "$w/" "$dst/" | grep -v '/$' | sed 's/^/        /' | head -60
  echo "$(date -Is) $d $(git -C "$w" rev-parse --short HEAD) → $dst (sauvegarde : 99_ADMIN/gitea/deploiements/$horo)" \
    >>"$SI_ROOT/99_ADMIN/gitea/deploiements.log"
  ok "$d : main ($(git -C "$w" rev-parse --short HEAD)) déployée dans $dst ; fichiers remplacés : 99_ADMIN/gitea/deploiements/$horo"
  [[ "$d" == si-kb/* ]] && info "Réindexation à la prochaine si-ingest (ou sudo -u ${SI_USER:-?} si-ingest)"
  return 0
}

miroir() {  # EXPURGE → si-kb/configurations (compte si-collecte, exception de poussée directe : ce sont des constats)
  local src top w; src="$SI_ROOT/40_CONFIGURATIONS/EXPURGE"; w="$TMPD/w"
  [[ -d "$src" ]] || { info "Pas de $src : miroir sans objet"; return 0; }
  entete "$GITEA_COLLECTE" "$CONF/collecte.jeton"
  top="$(git -c safe.directory='*' -C "$src" rev-parse --show-toplevel 2>/dev/null || true)"
  if [[ -n "$top" && "$(realpath "$top")" == "$(realpath "$src")" ]] && git -c safe.directory='*' -C "$src" rev-parse -q --verify HEAD >/dev/null; then
    # dépôt git existant (Oxidized / si-drift) : poussée de son historique, en LECTURE seule côté station
    if git_en "$GITEA_COLLECTE" -C "$src" push -q "$URL/si-kb/configurations.git" HEAD:refs/heads/main 2>"$TMPD/err"; then
      ok "Miroir configurations : $(git -c safe.directory='*' -C "$src" rev-parse --short HEAD) poussé (historique git conservé)"
    else
      warn "Miroir configurations refusé : $(tail -2 "$TMPD/err" | tr '\n' ' ')"
      warn "Historique divergent ? (main initialisée par instantané avant que EXPURGE soit un dépôt git) : voir docs/gitea.md §7"
      return 1
    fi
  else
    # pas de dépôt git (mode empreintes de si-drift) : instantané, sans toucher au dossier
    cloner "$GITEA_COLLECTE" si-kb/configurations "$w"
    rsync -a --delete --exclude=.git/ "$src/" "$w/"
    git -C "$w" add -A
    if git -C "$w" diff --cached --quiet && git -C "$w" rev-parse -q --verify HEAD >/dev/null; then ok "Miroir configurations : à jour"; return 0; fi
    if ! scanner_secrets "$w"; then warn "gitleaks : secret probable dans EXPURGE — miroir REFUSÉ"; head -20 "$TMPD/gl"; return 1; fi
    git -C "$w" -c user.name="$GITEA_COLLECTE" -c user.email="$GITEA_COLLECTE@noreply.localhost" -c commit.gpgsign=false \
      commit -q --allow-empty -m "Instantané des configurations expurgées $(date +%F)"
    git_en "$GITEA_COLLECTE" -C "$w" push -q origin HEAD:refs/heads/main 2>"$TMPD/err" \
      || { warn "Poussée refusée : $(tail -2 "$TMPD/err")"; return 1; }
    ok "Miroir configurations : instantané poussé"
  fi
}

sauvegarde() {
  local f; f="gitea-$(date +%Y%m%d-%H%M%S).zip"
  install -d -m 700 -o "${GITEA_UID:-30010}" -g "${GITEA_UID:-30010}" "$GITEA_SAUVEGARDES" "$GITEA_SAUVEGARDES/tmp"
  dc exec -T gitea gitea dump --type zip --file "/sauvegardes/$f" --tempdir /sauvegardes/tmp >/dev/null 2>"$TMPD/err" \
    || die "gitea dump en échec : $(tail -3 "$TMPD/err")"
  find "$GITEA_SAUVEGARDES" -maxdepth 1 -name 'gitea-*.zip' -mtime +30 -delete
  ok "Sauvegarde : $GITEA_SAUVEGARDES/$f ($(du -h "$GITEA_SAUVEGARDES/$f" | cut -f1)) ; rétention 30 j"
}

etat() {
  dc ps --format '{{.Name}} {{.Status}}' 2>/dev/null | sed 's/^/        /' || warn "conteneur absent"
  [[ "$(curl -s -o /dev/null -w '%{http_code}' "$URL/api/healthz")" == 200 ]] && ok "Gitea sain ($URL)" || warn "Gitea ne répond pas ($URL)"
  local d n
  for d in si-ia/package si-kb/documentation si-kb/configurations si-kb/outils; do
    api "$GITEA_ADMIN" GET "/repos/$d/pulls?state=open&limit=50"
    n="$( [[ $GT_CODE == 200 ]] && jq length "$TMPD/rep" || echo '?')"
    printf '        %-22s pull requests ouvertes : %s\n' "$d" "$n"
  done
  for d in si-kb/documentation si-kb/outils; do
    rm -rf "$TMPD/w"; cloner "$GITEA_ADMIN" "$d" "$TMPD/w"; exclusions "$d"
    n="$(rsync -rcn --delete --itemize-changes --exclude-from="$TMPD/excl" "$TMPD/w/" "$(dossier_de "$d")/" 2>/dev/null | grep -vc '/$' || true)"
    printf '        %-22s écarts main ↔ %s : %s fichier(s)%s\n' "$d" "$(dossier_de "$d")" "$n" \
      "$( (( n > 0 )) && echo ' (si-gitea deployer = main → dossier ; si-gitea importer = dossier → main)')"
  done
  ls -1t "$GITEA_SAUVEGARDES"/gitea-*.zip 2>/dev/null | head -1 | sed 's/^/        dernière sauvegarde : /' || true
}

selftest() {
  local res=0 n w
  t() { if eval "$2"; then ok "$1"; else warn "ÉCHEC : $1"; res=1; fi; }
  t "API Gitea saine ($URL/api/healthz)" '[[ "$(curl -s -o /dev/null -w "%{http_code}" "$URL/api/healthz")" == 200 ]]'
  t "écoute 127.0.0.1 seulement (port $GITEA_PORT)" \
    '[[ -n "$(ss -ltnH "sport = :$GITEA_PORT")" ]] && ! ss -ltnH "sport = :$GITEA_PORT" | awk "{print \$4}" | grep -qv "^127\.0\.0\.1:"'
  t "aucun port SSH Git publié" '! dc ps --format "{{.Ports}}" | grep -q -- "->22/"'
  t "inscription fermée (app.ini)" 'grep -Eq "^DISABLE_REGISTRATION *= *true" "${GITEA_DATA:-/srv/si-app/gitea}/config/app.ini"'
  t "accès anonyme refusé" '[[ "$(curl -s -o /dev/null -w "%{http_code}" "$URL/api/v1/repos/si-kb/documentation")" != 200 ]]'
  for d in si-ia/package si-kb/documentation si-kb/configurations si-kb/outils; do
    api "$GITEA_ADMIN" GET "/repos/$d/branch_protections/main"
    t "$d : main protégée (fusion réservée à $GITEA_ADMIN)" '[[ $GT_CODE == 200 ]] && jq -e --arg a "$GITEA_ADMIN" --arg b "$GITEA_BOT" ".enable_merge_whitelist and .merge_whitelist_usernames == [\$a] and .enable_push_whitelist and (.push_whitelist_usernames | index(\$b) | not)" "$TMPD/rep" >/dev/null'
  done
  entete "$GITEA_BOT" "$CONF/bot.jeton"
  w="$TMPD/bot"; cloner "$GITEA_BOT" si-kb/outils "$w"
  git -C "$w" -c user.name=t -c user.email=t@t commit -q --allow-empty -m "selftest : poussée directe interdite"
  t "le bot ne peut PAS pousser sur main" '! git_en "$GITEA_BOT" -C "$w" push -q origin HEAD:refs/heads/main 2>/dev/null'
  # pull request de test (puis fermée et branche supprimée) : le bot ne peut pas fusionner
  install -d "$TMPD/prop/_selftest"; date -Is >"$TMPD/prop/_selftest/si-gitea.txt"
  if SI_PROPOSER_AUTEUR=si-gitea-selftest si-proposer ouvrir --depot si-kb/outils --sujet selftest \
       --titre "Auto-test de la boucle (fermée automatiquement)" --dossier "$TMPD/prop" --json >"$TMPD/pr.json" 2>"$TMPD/err"; then
    n="$(jq -r .numero "$TMPD/pr.json")"
    t "si-proposer : pull request #$n ouverte par $GITEA_BOT" '[[ "$n" =~ ^[0-9]+$ ]]'
    api "$GITEA_BOT" POST "/repos/si-kb/outils/pulls/$n/merge" '{"Do":"merge"}'
    t "le bot ne peut PAS fusionner (HTTP $GT_CODE)" '[[ $GT_CODE != 200 && $GT_CODE != 204 ]]'
    api "$GITEA_ADMIN" PATCH "/repos/si-kb/outils/pulls/$n" '{"state":"closed"}'
    api "$GITEA_ADMIN" DELETE "/repos/si-kb/outils/branches/$(jq -r .branche "$TMPD/pr.json" | sed 's|/|%2F|g')"
    info "Pull request de test #$n fermée, branche supprimée"
  else
    warn "ÉCHEC : si-proposer ouvrir ($(tail -1 "$TMPD/err"))"; res=1
  fi
  t "si-proposer selftest (hors ligne)" 'SI_PROPOSER_ENV=/dev/null si-proposer selftest >"$TMPD/st" 2>&1; r=$?; tail -1 "$TMPD/st" | sed "s/^/        /"; (( r == 0 ))'
  return $res
}

cmd="${1:-etat}"; shift || true
appl=no; supp=no
for a in "$@"; do case "$a" in --appliquer) appl=yes;; --supprimer) supp=yes;; esac; done
case "$cmd" in
  etat) etat;;
  importer) d="$(depot_de "${1:?dépôt}")" || exit 2; importer "$d" "$appl";;
  deployer) d="$(depot_de "${1:?dépôt}")" || exit 2; deployer "$d" "$appl" "$supp";;
  miroir) miroir;;
  sauvegarde) sauvegarde;;
  selftest) selftest;;
  *) sed -n '2,13p' "$0"; exit 2;;
esac
