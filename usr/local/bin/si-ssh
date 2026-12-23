#!/usr/bin/env bash
# si-ssh : aide NON DESTRUCTIVE à la gestion des authentifications SSH de la station vers les équipements
# (voir docs/interfaces.md §3). N'écrase jamais une clé ; ne stocke jamais de mot de passe ; ne se connecte à un
# équipement que sur demande explicite (« connus », qui affiche les empreintes à comparer avant tout ajout).
#
#   si-ssh init [usage…] [--ecdsa]     clés dédiées par usage dans ~/.ssh/si-ia/ (phrase de passe demandée)
#                                      usages par défaut : aruba-ro fortigate-ro linux-adm git-signature
#   si-ssh hotes                       génère ~/.ssh/config.d/si-ia.conf depuis ~/.ssh/si-ia/hotes.tsv
#   si-ssh connus <alias>              relève les clés d'hôte, affiche les empreintes, ajoute après confirmation
#   si-ssh agent [usage…] [--duree 8h] charge les clés dans ssh-agent avec une durée de vie
#   si-ssh cle-publique <usage> [aruba|fortigate|linux]   clé publique + extrait de configuration [SI – GO]
#   si-ssh etat                        clés, empreintes, certificats et validité, agent, configuration
#   sudo si-ssh ca-init                CA SSH locale des UTILISATEURS (/etc/si-ia/ssh-ca, phrase de passe)
#   sudo si-ssh signer <usage> <principal> [durée]   certificat court (8h défaut, 12h max) pour SUDO_USER
set -Eeuo pipefail
umask 077

ok()   { printf '  [OK]  %s\n' "$*"; }
info() { printf '  [..]  %s\n' "$*"; }
warn() { printf '  [!!]  %s\n' "$*"; }
die()  { printf '  [KO]  %s\n' "$*" >&2; exit 1; }

USAGES_DEFAUT=(aruba-ro fortigate-ro linux-adm git-signature)
CA_DIR=/etc/si-ia/ssh-ca
CA_CLE="$CA_DIR/ca_utilisateurs"
JOURNAL_SIG=/var/log/si-ia-ssh/signatures.jsonl
DUREE_MAX_H=12

# Compte concerné : l'utilisateur appelant (SUDO_USER si lancé avec sudo)
CIBLE="${SUDO_USER:-$(id -un)}"
[[ "$CIBLE" != root ]] || die "À lancer depuis ton compte (éventuellement avec sudo), pas en root direct."
CIBLE_HOME="$(getent passwd "$CIBLE" | cut -d: -f6)"
DIR="$CIBLE_HOME/.ssh/si-ia"
CONF_D="$CIBLE_HOME/.ssh/config.d"
INVENTAIRE="$DIR/hotes.tsv"
CONNUS="$DIR/known_hosts"

valide_usage() { [[ "$1" =~ ^[a-z0-9][a-z0-9-]{1,30}$ ]] || die "Usage invalide : « $1 » (minuscules, chiffres, tirets)"; }
pas_root() { [[ $EUID -ne 0 ]] || die "Cette commande se lance SANS sudo (fichiers de ton compte)."; }

preparer() {
  install -d -m 700 "$CIBLE_HOME/.ssh" "$DIR" "$CONF_D"
  [[ -f "$CONNUS" ]] || : >"$CONNUS"
  chmod 600 "$CONNUS"
}

cmd_init() {
  pas_root; preparer
  local type=ed25519 usages=()
  for a in "$@"; do [[ "$a" == --ecdsa ]] && type=ecdsa || usages+=("$a"); done
  (( ${#usages[@]} )) || usages=("${USAGES_DEFAUT[@]}")
  for u in "${usages[@]}"; do
    valide_usage "$u"
    local f="$DIR/$u"
    if [[ -e "$f" || -e "$f.pub" ]]; then ok "$u : clé déjà présente, conservée ($(ssh-keygen -lf "$f.pub" 2>/dev/null | awk '{print $2}'))"; continue; fi
    info "$u : création d'une clé $type dédiée (phrase de passe demandée : la choisir longue, la ranger dans Vaultwarden – collection humaine)"
    if [[ $type == ecdsa ]]; then
      ssh-keygen -q -t ecdsa -b 256 -a 100 -f "$f" -C "si-ia:$u:$CIBLE@$(hostname -s):$(date +%F)"
    else
      ssh-keygen -q -t ed25519 -a 100 -f "$f" -C "si-ia:$u:$CIBLE@$(hostname -s):$(date +%F)"
    fi
    chmod 600 "$f"; chmod 644 "$f.pub"
    ok "$u : $(ssh-keygen -lf "$f.pub" | awk '{print $1, $2}')"
  done
  if [[ ! -f "$INVENTAIRE" ]]; then
    cat >"$INVENTAIRE" <<'EOF'
# Inventaire SSH de la station (si-ssh hotes) : une ligne par équipement, colonnes séparées par des TABULATIONS.
# alias	adresse	compte	usage	type	options (facultatif, Cle=Valeur;Cle=Valeur)
# type : aruba | fortigate | linux | autre. Comptes DÉDIÉS en lecture (docs/interfaces.md §3.3), jamais admin.
# Exemples (à décommenter après création des comptes, sur go) :
#sw-acc-03	198.18.20.4	svc-lecture	aruba-ro	aruba
#fw01	198.18.20.254	svc-lecture	fortigate-ro	fortigate
#station-01	127.0.0.1	svc-lecture	linux-adm	linux
EOF
    chmod 600 "$INVENTAIRE"
    ok "Inventaire modèle créé : $INVENTAIRE (à compléter, puis « si-ssh hotes »)"
  fi
}

cmd_hotes() {
  pas_root; preparer
  [[ -f "$INVENTAIRE" ]] || die "Inventaire absent : si-ssh init"
  local sortie="$CONF_D/si-ia.conf" tmp n=0
  tmp="$(mktemp "$CONF_D/.si-ia.conf.XXXXXX")"
  {
    echo "# Généré par si-ssh hotes le $(date '+%F %T') depuis $INVENTAIRE : ne pas modifier à la main."
    echo "# Clés dédiées par usage, aucune option d'agent ni de redirection, clés d'hôte vérifiées."
  } >"$tmp"
  while IFS=$'\t' read -r alias adresse compte usage type options || [[ -n "${alias:-}" ]]; do
    [[ -z "${alias// }" || "$alias" == \#* ]] && continue
    [[ "$alias" =~ ^[A-Za-z0-9._-]+$ ]] || { warn "alias ignoré (caractères) : $alias"; continue; }
    [[ "$adresse" =~ ^[A-Za-z0-9.:_-]+$ ]] || { warn "$alias : adresse invalide, ignoré"; continue; }
    [[ "$compte" =~ ^[A-Za-z0-9._@-]+$ ]] || { warn "$alias : compte invalide, ignoré"; continue; }
    [[ "${usage:-}" =~ ^[a-z0-9][a-z0-9-]{1,30}$ ]] || { warn "$alias : usage invalide, ignoré"; continue; }
    [[ -f "$DIR/$usage" ]] || warn "$alias : clé $usage absente (si-ssh init $usage)"
    {
      echo ""
      echo "Host $alias"
      echo "  HostName $adresse"
      echo "  User $compte"
      echo "  IdentityFile $DIR/$usage"
      echo "  IdentitiesOnly yes"
      [[ "${type:-}" == linux ]] && echo "  CertificateFile $DIR/$usage-cert.pub"
      echo "  UserKnownHostsFile $CONNUS"
      echo "  StrictHostKeyChecking yes"
      echo "  HashKnownHosts no"
      echo "  ForwardAgent no"
      echo "  ForwardX11 no"
      echo "  ClearAllForwardings yes"
      echo "  PasswordAuthentication no"
      echo "  KbdInteractiveAuthentication no"
      echo "  ConnectTimeout 10"
      echo "  ServerAliveInterval 30"
      if [[ -n "${options:-}" ]]; then
        IFS=';' read -ra opts <<<"$options"
        for o in "${opts[@]}"; do
          [[ "$o" =~ ^([A-Za-z]+)=([A-Za-z0-9.,+@_:-]+)$ ]] || { warn "$alias : option ignorée « $o »"; continue; }
          echo "  ${BASH_REMATCH[1]} ${BASH_REMATCH[2]}"
        done
      fi
    } >>"$tmp"
    n=$((n + 1))
  done <"$INVENTAIRE"
  if [[ -f "$sortie" ]] && cmp -s "$tmp" "$sortie"; then rm -f "$tmp"; ok "Configuration inchangée ($n hôtes)"; return; fi
  [[ -f "$sortie" ]] && cp -p "$sortie" "$sortie.prec"
  chmod 600 "$tmp"; mv "$tmp" "$sortie"
  ok "$sortie : $n hôtes (version précédente : si-ia.conf.prec)"
  local cfg="$CIBLE_HOME/.ssh/config" ligne="Include $CONF_D/*.conf"
  if ! grep -qxF "$ligne" "$cfg" 2>/dev/null; then
    if [[ -f "$cfg" ]]; then cp -p "$cfg" "$cfg.avant-si-ia-$(date +%Y%m%d-%H%M%S)"; fi
    { echo "$ligne"; echo ""; [[ -f "$cfg" ]] && cat "$cfg"; } >"$cfg.si-ia.tmp"
    chmod 600 "$cfg.si-ia.tmp"; mv "$cfg.si-ia.tmp" "$cfg"
    ok "~/.ssh/config : ligne « $ligne » ajoutée en tête (copie de l'ancien fichier conservée)"
  fi
}

cmd_connus() {
  pas_root; preparer
  local alias="${1:-}"; [[ -n "$alias" ]] || die "Usage : si-ssh connus <alias>"
  local hote port
  hote="$(ssh -G "$alias" 2>/dev/null | awk '$1=="hostname"{print $2}')"
  port="$(ssh -G "$alias" 2>/dev/null | awk '$1=="port"{print $2}')"
  [[ -n "$hote" ]] || die "Alias inconnu : $alias"
  if ssh-keygen -F "$hote" -f "$CONNUS" >/dev/null 2>&1; then ok "$alias ($hote) déjà connu : rien n'est modifié"; return; fi
  local tmp; tmp="$(mktemp)"
  info "Relevé des clés d'hôte de $hote:$port (connexion TCP, aucune authentification)"
  ssh-keyscan -T 5 -p "${port:-22}" -t ed25519,ecdsa,rsa "$hote" 2>/dev/null >"$tmp" || true
  [[ -s "$tmp" ]] || { rm -f "$tmp"; die "Aucune clé relevée (flux SSH fermé ? règle FortiGate temporaire ?)"; }
  ssh-keygen -lf "$tmp" | sed 's/^/        /'
  echo "  Comparer ces empreintes à celles affichées SUR l'équipement (console : « show crypto host-public-key »"
  echo "  sur Aruba, « get system status » / interface sur FortiGate, « ssh-keygen -lf /etc/ssh/ssh_host_*.pub » sur Linux)."
  local rep; read -r -p "  Empreintes vérifiées et identiques ? (oui/non) " rep
  if [[ "$rep" == oui ]]; then cat "$tmp" >>"$CONNUS"; ok "$alias ajouté à $CONNUS"; else warn "Rien n'est ajouté"; fi
  rm -f "$tmp"
}

cmd_agent() {
  pas_root
  local duree=8h usages=() suivant=""
  for a in "$@"; do
    if [[ $suivant == d ]]; then duree="$a"; suivant=""; continue; fi
    [[ "$a" == --duree ]] && { suivant=d; continue; }
    usages+=("$a")
  done
  [[ "$duree" =~ ^[0-9]{1,2}[mh]$ ]] || die "Durée invalide : $duree (ex. 30m, 8h)"
  if [[ -z "${SSH_AUTH_SOCK:-}" ]]; then
    die "Aucun ssh-agent : « eval \"\$(ssh-agent -s)\" » dans ce terminal (ou agent de session du bureau), puis relancer."
  fi
  (( ${#usages[@]} )) || usages=(aruba-ro fortigate-ro linux-adm)
  for u in "${usages[@]}"; do
    valide_usage "$u"
    [[ -f "$DIR/$u" ]] || { warn "$u : clé absente"; continue; }
    ssh-add -t "$duree" "$DIR/$u" && ok "$u chargée dans l'agent pour $duree"
  done
}

cmd_cle_publique() {
  local u="${1:-}" type="${2:-}"; [[ -n "$u" ]] || die "Usage : si-ssh cle-publique <usage> [aruba|fortigate|linux]"
  valide_usage "$u"; [[ -f "$DIR/$u.pub" ]] || die "Clé $u absente (si-ssh init $u)"
  local pub; pub="$(cat "$DIR/$u.pub")"
  echo "$pub"
  echo ""
  echo "  [SI – GO] À appliquer par l’administrateur sur l'équipement, après go (compte DÉDIÉ en lecture, voir docs/interfaces.md) :"
  case "$type" in
    aruba)     echo "    AOS-S : copier la clé dans un fichier sur un serveur SFTP puis"
               echo "      copy sftp pub-key-file <ip-serveur> <compte-sftp> <fichier> manager   (ou operator)"
               echo "      aaa authentication ssh login public-key none"
               echo "    (si ed25519 est refusé par le firmware : si-ssh init $u-ecdsa --ecdsa)";;
    fortigate) echo "    FortiOS :"
               echo "      config system admin"
               echo "        edit \"svc-lecture\""
               echo "          set accprofile \"svc-lecture\""
               echo "          set trusthost1 <IP_STATION> 255.255.255.255"
               echo "          set ssh-public-key1 \"$pub\""
               echo "        next"
               echo "      end";;
    linux)     echo "    Linux : de préférence certificat signé par la CA locale (sudo si-ssh signer $u <principal>) ;"
               echo "      sinon dans ~svc-lecture/.ssh/authorized_keys, préfixé de :"
               echo "      restrict,from=\"<IP_STATION>\",command=\"/usr/local/bin/lecture-seule\" $pub";;
    *)         echo "    préciser le type : aruba | fortigate | linux";;
  esac
}

cmd_etat() {
  info "Clés de $CIBLE dans $DIR"
  shopt -s nullglob
  for p in "$DIR"/*.pub; do
    [[ "$p" == *-cert.pub ]] && continue
    printf '        %-16s %s\n' "$(basename "$p" .pub)" "$(ssh-keygen -lf "$p" | awk '{print $1, $2, $4}')"
  done
  for c in "$DIR"/*-cert.pub; do
    printf '        certificat %-16s %s\n' "$(basename "$c" -cert.pub)" "$(ssh-keygen -Lf "$c" | awk '/Valid:/{$1=""; print}')"
  done
  if [[ -n "${SSH_AUTH_SOCK:-}" ]]; then info "Agent :"; ssh-add -l 2>/dev/null | sed 's/^/        /' || echo "        (vide)"
  else warn "Pas d'agent SSH dans cette session"; fi
  grep -qxF "Include $CONF_D/*.conf" "$CIBLE_HOME/.ssh/config" 2>/dev/null && ok "~/.ssh/config inclut config.d" || warn "~/.ssh/config n'inclut pas config.d (si-ssh hotes)"
  [[ -f "$CA_CLE.pub" ]] && ok "CA locale : $(ssh-keygen -lf "$CA_CLE.pub" | awk '{print $2}')" || info "CA locale non créée (facultative)"
}

cmd_ca_init() {
  [[ $EUID -eq 0 ]] || die "sudo si-ssh ca-init"
  if [[ -f "$CA_CLE" ]]; then ok "CA déjà présente : $(ssh-keygen -lf "$CA_CLE.pub" | awk '{print $2}') (conservée)"; return; fi
  install -d -m 700 -o root -g root "$CA_DIR"
  info "Création de la CA SSH des utilisateurs (phrase de passe OBLIGATOIRE, rangée dans Vaultwarden – collection humaine)"
  ssh-keygen -q -t ed25519 -a 200 -f "$CA_CLE" -C "CA SSH utilisateurs SI-IA $(hostname -s) $(date +%F)"
  chmod 600 "$CA_CLE"; chmod 644 "$CA_CLE.pub"
  ok "CA créée : $(ssh-keygen -lf "$CA_CLE.pub" | awk '{print $2}')"
  echo "  Sur chaque serveur Linux cible (après go) : copier $CA_CLE.pub en /etc/ssh/ca_si-ia.pub puis dans sshd_config :"
  echo "    TrustedUserCAKeys /etc/ssh/ca_si-ia.pub"
  echo "    AuthorizedPrincipalsFile /etc/ssh/principals/%u     (un principal par ligne, ex. svc-lecture)"
  echo "  Cible : moteur SSH d'OpenBao (certificats de 15 min à 8 h, rôle par usage), cette CA locale servant de transition."
}

cmd_signer() {
  [[ $EUID -eq 0 && -n "${SUDO_USER:-}" ]] || die "sudo si-ssh signer <usage> <principal> [durée]"
  local u="${1:-}" principal="${2:-}" duree="${3:-8h}"
  valide_usage "$u"
  [[ "$principal" =~ ^[a-z0-9][a-z0-9._-]{1,31}$ ]] || die "Principal invalide : « $principal »"
  [[ "$duree" =~ ^([0-9]{1,2})([mh])$ ]] || die "Durée invalide : $duree (ex. 30m, 8h)"
  local h="${BASH_REMATCH[1]}" unite="${BASH_REMATCH[2]}"
  if [[ $unite == h ]] && (( h > DUREE_MAX_H )); then die "Durée maximale : ${DUREE_MAX_H}h"; fi
  [[ -f "$CA_CLE" ]] || die "CA absente : sudo si-ssh ca-init"
  local pub="$DIR/$u.pub" serie; serie="$(date +%s)"
  [[ -f "$pub" ]] || die "Clé publique absente : $pub"
  ssh-keygen -q -s "$CA_CLE" -I "$CIBLE:$u:$(date +%F-%H%M)" -n "$principal" -V "+$duree" -z "$serie" \
    -O no-port-forwarding -O no-agent-forwarding -O no-x11-forwarding "$pub"
  chown "$CIBLE": "$DIR/$u-cert.pub"; chmod 644 "$DIR/$u-cert.pub"
  install -d -m 750 /var/log/si-ia-ssh
  local ev; ev="{\"horodatage\":\"$(date -Iseconds)\",\"utilisateur\":\"$CIBLE\",\"usage\":\"$u\",\"principal\":\"$principal\",\"duree\":\"$duree\",\"serie\":$serie}"
  echo "$ev" >>"$JOURNAL_SIG"
  logger -t si-ssh -p auth.info "$ev" || true
  ok "Certificat $DIR/$u-cert.pub : $(ssh-keygen -Lf "$DIR/$u-cert.pub" | awk '/Valid:/{$1=""; print}')"
}

case "${1:-}" in
  init)          shift; cmd_init "$@";;
  hotes)         cmd_hotes;;
  connus)        shift; cmd_connus "$@";;
  agent)         shift; cmd_agent "$@";;
  cle-publique)  shift; cmd_cle_publique "$@";;
  etat)          cmd_etat;;
  ca-init)       cmd_ca_init;;
  signer)        shift; cmd_signer "$@";;
  *)             sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 1;;
esac
