#!/usr/bin/env bash
# Installation ou mise a jour de VPN Manager sur vpn-gw (Ubuntu 22.04).
#
# A lancer en root depuis la racine du projet, qui contient le code a deployer :
#   sudo bash deploy/install.sh [options]
#
# Le script detecte seul s'il s'agit d'une premiere installation ou d'un redeploiement.
#
# Redeploiement :
#   1. sauvegarde (code, unite systemd, configuration, base SQLite) dans /var/backups/vpn-manager ;
#   2. dependances reinstallees seulement si requirements.txt a change ;
#   3. remplacement du code, de l'unite systemd si elle a change ;
#   4. validation de la configuration existante avec le nouveau code ;
#   5. redemarrage du service s'il tournait, puis controle de /health ;
#   6. retour arriere automatique si une etape echoue.
# La configuration et les donnees ne sont jamais ecrasees.
#
# Options :
#   --no-restart   installe sans redemarrer le service (a faire ensuite : systemctl restart vpn-manager)
#   --force        redeploie meme si le code, les dependances et l'unite sont identiques
#   --keep N       nombre de sauvegardes conservees (defaut : 5)
#   --rollback     remet en place la derniere sauvegarde du code (la base n'est pas restauree)
#   -h, --help     affiche cette aide
#
# Variables facultatives : VPN_APP_DIR, VPN_CONF_DIR, VPN_DATA_DIR, VPN_LOG_DIR, VPN_BACKUP_DIR,
# VPN_UNIT_PATH, VPN_LOCK_FILE, et PIP_ARGS (VM sans Internet :
# PIP_ARGS="--no-index --find-links /root/wheels").
set -euo pipefail

APP_DIR="${VPN_APP_DIR:-/opt/vpn-manager}"
CONF_DIR="${VPN_CONF_DIR:-/etc/vpn-manager}"
DATA_DIR="${VPN_DATA_DIR:-/var/lib/vpn-manager}"
LOG_DIR="${VPN_LOG_DIR:-/var/log/vpn-manager}"
BACKUP_DIR="${VPN_BACKUP_DIR:-/var/backups/vpn-manager}"
UNIT_PATH="${VPN_UNIT_PATH:-/etc/systemd/system/vpn-manager.service}"
LOCK_FILE="${VPN_LOCK_FILE:-/var/lock/vpn-manager-install.lock}"
SERVICE=vpn-manager
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IFS=' ' read -r -a PIP_EXTRA <<< "${PIP_ARGS:-}"

info() { echo "[install] $*"; }
warn() { echo "[install] AVERTISSEMENT : $*" >&2; }
die()  { echo "[install] ERREUR : $*" >&2; exit 1; }
usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }

RESTART=1; FORCE=0; KEEP=5; ROLLBACK=0
while [ $# -gt 0 ]; do
  case "$1" in
    --no-restart) RESTART=0 ;;
    --force)      FORCE=1 ;;
    --rollback)   ROLLBACK=1 ;;
    --keep)       [ $# -ge 2 ] || die "--keep attend un entier >= 1."; KEEP="$2"; shift ;;
    -h|--help)    usage; exit 0 ;;
    *)            die "option inconnue : $1 (voir --help)" ;;
  esac
  shift
done
[[ "$KEEP" =~ ^[0-9]+$ ]] && [ "$KEEP" -ge 1 ] || die "--keep attend un entier >= 1."

# ------------------------------------------------------------------ verifications

[ "$(id -u)" -eq 0 ] || die "a lancer en root (sudo)."
[ "$SRC_DIR" != "$APP_DIR" ] || die "lancer le script depuis le dossier du projet, pas depuis $APP_DIR."
for f in vpn_manager/__init__.py requirements.txt config/config.example.yaml deploy/vpn-manager.service; do
  [ -f "$SRC_DIR/$f" ] || die "fichier manquant dans le projet : $f"
done
command -v python3 >/dev/null || die "python3 introuvable (apt install -y python3)."
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' || die "Python 3.10 ou plus requis."
python3 -c 'import venv, ensurepip' 2>/dev/null || die "module venv absent (apt install -y python3-venv)."
command -v wg >/dev/null || warn "wg introuvable (apt install -y wireguard-tools)."

# Une seule installation a la fois.
exec 9>"$LOCK_FILE"
flock -n 9 || die "une autre installation est en cours."

# ------------------------------------------------------------------ fonctions

version_of() { sed -n 's/^__version__ = "\(.*\)"$/\1/p' "$1/vpn_manager/__init__.py" 2>/dev/null | sed -n '1p'; }
venv_ok()    { [ -x "$APP_DIR/venv/bin/python" ] && "$APP_DIR/venv/bin/python" -c 'pass' >/dev/null 2>&1; }
file_hash()  { sha256sum "$1" | cut -d' ' -f1; }
# Execute l'agent deploye (et non le projet courant) : on se place dans APP_DIR.
run_agent()  { (cd "$APP_DIR" && PYTHONPATH="$APP_DIR" "$APP_DIR/venv/bin/python" "$@"); }

db_path() {
  local p=""
  if venv_ok && [ -f "$CONF_DIR/config.yaml" ]; then
    p="$(run_agent -c 'import sys; from vpn_manager.config import load_settings; print(load_settings(sys.argv[1]).database.path)' \
         "$CONF_DIR/config.yaml" 2>/dev/null)" || p=""
  fi
  echo "${p:-$DATA_DIR/vpn-manager.db}"
}

backup_db() {  # $1 = dossier de sauvegarde ; copie coherente (API de sauvegarde SQLite), service en marche
  local src; src="$(db_path)"
  if [ ! -f "$src" ]; then warn "base introuvable ($src) : non sauvegardee."; return 0; fi
  python3 - "$src" "$1/$(basename "$src")" <<'PY' || warn "sauvegarde de la base echouee."
import sqlite3, sys
src, dst = sqlite3.connect(sys.argv[1]), sqlite3.connect(sys.argv[2])
with dst:
    src.backup(dst)
dst.close()
src.close()
PY
}

health_ok() {
  run_agent - "$CONF_DIR/config.yaml" <<'PY'
import json, sys, urllib.request
from vpn_manager.config import load_settings
s = load_settings(sys.argv[1])
host = s.api.host
if host in ("", "0.0.0.0", "::"):
    host = "127.0.0.1"
elif ":" in host and not host.startswith("["):
    host = "[" + host + "]"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
try:
    with opener.open(f"http://{host}:{s.api.port}/health", timeout=3) as r:
        ok = r.status == 200 and json.load(r).get("status") == "ok"
except Exception:
    ok = False
sys.exit(0 if ok else 1)
PY
}

wait_health() {  # jusqu'a 40 s
  local i
  for i in $(seq 1 20); do
    if systemctl is-active --quiet "$SERVICE" && health_ok; then return 0; fi
    sleep 2
  done
  return 1
}

rollback() {  # remet en place le code, l'unite et la liste des dependances de la sauvegarde $BK
  [ -n "$BK" ] || return 0
  warn "retour arriere vers la version ${OLD_VERSION:-precedente} ($BK)"
  rm -rf "$APP_DIR/vpn_manager" "$APP_DIR/vpn_manager.new"
  cp -a "$BK/vpn_manager" "$APP_DIR/vpn_manager"
  if [ -f "$BK/requirements.txt" ]; then cp -a "$BK/requirements.txt" "$APP_DIR/requirements.txt"; fi
  if [ -f "$BK/requirements.sha256" ]; then
    cp -a "$BK/requirements.sha256" "$APP_DIR/.requirements.sha256"
  else
    rm -f "$APP_DIR/.requirements.sha256"
  fi
  if [ -f "$BK/vpn-manager.service" ]; then cp -a "$BK/vpn-manager.service" "$UNIT_PATH"; fi
  systemctl daemon-reload
}

abort() {  # $1 = raison : retour arriere, puis sortie en erreur
  warn "$1"
  if [ -z "$BK" ]; then die "premiere installation interrompue : corriger puis relancer le script."; fi
  rollback
  if [ "$RESTARTED" -eq 1 ]; then
    systemctl restart "$SERVICE" || true
    if wait_health; then info "ancienne version retablie et operationnelle."
    else warn "l'ancienne version ne repond pas non plus : journalctl -u $SERVICE -n 50"; fi
  else
    info "ancienne version retablie (le service n'avait pas ete redemarre)."
  fi
  die "mise a jour annulee. Sauvegarde conservee : $BK"
}

prune_backups() {
  [ -d "$BACKUP_DIR" ] || return 0
  find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %p\n' | sort -rn \
    | tail -n +"$((KEEP + 1))" | cut -d' ' -f2- | while read -r d; do rm -rf -- "$d"; done
}

BK=""; OLD_VERSION=""; RESTARTED=0; WAS_ACTIVE=0
if systemctl is-active --quiet "$SERVICE" 2>/dev/null; then WAS_ACTIVE=1; fi

# ------------------------------------------------------------------ mode --rollback

if [ "$ROLLBACK" -eq 1 ]; then
  [ -d "$BACKUP_DIR" ] || die "aucune sauvegarde dans $BACKUP_DIR."
  BK="$(find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %p\n' | sort -rn | sed -n '1p' | cut -d' ' -f2-)"
  { [ -n "$BK" ] && [ -d "$BK/vpn_manager" ]; } || die "aucune sauvegarde exploitable dans $BACKUP_DIR."
  OLD_VERSION="$(version_of "$BK")"
  info "retour a la version ${OLD_VERSION:-inconnue} depuis $BK (version actuelle : $(version_of "$APP_DIR"))"
  rollback
  if [ "$WAS_ACTIVE" -eq 1 ] && [ "$RESTART" -eq 1 ]; then
    systemctl restart "$SERVICE"
    wait_health || die "le service ne repond pas apres le retour arriere : journalctl -u $SERVICE -n 50"
    info "service operationnel."
  fi
  info "code retabli. La base n'est pas restauree : copie disponible dans $BK (arreter le service avant de la remettre en place)."
  exit 0
fi

# ------------------------------------------------------------------ detection de l'etat

DEPLOYED=0
if [ -d "$APP_DIR/vpn_manager" ] && [ -f "$UNIT_PATH" ]; then
  DEPLOYED=1
elif [ -d "$APP_DIR/vpn_manager" ] || [ -f "$UNIT_PATH" ] || [ -d "$APP_DIR/venv" ]; then
  warn "installation partielle detectee : reprise comme une premiere installation."
fi
NEW_VERSION="$(version_of "$SRC_DIR")"

if [ "$DEPLOYED" -eq 1 ]; then
  OLD_VERSION="$(version_of "$APP_DIR")"
  info "deploiement existant detecte (version ${OLD_VERSION:-inconnue}, service $([ "$WAS_ACTIVE" -eq 1 ] && echo actif || echo arrete))"
  if [ "$FORCE" -eq 0 ] \
     && diff -rq -x __pycache__ "$SRC_DIR/vpn_manager" "$APP_DIR/vpn_manager" >/dev/null 2>&1 \
     && cmp -s "$SRC_DIR/requirements.txt" "$APP_DIR/requirements.txt" \
     && cmp -s "$SRC_DIR/deploy/vpn-manager.service" "$UNIT_PATH" \
     && venv_ok; then
    info "deja a jour (version ${NEW_VERSION:-inconnue}) : rien a faire (--force pour redeployer quand meme)."
    exit 0
  fi
  info "mise a jour ${OLD_VERSION:-inconnue} -> ${NEW_VERSION:-inconnue}"
else
  info "premiere installation (version ${NEW_VERSION:-inconnue})"
fi

install -d -m 0755 "$APP_DIR"
install -d -m 0750 "$CONF_DIR" "$DATA_DIR" "$LOG_DIR"

# ------------------------------------------------------------------ 1. sauvegarde

if [ "$DEPLOYED" -eq 1 ]; then
  install -d -m 0700 "$BACKUP_DIR"
  BK="$BACKUP_DIR/$(date +%Y%m%d-%H%M%S)-v${OLD_VERSION:-inconnue}"
  mkdir -m 0700 "$BK" || die "sauvegarde deja existante : $BK (relancer dans une seconde)."
  cp -a "$APP_DIR/vpn_manager" "$BK/vpn_manager"
  cp -a "$UNIT_PATH" "$BK/vpn-manager.service"
  if [ -f "$APP_DIR/requirements.txt" ]; then cp -a "$APP_DIR/requirements.txt" "$BK/requirements.txt"; fi
  if [ -f "$APP_DIR/.requirements.sha256" ]; then cp -a "$APP_DIR/.requirements.sha256" "$BK/requirements.sha256"; fi
  if [ -f "$CONF_DIR/config.yaml" ]; then cp -a "$CONF_DIR/config.yaml" "$BK/config.yaml"; fi
  backup_db "$BK"
  info "sauvegarde : $BK"
fi

# ------------------------------------------------------------------ 2. dependances

NEW_HASH="$(file_hash "$SRC_DIR/requirements.txt")"
OLD_HASH="$(cat "$APP_DIR/.requirements.sha256" 2>/dev/null || true)"
NEED_DEPS=0
if ! venv_ok; then
  info "creation de l'environnement Python ($APP_DIR/venv)"
  rm -rf "$APP_DIR/venv"
  python3 -m venv "$APP_DIR/venv"
  "$APP_DIR/venv/bin/pip" install --quiet --upgrade pip "${PIP_EXTRA[@]}" || warn "mise a jour de pip impossible (sans importance)."
  NEED_DEPS=1
elif [ "$NEW_HASH" != "$OLD_HASH" ] || [ "$FORCE" -eq 1 ]; then
  NEED_DEPS=1
fi
if [ "$NEED_DEPS" -eq 1 ]; then
  info "installation des dependances"
  if "$APP_DIR/venv/bin/pip" install --quiet "${PIP_EXTRA[@]}" -r "$SRC_DIR/requirements.txt"; then
    echo "$NEW_HASH" > "$APP_DIR/.requirements.sha256"
  else
    abort "installation des dependances impossible (acces a PyPI ? voir PIP_ARGS dans --help)"
  fi
else
  info "dependances inchangees"
fi

# ------------------------------------------------------------------ 3. code, unite, configuration

rm -rf "$APP_DIR/vpn_manager.new"
cp -r "$SRC_DIR/vpn_manager" "$APP_DIR/vpn_manager.new"
find "$APP_DIR/vpn_manager.new" -name __pycache__ -prune -exec rm -rf {} +
rm -rf "$APP_DIR/vpn_manager"
mv "$APP_DIR/vpn_manager.new" "$APP_DIR/vpn_manager"
cp "$SRC_DIR/requirements.txt" "$APP_DIR/requirements.txt"
if [ -f "$SRC_DIR/README.md" ]; then cp "$SRC_DIR/README.md" "$APP_DIR/README.md"; fi
info "code installe dans $APP_DIR/vpn_manager"

if ! cmp -s "$SRC_DIR/deploy/vpn-manager.service" "$UNIT_PATH" 2>/dev/null; then
  install -m 0644 "$SRC_DIR/deploy/vpn-manager.service" "$UNIT_PATH"
  info "unite systemd mise a jour"
fi
systemctl daemon-reload

if [ ! -f "$CONF_DIR/config.yaml" ]; then
  install -m 0600 "$SRC_DIR/config/config.example.yaml" "$CONF_DIR/config.yaml"
  info "configuration creee : $CONF_DIR/config.yaml (a editer avant le demarrage)"
else
  info "configuration existante conservee : $CONF_DIR/config.yaml"
fi
# Modele de la version deployee, pour reperer les nouvelles options :
#   diff /etc/vpn-manager/config.yaml /etc/vpn-manager/config.example.yaml
install -m 0644 "$SRC_DIR/config/config.example.yaml" "$CONF_DIR/config.example.yaml"

# ------------------------------------------------------------------ 4. validation

CHECK_OUT="$(mktemp)"
trap 'rm -f "$CHECK_OUT"' EXIT
if run_agent -m vpn_manager --config "$CONF_DIR/config.yaml" check-config >"$CHECK_OUT" 2>&1; then
  info "configuration valide avec la nouvelle version"
else
  cat "$CHECK_OUT" >&2
  if [ -n "$BK" ]; then
    abort "la configuration existante n'est pas acceptee par la nouvelle version (comparer avec $CONF_DIR/config.example.yaml)"
  fi
  warn "configuration a corriger : sudoedit $CONF_DIR/config.yaml"
fi

# ------------------------------------------------------------------ 5. redemarrage et controle

if [ "$DEPLOYED" -eq 1 ] && [ "$WAS_ACTIVE" -eq 1 ] && [ "$RESTART" -eq 1 ]; then
  info "redemarrage du service"
  RESTARTED=1
  systemctl restart "$SERVICE" || abort "echec du redemarrage"
  if wait_health; then
    info "service operationnel (/health repond)"
  else
    abort "le service ne repond pas apres le redemarrage"
  fi
fi

[ -z "$BK" ] || prune_backups

# ------------------------------------------------------------------ resume

echo
if [ "$DEPLOYED" -eq 0 ]; then
  info "installation terminee. Demarrer avec :"
  info "  sudo systemctl enable --now $SERVICE"
  info "  journalctl -u $SERVICE -f"
else
  info "mise a jour terminee : ${OLD_VERSION:-inconnue} -> ${NEW_VERSION:-inconnue}"
  info "sauvegarde : $BK (retour arriere : sudo bash deploy/install.sh --rollback)"
  if [ "$WAS_ACTIVE" -eq 0 ]; then
    info "le service etait arrete : le demarrer avec  sudo systemctl start $SERVICE"
  elif [ "$RESTART" -eq 0 ]; then
    info "code installe, service NON redemarre : sudo systemctl restart $SERVICE"
  fi
fi