#!/usr/bin/env bash
# =============================================================================
#  Flame VPN panel — интерактивный установщик
# =============================================================================
#  Режимы:
#    panel+node  — панель и локальная нода на одном сервере (рекомендуется)
#    panel       — только панель (ноды подключаются отдельно)
#    node        — только нода для существующей панели
#
#  Быстрый старт (интерактивно, из каталога с бинарниками):
#    sudo bash install.sh
#  Установка одной командой с GitHub (бинарники скачиваются из релиза):
#    curl -fsSL https://github.com/aremamarema/flame/releases/latest/download/install.sh | sudo bash
#  Неинтерактивно (панель + нода):
#    sudo bash install.sh --panel-plus-node --admin-domain panel.example.com \
#         --sub-domain sub.example.com --node-domain node.example.com \
#         --acme-email admin@example.com --admin-password 'strong-password'
#  Только нода (команда выдаётся панелью при добавлении ноды):
#    curl -fsSL https://panel.example.com/install.sh | sudo bash -s -- --node-only \
#         --panel-url "https://panel.example.com" --token "<token>" \
#         --node-domain "node.example.com" --acme-email "admin@example.com"
#
#  Все параметры можно посмотреть в `--help`.
# =============================================================================
set -euo pipefail

FLAME_INSTALLER_VERSION="1.0.0"
SINGBOX_VERSION="${SINGBOX_VERSION:-1.13.18}"

# Репозиторий GitHub, из релизов которого скачиваются бинарники, когда
# установщик запущен через `curl ... | sudo bash` (рядом нет файлов).
# Для форка замените aremamarema/flame на свой репозиторий или задайте
# FLAME_BIN_BASE / флаг --bin-base. Ожидаемые ассеты релиза:
#   install.sh, flame-linux-amd64, flame-linux-arm64,
#   flame-node-linux-amd64, flame-node-linux-arm64
# (их собирает и загружает .github/workflows/release.yml).
DEFAULT_BIN_BASE="https://github.com/aremamarema/flame/releases/latest/download"

INSTALL_DIR="${FLAME_INSTALL_DIR:-/opt/flame}"
BIN_DIR="${FLAME_BIN_DIR:-/opt/flame/bin}"
DATA_DIR="${FLAME_DATA_DIR:-/var/lib/flame}"
NODE_DATA_DIR="${FLAME_NODE_DATA_DIR:-/var/lib/flame-node}"
ETC_DIR="${FLAME_ETC_DIR:-/etc/flame}"
SYSTEMD_DIR="${FLAME_SYSTEMD_DIR:-/etc/systemd/system}"
LOG_FILE="${FLAME_INSTALL_LOG:-/var/log/flame-install.log}"

MODE=""                # panel-node | panel | node
ADMIN_DOMAIN=""
SUB_DOMAIN=""
NODE_DOMAIN=""
ACME_EMAIL=""
ADMIN_USER=""
ADMIN_PASSWORD=""
PANEL_URL=""
SUB_URL_OVERRIDE=""
NODE_TOKEN=""
HTTPS_PORT=""
ACME_STAGING="false"
BIN_BASE="${FLAME_BIN_BASE:-}"
NO_WIREGUARD=0
NO_SSTP=0
NON_INTERACTIVE=0
NODE_ACME="true"       # node-only: получать сертификат напрямую через ACME
NODE_ACME_PORT=":80"
NODE_INSECURE="false"

# ---------- вывод ----------

if [ -t 1 ] || [ -t 2 ]; then
  C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_DIM=$'\033[2m'
  C_ACCENT=$'\033[38;5;208m'; C_GREEN=$'\033[32m'; C_RED=$'\033[31m'; C_YELLOW=$'\033[33m'
else
  C_RESET=""; C_BOLD=""; C_DIM=""; C_ACCENT=""; C_GREEN=""; C_RED=""; C_YELLOW=""
fi

log()  { { [ -d "$(dirname "$LOG_FILE")" ] && printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >>"$LOG_FILE"; } 2>/dev/null || true; }
say()  { printf '%s\n' "$*"; }
step() { printf '\n%s==> %s%s\n' "$C_BOLD$C_ACCENT" "$*" "$C_RESET"; log "STEP $*"; }
ok()   { printf '  %s[ok]%s %s\n' "$C_GREEN" "$C_RESET" "$*"; log "OK $*"; }
warn() { printf '  %s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; log "WARN $*"; }
die()  { printf '\n%sОШИБКА:%s %s\n' "$C_RED$C_BOLD" "$C_RESET" "$*" >&2; log "FATAL $*"; exit 1; }

usage() {
  cat <<'EOF'
Flame VPN — установщик

Использование:
  sudo bash install.sh [режим] [параметры]

Режим (если не указан — спрашивается интерактивно):
  --panel-plus-node      Панель + локальная нода на одном сервере
  --panel-only           Только панель
  --node-only            Только нода

Параметры панели:
  --admin-domain DOMAIN  Домен панели (A-запись -> этот сервер)
  --sub-domain DOMAIN    Домен подписок (по умолчанию sub.<домен панели>)
  --node-domain DOMAIN   Домен локальной ноды (режим panel-plus-node)
  --acme-email EMAIL     Email для Let's Encrypt
  --admin-user USER      Логин администратора (по умолчанию admin)
  --admin-password PASS  Пароль администратора (по умолчанию генерируется)
  --https-port PORT      HTTPS-порт панели (panel+node: 2053, panel-only: 443)
  --acme-staging         Использовать тестовый ACME Let's Encrypt (staging)
  --bin-base URL         Базовый URL, откуда скачать flame-linux-<arch> и
                         flame-node-linux-<arch> (по умолчанию — релизы GitHub)
  --no-wireguard         Не устанавливать WireGuard на ноды
  --no-sstp              Не устанавливать SSTP (sstpd) на ноды

Параметры ноды (режим --node-only):
  --panel-url URL        URL панели, например https://panel.example.com:2053
  --token TOKEN          Токен ноды (выдаётся панелью один раз)
  --node-domain DOMAIN   Домен ноды (A-запись -> этот сервер)
  --acme-email EMAIL     Email для Let's Encrypt
  --no-node-acme         Не выпускать сертификат на ноде самостоятельно,
                         а получать его с панели (если DNS домена ноды указывает на панель)
  --acme-port PORT       Порт HTTP-01 для собственного ACME ноды (по умолчанию :80)
  --insecure             Не проверять TLS-сертификат панели (отладка)

Прочее:
  --non-interactive, --yes   Не задавать вопросов (значения по умолчанию/из флагов)
  --bin-src DIR          Каталог с локальными бинарниками flame-*-linux-<arch>
  -h, --help             Эта справка

Переменные окружения: FLAME_BIN_SRC, FLAME_BIN_BASE, SINGBOX_URL,
FLAME_INSTALL_DIR (/opt/flame), FLAME_DATA_DIR (/var/lib/flame),
FLAME_NODE_DATA_DIR (/var/lib/flame-node), FLAME_ETC_DIR (/etc/flame).
Журнал установки: /var/log/flame-install.log
EOF
}

# ---------- ввод ----------

can_prompt() { [ "$NON_INTERACTIVE" != 1 ] && [ -r /dev/tty ] && [ -w /dev/tty ]; }

# ask VAR "вопрос" [значение по умолчанию]
ask() {
  local __var="$1" __q="$2" __def="${3:-}" __ans=""
  if ! can_prompt; then
    printf -v "$__var" '%s' "$__def"
    return 0
  fi
  if [ -n "$__def" ]; then
    printf '  %s%s%s [%s]: ' "$C_BOLD" "$__q" "$C_RESET" "$__def" >/dev/tty
  else
    printf '  %s%s%s: ' "$C_BOLD" "$__q" "$C_RESET" >/dev/tty
  fi
  IFS= read -r __ans </dev/tty || __ans=""
  __ans="${__ans#"${__ans%%[![:space:]]*}"}"
  __ans="${__ans%"${__ans##*[![:space:]]}"}"
  [ -n "$__ans" ] || __ans="$__def"
  printf -v "$__var" '%s' "$__ans"
}

# ask_secret VAR "вопрос" — ввод без отображения на экране
ask_secret() {
  local __var="$1" __q="$2" __ans=""
  if ! can_prompt; then
    printf -v "$__var" '%s' ""
    return 0
  fi
  printf '  %s%s%s (не отображается): ' "$C_BOLD" "$__q" "$C_RESET" >/dev/tty
  IFS= read -rs __ans </dev/tty || __ans=""
  printf '\n' >/dev/tty
  printf -v "$__var" '%s' "$__ans"
}

norm_domain() {
  local d="$1"
  d="${d#http://}"; d="${d#https://}"; d="${d%%/*}"; d="${d%%:*}"
  printf '%s' "$d" | tr '[:upper:]' '[:lower:]' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/\.$//'
}

valid_domain() {
  printf '%s' "$1" | grep -Eq '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$'
}

# ask_domain VAR "вопрос" "--флаг" [по умолчанию]
ask_domain() {
  local __var="$1" __q="$2" __flag="$3" __def="${4:-}" __v=""
  while :; do
    eval "__v=\"\${$__var:-}\""
    if [ -z "$__v" ]; then
      ask "$__var" "$__q" "$__def"
      eval "__v=\"\${$__var:-}\""
    fi
    __v="$(norm_domain "$__v")"
    if valid_domain "$__v"; then
      printf -v "$__var" '%s' "$__v"
      return 0
    fi
    warn "Некорректный домен: '${__v}'. Укажите доменное имя, например panel.example.com"
    can_prompt || die "Некорректное или пустое значение параметра ${__flag}"
    printf -v "$__var" '%s' ""
  done
}

# ---------- утилиты ----------

gen_secret() { # gen_secret [байт] -> hex
  local bytes="${1:-24}"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$bytes"
  else
    head -c "$bytes" /dev/urandom | od -An -tx1 | tr -d ' \n'
  fi
}

bool_str() { if [ "${1:-0}" = "1" ]; then printf 'true'; else printf 'false'; fi; }

esc_env() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }
env_line() { printf '%s="%s"' "$1" "$(esc_env "${2:-}")"; }

# fetch URL DEST
fetch() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$2" "$1"
  else
    return 1
  fi
}

# pkg_install пакет... — best-effort установка через системный пакетный менеджер
pkg_install() {
  [ "$#" -gt 0 ] || return 0
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq >>"$LOG_FILE" 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >>"$LOG_FILE" 2>&1
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q "$@" >>"$LOG_FILE" 2>&1
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q "$@" >>"$LOG_FILE" 2>&1
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache "$@" >>"$LOG_FILE" 2>&1
  else
    return 1
  fi
}

ensure_base_tools() {
  if ! command -v curl >/dev/null 2>&1 || ! command -v openssl >/dev/null 2>&1; then
    step "Установка базовых утилит (curl, ca-certificates, openssl)"
    pkg_install curl ca-certificates openssl || warn "Не удалось установить базовые утилиты автоматически"
  fi
  if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    die "Для установки нужен curl (или wget). Установите его и повторите."
  fi
}

# write_env_file PATH "KEY=VALUE" ... — файл окружения systemd с правами 0600
write_env_file() {
  local path="$1"; shift
  local dir tmp
  dir="$(dirname "$path")"
  mkdir -p "$dir"
  tmp="$(mktemp)"
  {
    printf '# Сгенерировано установщиком Flame %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    local kv
    for kv in "$@"; do printf '%s\n' "$kv"; done
  } >"$tmp"
  install -m 0600 "$tmp" "$path"
  rm -f "$tmp"
}

ARCH=""
detect_arch() {
  [ "$(uname -s)" = "Linux" ] || die "Установщик поддерживает только Linux."
  case "$(uname -m)" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) die "Неподдерживаемая архитектура: $(uname -m). Доступны amd64 и arm64." ;;
  esac
}

SCRIPT_DIR=""
detect_script_dir() {
  if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
  fi
}

# find_local_bin flame-node-linux-amd64 -> путь, если бинарник есть рядом со скриптом
find_local_bin() {
  local name="$1" d
  for d in "${FLAME_BIN_SRC:-}" "$SCRIPT_DIR" "$PWD" \
           "${SCRIPT_DIR:+$SCRIPT_DIR/bin}" "${SCRIPT_DIR:+$SCRIPT_DIR/../bin}" \
           "${SCRIPT_DIR:+$SCRIPT_DIR/../../bin}" "${SCRIPT_DIR:+$SCRIPT_DIR/../../../bin}" \
           "$PWD/bin" "$PWD/dist"; do
    [ -n "$d" ] || continue
    if [ -f "$d/$name" ]; then
      printf '%s\n' "$d/$name"
      return 0
    fi
  done
  return 1
}

# bin_base -> базовый URL для скачивания бинарников (печатает без завершающего /).
# Возвращает 1, если репозиторий релиза не настроен.
bin_base() {
  local base="${BIN_BASE:-$DEFAULT_BIN_BASE}"
  case "$base" in
    ''|*OWNER/REPO*) return 1 ;;
  esac
  printf '%s' "${base%/}"
}

# resolve_binary REMOTE_NAME LOCAL_NAME -> печатает путь к локальному или скачанному файлу
resolve_binary() {
  local remote="$1" local_name="$2" path tmp base
  if path="$(find_local_bin "$local_name")"; then
    printf '%s' "$path"
    return 0
  fi
  if base="$(bin_base)"; then
    tmp="$(mktemp)"
    if fetch "$base/$remote" "$tmp" 2>>"$LOG_FILE" && [ -s "$tmp" ]; then
      printf '%s' "$tmp"
      return 0
    fi
    rm -f "$tmp"
  fi
  return 1
}

# resolve_node_binary -> локальный бинарник, /download/ с панели или релиз GitHub
resolve_node_binary() {
  local path tmp base
  if path="$(find_local_bin "flame-node-linux-$ARCH")"; then
    printf '%s' "$path"
    return 0
  fi
  if [ -n "$PANEL_URL" ]; then
    tmp="$(mktemp)"
    if fetch "${PANEL_URL%/}/download/flame-node-linux-$ARCH" "$tmp" 2>>"$LOG_FILE" && [ -s "$tmp" ]; then
      printf '%s' "$tmp"
      return 0
    fi
    rm -f "$tmp"
  fi
  if base="$(bin_base)"; then
    tmp="$(mktemp)"
    if fetch "$base/flame-node-linux-$ARCH" "$tmp" 2>>"$LOG_FILE" && [ -s "$tmp" ]; then
      printf '%s' "$tmp"
      return 0
    fi
    rm -f "$tmp"
  fi
  return 1
}

systemd_available() { command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; }

# ---------- systemd ----------

write_panel_unit() {
  mkdir -p "$SYSTEMD_DIR"
  cat >"$SYSTEMD_DIR/flame.service" <<EOF
[Unit]
Description=Flame VPN panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=${ETC_DIR}/panel.env
ExecStart=/usr/local/bin/flame
Restart=always
RestartSec=3
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "$SYSTEMD_DIR/flame.service"
}

write_node_unit() {
  mkdir -p "$SYSTEMD_DIR"
  cat >"$SYSTEMD_DIR/flame-node.service" <<EOF
[Unit]
Description=Flame node agent (sing-box, WireGuard, SSTP, speed shaper)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=${ETC_DIR}/node.env
ExecStart=/usr/local/bin/flame-node
Restart=always
RestartSec=3
LimitNOFILE=1048576
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "$SYSTEMD_DIR/flame-node.service"
}

start_service() {
  local svc="$1"
  if systemd_available; then
    systemctl daemon-reload || true
    systemctl enable "$svc" >/dev/null 2>&1 || true
    systemctl restart "$svc" || true
    sleep 1
    if systemctl is-active --quiet "$svc"; then
      ok "Служба $svc запущена"
    else
      warn "Служба $svc не активна — смотрите: journalctl -u $svc -n 50 --no-pager"
    fi
  else
    warn "systemd не найден — запустите сервис вручную (файл $SYSTEMD_DIR/$svc.service создан)"
  fi
}

# ---------- зависимости ноды ----------

install_singbox() {
  if command -v sing-box >/dev/null 2>&1; then
    ok "sing-box уже установлен: $(sing-box version 2>/dev/null | head -n1 || true)"
    return 0
  fi
  local url tmp bin ver
  url="${SINGBOX_URL:-https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/sing-box-${SINGBOX_VERSION}-linux-${ARCH}.tar.gz}"
  tmp="$(mktemp -d)"
  if fetch "$url" "$tmp/sb.tgz" 2>>"$LOG_FILE" && tar -xzf "$tmp/sb.tgz" -C "$tmp" >>"$LOG_FILE" 2>&1; then
    bin="$(find "$tmp" -type f -name sing-box | head -n1 || true)"
    if [ -n "$bin" ]; then
      install -m 0755 "$bin" /usr/local/bin/sing-box
      ver="$(/usr/local/bin/sing-box version 2>/dev/null | head -n1 || true)"
      ok "sing-box установлен: ${ver:-v$SINGBOX_VERSION}"
      rm -rf "$tmp"
      return 0
    fi
  fi
  rm -rf "$tmp"
  warn "Не удалось скачать sing-box v$SINGBOX_VERSION ($url)."
  warn "Установите его вручную в /usr/local/bin/sing-box или задайте SINGBOX_URL и повторите установку."
  return 0
}

install_wireguard() {
  if command -v wg >/dev/null 2>&1 && command -v ip >/dev/null 2>&1; then
    ok "WireGuard уже установлен: $(wg --version 2>/dev/null | head -n1 || true)"
  else
    if pkg_install wireguard-tools iproute2 iptables 2>/dev/null || pkg_install wireguard-tools iproute iptables 2>/dev/null; then
      ok "WireGuard-утилиты установлены (wg, ip, iptables)"
    else
      warn "Не удалось установить wireguard-tools/iptables — WireGuard может не заработать."
    fi
  fi
  # Маршрутизация и NAT для клиентов WireGuard.
  cat >/etc/sysctl.d/99-flame-wireguard.conf <<'EOF'
# Flame: маршрутизация трафика клиентов WireGuard
net.ipv4.ip_forward=1
EOF
  sysctl -q -p /etc/sysctl.d/99-flame-wireguard.conf >>"$LOG_FILE" 2>&1 || true
}

install_sstp() {
  if command -v sstpd >/dev/null 2>&1; then
    ok "sstpd уже установлен: $(command -v sstpd)"
    return 0
  fi
  pkg_install python3 python3-venv python3-pip ppp openssl >>"$LOG_FILE" 2>&1 || \
    pkg_install python3 python3-pip ppp openssl >>"$LOG_FILE" 2>&1 || \
    warn "Не удалось установить пакеты python3/ppp (пробую продолжить)"
  local venv="$INSTALL_DIR/sstp-venv"
  if command -v python3 >/dev/null 2>&1; then
    if [ ! -x "$venv/bin/pip" ]; then
      python3 -m venv "$venv" >>"$LOG_FILE" 2>&1 || warn "Не удалось создать venv для SSTP"
    fi
    if [ -x "$venv/bin/pip" ]; then
      "$venv/bin/pip" install --quiet --disable-pip-version-check sstp-server >>"$LOG_FILE" 2>&1 || \
        warn "Не удалось установить sstp-server через pip"
    fi
  fi
  if [ -x "$venv/bin/sstpd" ]; then
    ln -sf "$venv/bin/sstpd" /usr/local/bin/sstpd
    ok "sstpd установлен: /usr/local/bin/sstpd"
  elif command -v sstpd >/dev/null 2>&1; then
    ok "sstpd найден: $(command -v sstpd)"
  else
    warn "sstpd не установлен — протокол SSTP будет недоступен (остальные протоколы работают)."
    warn "Подробности в $LOG_FILE. Можно установить позже: apt install python3-venv ppp && pip install sstp-server"
  fi
}

install_node_deps() {
  step "Установка компонентов ноды (sing-box, WireGuard, SSTP)"
  install_singbox
  if [ "$NO_WIREGUARD" = "1" ]; then
    ok "WireGuard пропущен (--no-wireguard)"
  else
    install_wireguard
  fi
  if [ "$NO_SSTP" = "1" ]; then
    ok "SSTP пропущен (--no-sstp)"
  else
    install_sstp
  fi
}

# ---------- выбор режима ----------

choose_mode() {
  [ -n "$MODE" ] && return 0
  if ! can_prompt; then
    MODE="panel-node"
    return 0
  fi
  local choice=""
  {
    printf '\n%sЧто установить на этот сервер?%s\n' "$C_BOLD$C_ACCENT" "$C_RESET"
    printf '  1) Панель + нода  — всё на одном сервере (рекомендуется)\n'
    printf '  2) Только панель  — панель управления, ноды подключаются отдельно\n'
    printf '  3) Только нода    — сервер-нода для существующей панели\n'
  } >/dev/tty
  while :; do
    ask choice "Вариант" "1"
    case "$choice" in
      1) MODE="panel-node"; return 0 ;;
      2) MODE="panel"; return 0 ;;
      3) MODE="node"; return 0 ;;
      *) warn "Введите 1, 2 или 3" ;;
    esac
  done
}

# ---------- общие поля панели ----------

collect_panel_fields() {
  local with_node="$1" base default_sub default_node
  step "Параметры панели"

  ask_domain ADMIN_DOMAIN "Домен панели (A-запись должна указывать на этот сервер)" "--admin-domain"

  # Разумные значения по умолчанию для домена подписок и ноды.
  base="${ADMIN_DOMAIN#panel.}"
  if [ "$base" != "$ADMIN_DOMAIN" ]; then
    default_sub="sub.$base"; default_node="node.$base"
  else
    default_sub="sub.$ADMIN_DOMAIN"; default_node="node.$ADMIN_DOMAIN"
  fi

  if [ -z "$SUB_DOMAIN" ]; then
    ask SUB_DOMAIN "Домен подписок (можно указать тот же, что и домен панели)" "$default_sub"
  fi
  ask_domain SUB_DOMAIN "Домен подписок" "--sub-domain" "$default_sub"

  if [ "$with_node" = "1" ]; then
    if [ -z "$NODE_DOMAIN" ]; then
      ask NODE_DOMAIN "Домен ноды (A-запись должна указывать на этот сервер)" "$default_node"
    fi
    ask_domain NODE_DOMAIN "Домен ноды" "--node-domain" "$default_node"
  else
    NODE_DOMAIN=""
  fi

  if [ -z "$ACME_EMAIL" ]; then
    ask ACME_EMAIL "Email для Let's Encrypt (ACME)" "admin@$ADMIN_DOMAIN"
  fi
  case "$ACME_EMAIL" in
    *@*.*) ;;
    *) warn "Email '${ACME_EMAIL}' выглядит некорректным — Let's Encrypt может отказать в выпуске сертификата." ;;
  esac

  if [ -z "$ADMIN_USER" ]; then
    ask ADMIN_USER "Логин администратора панели" "admin"
  fi
  if [ -z "$ADMIN_PASSWORD" ]; then
    ask_secret ADMIN_PASSWORD "Пароль администратора (Enter — сгенерировать автоматически)"
    if [ -z "$ADMIN_PASSWORD" ]; then
      ADMIN_PASSWORD="$(gen_secret 10)"
    fi
  fi
  if [ "${#ADMIN_PASSWORD}" -lt 8 ]; then
    warn "Пароль короче 8 символов — рекомендуется более длинный. Генерирую случайный."
    ADMIN_PASSWORD="$(gen_secret 10)"
  fi
}

# ---------- установка панели ----------

# install_panel_binary устанавливает flame, публикует бинарники в BIN_DIR
# (для /download/) и копирует flame-node, если он есть рядом. При повторной
# установке допускается уже установленный /usr/local/bin/flame.
install_panel_binary() {
  local src nsrc
  if src="$(resolve_binary "flame-linux-$ARCH" "flame-linux-$ARCH")"; then
    step "Установка бинарника панели"
    mkdir -p "$INSTALL_DIR" "$BIN_DIR" "$DATA_DIR" "$ETC_DIR"
    install -m 0755 "$src" /usr/local/bin/flame
    case "$src" in /tmp/*|"${TMPDIR:-/tmp}"/*) rm -f "$src" ;; esac
    cp -f /usr/local/bin/flame "$BIN_DIR/flame-linux-$ARCH"
    chmod 0755 "$BIN_DIR/flame-linux-$ARCH"
    ok "Панель установлена: /usr/local/bin/flame"
  elif [ -x /usr/local/bin/flame ]; then
    step "Используется уже установленный бинарник панели"
    mkdir -p "$INSTALL_DIR" "$BIN_DIR" "$DATA_DIR" "$ETC_DIR"
    cp -f /usr/local/bin/flame "$BIN_DIR/flame-linux-$ARCH"
    chmod 0755 "$BIN_DIR/flame-linux-$ARCH"
    ok "Бинарник панели: /usr/local/bin/flame (уже установлен)"
  else
    die "Не найден бинарник flame-linux-$ARCH: его нет рядом с установщиком, а скачать из релиза GitHub не удалось. Запустите install.sh из каталога релиза, укажите --bin-base URL или настройте DEFAULT_BIN_BASE в install.sh."
  fi
  if nsrc="$(resolve_binary "flame-node-linux-$ARCH" "flame-node-linux-$ARCH")"; then
    cp -f "$nsrc" "$BIN_DIR/flame-node-linux-$ARCH"
    chmod 0755 "$BIN_DIR/flame-node-linux-$ARCH"
    case "$nsrc" in /tmp/*|"${TMPDIR:-/tmp}"/*) rm -f "$nsrc" ;; esac
    ok "Бинарник ноды опубликован для удалённых нод: /download/flame-node-linux-$ARCH"
  else
    warn "Бинарник flame-node-linux-$ARCH не найден — удалённые ноды не смогут скачать его с панели (положите файл в $BIN_DIR или используйте --bin-base)."
  fi
}

url_suffix() { if [ "$1" = "443" ] || [ -z "$1" ]; then printf ''; else printf ':%s' "$1"; fi; }

# ---------- режим: панель + нода ----------

run_panel_node() {
  step "Режим установки: Панель + нода (один сервер)"
  ensure_base_tools
  collect_panel_fields 1

  if [ -z "$HTTPS_PORT" ]; then HTTPS_PORT="2053"; fi
  case "$HTTPS_PORT" in ''|*[!0-9]*) die "Некорректный --https-port: $HTTPS_PORT" ;; esac
  [ "$HTTPS_PORT" -ge 1 ] && [ "$HTTPS_PORT" -le 65535 ] || die "Некорректный --https-port: $HTTPS_PORT"

  local panel_url sub_url sub_port node_token
  panel_url="https://${ADMIN_DOMAIN}$(url_suffix "$HTTPS_PORT")"
  sub_url="https://${SUB_DOMAIN}$(url_suffix "$HTTPS_PORT")"
  sub_port=""
  [ "$HTTPS_PORT" = "443" ] || sub_port="$HTTPS_PORT"
  node_token="$(gen_secret 32)"

  install_panel_binary

  step "Запись конфигурации"
  mkdir -p "$ETC_DIR" "$DATA_DIR" "$NODE_DATA_DIR" "$INSTALL_DIR"
  chmod 0750 "$DATA_DIR" "$NODE_DATA_DIR" 2>/dev/null || true
  write_env_file "$ETC_DIR/panel.env" \
    "# --- Основное ---" \
    "$(env_line FLAME_DATA_DIR "$DATA_DIR")" \
    "$(env_line FLAME_BIN_DIR "$BIN_DIR")" \
    "# --- HTTPS / ACME (порт 80 занят только HTTP-01 и редиректом) ---" \
    "$(env_line FLAME_ACME "true")" \
    "$(env_line FLAME_ACME_EMAIL "$ACME_EMAIL")" \
    "$(env_line FLAME_ACME_STAGING "$ACME_STAGING")" \
    "$(env_line FLAME_HTTP_ADDR ":80")" \
    "$(env_line FLAME_HTTPS_ADDR ":${HTTPS_PORT}")" \
    "# --- Домены ---" \
    "$(env_line FLAME_DOMAIN "$ADMIN_DOMAIN")" \
    "$(env_line FLAME_SUB_DOMAIN "$SUB_DOMAIN")" \
    "$(env_line FLAME_NODE_DOMAIN "$NODE_DOMAIN")" \
    "# --- Адреса для ссылок и подписок ---" \
    "$(env_line FLAME_PANEL_URL "$panel_url")" \
    "$(env_line FLAME_SUB_URL "$sub_url")" \
    "$(env_line FLAME_SUB_PORT "$sub_port")" \
    "# --- Первый администратор (используется только при первом запуске) ---" \
    "$(env_line FLAME_ADMIN_USER "$ADMIN_USER")" \
    "$(env_line FLAME_ADMIN_PASSWORD "$ADMIN_PASSWORD")" \
    "# --- Локальная нода (создастся при первом запуске панели) ---" \
    "$(env_line FLAME_BOOTSTRAP_NODE_TOKEN "$node_token")" \
    "$(env_line FLAME_BOOTSTRAP_NODE_NAME "local")"
  ok "Файл настроек панели: $ETC_DIR/panel.env"

  write_env_file "$ETC_DIR/node.env" \
    "# Локальная нода. Токен выдан панелью при начальной настройке." \
    "$(env_line FLAME_PANEL_URL "$panel_url")" \
    "$(env_line FLAME_NODE_TOKEN "$node_token")" \
    "$(env_line FLAME_NODE_DATA_DIR "$NODE_DATA_DIR")" \
    "$(env_line FLAME_NODE_CERT_DOMAIN "$NODE_DOMAIN")" \
    "$(env_line FLAME_NODE_ACME "false")" \
    "$(env_line FLAME_NODE_NO_WIREGUARD "$(bool_str "$NO_WIREGUARD")")" \
    "$(env_line FLAME_NODE_NO_SSTP "$(bool_str "$NO_SSTP")")"
  ok "Файл настроек ноды: $ETC_DIR/node.env"

  write_panel_unit
  write_node_unit
  ok "Службы systemd: flame.service, flame-node.service"

  install_node_deps

  # Бинарник ноды для локальной службы.
  local nsrc
  if [ -x "$BIN_DIR/flame-node-linux-$ARCH" ]; then
    install -m 0755 "$BIN_DIR/flame-node-linux-$ARCH" /usr/local/bin/flame-node
  elif nsrc="$(resolve_node_binary)"; then
    install -m 0755 "$nsrc" /usr/local/bin/flame-node
    case "$nsrc" in /tmp/*|"${TMPDIR:-/tmp}"/*) rm -f "$nsrc" ;; esac
  else
    warn "Бинарник flame-node не найден — локальная нода не будет установлена. Установите flame-node в /usr/local/bin/flame-node и выполните: systemctl enable --now flame-node"
  fi
  if [ -x /usr/local/bin/flame-node ]; then
    ok "Агент ноды установлен: /usr/local/bin/flame-node"
  fi

  step "Запуск служб"
  start_service flame
  if [ -x /usr/local/bin/flame-node ]; then
    start_service flame-node
  fi

  print_panel_summary 1 "$panel_url" "$sub_url"
}

# ---------- режим: только панель ----------

run_panel_only() {
  step "Режим установки: Только панель"
  ensure_base_tools
  collect_panel_fields 0

  if [ -z "$HTTPS_PORT" ]; then HTTPS_PORT="443"; fi
  case "$HTTPS_PORT" in ''|*[!0-9]*) die "Некорректный --https-port: $HTTPS_PORT" ;; esac
  [ "$HTTPS_PORT" -ge 1 ] && [ "$HTTPS_PORT" -le 65535 ] || die "Некорректный --https-port: $HTTPS_PORT"

  local panel_url sub_url sub_port
  panel_url="https://${ADMIN_DOMAIN}$(url_suffix "$HTTPS_PORT")"
  sub_url="https://${SUB_DOMAIN}$(url_suffix "$HTTPS_PORT")"
  sub_port=""
  [ "$HTTPS_PORT" = "443" ] || sub_port="$HTTPS_PORT"

  install_panel_binary

  step "Запись конфигурации"
  mkdir -p "$ETC_DIR" "$DATA_DIR"
  chmod 0750 "$DATA_DIR" 2>/dev/null || true
  write_env_file "$ETC_DIR/panel.env" \
    "# --- Основное ---" \
    "$(env_line FLAME_DATA_DIR "$DATA_DIR")" \
    "$(env_line FLAME_BIN_DIR "$BIN_DIR")" \
    "# --- HTTPS / ACME (порт 80 занят только HTTP-01 и редиректом) ---" \
    "$(env_line FLAME_ACME "true")" \
    "$(env_line FLAME_ACME_EMAIL "$ACME_EMAIL")" \
    "$(env_line FLAME_ACME_STAGING "$ACME_STAGING")" \
    "$(env_line FLAME_HTTP_ADDR ":80")" \
    "$(env_line FLAME_HTTPS_ADDR ":${HTTPS_PORT}")" \
    "# --- Домены ---" \
    "$(env_line FLAME_DOMAIN "$ADMIN_DOMAIN")" \
    "$(env_line FLAME_SUB_DOMAIN "$SUB_DOMAIN")" \
    "# --- Адреса для ссылок и подписок ---" \
    "$(env_line FLAME_PANEL_URL "$panel_url")" \
    "$(env_line FLAME_SUB_URL "$sub_url")" \
    "$(env_line FLAME_SUB_PORT "$sub_port")" \
    "# --- Первый администратор (используется только при первом запуске) ---" \
    "$(env_line FLAME_ADMIN_USER "$ADMIN_USER")" \
    "$(env_line FLAME_ADMIN_PASSWORD "$ADMIN_PASSWORD")"
  ok "Файл настроек панели: $ETC_DIR/panel.env"

  write_panel_unit
  ok "Служба systemd: flame.service"

  step "Запуск службы"
  start_service flame

  print_panel_summary 0 "$panel_url" "$sub_url"
}

print_panel_summary() {
  local with_node="$1" panel_url="$2" sub_url="$3" node_part="" cert_hint
  if [ "$with_node" = "1" ]; then node_part=", ноды"; fi
  printf '\n%s%s  Установка завершена!  %s\n\n' "$C_GREEN" "$C_BOLD" "$C_RESET"
  printf '  %sПанель:%s           %s\n' "$C_BOLD" "$C_RESET" "$panel_url"
  printf '  %sПодписки:%s        %s\n' "$C_BOLD" "$C_RESET" "$sub_url"
  printf '  %sЛогин:%s           %s\n' "$C_BOLD" "$C_RESET" "$ADMIN_USER"
  printf '  %sПароль:%s          %s\n' "$C_BOLD" "$C_RESET" "$ADMIN_PASSWORD"
  printf '  %sНастройки:%s       %s/panel.env (права 0600)\n' "$C_BOLD" "$C_RESET" "$ETC_DIR"
  say ""
  say "  Дальше:"
  say "   1. Убедитесь, что DNS-записи A/AAAA доменов панели, подписок${node_part} указывают на этот сервер."
  say "   2. Откройте $panel_url — сертификат Let's Encrypt выпустится автоматически при первом обращении."
  say "      Для выпуска сертификата порт 80/tcp должен быть свободен и доступен из интернета."
  if [ "$with_node" = "1" ]; then
    say "   3. Локальная нода уже запущена и подключится к панели автоматически (нужна DNS-запись домена ноды)."
    say "      Занятые порты ноды: 443/tcp (VLESS Reality), 8443/tcp+udp (Trojan/Hysteria2), 1080/tcp (SOCKS), 51820/udp (WireGuard)."
  else
    say "   3. Чтобы добавить ноду: Панель -> Ноды -> «Добавить ноду», затем выполните выданную команду на сервере ноды."
  fi
  if [ "$with_node" = "1" ]; then
    say "   4. Управление: systemctl status flame flame-node; журналы: journalctl -u flame -f, journalctl -u flame-node -f"
  else
    say "   4. Управление: systemctl status flame; журнал: journalctl -u flame -f"
  fi
  say "   5. Смените пароль администратора в панели (Профиль -> Изменить пароль) и удалите FLAME_ADMIN_PASSWORD из $ETC_DIR/panel.env."
  printf '\n%s  Пароль и токены сохранены только в файлах настроек (0600) — сохраните их в надёжном месте.%s\n\n' "$C_DIM" "$C_RESET"
}

# ---------- режим: только нода ----------

collect_node_fields() {
  step "Параметры ноды"
  while :; do
    PANEL_URL="${PANEL_URL%/}"
    if [ -z "$PANEL_URL" ]; then
      ask PANEL_URL "URL панели (например, https://panel.example.com:2053)" ""
      PANEL_URL="${PANEL_URL%/}"
    fi
    case "$PANEL_URL" in
      http://*|https://*) break ;;
    esac
    warn "URL панели должен начинаться с http:// или https://"
    can_prompt || die "Некорректный --panel-url: '$PANEL_URL'"
    PANEL_URL=""
  done

  while :; do
    if [ -z "$NODE_TOKEN" ]; then
      ask NODE_TOKEN "Токен ноды (панель -> Ноды -> Добавить ноду)" ""
    fi
    [ -n "$NODE_TOKEN" ] && break
    warn "Токен ноды обязателен"
    can_prompt || die "Не указан токен ноды (--token)"
  done

  ask_domain NODE_DOMAIN "Домен ноды (A-запись должна указывать на этот сервер)" "--node-domain"

  if [ -z "$ACME_EMAIL" ]; then
    ask ACME_EMAIL "Email для Let's Encrypt (ACME)" "admin@$NODE_DOMAIN"
  fi
}

run_node_only() {
  step "Режим установки: Только нода"
  ensure_base_tools
  collect_node_fields

  install_node_deps

  step "Установка агента ноды"
  local src
  if ! src="$(resolve_node_binary)"; then
    die "Не удалось получить бинарник flame-node-linux-$ARCH. Проверьте доступность панели ($PANEL_URL), положите flame-node-linux-$ARCH рядом с установщиком (--bin-src DIR) или укажите --bin-base URL релиза."
  fi
  install -m 0755 "$src" /usr/local/bin/flame-node
  case "$src" in /tmp/*|"${TMPDIR:-/tmp}"/*) rm -f "$src" ;; esac
  ok "Агент ноды установлен: /usr/local/bin/flame-node"

  step "Запись конфигурации"
  mkdir -p "$ETC_DIR" "$NODE_DATA_DIR"
  chmod 0750 "$NODE_DATA_DIR" 2>/dev/null || true
  write_env_file "$ETC_DIR/node.env" \
    "# Нода Flame. Файл создан установщиком; токен можно перевыпустить в панели." \
    "$(env_line FLAME_PANEL_URL "$PANEL_URL")" \
    "$(env_line FLAME_NODE_TOKEN "$NODE_TOKEN")" \
    "$(env_line FLAME_NODE_DATA_DIR "$NODE_DATA_DIR")" \
    "$(env_line FLAME_NODE_CERT_DOMAIN "$NODE_DOMAIN")" \
    "$(env_line FLAME_NODE_ACME "$NODE_ACME")" \
    "$(env_line FLAME_NODE_ACME_EMAIL "$ACME_EMAIL")" \
    "$(env_line FLAME_NODE_ACME_PORT "$NODE_ACME_PORT")" \
    "$(env_line FLAME_NODE_INSECURE "$NODE_INSECURE")" \
    "$(env_line FLAME_NODE_NO_WIREGUARD "$(bool_str "$NO_WIREGUARD")")" \
    "$(env_line FLAME_NODE_NO_SSTP "$(bool_str "$NO_SSTP")")"
  ok "Файл настроек ноды: $ETC_DIR/node.env"

  write_node_unit
  ok "Служба systemd: flame-node.service"

  step "Запуск службы"
  start_service flame-node

  if [ "$NODE_ACME" = "true" ]; then
    cert_hint="выпускается нодой самостоятельно через ACME (порт 80/tcp должен быть свободен)"
  else
    cert_hint="получается с панели"
  fi
  printf '\n%s%s  Нода установлена!  %s\n\n' "$C_GREEN" "$C_BOLD" "$C_RESET"
  printf '  %sПанель:%s        %s\n' "$C_BOLD" "$C_RESET" "$PANEL_URL"
  printf '  %sДомен ноды:%s    %s\n' "$C_BOLD" "$C_RESET" "$NODE_DOMAIN"
  printf '  %sНастройки:%s     %s/node.env (права 0600)\n' "$C_BOLD" "$C_RESET" "$ETC_DIR"
  printf '  %sСертификат:%s    %s\n' "$C_BOLD" "$C_RESET" "$cert_hint"
  say ""
  say "  Нода появится в панели онлайн в течение ~10 секунд после запуска."
  say "  Журнал: journalctl -u flame-node -f"
  say "  Занятые порты: 443/tcp (VLESS Reality), 8443/tcp+udp (Trojan/Hysteria2), 1080/tcp (SOCKS), 51820/udp (WireGuard)."
  say ""
}

# ---------- разбор аргументов ----------

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --panel-plus-node|--panel-and-node) MODE="panel-node"; shift ;;
      --panel-only) MODE="panel"; shift ;;
      --node-only) MODE="node"; shift ;;
      --admin-domain) [ "$#" -ge 2 ] || die "--admin-domain требует значение"; ADMIN_DOMAIN="$2"; shift 2 ;;
      --admin-domain=*) ADMIN_DOMAIN="${1#*=}"; shift ;;
      --sub-domain) [ "$#" -ge 2 ] || die "--sub-domain требует значение"; SUB_DOMAIN="$2"; shift 2 ;;
      --sub-domain=*) SUB_DOMAIN="${1#*=}"; shift ;;
      --node-domain) [ "$#" -ge 2 ] || die "--node-domain требует значение"; NODE_DOMAIN="$2"; shift 2 ;;
      --node-domain=*) NODE_DOMAIN="${1#*=}"; shift ;;
      --acme-email) [ "$#" -ge 2 ] || die "--acme-email требует значение"; ACME_EMAIL="$2"; shift 2 ;;
      --acme-email=*) ACME_EMAIL="${1#*=}"; shift ;;
      --admin-user) [ "$#" -ge 2 ] || die "--admin-user требует значение"; ADMIN_USER="$2"; shift 2 ;;
      --admin-user=*) ADMIN_USER="${1#*=}"; shift ;;
      --admin-password) [ "$#" -ge 2 ] || die "--admin-password требует значение"; ADMIN_PASSWORD="$2"; shift 2 ;;
      --admin-password=*) ADMIN_PASSWORD="${1#*=}"; shift ;;
      --panel-url) [ "$#" -ge 2 ] || die "--panel-url требует значение"; PANEL_URL="$2"; shift 2 ;;
      --panel-url=*) PANEL_URL="${1#*=}"; shift ;;
      --token) [ "$#" -ge 2 ] || die "--token требует значение"; NODE_TOKEN="$2"; shift 2 ;;
      --token=*) NODE_TOKEN="${1#*=}"; shift ;;
      --https-port) [ "$#" -ge 2 ] || die "--https-port требует значение"; HTTPS_PORT="$2"; shift 2 ;;
      --https-port=*) HTTPS_PORT="${1#*=}"; shift ;;
      --acme-port) [ "$#" -ge 2 ] || die "--acme-port требует значение"; NODE_ACME_PORT="$2"; shift 2 ;;
      --acme-port=*) NODE_ACME_PORT="${1#*=}"; shift ;;
      --acme-staging) ACME_STAGING="true"; shift ;;
      --bin-base) [ "$#" -ge 2 ] || die "--bin-base требует значение"; BIN_BASE="$2"; shift 2 ;;
      --bin-base=*) BIN_BASE="${1#*=}"; shift ;;
      --bin-src) [ "$#" -ge 2 ] || die "--bin-src требует значение"; FLAME_BIN_SRC="$2"; shift 2 ;;
      --bin-src=*) FLAME_BIN_SRC="${1#*=}"; shift ;;
      --no-wireguard) NO_WIREGUARD=1; shift ;;
      --no-sstp) NO_SSTP=1; shift ;;
      --no-node-acme) NODE_ACME="false"; shift ;;
      --insecure) NODE_INSECURE="true"; shift ;;
      --non-interactive|--yes|-y) NON_INTERACTIVE=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "Неизвестный параметр: $1 (справка: --help)" ;;
    esac
  done
}

main() {
  parse_args "$@"
  [ "$(id -u)" -eq 0 ] || die "Запустите установщик от имени root (sudo)."
  detect_arch
  detect_script_dir

  say ""
  say "${C_BOLD}${C_ACCENT}  Flame VPN${C_RESET} — установщик v${FLAME_INSTALLER_VERSION} (${ARCH})"
  say "  Журнал установки: ${LOG_FILE}"

  choose_mode

  case "$MODE" in
    panel-node) run_panel_node ;;
    panel)      run_panel_only ;;
    node)       run_node_only ;;
    *) die "Неизвестный режим установки: $MODE" ;;
  esac
}

main "$@"
