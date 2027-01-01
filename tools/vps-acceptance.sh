#!/usr/bin/env bash
# Приёмочная проверка нового VPS (профиль FirstByte + проверки по SSH/URL).
# Требования к локальной машине: bash, ssh, curl; для TLS-проверки — openssl.
# Запуск: ./tools/vps-acceptance.sh --help

set -u

VERSION="1.0.0"
TARGET=""
SSH_PORT="22"
URL=""
STRICT="0"

usage() {
  cat <<EOF
vps-acceptance.sh $VERSION — приёмочная проверка VPS перед оплатой длинного периода.

Команды:
  precheck                 Проверить публичные страницы FirstByte (KVM, образы, ISO, IPv6,
                           Backup FTP, ДЦ, условия аренды). Ничего не заказывает и не меняет.
  remote [user@]host       Проверить VPS по SSH: ОС, cloud-init, KVM, IPv6, SSH, firewall,
                           открытые порты, автообновления. Нужен вход по ключу (BatchMode).
  url https://host/        Проверить TLS, редирект HTTP->HTTPS, HSTS и заголовки безопасности.
  all [user@]host          Выполнить precheck + remote + url (если передан --url).

Параметры:
  --port N                 SSH-порт (по умолчанию 22).
  --url URL                URL для проверки TLS/заголовков (для remote/all/url).
  --strict                 Считать предупреждения ошибкой (exit 1).
  -h, --help               Эта справка.

Примеры:
  ./tools/vps-acceptance.sh precheck
  ./tools/vps-acceptance.sh remote deploy@203.0.113.10 --url https://sub.example.ru/
  ./tools/vps-acceptance.sh all deploy@203.0.113.10 --url https://sub.example.ru/

Важно: precheck проверяет только публичные страницы провайдера. Свежесть образа,
реальный KVM/cloud-init, IPv6, rescue/snapshot/ISO и Backup FTP подтверждаются только
на арендованном VPS. У FirstByte минимальный срок аренды — 1 месяц, поэтому берите
1 месяц для приёмки, а не год.
EOF
}

# ---------------------------------------------------------------------------
# Общие helpers для локальных проверок
# ---------------------------------------------------------------------------
LOCAL_PASS=0
LOCAL_WARN=0
LOCAL_FAIL=0

l_pass() { printf '[PASS] %s\n' "$*"; LOCAL_PASS=$((LOCAL_PASS + 1)); }
l_warn() { printf '[WARN] %s\n' "$*"; LOCAL_WARN=$((LOCAL_WARN + 1)); }
l_fail() { printf '[FAIL] %s\n' "$*"; LOCAL_FAIL=$((LOCAL_FAIL + 1)); }
l_info() { printf '[INFO] %s\n' "$*"; }

local_summary() {
  printf '\n== Итог ==\nПройдено: %d, предупреждений: %d, ошибок: %d\n' \
    "$LOCAL_PASS" "$LOCAL_WARN" "$LOCAL_FAIL"
  if [ "$LOCAL_FAIL" -gt 0 ]; then
    return 1
  fi
  if [ "$STRICT" = "1" ] && [ "$LOCAL_WARN" -gt 0 ]; then
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Первый режим: публичная проверка FirstByte до покупки
# ---------------------------------------------------------------------------
fetch_page() {
  curl -fsSL --max-time 25 --retry 2 -A "vps-acceptance/$VERSION" "$1" 2>/dev/null || true
}

precheck_firstbyte() {
  LOCAL_PASS=0
  LOCAL_WARN=0
  LOCAL_FAIL=0
  printf '== FirstByte: проверка публичных страниц (до покупки) ==\n'
  if ! command -v curl >/dev/null 2>&1; then
    l_fail "curl не найден: установите curl и повторите"
    local_summary
    return $?
  fi

  local home vps
  home=$(fetch_page "https://firstbyte.ru/")
  vps=$(fetch_page "https://firstbyte.ru/vps-vds/kvm-ssd/")
  if [ -z "$vps" ]; then
    l_fail "не удалось загрузить https://firstbyte.ru/vps-vds/kvm-ssd/"
    local_summary
    return $?
  fi
  if [ -z "$home" ]; then
    l_warn "не удалось загрузить главную страницу FirstByte; часть проверок пропущена"
  fi

  # Виртуализация и площадка
  if printf '%s' "$vps" | grep -qi 'KVM'; then
    l_pass "KVM заявлен на странице тарифов"
  else
    l_fail "на странице тарифов не найден KVM — уточнить тип виртуализации у поддержки"
  fi
  if printf '%s' "$home$vps" | grep -qi 'DataPro\|Москва'; then
    l_pass "площадка в Москве / ДЦ DataPro указана"
  else
    l_warn "не удалось подтвердить московскую площадку по странице"
  fi
  if printf '%s' "$home$vps" | grep -qi 'First Server S\.L\.'; then
    l_warn "юрлицо First Server S.L. (Испания), ДЦ в Москве: для ПДн граждан РФ запросите письменное подтверждение размещения и условия договора"
  fi

  # Образы ОС
  if printf '%s' "$vps" | grep -qi 'Ubuntu 24\.04'; then
    l_pass "Ubuntu 24.04 LTS есть в списке автоустановки"
  else
    l_warn "Ubuntu 24.04 не найден в списке — проверить наличие LTS-образа в биллинге"
  fi
  if printf '%s' "$vps" | grep -qi 'Ubuntu 26\.04'; then
    l_pass "Ubuntu 26.04 LTS есть в списке"
  else
    l_warn "Ubuntu 26.04 не указана в списке тарифов — уточните у поддержки самый свежий LTS-образ"
  fi
  if printf '%s' "$vps" | grep -qi 'Debian 12'; then
    l_pass "Debian 12 есть в списке"
  else
    l_warn "Debian 12 не найден в списке"
  fi
  if printf '%s' "$vps" | grep -qi 'Debian 13'; then
    l_pass "Debian 13 есть в списке"
  else
    l_warn "Debian 13 не указана — уточните актуальную stable-версию Debian"
  fi
  if printf '%s' "$vps" | grep -qi 'cloud-init\|cloud image\|cloud-image'; then
    l_pass "cloud-init / cloud-образ упомянут"
  else
    l_warn "cloud-init явно не упомянут: после покупки проверить cloud-init status --long"
  fi

  # Свой ISO
  if printf '%s' "$vps" | grep -qi 'собственный ISO\|vds-iso-image\|ISO-образ'; then
    l_pass "загрузка собственного ISO образа заявлена"
  else
    l_warn "не найден признак загрузки собственного ISO — уточнить у поддержки"
  fi

  # IPv6
  if printf '%s' "$home$vps" | grep -qi 'IPv6'; then
    if printf '%s' "$home" | grep -qi 'ipv6proxygen\|IPv6 proxy\|proxy-instruction'; then
      l_warn "IPv6 READY есть, но на сайте это похоже на proxy-инструкцию: после покупки проверить наличие нативного глобального IPv6"
    else
      l_pass "IPv6 упомянут; после покупки проверить нативный адрес командой ip -6"
    fi
  else
    l_warn "IPv6 на страницах не найден — уточнить у поддержки"
  fi

  # Бэкап и защита
  if printf '%s' "$vps" | grep -qi 'Backup FTP'; then
    l_pass "бесплатный Backup FTP для клиентов заявлен (настраивается самостоятельно)"
  else
    l_warn "Backup FTP не найден на странице — уточните условия резервного копирования"
  fi
  if printf '%s' "$vps" | grep -qi 'AntiDDOS\|DDoS'; then
    l_pass "AntiDDoS заявлен"
  else
    l_warn "AntiDDoS не найден на странице"
  fi

  # Сроки и API
  if printf '%s' "$vps" | grep -qi 'минимальный срок аренды\|от 30 дней\|1 месяц'; then
    l_warn "минимальный срок аренды 1 месяц: берите 1 месяц на приёмку, не год; возврат средств — после минимального срока"
  else
    l_warn "минимальный срок аренды не найден явно — уточните до оплаты"
  fi
  if printf '%s' "$vps" | grep -qi 'тестовым периодом\|тестовый период'; then
    l_pass "упомянут тестовый период — уточните условия у поддержки"
  fi
  if printf '%s' "$home$vps" | grep -qi 'OpenStack\|API'; then
    l_warn "OpenStack/API упоминается, но публичный API для автоматизации заказа/снапшотов не описан: уточните у поддержки (панель BILLmanager)"
  else
    l_warn "публичный API не описан: автоматизация создания/снапшотов/rescue только через BILLmanager или вручную — уточните у поддержки"
  fi
  if printf '%s' "$vps" | grep -qi 'snapshot\|снапшот\|резервн'; then
    l_info "резервное копирование/снапшоты упомянуты на странице; проверьте доступность через API/панель после покупки"
  fi

  l_info "вывод: до оплаты года арендуйте минимальный срок и выполните remote-проверку"
  local_summary
}

# ---------------------------------------------------------------------------
# Второй режим: проверки внутри VPS по SSH
# ---------------------------------------------------------------------------
remote_probe() {
  local target="$1" port="$2"
  ssh -o BatchMode=yes -o ConnectTimeout=12 -o StrictHostKeyChecking=accept-new \
    -p "$port" "$target" 'bash -s' <<'REMOTE'
set -u
PASS=0
WARN=0
FAIL=0
pass() { printf '[PASS] %s\n' "$*"; PASS=$((PASS + 1)); }
warn() { printf '[WARN] %s\n' "$*"; WARN=$((WARN + 1)); }
fail() { printf '[FAIL] %s\n' "$*"; FAIL=$((FAIL + 1)); }
info() { printf '[INFO] %s\n' "$*"; }

run_root() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
    return $?
  fi
  if command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
    sudo -n "$@"
    return $?
  fi
  return 126
}

printf '== VPS: приёмочная проверка по SSH ==\n'
info "хост: $(hostname 2>/dev/null || echo '?'), ядро: $(uname -r 2>/dev/null || echo '?')"
if [ -r /proc/meminfo ]; then
  mem_mb=$(awk '/MemTotal/ {printf "%.0f", $2 / 1024}' /proc/meminfo 2>/dev/null || echo '?')
  info "CPU: $(nproc 2>/dev/null || echo '?'), RAM: ${mem_mb} MiB"
fi
if command -v df >/dev/null 2>&1; then
  info "диск /: $(df -h / 2>/dev/null | awk 'NR==2 {print $2 " (свободно " $4 ")"}')"
fi

# --- ОС ---
if [ -r /etc/os-release ]; then
  os_id=$( . /etc/os-release 2>/dev/null; printf '%s' "${ID:-}" )
  os_ver=$( . /etc/os-release 2>/dev/null; printf '%s' "${VERSION_ID:-}" )
  os_name=$( . /etc/os-release 2>/dev/null; printf '%s' "${PRETTY_NAME:-}" )
  case "${os_id}:${os_ver}" in
    ubuntu:24.04|ubuntu:26.04|debian:12|debian:13)
      pass "ОС: ${os_name} (поддерживаемый LTS/stable)"
      ;;
    ubuntu:*)
      warn "ОС: ${os_name} — рекомендуется поддерживаемый Ubuntu LTS 24.04/26.04"
      ;;
    debian:*)
      warn "ОС: ${os_name} — рекомендуется Debian 12/13"
      ;;
    *)
      warn "ОС: ${os_name} — не в списке рекомендуемых (Ubuntu LTS/Debian stable)"
      ;;
  esac
else
  fail "не удалось прочитать /etc/os-release"
fi

# --- cloud-init ---
if command -v cloud-init >/dev/null 2>&1; then
  cver=$(cloud-init --version 2>/dev/null | head -n 1 || true)
  cstatus=$(cloud-init status --long 2>/dev/null || true)
  if printf '%s' "$cstatus" | grep -q 'status: done'; then
    pass "cloud-init: ${cver:-установлен}, status: done"
  elif printf '%s' "$cstatus" | grep -q 'status: error'; then
    fail "cloud-init: status error — смотрите /var/log/cloud-init-output.log"
  else
    warn "cloud-init: статус не done (возможно, ещё выполняется) — проверьте cloud-init status --long"
  fi
else
  warn "cloud-init не найден: образ без cloud-init, первичная настройка только вручную"
fi

# --- Виртуализация ---
if command -v systemd-detect-virt >/dev/null 2>&1; then
  virt=$(systemd-detect-virt 2>/dev/null || true)
  case "$virt" in
    kvm|qemu) pass "виртуализация: ${virt} (KVM)" ;;
    none) warn "systemd-detect-virt: none (похоже на bare metal или вложенная среда)" ;;
    *) fail "виртуализация: ${virt}, ожидается KVM" ;;
  esac
else
  warn "systemd-detect-virt недоступен — проверьте виртуализацию вручную"
fi

# --- IPv6 ---
if command -v ip >/dev/null 2>&1; then
  ipv6_addr=$(ip -6 addr show scope global 2>/dev/null | awk '/inet6/ {print $2; exit}')
  if [ -n "$ipv6_addr" ]; then
    pass "IPv6: есть глобальный адрес ${ipv6_addr}"
    if command -v curl >/dev/null 2>&1; then
      if curl -6 -fsS --max-time 7 https://ifconfig.co >/dev/null 2>&1; then
        pass "IPv6: исходящее соединение работает"
      else
        warn "IPv6: адрес есть, но curl -6 не прошёл (egress/таймаут/блокировка)"
      fi
    fi
  else
    fail "IPv6: глобального адреса нет (проверьте, выдан ли нативный IPv6; IPv6 READY у FirstByte может быть proxy)"
  fi
else
  warn "команда ip не найдена — проверьте IPv6 вручную"
fi

# --- Порты ---
if command -v ss >/dev/null 2>&1; then
  listen=$(ss -tulpn 2>/dev/null || true)
  if [ -n "$listen" ]; then
    exposed=$(printf '%s\n' "$listen" | grep -E '(0\.0\.0\.0|\*|\[::\]):(3306|5432|6379|27017|9200)\b' || true)
    if [ -n "$exposed" ]; then
      fail "БД/служба слушает на всех интерфейсах: $(printf '%s' "$exposed" | head -n 1)"
    else
      pass "БД/службы (3306/5432/6379/27017/9200) не слушают на всех интерфейсах"
    fi
    info "слушающих сокетов (ss -tulpn): $(printf '%s\n' "$listen" | wc -l)"
  else
    warn "ss -tulpn не вернул данных"
  fi
else
  warn "ss не найдена — проверьте открытые порты вручную"
fi

# --- SSH ---
sshd_bin=""
for candidate in /usr/sbin/sshd /usr/local/sbin/sshd; do
  if [ -x "$candidate" ]; then
    sshd_bin="$candidate"
    break
  fi
done
if [ -z "$sshd_bin" ]; then
  sshd_bin=$(command -v sshd 2>/dev/null || true)
fi
if [ -n "$sshd_bin" ]; then
  sshd_cfg=$(run_root "$sshd_bin" -T 2>/dev/null || true)
  if [ -n "$sshd_cfg" ]; then
    if printf '%s\n' "$sshd_cfg" | grep -qi '^permitrootlogin no'; then
      pass "SSH: PermitRootLogin no"
    else
      warn "SSH: PermitRootLogin не равен no"
    fi
    if printf '%s\n' "$sshd_cfg" | grep -qi '^passwordauthentication no'; then
      pass "SSH: PasswordAuthentication no"
    else
      warn "SSH: PasswordAuthentication не отключён"
    fi
    if printf '%s\n' "$sshd_cfg" | grep -qi '^pubkeyauthentication yes'; then
      pass "SSH: PubkeyAuthentication yes"
    else
      warn "SSH: вход по ключам не подтверждён"
    fi
  else
    warn "SSH: sshd -T недоступен без root/sudo — проверьте sshd_config вручную"
  fi
else
  warn "SSH: sshd не найден"
fi

# --- Firewall ---
if command -v ufw >/dev/null 2>&1; then
  ufw_status=$(run_root ufw status verbose 2>/dev/null || true)
  if printf '%s' "$ufw_status" | grep -qi 'Status: active'; then
    pass "ufw активен"
    if printf '%s' "$ufw_status" | grep -Eq '22/tcp[[:space:]]+ALLOW[[:space:]]+Anywhere'; then
      warn "ufw: 22/tcp открыт для Anywhere — ограничьте SSH своим IP или VPN"
    else
      pass "ufw: SSH не открыт для любого адреса"
    fi
    if printf '%s' "$ufw_status" | grep -qi 'Default: deny (incoming)'; then
      pass "ufw: входящие по умолчанию запрещены"
    else
      warn "ufw: политика входящих по умолчанию не deny"
    fi
  else
    warn "ufw не активен или нет прав на чтение статуса (после настройки: active, 22 только с вашего IP, 80/443)"
  fi
else
  warn "ufw не установлен — проверьте nftables/security groups провайдера"
fi

# --- Автообновления ---
if command -v dpkg-query >/dev/null 2>&1; then
  if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed'; then
    pass "unattended-upgrades установлен"
  else
    warn "unattended-upgrades не установлен"
  fi
fi
if command -v systemctl >/dev/null 2>&1; then
  if systemctl is-enabled --quiet unattended-upgrades 2>/dev/null || \
     systemctl is-enabled --quiet unattended-upgrades.service 2>/dev/null; then
    pass "сервис unattended-upgrades включён"
  else
    warn "сервис unattended-upgrades не включён — проверьте systemctl status apt-daily.timer"
  fi
fi

info "snapshot/rescue/custom ISO/Backup FTP и панель BILLmanager проверяются в личном кабинете вручную"
printf '\n== Итог ==\nПройдено: %d, предупреждений: %d, ошибок: %d\n' "$PASS" "$WARN" "$FAIL"
[ "$FAIL" -eq 0 ]
REMOTE
}

# ---------------------------------------------------------------------------
# Третий режим: проверка URL (TLS, редирект, HSTS, заголовки)
# ---------------------------------------------------------------------------
check_url() {
  local url="$1"
  check_url_impl "$url"
  local rc=$?
  local_summary || return 1
  [ "$rc" -eq 0 ] || return 1
  return 0
}

check_url_impl() {
  local url="$1"
  local host tmp_headers code
  LOCAL_PASS=0
  LOCAL_WARN=0
  LOCAL_FAIL=0
  printf '== URL: проверка TLS и заголовков ==\n'
  if ! command -v curl >/dev/null 2>&1; then
    l_fail "curl не найден"
    return 1
  fi
  case "$url" in
    https://*) ;;
    *)
      l_fail "URL должен начинаться с https://"
      return 1
      ;;
  esac
  host=$(printf '%s' "$url" | sed -E 's#https://([^/:]+).*#\1#')
  if [ -z "$host" ]; then
    l_fail "не удалось выделить хост из URL"
    return 1
  fi

  code=$(curl -sS -L --max-time 20 -o /dev/null -w '%{http_code}' "$url" 2>/dev/null || true)
  case "$code" in
    200|301|302|401|403) l_pass "HTTPS отвечает HTTP ${code}" ;;
    000|"") l_fail "HTTPS недоступен (таймаут/ошибка соединения)" ;;
    *) l_warn "HTTPS вернул HTTP ${code}" ;;
  esac

  tmp_headers=$(mktemp 2>/dev/null || printf '/tmp/vps-acceptance-headers-%s' "$$")
  curl -sS -D "$tmp_headers" -o /dev/null --max-time 20 "$url" 2>/dev/null || true
  if [ -s "$tmp_headers" ]; then
    if grep -qi '^strict-transport-security:' "$tmp_headers"; then
      local hsts max_age
      hsts=$(grep -i '^strict-transport-security:' "$tmp_headers" | head -n 1)
      max_age=$(printf '%s' "$hsts" | grep -Eo 'max-age=[0-9]+' | head -n 1 | cut -d= -f2 || true)
      if [ -n "$max_age" ] && [ "$max_age" -ge 31536000 ] 2>/dev/null; then
        l_pass "HSTS: max-age=${max_age} (>= года)"
      else
        l_warn "HSTS есть, но max-age=${max_age:-?} меньше 31536000"
      fi
    else
      l_fail "HSTS отсутствует"
    fi
    if grep -qi '^content-security-policy:' "$tmp_headers"; then
      if grep -i '^content-security-policy:' "$tmp_headers" | grep -qi "unsafe-inline"; then
        l_warn "CSP содержит unsafe-inline"
      else
        l_pass "CSP присутствует без unsafe-inline"
      fi
    else
      l_fail "CSP отсутствует"
    fi
    if grep -i '^x-content-type-options:' "$tmp_headers" | grep -qi 'nosniff'; then
      l_pass "X-Content-Type-Options: nosniff"
    else
      l_warn "X-Content-Type-Options: nosniff не найден"
    fi
    if grep -qi '^x-frame-options:\|frame-ancestors' "$tmp_headers" \
      || grep -i '^content-security-policy:' "$tmp_headers" | grep -qi 'frame-ancestors'; then
      l_pass "Защита от clickjacking (X-Frame-Options или frame-ancestors) есть"
    else
      l_warn "X-Frame-Options/frame-ancestors не найдены"
    fi
    if grep -qi '^referrer-policy:' "$tmp_headers"; then
      l_pass "Referrer-Policy присутствует"
    else
      l_warn "Referrer-Policy отсутствует"
    fi
    if grep -qi '^permissions-policy:' "$tmp_headers"; then
      l_pass "Permissions-Policy присутствует"
    else
      l_warn "Permissions-Policy отсутствует"
    fi
    if grep -qi '^server:.*nginx/[0-9]' "$tmp_headers"; then
      l_warn "Заголовок Server раскрывает версию nginx (нужен server_tokens off)"
    fi
  else
    l_warn "не удалось получить заголовки ответа"
  fi
  rm -f "$tmp_headers"

  local http_url http_head http_code http_loc
  http_url=$(printf '%s' "$url" | sed 's#^https://#http://#')
  http_head=$(curl -sS -I --max-time 15 "$http_url" 2>/dev/null || true)
  http_code=$(printf '%s\n' "$http_head" | awk 'toupper($1) ~ /^HTTP\// {print $2; exit}')
  http_loc=$(printf '%s\n' "$http_head" | grep -i '^location:' | head -n 1 || true)
  if { [ "$http_code" = "301" ] || [ "$http_code" = "308" ]; } && printf '%s' "$http_loc" | grep -qi '^location: https://'; then
    l_pass "HTTP->HTTPS: ${http_code} на https://"
  else
    l_warn "HTTP->HTTPS: код=${http_code:-?}, ожидается 301/308 с Location: https://"
  fi

  if command -v openssl >/dev/null 2>&1; then
    local tls proto checkend
    tls=$(printf '' | openssl s_client -connect "${host}:443" -servername "$host" 2>/dev/null || true)
    proto=$(printf '%s\n' "$tls" | grep -E 'Protocol *:|New, TLSv|Protocol version:' | grep -Eo 'TLSv[0-9.]+' | head -n 1 || true)
    if [ -n "$proto" ]; then
      case "$proto" in
        TLSv1.3|TLSv1.2) l_pass "TLS: ${proto}" ;;
        *) l_fail "TLS: ${proto} (ожидается TLS 1.2/1.3)" ;;
      esac
    else
      l_warn "TLS: не удалось определить протокол через openssl s_client"
    fi
    if printf '%s\n' "$tls" | openssl x509 -noout -checkend 1209600 >/dev/null 2>&1; then
      l_pass "сертификат действителен не менее 14 дней"
    else
      l_warn "сертификат истекает менее чем через 14 дней или не получен"
    fi
  else
    l_warn "openssl не найден — проверьте TLS через testssl.sh вручную"
  fi
}

# ---------------------------------------------------------------------------
# Разбор аргументов
# ---------------------------------------------------------------------------
if [ $# -lt 1 ]; then
  usage
  exit 2
fi

MODE="$1"
shift
case "$MODE" in
  -h|--help|help)
    usage
    exit 0
    ;;
  precheck|remote|url|all)
    ;;
  *)
    printf 'Неизвестная команда: %s\n\n' "$MODE" >&2
    usage >&2
    exit 2
    ;;
esac

while [ $# -gt 0 ]; do
  case "$1" in
    --port)
      [ $# -ge 2 ] || { echo "--port требует значение" >&2; exit 2; }
      SSH_PORT="$2"
      shift 2
      ;;
    --url)
      [ $# -ge 2 ] || { echo "--url требует значение" >&2; exit 2; }
      URL="$2"
      shift 2
      ;;
    --strict)
      STRICT="1"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      printf 'Неизвестный параметр: %s\n' "$1" >&2
      exit 2
      ;;
    *)
      if [ "$MODE" = "url" ] && [ -z "$URL" ]; then
        URL="$1"
      elif [ -z "$TARGET" ]; then
        TARGET="$1"
      else
        printf 'Лишний аргумент: %s\n' "$1" >&2
        exit 2
      fi
      shift
      ;;
  esac
done

case "$MODE" in
  precheck)
    precheck_firstbyte
    exit $?
    ;;
  remote)
    [ -n "$TARGET" ] || { echo "Нужен адрес [user@]host" >&2; exit 2; }
    rc=0
    remote_probe "$TARGET" "$SSH_PORT" || rc=1
    if [ -n "$URL" ]; then
      check_url "$URL" || rc=1
    fi
    exit "$rc"
    ;;
  url)
    [ -n "$URL" ] || { echo "Нужен --url https://..." >&2; exit 2; }
    check_url "$URL"
    exit $?
    ;;
  all)
    [ -n "$TARGET" ] || { echo "Нужен адрес [user@]host" >&2; exit 2; }
    rc=0
    precheck_firstbyte || rc=1
    printf '\n'
    remote_probe "$TARGET" "$SSH_PORT" || rc=1
    if [ -n "$URL" ]; then
      printf '\n'
      check_url "$URL" || rc=1
    fi
    exit "$rc"
    ;;
esac
