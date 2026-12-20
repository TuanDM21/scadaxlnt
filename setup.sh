#!/usr/bin/env bash
# ==============================================================================
#  ACV · LOGO! 8 SCADA (Trạm XLNT T1) — Cài đặt & Triển khai 1 Lệnh
#  Hỗ trợ: Ubuntu/Debian Linux, Windows (Git Bash + Docker/Python), macOS
#  Cách dùng:
#    ./setup.sh
#    ./setup.sh --tailscale
#    ./setup.sh --port 18760
#    ./setup.sh --domain xlntvdh.tencongty.vn --tunnel <CLOUDFLARE_TUNNEL_TOKEN>
# ==============================================================================
set -euo pipefail

cd "$(dirname "$0")"
PROJECT_DIR="$(pwd)"

DOMAIN_ARG=""
TUNNEL_ARG=""
PORT_ARG=""
USE_TAILSCALE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain)    DOMAIN_ARG="${2:-}"; shift 2 ;;
    --tunnel)    TUNNEL_ARG="${2:-}"; shift 2 ;;
    --port)      PORT_ARG="${2:-}"; shift 2 ;;
    --tailscale) USE_TAILSCALE=1; shift ;;
    -h|--help)
      echo "Cách dùng: ./setup.sh [--domain <ten-mien>] [--tunnel <cloudflare-token>] [--tailscale] [--port <cong>]"
      exit 0 ;;
    *) echo "Tham số không hợp lệ: $1"; exit 1 ;;
  esac
done

UNAME_S="$(uname -s 2>/dev/null || echo Unknown)"
OS_KIND="other"
case "$UNAME_S" in
  Linux*)               OS_KIND="linux" ;;
  Darwin*)              OS_KIND="macos" ;;
  MINGW*|MSYS*|CYGWIN*) OS_KIND="windows" ;;
esac

# Chọn trình thông dịch Python khả dụng trên cả Linux/macOS (python3) và Windows Git Bash (python)
PY_CMD=""
for cand in python3 python py; do
  if command -v "$cand" >/dev/null 2>&1 && "$cand" -c "import sys; assert sys.version_info >= (3, 8)" >/dev/null 2>&1; then
    PY_CMD="$cand"
    break
  fi
done

echo "============================================================"
echo "  ACV · Trạm XLNT T1 · LOGO! 8 SCADA — Auto Setup (${OS_KIND})"
echo "============================================================"

# 1. Khởi tạo file .env & khoá bảo mật JWT 256-bit
mkdir -p "$PROJECT_DIR/data"
chmod 700 "$PROJECT_DIR/data" 2>/dev/null || true

if [[ ! -f .env ]]; then
  cp .env.example .env
fi
# Chuẩn hoá CRLF -> LF phòng trường hợp sửa .env trên Notepad Windows
tr -d '\r' < .env > .env.lf && mv .env.lf .env

set_env() {
  local key="$1" val="$2"
  if grep -q "^${key}=" .env; then
    awk -v k="$key" -v v="$val" 'BEGIN{FS=OFS="="} $1==k{$0=k"="v} {print}' .env > .env.tmp && mv .env.tmp .env
  else
    echo "${key}=${val}" >> .env
  fi
}

[[ -n "$DOMAIN_ARG" ]] && set_env "SCADA_DOMAIN" "$DOMAIN_ARG"
[[ -n "$TUNNEL_ARG" ]] && set_env "CLOUDFLARE_TUNNEL_TOKEN" "$TUNNEL_ARG"
[[ -n "$PORT_ARG"   ]] && set_env "SCADA_PORT" "$PORT_ARG"

set -a; source .env; set +a

if [[ -z "${JWT_SECRET:-}" ]]; then
  if command -v openssl >/dev/null 2>&1; then
    NEW_SEC="$(openssl rand -base64 48 | tr -d '\r\n=/+' | cut -c1-64)"
  elif [[ -n "$PY_CMD" ]]; then
    NEW_SEC="$("$PY_CMD" -c 'import secrets; print(secrets.token_urlsafe(48))')"
  else
    NEW_SEC="scada_$(date +%s)_$$_$(od -An -N16 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')"
  fi
  set_env "JWT_SECRET" "$NEW_SEC"
  export JWT_SECRET="$NEW_SEC"
fi

SCADA_DOMAIN="${SCADA_DOMAIN:-xlntvdh.local}"
# Tự động chuyển tên miền mặc định cũ (scadaxlnt.local) trong .env sang xlntvdh.local khi cập nhật
if [[ -z "$DOMAIN_ARG" && "$SCADA_DOMAIN" == "scadaxlnt.local" ]]; then
  SCADA_DOMAIN="xlntvdh.local"
fi
SCADA_PORT="${SCADA_PORT:-18760}"

if [[ -z "$PORT_ARG" && "$SCADA_PORT" == "8000" ]]; then
  SCADA_PORT="18760"
fi

# Phát hiện IP LAN thực tế của máy chủ (ưu tiên card mạng hướng về PLC)
detect_lan_ip() {
  if [[ -n "$PY_CMD" ]]; then
    "$PY_CMD" - <<'PY' 2>/dev/null && return 0
import json, socket
from pathlib import Path
plc_ip = "10.0.10.76"
try:
    plc_ip = json.loads(Path("config.json").read_text(encoding="utf-8")).get("plc", {}).get("ip", plc_ip)
except Exception:
    pass
for peer in (plc_ip, "8.8.8.8", "1.1.1.1"):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((peer, 102))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127."):
            print(ip)
            raise SystemExit(0)
    except OSError:
        pass
raise SystemExit(1)
PY
  fi
  hostname -I 2>/dev/null | awk '{print $1}' || ipconfig getifaddr en0 2>/dev/null || echo "10.0.10.44"
}

LAN_IP="$(detect_lan_ip | tr -d '\r\n')"
[[ -z "$LAN_IP" ]] && LAN_IP="10.0.10.44"

# Kiểm tra cổng đang bận (xử lý chính xác quyền non-root EACCES trên Linux cho cổng < 1024 như cổng 80)
port_in_use() {
  local p="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "(:|\\.)${p}$" && return 0
  fi
  if [[ -n "$PY_CMD" ]]; then
    "$PY_CMD" - "$p" <<'PY' 2>/dev/null
import errno, os, socket, sys
p = int(sys.argv[1])
for fam, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    try:
        with socket.socket(fam, socket.SOCK_STREAM) as c:
            c.settimeout(0.2)
            if c.connect_ex((host, p)) == 0:
                sys.exit(0)  # busy
    except OSError:
        pass
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    try:
        s.bind(("0.0.0.0", p))
    except OSError as e:
        # Trên Linux/macOS khi chạy user thường, cổng < 1024 trả về EACCES (13) dù cổng đang TRỐNG
        if os.name != "nt" and e.errno == errno.EACCES:
            sys.exit(1)
        sys.exit(0)  # busy
sys.exit(1)  # free
PY
    return $?
  fi
  if command -v netstat >/dev/null 2>&1; then
    netstat -an 2>/dev/null | grep -E "LISTEN|LISTENING" | grep -Eq "[:.]${p}[[:space:]]" && return 0
  fi
  return 1
}

container_owns_port() {
  local cname="$1" p="$2"
  if command -v docker >/dev/null 2>&1; then
    docker port "$cname" 2>/dev/null | grep -q ":${p}$" && return 0
  fi
  return 1
}

if port_in_use "$SCADA_PORT" && ! container_owns_port "logo-scada" "$SCADA_PORT"; then
  OLD_P="$SCADA_PORT"
  for candidate in 18760 18765 28760 28765 38760; do
    if ! port_in_use "$candidate" || container_owns_port "logo-scada" "$candidate"; then
      SCADA_PORT="$candidate"
      break
    fi
  done
  echo "→ Cổng ${OLD_P} đã có dịch vụ khác sử dụng, tự động chuyển sang cổng riêng: ${SCADA_PORT}"
fi

set_env "SCADA_PORT" "$SCADA_PORT"
set_env "SCADA_DOMAIN" "$SCADA_DOMAIN"
export SCADA_PORT SCADA_DOMAIN

if [[ -n "${CLOUDFLARE_TUNNEL_TOKEN:-}" ]] || [[ "$SCADA_DOMAIN" == *.local ]] || [[ "$SCADA_DOMAIN" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  CADDY_HOST=":80"
  ACCESS_SCHEME="http"
else
  CADDY_HOST="$SCADA_DOMAIN"
  ACCESS_SCHEME="https"
fi
set_env "SCADA_CADDY_HOST" "$CADDY_HOST"
export SCADA_CADDY_HOST="$CADDY_HOST"

# ==============================================================================
# 2. Đăng ký tên miền nội bộ cố định (.local) trên Linux / Windows / macOS
# ==============================================================================
ensure_etc_hosts_unix() {
  local dom="$1"
  local short="${dom%.local}"
  local line="127.0.0.1 ${dom} ${short}"
  if [[ -w /etc/hosts ]]; then
    sed -i.bak "/[[:space:]]${dom}/d" /etc/hosts 2>/dev/null && rm -f /etc/hosts.bak || true
    echo "$line" >> /etc/hosts
  elif command -v sudo >/dev/null 2>&1; then
    sudo sed -i "/[[:space:]]${dom}/d" /etc/hosts 2>/dev/null || true
    echo "$line" | sudo tee -a /etc/hosts >/dev/null 2>&1 || true
  fi
}

setup_local_domain() {
  [[ "$SCADA_DOMAIN" != *.local ]] && return 0
  local short_host="${SCADA_DOMAIN%.local}"
  echo "→ Đăng ký tên miền nội bộ cố định: ${SCADA_DOMAIN} -> ${LAN_IP}"

  if [[ "$OS_KIND" == "linux" ]]; then
    ensure_etc_hosts_unix "$SCADA_DOMAIN"
    if command -v sudo >/dev/null 2>&1; then
      if ! command -v avahi-daemon >/dev/null 2>&1; then
        if command -v apt-get >/dev/null 2>&1; then
          sudo apt-get update -qq && sudo apt-get install -y -qq avahi-daemon libnss-mdns >/dev/null 2>&1 || true
        elif command -v dnf >/dev/null 2>&1; then
          sudo dnf install -y -q avahi nss-mdns >/dev/null 2>&1 || true
        fi
      fi
      if [[ -d /etc/avahi ]]; then
        # Map chính xác IP LAN thật vào /etc/avahi/hosts (không đổi hostname máy, không bị lệch sang IP ảo docker0)
        sudo mkdir -p /etc/avahi
        sudo touch /etc/avahi/hosts
        sudo sed -i "/[[:space:]]scadaxlnt\.local$/d" /etc/avahi/hosts 2>/dev/null || true
        sudo sed -i "/[[:space:]]${SCADA_DOMAIN}$/d" /etc/avahi/hosts 2>/dev/null || true
        echo "${LAN_IP} ${SCADA_DOMAIN}" | sudo tee -a /etc/avahi/hosts >/dev/null
        sudo sed -i "s/^#*use-ipv4=.*/use-ipv4=yes/" /etc/avahi/avahi-daemon.conf 2>/dev/null || true
        sudo sed -i "s/^#*publish-addresses=.*/publish-addresses=yes/" /etc/avahi/avahi-daemon.conf 2>/dev/null || true
        sudo systemctl enable --now avahi-daemon 2>/dev/null || true
        sudo systemctl restart avahi-daemon 2>/dev/null || true
      fi
      # Nếu tường lửa UFW đang bật, mở cổng HTTP 80 và mDNS/LLMNR/NetBIOS (5353, 5355, 137)
      if command -v ufw >/dev/null 2>&1 && sudo ufw status 2>/dev/null | grep -q "Status: active"; then
        sudo ufw allow 80/tcp >/dev/null 2>&1 || true
        sudo ufw allow "${SCADA_PORT}/tcp" >/dev/null 2>&1 || true
        sudo ufw allow 5353/udp >/dev/null 2>&1 || true
        sudo ufw allow 5355/udp >/dev/null 2>&1 || true
        sudo ufw allow 137/udp >/dev/null 2>&1 || true
      fi
    fi

  elif [[ "$OS_KIND" == "windows" ]]; then
    local win_dir
    win_dir="$(pwd -W 2>/dev/null || cygpath -w "$PROJECT_DIR" 2>/dev/null || echo "$PROJECT_DIR")"
    local win_py=""
    if [[ -n "$PY_CMD" ]]; then
      win_py="$("$PY_CMD" -c 'import sys, pathlib; p = pathlib.Path(sys.executable); pw = p.with_name("pythonw.exe"); print(str(pw if pw.exists() else p))' 2>/dev/null | tr -d '\r\n')"
    fi

    local net_ps="$PROJECT_DIR/data/win_net_setup.ps1"
    local run_ps="$PROJECT_DIR/data/win_net_runner.ps1"
    cat > "$net_ps" <<EOF
\$ErrorActionPreference = 'SilentlyContinue'
\$hosts = Join-Path \$env:SystemRoot 'System32\drivers\etc\hosts'
\$raw = Get-Content -Path \$hosts -Raw
if (-not \$raw) { \$raw = '' }
if (\$raw -notmatch '(?m)\s+$(printf '%s' "$SCADA_DOMAIN" | sed 's/\./\\./g')(\s|\$)') {
  Add-Content -Path \$hosts -Value ([Environment]::NewLine + '127.0.0.1 ${SCADA_DOMAIN} ${short_host}') -Encoding ASCII
}
ipconfig /flushdns | Out-Null
netsh advfirewall firewall delete rule name="LOGO-SCADA-HTTP" | Out-Null
netsh advfirewall firewall add rule name="LOGO-SCADA-HTTP" dir=in action=allow protocol=TCP localport=80,${SCADA_PORT} | Out-Null
netsh advfirewall firewall delete rule name="LOGO-SCADA-mDNS" | Out-Null
netsh advfirewall firewall add rule name="LOGO-SCADA-mDNS" dir=in action=allow protocol=UDP localport=137,5353,5355 | Out-Null
if ('${win_py}' -ne '' -and (Test-Path '${win_dir}\mdns.py')) {
  \$tr = '"' + '${win_py}' + '" "' + '${win_dir}\mdns.py' + '" --domain ${SCADA_DOMAIN} --ip ${LAN_IP}'
  schtasks /Create /F /TN "LogoScadaMDNS" /SC ONSTART /RU SYSTEM /TR \$tr | Out-Null
}
EOF

    cat > "$run_ps" <<'PS1'
$netPs = $args[0]
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $netPs
} else {
  try {
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$netPs`"" -Wait
  } catch {
    Write-Host "  [!] Bỏ qua UAC: Hãy chạy Git Bash bằng Run as Administrator để mở .local cho toàn mạng LAN."
  }
}
PS1
    local win_net_ps
    win_net_ps="$(cygpath -w "$net_ps" 2>/dev/null || echo "${win_dir}\\data\\win_net_setup.ps1")"
    local win_run_ps
    win_run_ps="$(cygpath -w "$run_ps" 2>/dev/null || echo "${win_dir}\\data\\win_net_runner.ps1")"
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$win_run_ps" "$win_net_ps" 2>/dev/null || true
    rm -f "$net_ps" "$run_ps" 2>/dev/null || true

  elif [[ "$OS_KIND" == "macos" ]]; then
    ensure_etc_hosts_unix "$SCADA_DOMAIN"
  fi
}

# Chạy nền mDNS + LLMNR + NetBIOS responder trên Host khi dùng Docker
# (Avahi chỉ phát .local còn mdns.py phát cả tên ngắn không dấu chấm 'xlntvdh' qua LLMNR 5355 & NetBIOS 137)
start_host_mdns_daemon() {
  [[ "$SCADA_DOMAIN" != *.local || -z "$PY_CMD" ]] && return 0

  local pidfile="$PROJECT_DIR/data/mdns.pid"
  if [[ -f "$pidfile" ]]; then
    local old_pid
    old_pid="$(cat "$pidfile" 2>/dev/null || true)"
    [[ -n "$old_pid" ]] && kill "$old_pid" 2>/dev/null || true
    rm -f "$pidfile"
  fi

  if [[ "$OS_KIND" == "linux" ]] && command -v sudo >/dev/null 2>&1 && command -v systemctl >/dev/null 2>&1; then
    local abs_py
    abs_py="$(command -v "$PY_CMD")"
    sudo tee /etc/systemd/system/logo-scada-mdns.service >/dev/null <<EOF
[Unit]
Description=LOGO! 8 SCADA mDNS Responder (${SCADA_DOMAIN})
After=network-online.target

[Service]
Type=simple
WorkingDirectory=${PROJECT_DIR}
ExecStart=${abs_py} ${PROJECT_DIR}/mdns.py --domain ${SCADA_DOMAIN} --ip ${LAN_IP}
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
    sudo systemctl daemon-reload 2>/dev/null || true
    sudo systemctl enable --now logo-scada-mdns 2>/dev/null || true
    sudo systemctl restart logo-scada-mdns 2>/dev/null || true
  elif [[ "$OS_KIND" == "windows" ]]; then
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "
      Get-CimInstance Win32_Process -Filter \"Name LIKE 'python%'\" -ErrorAction SilentlyContinue |
        Where-Object { \$_.CommandLine -match 'mdns\.py' } |
        ForEach-Object { Stop-Process -Id \$_.ProcessId -Force -ErrorAction SilentlyContinue }
      \$py = (Get-Command '${PY_CMD}' -ErrorAction SilentlyContinue).Source
      if (\$py) {
        \$pyw = Join-Path (Split-Path \$py) 'pythonw.exe'
        \$exe = if (Test-Path \$pyw) { \$pyw } else { \$py }
        Start-Process -FilePath \$exe -ArgumentList 'mdns.py','--domain','${SCADA_DOMAIN}','--ip','${LAN_IP}','--pidfile','data/mdns.pid' -WindowStyle Hidden
      }
    " 2>/dev/null || true
  else
    nohup "$PY_CMD" "$PROJECT_DIR/mdns.py" --domain "$SCADA_DOMAIN" --ip "$LAN_IP" --pidfile "$pidfile" > "$PROJECT_DIR/data/mdns.log" 2>&1 &
  fi
}

# Tự động gắn VirtualHost vào Nginx trên Linux nếu cổng 80 đang do Nginx nắm giữ -> vào thẳng http://xlntvdh.local không cần gõ :18760
try_configure_host_nginx() {
  [[ "$OS_KIND" != "linux" ]] && return 1
  command -v sudo >/dev/null 2>&1 || return 1
  command -v nginx >/dev/null 2>&1 || return 1
  systemctl is-active --quiet nginx 2>/dev/null || return 1
  [[ -d /etc/nginx/conf.d ]] || return 1

  echo "→ Phát hiện Nginx đang chạy trên cổng 80: tự động cấu hình VirtualHost cho ${SCADA_DOMAIN}..."
  sudo tee /etc/nginx/conf.d/logo-scada.conf >/dev/null <<EOF
server {
    listen 80;
    server_name ${SCADA_DOMAIN} ${SCADA_DOMAIN%.local};

    location / {
        proxy_pass http://127.0.0.1:${SCADA_PORT};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 3600s;
    }
}
EOF
  if sudo nginx -t >/dev/null 2>&1; then
    sudo systemctl reload nginx
    return 0
  else
    sudo rm -f /etc/nginx/conf.d/logo-scada.conf
    return 1
  fi
}

# Tự động gắn VirtualHost vào Apache2 trên Linux nếu cổng 80 đang do Apache nắm giữ
try_configure_host_apache() {
  [[ "$OS_KIND" != "linux" ]] && return 1
  command -v sudo >/dev/null 2>&1 || return 1
  command -v apache2ctl >/dev/null 2>&1 || return 1
  systemctl is-active --quiet apache2 2>/dev/null || return 1
  [[ -d /etc/apache2/sites-available ]] || return 1

  echo "→ Phát hiện Apache2 đang chạy trên cổng 80: tự động cấu hình VirtualHost cho ${SCADA_DOMAIN%.local} & ${SCADA_DOMAIN}..."
  sudo a2enmod proxy proxy_http proxy_wstunnel rewrite >/dev/null 2>&1 || true
  sudo tee /etc/apache2/sites-available/logo-scada.conf >/dev/null <<EOF
<VirtualHost *:80>
    ServerName ${SCADA_DOMAIN%.local}
    ServerAlias ${SCADA_DOMAIN}
    ProxyPreserveHost On
    RewriteEngine On
    RewriteCond %{HTTP:Upgrade} =websocket [NC]
    RewriteRule /(.*) ws://127.0.0.1:${SCADA_PORT}/\$1 [P,L]
    ProxyPass / http://127.0.0.1:${SCADA_PORT}/
    ProxyPassReverse / http://127.0.0.1:${SCADA_PORT}/
</VirtualHost>
EOF
  sudo a2ensite logo-scada.conf >/dev/null 2>&1 || true
  if sudo apache2ctl configtest >/dev/null 2>&1; then
    sudo systemctl reload apache2
    return 0
  else
    sudo a2dissite logo-scada.conf >/dev/null 2>&1 || true
    sudo rm -f /etc/apache2/sites-available/logo-scada.conf
    return 1
  fi
}

setup_local_domain

# ==============================================================================
# 3. Triển khai dịch vụ 24/7
# ==============================================================================
DEPLOY_MODE=""
CHECK_PORT="$SCADA_PORT"

if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  DEPLOY_MODE="docker"
  docker rm -f logo-scada logo-scada-proxy logo-scada-proxy-tls 2>/dev/null || true

  PROFILES=()
  if [[ "$ACCESS_SCHEME" == "https" && -z "${CLOUDFLARE_TUNNEL_TOKEN:-}" ]]; then
    if ! port_in_use 80 && ! port_in_use 443; then
      echo "→ Cổng 80 & 443 đang trống: bật Caddy HTTPS Reverse Proxy..."
      PROFILES+=(--profile proxy-tls)
      CHECK_PORT="80"
    fi
  else
    # Chế độ HTTP LAN (xlntvdh / xlntvdh.local): chỉ cần cổng 80 trống là chạy thẳng http://xlntvdh không cần port!
    if ! port_in_use 80; then
      echo "→ Cổng 80 đang trống: bật Caddy Reverse Proxy để vào thẳng http://${SCADA_DOMAIN%.local}..."
      PROFILES+=(--profile proxy)
      CHECK_PORT="80"
    elif try_configure_host_nginx || try_configure_host_apache; then
      CHECK_PORT="80"
    else
      echo "→ Cổng 80 trên server đang dùng cho ứng dụng khác: chạy trên cổng ${SCADA_PORT}"
      CHECK_PORT="$SCADA_PORT"
    fi
  fi

  if [[ -n "${CLOUDFLARE_TUNNEL_TOKEN:-}" ]]; then
    echo "→ Kích hoạt Cloudflare Tunnel cho tên miền cố định HTTPS..."
    PROFILES+=(--profile tunnel)
  fi

  echo "→ Đang đóng gói & khởi chạy container 24/7 (cổng backend ${SCADA_PORT})..."
  if [[ ${#PROFILES[@]} -gt 0 ]]; then
    docker compose "${PROFILES[@]}" up -d --build
  else
    docker compose up -d --build
  fi

  start_host_mdns_daemon

  elif [[ "$OS_KIND" == "linux" ]]; then
  DEPLOY_MODE="systemd"
  # Nếu trước đó từng bật container Docker chiếm cổng 80, dọn sạch để systemd nắm cổng 80
  if command -v docker >/dev/null 2>&1; then
    docker rm -f logo-scada logo-scada-proxy logo-scada-proxy-tls 2>/dev/null || true
  fi
  sudo systemctl stop logo-scada 2>/dev/null || true
  echo "→ Cài đặt môi trường Python (.venv) và dịch vụ systemd chạy ngầm 24/7..."
  if ! python3 -m venv --help >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update -qq && sudo apt-get install -y -qq python3-venv python3-pip
  fi
  [[ ! -d .venv ]] && python3 -m venv .venv
  .venv/bin/pip install -q --upgrade pip
  .venv/bin/pip install -q -r requirements.txt

  # Cổng 80 nếu trống sẽ được chính app.py lắng nghe song song nhờ CAP_NET_BIND_SERVICE; nếu Nginx chiếm cổng 80 thì gắn vhost
  PORT80_FREE=0
  if ! port_in_use 80; then
    PORT80_FREE=1
  fi

  RUN_USER="$(id -un)"
  sudo tee /etc/systemd/system/logo-scada.service >/dev/null <<EOF
[Unit]
Description=ACV LOGO! 8 SCADA Dashboard (Tram XLNT T1)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
WorkingDirectory=${PROJECT_DIR}
EnvironmentFile=${PROJECT_DIR}/.env
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ExecStart=${PROJECT_DIR}/.venv/bin/python ${PROJECT_DIR}/app.py --host 0.0.0.0 --port ${SCADA_PORT}
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  sudo systemctl daemon-reload
  sudo systemctl enable --now logo-scada
  sudo systemctl restart logo-scada

  if [[ "$PORT80_FREE" -eq 1 ]]; then
    CHECK_PORT="80"
  elif try_configure_host_nginx || try_configure_host_apache; then
    CHECK_PORT="80"
  else
    CHECK_PORT="$SCADA_PORT"
  fi

  if [[ -n "${CLOUDFLARE_TUNNEL_TOKEN:-}" ]]; then
    if ! command -v cloudflared >/dev/null 2>&1 && command -v curl >/dev/null 2>&1; then
      ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
      curl -fsSL "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${ARCH}.deb" -o /tmp/cloudflared.deb
      sudo dpkg -i /tmp/cloudflared.deb && rm -f /tmp/cloudflared.deb
    fi
    sudo cloudflared service install "$CLOUDFLARE_TUNNEL_TOKEN" 2>/dev/null || true
    sudo systemctl enable --now cloudflared 2>/dev/null || true
  fi

else
  DEPLOY_MODE="local"
  [[ -z "$PY_CMD" ]] && { echo "✗ Không tìm thấy Python 3.8+ hay Docker Desktop. Vui lòng cài Python 3 hoặc bật Docker Desktop."; exit 1; }
  echo "→ Cài đặt môi trường Python (.venv) trên ${OS_KIND} (cổng ${SCADA_PORT})..."
  [[ ! -d .venv ]] && "$PY_CMD" -m venv .venv

  VENV_PY=".venv/bin/python"
  [[ -f ".venv/Scripts/python.exe" ]] && VENV_PY=".venv/Scripts/python.exe"
  "$VENV_PY" -m pip install -q -r requirements.txt

  # Dừng tiến trình app.py cũ trước khi khởi động lại để nhận code mới và mở cổng 80
  SCADA_PIDFILE="$PROJECT_DIR/data/scada.pid"
  if [[ -f "$SCADA_PIDFILE" ]]; then
    OLD_SPID="$(cat "$SCADA_PIDFILE" 2>/dev/null || true)"
    [[ -n "$OLD_SPID" ]] && kill "$OLD_SPID" 2>/dev/null || true
    rm -f "$SCADA_PIDFILE"
  fi
  if [[ "$OS_KIND" == "windows" ]]; then
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "
      Get-CimInstance Win32_Process -Filter \"Name LIKE 'python%'\" -ErrorAction SilentlyContinue |
        Where-Object { \$_.CommandLine -match 'app\.py' } |
        ForEach-Object { Stop-Process -Id \$_.ProcessId -Force -ErrorAction SilentlyContinue }
    " 2>/dev/null || true
  else
    pkill -f "python.*app\\.py" 2>/dev/null || true
  fi
  sleep 0.5

  PORT80_WAS_FREE=0
  ! port_in_use 80 && PORT80_WAS_FREE=1

  if [[ "$OS_KIND" == "windows" ]]; then
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "
      \$py = if (Test-Path '.venv\Scripts\pythonw.exe') { '.venv\Scripts\pythonw.exe' } else { '.venv\Scripts\python.exe' }
      Start-Process -FilePath \$py -ArgumentList 'app.py','--host','0.0.0.0','--port','${SCADA_PORT}','--pidfile','data/scada.pid' -WindowStyle Hidden
    " 2>/dev/null || nohup "$VENV_PY" app.py --host 0.0.0.0 --port "$SCADA_PORT" --pidfile "$SCADA_PIDFILE" > data/scada.log 2>&1 &
  else
    nohup "$VENV_PY" app.py --host 0.0.0.0 --port "$SCADA_PORT" --pidfile "$SCADA_PIDFILE" > data/scada.log 2>&1 &
  fi

  sleep 1
  if [[ "$PORT80_WAS_FREE" -eq 1 ]] && curl -fsS "http://127.0.0.1:80/api/health" >/dev/null 2>&1; then
    CHECK_PORT="80"
  else
    CHECK_PORT="$SCADA_PORT"
  fi
fi

# 4. Kiểm tra sức khoẻ hệ thống
echo "→ Đang kiểm tra máy chủ SCADA trên cổng ${SCADA_PORT}..."
for _ in {1..15}; do
  if curl -fsS "http://127.0.0.1:${SCADA_PORT}/api/health" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

# Xác nhận lại xem cổng 80 có đang phục vụ SCADA thành công hay không
if curl -fsS "http://127.0.0.1/api/health" 2>/dev/null | grep -q '"plc_connected"'; then
  CHECK_PORT="80"
elif [[ "$OS_KIND" != "windows" ]] && curl -fsS -H "Host: ${SCADA_DOMAIN}" "http://127.0.0.1/api/health" 2>/dev/null | grep -q '"plc_connected"'; then
  CHECK_PORT="80"
fi

PORT_SUFFIX=""
[[ "$CHECK_PORT" != "80" && "$CHECK_PORT" != "443" ]] && PORT_SUFFIX=":${SCADA_PORT}"

# 5. (Tuỳ chọn) Cấp tên miền HTTPS cố định miễn phí qua Tailscale
TS_URL=""
if [[ "$USE_TAILSCALE" -eq 1 ]]; then
  echo "→ Đang thiết lập tên miền HTTPS cố định miễn phí qua Tailscale (trỏ vào cổng ${SCADA_PORT})..."
  if ! command -v tailscale >/dev/null 2>&1; then
    curl -fsSL https://tailscale.com/install.sh | sh
  fi
  sudo tailscale up --hostname="${SCADA_DOMAIN%.local}"
  sudo tailscale funnel --bg "${SCADA_PORT}" || sudo tailscale serve --bg "${SCADA_PORT}" || true
  TS_DNS="$(tailscale status --json 2>/dev/null | "$PY_CMD" -c 'import sys,json; print(json.load(sys.stdin).get("Self",{}).get("DNSName","").rstrip("."))' 2>/dev/null || true)"
  [[ -n "$TS_DNS" ]] && TS_URL="https://${TS_DNS}"
fi

SHORT_HOST="${SCADA_DOMAIN%.local}"
echo ""
echo "✅ CÀI ĐẶT HOÀN TẤT (Hệ điều hành: ${OS_KIND} · Chế độ: ${DEPLOY_MODE})"
echo "------------------------------------------------------------"
echo "  • Truy cập ngắn gọn LAN  : ${ACCESS_SCHEME}://${SHORT_HOST}${PORT_SUFFIX}   (gõ '${SHORT_HOST}/' trên trình duyệt)"
echo "  • Tên miền mDNS (Đ.thoại): ${ACCESS_SCHEME}://${SCADA_DOMAIN}${PORT_SUFFIX}"
echo "  • Truy cập theo IP LAN   : http://${LAN_IP}${PORT_SUFFIX}"
if [[ -n "$PORT_SUFFIX" ]]; then
  echo "    (Lưu ý: Cổng 80 trên máy chủ đang bị dịch vụ khác chiếm nên cần kèm ${PORT_SUFFIX})"
fi
if [[ -n "$TS_URL" ]]; then
  echo "  • Tên miền HTTPS cố định : ${TS_URL} (Tailscale 4G/Internet - không cần gõ port)"
fi
if [[ -n "${CLOUDFLARE_TUNNEL_TOKEN:-}" ]]; then
  echo "  • Truy cập Internet/4G   : https://${SCADA_DOMAIN} (Cloudflare Tunnel - không cần gõ port)"
fi
echo "  • Tài khoản Admin đầu    : admin / Admin@123 (hãy đổi mật khẩu sau khi đăng nhập)"
echo "------------------------------------------------------------"
