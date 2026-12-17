#!/usr/bin/env bash
# ==============================================================================
#  LOGO! 8 SCADA (Trạm XLNT T1) — Cài đặt & Triển khai 1 Lệnh (One-Command Setup)
#  Cách dùng sau khi git clone:
#    ./setup.sh
#    ./setup.sh --tailscale
#    ./setup.sh --port 18760
#    ./setup.sh --domain scadaxlnt.tencongty.vn --tunnel <CLOUDFLARE_TUNNEL_TOKEN>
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

echo "============================================================"
echo "  Trạm XLNT T1 · LOGO! 8 SCADA — Auto Setup"
echo "============================================================"

# 1. Khởi tạo file .env & khoá bảo mật JWT 256-bit
mkdir -p "$PROJECT_DIR/data"
chmod 700 "$PROJECT_DIR/data" 2>/dev/null || true

if [[ ! -f .env ]]; then
  cp .env.example .env
fi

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
    NEW_SEC="$(openssl rand -base64 48 | tr -d '\n=/+' | cut -c1-64)"
  else
    NEW_SEC="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  fi
  set_env "JWT_SECRET" "$NEW_SEC"
  export JWT_SECRET="$NEW_SEC"
fi

SCADA_DOMAIN="${SCADA_DOMAIN:-scadaxlnt.local}"
SCADA_PORT="${SCADA_PORT:-18760}"

# Nếu .env cũ từ lần chạy trước đang để cổng 8000 (phổ biến, dễ trùng), tự chuyển sang cổng riêng 18760
if [[ -z "$PORT_ARG" && "$SCADA_PORT" == "8000" ]]; then
  SCADA_PORT="18760"
fi

# Kiểm tra cổng có đang bị chiếm bởi dịch vụ khác (không phải chính container logo-scada) hay không
port_in_use() {
  local p="$1"
  python3 - "$p" <<'PY' 2>/dev/null
import socket, sys
p = int(sys.argv[1])
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as c:
    c.settimeout(0.2)
    if c.connect_ex(("127.0.0.1", p)) == 0:
        sys.exit(0)  # busy
for fam, addr in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
    try:
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.bind((addr, p))
        s.close()
    except OSError:
        sys.exit(0)  # busy
    except Exception:
        pass
sys.exit(1)  # free
PY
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
export SCADA_PORT

if [[ -n "${CLOUDFLARE_TUNNEL_TOKEN:-}" ]] || [[ "$SCADA_DOMAIN" == *.local ]] || [[ "$SCADA_DOMAIN" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  CADDY_HOST=":80"
  ACCESS_SCHEME="http"
else
  CADDY_HOST="$SCADA_DOMAIN"
  ACCESS_SCHEME="https"
fi
set_env "SCADA_CADDY_HOST" "$CADDY_HOST"
export SCADA_CADDY_HOST="$CADDY_HOST"

# 2. Đăng ký tên miền nội bộ cố định mDNS (.local) trên Linux
setup_mdns_linux() {
  if [[ "$(uname -s)" == "Linux" && "$SCADA_DOMAIN" == *.local ]]; then
    local short_host="${SCADA_DOMAIN%.local}"
    if command -v sudo >/dev/null 2>&1; then
      echo "→ Cấu hình tên miền nội bộ cố định mDNS: ${SCADA_DOMAIN}"
      if ! command -v avahi-daemon >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
        sudo apt-get update -qq && sudo apt-get install -y -qq avahi-daemon >/dev/null || true
      fi
      if [[ -d /etc/avahi ]]; then
        sudo sed -i "s/^#*host-name=.*/host-name=${short_host}/" /etc/avahi/avahi-daemon.conf 2>/dev/null || true
        sudo systemctl enable --now avahi-daemon 2>/dev/null || true
        sudo systemctl restart avahi-daemon 2>/dev/null || true
      fi
    fi
  fi
}

setup_mdns_linux

# 3. Triển khai dịch vụ 24/7
DEPLOY_MODE=""
CHECK_PORT="$SCADA_PORT"

if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  DEPLOY_MODE="docker"
  # Dọn container cũ bị kẹt trạng thái Created (nếu có từ lần đụng port trước)
  docker rm -f logo-scada logo-scada-proxy 2>/dev/null || true

  PROFILES=()
  if ! port_in_use 80 && ! port_in_use 443; then
    echo "→ Cổng 80/443 đang trống: bật thêm Caddy Reverse Proxy..."
    PROFILES+=(--profile proxy)
    CHECK_PORT="80"
  else
    echo "→ Cổng 80/443 trên server đang dùng cho ứng dụng khác: chạy độc lập trên cổng riêng ${SCADA_PORT}"
    CHECK_PORT="$SCADA_PORT"
  fi

  if [[ -n "${CLOUDFLARE_TUNNEL_TOKEN:-}" ]]; then
    echo "→ Kích hoạt Cloudflare Tunnel cho tên miền cố định HTTPS..."
    PROFILES+=(--profile tunnel)
  fi

  echo "→ Đang đóng gói & khởi chạy container 24/7 (cổng ${SCADA_PORT})..."
  if [[ ${#PROFILES[@]} -gt 0 ]]; then
    docker compose "${PROFILES[@]}" up -d --build
  else
    docker compose up -d --build
  fi

elif [[ "$(uname -s)" == "Linux" ]]; then
  DEPLOY_MODE="systemd"
  echo "→ Cài đặt môi trường Python (.venv) và dịch vụ systemd chạy ngầm 24/7 (cổng ${SCADA_PORT})..."
  if ! python3 -m venv --help >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update -qq && sudo apt-get install -y -qq python3-venv python3-pip
  fi
  [[ ! -d .venv ]] && python3 -m venv .venv
  .venv/bin/pip install -q --upgrade pip
  .venv/bin/pip install -q -r requirements.txt

  RUN_USER="$(id -un)"
  sudo tee /etc/systemd/system/logo-scada.service >/dev/null <<EOF
[Unit]
Description=LOGO! 8 SCADA Dashboard (Tram XLNT T1)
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
  CHECK_PORT="$SCADA_PORT"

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
  echo "→ Cài đặt môi trường Python (.venv) trên macOS (cổng ${SCADA_PORT})..."
  [[ ! -d .venv ]] && python3 -m venv .venv
  .venv/bin/pip install -q -r requirements.txt
  if ! curl -fsS "http://127.0.0.1:${SCADA_PORT}/api/health" >/dev/null 2>&1; then
    nohup .venv/bin/python app.py --host 0.0.0.0 --port "$SCADA_PORT" > data/scada.log 2>&1 &
  fi
  CHECK_PORT="$SCADA_PORT"
fi

# 4. Kiểm tra sức khoẻ hệ thống
echo "→ Đang kiểm tra phản hồi máy chủ SCADA trên cổng ${SCADA_PORT}..."
for _ in {1..15}; do
  if curl -fsS "http://127.0.0.1:${SCADA_PORT}/api/health" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

LAN_IP="$(python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect(("10.0.10.76",102)); print(s.getsockname()[0]); s.close()' 2>/dev/null || echo '10.0.10.44')"
PORT_SUFFIX=""
[[ "$CHECK_PORT" != "80" && "$CHECK_PORT" != "443" ]] && PORT_SUFFIX=":${SCADA_PORT}"

# 5. (Tuỳ chọn) Cấp tên miền HTTPS cố định miễn phí trọn đời qua Tailscale Funnel (trỏ thẳng vào SCADA_PORT -> không cần cổng 80/443!)
TS_URL=""
if [[ "$USE_TAILSCALE" -eq 1 ]]; then
  echo "→ Đang thiết lập tên miền HTTPS cố định miễn phí qua Tailscale (trỏ vào cổng ${SCADA_PORT})..."
  if ! command -v tailscale >/dev/null 2>&1; then
    curl -fsSL https://tailscale.com/install.sh | sh
  fi
  sudo tailscale up --hostname=scadaxlnt
  sudo tailscale funnel --bg "${SCADA_PORT}" || sudo tailscale serve --bg "${SCADA_PORT}" || true
  TS_DNS="$(tailscale status --json 2>/dev/null | python3 -c 'import sys,json; print(json.load(sys.stdin).get("Self",{}).get("DNSName","").rstrip("."))' 2>/dev/null || true)"
  [[ -n "$TS_DNS" ]] && TS_URL="https://${TS_DNS}"
fi

echo ""
echo "✅ CÀI ĐẶT HOÀN TẤT (Chế độ: ${DEPLOY_MODE})"
echo "------------------------------------------------------------"
echo "  • Truy cập theo IP LAN   : http://${LAN_IP}:${SCADA_PORT}"
echo "  • Tên miền LAN cố định   : ${ACCESS_SCHEME}://${SCADA_DOMAIN}${PORT_SUFFIX}"
if [[ -n "$TS_URL" ]]; then
  echo "  • Tên miền HTTPS cố định : ${TS_URL} (Tailscale 4G/Internet - không cần gõ port)"
fi
if [[ -n "${CLOUDFLARE_TUNNEL_TOKEN:-}" ]]; then
  echo "  • Truy cập Internet/4G   : https://${SCADA_DOMAIN} (Cloudflare Tunnel - không cần gõ port)"
fi
echo "  • Tài khoản Admin đầu    : admin / Admin@123 (hãy đổi mật khẩu sau khi đăng nhập)"
echo "------------------------------------------------------------"
