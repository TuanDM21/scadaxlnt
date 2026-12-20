"""Cross-platform Pure-Python mDNS (RFC 6762) & LLMNR (RFC 4795) Responder.

Quảng bá tên miền nội bộ cố định (mặc định: xlntvdh.local) trực tiếp trên mạng LAN
cho Windows, macOS, Linux, iOS và Android mà không cần cài thêm thư viện ngoài.
Hỗ trợ máy chủ có nhiều card mạng ảo (Docker Desktop, WSL2, Hyper-V, VMware).
"""
from __future__ import annotations

import argparse
import atexit
import os
import shutil
import socket
import struct
import subprocess
import threading
import time

MDNS_ADDR = "224.0.0.251"
MDNS_PORT = 5353
LLMNR_ADDR = "224.0.0.252"
LLMNR_ADDR6 = "ff02::1:3"
LLMNR_PORT = 5355
NBNS_PORT = 137


def detect_lan_ips(preferred_peer: str = "10.0.10.76") -> list[str]:
    """Tìm danh sách IPv4 vật lý trên LAN, ưu tiên card mạng nối tới PLC / Default Gateway."""
    ips: list[str] = []

    def _add(ip: str):
        if not ip or ip.startswith("127.") or ip == "0.0.0.0":
            return
        if ip not in ips:
            ips.append(ip)

    # 1. Card mạng định tuyến tới PLC (vd 10.0.10.76) và Internet gateway
    for target in (preferred_peer, "8.8.8.8", "1.1.1.1"):
        if not target:
            continue
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((target, 102))
                _add(s.getsockname()[0])
        except OSError:
            pass

    # 2. Liệt kê tất cả IPv4 của hostname (bỏ qua dải bridge ảo phổ biến của Docker/WSL nếu đã có IP thật)
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            cand = info[4][0]
            if cand.startswith("169.254."):
                continue
            _add(cand)
    except OSError:
        pass

    # Đưa các IP không thuộc dải bridge Docker mặc định (172.17..172.31) lên đầu
    real = [x for x in ips if not _is_docker_bridge(x)]
    virt = [x for x in ips if _is_docker_bridge(x)]
    return real + virt


def _is_docker_bridge(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) == 4 and parts[0] == "172":
        try:
            second = int(parts[1])
            return 16 <= second <= 31
        except ValueError:
            return False
    return False


def encode_dns_name(name: str) -> bytes:
    out = bytearray()
    for label in name.strip(".").split("."):
        b = label.encode("utf-8")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def decode_dns_name(buf: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    pos = offset
    jumped = False
    next_off = offset
    hops = 0
    n = len(buf)

    while pos < n and hops < 32:
        hops += 1
        length = buf[pos]
        if length == 0:
            if not jumped:
                next_off = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= n:
                return "", n
            ptr = ((length & 0x3F) << 8) | buf[pos + 1]
            if not jumped:
                next_off = pos + 2
                jumped = True
            pos = ptr
            continue
        end = pos + 1 + length
        if end > n:
            return "", n
        labels.append(buf[pos + 1:end].decode("utf-8", errors="ignore"))
        pos = end
        if not jumped:
            next_off = pos

    return ".".join(labels).lower(), next_off


def build_mdns_response(domain: str, ip: str, txid: int = 0, include_a: bool = True) -> bytes:
    enc = encode_dns_name(domain)
    ip_bytes = socket.inet_aton(ip)
    # RFC 6762 §6.1 NSEC bitmap: chỉ tồn tại bản ghi A (Type 1 -> bit 1 = 0x40), giúp trình duyệt không chờ IPv6 AAAA
    nsec_rdata = enc + b"\x00\x01\x40"
    nsec_rr = enc + struct.pack(">HHIH", 47, 0x8001, 120, len(nsec_rdata)) + nsec_rdata

    if include_a:
        a_rr = enc + struct.pack(">HHIH", 1, 0x8001, 120, 4) + ip_bytes
        hdr = struct.pack(">HHHHHH", txid, 0x8400, 0, 1, 0, 1)
        return hdr + a_rr + nsec_rr

    hdr = struct.pack(">HHHHHH", txid, 0x8400, 0, 1, 0, 0)
    return hdr + nsec_rr


def build_llmnr_response(qname_raw: str, qtype: int, qclass: int, ip: str, txid: int, answer_a: bool) -> bytes:
    enc = encode_dns_name(qname_raw)
    question = enc + struct.pack(">HH", qtype, qclass)
    if answer_a:
        a_rr = enc + struct.pack(">HHIH", 1, 1, 30, 4) + socket.inet_aton(ip)
        hdr = struct.pack(">HHHHHH", txid, 0x8000, 1, 1, 0, 0)
        return hdr + question + a_rr
    hdr = struct.pack(">HHHHHH", txid, 0x8000, 1, 0, 0, 0)
    return hdr + question


def decode_netbios_name(buf: bytes, offset: int = 12) -> tuple[str, int, int]:
    """Giải mã tên NetBIOS First-Level Encoding (32 bytes -> 15 ký tự + 1 byte hậu tố)."""
    if offset + 34 > len(buf) or buf[offset] != 32:
        return "", -1, len(buf)
    raw32 = buf[offset + 1:offset + 33]
    decoded = bytearray()
    for i in range(0, 32, 2):
        c1, c2 = raw32[i], raw32[i + 1]
        if not (0x41 <= c1 <= 0x50 and 0x41 <= c2 <= 0x50):
            return "", -1, len(buf)
        decoded.append(((c1 - 0x41) << 4) | (c2 - 0x41))
    suffix = decoded[15]
    name = decoded[:15].decode("ascii", errors="ignore").rstrip(" ").lower()
    end = offset + 33
    while end < len(buf) and buf[end] != 0:
        end += 1
    return name, suffix, end + 1


def build_nbns_response(raw_qname_wire: bytes, ip: str, txid: int) -> bytes:
    """Gói phản hồi NetBIOS Name Query (RFC 1002 §4.2.13) cho phép gõ thẳng http://xlntvdh trên Windows."""
    hdr = struct.pack(">HHHHHH", txid, 0x8500, 0, 1, 0, 0)
    rdata = struct.pack(">H", 0x0000) + socket.inet_aton(ip)
    rr = raw_qname_wire + struct.pack(">HHIH", 0x0020, 0x0001, 300, len(rdata)) + rdata
    return hdr + rr


class LocalDomainResponder:
    """Phản hồi đồng thời mDNS (.local trên cổng 5353) và LLMNR (tên ngắn trên cổng 5355)."""

    def __init__(self, domain: str = "xlntvdh.local", explicit_ip: str = "", plc_ip: str = "10.0.10.76"):
        clean = domain.strip().lower().rstrip(".")
        if not clean.endswith(".local"):
            clean = f"{clean}.local"
        self.domain = clean
        self.short_name = clean[:-6]
        self.explicit_ip = explicit_ip.strip()
        self.plc_ip = plc_ip
        self.stop_event = threading.Event()
        self._threads: list[threading.Thread] = []
        self._dnssd_proc: subprocess.Popen | None = None

    def current_ips(self) -> list[str]:
        if self.explicit_ip and not self.explicit_ip.startswith("127."):
            others = [x for x in detect_lan_ips(self.plc_ip) if x != self.explicit_ip]
            return [self.explicit_ip] + others
        detected = detect_lan_ips(self.plc_ip)
        return detected or ["127.0.0.1"]

    def primary_ip(self) -> str:
        return self.current_ips()[0]

    def _open_multicast_socket(self, mcast_addr: str, port: int) -> socket.socket | None:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    pass
            sock.bind(("", port))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)

            # Luôn đăng ký trên cả INADDR_ANY lẫn từng card mạng LAN vật lý (đặc biệt quan trọng trên Windows có WSL/Docker)
            try:
                mreq_any = struct.pack("=4sl", socket.inet_aton(mcast_addr), socket.INADDR_ANY)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq_any)
            except OSError:
                pass

            for ip in self.current_ips():
                if ip.startswith("127."):
                    continue
                try:
                    mreq = socket.inet_aton(mcast_addr) + socket.inet_aton(ip)
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                except OSError:
                    pass

            sock.settimeout(2.0)
            return sock
        except OSError:
            return None

    def _serve_mdns(self):
        sock = self._open_multicast_socket(MDNS_ADDR, MDNS_PORT)
        if not sock:
            return

        last_announce = 0.0
        while not self.stop_event.is_set():
            now = time.time()
            # Phát gói quảng bá mDNS định kỳ để các thiết bị trong LAN cập nhật bộ nhớ đệm
            if now - last_announce >= 45.0:
                ip = self.primary_ip()
                if not ip.startswith("127."):
                    pkt = build_mdns_response(self.domain, ip, include_a=True)
                    for iface_ip in self.current_ips():
                        if iface_ip.startswith("127."):
                            continue
                        try:
                            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(iface_ip))
                        except OSError:
                            pass
                        try:
                            sock.sendto(pkt, (MDNS_ADDR, MDNS_PORT))
                        except OSError:
                            pass
                last_announce = now

            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            if len(data) < 12:
                continue
            txid, flags, qdcount, _, _, _ = struct.unpack(">HHHHHH", data[:12])
            if flags & 0x8000 or qdcount == 0:
                continue  # Bỏ qua gói phản hồi

            off = 12
            want_a = False
            want_nsec_only = False
            unicast = addr[1] != MDNS_PORT

            for _ in range(min(qdcount, 16)):
                qname, off = decode_dns_name(data, off)
                if off + 4 > len(data):
                    break
                qtype, qclass = struct.unpack(">HH", data[off:off + 4])
                off += 4
                if qclass & 0x8000:
                    unicast = True
                cls_base = qclass & 0x7FFF
                if cls_base not in (1, 255):
                    continue
                if qname in (self.domain, self.short_name):
                    if qtype in (1, 255):
                        want_a = True
                    elif qtype == 28:
                        want_nsec_only = True

            if not want_a and not want_nsec_only:
                continue

            reply_ip = self._pick_ip_for_peer(addr[0])
            resp = build_mdns_response(
                self.domain,
                reply_ip,
                txid=(txid if addr[1] != MDNS_PORT else 0),
                include_a=want_a,
            )
            try:
                if unicast:
                    sock.sendto(resp, addr)
                sock.sendto(resp, (MDNS_ADDR, MDNS_PORT))
            except OSError:
                pass

        try:
            sock.close()
        except OSError:
            pass

    def _serve_llmnr(self):
        sock = self._open_multicast_socket(LLMNR_ADDR, LLMNR_PORT)
        if not sock:
            return

        while not self.stop_event.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            if len(data) < 12:
                continue
            txid, flags, qdcount, _, _, _ = struct.unpack(">HHHHHH", data[:12])
            if flags & 0x8000 or qdcount != 1:
                continue

            qname, off = decode_dns_name(data, 12)
            if off + 4 > len(data):
                continue
            qtype, qclass = struct.unpack(">HH", data[off:off + 4])
            if (qclass & 0x7FFF) not in (1, 255):
                continue

            if qname in (self.short_name, self.domain):
                reply_ip = self._pick_ip_for_peer(addr[0])
                resp = build_llmnr_response(
                    qname, qtype, qclass, reply_ip, txid, answer_a=(qtype in (1, 255))
                )
                try:
                    sock.sendto(resp, addr)
                except OSError:
                    pass

        try:
            sock.close()
        except OSError:
            pass

    def _serve_llmnr_ipv6(self):
        """Phản hồi LLMNR trên IPv6 (ff02::1:3:5355) để Windows 10/11 nhận ngay bản ghi IPv4 A không bị trễ."""
        try:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    pass
            sock.bind(("::", LLMNR_PORT))
            mreq6 = socket.inet_pton(socket.AF_INET6, LLMNR_ADDR6) + struct.pack("@I", 0)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq6)
            sock.settimeout(2.0)
        except OSError:
            return

        while not self.stop_event.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            if len(data) < 12:
                continue
            txid, flags, qdcount, _, _, _ = struct.unpack(">HHHHHH", data[:12])
            if flags & 0x8000 or qdcount != 1:
                continue

            qname, off = decode_dns_name(data, 12)
            if off + 4 > len(data):
                continue
            qtype, qclass = struct.unpack(">HH", data[off:off + 4])
            if (qclass & 0x7FFF) not in (1, 255):
                continue

            if qname in (self.short_name, self.domain):
                resp = build_llmnr_response(
                    qname, qtype, qclass, self.primary_ip(), txid, answer_a=(qtype in (1, 255))
                )
                try:
                    sock.sendto(resp, addr)
                except OSError:
                    pass

        try:
            sock.close()
        except OSError:
            pass

    def _serve_nbns(self):
        """Phản hồi NetBIOS Name Service (UDP 137) cho tên ngắn không dấu chấm (vd: http://xlntvdh)."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.bind(("", NBNS_PORT))
            sock.settimeout(2.0)
        except OSError:
            # Cổng 137 cần quyền root/CAP_NET_BIND_SERVICE trên Linux hoặc đã do Windows NetBT quản lý
            return

        while not self.stop_event.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            if len(data) < 50:
                continue
            txid, flags, qdcount, _, _, _ = struct.unpack(">HHHHHH", data[:12])
            # Chỉ xử lý gói truy vấn chuẩn (QR == 0, OPCODE == 0)
            if (flags & 0xF800) != 0 or qdcount != 1:
                continue

            nb_name, suffix, off = decode_netbios_name(data, 12)
            if not nb_name or off + 4 > len(data):
                continue
            qtype, qclass = struct.unpack(">HH", data[off:off + 4])
            if qtype != 0x0020 or qclass != 0x0001:
                continue
            # 0x00 = Workstation Service, 0x20 = File/Server Service (trình duyệt Windows hỏi 0x00)
            if nb_name == self.short_name and suffix in (0x00, 0x20):
                reply_ip = self._pick_ip_for_peer(addr[0])
                raw_qname = data[12:off]
                resp = build_nbns_response(raw_qname, reply_ip, txid)
                try:
                    sock.sendto(resp, addr)
                except OSError:
                    pass

        try:
            sock.close()
        except OSError:
            pass

    def _pick_ip_for_peer(self, peer_ip: str) -> str:
        ips = self.current_ips()
        peer_prefix = ".".join(peer_ip.split(".")[:3]) + "."
        for ip in ips:
            if ip.startswith(peer_prefix):
                return ip
        return ips[0]

    def start(self):
        # Nếu hệ điều hành có sẵn trình Bonjour dns-sd (macOS / Windows Bonjour), đăng ký trực tiếp vào mDNSResponder hệ thống
        dnssd_bin = shutil.which("dns-sd") or ("/usr/bin/dns-sd" if os.path.exists("/usr/bin/dns-sd") else None)
        ip = self.primary_ip()
        if dnssd_bin and not ip.startswith("127."):
            port_str = os.environ.get("SCADA_PORT", "80")
            try:
                self._dnssd_proc = subprocess.Popen(
                    [dnssd_bin, "-P", f"ACV-{self.short_name}", "_http._tcp", "local", port_str, self.domain, ip],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                atexit.register(self.stop)
            except OSError:
                self._dnssd_proc = None

        for target, name in (
            (self._serve_mdns, "scada-mdns"),
            (self._serve_llmnr, "scada-llmnr4"),
            (self._serve_llmnr_ipv6, "scada-llmnr6"),
            (self._serve_nbns, "scada-nbns"),
        ):
            t = threading.Thread(target=target, name=name, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self):
        self.stop_event.set()
        if self._dnssd_proc and self._dnssd_proc.poll() is None:
            try:
                self._dnssd_proc.terminate()
                self._dnssd_proc.wait(timeout=1.5)
            except Exception:
                pass
            self._dnssd_proc = None


def start_background_mdns(domain: str = "", plc_ip: str = "10.0.10.76") -> LocalDomainResponder | None:
    dom = (domain or os.environ.get("SCADA_DOMAIN", "xlntvdh.local")).strip().lower()
    if not dom or not dom.endswith(".local"):
        return None
    resp = LocalDomainResponder(domain=dom, explicit_ip=os.environ.get("SCADA_LAN_IP", ""), plc_ip=plc_ip)
    resp.start()
    return resp


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="SCADA mDNS & LLMNR Responder")
    ap.add_argument("--domain", default=os.environ.get("SCADA_DOMAIN", "xlntvdh.local"))
    ap.add_argument("--ip", default=os.environ.get("SCADA_LAN_IP", ""))
    ap.add_argument("--plc-ip", default="10.0.10.76")
    ap.add_argument("--pidfile", default="")
    args = ap.parse_args()

    if args.pidfile:
        try:
            with open(args.pidfile, "w", encoding="utf-8") as fh:
                fh.write(str(os.getpid()))
        except OSError:
            pass

    responder = LocalDomainResponder(domain=args.domain, explicit_ip=args.ip, plc_ip=args.plc_ip)
    print(f"[mDNS] Advertising {responder.domain} -> {', '.join(responder.current_ips())}", flush=True)
    responder.start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        responder.stop()
