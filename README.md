<p align="center">
  <img src="static/acv-logo.png" alt="ACV - Tổng công ty Cảng hàng không Việt Nam" width="280" style="background:#ffffff;padding:14px 24px;border-radius:14px;" />
</p>

# ACV · Trạm XLNT T1 · LOGO! 8 SCADA Dashboard

Hệ thống SCADA nền web giám sát thời gian thực PLC Siemens LOGO! 8 (`10.0.10.76`) qua giao thức S7 (`snap7`), tích hợp bảo mật **JWT + RBAC**, cảnh báo sự cố `I1–I12`, giám sát phao `I13–I17`, đếm giờ vận hành thiết bị và lưu trữ SQLite.

---

## 1. Triển khai lên Server (`10.0.10.44`) chỉ với 1 lệnh

### Trường hợp A: Dùng tên ngắn cố định nội bộ LAN (`http://xlntvdh` — không cần port)
```bash
git clone https://github.com/TuanDM21/scadaxlnt.git && cd scadaxlnt && ./setup.sh
```
- Script `setup.sh` tự động:
  1. Sinh khoá bảo mật `JWT_SECRET` 256-bit riêng cho server trong `.env`.
  2. Mở trực tiếp **cổng `80`** (qua Caddy Reverse Proxy nếu chạy Docker, qua `CAP_NET_BIND_SERVICE` nếu chạy `systemd`, hoặc tự gắn VirtualHost nếu server đang chạy sẵn Nginx/Apache).
  3. Quảng bá đồng thời tên ngắn **`xlntvdh`** (qua NetBIOS `137/udp` + LLMNR `5355/udp`) và **`xlntvdh.local`** (qua mDNS `5353/udp`).
- Trên máy tính Windows/Linux trong mạng LAN gõ thẳng: **`xlntvdh/`** (hoặc **`http://xlntvdh`**), trên điện thoại iPhone/Android/Mac vào **`http://xlntvdh.local`** — hoàn toàn không cần gõ `:18760`.

### Trường hợp B: Tên miền `HTTPS` cố định miễn phí trọn đời qua 4G / Internet (không cần mua domain, không mở port)
Tự cài Tailscale, đặt tên máy cố định `xlntvdh` và cấp chứng chỉ SSL `https://xlntvdh.<tai-khoan>.ts.net`:
```bash
git clone https://github.com/TuanDM21/scadaxlnt.git && cd scadaxlnt && ./setup.sh --tailscale
```

### Trường hợp C: Dùng tên miền riêng của công ty (`.com` / `.vn`) qua Cloudflare Tunnel
Không cần IP tĩnh, không cần mở port trên Router/Modem tại trạm:
```bash
git clone https://github.com/TuanDM21/scadaxlnt.git && cd scadaxlnt && ./setup.sh --domain xlntvdh.tenmien.com --tunnel <CLOUDFLARE_TUNNEL_TOKEN>
```
*(Trong Cloudflare Zero Trust → Networks → Tunnels → Public Hostname: trỏ `scada.tenmien.com` về `http://scada:8000` nếu chạy Docker, hoặc `http://localhost:80` nếu chạy systemd).*

### Cập nhật phiên bản mới sau này (không mất dữ liệu SQLite & cấu hình)
```bash
git pull && ./setup.sh
```

---

## 2. Chạy nhanh khi phát triển / giả lập
```bash
./start.sh            # kết nối PLC thật (10.0.10.76, TSAP 01.00 -> 02.00)
./start.sh --sim      # chạy chế độ giả lập (không cần PLC)
```

## 3. Tài khoản khởi tạo lần đầu & Phân quyền (RBAC)
Cơ sở dữ liệu SQLite (`data/scada.db`) được khởi tạo tự động ở lần chạy đầu tiên:

| Tài khoản | Mật khẩu mặc định | Vai trò | Quyền hạn |
|---|---|---|---|
| `admin` | `Admin@123` | **Admin** | Toàn quyền giám sát, cấu hình kết nối PLC & luật cảnh báo, quản lý người dùng & Audit Log |
| `vanhanh` | `Vanhanh@123` | **Operator** | Giám sát vận hành, xác nhận cảnh báo, ghi nhận bảo trì, ghi sổ giao ca & xuất CSV |
| `giamsat` | `Giamsat@123` | **Viewer** | Chỉ xem sơ đồ công nghệ, thông số I/O, cảnh báo và báo cáo |

> Đăng nhập lần đầu bằng `admin` và đổi mật khẩu ngay trên thanh thông báo đầu trang.

## 4. Theo dõi kết nối tới PLC

Tab **Kết nối PLC** đọc tệp `data/plc-conntrack.txt` và tự cập nhật mỗi 5 giây khi đang mở. Bảng hiển thị IP nguồn, cổng nguồn và trạng thái TCP. Số **Đang kết nối** chỉ tính trạng thái `ESTABLISHED`. Nếu tệp chưa đọc được hoặc đã quá 30 giây, trang hiển thị trạng thái nguồn dữ liệu.

Trên router hoặc firewall Linux có theo dõi lưu lượng tới PLC, lập lịch xuất bảng conntrack mỗi 5–10 giây. Chạy lệnh sau với tài khoản có quyền đọc conntrack và ghi vào thư mục đích. `SCADA_DATA_DIR` là đường dẫn đến thư mục `data` của SCADA trên bộ lưu trữ dùng chung. Nếu chuyển tệp từ xa, hãy công bố tệp bằng cách đổi tên tệp tạm ngay tại đích, sau khi truyền thành công. Thay IP trong lệnh nếu địa chỉ PLC thay đổi. [Tài liệu conntrack](https://netfilter.org/projects/conntrack-tools/conntrack-manpage.html)

```bash
snapshot="$SCADA_DATA_DIR/plc-conntrack.txt"
temporary=$(mktemp "$SCADA_DATA_DIR/.plc-conntrack.XXXXXX") || exit 1
if conntrack -L -p tcp --orig-dst 10.0.10.76 --dport 102 > "$temporary"; then
  chmod 0640 "$temporary" && mv -f "$temporary" "$snapshot"
fi
rm -f "$temporary"
```

Cấp quyền đọc tệp cho tiến trình SCADA qua nhóm dùng chung. Router chỉ ghi nhận những phiên đi qua hoặc được theo dõi tại thiết bị đó. Nếu PLC và máy khách cùng VLAN và trao đổi trực tiếp qua switch, cần một nguồn quan sát trên đường đi đó để ghi nhận các phiên này.
