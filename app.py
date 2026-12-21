"""LOGO! 8 SCADA Dashboard - Secure Read-Only Monitoring Backend.

Giám sát thời gian thực PLC Siemens LOGO! 8 qua S7 (snap7), xác thực JWT phân quyền RBAC,
cảnh báo sự cố tự động, đếm giờ vận hành thiết bị, lưu trữ SQLite & xuất CSV.
Chạy:  .venv/bin/python app.py        (thêm --sim để chạy giả lập không cần PLC)
"""
from __future__ import annotations

import argparse
import ast
import asyncio
import csv
import io
import ipaddress
import json
import math
import os
import random
import re
import socket
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from mdns import start_background_mdns
from security import (
    create_token_pair,
    decode_and_validate,
    get_client_ip,
    make_auth_dependencies,
    public_user,
    rate_limiter,
)
from storage import Storage, verify_password

BASE = Path(__file__).parent
CONFIG_PATH = BASE / "config.json"
ENV_PATH = BASE / ".env"


def _load_dotenv() -> None:
    if not ENV_PATH.is_file():
        return
    for raw in ENV_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v


_load_dotenv()

# Bản đồ vùng nhớ VM của LOGO! 8 (DB1)
VM = {"I": 1024, "AI": 1032, "Q": 1064, "AQ": 1072, "M": 1104, "AM": 1118}
VM_BLOCK_START, VM_BLOCK_LEN = 1024, 126          # 1024..1149 đọc 1 lần
MAX = {"I": 24, "Q": 20, "M": 64, "AI": 8, "AQ": 8, "AM": 16}

ALL_TAGS = {
    *(f"I{i}" for i in range(1, MAX["I"] + 1)),
    *(f"Q{i}" for i in range(1, MAX["Q"] + 1)),
    *(f"M{i}" for i in range(1, MAX["M"] + 1)),
    *(f"AI{i}" for i in range(1, MAX["AI"] + 1)),
    *(f"AQ{i}" for i in range(1, MAX["AQ"] + 1)),
    *(f"AM{i}" for i in range(1, MAX["AM"] + 1)),
}


def load_config() -> dict:
    return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))


def save_config(cfg: dict) -> None:
    CONFIG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")


# ---------------------------------------------------------------- Safe Alarm Expression Evaluator
def eval_alarm_expr(expr: str, env: dict[str, int | float], validate_only: bool = False) -> bool:
    """Đánh giá biểu thức cảnh báo an toàn qua AST (không dùng eval)."""
    if not expr or not expr.strip():
        raise ValueError("Biểu thức cảnh báo trống")
    try:
        tree = ast.parse(expr.strip(), mode="eval")
    except SyntaxError as e:
        raise ValueError(f"Cú pháp biểu thức không hợp lệ: {expr}") from e

    def _ev(node):
        if isinstance(node, ast.Expression):
            return _ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float, bool)):
            return node.value
        if isinstance(node, ast.Name):
            key = node.id.upper()
            if key not in ALL_TAGS:
                raise ValueError(f"Biến không hợp lệ trong cảnh báo: {node.id}")
            return 0 if validate_only else env.get(key, 0)
        if isinstance(node, ast.UnaryOp):
            v = _ev(node.operand)
            if isinstance(node.op, ast.Not):
                return not bool(v)
            if isinstance(node.op, ast.USub):
                return -v
            raise ValueError("Toán tử một ngôi không được phép")
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                res = True
                for val_node in node.values:
                    v = bool(_ev(val_node))
                    if not validate_only and not v:
                        return False
                    res = res and v
                return res
            if isinstance(node.op, ast.Or):
                res = False
                for val_node in node.values:
                    v = bool(_ev(val_node))
                    if not validate_only and v:
                        return True
                    res = res or v
                return res
            raise ValueError("Toán tử logic không hợp lệ")
        if isinstance(node, ast.Compare):
            left = _ev(node.left)
            for op, comp in zip(node.ops, node.comparators):
                right = _ev(comp)
                if isinstance(op, ast.Eq):
                    ok = left == right
                elif isinstance(op, ast.NotEq):
                    ok = left != right
                elif isinstance(op, ast.Lt):
                    ok = left < right
                elif isinstance(op, ast.LtE):
                    ok = left <= right
                elif isinstance(op, ast.Gt):
                    ok = left > right
                elif isinstance(op, ast.GtE):
                    ok = left >= right
                else:
                    raise ValueError("Phép so sánh không được phép")
                if not validate_only and not ok:
                    return False
                left = right
            return True
        raise ValueError(f"Cấu trúc không được phép trong biểu thức: {type(node).__name__}")

    return bool(_ev(tree))


# --------------------------------------------------------------------------- PLC
class PLCLink:
    def __init__(self, sim: bool = False):
        self.sim = sim
        self.lock = threading.Lock()
        self.client = None
        self.connected = False
        self.last_error = ""
        self.sim_t0 = time.time()

    def _connect(self, cfg: dict):
        if self.sim:
            self.connected = True
            return
        import snap7.logo

        p = cfg["plc"]
        c = snap7.logo.Logo()
        c.connect(p["ip"], int(str(p["tsap_local"]), 0), int(str(p["tsap_remote"]), 0))
        self.client = c
        self.connected = True
        self.last_error = ""

    def _drop(self, err: Exception | str):
        self.connected = False
        self.last_error = str(err)
        try:
            if self.client:
                self.client.disconnect()
        except Exception:
            pass
        self.client = None

    def _read(self, start: int, n: int) -> bytearray:
        if self.sim:
            return self._sim_read(start, n)
        from snap7.type import Area

        return self.client.read_area(Area.DB, 1, start, n)

    def _sim_read(self, start: int, n: int) -> bytearray:
        t = time.time() - self.sim_t0
        b = bytearray(VM_BLOCK_LEN)
        ph = int(t) % 20
        # I1..I12 = 0 (không sự cố); I13..I17 mô phỏng 5 phao báo mức
        b[0] = 0x00
        b[1] = ((1 if ph < 12 else 0) << 4) | ((1 if 4 < ph < 16 else 0) << 5) \
            | ((1 if ph > 6 else 0) << 6) | ((1 if ph > 2 else 0) << 7)
        b[2] = 1 if 8 < ph < 13 else 0
        for i in range(4):
            val = int(500 + 400 * math.sin(t / (6 + i * 3)) + random.uniform(-10, 10))
            b[8 + i * 2:10 + i * 2] = val.to_bytes(2, "big", signed=True)
        q1 = (1 if int(t / 30) % 2 == 0 else 2)
        q1 |= (0x10 if ph < 12 and int(t / 20) % 2 == 0 else 0)
        q1 |= (0x20 if ph < 12 and int(t / 20) % 2 == 1 else 0)
        q1 |= (0x40 if 4 < ph < 16 else 0) | (0x80 if ph > 6 else 0)
        q1 |= (0x04 if ph > 2 else 0)
        q2 = (0x01 if ph > 2 and int(t / 40) % 2 else 0)
        q2 |= (0x02 if ph in (0, 1) else 0) | (0x04 if ph == 18 else 0) | (0x08 if ph > 2 else 0)
        b[40], b[41] = q1, q2
        b[48:50] = int(t * 10 % 1000).to_bytes(2, "big")
        b[80] = 0x13
        b[94:96] = int(t % 32000).to_bytes(2, "big")
        return b[start - VM_BLOCK_START:start - VM_BLOCK_START + n]

    def poll(self, cfg: dict) -> bytearray:
        with self.lock:
            if not self.connected:
                self._connect(cfg)
            return self._read(VM_BLOCK_START, VM_BLOCK_LEN)


# --------------------------------------------------------------------------- State & SCADA Engine
def bits(buf: bytearray, offset: int, count: int) -> list[int]:
    return [(buf[offset + i // 8] >> (i % 8)) & 1 for i in range(count)]


def words(buf: bytearray, offset: int, count: int) -> list[int]:
    return [int.from_bytes(buf[offset + i * 2:offset + i * 2 + 2], "big", signed=True) for i in range(count)]


def dev_signal_val(full: dict, addr: str) -> int:
    m = re.match(r"^([IQM])(\d+)$", (addr or "").strip(), re.I)
    if not m:
        return 0
    arr = full.get(m.group(1).upper(), [])
    idx = int(m.group(2)) - 1
    return int(arr[idx]) if 0 <= idx < len(arr) else 0


class Hub:
    def __init__(self, link: PLCLink, db: Storage):
        self.link = link
        self.db = db
        self.cfg = load_config()
        self._ensure_motor_devices()
        self.state: dict = {"connected": False}
        self.events: deque = deque(maxlen=250)
        for ev in reversed(self.db.list_io_events(limit=80)):
            self.events.appendleft({
                "t": datetime.fromtimestamp(ev["ts"]).strftime("%H:%M:%S"),
                "kind": ev["kind"],
                "text": ev["text"],
            })
        self.prev: dict[str, int] = {}
        self.prev_dev_on: dict[str, bool] = {}
        self.runtime_buf: dict[str, list[float | int]] = {}
        self.runtime_cache: dict[str, dict] = self.db.get_runtime_summary()
        self.last_poll_ts: float | None = None
        self.last_flush_ts: float = time.time()
        self.last_analog_ts: float = 0.0
        self.last_prune_ts: float = time.time()

        # Alarm engine state
        self.cond_since: dict[str, float] = {}
        self.float_samples: dict[str, tuple[str, int, deque[float]]] = {}
        self.active_alarms: dict[str, dict] = self.db.open_or_get_active_alarms()
        self.last_env: dict[str, int | float] = {}

        self.clients: set[WebSocket] = set()
        self.loop: asyncio.AbstractEventLoop | None = None
        self.cycles = 0

    def _motor_ids(self) -> list[str]:
        return [
            k for k in self.cfg.get("process", {}).get("devices", {})
            if k.startswith("pump_") or k.startswith("blower")
        ]

    def _ensure_motor_devices(self):
        self.db.ensure_devices(self._motor_ids())

    def log(self, kind: str, text: str, tag: str = ""):
        self.events.appendleft({"t": datetime.now().strftime("%H:%M:%S"), "kind": kind, "text": text})
        try:
            self.db.add_io_event(kind, tag or kind, text)
        except Exception:
            pass

    def label(self, key: str) -> str:
        lb = self.cfg.get("labels", {}).get(key)
        return f"{key} ({lb})" if lb else key

    def _update_runtime(self, full: dict, now: float):
        dt = max(0.0, min(5.0, (now - self.last_poll_ts) if self.last_poll_ts else 0.0))
        self.last_poll_ts = now
        devs = self.cfg.get("process", {}).get("devices", {})
        for dev_id in self._motor_ids():
            on = bool(dev_signal_val(full, devs[dev_id].get("addr", "")))
            was_on = self.prev_dev_on.get(dev_id, False)
            started = 1 if (on and not was_on and self.cycles > 1) else 0
            self.prev_dev_on[dev_id] = on
            if on or started:
                acc = self.runtime_buf.setdefault(dev_id, [0.0, 0])
                acc[0] += dt if on else 0.0
                acc[1] += started

        if now - self.last_flush_ts >= 5.0:
            if self.runtime_buf:
                deltas = {k: (float(v[0]), int(v[1])) for k, v in self.runtime_buf.items()}
                self.runtime_buf.clear()
                self.db.add_runtime(deltas)
            self.runtime_cache = self.db.get_runtime_summary()
            self.last_flush_ts = now

    def live_runtime(self) -> dict[str, dict]:
        out = {}
        for dev_id in self._motor_ids():
            base = self.runtime_cache.get(dev_id, {
                "dev_id": dev_id, "total_sec": 0.0, "maint_sec": 0.0,
                "maint_limit_hr": 500.0, "starts": 0, "today_sec": 0.0,
                "today_starts": 0, "week_sec": 0.0, "week_starts": 0,
            })
            buf = self.runtime_buf.get(dev_id, [0.0, 0])
            out[dev_id] = {
                **base,
                "total_sec": round(base.get("total_sec", 0.0) + buf[0], 1),
                "maint_sec": round(base.get("maint_sec", 0.0) + buf[0], 1),
                "today_sec": round(base.get("today_sec", 0.0) + buf[0], 1),
                "week_sec": round(base.get("week_sec", 0.0) + buf[0], 1),
                "starts": int(base.get("starts", 0) + buf[1]),
                "today_starts": int(base.get("today_starts", 0) + buf[1]),
            }
        return out

    def _eval_float_chatter(self, env: dict[str, int | float], now: float) -> dict[str, str]:
        max_changes = 5
        window_sec = 60
        targets = {}
        samples = {}
        for device_id, device in self.cfg.get("process", {}).get("devices", {}).items():
            if not device_id.startswith("float_"):
                continue
            addr = device.get("addr", "").strip().upper()
            value = env.get(addr)
            if value not in (0, 1):
                continue

            previous = self.float_samples.get(device_id)
            if previous is None or previous[0] != addr:
                changes = deque(maxlen=max_changes + 1)
            else:
                _, last_value, changes = previous
                if value != last_value:
                    changes.append(now)
            while changes and changes[0] <= now - window_sec:
                changes.popleft()
            samples[device_id] = (addr, int(value), changes)

            rule_id = f"float_chatter:{device_id}"
            targets[rule_id] = device_id
            title = f"{device.get('name') or device_id} ({addr}) đổi trạng thái liên tục"
            if len(changes) > max_changes and rule_id not in self.active_alarms:
                self.active_alarms[rule_id] = self.db.trigger_alarm(
                    rule_id, title, "warning",
                    f"Đổi trạng thái quá {max_changes} lần trong {window_sec} giây",
                )
                self.log("alm", f"CẢNH BÁO [WARNING]: {title}", rule_id)
            elif len(changes) <= max_changes and rule_id in self.active_alarms:
                self.db.clear_alarm(rule_id)
                del self.active_alarms[rule_id]
                self.log("sys", f"Hết cảnh báo: {title}", rule_id)

        self.float_samples = samples
        return targets

    def _eval_alarms(self, connected: bool, env: dict[str, int | float], now: float):
        # 1. PLC Offline built-in alarm
        off_id = "plc_offline"
        if not connected:
            since = self.cond_since.setdefault(off_id, now)
            if now - since >= 5.0 and off_id not in self.active_alarms:
                al = self.db.trigger_alarm(
                    off_id, "Mất kết nối tới PLC LOGO! 8", "critical",
                    f"Mất kết nối S7 tới {self.cfg['plc']['ip']}"
                )
                self.active_alarms[off_id] = al
                self.log("alm", "CẢNH BÁO: Mất kết nối tới PLC", off_id)
        else:
            self.cond_since.pop(off_id, None)
            if off_id in self.active_alarms:
                self.db.clear_alarm(off_id)
                del self.active_alarms[off_id]
                self.log("sys", "Đã khôi phục kết nối PLC", off_id)

        if not connected:
            self.float_samples.clear()
            return

        # 2. User-configured alarm rules
        seen_ids = {off_id}
        for rule in self.cfg.get("alarm_rules", []):
            rid = rule.get("id") or rule.get("title", "rule")
            seen_ids.add(rid)
            if not rule.get("enabled", True):
                self.cond_since.pop(rid, None)
                if rid in self.active_alarms:
                    self.db.clear_alarm(rid)
                    del self.active_alarms[rid]
                continue
            try:
                cond = eval_alarm_expr(rule["expr"], env)
            except Exception:
                cond = False

            if cond:
                since = self.cond_since.setdefault(rid, now)
                delay = max(0, float(rule.get("delay_sec", 0)))
                if now - since >= delay and rid not in self.active_alarms:
                    sev = rule.get("severity", "warning")
                    al = self.db.trigger_alarm(
                        rid, rule["title"], sev, f"{rule['expr']} (duy trì ≥ {int(delay)}s)"
                    )
                    al["target"] = rule.get("target", "")
                    self.active_alarms[rid] = al
                    self.log("alm", f"CẢNH BÁO [{sev.upper()}]: {rule['title']}", rid)
            else:
                self.cond_since.pop(rid, None)
                if rid in self.active_alarms:
                    self.db.clear_alarm(rid)
                    del self.active_alarms[rid]
                    self.log("sys", f"Hết cảnh báo: {rule['title']}", rid)

        # Attach target metadata from rules onto active alarms
        target_map = {r.get("id"): r.get("target", "") for r in self.cfg.get("alarm_rules", [])}
        float_targets = self._eval_float_chatter(env, time.monotonic())
        target_map.update(float_targets)
        seen_ids.update(float_targets)
        for rid in list(self.active_alarms.keys()):
            if rid not in seen_ids:
                self.db.clear_alarm(rid)
                del self.active_alarms[rid]
            else:
                self.active_alarms[rid]["target"] = target_map.get(rid, "")

    def build(self, vm: bytearray) -> dict:
        now = time.time()
        c = {k: min(int(v), MAX[k]) for k, v in self.cfg["counts"].items()}
        off = lambda k: VM[k] - VM_BLOCK_START  # noqa: E731
        full = {
            "I": bits(vm, off("I"), MAX["I"]),
            "Q": bits(vm, off("Q"), MAX["Q"]),
            "M": bits(vm, off("M"), MAX["M"]),
            "AI": words(vm, off("AI"), MAX["AI"]),
            "AQ": words(vm, off("AQ"), MAX["AQ"]),
            "AM": words(vm, off("AM"), MAX["AM"]),
        }
        st = {
            "connected": True,
            "sim": self.link.sim,
            "cycles": self.cycles,
            "time": datetime.now().strftime("%H:%M:%S"),
            "I": full["I"][:c["I"]],
            "Q": full["Q"][:c["Q"]],
            "M": full["M"][:c["M"]],
            "AI": full["AI"][:c["AI"]],
            "AQ": full["AQ"][:c["AQ"]],
            "AM": full["AM"][:c["AM"]],
            "full": {"I": full["I"], "Q": full["Q"], "M": full["M"]},
        }
        for area in ("I", "Q", "M"):
            for i, v in enumerate(st[area]):
                k = f"{area}{i + 1}"
                if k in self.prev and self.prev[k] != v:
                    self.log(area, f"{self.label(k)} → {'BẬT' if v else 'TẮT'}", k)
                self.prev[k] = v

        # Build flat tag map for alarm rules & historian
        env: dict[str, int | float] = {}
        for area in ("I", "Q", "M", "AI", "AQ", "AM"):
            for idx, val in enumerate(full[area]):
                env[f"{area}{idx + 1}"] = val
        self.last_env = env

        self._update_runtime(full, now)
        self._eval_alarms(True, env, now)

        if now - self.last_analog_ts >= 5.0:
            analog_snap = {}
            for area in ("AI", "AQ", "AM"):
                for i in range(c[area]):
                    analog_snap[f"{area}{i + 1}"] = st[area][i]
            if analog_snap:
                self.db.record_analog_batch(analog_snap)
            self.last_analog_ts = now

        if now - self.last_prune_ts >= 3600:
            self.db.prune_old_history(keep_days=30)
            self.last_prune_ts = now

        return st

    def run(self):
        was_connected = None
        while True:
            t0 = time.perf_counter()
            try:
                vm = self.link.poll(self.cfg)
                self.cycles += 1
                self.state = self.build(vm)
                if was_connected is not True:
                    self.log("sys", "Đã kết nối PLC " + ("(giả lập)" if self.link.sim else self.cfg["plc"]["ip"]))
                was_connected = True
            except Exception as e:
                self.link._drop(e)
                self.last_poll_ts = None
                self.state = {"connected": False, "error": str(e), "time": datetime.now().strftime("%H:%M:%S")}
                self._eval_alarms(False, {}, time.time())
                if was_connected is not False:
                    self.log("err", f"Mất kết nối: {e}")
                was_connected = False
                self.broadcast()
                time.sleep(2)
                continue
            self.broadcast()
            time.sleep(max(0.05, self.cfg["plc"].get("poll_ms", 300) / 1000 - (time.perf_counter() - t0)))

    def payload_dict(self) -> dict:
        return {
            "state": self.state,
            "events": list(self.events)[:60],
            "alarms": list(self.active_alarms.values()),
            "runtime": self.live_runtime(),
        }

    def payload(self) -> str:
        return json.dumps(self.payload_dict(), ensure_ascii=False)

    def broadcast(self):
        if not self.loop or not self.clients:
            return
        msg = self.payload()
        for ws in list(self.clients):
            asyncio.run_coroutine_threadsafe(self._send(ws, msg), self.loop)

    async def _send(self, ws: WebSocket, msg: str):
        try:
            await ws.send_text(msg)
        except Exception:
            self.clients.discard(ws)


# --------------------------------------------------------------------------- FastAPI Setup
hub: Hub | None = None
db: Storage | None = None


def get_db() -> Storage:
    assert db is not None
    return db


require_user, require_operator, require_admin = make_auth_dependencies(get_db)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    assert hub is not None
    hub.loop = asyncio.get_running_loop()
    if not getattr(hub, "_started", False):
        hub._started = True
        threading.Thread(target=hub.run, daemon=True).start()
        if os.environ.get("IN_DOCKER") != "1":
            plc_ip = hub.cfg.get("plc", {}).get("ip", "10.0.10.76")
            hub._mdns = start_background_mdns(plc_ip=plc_ip)
    yield


app = FastAPI(title="LOGO! 8 SCADA Dashboard", lifespan=lifespan)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    resp: Response = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    if request.url.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    elif request.url.path == "/" or request.url.path.endswith((".js", ".css", ".html")):
        resp.headers["Cache-Control"] = "no-cache, must-revalidate"
    return resp


# --------------------------------------------------------------------------- Schemas
class LoginReq(BaseModel):
    username: str
    password: str


class RefreshReq(BaseModel):
    refresh_token: str


class LogoutReq(BaseModel):
    refresh_token: str | None = None


class ChangePwReq(BaseModel):
    old_password: str
    new_password: str


class CreateUserReq(BaseModel):
    username: str
    full_name: str
    password: str
    role: str = "viewer"


class UpdateUserReq(BaseModel):
    full_name: str | None = None
    role: str | None = None
    active: bool | None = None


class ResetPwReq(BaseModel):
    new_password: str


class MaintReq(BaseModel):
    note: str = "Bảo trì định kỳ"
    limit_hr: float | None = None


class NoteReq(BaseModel):
    category: str = "general"
    content: str


# --------------------------------------------------------------------------- Public & Auth Routes
@app.get("/")
async def index():
    return FileResponse(BASE / "static" / "index.html")


@app.get("/api/health")
async def health():
    return {"ok": True, "plc_connected": bool(hub and hub.state.get("connected"))}


@app.post("/api/auth/login")
async def login(req: LoginReq, request: Request):
    ip = get_client_ip(request)
    rem = rate_limiter.check(ip, req.username)
    if rem > 0:
        raise HTTPException(
            429, f"Đăng nhập sai quá nhiều lần. Vui lòng thử lại sau {rem} giây."
        )
    u = get_db().get_user_by_username(req.username)
    if not u or not verify_password(req.password, u["password_hash"]):
        locked = rate_limiter.record_failure(ip, req.username)
        get_db().audit(
            req.username.strip() or "?", "-", ip, "login_fail",
            "Sai tên đăng nhập hoặc mật khẩu" + (f" (khoá {locked}s)" if locked else ""),
            "fail",
        )
        raise HTTPException(401, "Sai tên đăng nhập hoặc mật khẩu")
    if not u["active"]:
        get_db().audit(u["username"], u["role"], ip, "login_blocked", "Tài khoản đang bị khoá", "fail")
        raise HTTPException(403, "Tài khoản đã bị vô hiệu hoá, liên hệ Quản trị viên")

    rate_limiter.record_success(ip, u["username"])
    get_db().record_login(u["id"])
    get_db().audit(u["username"], u["role"], ip, "login", "Đăng nhập thành công")
    return create_token_pair(u)


@app.post("/api/auth/refresh")
async def refresh_token(req: RefreshReq):
    u, payload = decode_and_validate(req.refresh_token, get_db(), "refresh")
    get_db().revoke_token(payload["jti"], float(payload["exp"]))
    return create_token_pair(u)


@app.post("/api/auth/logout")
async def logout(req: LogoutReq, request: Request, user: dict = Depends(require_user)):
    payload = getattr(request.state, "jwt_payload", None)
    if payload:
        get_db().revoke_token(payload["jti"], float(payload["exp"]))
    if req.refresh_token:
        try:
            _, rpay = decode_and_validate(req.refresh_token, get_db(), "refresh")
            get_db().revoke_token(rpay["jti"], float(rpay["exp"]))
        except Exception:
            pass
    get_db().audit(user["username"], user["role"], get_client_ip(request), "logout", "Đăng xuất")
    return {"ok": True}


@app.get("/api/auth/me")
async def me(user: dict = Depends(require_user)):
    return public_user(user)


@app.post("/api/auth/change-password")
async def change_password(req: ChangePwReq, request: Request, user: dict = Depends(require_user)):
    ip = get_client_ip(request)
    if not verify_password(req.old_password, user["password_hash"]):
        get_db().audit(user["username"], user["role"], ip, "change_pw_fail", "Mật khẩu hiện tại không đúng", "fail")
        raise HTTPException(400, "Mật khẩu hiện tại không đúng")
    try:
        get_db().set_password(user["id"], req.new_password)
    except ValueError as e:
        raise HTTPException(400, str(e))
    updated = get_db().get_user_by_id(user["id"])
    get_db().audit(user["username"], user["role"], ip, "change_pw", "Đổi mật khẩu cá nhân")
    return create_token_pair(updated)


# --------------------------------------------------------------------------- SCADA Read & Config
@app.get("/api/config")
async def get_config(_user: dict = Depends(require_user)):
    return hub.cfg


@app.put("/api/config")
async def put_config(cfg: dict, request: Request, user: dict = Depends(require_admin)):
    for rule in cfg.get("alarm_rules", []):
        try:
            eval_alarm_expr(rule.get("expr", ""), {}, validate_only=True)
        except ValueError as e:
            raise HTTPException(400, f"Cảnh báo '{rule.get('title', '')}': {e}")

    cfg.pop("controls", None)
    cfg.pop("setpoints", None)
    for dev in cfg.get("process", {}).get("devices", {}).values():
        dev.pop("ctrl", None)
        dev.pop("interlock", None)
        dev.pop("interlock_msg", None)

    plc_changed = cfg.get("plc") != hub.cfg.get("plc")
    hub.cfg = cfg
    hub._ensure_motor_devices()
    hub.prev.clear()
    if plc_changed:
        with hub.link.lock:
            hub.link._drop("Đổi cấu hình PLC, kết nối lại…")
    save_config(cfg)
    hub.log("sys", f"Cấu hình được cập nhật bởi {user['username']}")
    get_db().audit(user["username"], user["role"], get_client_ip(request), "config_save", "Cập nhật cấu hình hệ thống")
    return {"ok": True}


@app.get("/api/state")
async def get_state(_user: dict = Depends(require_user)):
    return hub.payload_dict()


@app.get("/api/plc/connections")
def get_plc_connections(_user: dict = Depends(require_user)):
    plc_ip = hub.cfg["plc"]["ip"]
    snapshot = BASE / "data" / "plc-conntrack.txt"
    result = {"plc_ip": plc_ip, "port": 102, "status": "unavailable", "updated_at": None, "connections": []}
    connections = {}
    try:
        with snapshot.open(encoding="utf-8") as stream:
            updated_at = os.fstat(stream.fileno()).st_mtime
            result["updated_at"] = updated_at
            if time.time() - updated_at > 30:
                result["status"] = "stale"
                return result
            for line in stream:
                match = re.search(
                    r"\btcp\s+6\s+\d+\s+([A-Z_]+)\s+src=(\S+)\s+dst=(\S+)\s+sport=(\d+)\s+dport=(\d+)",
                    line,
                )
                if not match:
                    if line.strip():
                        return result
                    continue
                state, source, destination, source_port, destination_port = match.groups()
                if destination != plc_ip or destination_port != "102":
                    continue
                try:
                    address = str(ipaddress.ip_address(source))
                    port = int(source_port)
                except ValueError:
                    return result
                if not 0 < port < 65536:
                    return result
                connections[address, port] = {"source_ip": address, "source_port": port, "state": state}
    except (OSError, UnicodeError):
        return result
    result["status"] = "ready"
    result["connections"] = [connections[key] for key in sorted(connections)]
    return result


# --------------------------------------------------------------------------- Alarms, Runtime, Historian, Notes
@app.get("/api/alarms")
async def get_alarms(active_only: bool = False, limit: int = Query(200, le=1000), _user: dict = Depends(require_user)):
    return get_db().list_alarms(limit=limit, active_only=active_only)


@app.post("/api/alarms/ack-all")
async def ack_all(request: Request, user: dict = Depends(require_operator)):
    cnt = get_db().ack_all_alarms(user["username"])
    for al in hub.active_alarms.values():
        if not al.get("acked_at"):
            al["acked_at"] = time.time()
            al["acked_by"] = user["username"]
    get_db().audit(user["username"], user["role"], get_client_ip(request), "alarm_ack", f"Xác nhận tất cả ({cnt}) cảnh báo")
    hub.broadcast()
    return {"ok": True, "acked": cnt}


@app.post("/api/alarms/{alarm_id}/ack")
async def ack_one(alarm_id: int, request: Request, user: dict = Depends(require_operator)):
    row = get_db().ack_alarm(alarm_id, user["username"])
    if not row:
        raise HTTPException(404, "Không tìm thấy cảnh báo")
    for rid, al in hub.active_alarms.items():
        if al.get("id") == alarm_id:
            hub.active_alarms[rid] = {**row, "target": al.get("target", "")}
    get_db().audit(user["username"], user["role"], get_client_ip(request), "alarm_ack", f"Xác nhận cảnh báo #{alarm_id}: {row['title']}")
    hub.broadcast()
    return row


@app.get("/api/runtime")
async def get_runtime(_user: dict = Depends(require_user)):
    return hub.live_runtime()


@app.post("/api/runtime/{dev_id}/maintenance")
async def reset_maint(dev_id: str, req: MaintReq, request: Request, user: dict = Depends(require_operator)):
    devs = hub.cfg.get("process", {}).get("devices", {})
    if dev_id not in devs:
        raise HTTPException(404, "Không tìm thấy thiết bị")
    hub.runtime_buf.pop(dev_id, None)
    get_db().reset_maintenance(dev_id, user["username"], req.note, req.limit_hr)
    hub.runtime_cache = get_db().get_runtime_summary()
    dev_name = devs[dev_id].get("name", dev_id)
    hub.log("sys", f"[{user['username']}] Ghi nhận bảo trì {dev_name}: {req.note}", dev_id)
    get_db().audit(
        user["username"], user["role"], get_client_ip(request),
        "maintenance", f"{dev_name}: {req.note}"
    )
    return {"ok": True, "runtime": hub.live_runtime().get(dev_id)}


@app.get("/api/history/events")
async def get_history_events(kind: str = "", limit: int = Query(200, le=1000), _user: dict = Depends(require_user)):
    return get_db().list_io_events(limit=limit, kind=kind)


@app.get("/api/history/analog")
async def get_history_analog(minutes: int = Query(60, ge=5, le=10080), _user: dict = Depends(require_user)):
    return get_db().query_analog_history(minutes=minutes)


@app.get("/api/notes")
async def get_notes(limit: int = Query(100, le=500), _user: dict = Depends(require_user)):
    return get_db().list_shift_notes(limit=limit)


@app.post("/api/notes")
async def add_note(req: NoteReq, request: Request, user: dict = Depends(require_operator)):
    try:
        note = get_db().add_shift_note(user["username"], user["full_name"], req.category, req.content)
    except ValueError as e:
        raise HTTPException(400, str(e))
    get_db().audit(user["username"], user["role"], get_client_ip(request), "shift_note", req.content[:120])
    return note


# --------------------------------------------------------------------------- CSV Exports & Backup
def _csv_response(filename: str, headers: list[str], rows: list[list]) -> StreamingResponse:
    buf = io.StringIO()
    buf.write("\ufeff")  # UTF-8 BOM để mở trực tiếp bằng Excel đúng tiếng Việt
    writer = csv.writer(buf)
    writer.writerow(headers)
    writer.writerows(rows)
    return StreamingResponse(
        iter([buf.getvalue().encode("utf-8")]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _fmt_ts(ts: float | None) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else ""


@app.get("/api/export/{kind}")
async def export_csv(kind: str, user: dict = Depends(require_user)):
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if kind == "events":
        rows = get_db().list_io_events(limit=2000)
        return _csv_response(
            f"io_events_{stamp}.csv",
            ["Thời gian", "Nhóm", "Tín hiệu", "Nội dung"],
            [[_fmt_ts(r["ts"]), r["kind"], r["tag"], r["text"]] for r in rows],
        )
    if kind == "alarms":
        rows = get_db().list_alarms(limit=2000)
        return _csv_response(
            f"alarms_{stamp}.csv",
            ["ID", "Mức độ", "Tiêu đề", "Chi tiết", "Bắt đầu", "Kết thúc", "Người xác nhận", "Lúc xác nhận"],
            [[r["id"], r["severity"], r["title"], r["detail"], _fmt_ts(r["triggered_at"]),
              _fmt_ts(r["cleared_at"]), r["acked_by"] or "", _fmt_ts(r["acked_at"])] for r in rows],
        )
    if kind == "runtime":
        rt = hub.live_runtime()
        devs = hub.cfg.get("process", {}).get("devices", {})
        return _csv_response(
            f"device_runtime_{stamp}.csv",
            ["Mã", "Thiết bị", "Địa chỉ", "Giờ chạy hôm nay", "Giờ chạy 7 ngày",
             "Tổng giờ chạy", "Giờ sau bảo trì", "Định mức bảo trì (h)", "Tổng lần khởi động", "Bảo trì gần nhất"],
            [[
                k, devs.get(k, {}).get("name", k), devs.get(k, {}).get("addr", ""),
                round(v["today_sec"] / 3600, 2), round(v["week_sec"] / 3600, 2),
                round(v["total_sec"] / 3600, 2), round(v["maint_sec"] / 3600, 2),
                v["maint_limit_hr"], v["starts"], _fmt_ts(v.get("last_maint_at")),
            ] for k, v in rt.items()],
        )
    if kind == "notes":
        rows = get_db().list_shift_notes(limit=1000)
        return _csv_response(
            f"shift_notes_{stamp}.csv",
            ["Thời gian", "Tài khoản", "Họ tên", "Phân loại", "Nội dung"],
            [[_fmt_ts(r["ts"]), r["username"], r["full_name"], r["category"], r["content"]] for r in rows],
        )
    if kind == "audit":
        if user["role"] != "admin":
            raise HTTPException(403, "Chỉ Quản trị viên mới được xuất nhật ký bảo mật")
        rows = get_db().list_audit(limit=3000)
        return _csv_response(
            f"security_audit_{stamp}.csv",
            ["Thời gian", "Tài khoản", "Vai trò", "IP", "Hành động", "Trạng thái", "Chi tiết"],
            [[_fmt_ts(r["ts"]), r["username"], r["role"], r["ip"], r["action"], r["status"], r["detail"]] for r in rows],
        )
    raise HTTPException(404, "Loại báo cáo không tồn tại")


@app.get("/api/backup/config")
async def backup_config(_user: dict = Depends(require_admin)):
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    body = json.dumps(hub.cfg, ensure_ascii=False, indent=2).encode("utf-8")
    return Response(
        content=body,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="logo_scada_config_{stamp}.json"'},
    )


# --------------------------------------------------------------------------- Admin: Users & Audit
@app.get("/api/users")
async def list_users(_user: dict = Depends(require_admin)):
    return get_db().list_users()


@app.post("/api/users")
async def create_user(req: CreateUserReq, request: Request, user: dict = Depends(require_admin)):
    try:
        created = get_db().create_user(req.username, req.full_name, req.password, req.role)
    except ValueError as e:
        raise HTTPException(400, str(e))
    get_db().audit(
        user["username"], user["role"], get_client_ip(request),
        "user_create", f"Tạo tài khoản {created['username']} ({created['role']})"
    )
    return public_user(created)


@app.patch("/api/users/{uid}")
async def update_user(uid: int, req: UpdateUserReq, request: Request, user: dict = Depends(require_admin)):
    if uid == user["id"] and req.active is False:
        raise HTTPException(400, "Không thể tự khoá tài khoản đang đăng nhập")
    try:
        get_db().update_user(uid, full_name=req.full_name, role=req.role, active=req.active)
    except ValueError as e:
        raise HTTPException(400, str(e))
    target = get_db().get_user_by_id(uid)
    get_db().audit(
        user["username"], user["role"], get_client_ip(request),
        "user_update", f"Cập nhật {target['username']}: role={target['role']}, active={target['active']}"
    )
    return {"ok": True}


@app.post("/api/users/{uid}/reset-password")
async def admin_reset_pw(uid: int, req: ResetPwReq, request: Request, user: dict = Depends(require_admin)):
    target = get_db().get_user_by_id(uid)
    if not target:
        raise HTTPException(404, "Không tìm thấy người dùng")
    try:
        get_db().set_password(uid, req.new_password)
    except ValueError as e:
        raise HTTPException(400, str(e))
    get_db().audit(
        user["username"], user["role"], get_client_ip(request),
        "user_reset_pw", f"Đặt lại mật khẩu cho {target['username']}"
    )
    return {"ok": True}


@app.delete("/api/users/{uid}")
async def delete_user(uid: int, request: Request, user: dict = Depends(require_admin)):
    if uid == user["id"]:
        raise HTTPException(400, "Không thể tự xoá tài khoản đang đăng nhập")
    target = get_db().get_user_by_id(uid)
    if not target:
        raise HTTPException(404, "Không tìm thấy người dùng")
    try:
        get_db().delete_user(uid)
    except ValueError as e:
        raise HTTPException(400, str(e))
    get_db().audit(
        user["username"], user["role"], get_client_ip(request),
        "user_delete", f"Xoá tài khoản {target['username']}"
    )
    return {"ok": True}


@app.get("/api/audit")
async def get_audit(action: str = "", limit: int = Query(200, le=1000), _user: dict = Depends(require_admin)):
    return get_db().list_audit(limit=limit, action=action)


# --------------------------------------------------------------------------- Authenticated WebSocket
@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    token = ws.query_params.get("token", "")
    await ws.accept()
    try:
        decode_and_validate(token, get_db(), "access")
    except HTTPException:
        await ws.close(code=4401)
        return
    hub.clients.add(ws)
    await ws.send_text(hub.payload())
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        hub.clients.discard(ws)


app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")


def init_runtime(sim: bool = False):
    global db, hub
    db = Storage()
    hub = Hub(PLCLink(sim=sim), db)


def _can_bind_port(host: str, port: int) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host, port))
            return True
    except OSError:
        return False


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--sim", action="store_true", help="chạy giả lập, không cần PLC")
    ap.add_argument("--port", type=int, default=int(os.environ.get("SCADA_PORT", "8000")))
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--no-port80", action="store_true", help="không tự động mở thêm cổng 80")
    ap.add_argument("--pidfile", default="", help="ghi PID ra file để setup.sh quản lý khởi động lại")
    a = ap.parse_args()
    if a.pidfile:
        try:
            Path(a.pidfile).write_text(str(os.getpid()), encoding="utf-8")
        except OSError:
            pass
    init_runtime(sim=a.sim)

    domain = os.environ.get("SCADA_DOMAIN", "xlntvdh.local").strip()
    short_dom = domain[:-6] if domain.endswith(".local") else domain
    also_80 = bool(
        not a.no_port80
        and a.port != 80
        and os.environ.get("IN_DOCKER") != "1"
        and _can_bind_port(a.host, 80)
    )

    async def _serve_all():
        servers = [uvicorn.Server(uvicorn.Config(app, host=a.host, port=a.port, log_level="warning"))]
        if also_80:
            servers.append(uvicorn.Server(uvicorn.Config(app, host=a.host, port=80, log_level="warning")))
        await asyncio.gather(*(s.serve() for s in servers))

    print(f"\n  LOGO! 8 SCADA Dashboard: http://localhost:{a.port}", flush=True)
    if domain:
        suffix = "" if (a.port == 80 or also_80) else f":{a.port}"
        print(f"  Truy cập nhanh LAN     : http://{short_dom}{suffix}  hoặc  http://{domain}{suffix}", flush=True)
    print("", flush=True)
    asyncio.run(_serve_all())
