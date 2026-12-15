"""SQLite persistence for LOGO! 8 SCADA system.

Stores users, audit trail, alarms, I/O events, analog history,
equipment runtime counters, and shift handover notes.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
import time
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).parent
DATA_DIR = BASE / "data"
DB_PATH = DATA_DIR / "scada.db"
PW_ITERATIONS = 260_000


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PW_ITERATIONS)
    return f"pbkdf2_sha256${PW_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algo, iters, salt_hex, dk_hex = encoded.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters)
        )
        return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False


class Storage:
    def __init__(self, db_path: Path = DB_PATH):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.execute("PRAGMA foreign_keys=ON")
            self._init_schema()
            self._seed_users()
        try:
            os.chmod(db_path, 0o600)
        except OSError:
            pass

    def _init_schema(self):
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                full_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin','operator','viewer')),
                active INTEGER NOT NULL DEFAULT 1,
                must_change_pw INTEGER NOT NULL DEFAULT 0,
                token_version INTEGER NOT NULL DEFAULT 1,
                created_at REAL NOT NULL,
                last_login REAL
            );

            CREATE TABLE IF NOT EXISTS revoked_tokens (
                jti TEXT PRIMARY KEY,
                exp REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                ip TEXT NOT NULL,
                action TEXT NOT NULL,
                detail TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'ok'
            );
            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);

            CREATE TABLE IF NOT EXISTS io_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                kind TEXT NOT NULL,
                tag TEXT NOT NULL,
                text TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_io_events_ts ON io_events(ts DESC);

            CREATE TABLE IF NOT EXISTS analog_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                tag TEXT NOT NULL,
                val REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_analog_ts ON analog_history(tag, ts DESC);

            CREATE TABLE IF NOT EXISTS alarms (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                detail TEXT NOT NULL,
                triggered_at REAL NOT NULL,
                cleared_at REAL,
                acked_at REAL,
                acked_by TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_alarms_trig ON alarms(triggered_at DESC);

            CREATE TABLE IF NOT EXISTS device_runtime (
                dev_id TEXT PRIMARY KEY,
                total_sec REAL NOT NULL DEFAULT 0,
                maint_sec REAL NOT NULL DEFAULT 0,
                maint_limit_hr REAL NOT NULL DEFAULT 500,
                starts INTEGER NOT NULL DEFAULT 0,
                last_maint_at REAL,
                last_maint_by TEXT,
                last_maint_note TEXT
            );

            CREATE TABLE IF NOT EXISTS device_daily (
                day TEXT NOT NULL,
                dev_id TEXT NOT NULL,
                run_sec REAL NOT NULL DEFAULT 0,
                starts INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (day, dev_id)
            );

            CREATE TABLE IF NOT EXISTS shift_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                username TEXT NOT NULL,
                full_name TEXT NOT NULL,
                category TEXT NOT NULL,
                content TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_shift_ts ON shift_notes(ts DESC);

            CREATE TABLE IF NOT EXISTS schedules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                time_hm TEXT NOT NULL,
                days TEXT NOT NULL DEFAULT '0,1,2,3,4,5,6',
                address TEXT NOT NULL,
                action TEXT NOT NULL,
                value INTEGER NOT NULL DEFAULT 1,
                duration_sec INTEGER NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 1,
                last_run_slot TEXT
            );
            """
        )
        self.conn.commit()

    def _seed_users(self):
        cur = self.conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
        if cur["c"] > 0:
            return
        now = time.time()
        defaults = [
            ("admin", "Quản trị hệ thống", hash_password("Admin@123"), "admin", 1),
            ("vanhanh", "Ca trực vận hành", hash_password("Vanhanh@123"), "operator", 0),
            ("giamsat", "Tài khoản giám sát", hash_password("Giamsat@123"), "viewer", 0),
        ]
        self.conn.executemany(
            """INSERT INTO users (username, full_name, password_hash, role, must_change_pw, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            [(u, n, p, r, m, now) for u, n, p, r, m in defaults],
        )
        self.conn.commit()

    # ---------------------------------------------------------------- Users
    def get_user_by_username(self, username: str) -> dict | None:
        with self.lock:
            row = self.conn.execute(
                "SELECT * FROM users WHERE LOWER(username)=LOWER(?)", (username.strip(),)
            ).fetchone()
            return dict(row) if row else None

    def get_user_by_id(self, uid: int) -> dict | None:
        with self.lock:
            row = self.conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            return dict(row) if row else None

    def list_users(self) -> list[dict]:
        with self.lock:
            rows = self.conn.execute(
                """SELECT id, username, full_name, role, active, must_change_pw,
                          created_at, last_login FROM users ORDER BY id"""
            ).fetchall()
            return [dict(r) for r in rows]

    def record_login(self, uid: int):
        with self.lock:
            self.conn.execute("UPDATE users SET last_login=? WHERE id=?", (time.time(), uid))
            self.conn.commit()

    def create_user(self, username: str, full_name: str, password: str, role: str) -> dict:
        username = username.strip()
        if not username or len(username) < 3:
            raise ValueError("Tên đăng nhập tối thiểu 3 ký tự")
        if len(password) < 6:
            raise ValueError("Mật khẩu tối thiểu 6 ký tự")
        if role not in ("admin", "operator", "viewer"):
            raise ValueError("Vai trò không hợp lệ")
        with self.lock:
            if self.get_user_by_username(username):
                raise ValueError("Tên đăng nhập đã tồn tại")
            cur = self.conn.execute(
                """INSERT INTO users (username, full_name, password_hash, role, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (username, full_name.strip() or username, hash_password(password), role, time.time()),
            )
            self.conn.commit()
            return self.get_user_by_id(cur.lastrowid)

    def update_user(self, uid: int, *, full_name: str | None = None, role: str | None = None, active: bool | None = None):
        with self.lock:
            u = self.get_user_by_id(uid)
            if not u:
                raise ValueError("Không tìm thấy người dùng")
            if role is not None and role not in ("admin", "operator", "viewer"):
                raise ValueError("Vai trò không hợp lệ")
            # Prevent locking or demoting the last active admin
            if u["role"] == "admin" and ((role and role != "admin") or active is False):
                admins = self.conn.execute(
                    "SELECT COUNT(*) AS c FROM users WHERE role='admin' AND active=1 AND id!=?", (uid,)
                ).fetchone()["c"]
                if admins == 0:
                    raise ValueError("Hệ thống phải có ít nhất 1 Quản trị viên đang hoạt động")
            new_name = full_name.strip() if full_name is not None else u["full_name"]
            new_role = role if role is not None else u["role"]
            new_active = (1 if active else 0) if active is not None else u["active"]
            bump = 1 if (new_role != u["role"] or new_active != u["active"]) else 0
            self.conn.execute(
                """UPDATE users SET full_name=?, role=?, active=?,
                          token_version=token_version+? WHERE id=?""",
                (new_name, new_role, new_active, bump, uid),
            )
            self.conn.commit()

    def set_password(self, uid: int, new_password: str):
        if len(new_password) < 6:
            raise ValueError("Mật khẩu mới phải từ 6 ký tự trở lên")
        with self.lock:
            self.conn.execute(
                """UPDATE users SET password_hash=?, must_change_pw=0,
                          token_version=token_version+1 WHERE id=?""",
                (hash_password(new_password), uid),
            )
            self.conn.commit()

    def delete_user(self, uid: int):
        with self.lock:
            u = self.get_user_by_id(uid)
            if not u:
                raise ValueError("Không tìm thấy người dùng")
            if u["role"] == "admin":
                admins = self.conn.execute(
                    "SELECT COUNT(*) AS c FROM users WHERE role='admin' AND active=1 AND id!=?", (uid,)
                ).fetchone()["c"]
                if admins == 0:
                    raise ValueError("Không thể xoá Quản trị viên duy nhất")
            self.conn.execute("DELETE FROM users WHERE id=?", (uid,))
            self.conn.commit()

    # ---------------------------------------------------------------- Tokens
    def revoke_token(self, jti: str, exp: float):
        with self.lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO revoked_tokens (jti, exp) VALUES (?, ?)", (jti, exp)
            )
            self.conn.execute("DELETE FROM revoked_tokens WHERE exp < ?", (time.time(),))
            self.conn.commit()

    def is_revoked(self, jti: str) -> bool:
        with self.lock:
            row = self.conn.execute(
                "SELECT 1 FROM revoked_tokens WHERE jti=?", (jti,)
            ).fetchone()
            return row is not None

    # ---------------------------------------------------------------- Audit
    def audit(self, username: str, role: str, ip: str, action: str, detail: str, status: str = "ok"):
        with self.lock:
            self.conn.execute(
                """INSERT INTO audit_log (ts, username, role, ip, action, detail, status)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (time.time(), username, role, ip, action, detail, status),
            )
            self.conn.commit()

    def list_audit(self, limit: int = 200, action: str = "") -> list[dict]:
        with self.lock:
            if action:
                rows = self.conn.execute(
                    "SELECT * FROM audit_log WHERE action=? ORDER BY ts DESC LIMIT ?",
                    (action, limit),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM audit_log ORDER BY ts DESC LIMIT ?", (limit,)
                ).fetchall()
            return [dict(r) for r in rows]

    # ---------------------------------------------------------------- Events & Historian
    def add_io_event(self, kind: str, tag: str, text: str):
        with self.lock:
            self.conn.execute(
                "INSERT INTO io_events (ts, kind, tag, text) VALUES (?, ?, ?, ?)",
                (time.time(), kind, tag, text),
            )
            self.conn.commit()

    def list_io_events(self, limit: int = 200, kind: str = "") -> list[dict]:
        with self.lock:
            if kind:
                rows = self.conn.execute(
                    "SELECT * FROM io_events WHERE kind=? ORDER BY ts DESC LIMIT ?",
                    (kind, limit),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM io_events ORDER BY ts DESC LIMIT ?", (limit,)
                ).fetchall()
            return [dict(r) for r in rows]

    def record_analog_batch(self, values: dict[str, float]):
        now = time.time()
        with self.lock:
            self.conn.executemany(
                "INSERT INTO analog_history (ts, tag, val) VALUES (?, ?, ?)",
                [(now, k, float(v)) for k, v in values.items()],
            )
            self.conn.commit()

    def query_analog_history(self, minutes: int = 60) -> dict[str, list[list[float]]]:
        since = time.time() - minutes * 60
        with self.lock:
            rows = self.conn.execute(
                "SELECT ts, tag, val FROM analog_history WHERE ts >= ? ORDER BY ts ASC",
                (since,),
            ).fetchall()
        out: dict[str, list[list[float]]] = {}
        for r in rows:
            out.setdefault(r["tag"], []).append([round(r["ts"], 1), r["val"]])
        # Downsample if very dense (>500 points per series)
        for k, pts in out.items():
            if len(pts) > 500:
                step = max(1, len(pts) // 500)
                out[k] = pts[::step]
        return out

    def prune_old_history(self, keep_days: int = 30):
        cutoff = time.time() - keep_days * 86400
        with self.lock:
            self.conn.execute("DELETE FROM analog_history WHERE ts < ?", (cutoff,))
            self.conn.execute("DELETE FROM io_events WHERE ts < ?", (cutoff,))
            self.conn.execute("DELETE FROM revoked_tokens WHERE exp < ?", (time.time(),))
            self.conn.commit()

    # ---------------------------------------------------------------- Alarms
    def open_or_get_active_alarms(self) -> dict[str, dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT * FROM alarms WHERE cleared_at IS NULL ORDER BY triggered_at DESC"
            ).fetchall()
            return {r["rule_id"]: dict(r) for r in rows}

    def trigger_alarm(self, rule_id: str, title: str, severity: str, detail: str) -> dict:
        now = time.time()
        with self.lock:
            existing = self.conn.execute(
                "SELECT * FROM alarms WHERE rule_id=? AND cleared_at IS NULL", (rule_id,)
            ).fetchone()
            if existing:
                return dict(existing)
            cur = self.conn.execute(
                """INSERT INTO alarms (rule_id, title, severity, detail, triggered_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (rule_id, title, severity, detail, now),
            )
            self.conn.commit()
            row = self.conn.execute("SELECT * FROM alarms WHERE id=?", (cur.lastrowid,)).fetchone()
            return dict(row)

    def clear_alarm(self, rule_id: str):
        with self.lock:
            self.conn.execute(
                "UPDATE alarms SET cleared_at=? WHERE rule_id=? AND cleared_at IS NULL",
                (time.time(), rule_id),
            )
            self.conn.commit()

    def ack_alarm(self, alarm_id: int, username: str) -> dict | None:
        with self.lock:
            self.conn.execute(
                "UPDATE alarms SET acked_at=COALESCE(acked_at, ?), acked_by=COALESCE(acked_by, ?) WHERE id=?",
                (time.time(), username, alarm_id),
            )
            self.conn.commit()
            row = self.conn.execute("SELECT * FROM alarms WHERE id=?", (alarm_id,)).fetchone()
            return dict(row) if row else None

    def ack_all_alarms(self, username: str) -> int:
        with self.lock:
            cur = self.conn.execute(
                "UPDATE alarms SET acked_at=?, acked_by=? WHERE acked_at IS NULL",
                (time.time(), username),
            )
            self.conn.commit()
            return cur.rowcount

    def list_alarms(self, limit: int = 200, active_only: bool = False) -> list[dict]:
        with self.lock:
            if active_only:
                rows = self.conn.execute(
                    "SELECT * FROM alarms WHERE cleared_at IS NULL ORDER BY triggered_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM alarms ORDER BY (cleared_at IS NULL) DESC, triggered_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    # ---------------------------------------------------------------- Device Runtime
    def ensure_devices(self, dev_ids: list[str]):
        with self.lock:
            self.conn.executemany(
                "INSERT OR IGNORE INTO device_runtime (dev_id) VALUES (?)",
                [(d,) for d in dev_ids],
            )
            self.conn.commit()

    def add_runtime(self, deltas: dict[str, tuple[float, int]]):
        """deltas: dev_id -> (run_seconds, new_starts)"""
        if not deltas:
            return
        day = datetime.now().strftime("%Y-%m-%d")
        with self.lock:
            for dev_id, (sec, starts) in deltas.items():
                if sec <= 0 and starts <= 0:
                    continue
                self.conn.execute(
                    """INSERT INTO device_runtime (dev_id, total_sec, maint_sec, starts)
                       VALUES (?, ?, ?, ?)
                       ON CONFLICT(dev_id) DO UPDATE SET
                         total_sec = total_sec + excluded.total_sec,
                         maint_sec = maint_sec + excluded.maint_sec,
                         starts = starts + excluded.starts""",
                    (dev_id, sec, sec, starts),
                )
                self.conn.execute(
                    """INSERT INTO device_daily (day, dev_id, run_sec, starts)
                       VALUES (?, ?, ?, ?)
                       ON CONFLICT(day, dev_id) DO UPDATE SET
                         run_sec = run_sec + excluded.run_sec,
                         starts = starts + excluded.starts""",
                    (day, dev_id, sec, starts),
                )
            self.conn.commit()

    def get_runtime_summary(self) -> dict[str, dict]:
        day = datetime.now().strftime("%Y-%m-%d")
        with self.lock:
            totals = {
                r["dev_id"]: dict(r)
                for r in self.conn.execute("SELECT * FROM device_runtime").fetchall()
            }
            today = {
                r["dev_id"]: dict(r)
                for r in self.conn.execute(
                    "SELECT dev_id, run_sec, starts FROM device_daily WHERE day=?", (day,)
                ).fetchall()
            }
            week_rows = self.conn.execute(
                """SELECT dev_id, SUM(run_sec) AS sec7, SUM(starts) AS st7
                   FROM device_daily WHERE day >= date('now','localtime','-6 days')
                   GROUP BY dev_id"""
            ).fetchall()
            week = {r["dev_id"]: dict(r) for r in week_rows}
        out = {}
        for dev_id, t in totals.items():
            td = today.get(dev_id, {})
            wk = week.get(dev_id, {})
            out[dev_id] = {
                **t,
                "today_sec": td.get("run_sec", 0.0),
                "today_starts": td.get("starts", 0),
                "week_sec": wk.get("sec7", 0.0) or 0.0,
                "week_starts": wk.get("st7", 0) or 0,
            }
        return out

    def reset_maintenance(self, dev_id: str, username: str, note: str, limit_hr: float | None = None):
        with self.lock:
            if limit_hr is not None and limit_hr > 0:
                self.conn.execute(
                    """UPDATE device_runtime SET maint_sec=0, maint_limit_hr=?,
                              last_maint_at=?, last_maint_by=?, last_maint_note=?
                       WHERE dev_id=?""",
                    (limit_hr, time.time(), username, note.strip(), dev_id),
                )
            else:
                self.conn.execute(
                    """UPDATE device_runtime SET maint_sec=0,
                              last_maint_at=?, last_maint_by=?, last_maint_note=?
                       WHERE dev_id=?""",
                    (time.time(), username, note.strip(), dev_id),
                )
            self.conn.commit()

    # ---------------------------------------------------------------- Shift Notes
    def add_shift_note(self, username: str, full_name: str, category: str, content: str) -> dict:
        content = content.strip()
        if not content:
            raise ValueError("Nội dung ghi chú không được để trống")
        with self.lock:
            cur = self.conn.execute(
                """INSERT INTO shift_notes (ts, username, full_name, category, content)
                   VALUES (?, ?, ?, ?, ?)""",
                (time.time(), username, full_name, category or "general", content),
            )
            self.conn.commit()
            row = self.conn.execute(
                "SELECT * FROM shift_notes WHERE id=?", (cur.lastrowid,)
            ).fetchone()
            return dict(row)

    def list_shift_notes(self, limit: int = 100) -> list[dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT * FROM shift_notes ORDER BY ts DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    # ---------------------------------------------------------------- Schedules
    def list_schedules(self) -> list[dict]:
        with self.lock:
            rows = self.conn.execute("SELECT * FROM schedules ORDER BY time_hm ASC, id ASC").fetchall()
            return [dict(r) for r in rows]

    def add_schedule(
        self, name: str, time_hm: str, days: str, address: str, action: str, value: int, duration_sec: int
    ) -> dict:
        if not name.strip():
            raise ValueError("Tên lịch không được để trống")
        with self.lock:
            cur = self.conn.execute(
                """INSERT INTO schedules (name, time_hm, days, address, action, value, duration_sec, enabled)
                   VALUES (?, ?, ?, ?, ?, ?, ?, 1)""",
                (name.strip(), time_hm.strip(), days.strip(), address.strip().upper(), action, int(value), max(0, int(duration_sec))),
            )
            self.conn.commit()
            row = self.conn.execute("SELECT * FROM schedules WHERE id=?", (cur.lastrowid,)).fetchone()
            return dict(row)

    def toggle_schedule(self, sid: int, enabled: bool) -> dict | None:
        with self.lock:
            self.conn.execute("UPDATE schedules SET enabled=? WHERE id=?", (1 if enabled else 0, sid))
            self.conn.commit()
            row = self.conn.execute("SELECT * FROM schedules WHERE id=?", (sid,)).fetchone()
            return dict(row) if row else None

    def mark_schedule_ran(self, sid: int, slot: str):
        with self.lock:
            self.conn.execute("UPDATE schedules SET last_run_slot=? WHERE id=?", (slot, sid))
            self.conn.commit()

    def delete_schedule(self, sid: int):
        with self.lock:
            self.conn.execute("DELETE FROM schedules WHERE id=?", (sid,))
            self.conn.commit()
