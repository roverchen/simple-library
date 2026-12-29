#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
幼兒園圖書資訊管理系統 — 後端伺服器

只用 Python 標準函式庫：HTTP 伺服器 + SQLite，沒有 npm / pip 相依套件，
可完全離線執行。

啟動：
    python3 server.py                 # http://localhost:8000
    python3 server.py --port 8080
    python3 server.py --host 127.0.0.1
    python3 server.py --https --cert cert.pem --key key.pem

資料庫預設位於 data/library.db，可用 --db 指定其他位置。
"""

import argparse
import csv
import hashlib
import hmac
import io
import json
import math
import os
import re
import subprocess
import secrets
import smtplib
import socket
import sqlite3
import ssl
import sys
import threading
import time
import traceback
from datetime import datetime, timedelta
from email.message import EmailMessage
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from pdf_report import build_table_pdf, SCHOOL_NAME_LINES
from qr import encode as qr_encode, matrix_to_png_bytes as qr_png

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.path.join(BASE_DIR, "data", "library.db")

APP_ID = "幼兒園圖書資訊管理系統"
BACKUP_VERSION = 3
BACKUP_DIR = os.path.join(BASE_DIR, "data", "backups")
BACKUP_RETENTION = 10
DEFAULT_CLASSES = ["太陽班", "月亮班", "星星班", "彩虹班", "白雲班", "小草班"]
DEFAULT_PASSWORD = "1234"
DEFAULT_ROOT_USERNAME = "root"
DEFAULT_ADMIN_USERNAME = "admin"

SESSION_TTL = 12 * 60 * 60          # 12 小時
PBKDF2_ITERATIONS = 200_000
MAX_BODY = 64 * 1024 * 1024         # 匯入備份上限 64 MB
MAX_JSON = 2 * 1024 * 1024          # 其他 API 上限 2 MB
MAX_BOOKS = 100_000
MAX_LOGS = 500_000
MAX_MEMBERS_PER_CLASS = 2_000

# 忘記密碼
RESET_CODE_TTL = 10 * 60            # 驗證碼 10 分鐘內有效
RESET_MAX_ATTEMPTS = 5              # 同一組驗證碼最多嘗試 5 次
RECOVERY_RATE_WINDOW = 15 * 60      # 限流視窗（秒）
RECOVERY_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# 靜態檔案採白名單；同一個目錄內有名冊、照片、備份與後端原始碼，
# 不應因為檔案剛好存在就被區網使用者下載。
STATIC_ALLOWED_FILES = {"index.html"}
STATIC_ALLOWED_PREFIXES = ("vendor", "docs")

_lock = threading.Lock()
_login_attempts = {}                # ip -> [count, window_start]
_recovery_attempts = {}             # bucket -> {key: [count, window_start]}


class ApiError(Exception):
    def __init__(self, status, message, **extra):
        super().__init__(message)
        self.status = status
        self.message = message
        self.extra = extra


# --------------------------------------------------------------------------
# 資料庫
# --------------------------------------------------------------------------

DB_PATH = DEFAULT_DB


def connect(db_path=None):
    conn = sqlite3.connect(db_path or DB_PATH, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return "pbkdf2_sha256${}${}${}".format(
        PBKDF2_ITERATIONS, salt.hex(), digest.hex()
    )


def verify_password(password, stored):
    try:
        algo, iterations, salt, expected = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iterations)
        )
        return hmac.compare_digest(digest.hex(), expected)
    except (ValueError, TypeError):
        return False


def get_setting(conn, key, default):
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    if row is None or row["value"] is None:
        return default
    try:
        return str(row["value"])
    except Exception:
        return default


# --------------------------------------------------------------------------
# 忘記密碼：限流、Email、本機復原碼
# --------------------------------------------------------------------------

def rate_limit(bucket, key, limit, window=RECOVERY_RATE_WINDOW):
    """簡單的記憶體限流；達上限時回 429。成功後可用 clear_rate_limit 清除。"""
    now = time.time()
    with _lock:
        entries = _recovery_attempts.setdefault(bucket, {})
        entry = entries.get(key)
        if not entry or now - entry[1] > window:
            entry = [0, now]
        entry[0] += 1
        entries[key] = entry
        # 偶爾清掉過期紀錄，避免長期執行時無限成長
        if len(entries) > 500:
            for k, v in list(entries.items()):
                if now - v[1] > window:
                    entries.pop(k, None)
        if entry[0] > limit:
            raise ApiError(429, "嘗試次數過多，請 15 分鐘後再試")


def clear_rate_limit(bucket, key):
    with _lock:
        _recovery_attempts.get(bucket, {}).pop(key, None)


def valid_email(value):
    return bool(value) and bool(RECOVERY_EMAIL_RE.match(value)) and len(value) <= 254


def mask_email(email):
    if not email or "@" not in email:
        return ""
    name, domain = email.split("@", 1)
    if len(name) <= 1:
        shown = "*"
    else:
        shown = name[0] + "*" * (len(name) - 1)
    return "{}@{}".format(shown, domain)


def recovery_code_path(db_path=None):
    base = db_path or DB_PATH
    return os.path.join(os.path.dirname(os.path.abspath(base)), "recovery_code.txt")


def ensure_recovery_code(db_path=None):
    """確保本機復原碼存在；回傳檔案路徑。內容只寫入 data/，不會被靜態服務讀取。"""
    path = recovery_code_path(db_path)
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        code = secrets.token_hex(8)
        with open(path, "w", encoding="utf-8") as f:
            f.write(code + "\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return path


def read_recovery_code():
    try:
        with open(recovery_code_path(), "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def regenerate_recovery_code():
    path = ensure_recovery_code()
    code = secrets.token_hex(8)
    with open(path, "w", encoding="utf-8") as f:
        f.write(code + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return code


def smtp_config(conn):
    try:
        port = int(get_setting(conn, "smtp_port", "587") or 587)
    except ValueError:
        port = 587
    return {
        "host": get_setting(conn, "smtp_host", ""),
        "port": port,
        "security": get_setting(conn, "smtp_security", "starttls"),
        "username": get_setting(conn, "smtp_username", ""),
        "password": get_setting(conn, "smtp_password", ""),
        "from": get_setting(conn, "smtp_from", ""),
    }


def smtp_configured(conn):
    cfg = smtp_config(conn)
    return bool(cfg["host"] and cfg["from"])


def send_recovery_email(conn, to_addr, code, username_label):
    cfg = smtp_config(conn)
    if not cfg["host"] or not cfg["from"]:
        raise ApiError(503, "尚未設定 SMTP 寄件服務，請管理員至「系統設定 → 密碼救援」填寫，或改用本機復原碼")

    msg = EmailMessage()
    msg["Subject"] = "【幼兒園圖書系統】密碼重設驗證碼"
    msg["From"] = cfg["from"]
    msg["To"] = to_addr
    msg.set_content(
        "您好：\n\n"
        "有人要求重設「{}」的密碼。\n"
        "驗證碼：{}\n\n"
        "驗證碼將在 {} 分鐘後失效，最多可嘗試 {} 次。\n"
        "如果這不是您本人的操作，請忽略本信，您的密碼不會被變更。\n\n"
        "幼兒園圖書資訊管理系統\n".format(
            username_label or "共用管理員",
            code,
            RESET_CODE_TTL // 60,
            RESET_MAX_ATTEMPTS,
        )
    )

    try:
        if cfg["security"] == "ssl":
            client = smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=10)
        else:
            client = smtplib.SMTP(cfg["host"], cfg["port"], timeout=10)
        with client as smtp:
            smtp.ehlo()
            if cfg["security"] == "starttls":
                smtp.starttls()
                smtp.ehlo()
            if cfg["username"]:
                smtp.login(cfg["username"], cfg["password"])
            smtp.send_message(msg)
    except (smtplib.SMTPException, OSError) as exc:
        raise ApiError(502, "寄送驗證信失敗：{}".format(exc))


def target_email(conn, username):
    """回傳 (target_key, target_id, email, label)。共用管理員使用 settings 的救援信箱。"""
    if username:
        user = find_login_user(conn, username)
        if not user:
            return None
        label = (user["name"] or "").strip() or user["username"]
        return ("user:{}".format(user["id"]), user["id"], (user["email"] or "").strip(), label)
    email = get_setting(conn, "admin_recovery_email", "").strip()
    return ("admin", None, email, "共用管理員")


def require_admin(conn, token):
    """限制救援設定與帳號管理只能由系統管理員／Root（或共用管理員）操作。"""
    row = conn.execute(
        "SELECT s.user_id, u.role FROM sessions s "
        "LEFT JOIN users u ON u.id = s.user_id WHERE s.token = ?",
        (token,),
    ).fetchone()
    if not row or row["user_id"] is None:
        return
    if (row["role"] or "") not in ("admin", "root"):
        raise ApiError(403, "需要系統管理員權限")


def require_staff(conn, token):
    """班級成員與帳號維護限教職員；學生帳號只能查看自己的資料。"""
    row = conn.execute(
        "SELECT s.user_id, u.role FROM sessions s "
        "LEFT JOIN users u ON u.id = s.user_id WHERE s.token = ?",
        (token,),
    ).fetchone()
    if not row or row["user_id"] is None:
        return
    if (row["role"] or "") not in ("admin", "root", "teacher"):
        raise ApiError(403, "需要教職員權限")


def require_permission(conn, token, perm):
    """依功能權限欄位檢查；admin/root/共用管理員一律允許，教職員與學生照旗標判斷。"""
    row = conn.execute(
        "SELECT s.user_id, u.role, u.can_loan, u.can_member, u.can_book, u.can_config, u.can_report "
        "FROM sessions s LEFT JOIN users u ON u.id = s.user_id WHERE s.token = ?",
        (token,),
    ).fetchone()
    if not row:
        raise ApiError(401, "請先登入")
    if row["user_id"] is None:
        return  # 共用管理員
    role = (row["role"] or "").strip()
    if role in ("admin", "root"):
        return
    col = "can_" + perm
    if not row[col]:
        raise ApiError(403, "此帳號未啟用「{}」功能".format(perm))


def require_any_permission(conn, token, perms):
    """多權限擇一通過（館藏查詢：借還書／報表／圖書管理皆可）。"""
    row = conn.execute(
        "SELECT s.user_id, u.role, u.can_loan, u.can_member, u.can_book, u.can_config, u.can_report "
        "FROM sessions s LEFT JOIN users u ON u.id = s.user_id WHERE s.token = ?",
        (token,),
    ).fetchone()
    if not row:
        raise ApiError(401, "請先登入")
    if row["user_id"] is None:
        return  # 共用管理員
    if (row["role"] or "").strip() in ("admin", "root"):
        return
    for perm in perms:
        if row["can_" + perm]:
            return
    labels = {"loan": "借還書", "report": "報表/列印", "book": "圖書管理",
              "member": "班級成員", "config": "系統設定"}
    raise ApiError(
        403,
        "此帳號未啟用「{}」任一功能".format(
            "／".join(labels.get(p, p) for p in perms)
        ),
    )


def log_audit(conn, action, actor_user_id=None, actor_name="", target="", detail="", ip=""):
    """盡力而為記錄管理操作；失敗不影響主流程（稽核紀錄只增不刪）。"""
    try:
        conn.execute(
            "INSERT INTO audit_log (occurred_at, actor_user_id, actor_name, action, target, detail, ip) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                datetime.now().strftime("%Y/%m/%d %H:%M:%S"),
                actor_user_id,
                (actor_name or "")[:50],
                action,
                (target or "")[:200],
                (detail or "")[:500],
                (ip or "")[:64],
            ),
        )
    except Exception:
        pass


def session_actor(conn, token):
    """由 session token 回傳 (user_id, 顯示名稱)；共用管理員為 (None, "共用管理員")。"""
    row = conn.execute(
        "SELECT s.user_id, u.name, u.username, u.role FROM sessions s "
        "LEFT JOIN users u ON u.id = s.user_id WHERE s.token = ?",
        (token,),
    ).fetchone()
    if not row:
        return None, ""
    if row["user_id"] is None:
        return None, "共用管理員"
    return row["user_id"], (row["name"] or row["username"] or "").strip() or (row["username"] or "").strip()


def next_username(conn):
    """產生下一個未被使用的數字帳號（例如 00026）。"""
    max_num = 0
    for row in conn.execute("SELECT username FROM users"):
        value = (row["username"] or "").strip()
        if value.isdigit():
            max_num = max(max_num, int(value))
    num = max_num + 1
    while True:
        candidate = "{:05d}".format(num)
        if not conn.execute("SELECT 1 FROM users WHERE username = ?", (candidate,)).fetchone():
            return candidate
        num += 1


def ensure_member_user(conn, class_id, name, flags=None, barcode=None):
    """確保班級成員有對應的 users 資料列；回傳 user id。

    成員與帳號已整併到 users 表：class_id 有值即為班級成員，
    老師／管理員則為 class_id IS NULL。
    新建帳號時以 flags 套用功能權限（預設僅開借還書）；
    重新加入既有（曾停用）成員時保留原權限，不覆蓋。
    barcode 為成員條碼（＝5 位數帳號 username），掃描 QR 可快速選定借閱人。
    """
    username = barcode or next_username(conn)
    row = None
    if barcode:
        row = conn.execute(
            "SELECT id FROM users WHERE username = ? ORDER BY active DESC, id LIMIT 1",
            (username,),
        ).fetchone()
    if not row:
        row = conn.execute(
            "SELECT id FROM users WHERE class_id = ? AND name = ? ORDER BY active DESC, id LIMIT 1",
            (class_id, name),
        ).fetchone()
    if row:
        conn.execute(
            "UPDATE users SET active = 1, role = 'student', "
            "barcode = COALESCE(?, barcode), updated_at = datetime('now', 'localtime') WHERE id = ?",
            (barcode, row["id"]),
        )
        return row["id"]

    default_flags = flags if isinstance(flags, (list, tuple)) and len(flags) == 5 else (1, 0, 0, 0, 0)
    # barcode 為 NOT NULL 欄位；未提供時以自動編號（username）作為條碼
    cursor = conn.execute(
        "INSERT INTO users (username, name, password, role, class_id, email, barcode, active, "
        "can_loan, can_member, can_book, can_config, can_report) "
        "VALUES (?, ?, ?, 'student', ?, '', ?, 1, ?, ?, ?, ?, ?)",
        (username, name, hash_password(DEFAULT_PASSWORD), class_id, barcode or username, *default_flags),
    )
    return cursor.lastrowid


def migrate_members_to_users(conn):
    """把舊版 members 資料整併進 users，之後 members 表不再使用。"""
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'members'"
    ).fetchone()
    if not exists:
        return
    rows = conn.execute("SELECT class_id, name FROM members ORDER BY id").fetchall()
    for row in rows:
        ensure_member_user(conn, row["class_id"], row["name"])
    conn.execute("DROP TABLE IF EXISTS members")


def find_login_user(conn, identifier):
    """以帳號、Email（不分大小寫）或姓名找出啟用中的帳號。"""
    user = conn.execute(
        "SELECT * FROM users WHERE username = ? AND active = 1",
        (identifier,),
    ).fetchone()
    if user:
        return user

    matches = conn.execute(
        "SELECT * FROM users WHERE email <> '' AND lower(email) = lower(?) AND active = 1",
        (identifier,),
    ).fetchall()
    if len(matches) > 1:
        raise ApiError(409, "此 Email 對應多個帳號，請改用帳號登入")
    if matches:
        return matches[0]

    matches = conn.execute(
        "SELECT * FROM users WHERE name <> '' AND name = ? AND active = 1",
        (identifier,),
    ).fetchall()
    if len(matches) > 1:
        raise ApiError(409, "此姓名對應多個帳號，請改用帳號或 Email 登入")
    return matches[0] if matches else None


def init_db(db_path):
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    schema_path = os.path.join(BASE_DIR, "schema.sql")
    with open(schema_path, "r", encoding="utf-8") as f:
        schema = f.read()

    conn = connect(db_path)
    try:
        conn.executescript(schema)
        conn.execute("PRAGMA user_version = 1")

        # 預約排隊機制（v2.1）：舊版 CHECK 只允許 pending/cancelled/fulfilled，
        # 新增 ready（已歸還可來取書）與 expired（逾期未取）狀態 → 需要重建表
        legacy = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'reservations'"
        ).fetchone()
        if legacy and legacy["sql"] and "'ready'" not in legacy["sql"]:
            conn.executescript(
                """
                BEGIN;
                ALTER TABLE reservations RENAME TO reservations_legacy;
                CREATE TABLE reservations (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at  TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
                    expires_at  TEXT,
                    barcode     TEXT NOT NULL,
                    title       TEXT NOT NULL,
                    asset_id    TEXT NOT NULL DEFAULT '',
                    class_name  TEXT NOT NULL,
                    user_name   TEXT NOT NULL,
                    member_type TEXT NOT NULL DEFAULT 'student',
                    status      TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'cancelled', 'fulfilled', 'ready', 'expired'))
                );
                INSERT INTO reservations (id, created_at, expires_at, barcode, title, asset_id, class_name, user_name, member_type, status)
                    SELECT id, created_at, expires_at, barcode, title, asset_id, class_name, user_name, member_type, status
                    FROM reservations_legacy;
                DROP TABLE reservations_legacy;
                CREATE INDEX IF NOT EXISTS idx_reservations_barcode ON reservations (barcode, status);
                CREATE INDEX IF NOT EXISTS idx_reservations_user ON reservations (user_name, status);
                COMMIT;
                """
            )

        try:
            conn.execute("ALTER TABLE books ADD COLUMN due_at TEXT")
        except Exception:
            pass

        try:
            conn.execute("ALTER TABLE sessions ADD COLUMN user_id INTEGER")
        except Exception:
            pass

        try:
            conn.execute("ALTER TABLE books ADD COLUMN remarks TEXT NOT NULL DEFAULT ''")
        except Exception:
            pass

        try:
            conn.execute("ALTER TABLE books ADD COLUMN call_no TEXT NOT NULL DEFAULT ''")
        except Exception:
            pass

        for _ddl in (
            "ALTER TABLE books ADD COLUMN publisher TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE books ADD COLUMN price INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE books ADD COLUMN quantity INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE books ADD COLUMN source TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE books ADD COLUMN purchase_date TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE books ADD COLUMN keeper TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE books ADD COLUMN confirm_note TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE books ADD COLUMN inventory_date TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE books ADD COLUMN scrap_date TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE books ADD COLUMN total_amount INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE books ADD COLUMN reservation_status TEXT NOT NULL DEFAULT '無被預約'",
        ):
            try:
                conn.execute(_ddl)
            except Exception:
                pass

        try:
            conn.execute("ALTER TABLE loan_logs ADD COLUMN was_overdue INTEGER")
        except Exception:
            pass
        try:
            conn.execute("ALTER TABLE loan_logs ADD COLUMN due_at TEXT")
        except Exception:
            pass
        try:
            conn.execute("ALTER TABLE loan_logs ADD COLUMN archived INTEGER DEFAULT 0")
        except Exception:
            pass
        try:
            conn.execute("ALTER TABLE loan_logs ADD COLUMN operator TEXT NOT NULL DEFAULT ''")
        except Exception:
            pass
        # 舊庫若在欄位新增前已存在，索引須在 ALTER 之後建立
        try:
            conn.execute("CREATE INDEX IF NOT EXISTS idx_loan_logs_overdue ON loan_logs (was_overdue)")
        except Exception:
            pass
        try:
            conn.execute("CREATE INDEX IF NOT EXISTS idx_loan_logs_archived ON loan_logs (archived)")
        except Exception:
            pass
        # 封存表讓目前借閱紀錄不會無限成長；舊版已標記 archived 的資料啟動時搬移。
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS loan_logs_archive (
                id INTEGER PRIMARY KEY,
                occurred_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                barcode TEXT NOT NULL,
                title TEXT NOT NULL,
                asset_id TEXT NOT NULL DEFAULT '',
                class_name TEXT NOT NULL,
                user_name TEXT NOT NULL,
                action TEXT NOT NULL CHECK (action IN ('借書', '還書')),
                was_overdue INTEGER,
                due_at TEXT,
                archived INTEGER NOT NULL DEFAULT 1
            );
            CREATE INDEX IF NOT EXISTS idx_loan_logs_archive_occurred
                ON loan_logs_archive (occurred_at);
            INSERT OR IGNORE INTO loan_logs_archive
                (id, occurred_at, created_at, barcode, title, asset_id, class_name, user_name,
                 action, was_overdue, due_at, archived)
            SELECT id, occurred_at, created_at, barcode, title, asset_id, class_name, user_name,
                   action, was_overdue, due_at, 1
            FROM loan_logs WHERE archived = 1;
            DELETE FROM loan_logs WHERE archived = 1;
            """
        )

        try:
            conn.execute("ALTER TABLE books ADD COLUMN isbn TEXT NOT NULL DEFAULT ''")
        except Exception:
            pass

        try:
            conn.execute("ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT ''")
        except Exception:
            pass

        try:
            conn.execute("ALTER TABLE users ADD COLUMN name TEXT NOT NULL DEFAULT ''")
        except Exception:
            pass

        try:
            conn.execute("ALTER TABLE users ADD COLUMN class_id INTEGER REFERENCES classes(id) ON DELETE SET NULL")
        except Exception:
            pass

        # 權限欄位：借還書/班級成員/圖書管理/系統設定/報表列印
        for col in ("can_loan", "can_member", "can_book", "can_config", "can_report"):
            try:
                conn.execute("ALTER TABLE users ADD COLUMN {} INTEGER DEFAULT 0".format(col))
            except Exception:
                pass

        try:
            conn.execute("ALTER TABLE users ADD COLUMN barcode TEXT NOT NULL DEFAULT ''")
        except Exception:
            pass

        try:
            conn.execute("ALTER TABLE users ADD COLUMN security_question TEXT NOT NULL DEFAULT ''")
        except Exception:
            pass

        try:
            conn.execute("ALTER TABLE users ADD COLUMN security_answer_hash TEXT NOT NULL DEFAULT ''")
        except Exception:
            pass
        try:
            conn.execute("ALTER TABLE users ADD COLUMN security_question_2 TEXT NOT NULL DEFAULT ''")
        except Exception:
            pass
        try:
            conn.execute("ALTER TABLE users ADD COLUMN security_answer_hash_2 TEXT NOT NULL DEFAULT ''")
        except Exception:
            pass

        try:
            conn.execute("ALTER TABLE books ADD COLUMN category TEXT NOT NULL DEFAULT ''")
        except Exception:
            pass

        try:
            conn.execute("ALTER TABLE books ADD COLUMN useful_life INTEGER NOT NULL DEFAULT 1")
        except Exception:
            pass

        try:
            conn.execute("ALTER TABLE categories ADD COLUMN updated_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))")
        except Exception:
            pass

        # 圖書狀態擴充（v2.1 4.1）：舊版 CHECK 只允許 在館／借出／報廢，
        # 需重建 books 表才能寫入 遺失／修繕中／爭議中。放在所有 ADD COLUMN 之後，
        # 確保舊資料庫的欄位已補齊再搬移。
        legacy_books = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'books'"
        ).fetchone()
        if legacy_books and legacy_books["sql"] and "'遺失'" not in legacy_books["sql"]:
            conn.executescript(
                """
                BEGIN;
                ALTER TABLE books RENAME TO books_legacy;
                CREATE TABLE books (
                    barcode      TEXT    PRIMARY KEY,
                    title        TEXT    NOT NULL,
                    asset_id     TEXT    NOT NULL DEFAULT '',
                    status       TEXT    NOT NULL DEFAULT '在館'
                                 CHECK (status IN ('在館', '借出', '遺失', '修繕中', '爭議中', '報廢')),
                    loaned_to    TEXT,
                    loan_class   TEXT,
                    borrow_count INTEGER NOT NULL DEFAULT 0,
                    remarks      TEXT    NOT NULL DEFAULT '',
                    due_at       TEXT,
                    call_no      TEXT    NOT NULL DEFAULT '',
                    category     TEXT    NOT NULL DEFAULT '',
                    isbn         TEXT    NOT NULL DEFAULT '',
                    publisher    TEXT    NOT NULL DEFAULT '',
                    price        INTEGER NOT NULL DEFAULT 0,
                    quantity     INTEGER NOT NULL DEFAULT 1,
                    total_amount INTEGER NOT NULL DEFAULT 0,
                    source       TEXT    NOT NULL DEFAULT '',
                    purchase_date TEXT   NOT NULL DEFAULT '',
                    keeper       TEXT    NOT NULL DEFAULT '',
                    confirm_note TEXT    NOT NULL DEFAULT '',
                    inventory_date TEXT  NOT NULL DEFAULT '',
                    scrap_date   TEXT    NOT NULL DEFAULT '',
                    reservation_status TEXT NOT NULL DEFAULT '無被預約',
                    created_at   TEXT    NOT NULL DEFAULT (datetime('now', 'localtime')),
                    updated_at   TEXT    NOT NULL DEFAULT (datetime('now', 'localtime'))
                );
                INSERT INTO books (barcode, title, asset_id, status, loaned_to, loan_class, borrow_count,
                                   remarks, due_at, call_no, category, isbn, publisher, price, quantity,
                                   total_amount, source, purchase_date, keeper, confirm_note, inventory_date,
                                   scrap_date, reservation_status, created_at, updated_at)
                    SELECT barcode, title, asset_id, status, loaned_to, loan_class, borrow_count,
                           remarks, due_at, call_no, category, isbn, publisher, price, quantity,
                           total_amount, source, purchase_date, keeper, confirm_note, inventory_date,
                           scrap_date, reservation_status, created_at, updated_at
                    FROM books_legacy;
                DROP TABLE books_legacy;
                CREATE INDEX IF NOT EXISTS idx_books_status ON books (status);
                CREATE INDEX IF NOT EXISTS idx_books_loaned_to ON books (loaned_to);
                COMMIT;
                """
            )

        # 現有帳號預設權限：僅在首次導入權限欄位時設定一次，避免每次啟動覆蓋管理員的自訂設定。
        # 所有啟用帳號一律可使用借還書畫面（含學生；規格「學生帳號僅能登入使用借還書」），
        # 其餘系統功能照舊：教職員可由管理員勾選、學生不開放。
        migrated = conn.execute(
            "SELECT value FROM settings WHERE key = 'permissions_migrated'"
        ).fetchone()
        if not migrated:
            for r in conn.execute("SELECT id, role FROM users").fetchall():
                if (r["role"] or "") in ("admin", "root"):
                    conn.execute(
                        "UPDATE users SET can_loan = 1, can_member = 1, can_book = 1, can_config = 1, can_report = 1 WHERE id = ?",
                        (r["id"],),
                    )
                else:
                    conn.execute(
                        "UPDATE users SET can_loan = 1, can_member = 0, can_book = 0, can_config = 0, can_report = 0 WHERE id = ?",
                        (r["id"],),
                    )
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES ('permissions_migrated', '1')"
            )

        # 把舊版 members 整併進 users（班級成員＝class_id 有值的帳號）。
        migrate_members_to_users(conn)

        row = conn.execute(
            "SELECT value FROM settings WHERE key = 'admin_password'"
        ).fetchone()
        if not row:
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?)",
                ("admin_password", hash_password(DEFAULT_PASSWORD)),
            )

        # 會議決議備份時間改為 17:50：舊預設 02:00 的既有安裝一次性遷移
        # （只做一次；之後使用者自行改回 02:00 不會再被覆蓋）
        if not conn.execute(
            "SELECT 1 FROM settings WHERE key = 'backup_time_1750_migrated'"
        ).fetchone():
            conn.execute(
                "UPDATE settings SET value = '17:50' WHERE key = 'backup_time' AND value = '02:00'"
            )
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES ('backup_time_1750_migrated', '1')"
            )
        for key, val in (
            ("loan_limit_student", "3"),
            ("loan_limit_teacher", "90"),
            ("loan_days_student", "7"),
            ("loan_days_teacher", "180"),
            ("backup_dir", os.path.join("data", "backups")),
            ("backup_time", "17:50"),
        ):
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                (key, val),
            )

        count = conn.execute("SELECT COUNT(*) FROM classes").fetchone()[0]
        if count == 0:
            for i, name in enumerate(DEFAULT_CLASSES):
                conn.execute(
                    "INSERT INTO classes (name, sort_order, active) VALUES (?, ?, 1)",
                    (name, i),
                )

        # 預設主題分類（規格 v2.1 4.5）：代碼＋顏色
        DEFAULT_CATEGORIES = [
            ("語文與故事", "A", "黃色", 0),
            ("情緒與品格", "B", "紅色", 1),
            ("生活與常規", "C", "藍色", 2),
            ("自然與科學", "D", "綠色", 3),
            ("多元與文化", "E", "紫色", 4),
            ("特殊材質區", "S", "橘色", 5),
        ]
        ccount = conn.execute("SELECT COUNT(*) FROM categories").fetchone()[0]
        if ccount == 0:
            for name, code, color, order in DEFAULT_CATEGORIES:
                conn.execute(
                    "INSERT INTO categories (name, code, color, sort_order, active) VALUES (?, ?, ?, ?, 1)",
                    (name, code, color, order),
                )

        # 規格要求兩組最高權限帳號。只在尚未有對應角色時建立，既有資料與密碼不覆蓋。
        for username, name, role in (
            (DEFAULT_ROOT_USERNAME, "系統 Root", "root"),
            (DEFAULT_ADMIN_USERNAME, "系統管理員", "admin"),
        ):
            if conn.execute("SELECT 1 FROM users WHERE role = ? AND active = 1 LIMIT 1", (role,)).fetchone():
                continue
            if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
                continue
            conn.execute(
                "INSERT INTO users (username, name, password, role, class_id, email, barcode, active, "
                "school_year, can_loan, can_member, can_book, can_config, can_report) "
                "VALUES (?, ?, ?, ?, NULL, '', '', 1, '115', 1, 1, 1, 1, 1)",
                (username, name, hash_password(DEFAULT_PASSWORD), role),
            )
    finally:
        conn.close()

    # 首次啟動即建立本機復原碼（檔案權限 600），供 Email 無法使用時救援。
    ensure_recovery_code(db_path)


def now_display():
    return datetime.now().strftime("%Y/%m/%d %H:%M:%S")


def safe_rollback(conn):
    """交易可能已提交或從未開始，ROLLBACK 失敗時不應掩蓋原始錯誤。"""
    try:
        conn.execute("ROLLBACK")
    except sqlite3.Error:
        pass


_ZHUYIN = {
    "好": "ㄏ", "媽": "ㄇㄚ", "爸": "ㄅㄚˋ", "哥": "ㄍㄜ", "姐": "ㄐㄧㄝˇ", "弟": "ㄉㄧˋ", "妹": "ㄇㄟˋ",
    "貓": "ㄇㄠ", "狗": "ㄍㄡˇ", "兔": "ㄊㄨˋ", "熊": "ㄒㄩㄥˊ", "獅": "ㄕ", "虎": "ㄏㄨˇ",
    "大": "ㄉㄚˋ", "小": "ㄒㄧㄠˇ", "中": "ㄓㄨㄥ", "上": "ㄕㄤˋ", "下": "ㄒㄧㄚˋ", "左": "ㄗㄨㄛˇ", "右": "ㄧㄡˋ",
    "人": "ㄖㄣˊ", "口": "ㄎㄡˇ", "手": "ㄕㄡˇ", "足": "ㄗㄨˊ", "目": "ㄇㄨˋ", "耳": "ㄦˇ", "鼻": "ㄅㄧˊ",
    "心": "ㄒㄧㄣ", "木": "ㄇㄨˋ", "火": "ㄏㄨㄛˇ", "水": "ㄕㄨㄟˇ", "金": "ㄐㄧㄣ", "土": "ㄊㄨˇ",
    "日": "ㄖˋ", "月": "ㄩㄝˋ", "星": "ㄒㄧㄥ", "天": "ㄊㄧㄢ", "地": "ㄉㄧˋ", "山": "ㄕㄢ", "川": "ㄔㄨㄢ",
    "花": "ㄏㄨㄚ", "草": "ㄘㄠˇ", "樹": "ㄕㄨˋ", "林": "ㄌㄧㄣˊ", "魚": "ㄩˊ", "鳥": "ㄋㄧㄠˇ",
    "紅": "ㄏㄨㄥˊ", "黃": "ㄏㄨㄤˊ", "藍": "ㄌㄢˊ", "綠": "ㄌㄩˋ", "紫": "ㄗˇ", "橘": "ㄐㄩˊ",
    "白": "ㄅㄚˊ", "黑": "ㄏㄟ", "灰": "ㄏㄨㄟ", "粉": "ㄈㄣˇ", "色": "ㄙㄜˋ",
    "愛": "ㄞˋ", "親": "ㄑㄧㄣ", "暖": "ㄋㄨㄢˇ", "開心": "ㄎㄞˊ", "難過": "ㄋㄢˋ",
    "彩": "ㄘㄟˇ", "學": "ㄒㄩㄝˊ", "校": "ㄒㄧㄠˋ", "書": "ㄕㄨ", "毛": "ㄇㄠˊ", "蟲": "ㄔㄨㄥˊ",
    "牙": "ㄚˊ", "廁": "ㄘㄜˋ", "所": "ㄙㄨㄛˇ", "安": "ㄢ", "全": "ㄑㄩㄢˊ", "就": "ㄐㄧㄡˋ", "寢": "ㄑㄧㄣˇ",
    "習": "ㄒㄧˊ", "象": "ㄒㄧㄤˋ", "氣": "ㄑㄧˋ", "年": "ㄋㄧán", "節": "ㄐㄧㄝˊ", "各": "ㄍㄜˋ",
    "國": "ㄍㄨㄛˊ", "風": "ㄈㄥ", "俗": "ㄙㄨˊ", "家": "ㄐㄧㄚ", "庭": "ㄊㄧㄥˊ", "多": "ㄉㄨㄛ",
    "樣": "ㄋㄧㄢˋ", "特": "ㄊㄜˋ", "殊": "ㄕㄨ", "材": "ㄘㄞˊ", "質": "ㄓˋ", "區": "ㄑㄩ",
    "翻": "ㄈㄢ", "有聲": "ㄧㄡˇ",
}


def zhuyin_of_char(ch):
    """回傳單字注音；未收錄字元退回該字元本身，供索書號次分類使用。"""
    return _ZHUYIN.get(ch, ch)


def auto_call_no(category_code, title):
    """依主分類代碼與書名第一字自動產生索書號；無類別則回傳空字串。"""
    code = (category_code or "").strip().upper()
    title = (title or "").strip()
    if not code or not title:
        return ""
    first = title[0]
    return "{}-{}".format(code, zhuyin_of_char(first))


def display_status(row):
    """書籍狀態顯示：遺失／修繕中／爭議中／報廢為人工標記，原樣顯示；
    在館／借出則依實際借閱人動態判斷。"""
    status = row["status"] or "在館"
    if status in ("在館", "借出"):
        return "借出" if row["loaned_to"] else "在館"
    return status


def book_json(row):
    return {
        "title": row["title"],
        "assetId": row["asset_id"],
        "status": display_status(row),
        "rawStatus": row["status"],
        "loanedTo": row["loaned_to"],
        "loanClass": row["loan_class"],
        "dueAt": row["due_at"],
        "count": row["borrow_count"],
        "remarks": row["remarks"],
        "callNo": row["call_no"] or "",
        "category": row["category"] or "",
        "isbn": row["isbn"] or "",
        "publisher": row["publisher"] or "",
        "price": row["price"] or 0,
        "quantity": row["quantity"] or 1,
        "usefulLife": (row["useful_life"] if ("useful_life" in row.keys() and row["useful_life"] is not None) else 1),
        "purchaseDate": row["purchase_date"] or "",
        "keeper": row["keeper"] or "",
        "confirmNote": row["confirm_note"] or "",
        "inventoryDate": row["inventory_date"] or "",
        "scrapDate": row["scrap_date"] or "",
        "source": row["source"] or "",
        "totalAmount": (row["total_amount"] if "total_amount" in row.keys() and row["total_amount"] is not None else 0),
        "barcode": row["barcode"] or "",
    }


def log_json(row):
    return {
        "id": row["id"],
        "date": row["occurred_at"],
        "barcode": row["barcode"],
        "title": row["title"],
        "assetId": row["asset_id"],
        "className": row["class_name"],
        "userName": row["user_name"],
        "action": row["action"],
        "wasOverdue": bool(row["was_overdue"]) if row["was_overdue"] is not None else None,
        "dueAt": row["due_at"],
    }


def active_reservation_counts(conn):
    """進行中預約統計：回傳 {barcode: {reservationCount, reservationReady}}。
    僅計入未逾期的 pending／ready，避免顯示失效的排隊人數。"""
    result = {}
    for r in conn.execute(
        "SELECT barcode, COUNT(*) AS total, "
        "SUM(CASE WHEN status = 'ready' THEN 1 ELSE 0 END) AS ready "
        "FROM reservations WHERE status IN ('pending', 'ready') "
        "AND (expires_at IS NULL OR expires_at >= ?) "
        "GROUP BY barcode",
        (now_display(),),
    ):
        result[r["barcode"]] = {
            "reservationCount": int(r["total"] or 0),
            "reservationReady": bool(r["ready"]),
        }
    return result


def build_state(conn):
    classes = [
        r["name"]
        for r in conn.execute(
            "SELECT name FROM classes WHERE active = 1 ORDER BY sort_order, id"
        )
    ]

    categories = [
        {"code": r["code"], "name": r["name"], "color": r["color"]}
        for r in conn.execute(
            "SELECT code, name, color FROM categories WHERE active = 1 ORDER BY sort_order, id"
        )
    ]

    # 成員名單包含「已停用班級」的成員，避免調整班級清單時資料消失。
    member_db = {}
    for r in conn.execute(
        "SELECT c.name AS cls, u.name AS member "
        "FROM users u JOIN classes c ON c.id = u.class_id "
        "WHERE u.active = 1 "
        "ORDER BY c.sort_order, c.id, u.id"
    ):
        member_db.setdefault(r["cls"], []).append(r["member"])
    for r in conn.execute("SELECT name FROM classes ORDER BY sort_order, id"):
        member_db.setdefault(r["name"], [])

    books = {}
    reservation_counts = active_reservation_counts(conn)
    empty_reservation = {"reservationCount": 0, "reservationReady": False}
    for r in conn.execute("SELECT * FROM books ORDER BY rowid"):
        book = book_json(r)
        book.update(reservation_counts.get(r["barcode"], empty_reservation))
        books[r["barcode"]] = book

    log_count = conn.execute("SELECT COUNT(*) FROM loan_logs").fetchone()[0]
    try:
        report_page_size = int(get_setting(conn, "report_page_size", "20"))
    except (TypeError, ValueError):
        report_page_size = 20
    if report_page_size < 1 or report_page_size > 500:
        report_page_size = 20
    return {
        "libConfig": {"classes": classes, "categories": categories, "reportPageSize": report_page_size},
        "memberDB": member_db,
        "bookDB": books,
        "logCount": log_count,
    }


def build_backup(conn):
    state = build_state(conn)
    logs = [dict(r) for r in conn.execute("SELECT * FROM loan_logs ORDER BY id DESC")]
    logs.extend(dict(r) for r in conn.execute("SELECT * FROM loan_logs_archive ORDER BY id DESC"))
    logs.sort(key=lambda item: item.get("id", 0), reverse=True)
    reservations = [dict(r) for r in conn.execute("SELECT * FROM reservations ORDER BY id DESC")]
    accounts = []
    for r in conn.execute(
        "SELECT u.*, c.name AS class_name FROM users u LEFT JOIN classes c ON c.id = u.class_id "
        "ORDER BY u.id"
    ):
        accounts.append({
            "username": r["username"], "name": r["name"], "role": r["role"],
            "className": r["class_name"] or "", "email": r["email"],
            "barcode": r["barcode"], "active": bool(r["active"]),
            "schoolYear": r["school_year"],
            "canLoan": bool(r["can_loan"]), "canMember": bool(r["can_member"]),
            "canBook": bool(r["can_book"]), "canConfig": bool(r["can_config"]),
            "canReport": bool(r["can_report"]),
        })
    safe_setting_keys = {
        "loan_limit_student", "loan_limit_teacher", "loan_days_student",
        "loan_days_teacher", "term_teacher_start", "term_teacher_end",
        "report_page_size", "backup_time",
    }
    settings = {
        r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM settings")
        if r["key"] in safe_setting_keys
    }
    return {
        "app": APP_ID,
        "version": BACKUP_VERSION,
        "exportedAt": datetime.now().astimezone().isoformat(timespec="seconds"),
        "data": {
            "libConfig": state["libConfig"],
            "memberDB": state["memberDB"],
            "bookDB": state["bookDB"],
            "loanLogs": logs,
            "reservations": reservations,
            "accounts": accounts,
            "settings": settings,
        },
    }


def run_auto_backup():
    conn = connect()
    try:
        payload = build_backup(conn)
        backup_dir = get_setting(conn, "backup_dir", os.path.join("data", "backups"))
        if not os.path.isabs(backup_dir):
            backup_dir = os.path.join(BASE_DIR, backup_dir)
        os.makedirs(backup_dir, exist_ok=True)
        filename = "backup-{}.json".format(datetime.now().strftime("%Y%m%d-%H%M%S"))
        path = os.path.join(backup_dir, filename)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        files = sorted(
            f for f in os.listdir(backup_dir) if f.startswith("backup-") and f.endswith(".json")
        )
        for old in files[:-BACKUP_RETENTION]:
            try:
                os.remove(os.path.join(backup_dir, old))
            except OSError:
                pass
        # 同步到雲端備份目錄（若設定）
        cloud_backup_dir = get_setting(conn, "backup_cloud_dir", "")
        if cloud_backup_dir and os.path.isdir(cloud_backup_dir):
            try:
                cloud_path = os.path.join(cloud_backup_dir, filename)
                import shutil
                shutil.copy2(path, cloud_path)
                # 雲端備份也保留 10 天
                cloud_files = sorted(
                    f for f in os.listdir(cloud_backup_dir) if f.startswith("backup-") and f.endswith(".json")
                )
                for old in cloud_files[:-BACKUP_RETENTION]:
                    try:
                        os.remove(os.path.join(cloud_backup_dir, old))
                    except OSError:
                        pass
            except Exception as e:
                print("雲端備份同步失敗：", e)
        # 記錄最後備份日期
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('last_backup_date', ?)",
            (datetime.now().strftime("%Y%m%d"),),
        )
        return filename
    finally:
        conn.close()


def auto_backup_worker():
    while True:
        try:
            conn = connect()
            try:
                backup_time = get_setting(conn, "backup_time", "17:50")
                last_date = get_setting(conn, "last_backup_date", "")
                today = datetime.now().strftime("%Y%m%d")
                now_hm = datetime.now().strftime("%H:%M")
                # 只有當今日尚未備份，且當前時間 >= 設定時間時才執行
                if last_date != today and now_hm >= backup_time:
                    run_auto_backup()
            finally:
                conn.close()
        except Exception:
            pass
        time.sleep(60)


def _do_update_check():
    """比對本機與 GitHub main 最新 commit，更新 settings 中的更新狀態；若有新版本則寫入稽核紀錄。"""
    try:
        local = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=BASE_DIR, stderr=subprocess.STDOUT
        ).decode().strip()
    except Exception:
        local = ""
    remote = ""
    try:
        out = subprocess.check_output(
            ["git", "ls-remote", "origin", "main"], cwd=BASE_DIR,
            stderr=subprocess.STDOUT, timeout=30,
        ).decode().strip()
        remote = out.split()[0] if out.split() else ""
    except Exception:
        remote = ""
    if not remote:
        return
    prev_available = False
    try:
        conn = connect()
        try:
            prev_available = get_setting(conn, "update_available", "0") == "1"
            prev_remote = get_setting(conn, "update_remote_sha", "")
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", ("update_last_check", datetime.now().strftime("%Y/%m/%d %H:%M")))
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", ("update_remote_sha", remote))
            has_update = bool(local and remote and remote != local)
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", ("update_available", "1" if has_update else "0"))
            if has_update and not prev_available:
                # 新發現更新：寫入稽核紀錄
                try:
                    log_audit(conn, "發現系統更新", None, "系統",
                              target=remote[:7], detail="本機 {} → 遠端 {}".format(local[:7], remote[:7]),
                              ip="127.0.0.1")
                except Exception:
                    pass
        finally:
            conn.close()
    except Exception:
        pass


def update_check_worker():
    # 啟動時先檢查一次，之後每 24 小時檢查一次
    try:
        _do_update_check()
    except Exception:
        pass
    while True:
        try:
            time.sleep(24 * 3600)
            _do_update_check()
        except Exception:
            pass


# --------------------------------------------------------------------------
# 匯入驗證
# --------------------------------------------------------------------------

def _clean_text(value, field, max_len=200, required=False):
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ApiError(400, "{} 格式錯誤".format(field))
    value = value.strip()
    if required and not value:
        raise ApiError(400, "{} 不可空白".format(field))
    if len(value) > max_len:
        raise ApiError(400, "{} 過長（上限 {} 字）".format(field, max_len))
    return value


def _clean_publisher(value):
    """出版社名稱清理：內部換行／全形空白轉為單一空白；
    若移除空白後純為中文（不含 ASCII 字元），則連內部空白一併移除，
    避免同名出版社因斷行或空格差異而分裂（英文出版社名如 Walker Books 保留單一空格）。"""
    v = re.sub(r"[\s\u3000]+", " ", value or "").strip()
    compact = v.replace(" ", "")
    if compact and re.fullmatch(r"[^\x00-\x7f]+", compact):
        v = compact
    return v


def validate_import(payload):
    if not isinstance(payload, dict):
        raise ApiError(400, "備份資料格式錯誤")

    lib = payload.get("libConfig") or {}
    if not isinstance(lib, dict):
        lib = {}
    raw_classes = lib.get("classes")
    if not isinstance(raw_classes, list):
        raw_classes = DEFAULT_CLASSES

    classes = []
    for item in raw_classes:
        name = _clean_text(item, "班級名稱", 50)
        if name and name not in classes:
            classes.append(name)
    if not classes:
        classes = list(DEFAULT_CLASSES)
    if len(classes) > 100:
        raise ApiError(400, "班級數量過多")

    categories = []
    for item in (lib.get("categories") or []):
        if not isinstance(item, dict):
            continue
        code = _clean_text(item.get("code", ""), "分類代碼", 20)
        name = _clean_text(item.get("name", ""), "分類名稱", 50)
        if code and name:
            categories.append({"code": code, "name": name,
                               "color": _clean_text(item.get("color", ""), "分類顏色", 30)})

    raw_members = payload.get("memberDB") or {}
    if not isinstance(raw_members, dict):
        raise ApiError(400, "memberDB 格式錯誤")
    member_db = {}
    for cls, names in raw_members.items():
        cls_name = _clean_text(cls, "班級名稱", 50, required=True)
        if not isinstance(names, list):
            raise ApiError(400, "成員名單格式錯誤")
        if len(names) > MAX_MEMBERS_PER_CLASS:
            raise ApiError(400, "班級成員過多：{}".format(cls_name))
        cleaned = []
        for name in names:
            n = _clean_text(name, "成員姓名", 50, required=True)
            if n not in cleaned:
                cleaned.append(n)
        member_db[cls_name] = cleaned
        # 不在班級清單中的成員班級，匯入時會以「停用」保留，不自動變成啟用。

    raw_books = payload.get("bookDB") or {}
    if not isinstance(raw_books, dict):
        raise ApiError(400, "bookDB 格式錯誤")
    if len(raw_books) > MAX_BOOKS:
        raise ApiError(400, "館藏數量過多")
    books = {}
    for barcode, book in raw_books.items():
        code = _clean_text(barcode, "條碼", 128, required=True)
        if not isinstance(book, dict):
            raise ApiError(400, "館藏資料格式錯誤：{}".format(code))
        title = _clean_text(book.get("title"), "書名", 200, required=True)
        asset = _clean_text(book.get("assetId", ""), "財產編號", 64)
        isbn = _clean_text(book.get("isbn") or book.get("ISBN") or "", "ISBN", 32)
        raw_status = book.get("status") or "在館"
        if not isinstance(raw_status, str):
            raw_status = "在館"
        loaned_to = book.get("loanedTo")
        if loaned_to is not None:
            loaned_to = _clean_text(loaned_to, "借閱人", 50)

        if raw_status == "報廢":
            status = "報廢"
            loaned_to = None
        elif raw_status in ("遺失", "修繕中", "爭議中"):
            status = raw_status
        else:
            # 相容舊資料：status 可能是「借出(王小明)」
            if raw_status.startswith("借出") and not loaned_to:
                loaned_to = raw_status[2:].strip("() ") or None
            if loaned_to:
                status = "借出"
            else:
                status = "在館"
                loaned_to = None
        loan_class = book.get("loanClass", book.get("loan_class"))
        if loan_class is not None:
            loan_class = _clean_text(loan_class, "班級", 50)
        due_at = book.get("dueAt", book.get("due_at"))
        if due_at is not None:
            due_at = _clean_text(due_at, "應還日期", 64)
        price = book.get("price", 0)
        try:
            price = int(price or 0)
        except (TypeError, ValueError):
            price = 0
        quantity = book.get("quantity", 1)
        try:
            quantity = int(quantity or 1)
        except (TypeError, ValueError):
            quantity = 1
        total_amount = book.get("totalAmount", book.get("total_amount"))
        if total_amount is None:
            total_amount = price * quantity
        try:
            total_amount = int(total_amount or 0)
        except (TypeError, ValueError):
            total_amount = price * quantity
        useful_life = book.get("usefulLife", book.get("useful_life", 1))
        try:
            useful_life = int(useful_life if useful_life is not None else 1)
        except (TypeError, ValueError):
            useful_life = 1
        if useful_life < 0 or useful_life > 100:
            useful_life = 1
        books[code] = {
            "title": title,
            "asset_id": asset,
            "isbn": isbn,
            "status": status,
            "loaned_to": loaned_to,
            "loan_class": loan_class,
            "due_at": due_at,
            "count": int(book.get("count") or 0),
            "call_no": _clean_text(book.get("callNo", book.get("call_no", "")), "存放櫃位", 50),
            "category": _clean_text(book.get("category", ""), "主題分類", 20),
            "publisher": _clean_text(book.get("publisher", ""), "出版社", 100),
            "price": price,
            "quantity": quantity,
            "total_amount": total_amount,
            "source": _clean_text(book.get("source", ""), "來源", 50),
            "purchase_date": _clean_text(book.get("purchaseDate", book.get("purchase_date", "")), "書籍購入日期", 20),
            "keeper": _clean_text(book.get("keeper", ""), "保管人", 50),
            "confirm_note": _clean_text(book.get("confirmNote", book.get("confirm_note", "")), "確認", 200),
            "inventory_date": _clean_text(book.get("inventoryDate", book.get("inventory_date", "")), "盤點日期", 20),
            "scrap_date": _clean_text(book.get("scrapDate", book.get("scrap_date", "")), "報廢日期", 20),
            "remarks": _clean_text(book.get("remarks", ""), "備註", 500),
            "useful_life": useful_life,
            "barcode": code,
        }

    raw_logs = payload.get("loanLogs") or []
    if not isinstance(raw_logs, list):
        raise ApiError(400, "loanLogs 格式錯誤")
    if len(raw_logs) > MAX_LOGS:
        raise ApiError(400, "借閱紀錄過多")
    logs = []
    for item in raw_logs:
        if not isinstance(item, dict):
            continue
        action = item.get("action")
        if action not in ("借書", "還書"):
            continue
        logs.append({
            "date": _clean_text(item.get("date", item.get("occurred_at", now_display())), "時間", 64, required=True),
            "barcode": _clean_text(item.get("barcode", ""), "條碼", 128),
            "title": _clean_text(item.get("title", ""), "書名", 200),
            "assetId": _clean_text(item.get("assetId", item.get("asset_id", "")), "財產編號", 64),
            "className": _clean_text(item.get("className", item.get("class_name", "")), "班級", 50),
            "userName": _clean_text(item.get("userName", item.get("user_name", "")), "姓名", 50),
            "action": action,
            "wasOverdue": item.get("wasOverdue", item.get("was_overdue")),
            "dueAt": item.get("dueAt", item.get("due_at")),
            "archived": 1 if item.get("archived") else 0,
        })

    reservations = []
    for item in (payload.get("reservations") or []):
        if not isinstance(item, dict) or item.get("status") not in (
            "pending", "cancelled", "fulfilled", "ready", "expired"
        ):
            continue
        reservations.append({
            "created_at": _clean_text(item.get("created_at", now_display()), "預約時間", 64),
            "expires_at": _clean_text(item.get("expires_at", ""), "預約期限", 64),
            "barcode": _clean_text(item.get("barcode", ""), "條碼", 128),
            "title": _clean_text(item.get("title", ""), "書名", 200),
            "asset_id": _clean_text(item.get("asset_id", ""), "財產編號", 64),
            "class_name": _clean_text(item.get("class_name", ""), "班級", 50),
            "user_name": _clean_text(item.get("user_name", ""), "姓名", 50),
            "member_type": _clean_text(item.get("member_type", "student"), "成員類型", 20),
            "status": item["status"],
        })

    accounts = payload.get("accounts") or []
    if not isinstance(accounts, list) or len(accounts) > MAX_MEMBERS_PER_CLASS * 10:
        raise ApiError(400, "帳號資料格式錯誤")
    safe_settings = payload.get("settings") or {}
    if not isinstance(safe_settings, dict):
        safe_settings = {}
    return classes, member_db, books, logs, categories, reservations, accounts, safe_settings


# --------------------------------------------------------------------------
# HTTP 處理
# --------------------------------------------------------------------------

class Handler(SimpleHTTPRequestHandler):
    server_version = "KindergartenLibrary/2.0"
    protocol_version = "HTTP/1.1"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=BASE_DIR, **kwargs)

    # ------------------------------------------------------------------
    # 共用工具
    # ------------------------------------------------------------------

    def log_message(self, fmt, *args):
        # 靜態檔案不記錄，避免畫面被大量請求洗掉
        if getattr(self, "path", "").startswith("/api/"):
            sys.stderr.write("[%s] %s %s\n" % (
                datetime.now().strftime("%H:%M:%S"),
                self.address_string(),
                fmt % args,
            ))

    def end_headers(self):
        if not getattr(self, "path", "").startswith("/api/"):
            self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def send_json(self, obj, status=200, headers=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if headers:
            for key, value in headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def send_api_error(self, err):
        if isinstance(err, ApiError):
            payload = {"error": err.message}
            payload.update(err.extra)
            self.send_json(payload, err.status)
        else:
            traceback.print_exc()
            self.send_json({"error": "伺服器內部錯誤"}, 500)

    def send_pdf(self, body, filename):
        self.send_response(200)
        self.send_header("Content-Type", "application/pdf")
        self.send_header("Content-Length", str(len(body)))
        self.send_header(
            "Content-Disposition",
            'attachment; filename="report.pdf"; filename*=UTF-8\'\'{}'.format(quote(filename)),
        )
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def send_xlsx(self, body, filename):
        self.send_response(200)
        self.send_header(
            "Content-Type",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
        self.send_header("Content-Length", str(len(body)))
        self.send_header(
            "Content-Disposition",
            'attachment; filename="template.xlsx"; filename*=UTF-8\'\'{}'.format(quote(filename)),
        )
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_table_export(self, fmt, title, meta_lines, columns, rows,
                           widths=None, landscape=False, base="報表", groups=None,
                           extra_tables=None, center_columns=None):
        """統一資料匯出：fmt = 'pdf' / 'xlsx' / 'csv'。

        rows 為字串／數值二維清單，順序對應 columns。
        groups 為可選的 [(組別標題, 該組 rows), ...]：PDF 依組別分段列印、
        xlsx 每組一個工作表、CSV 以組別標題列分隔（如圖書清冊依來源分類）。
        extra_tables 為可選的 [{'title','columns','rows','widths'}, ...]：
        主表後附加的小表（例如來源分類金額小計），可有自己的欄位。
        center_columns 為可選的欄位名稱清單，PDF／xlsx 會將這些欄位置中。
        """
        fmt = (fmt or "pdf").lower()
        if fmt not in ("pdf", "xlsx", "csv", "json"):
            fmt = "pdf"
        stamp = datetime.now().strftime("%Y%m%d-%H%M")
        extra_tables = [t for t in (extra_tables or []) if (t.get("columns") or [])]

        if fmt == "json":
            # 螢幕查詢預覽：回傳與 PDF／xlsx／CSV 相同的表格資料。
            payload = {
                "title": title,
                "meta": ["" if v is None else str(v) for v in (meta_lines or [])],
                "columns": [str(c) for c in columns],
                "rows": [["" if v is None else str(v) for v in r] for r in rows],
                "total": len(rows),
            }
            if groups is not None:
                payload["groups"] = [
                    {
                        "title": g_title or "",
                        "rows": [["" if v is None else str(v) for v in r] for r in g_rows],
                    }
                    for g_title, g_rows in groups
                ]
            if extra_tables:
                payload["extraTables"] = [
                    {
                        "title": t.get("title") or "",
                        "columns": [str(c) for c in (t.get("columns") or [])],
                        "rows": [["" if v is None else str(v) for v in r] for r in (t.get("rows") or [])],
                    }
                    for t in extra_tables
                ]
            self.send_json(payload)
            return

        if fmt == "csv":
            output = io.StringIO()
            writer = csv.writer(output, lineterminator="\r\n")
            for line in SCHOOL_NAME_LINES:
                writer.writerow([line])
            writer.writerow([title])
            for line in (meta_lines or []):
                writer.writerow([line])
            data_groups = groups if groups is not None else [(None, rows)]
            for g_title, g_rows in data_groups:
                if g_title:
                    writer.writerow([])
                    writer.writerow(["{}（{} 筆）".format(g_title, len(g_rows))])
                writer.writerow(columns)
                for r in g_rows:
                    writer.writerow(["" if v is None else str(v) for v in r])
            for t in extra_tables:
                writer.writerow([])
                if t.get("title"):
                    writer.writerow([t.get("title")])
                writer.writerow(t.get("columns") or [])
                for r in (t.get("rows") or []):
                    writer.writerow(["" if v is None else str(v) for v in r])
            body = ("\ufeff" + output.getvalue()).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header(
                "Content-Disposition",
                'attachment; filename="export.csv"; filename*=UTF-8\'\'{}'.format(
                    quote("{}-{}.csv".format(base, stamp))
                ),
            )
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return

        if fmt == "xlsx":
            from openpyxl import Workbook
            from openpyxl.styles import Alignment, Font
            from openpyxl.utils import get_column_letter

            wb = Workbook()
            center_cols = {i for i, c in enumerate(columns, 1) if c in set(center_columns or [])}
            # xlsx：每個組別一個工作表（無 groups 時單一工作表）
            xlsx_groups = groups if groups is not None else [(None, rows)]
            first = True
            for g_title, g_rows in xlsx_groups:
                sheet_name = (g_title or "")[:28] if g_title else (title or "報表")[:28]
                if first:
                    ws = wb.active
                    ws.title = sheet_name
                    first = False
                else:
                    ws = wb.create_sheet(title=sheet_name)
                row_i = 1
                for line in SCHOOL_NAME_LINES:
                    ws.cell(row=row_i, column=1, value=line)
                    row_i += 1
                c = ws.cell(row=row_i, column=1, value=(title if not g_title else "{}（{}）".format(title, g_title)))
                c.font = Font(bold=True, size=14)
                row_i += 1
                for line in (meta_lines or []):
                    ws.cell(row=row_i, column=1, value=line)
                    row_i += 1
                if g_title:
                    ws.cell(row=row_i, column=1, value="{}（{} 筆）".format(g_title, len(g_rows)))
                    row_i += 1
                row_i += 1
                header_row = row_i
                for j, col in enumerate(columns, 1):
                    cell = ws.cell(row=row_i, column=j, value=col)
                    cell.font = Font(bold=True)
                    if j in center_cols:
                        cell.alignment = Alignment(horizontal="center")
                for r in g_rows:
                    row_i += 1
                    for j, v in enumerate(r, 1):
                        cell = ws.cell(row=row_i, column=j, value="" if v is None else v)
                        if j in center_cols:
                            cell.alignment = Alignment(horizontal="center")
                for j in range(1, len(columns) + 1):
                    width = max(
                        [len(str(columns[j - 1])) + 4]
                        + [len(str(r[j - 1])) + 2 for r in g_rows if j - 1 < len(r)]
                    )
                    ws.column_dimensions[get_column_letter(j)].width = max(10, min(45, width * 1.6))
                ws.freeze_panes = ws.cell(row=header_row + 1, column=1)
            for t in extra_tables:
                ex_cols = t.get("columns") or []
                ex_rows = t.get("rows") or []
                ws = wb.create_sheet(title=(t.get("title") or "附表")[:28])
                row_i = 1
                for line in SCHOOL_NAME_LINES:
                    ws.cell(row=row_i, column=1, value=line)
                    row_i += 1
                c = ws.cell(row=row_i, column=1, value=(t.get("title") or "附表"))
                c.font = Font(bold=True, size=14)
                row_i += 2
                for j, col in enumerate(ex_cols, 1):
                    ws.cell(row=row_i, column=j, value=col).font = Font(bold=True)
                for r in ex_rows:
                    row_i += 1
                    for j, v in enumerate(r, 1):
                        ws.cell(row=row_i, column=j, value="" if v is None else v)
                for j in range(1, len(ex_cols) + 1):
                    width = max(
                        [len(str(ex_cols[j - 1])) + 4]
                        + [len(str(r[j - 1])) + 2 for r in ex_rows if j - 1 < len(r)]
                    )
                    ws.column_dimensions[get_column_letter(j)].width = max(10, min(45, width * 1.6))
            buf = io.BytesIO()
            wb.save(buf)
            self.send_xlsx(buf.getvalue(), "{}-{}.xlsx".format(base, stamp))
            return

        pdf_sections = None
        if groups is not None:
            pdf_sections = [("{}（{} 筆）".format(g_title, len(g_rows)), g_rows)
                            for g_title, g_rows in groups]
        body = build_table_pdf(title, meta_lines, columns, rows,
                               widths=widths, landscape=landscape, sections=pdf_sections,
                               extra_tables=extra_tables, center_columns=center_columns)
        self.send_pdf(body, "{}-{}.pdf".format(base, stamp))

    @staticmethod
    def _export_format(query):
        return ((query.get("format") or [""])[0].strip() or "pdf").lower()

    def _read_body(self, limit):
        """在路由前先把請求內容讀完，避免未授權請求留下未讀內容破壞 keep-alive。"""
        length = self.headers.get("Content-Length")
        if not length:
            return b""
        try:
            length = int(length)
        except ValueError:
            self.close_connection = True
            raise ApiError(400, "Content-Length 格式錯誤")
        if length < 0:
            self.close_connection = True
            raise ApiError(400, "Content-Length 格式錯誤")
        if length > limit:
            self.close_connection = True
            raise ApiError(413, "請求內容過大")
        return self.rfile.read(length) if length else b""

    def read_json(self, limit=MAX_JSON):
        raw = getattr(self, "_body_bytes", b"")
        if len(raw) > limit:
            raise ApiError(413, "請求內容過大")
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ApiError(400, "JSON 格式錯誤")
        if not isinstance(data, dict):
            raise ApiError(400, "JSON 內容必須是物件")
        return data

    def cookies(self):
        result = {}
        header = self.headers.get("Cookie") or ""
        for part in header.split(";"):
            if "=" in part:
                key, value = part.strip().split("=", 1)
                result[key.strip()] = value.strip()
        return result

    def require_session(self, conn):
        token = self.cookies().get("sid")
        if not token:
            raise ApiError(401, "請先登入")
        row = conn.execute(
            "SELECT expires_at FROM sessions WHERE token = ?", (token,)
        ).fetchone()
        if not row or row["expires_at"] < time.time():
            raise ApiError(401, "登入已過期，請重新登入")
        return token

    # ------------------------------------------------------------------
    # 路由
    # ------------------------------------------------------------------

    def do_GET(self):
        try:
            parsed = urlparse(self.path)
            path = parsed.path
            if path.startswith("/api/"):
                return self.handle_api("GET", path, parse_qs(parsed.query))
            return self.serve_static(path)
        except (ApiError, BrokenPipeError, ConnectionResetError) as err:
            if isinstance(err, ApiError):
                self.send_api_error(err)
        except Exception as err:  # noqa: BLE001
            self.send_api_error(err)

    def do_POST(self):
        self._mutate("POST")

    def do_PUT(self):
        self._mutate("PUT")

    def do_DELETE(self):
        self._mutate("DELETE")

    def _mutate(self, method):
        try:
            parsed = urlparse(self.path)
            if not parsed.path.startswith("/api/"):
                raise ApiError(404, "找不到資源")
            self._body_bytes = self._read_body(MAX_BODY)
            return self.handle_api(method, parsed.path, parse_qs(parsed.query))
        except (ApiError, BrokenPipeError, ConnectionResetError) as err:
            if isinstance(err, ApiError):
                self.send_api_error(err)
        except Exception as err:  # noqa: BLE001
            self.send_api_error(err)

    def do_HEAD(self):
        try:
            parsed = urlparse(self.path)
            if parsed.path.startswith("/api/"):
                return self._not_found()
            resolved = self._resolve_static(parsed.path)
            if not resolved:
                return self._not_found()
            _, safe_path = resolved
            self.path = safe_path
            return SimpleHTTPRequestHandler.do_HEAD(self)
        except (BrokenPipeError, ConnectionResetError):
            return

    # ------------------------------------------------------------------
    # 靜態檔案
    # ------------------------------------------------------------------

    def _resolve_static(self, path):
        rel = unquote(path).lstrip("/")
        if rel == "":
            rel = "index.html"

        parts = [p for p in rel.split("/") if p not in ("", ".")]
        if not parts or any(p == ".." for p in parts) or any(p.startswith(".") for p in parts):
            return None
        relative = "/".join(parts)
        if relative not in STATIC_ALLOWED_FILES and not any(
            relative == prefix or relative.startswith(prefix + "/")
            for prefix in STATIC_ALLOWED_PREFIXES
        ):
            return None

        full = os.path.realpath(os.path.join(BASE_DIR, *parts))
        base = os.path.realpath(BASE_DIR)
        if not (full == base or full.startswith(base + os.sep)):
            return None
        if os.path.isdir(full) or not os.path.isfile(full):
            return None
        return full, "/" + "/".join(parts)

    def serve_static(self, path):
        resolved = self._resolve_static(path)
        if not resolved:
            return self._not_found()
        _, safe_path = resolved
        self.path = safe_path
        return SimpleHTTPRequestHandler.do_GET(self)

    def _not_found(self):
        body = "404 Not Found".encode("utf-8")
        self.send_response(404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def list_directory(self, path):
        self.send_error(404, "Not Found")
        return None

    # ------------------------------------------------------------------
    # API
    # ------------------------------------------------------------------

    def handle_api(self, method, path, query):
        if path == "/api/health":
            if method != "GET":
                raise ApiError(405, "方法不允許")
            return self.send_json({"ok": True, "app": APP_ID, "version": BACKUP_VERSION})

        if path == "/api/login":
            if method != "POST":
                raise ApiError(405, "方法不允許")
            return self.api_login()

        if path == "/api/logout":
            if method != "POST":
                raise ApiError(405, "方法不允許")
            return self.api_logout()


        if path == "/api/session":
            if method != "GET":
                raise ApiError(405, "方法不允許")
            token = self.cookies().get("sid")
            authenticated = False
            user_info = None
            if token:
                session_conn = connect()
                try:
                    row = session_conn.execute(
                        "SELECT s.expires_at, s.user_id, u.username, u.name, u.role, "
                        "u.can_loan, u.can_member, u.can_book, u.can_config, u.can_report "
                        "FROM sessions s LEFT JOIN users u ON u.id = s.user_id "
                        "WHERE s.token = ?", (token,)
                    ).fetchone()
                    if row and row["expires_at"] >= time.time():
                        authenticated = True
                        if row["user_id"] is None:
                            user_info = {
                                "username": "admin",
                                "name": "",
                                "role": "admin",
                                "permissions": {
                                    "canLoan": True, "canMember": True, "canBook": True,
                                    "canConfig": True, "canReport": True,
                                },
                            }
                        else:
                            role = row["role"] or "teacher"
                            if role in ("admin", "root"):
                                perms = {"canLoan": True, "canMember": True, "canBook": True,
                                         "canConfig": True, "canReport": True}
                            else:
                                perms = {
                                    "canLoan": bool(row["can_loan"]),
                                    "canMember": bool(row["can_member"]),
                                    "canBook": bool(row["can_book"]),
                                    "canConfig": bool(row["can_config"]),
                                    "canReport": bool(row["can_report"]),
                                }
                            user_info = {
                                "username": row["username"] or "",
                                "name": row["name"] or "",
                                "role": role,
                                "permissions": perms,
                            }
                finally:
                    session_conn.close()
            resp = {"authenticated": authenticated}
            if user_info:
                resp["user"] = user_info
            return self.send_json(resp)

        if path == "/api/password/reset":
            # 舊版：以「目前管理密碼」驗證後換新密碼（保留相容）
            if method != "POST":
                raise ApiError(405, "方法不允許")
            reset_conn = connect()
            try:
                return self.api_password_reset(reset_conn)
            finally:
                reset_conn.close()

        # 忘記密碼：以下為公開端點，不需登入
        if path == "/api/password/recovery-info" and method == "GET":
            public_conn = connect()
            try:
                return self.api_recovery_info(public_conn, query)
            finally:
                public_conn.close()

        if path == "/api/password/forgot/request" and method == "POST":
            public_conn = connect()
            try:
                return self.api_forgot_request(public_conn)
            finally:
                public_conn.close()

        if path == "/api/password/forgot/verify" and method == "POST":
            public_conn = connect()
            try:
                return self.api_forgot_verify(public_conn)
            finally:
                public_conn.close()

        if path == "/api/password/recovery-code" and method == "POST":
            public_conn = connect()
            try:
                return self.api_recovery_code(public_conn)
            finally:
                public_conn.close()

        if path == "/api/security-question" and method == "GET":
            public_conn = connect()
            try:
                return self.api_security_question_get(public_conn, query)
            finally:
                public_conn.close()

        if path == "/api/password/forgot/security-verify" and method == "POST":
            public_conn = connect()
            try:
                return self.api_forgot_security_verify(public_conn)
            finally:
                public_conn.close()

        conn = connect()
        try:
            token = self.require_session(conn)

            if path == "/api/security-question" and method == "PUT":
                return self.api_security_question_put(conn)

            if path == "/api/category" and method == "GET":
                require_permission(conn, token, "loan")
                return self.api_category_by_barcode(conn, query)

            if path == "/api/loan-rules" and method == "GET":
                return self.send_json({
                    "student_limit": int(get_setting(conn, "loan_limit_student", "3")),
                    "teacher_limit": int(get_setting(conn, "loan_limit_teacher", "90")),
                    "student_days": int(get_setting(conn, "loan_days_student", "7")),
                    "teacher_days": int(get_setting(conn, "loan_days_teacher", "180")),
                    "term_teacher_start": get_setting(conn, "term_teacher_start", ""),
                    "term_teacher_end": get_setting(conn, "term_teacher_end", ""),
                })

            if path == "/api/loan-rules" and method == "PUT":
                require_permission(conn, token, "config")
                data = self.read_json()
                student_limit = int(data.get("student_limit") or 0)
                teacher_limit = int(data.get("teacher_limit") or 0)
                student_days = int(data.get("student_days") or 0)
                teacher_days = int(data.get("teacher_days") or 0)
                if student_limit < 0 or teacher_limit < 0 or student_days < 0 or teacher_days < 0:
                    raise ApiError(400, "Borrowing settings cannot be negative")
                term_start = _clean_text(data.get("term_teacher_start") or "", "老師本學期起始日期", 20)
                term_end = _clean_text(data.get("term_teacher_end") or "", "老師本學期結束日期", 20)
                for label, value in (("起始日期", term_start), ("結束日期", term_end)):
                    if value:
                        try:
                            datetime.strptime(value, "%Y-%m-%d")
                        except ValueError:
                            raise ApiError(400, "老師本學期{}格式錯誤（請用 2026-09-01）".format(label))
                if term_start and term_end and term_start > term_end:
                    raise ApiError(400, "老師本學期起始日不可晚於結束日")
                conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", ("loan_limit_student", str(student_limit)))
                conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", ("loan_limit_teacher", str(teacher_limit)))
                conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", ("loan_days_student", str(student_days)))
                conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", ("loan_days_teacher", str(teacher_days)))
                conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", ("term_teacher_start", term_start))
                conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", ("term_teacher_end", term_end))
                _audit_id, _audit_name = session_actor(conn, token)
                log_audit(conn, "修改借閱規則", _audit_id, _audit_name,
                          detail="學生 {} 本／{} 天；教職員 {} 本／{} 天".format(
                              student_limit, student_days, teacher_limit, teacher_days),
                          ip=self.client_address[0])
                return self.send_json({"ok": True})
            if method == "POST" and path == "/api/settings/reset-school-year":
                require_admin(conn, token)
                data = self.read_json()
                school_year = _clean_text(data.get("schoolYear") or "", "學年", 10)
                if not school_year:
                    raise ApiError(400, "請提供學年（例如 115）")
                if not re.match(r'^\d{2,3}$', school_year):
                    raise ApiError(400, "學年格式錯誤（例如 115）")
                start_year = int(school_year) + 1911
                period_start = "{}/08/01 00:00:00".format(start_year)
                period_end = "{}/08/01 00:00:00".format(start_year + 1)
                # 只歸檔指定學年，避免新學年的紀錄與借閱被一併清除。
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute(
                        "INSERT OR IGNORE INTO loan_logs_archive "
                        "(id, occurred_at, created_at, barcode, title, asset_id, class_name, user_name, "
                        "action, was_overdue, due_at, archived) "
                        "SELECT id, occurred_at, created_at, barcode, title, asset_id, class_name, user_name, "
                        "action, was_overdue, due_at, 1 FROM loan_logs "
                        "WHERE occurred_at >= ? AND occurred_at < ?",
                        (period_start, period_end),
                    )
                    archived_count = conn.execute(
                        "DELETE FROM loan_logs WHERE occurred_at >= ? AND occurred_at < ?",
                        (period_start, period_end),
                    ).rowcount
                    # 只釋放該學年到期且目前仍逾期的借閱。
                    conn.execute(
                        "UPDATE books SET status = '在館', loaned_to = NULL, loan_class = NULL, due_at = NULL, "
                        "updated_at = ? WHERE status = '借出' AND due_at >= ? AND due_at < ? AND due_at < ?",
                        (now_display(), period_start, period_end, now_display())
                    )
                    conn.execute("COMMIT")
                except Exception:
                    conn.execute("ROLLBACK")
                    raise
                _audit_id, _audit_name = session_actor(conn, token)
                log_audit(conn, "學年歸檔", _audit_id, _audit_name,
                          detail="學年 {} 歸檔 {} 筆".format(school_year, archived_count),
                          ip=self.client_address[0])
                return self.send_json({"ok": True, "schoolYear": school_year, "archived": archived_count})
            if method == "GET" and path == "/api/state":
                return self.send_json(build_state(conn))

            if method == "GET" and path == "/api/backup":
                require_admin(conn, token)
                payload = build_backup(conn)
                filename = "圖書系統備份-{}.json".format(
                    datetime.now().strftime("%Y%m%d-%H%M")
                )
                body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header(
                    "Content-Disposition",
                    'attachment; filename="backup.json"; filename*=UTF-8\'\'{}'.format(
                        quote(filename)
                    ),
                )
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return

            if method == "GET" and path == "/api/backup/manual":
                require_admin(conn, token)
                return self.api_manual_backup_export(conn, query)

            if method == "POST" and path == "/api/backup/manual/import":
                require_admin(conn, token)
                return self.api_manual_backup_import(conn, token)

            if method == "POST" and path == "/api/backup/run":
                require_admin(conn, token)
                filename = run_auto_backup()
                _audit_id, _audit_name = session_actor(conn, token)
                log_audit(conn, "手動備份", _audit_id, _audit_name,
                          target=filename or "", detail="手動執行自動備份",
                          ip=self.client_address[0])
                return self.send_json({"ok": True, "filename": filename})

            if method == "GET" and path == "/api/logs":
                require_permission(conn, token, "report")
                return self.api_logs(conn, query)

            if method == "GET" and path == "/api/reservations":
                require_permission(conn, token, "loan")
                return self.api_reservations(conn, query)

            if method == "POST" and path == "/api/reservations":
                return self.api_reservation_add(conn, token)

            if method == "POST" and path.startswith("/api/reservations/"):
                require_permission(conn, token, "loan")
                rest = path[len("/api/reservations/"):].rstrip("/")
                if rest.endswith("/cancel"):
                    rest = rest[: -len("/cancel")].rstrip("/")
                reservation_id = unquote(rest).strip()
                if not reservation_id.isdigit():
                    raise ApiError(400, "預約編號不合法")
                return self.api_reservation_cancel(conn, int(reservation_id), token)

            if method == "POST" and path == "/api/logs/clear":
                require_permission(conn, token, "report")
                return self.api_logs_clear(conn, token)

            if method == "GET" and path == "/api/report/issues":
                require_permission(conn, token, "report")
                return self.api_report_issues(conn)

            if method == "GET" and path == "/api/report/overdue":
                require_permission(conn, token, "report")
                return self.api_report_overdue(conn, query)

            if method == "GET" and path == "/api/report/stats":
                require_permission(conn, token, "report")
                return self.api_report_stats(conn, query)

            if method == "GET" and path == "/api/export/books":
                require_permission(conn, token, "report")
                return self.api_export_books(conn, query)

            if method == "GET" and path == "/api/export/members":
                require_permission(conn, token, "report")
                return self.api_export_members(conn, query)

            if method == "GET" and path == "/api/export/reservations":
                require_permission(conn, token, "loan")
                return self.api_export_reservations(conn, query)

            if method == "GET" and path == "/api/report/logs.pdf":
                require_permission(conn, token, "report")
                return self.api_report_logs_pdf(conn, query)

            if method == "GET" and path == "/api/report/inventory.pdf":
                require_permission(conn, token, "report")
                return self.api_report_inventory_pdf(conn, query)

            if method == "GET" and path == "/api/report/checked-out.pdf":
                require_permission(conn, token, "report")
                return self.api_report_checked_out_pdf(conn, query)

            if method == "GET" and path == "/api/report/full-catalog.pdf":
                require_permission(conn, token, "report")
                return self.api_report_full_catalog_pdf(conn, query)

            if method == "GET" and path == "/api/report/callno-catalog.pdf":
                require_permission(conn, token, "report")
                return self.api_report_callno_catalog_pdf(conn, query)

            if method == "GET" and path == "/api/report/command-codes.pdf":
                require_permission(conn, token, "report")
                fmt = self._export_format(query)
                if fmt != "pdf":
                    commands = [
                        ("啟動借書模式", "啟動借書模式"),
                        ("啟動還書模式", "啟動還書模式"),
                        ("清除重來", "清除重來"),
                    ]
                    return self._send_table_export(
                        fmt, "功能指令條碼名冊", [],
                        ["名稱", "條碼內容"], commands, base="功能指令條碼名冊",
                    )
                return self.api_report_command_codes_pdf(conn)

            if method == "GET" and path == "/api/report/publisher-stats.pdf":
                require_permission(conn, token, "report")
                return self.api_report_publisher_stats_pdf(conn, query)

            if method == "GET" and path == "/api/report/issues.pdf":
                require_permission(conn, token, "report")
                return self.api_report_issues_pdf(conn, query)

            if method == "GET" and path == "/api/report/member-history":
                require_permission(conn, token, "report")
                return self.api_report_member_history(conn, query)

            if method == "GET" and path == "/api/report/member-history.pdf":
                require_permission(conn, token, "report")
                return self.api_report_member_history_pdf(conn, query)

            if method == "GET" and path == "/api/report/stats.pdf":
                require_permission(conn, token, "report")
                return self.api_report_stats_pdf(conn, query)

            if method == "GET" and path == "/api/report/overdue.pdf":
                require_permission(conn, token, "report")
                return self.api_report_overdue_pdf(conn, query)

            if method == "GET" and path == "/api/report/overdue-returned.pdf":
                require_permission(conn, token, "report")
                return self.api_report_overdue_returned_pdf(conn, query)

            if method == "GET" and path == "/api/report/inventory-qr.pdf":
                require_permission(conn, token, "report")
                fmt = self._export_format(query)
                if fmt != "pdf":
                    conditions = ["status <> '報廢'"]
                    params = []
                    date_from = (query.get("dateFrom") or [""])[0].strip().replace("-", "/")
                    date_to = (query.get("dateTo") or [""])[0].strip().replace("-", "/")
                    if date_from:
                        m = re.fullmatch(r"(\d{4})/(\d{2})/(\d{2})", date_from)
                        if not m:
                            raise ApiError(400, "起始日期格式錯誤（請用 西元/月/日）")
                        y, mo, d = (int(g) for g in m.groups())
                        conditions.append("created_at >= ?")
                        params.append("{:04d}-{:02d}-{:02d} 00:00:00".format(y, mo, d))
                    if date_to:
                        m = re.fullmatch(r"(\d{4})/(\d{2})/(\d{2})", date_to)
                        if not m:
                            raise ApiError(400, "結束日期格式錯誤（請用 西元/月/日）")
                        y, mo, d = (int(g) for g in m.groups())
                        nxt = datetime(y, mo, d) + timedelta(days=1)
                        conditions.append("created_at < ?")
                        params.append(nxt.strftime("%Y-%m-%d %H:%M:%S"))
                    rows = [
                        (r["barcode"], r["title"])
                        for r in conn.execute(
                            "SELECT barcode, title FROM books WHERE " + " AND ".join(conditions) +
                            " ORDER BY barcode", params
                        ).fetchall()
                    ]
                    return self._send_table_export(
                        fmt, "書籍財產條碼名冊", [],
                        ["條碼", "書名"], rows, base="書籍財產條碼名冊",
                    )
                return self.api_report_inventory_qr_pdf(conn, query)

            if method == "GET" and path == "/api/report/members-qr.pdf":
                require_permission(conn, token, "report")
                fmt = self._export_format(query)
                if fmt != "pdf":
                    class_filter = (query.get("class") or [""])[0].strip()
                    where = "WHERE u.active = 1 AND u.role = 'student'"
                    params = []
                    if class_filter:
                        where += " AND c.name = ?"
                        params.append(class_filter)
                    date_from = (query.get("dateFrom") or [""])[0].strip().replace("-", "/")
                    date_to = (query.get("dateTo") or [""])[0].strip().replace("-", "/")
                    if date_from:
                        m = re.fullmatch(r"(\d{4})/(\d{2})/(\d{2})", date_from)
                        if not m:
                            raise ApiError(400, "起始日期格式錯誤（請用 西元/月/日）")
                        y, mo, d = (int(g) for g in m.groups())
                        where += " AND u.created_at >= ?"
                        params.append("{:04d}-{:02d}-{:02d} 00:00:00".format(y, mo, d))
                    if date_to:
                        m = re.fullmatch(r"(\d{4})/(\d{2})/(\d{2})", date_to)
                        if not m:
                            raise ApiError(400, "結束日期格式錯誤（請用 西元/月/日）")
                        y, mo, d = (int(g) for g in m.groups())
                        nxt = datetime(y, mo, d) + timedelta(days=1)
                        where += " AND u.created_at < ?"
                        params.append(nxt.strftime("%Y-%m-%d %H:%M:%S"))
                    rows = [
                        (r["barcode"], r["name"], r["class_name"] or "")
                        for r in conn.execute(
                            "SELECT u.barcode, u.name, c.name AS class_name "
                            "FROM users u LEFT JOIN classes c ON c.id = u.class_id "
                            + where + " ORDER BY c.sort_order, c.id, u.name", params
                        ).fetchall()
                    ]
                    return self._send_table_export(
                        fmt, "全園學生條碼名冊", [],
                        ["條碼", "姓名", "班級"], rows, base="全園學生條碼名冊",
                    )
                return self.api_report_members_qr_pdf(conn, query)

            if method == "GET" and path == "/api/report/teachers-qr.pdf":
                require_permission(conn, token, "report")
                fmt = self._export_format(query)
                if fmt != "pdf":
                    conditions = ["active = 1", "role = 'teacher'", "barcode <> ''"]
                    params = []
                    date_from = (query.get("dateFrom") or [""])[0].strip().replace("-", "/")
                    date_to = (query.get("dateTo") or [""])[0].strip().replace("-", "/")
                    if date_from:
                        m = re.fullmatch(r"(\d{4})/(\d{2})/(\d{2})", date_from)
                        if not m:
                            raise ApiError(400, "起始日期格式錯誤（請用 西元/月/日）")
                        y, mo, d = (int(g) for g in m.groups())
                        conditions.append("created_at >= ?")
                        params.append("{:04d}-{:02d}-{:02d} 00:00:00".format(y, mo, d))
                    if date_to:
                        m = re.fullmatch(r"(\d{4})/(\d{2})/(\d{2})", date_to)
                        if not m:
                            raise ApiError(400, "結束日期格式錯誤（請用 西元/月/日）")
                        y, mo, d = (int(g) for g in m.groups())
                        nxt = datetime(y, mo, d) + timedelta(days=1)
                        conditions.append("created_at < ?")
                        params.append(nxt.strftime("%Y-%m-%d %H:%M:%S"))
                    rows = [
                        (r["barcode"], r["name"])
                        for r in conn.execute(
                            "SELECT barcode, name FROM users WHERE " + " AND ".join(conditions) +
                            " ORDER BY barcode", params
                        ).fetchall()
                    ]
                    return self._send_table_export(
                        fmt, "全園老師條碼名冊", [],
                        ["條碼", "姓名"], rows, base="全園老師條碼名冊",
                    )
                return self.api_report_teachers_qr_pdf(conn, query)

            if method == "GET" and path == "/api/audit":
                require_permission(conn, token, "config")
                return self.api_audit(conn, query)

            if method == "GET" and path == "/api/dashboard":
                return self.api_dashboard(conn)

            if method == "GET" and path == "/api/query/books":
                # 館藏查詢：所有登入者（含學生）皆可使用
                return self.api_query_books(conn, query)

            if method == "GET" and path == "/api/query/member-history":
                require_any_permission(conn, token, ("loan", "report"))
                return self.api_report_member_history(conn, query)

            if method == "GET" and path == "/api/query/member-history.pdf":
                require_any_permission(conn, token, ("loan", "report"))
                return self.api_report_member_history_pdf(conn, query)

            if method == "POST" and path == "/api/verify-password":
                return self.api_verify_password(conn)

            if method == "GET" and path == "/api/audit.csv":
                require_permission(conn, token, "config")
                fmt = self._export_format(query)
                if fmt != "csv":
                    action = (query.get("action") or [""])[0].strip()[:50]
                    conditions, params = [], []
                    if action:
                        conditions.append("action = ?")
                        params.append(action)
                    date_conds, date_params, _ = self._date_range_conds(query)
                    conditions.extend(date_conds)
                    params.extend(date_params)
                    where_sql = (" WHERE " + " AND ".join(conditions)) if conditions else ""
                    arows = conn.execute(
                        "SELECT occurred_at, actor_name, action, target, detail, ip "
                        "FROM audit_log" + where_sql + " ORDER BY id DESC",
                        params,
                    ).fetchall()
                    atable = [[
                        r["occurred_at"], r["actor_name"] or "", r["action"],
                        r["target"] or "", r["detail"] or "", r["ip"] or "",
                    ] for r in arows]
                    meta = ["列印時間：{}".format(datetime.now().strftime("%Y/%m/%d %H:%M")),
                            "共 {} 筆".format(len(arows))]
                    return self._send_table_export(
                        fmt, "稽核紀錄", meta,
                        ["時間", "操作人", "動作", "目標", "內容", "IP"], atable,
                        widths=[0.18, 0.12, 0.16, 0.16, 0.28, 0.1],
                        landscape=True, base="稽核紀錄",
                    )
                return self.api_audit_csv(conn, query)

            if method == "GET" and path == "/api/logs.csv":
                require_permission(conn, token, "report")
                return self.api_logs_csv(conn, query)

            if method == "POST" and path == "/api/import":
                require_admin(conn, token)
                return self.api_import(conn, token)

            if path == "/api/settings/recovery":
                require_admin(conn, token)
                if method == "GET":
                    return self.api_recovery_settings_get(conn)
                if method == "PUT":
                    return self.api_recovery_settings_put(conn)

            if path == "/api/settings/report-display":
                require_permission(conn, token, "config")
                if method == "GET":
                    return self.api_report_display_get(conn)
                if method == "PUT":
                    return self.api_report_display_put(conn, token)

            if path == "/api/settings/backup":
                require_admin(conn, token)
                if method == "GET":
                    return self.api_backup_settings_get(conn)
                if method == "PUT":
                    return self.api_backup_settings_put(conn)

            if path == "/api/accounts":
                require_admin(conn, token)
                if method == "GET":
                    return self.api_accounts_list(conn)
                if method == "POST":
                    return self.api_account_upsert(conn, None)

            if path.startswith("/api/accounts/"):
                require_admin(conn, token)
                rest = path[len("/api/accounts/"):].rstrip("/")
                if rest.endswith("/reset-password"):
                    account_id = unquote(rest[: -len("/reset-password")].rstrip("/")).strip()
                    if method != "POST" or not account_id.isdigit():
                        raise ApiError(400, "帳號編號不合法")
                    return self.api_account_reset_password(conn, int(account_id))
                account_id = unquote(rest).strip()
                if method == "PUT" and account_id.isdigit():
                    return self.api_account_upsert(conn, int(account_id))
                raise ApiError(404, "找不到帳號 API")

            if method == "POST" and path == "/api/recovery-code/regenerate":
                require_admin(conn, token)
                return self.api_recovery_code_regenerate()

            if method == "PUT" and path == "/api/password":
                # 任何已登入使用者都可修改自己的密碼；共用管理員密碼變更僅限共用管理員 session
                return self.api_password(conn, token)

            if path == "/api/profile":
                if method == "GET":
                    return self.api_profile_get(conn, token)
                if method == "PUT":
                    return self.api_profile_put(conn, token)

            if method == "GET" and path == "/api/update/check":
                require_admin(conn, token)
                return self.api_update_check(conn)

            if method == "GET" and path == "/api/update/status":
                # 任何已登入者可讀（用於顯示更新通知），但通知僅管理員處理
                return self.api_update_status(conn, token)

            if method == "POST" and path == "/api/update/apply":
                require_admin(conn, token)
                return self.api_update_apply(conn, token)

            if method == "PUT" and path == "/api/classes":
                require_admin(conn, token)
                return self.api_classes(conn, token)

            if path == "/api/member-accounts":
                require_staff(conn, token)
                require_permission(conn, token, "member")
                if method != "GET":
                    raise ApiError(405, "方法不允許")
                return self.api_member_accounts_list(conn)

            if path.startswith("/api/member-accounts/"):
                require_staff(conn, token)
                require_permission(conn, token, "member")
                rest = path[len("/api/member-accounts/"):].rstrip("/")
                if rest.endswith("/reset-password"):
                    account_id = unquote(rest[: -len("/reset-password")].rstrip("/")).strip()
                    if method != "POST" or not account_id.isdigit():
                        raise ApiError(400, "成員編號不合法")
                    return self.api_member_account_reset_password(conn, int(account_id), token)
                account_id = unquote(rest).strip()
                if not account_id.isdigit():
                    raise ApiError(400, "成員編號不合法")
                if method == "PUT":
                    return self.api_member_account_update(conn, int(account_id), token)
                if method == "DELETE":
                    return self.api_member_account_delete(conn, int(account_id), token)
                raise ApiError(404, "找不到成員帳號 API")

            if method == "POST" and path == "/api/members":
                require_staff(conn, token)
                require_permission(conn, token, "member")
                return self.api_member_add(conn, token)

            if method == "DELETE" and path == "/api/members":
                require_staff(conn, token)
                require_permission(conn, token, "member")
                return self.api_member_delete(conn, query, token)

            if path == "/api/loan" and method == "POST":
                return self.api_loan(conn, token)

            if path == "/api/loan/batch-return" and method == "POST":
                require_permission(conn, token, "loan")
                return self.api_loan_batch_return(conn, token)

            if path == "/api/books/import" and method == "POST":
                require_permission(conn, token, "book")
                return self.api_books_import(conn, token)

            if path == "/api/books/search" and method == "GET":
                require_permission(conn, token, "book")
                return self.api_books_search(conn, query)

            if path.startswith("/api/books/"):
                rest = path[len("/api/books/"):].rstrip("/")
                action = None
                for suffix in ("/scrap", "/restore", "/renew"):
                    if rest.endswith(suffix):
                        rest = rest[: -len(suffix)].rstrip("/")
                        action = suffix[1:]
                        break
                barcode = unquote(rest).strip()
                if not barcode:
                    raise ApiError(400, "條碼不可空白")
                if method == "PUT" and not action:
                    require_permission(conn, token, "book")
                    return self.api_book_upsert(conn, barcode, token)
                if method == "DELETE" and not action:
                    require_permission(conn, token, "book")
                    return self.api_book_delete(conn, barcode, token)
                if method == "POST" and action == "renew":
                    require_permission(conn, token, "loan")
                    return self.api_book_renew(conn, barcode, token)
                if method == "GET" and not action:
                    require_permission(conn, token, "book")
                    return self.api_book_get(conn, barcode)
                if method == "POST" and action:
                    require_permission(conn, token, "book")
                    return self.api_book_action(conn, barcode, action, token)
                raise ApiError(404, "找不到此圖書 API")

            if method == "GET" and path == "/api/categories":
                require_permission(conn, token, "book")
                return self.api_categories_list(conn)

            if method == "GET" and path == "/api/call-no/preview":
                require_permission(conn, token, "book")
                category = (query.get("category") or [""])[0].strip()
                title = (query.get("title") or [""])[0].strip()
                if not category or not title:
                    return self.send_json({"ok": True, "callNo": ""})
                valid = {r["code"] for r in conn.execute(
                    "SELECT code FROM categories WHERE active = 1"
                )}
                if category not in valid:
                    raise ApiError(400, "主題分類代碼不合法：{}".format(category))
                return self.send_json({"ok": True, "callNo": auto_call_no(category, title)})

            if method == "GET" and path == "/api/barcode/next":
                require_permission(conn, token, "book")
                return self.api_barcode_next(conn, query)

            if method == "PUT" and path == "/api/categories":
                require_permission(conn, token, "config")
                return self.api_categories_upsert(conn)

            if method == "DELETE" and path.startswith("/api/categories/"):
                require_permission(conn, token, "config")
                code = unquote(path[len("/api/categories/"):].rstrip("/")).strip()
                if not code:
                    raise ApiError(400, "分類代碼不可空白")
                return self.api_categories_delete(conn, code)

            if method == "POST" and path == "/api/members/import":
                require_staff(conn, token)
                require_permission(conn, token, "member")
                return self.api_members_import(conn, token)

            if method == "GET" and path == "/api/member/by-barcode":
                require_permission(conn, token, "loan")
                barcode = (query.get("barcode") or [""])[0].strip()
                if not barcode:
                    raise ApiError(400, "條碼不可空白")
                return self.api_member_by_barcode(conn, barcode)

            if method == "GET" and path == "/api/member/search":
                require_permission(conn, token, "loan")
                return self.api_member_search(conn, query)

            if method == "GET" and path == "/api/template/members.xlsx":
                require_permission(conn, token, "member")
                return self.api_template_members_xlsx(conn)

            if method == "GET" and path == "/api/template/books.xlsx":
                require_permission(conn, token, "book")
                return self.api_template_books_xlsx(conn)

            if method == "POST" and path == "/api/parse/xlsx":
                require_any_permission(conn, token, ("member", "book"))
                return self.api_parse_xlsx()

            raise ApiError(404, "找不到 API：{}".format(path))
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # API 實作
    # ------------------------------------------------------------------

    def api_query_books(self, conn, query):
        """館藏查詢：關鍵字（書名／ISBN／條碼／財編／存放櫃位）＋出版社篩選，複本彙整。"""
        keyword = (query.get("q") or [""])[0].strip()
        publisher = (query.get("publisher") or [""])[0].strip()
        isbn = (query.get("isbn") or [""])[0].strip()
        conds, params = [], []
        if keyword:
            like = "%" + keyword + "%"
            conds.append(
                "(title LIKE ? OR isbn LIKE ? OR barcode LIKE ? OR asset_id LIKE ? OR call_no LIKE ?)"
            )
            params.extend([like, like, like, like, like])
        if isbn:
            norm = "".join(ch for ch in isbn if ch.isdigit())
            if norm:
                conds.append("REPLACE(isbn, '-', '') LIKE ?")
                params.append("%" + norm + "%")
        if publisher:
            conds.append("publisher = ?")
            params.append(publisher)
        where = (" WHERE " + " AND ".join(conds)) if conds else ""
        rows = conn.execute(
            "SELECT * FROM books" + where + " ORDER BY title, asset_id", params
        ).fetchall()
        groups = {}
        order = []
        reservation_counts = active_reservation_counts(conn)
        empty_reservation = {"reservationCount": 0, "reservationReady": False}
        for r in rows:
            status = r["status"]
            if status not in ("在館", "借出"):
                display = status
            elif r["loaned_to"]:
                display = "借出"
            else:
                display = "在館"
            key = (r["isbn"] or "").strip() or (r["title"] or "").strip()
            if key not in groups:
                groups[key] = {
                    "title": r["title"],
                    "isbn": r["isbn"] or "",
                    "publisher": r["publisher"] or "",
                    "total": 0,
                    "inLibrary": 0,
                    "loaned": 0,
                    "other": 0,
                    "copies": [],
                }
                order.append(key)
            g = groups[key]
            g["total"] += 1
            if display == "在館":
                g["inLibrary"] += 1
                location = (r["call_no"] or "").strip() or "圖書室"
            elif display == "借出":
                g["loaned"] += 1
                location = "班級代管（{}）".format(r["loan_class"] or "未指定")
            else:
                g["other"] += 1
                location = "（{}）".format(display)
            copy = {
                "barcode": r["barcode"],
                "assetId": r["asset_id"] or "",
                "status": display,
                "rawStatus": status,
                "loanedTo": r["loaned_to"] or "",
                "loanClass": r["loan_class"] or "",
                "callNo": r["call_no"] or "",
                "dueAt": r["due_at"] or "",
                "location": location,
            }
            copy.update(reservation_counts.get(r["barcode"], empty_reservation))
            g["copies"].append(copy)
            if not g["publisher"] and r["publisher"]:
                g["publisher"] = r["publisher"]
        items = [groups[k] for k in order]
        stats = {
            "kinds": len(items),
            "copies": sum(g["total"] for g in items),
            "inLibrary": sum(g["inLibrary"] for g in items),
            "loaned": sum(g["loaned"] for g in items),
            "other": sum(g["other"] for g in items),
        }
        publishers = [
            r[0] for r in conn.execute(
                "SELECT DISTINCT publisher FROM books WHERE publisher != '' ORDER BY publisher"
            ).fetchall()
        ]
        return self.send_json({
            "items": items,
            "publishers": publishers,
            "stats": stats,
            "keyword": keyword,
            "publisher": publisher,
        })

    def api_dashboard(self, conn):
        total = conn.execute("SELECT COUNT(*) FROM books").fetchone()[0]
        in_library = conn.execute("SELECT COUNT(*) FROM books WHERE status = '在館'").fetchone()[0]
        loaned = conn.execute("SELECT COUNT(*) FROM books WHERE status = '借出'").fetchone()[0]
        today = now_display()[:10]
        overdue = conn.execute(
            "SELECT COUNT(*) FROM books WHERE status = '借出' AND due_at IS NOT NULL AND due_at < ?",
            (today + " 00:00:00",),
        ).fetchone()[0]
        students = conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'student' AND class_id IS NOT NULL AND active = 1"
        ).fetchone()[0]
        # 老師人數不含系統 Root／系統管理員／共用管理員
        teachers = conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'teacher' AND active = 1"
        ).fetchone()[0]
        return self.send_json({
            "counts": {
                "total": total,
                "inLibrary": in_library,
                "loaned": loaned,
                "overdue": overdue,
                "students": students,
                "teachers": teachers,
            },
        })

    def api_verify_password(self, conn):
        data = self.read_json()
        password = data.get("password") or ""
        if not isinstance(password, str) or not password:
            raise ApiError(400, "請輸入密碼")
        session = conn.execute(
            "SELECT user_id FROM sessions s WHERE s.token = ?",
            (self.cookies().get("sid"),),
        ).fetchone()
        if not session:
            raise ApiError(401, "請先登入")
        if session["user_id"] is None:
            row = conn.execute(
                "SELECT value FROM settings WHERE key = 'admin_password'"
            ).fetchone()
            if not row or not verify_password(password, row["value"]):
                raise ApiError(403, "密碼錯誤")
            return self.send_json({"ok": True})
        row = conn.execute(
            "SELECT password FROM users WHERE id = ?", (session["user_id"],)
        ).fetchone()
        if not row or not verify_password(password, row["password"]):
            raise ApiError(403, "密碼錯誤")
        return self.send_json({"ok": True})

    def _audit(self, conn, token, action, target="", detail=""):
        actor_id, actor_name = session_actor(conn, token)
        log_audit(conn, action, actor_id, actor_name, target=target, detail=detail,
                  ip=(self.client_address[0] if self.client_address else ""))

    def api_audit(self, conn, query):
        try:
            page = int(query.get("page", ["1"])[0])
            page_size = int(query.get("pageSize", ["100"])[0])
        except ValueError:
            raise ApiError(400, "分頁參數錯誤")
        page = max(1, page)
        page_size = max(1, min(500, page_size))
        action = (query.get("action") or [""])[0].strip()[:50]
        conditions, params = [], []
        if action:
            conditions.append("action = ?")
            params.append(action)
        date_conds, date_params, _ = self._date_range_conds(query)
        conditions.extend(date_conds)
        params.extend(date_params)
        where_sql = (" WHERE " + " AND ".join(conditions)) if conditions else ""

        total = conn.execute(
            "SELECT COUNT(*) FROM audit_log" + where_sql, params
        ).fetchone()[0]
        pages = max(1, math.ceil(total / page_size))
        page = min(page, pages)
        offset = (page - 1) * page_size

        rows = conn.execute(
            "SELECT * FROM audit_log" + where_sql +
            " ORDER BY id DESC LIMIT ? OFFSET ?",
            params + [page_size, offset],
        ).fetchall()
        return self.send_json({
            "logs": [{
                "id": r["id"],
                "occurredAt": r["occurred_at"],
                "actor": r["actor_name"] or "（未知）",
                "action": r["action"],
                "target": r["target"] or "",
                "detail": r["detail"] or "",
                "ip": r["ip"] or "",
            } for r in rows],
            "total": total,
            "page": page,
            "pages": pages,
            "pageSize": page_size,
        })

    def api_audit_csv(self, conn, query):
        action = (query.get("action") or [""])[0].strip()[:50]
        conditions, params = [], []
        if action:
            conditions.append("action = ?")
            params.append(action)
        date_conds, date_params, _ = self._date_range_conds(query)
        conditions.extend(date_conds)
        params.extend(date_params)
        where_sql = (" WHERE " + " AND ".join(conditions)) if conditions else ""
        output = io.StringIO()
        writer = csv.writer(output, lineterminator="\r\n")
        writer.writerow(["時間", "操作人", "動作", "目標", "內容", "IP"])
        for r in conn.execute(
            "SELECT * FROM audit_log" + where_sql + " ORDER BY id DESC",
            params,
        ):
            writer.writerow([
                r["occurred_at"], r["actor_name"] or "", r["action"],
                r["target"] or "", r["detail"] or "", r["ip"] or "",
            ])
        body = ("\ufeff" + output.getvalue()).encode("utf-8")
        filename = "稽核紀錄-{}.csv".format(datetime.now().strftime("%Y%m%d-%H%M"))
        self.send_response(200)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header(
            "Content-Disposition",
            'attachment; filename="audit.csv"; filename*=UTF-8\'\'{}'.format(
                quote(filename)
            ),
        )
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def api_login(self):
        data = self.read_json()
        username = _clean_text(data.get("username") or data.get("userName") or "", "帳號", 50) or None
        password = data.get("password")
        if not isinstance(password, str) or not password:
            raise ApiError(400, "請輸入密碼")

        ip = self.client_address[0]
        now = time.time()
        with _lock:
            entry = _login_attempts.get(ip)
            if not entry or now - entry[1] > 300:
                entry = [0, now]
            entry[0] += 1
            _login_attempts[ip] = entry
            too_many = entry[0] > 10
        if too_many:
            raise ApiError(429, "嘗試次數過多，請 5 分鐘後再試")

        conn = connect()
        try:
            user = None
            role = "admin"
            must_change_password = False
            if username:
                # 登入識別碼依序比對：帳號（完全相符）→ Email（不分大小寫）→ 姓名（完全相符）
                user = find_login_user(conn, username)
                if not user or not verify_password(password, user["password"]):
                    log_audit(conn, "登入失敗", None, username or "",
                              detail="帳號或密碼錯誤", ip=ip)
                    raise ApiError(401, "帳號或密碼錯誤")
                role = user["role"] or "teacher"
                must_change_password = verify_password(DEFAULT_PASSWORD, user["password"])
            else:
                row = conn.execute(
                    "SELECT value FROM settings WHERE key = 'admin_password'"
                ).fetchone()
                if not row or not verify_password(password, row["value"]):
                    log_audit(conn, "登入失敗", None, "共用管理員",
                              detail="密碼錯誤", ip=ip)
                    raise ApiError(401, "密碼錯誤")
                must_change_password = verify_password(DEFAULT_PASSWORD, row["value"])

            with _lock:
                _login_attempts.pop(ip, None)

            token = secrets.token_urlsafe(32)
            user_id = user["id"] if user else None
            # 讀取該帳號的各功能權限
            if user is None:
                # 共用管理員（admin）擁有全部功能權限
                perms = {
                    "canLoan": True,
                    "canMember": True,
                    "canBook": True,
                    "canConfig": True,
                    "canReport": True,
                }
                is_root = False
                is_daily_admin = False
            else:
                prow = conn.execute(
                    "SELECT can_loan, can_member, can_book, can_config, can_report, role, security_question, security_answer_hash, security_question_2, security_answer_hash_2 FROM users WHERE id = ?",
                    (user["id"],),
                ).fetchone()
                if prow and (prow["role"] or "") in ("admin", "root"):
                    perms = {
                        "canLoan": True,
                        "canMember": True,
                        "canBook": True,
                        "canConfig": True,
                        "canReport": True,
                    }
                    # 判斷是 Root（備用）還是日常管理員
                    is_root = (prow["role"] or "") == "root"
                    is_daily_admin = (prow["role"] or "") != "root"
                elif prow:
                    perms = {
                        "canLoan": bool(prow["can_loan"]),
                        "canMember": bool(prow["can_member"]),
                        "canBook": bool(prow["can_book"]),
                        "canConfig": bool(prow["can_config"]),
                        "canReport": bool(prow["can_report"]),
                    }
                    is_root = False
                    is_daily_admin = False
                else:
                    perms = {
                        "canLoan": True,
                        "canMember": False,
                        "canBook": False,
                        "canConfig": False,
                        "canReport": False,
                    }
                    is_root = False
                    is_daily_admin = False
            conn.execute(
                "DELETE FROM sessions WHERE expires_at < ?", (now,)
            )
            conn.execute(
                "INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
                (token, user_id, now, now + SESSION_TTL),
            )
            log_audit(
                conn, "登入", user_id,
                (user["name"] or user["username"] if user else "共用管理員"),
                target=(user["username"] if user else "共用管理員"),
                ip=self.client_address[0],
            )
            # 檢查是否需要設定安全提問（僅對一般用戶，共用管理員除外）
            need_security_question = False
            if user is not None and user_id is not None:
                sq_row = conn.execute(
                    "SELECT security_question, security_question_2 FROM users WHERE id = ?",
                    (user_id,),
                ).fetchone()
                if sq_row and (not sq_row["security_question"] or not sq_row["security_question_2"]):
                    need_security_question = True

            return self.send_json(
                {
                    "ok": True,
                    "user": {
                        "username": (user["username"] if user else "admin"),
                        "name": (user["name"] if user else "") or "",
                        "email": (user["email"] if user else "") or "",
                        "role": role,
                        "is_root": is_root,
                        "is_daily_admin": is_daily_admin,
                        "is_shared_admin": user is None,
                        "permissions": perms,
                        "needSecurityQuestion": need_security_question,
                        "mustChangePassword": must_change_password,
                    },
                },
                headers={
                    "Set-Cookie": "sid={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}".format(
                        token, SESSION_TTL
                    )
                },
            )
        finally:
            conn.close()

    def api_logout(self):
        token = self.cookies().get("sid")
        if token:
            conn = connect()
            try:
                conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            finally:
                conn.close()
        return self.send_json(
            {"ok": True},
            headers={"Set-Cookie": "sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"},
        )

    def api_manual_backup_export(self, conn, query):
        """輸出規格書要求的三份可人工還原 CSV。"""
        kind = (query.get("kind") or [""])[0].strip()
        if kind == "members":
            rows = []
            for r in conn.execute(
                "SELECT u.username, u.name, u.role, u.school_year, u.email, u.barcode, c.name AS class_name "
                "FROM users u LEFT JOIN classes c ON c.id = u.class_id WHERE u.active = 1 ORDER BY u.id"
            ):
                rows.append([r["username"], r["name"], r["role"], r["school_year"] or "",
                             r["email"] or "", r["barcode"] or "", r["class_name"] or ""])
            return self._send_table_export("csv", "使用者清單", [],
                ["帳號", "姓名", "角色", "學年", "Email", "條碼", "班級"], rows,
                base="使用者清單")
        if kind == "books":
            rows = []
            for r in conn.execute(
                "SELECT barcode, title, asset_id, status, isbn, publisher, source, price, purchase_date, keeper, "
                "confirm_note, inventory_date, scrap_date, remarks FROM books ORDER BY barcode"
            ):
                rows.append([r[k] or "" for k in (
                    "barcode", "title", "asset_id", "status", "isbn", "publisher", "source", "price",
                    "purchase_date", "keeper", "confirm_note", "inventory_date", "scrap_date", "remarks")])
            return self._send_table_export("csv", "圖書清單", [],
                ["條碼", "書名", "財產編號", "狀態", "ISBN", "出版社", "來源", "單價",
                 "購入日期", "保管人", "確認", "盤點日期", "報廢日期", "備註"], rows,
                base="圖書清單")
        if kind == "checked-out":
            rows = []
            for r in conn.execute(
                "SELECT barcode, title, asset_id, status, loaned_to, loan_class, due_at FROM books "
                "WHERE status = '借出' ORDER BY barcode"
            ):
                rows.append([r[k] or "" for k in (
                    "barcode", "title", "asset_id", "status", "loaned_to", "loan_class", "due_at")])
            return self._send_table_export("csv", "已借出圖書清單", [],
                ["條碼", "書名", "財產編號", "狀態", "借閱人", "班級", "應還日期"], rows,
                base="已借出圖書清單")
        raise ApiError(400, "kind 必須是 members、books 或 checked-out")

    def api_manual_backup_import(self, conn, token):
        """匯入三份 CSV 解析後的資料；不刪除歷史紀錄，只更新目前館藏狀態。"""
        data = self.read_json()
        members = data.get("members") or []
        books = data.get("books") or []
        checked_out = data.get("checkedOut") or []
        if not all(isinstance(v, list) for v in (members, books, checked_out)):
            raise ApiError(400, "三份備份資料都必須是陣列")
        imported_members = imported_books = imported_loans = 0
        conn.execute("BEGIN IMMEDIATE")
        try:
            for item in members:
                if not isinstance(item, dict):
                    continue
                username = _clean_text(item.get("username") or item.get("帳號") or "", "帳號", 50)
                name = _clean_text(item.get("name") or item.get("姓名") or "", "姓名", 50)
                role = _clean_text(item.get("role") or item.get("角色") or "student", "角色", 20)
                class_name = _clean_text(item.get("className") or item.get("class") or item.get("班級") or "", "班級", 50)
                if not name:
                    continue
                if role == "student" and class_name:
                    cls = conn.execute("SELECT id FROM classes WHERE name = ? AND active = 1", (class_name,)).fetchone()
                    if not cls:
                        conn.execute("INSERT INTO classes (name, sort_order, active) VALUES (?, 999, 1)", (class_name,))
                        cls = conn.execute("SELECT id FROM classes WHERE name = ?", (class_name,)).fetchone()
                    user_id = ensure_member_user(conn, cls["id"], name, flags=(0, 0, 0, 0, 0),
                                                 barcode=_clean_text(item.get("barcode") or item.get("條碼") or username, "條碼", 128) or None)
                    conn.execute("UPDATE users SET school_year = ?, email = ? WHERE id = ?",
                                 (_clean_text(item.get("schoolYear") or item.get("學年") or "115", "學年", 10),
                                  _clean_text(item.get("email") or item.get("Email") or "", "Email", 254), user_id))
                elif username:
                    row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
                    if row:
                        conn.execute("UPDATE users SET name = ?, email = ?, school_year = ?, active = 1 WHERE id = ?",
                                     (name, _clean_text(item.get("email") or item.get("Email") or "", "Email", 254),
                                      _clean_text(item.get("schoolYear") or item.get("學年") or "115", "學年", 10), row["id"]))
                    else:
                        conn.execute(
                            "INSERT INTO users (username, name, password, role, class_id, email, active, school_year, "
                            "can_loan, can_member, can_book, can_config, can_report) VALUES (?, ?, ?, ?, NULL, ?, 1, ?, 1, 0, 0, 0, 0)",
                            (username, name, hash_password(DEFAULT_PASSWORD), role,
                             _clean_text(item.get("email") or item.get("Email") or "", "Email", 254),
                             _clean_text(item.get("schoolYear") or item.get("學年") or "115", "學年", 10)))
                imported_members += 1

            for item in books:
                if not isinstance(item, dict):
                    continue
                barcode = _clean_text(item.get("barcode") or item.get("條碼") or "", "條碼", 128)
                title = _clean_text(item.get("title") or item.get("書名") or "", "書名", 200)
                if not barcode or not title:
                    continue
                status = _clean_text(item.get("status") or item.get("狀態") or "在館", "狀態", 20)
                if status not in ("在館", "借出", "遺失", "修繕中", "爭議中", "報廢"):
                    raise ApiError(400, "狀態不合法")
                try:
                    price = int(item.get("price") or item.get("單價") or 0)
                except (TypeError, ValueError):
                    raise ApiError(400, "單價必須是數字")
                if price < 0:
                    raise ApiError(400, "單價不可小於 0")
                conn.execute(
                    "INSERT INTO books (barcode, title, asset_id, status, isbn, publisher, source, price, purchase_date, keeper, confirm_note, inventory_date, scrap_date, remarks, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(barcode) DO UPDATE SET title=excluded.title, asset_id=excluded.asset_id, status=excluded.status, isbn=excluded.isbn, publisher=excluded.publisher, source=excluded.source, price=excluded.price, purchase_date=excluded.purchase_date, keeper=excluded.keeper, confirm_note=excluded.confirm_note, inventory_date=excluded.inventory_date, scrap_date=excluded.scrap_date, remarks=excluded.remarks, updated_at=excluded.updated_at",
                    (barcode, title, _clean_text(item.get("assetId") or item.get("財產編號") or "", "財產編號", 64),
                     status,
                     _clean_text(item.get("isbn") or item.get("ISBN") or "", "ISBN", 32),
                     _clean_text(item.get("publisher") or item.get("出版社") or "", "出版社", 100),
                     _clean_text(item.get("source") or item.get("來源") or "", "來源", 20),
                     price,
                     _clean_text(item.get("purchaseDate") or item.get("購入日期") or "", "購入日期", 20),
                     _clean_text(item.get("keeper") or item.get("保管人") or "", "保管人", 50),
                     _clean_text(item.get("confirmNote") or item.get("確認") or "", "確認", 200),
                     _clean_text(item.get("inventoryDate") or item.get("盤點日期") or "", "盤點日期", 20),
                     _clean_text(item.get("scrapDate") or item.get("報廢日期") or "", "報廢日期", 20),
                     _clean_text(item.get("remarks") or item.get("備註") or "", "備註", 500), now_display(), now_display()))
                imported_books += 1

            for item in checked_out:
                if not isinstance(item, dict):
                    continue
                barcode = _clean_text(item.get("barcode") or item.get("條碼") or "", "條碼", 128)
                borrower = _clean_text(item.get("loanedTo") or item.get("借閱人") or "", "借閱人", 50)
                if not barcode or not borrower:
                    continue
                conn.execute("UPDATE books SET status = '借出', loaned_to = ?, loan_class = ?, due_at = ?, updated_at = ? WHERE barcode = ?",
                             (borrower, _clean_text(item.get("loanClass") or item.get("班級") or "", "班級", 50),
                              _clean_text(item.get("dueAt") or item.get("應還日期") or "", "應還日期", 30), now_display(), barcode))
                imported_loans += 1
            conn.execute("COMMIT")
        except Exception:
            safe_rollback(conn)
            raise
        self._audit(conn, token, "匯入三份手動備份", detail="使用者 {}、圖書 {}、已借出 {}".format(imported_members, imported_books, imported_loans))
        return self.send_json({"ok": True, "members": imported_members, "books": imported_books, "checkedOut": imported_loans})

    def api_logs(self, conn, query):
        try:
            page = int(query.get("page", ["1"])[0])
            page_size = int(query.get("pageSize", ["100"])[0])
        except ValueError:
            raise ApiError(400, "分頁參數錯誤")
        page = max(1, page)
        page_size = max(1, min(500, page_size))

        teacher = (query.get("teacher") or [""])[0].strip()
        class_name = (query.get("className") or [""])[0].strip()
        year = (query.get("year") or [""])[0].strip()
        school_year = (query.get("schoolYear") or [""])[0].strip()
        conditions = []
        params = []
        if teacher:
            conditions.append("user_name = ?")
            params.append(teacher)
        if class_name:
            conditions.append("class_name = ?")
            params.append(class_name)
        if year:
            conditions.append("occurred_at LIKE ?")
            params.append(year + "%")
        if school_year:
            try:
                sy = int(school_year)
            except ValueError:
                raise ApiError(400, "學年格式錯誤")
            # 學年以民國年表示（例如 115 學年 = 2026/08/01 起至 2027/08/01 前）
            conditions.append("occurred_at >= ? AND occurred_at < ?")
            params.extend(["{}/08/01".format(sy + 1911), "{}/08/01".format(sy + 1912)])
        date_conds, date_params, _ = self._date_range_conds(query)
        conditions.extend(date_conds)
        params.extend(date_params)
        where_sql = (" WHERE " + " AND ".join(conditions)) if conditions else ""

        total = conn.execute(
            "SELECT COUNT(*) FROM loan_logs" + where_sql, params
        ).fetchone()[0]
        borrow_count, return_count = conn.execute(
            "SELECT "
            "SUM(CASE WHEN action = '借書' THEN 1 ELSE 0 END), "
            "SUM(CASE WHEN action = '還書' THEN 1 ELSE 0 END) "
            "FROM loan_logs" + where_sql,
            params,
        ).fetchone()
        pages = max(1, math.ceil(total / page_size))
        page = min(page, pages)
        offset = (page - 1) * page_size

        rows = conn.execute(
            "SELECT * FROM loan_logs" + where_sql + " ORDER BY id DESC LIMIT ? OFFSET ?",
            params + [page_size, offset],
        ).fetchall()
        return self.send_json({
            "logs": [log_json(r) for r in rows],
            "total": total,
            "totalBorrows": borrow_count or 0,
            "totalReturns": return_count or 0,
            "page": page,
            "pages": pages,
            "pageSize": page_size,
        })

    def api_logs_clear(self, conn, token):
        cursor = conn.execute("DELETE FROM loan_logs")
        self._audit(conn, token, "清除借閱紀錄",
                    detail="已清除 {} 筆借閱紀錄".format(cursor.rowcount))
        return self.send_json({"ok": True, "deleted": cursor.rowcount})

    def api_report_stats(self, conn, query):
        school_year = (query.get("schoolYear") or [""])[0].strip()
        base = " FROM loan_logs WHERE action = '借書'"
        params = []
        if school_year:
            try:
                sy = int(school_year)
            except ValueError:
                raise ApiError(400, "學年格式錯誤")
            base += " AND occurred_at >= ? AND occurred_at < ?"
            params.extend(["{}/08/01".format(sy + 1911), "{}/08/01".format(sy + 1912)])
        total = conn.execute("SELECT COUNT(*)" + base, params).fetchone()[0]
        by_class = conn.execute(
            "SELECT class_name, COUNT(*) AS n" + base + " GROUP BY class_name ORDER BY n DESC",
            params,
        ).fetchall()
        by_member = conn.execute(
            "SELECT class_name, user_name, COUNT(*) AS n" + base
            + " GROUP BY class_name, user_name ORDER BY n DESC",
            params,
        ).fetchall()
        return self.send_json({
            "schoolYear": school_year or None,
            "totalBorrows": total,
            "byClass": [
                {"className": r["class_name"] or "", "count": r["n"]} for r in by_class
            ],
            "byMember": [
                {"className": r["class_name"] or "", "userName": r["user_name"] or "", "count": r["n"]}
                for r in by_member
            ],
        })

    def _school_year_bounds(self, value):
        try:
            sy = int(value)
        except (TypeError, ValueError):
            raise ApiError(400, "學年格式錯誤")
        return "{}/08/01".format(sy + 1911), "{}/08/01".format(sy + 1912)

    def _date_range_conds(self, query, prefix=""):
        """解析 dateFrom／dateTo（YYYY-MM-DD 或 YYYY/MM/DD）為 occurred_at 條件。"""
        raw_from = (query.get("dateFrom") or [""])[0].strip().replace("-", "/")
        raw_to = (query.get("dateTo") or [""])[0].strip().replace("-", "/")
        conds, params, meta = [], [], []

        def parse_date(s, label):
            m = re.fullmatch(r"(\d{4})/(\d{2})/(\d{2})", s)
            if not m:
                raise ApiError(400, "{}格式錯誤（請用 西元/月/日）".format(label))
            y, mo, d = (int(g) for g in m.groups())
            try:
                datetime(y, mo, d)
            except ValueError:
                raise ApiError(400, "{}不存在（如 2026/02/31）".format(label))
            return "{:04d}/{:02d}/{:02d}".format(y, mo, d)

        start = parse_date(raw_from, "起始日期") if raw_from else None
        end = parse_date(raw_to, "結束日期") if raw_to else None
        if start and end and start > end:
            raise ApiError(400, "起始日期不可晚於結束日期")
        if start:
            conds.append("{}occurred_at >= ?".format(prefix))
            params.append(start + " 00:00:00")
        if end:
            # 結束日含當天：occurred_at < 次日 00:00
            next_day = (
                datetime(int(end[:4]), int(end[5:7]), int(end[8:10])) +
                timedelta(days=1)
            ).strftime("%Y/%m/%d %H:%M:%S")
            conds.append("{}occurred_at < ?".format(prefix))
            params.append(next_day)
        if start or end:
            meta.append("期間：{} ～ {}".format(start or "最初", end or "今日"))
        return conds, params, meta

    def api_report_logs_pdf(self, conn, query):
        teacher = (query.get("teacher") or [""])[0].strip()
        class_name = (query.get("className") or [""])[0].strip()
        year = (query.get("year") or [""])[0].strip()
        school_year = (query.get("schoolYear") or [""])[0].strip()
        conditions = []
        params = []
        meta = []
        if teacher:
            conditions.append("l.user_name = ?")
            params.append(teacher)
            meta.append("姓名：{}".format(teacher))
        if class_name:
            conditions.append("l.class_name = ?")
            params.append(class_name)
            meta.append("班級：{}".format(class_name))
        if year:
            conditions.append("l.occurred_at LIKE ?")
            params.append(year + "%")
            meta.append("年度：{}".format(year))
        if school_year:
            start, end = self._school_year_bounds(school_year)
            conditions.append("l.occurred_at >= ? AND l.occurred_at < ?")
            params.extend([start, end])
            meta.append("學年：{}".format(school_year))
        date_conds, date_params, date_meta = self._date_range_conds(query, prefix="l.")
        conditions.extend(date_conds)
        params.extend(date_params)
        meta.extend(date_meta)
        where = (" WHERE " + " AND ".join(conditions)) if conditions else ""
        rows = conn.execute(
            "SELECT l.occurred_at, l.user_name, l.title, l.asset_id, l.action "
            "FROM loan_logs l" + where + " ORDER BY l.occurred_at DESC, l.id DESC",
            params,
        ).fetchall()
        table = [[
            r["occurred_at"], r["user_name"],
            r["title"], r["asset_id"], r["action"],
        ] for r in rows]
        meta.insert(0, "列印時間：{}".format(datetime.now().strftime("%Y/%m/%d %H:%M")))
        meta.append("共 {} 筆".format(len(rows)))
        meta.append(
            "借書 {} 次／還書 {} 次".format(
                sum(1 for r in rows if r["action"] == "借書"),
                sum(1 for r in rows if r["action"] == "還書"),
            )
        )
        self._send_table_export(
            self._export_format(query), "借閱歷史紀錄", meta,
            ["時間", "姓名", "書名", "財產編號", "動作"], table,
            widths=[0.2, 0.12, 0.34, 0.18, 0.1], landscape=True,
            base="借閱歷史紀錄",
        )

    def _inventory_rows(self, conn, query, kind):
        date_from = (query.get("dateFrom") or [""])[0].strip()
        date_to = (query.get("dateTo") or [""])[0].strip()
        source = (query.get("source") or [""])[0].strip()
        range_col = "scrap_date" if kind == "scrap" else "purchase_date"
        conds, params = [], []
        if kind == "scrap":
            conds.append("status = '報廢'")
        else:
            conds.append("status != '報廢'")
        if source:
            conds.append("source = ?")
            params.append(source)
        if date_from or date_to:
            def roc(s, label):
                text = s.replace("-", "/")
                m = re.fullmatch(r"(\d{2,4})/(\d{1,2})/(\d{1,2})", text)
                if not m:
                    raise ApiError(400, "{}格式錯誤（民國年，如 115/05/16）".format(label))
                y, mo, d = (int(g) for g in m.groups())
                if y <= 300:
                    y += 1911
                try:
                    datetime(y, mo, d)
                except ValueError:
                    raise ApiError(400, "{}不存在".format(label))
                return "{:03d}/{:02d}/{:02d}".format(y - 1911, mo, d)
            if date_from:
                conds.append("{} >= ?".format(range_col))
                params.append(roc(date_from, "起始日期"))
            if date_to:
                conds.append("{} <= ?".format(range_col))
                params.append(roc(date_to, "結束日期"))
        where = " WHERE " + " AND ".join(conds)
        return conn.execute(
            "SELECT asset_id, title, publisher, category, source, price, quantity, total_amount, useful_life, "
            "purchase_date, keeper, confirm_note, inventory_date, scrap_date, remarks, call_no, loaned_to, status "
            "FROM books" + where + " ORDER BY asset_id, barcode",
            params,
        ).fetchall()

    def api_report_inventory_pdf(self, conn, query):
        kind = (query.get("kind") or ["all"])[0].strip()
        if kind not in ("all", "scrap"):
            raise ApiError(400, "清冊類型錯誤")
        title = "報廢清冊" if kind == "scrap" else "財產清冊"
        rows = self._inventory_rows(conn, query, kind)
        category_names = {
            r["code"]: r["name"]
            for r in conn.execute("SELECT code, name FROM categories")
        }
        table = []
        total_sum = 0
        source_totals = {}
        category_totals = {}
        for r in rows:
            price = r["price"] or 0
            qty = r["quantity"] or 1
            total_amount = (r["total_amount"] if r["total_amount"] is not None else price * qty) or 0
            total_sum += total_amount
            useful_life = r["useful_life"] if r["useful_life"] is not None else 1
            base = [
                r["asset_id"], r["title"], r["publisher"] or "", "{:,}".format(total_amount), str(useful_life),
                r["purchase_date"] or "", r["keeper"] or "",
                r["confirm_note"] or "", r["inventory_date"] or "",
            ]
            if kind == "scrap":
                base.append(r["scrap_date"] or "")
            # 不同類別的金額小計：來源分類與書籍分類各一份
            # 書籍分類存的是代碼（如 A），小計標籤顯示「代碼 名稱」
            cat_code = (r["category"] or "").strip()
            cat_label = ("{} {}".format(cat_code, category_names[cat_code])
                         if cat_code in category_names else (cat_code or "未分類"))
            for totals, label in (
                (source_totals, (r["source"] or "").strip() or "未分類"),
                (category_totals, cat_label),
            ):
                entry = totals.setdefault(label, [0, 0])
                entry[0] += 1
                entry[1] += total_amount
            table.append(base)
        # 最後一列標記總金額
        total_row = ["合計", "", "", "{:,}".format(total_sum), "", "", "", "", ""]
        if kind == "scrap":
            total_row.append("")
        table.append(total_row)

        source = (query.get("source") or [""])[0].strip()
        meta = [
            "列印時間：{}".format(datetime.now().strftime("%Y/%m/%d %H:%M")),
            "來源分類：{}".format(source or "全部"),
            "共 {} 筆".format(len(rows)),
            "總金額：{:,} 元".format(total_sum),
        ]
        if kind == "scrap":
            columns = ["財產編號", "書名", "出版社", "金額", "使用年限",
                       "書籍購入日期", "保管人", "確認", "盤點日期", "報廢日期"]
            widths = [0.13, 0.2, 0.1, 0.08, 0.07, 0.11, 0.08, 0.07, 0.08, 0.08]
        else:
            columns = ["財產編號", "書名", "出版社", "金額", "使用年限",
                       "書籍購入日期", "保管人", "確認", "盤點日期"]
            widths = [0.14, 0.22, 0.11, 0.09, 0.08, 0.12, 0.09, 0.08, 0.09]
        def _subtotal_table(title, label_col, totals):
            sub_rows = [[k, str(v[0]), "{:,}".format(v[1])] for k, v in sorted(totals.items())]
            sub_rows.append(["合計", str(len(rows)), "{:,}".format(total_sum)])
            return {"title": title, "columns": [label_col, "筆數", "金額小計"],
                    "rows": sub_rows, "widths": [0.5, 0.2, 0.3]}
        extra_tables = [
            _subtotal_table("來源分類金額小計", "來源分類", source_totals),
            _subtotal_table("書籍分類金額小計", "書籍分類", category_totals),
        ]
        self._send_table_export(
            self._export_format(query), title, meta,
            columns, table,
            widths=widths, landscape=True, base=title,
            extra_tables=extra_tables,
        )

    def api_report_checked_out_pdf(self, conn, query):
        rows = conn.execute(
            "SELECT asset_id, title, call_no, loan_class, loaned_to, due_at "
            "FROM books WHERE status = '借出' ORDER BY due_at, asset_id"
        ).fetchall()
        table = [[
            r["asset_id"], r["title"], r["call_no"], r["loan_class"] or "",
            r["loaned_to"] or "", r["due_at"] or "",
        ] for r in rows]
        meta = [
            "列印時間：{}".format(datetime.now().strftime("%Y/%m/%d %H:%M")),
            "共 {} 筆".format(len(rows)),
        ]
        self._send_table_export(
            self._export_format(query), "圖書已借未還清單", meta,
            ["財產編號", "書名", "存放櫃位", "班級", "借閱人", "應還日期"], table,
            widths=[0.14, 0.3, 0.16, 0.12, 0.12, 0.16],
            base="已借未還清單",
        )

    def api_report_full_catalog_pdf(self, conn, query):
        """全圖名冊：所有書籍（不含管理者相關，即所有館藏書籍），依來源分類。"""
        category = (query.get("category") or [""])[0].strip()
        source = (query.get("source") or [""])[0].strip()
        conditions = []
        params = []
        if category:
            conditions.append("category = ?")
            params.append(category)
        if source:
            conditions.append("source = ?")
            params.append(source)
        where_sql = (" WHERE " + " AND ".join(conditions)) if conditions else ""
        rows = conn.execute(
            "SELECT asset_id, title, call_no, category, status, loaned_to, loan_class, due_at, source "
            "FROM books" + where_sql + " ORDER BY source, asset_id",
            params,
        ).fetchall()
        table = []
        grouped = {}
        for r in rows:
            t = [
                r["asset_id"] or "", r["title"], r["category"] or "",
                r["source"] or "未設定", r["loan_class"] or "",
                r["loaned_to"] or "", r["due_at"] or "",
            ]
            table.append(t)
            grouped.setdefault(r["source"] or "未設定", []).append(t)
        groups = [(src, sub) for src, sub in grouped.items()]
        meta = [
            "列印時間：{}".format(datetime.now().strftime("%Y/%m/%d %H:%M")),
            "共 {} 筆".format(len(rows)),
        ]
        if category:
            meta.insert(1, "主題分類：{}".format(category))
        if source:
            meta.insert(1, "來源：{}".format(source))
        self._send_table_export(
            self._export_format(query), "全圖名冊", meta,
            ["財產編號", "書名", "主題分類", "來源", "班級", "借閱人", "應還日期"], table,
            widths=[0.14, 0.26, 0.12, 0.1, 0.1, 0.14, 0.14],
            landscape=True, base="全圖名冊", groups=groups,
        )

    def api_report_callno_catalog_pdf(self, conn, query):
        """存放櫃位清冊：以存放櫃位排序的書籍清冊；未填櫃位時列出全部書籍。"""
        call_no_filter = (query.get("callNo") or query.get("call_no") or [""])[0].strip()
        conditions = []
        params = []
        if call_no_filter:
            conditions.append("call_no LIKE ?")
            params.append("%" + call_no_filter + "%")
        where_sql = (" WHERE " + " AND ".join(conditions)) if conditions else ""
        rows = conn.execute(
            "SELECT asset_id, title, call_no, category, status, loaned_to, loan_class, due_at "
            "FROM books" + where_sql +
            " ORDER BY CASE WHEN call_no = '' THEN 1 ELSE 0 END, call_no, asset_id",
            params,
        ).fetchall()
        table = []
        for r in rows:
            display = display_status(r)
            table.append([
                r["call_no"], r["asset_id"] or "", r["title"],
                r["category"] or "", display,
                r["loan_class"] or "", r["loaned_to"] or "", r["due_at"] or "",
            ])
        meta = [
            "列印時間：{}".format(datetime.now().strftime("%Y/%m/%d %H:%M")),
            "共 {} 筆".format(len(rows)),
        ]
        if call_no_filter:
            meta.insert(1, "存放櫃位：{}".format(call_no_filter))
        self._send_table_export(
            self._export_format(query), "存放櫃位清冊", meta,
            ["存放櫃位", "財產編號", "書名", "主題分類", "狀態", "班級", "借閱人", "應還日期"], table,
            widths=[0.12, 0.13, 0.22, 0.1, 0.08, 0.1, 0.12, 0.13],
            landscape=True, base="存放櫃位清冊",
        )

    def api_report_command_codes_pdf(self, conn):
        """功能指令條碼名冊（5.2）：列印啟動借書／還書模式、清除重來三張 QR Code，貼於螢幕邊框。"""
        from PIL import Image, ImageDraw, ImageFont
        import io

        commands = [
            ("啟動借書模式", "啟動借書模式"),
            ("啟動還書模式", "啟動還書模式"),
            ("清除重來", "清除重來"),
        ]

        qr_images = []
        for label, text in commands:
            matrix, _v, _size, _ec, _mask = qr_encode(text, "M")
            png_bytes = qr_png(matrix, module_size=6, border=2)
            qr_images.append(png_bytes)

        # 合併成一張 A4 比例圖片（垂直排列，每個 QR Code 下方加文字標籤）
        qr_pils = [Image.open(io.BytesIO(b)).convert("RGB") for b in qr_images]
        qr_w, qr_h = qr_pils[0].size
        label_h = 60
        gap = 40
        margin = 60
        total_w = qr_w + margin * 2
        total_h = (qr_h + label_h + gap) * len(qr_pils) + margin * 2

        canvas = Image.new("RGB", (total_w, total_h), "white")
        draw = ImageDraw.Draw(canvas)
        font = self._pil_cjk_font(32)

        y = margin
        for i, (pil_img, (label, _text)) in enumerate(zip(qr_pils, commands)):
            canvas.paste(pil_img, (margin, y))
            draw.text((margin, y + qr_h + 8), label, font=font, fill="black")
            y += qr_h + label_h + gap

        buf = io.BytesIO()
        canvas.save(buf, format="PDF")
        body = buf.getvalue()
        self.send_response(200)
        self.send_header("Content-Type", "application/pdf")
        self.send_header("Content-Length", str(len(body)))
        self.send_header(
            "Content-Disposition",
            'attachment; filename="command-codes.pdf"',
        )
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def api_report_publisher_stats_pdf(self, conn, query):
        """出版社統計：按出版社統計館藏複本數與借閱次數（6.x）。"""
        publisher = (query.get("publisher") or [""])[0].strip()
        book_where = "publisher != '' AND status != '報廢'"
        book_params = []
        if publisher:
            book_where += " AND publisher = ?"
            book_params.append(publisher)
        # 館藏複本數（不含報廢）
        book_rows = conn.execute(
            "SELECT publisher, COUNT(*) AS n "
            "FROM books WHERE " + book_where +
            " GROUP BY publisher ORDER BY n DESC, publisher",
            book_params,
        ).fetchall()
        book_map = {r["publisher"]: r["n"] for r in book_rows}

        # 借閱次數（所有歷史紀錄）
        loan_where = "l.action = '借書' AND b.publisher != ''"
        loan_params = []
        if publisher:
            loan_where += " AND b.publisher = ?"
            loan_params.append(publisher)
        loan_rows = conn.execute(
            "SELECT b.publisher, COUNT(*) AS n "
            "FROM loan_logs l JOIN books b ON b.barcode = l.barcode "
            "WHERE " + loan_where +
            " GROUP BY b.publisher ORDER BY n DESC, b.publisher",
            loan_params,
        ).fetchall()
        loan_map = {r["publisher"]: r["n"] for r in loan_rows}

        publishers = sorted(set(book_map.keys()) | set(loan_map.keys()),
                            key=lambda p: -(book_map.get(p, 0) + loan_map.get(p, 0)))
        table = []
        total_books = 0
        total_loans = 0
        for p in publishers:
            bc = book_map.get(p, 0)
            lc = loan_map.get(p, 0)
            total_books += bc
            total_loans += lc
            table.append([p, str(bc), str(lc)])
        meta = [
            "列印時間：{}".format(datetime.now().strftime("%Y/%m/%d %H:%M")),
            "出版社：{}".format(publisher or "全部"),
            "館藏複本總數：{} 本".format(total_books),
            "借閱總次數：{} 次".format(total_loans),
        ]
        self._send_table_export(
            self._export_format(query), "出版社統計", meta,
            ["出版社", "館藏複本數", "借閱次數"], table,
            widths=[0.4, 0.3, 0.3],
            base="出版社統計",
            center_columns=["館藏複本數", "借閱次數"],
        )

    def api_report_issues_pdf(self, conn, query):
        rows = conn.execute(
            "SELECT asset_id, title, call_no, status, loan_class, loaned_to, remarks, updated_at "
            "FROM books WHERE status IN ('遺失', '修繕中', '爭議中') "
            "ORDER BY status, updated_at DESC, asset_id"
        ).fetchall()
        table = [[
            r["asset_id"], r["title"], r["call_no"], r["status"],
            r["loan_class"] or "", r["loaned_to"] or "", r["remarks"] or "",
            r["updated_at"] or "",
        ] for r in rows]
        meta = [
            "列印時間：{}".format(datetime.now().strftime("%Y/%m/%d %H:%M")),
            "共 {} 筆".format(len(rows)),
        ]
        self._send_table_export(
            self._export_format(query), "爭議／遺失／修繕狀態清冊", meta,
            ["財產編號", "書名", "存放櫃位", "狀態", "班級", "借閱人", "備註", "更新時間"],
            table, widths=[0.12, 0.24, 0.13, 0.08, 0.1, 0.1, 0.13, 0.1], landscape=True,
            base="爭議遺失修繕清冊",
        )

    def _member_history_rows(self, conn, query):
        class_name = (query.get("className") or [""])[0].strip()
        user_name = (query.get("userName") or [""])[0].strip()
        school_year = (query.get("schoolYear") or [""])[0].strip()
        if not user_name:
            raise ApiError(400, "請指定姓名")
        conditions = ["l.user_name = ?"]
        params = [user_name]
        if class_name:
            conditions.append("l.class_name = ?")
            params.append(class_name)
        if school_year:
            start, end = self._school_year_bounds(school_year)
            conditions.append("l.occurred_at >= ? AND l.occurred_at < ?")
            params.extend([start, end])
        dr_conds, dr_params, dr_meta = self._date_range_conds(query)
        conditions.extend(dr_conds)
        params.extend(dr_params)
        rows = conn.execute(
            "SELECT l.occurred_at, l.class_name, l.title, l.asset_id, l.action "
            "FROM loan_logs l WHERE " + " AND ".join(conditions) +
            " ORDER BY l.occurred_at ASC, l.id ASC",
            params,
        ).fetchall()
        return class_name, user_name, school_year, rows, dr_meta

    def api_report_member_history(self, conn, query):
        class_name, user_name, school_year, rows, dr_meta = self._member_history_rows(conn, query)
        logs = [{
            "date": r["occurred_at"], "className": r["class_name"], "title": r["title"],
            "assetId": r["asset_id"], "action": r["action"],
        } for r in rows]
        meta_extra = dr_meta or []
        return self.send_json({
            "className": class_name, "userName": user_name,
            "schoolYear": school_year or None,
            "logs": logs,
            "totalBorrows": sum(1 for r in rows if r["action"] == "借書"),
            "totalReturns": sum(1 for r in rows if r["action"] == "還書"),
        })

    def api_report_member_history_pdf(self, conn, query):
        class_name, user_name, school_year, rows, dr_meta = self._member_history_rows(conn, query)
        table = [[r["occurred_at"], r["title"], r["asset_id"], r["action"]] for r in rows]
        meta = [
            "列印時間：{}".format(datetime.now().strftime("%Y/%m/%d %H:%M")),
            "班級：{}　姓名：{}　學年：{}".format(
                class_name or "（未指定）", user_name, school_year or "全部"
            ),
        ]
        if dr_meta:
            meta.extend(dr_meta)
        meta.append(
            "借書 {} 次／還書 {} 次".format(
                sum(1 for r in rows if r["action"] == "借書"),
                sum(1 for r in rows if r["action"] == "還書"),
            ),
        )
        self._send_table_export(
            self._export_format(query), "個人閱讀歷程統計", meta,
            ["時間", "書名", "財產編號", "動作"], table,
            widths=[0.28, 0.42, 0.18, 0.12],
            base="個人閱讀歷程-" + user_name,
        )

    def api_report_stats_pdf(self, conn, query):
        school_year = (query.get("schoolYear") or [""])[0].strip()
        base = " FROM loan_logs WHERE action = '借書'"
        params = []
        if school_year:
            start, end = self._school_year_bounds(school_year)
            base += " AND occurred_at >= ? AND occurred_at < ?"
            params.extend([start, end])
        total = conn.execute("SELECT COUNT(*)" + base, params).fetchone()[0]
        rows = conn.execute(
            "SELECT class_name, user_name, COUNT(*) AS n" + base
            + " GROUP BY class_name, user_name ORDER BY n DESC, class_name, user_name",
            params,
        ).fetchall()
        table = [[r["class_name"] or "", r["user_name"] or "", str(r["n"])] for r in rows]
        meta = [
            "列印時間：{}".format(datetime.now().strftime("%Y/%m/%d %H:%M")),
            "學年：{}".format(school_year or "全部"),
            "全園借書總次數：{} 次".format(total),
        ]
        self._send_table_export(
            self._export_format(query), "全園閱讀歷程統計", meta,
            ["班級", "姓名", "借書次數"], table,
            widths=[0.4, 0.4, 0.2],
            base="全園閱讀歷程統計",
        )

    def api_export_books(self, conn, query):
        """館藏清單匯出（pdf／xlsx／csv）：支援 keyword／status／source 篩選。"""
        keyword = ""
        for key in ("keyword", "q", "title", "assetId", "barcode"):
            vals = query.get(key) or []
            if vals and vals[0].strip():
                keyword = vals[0].strip()
                break
        status = (query.get("status") or [""])[0].strip()
        source = (query.get("source") or [""])[0].strip()
        publisher = (query.get("publisher") or [""])[0].strip()
        isbn = (query.get("isbn") or [""])[0].strip()
        conditions, params, meta = [], [], []
        if keyword:
            conditions.append(
                "(title LIKE ? OR asset_id LIKE ? OR barcode LIKE ? OR isbn LIKE ? OR remarks LIKE ?)"
            )
            like = "%" + keyword + "%"
            params.extend([like] * 5)
            meta.append("關鍵字：{}".format(keyword))
        if isbn:
            norm = "".join(ch for ch in isbn if ch.isdigit())
            if norm:
                conditions.append("REPLACE(isbn, '-', '') LIKE ?")
                params.append("%" + norm + "%")
                meta.append("ISBN：{}".format(isbn))
        if status:
            conditions.append("status = ?")
            params.append(status)
            meta.append("狀態：{}".format(status))
        if source:
            conditions.append("source = ?")
            params.append(source)
            meta.append("來源：{}".format(source))
        if publisher:
            conditions.append("publisher = ?")
            params.append(publisher)
            meta.append("出版社：{}".format(publisher))
        where_sql = (" WHERE " + " AND ".join(conditions)) if conditions else ""
        rows = conn.execute(
            "SELECT asset_id, title, category, isbn, publisher, source, "
            "status, purchase_date, keeper, remarks "
            "FROM books" + where_sql + " ORDER BY source, barcode",
            params,
        ).fetchall()
        table = [[
            r["asset_id"], r["title"], r["category"] or "",
            r["isbn"] or "", r["publisher"] or "", r["source"] or "", r["status"],
            r["purchase_date"] or "", r["keeper"] or "", r["remarks"] or "",
        ] for r in rows]
        # 依來源分組：PDF 依來源分段、xlsx 每來源一個工作表、CSV 以來源標題分隔
        grouped = {}
        for r, t in zip(rows, table):
            grouped.setdefault(r["source"] or "未設定", []).append(t)
        groups = [(src, sub) for src, sub in grouped.items()]
        meta.insert(0, "列印時間：{}".format(datetime.now().strftime("%Y/%m/%d %H:%M")))
        meta.append("共 {} 筆".format(len(rows)))
        self._send_table_export(
            self._export_format(query), "館藏清單", meta,
            ["財產編號", "書名", "主題分類", "ISBN", "出版社", "來源",
             "狀態", "購入日期", "保管人", "備註"],
            table,
            widths=[0.10, 0.24, 0.10, 0.12, 0.12, 0.08, 0.07, 0.09, 0.09, 0.10],
            landscape=True, base="館藏清單", groups=groups,
        )

    def api_export_members(self, conn, query):
        """成員清單匯出（pdf／xlsx／csv）：支援 class、schoolYear 篩選。"""
        class_name = (query.get("class") or [""])[0].strip()
        school_year = (query.get("schoolYear") or query.get("school_year") or [""])[0].strip()
        conditions, params, meta = ["u.active = 1"], [], []
        if class_name:
            conditions.append("c.name = ?")
            params.append(class_name)
            meta.append("班級：{}".format(class_name))
        if school_year:
            conditions.append("u.school_year = ?")
            params.append(school_year)
            meta.append("學年：{}".format(school_year))
        rows = conn.execute(
            "SELECT u.username, u.name, u.role, u.school_year, u.email, "
            "c.name AS class_name, u.can_loan, u.can_member, u.can_book, u.can_config, u.can_report "
            "FROM users u LEFT JOIN classes c ON c.id = u.class_id "
            "WHERE " + " AND ".join(conditions) + " "
            "ORDER BY CASE WHEN u.class_id IS NULL THEN 1 ELSE 0 END, c.sort_order, c.id, u.id",
            params,
        ).fetchall()
        role_text = {"admin": "管理員", "root": "Root", "teacher": "老師", "student": "學生"}
        flag = lambda v: "✓" if v else ""
        table = [[
            r["username"], r["name"],
            role_text.get((r["role"] or "").strip(), r["role"] or ""),
            r["school_year"] or "", r["class_name"] or "", r["email"] or "",
            flag(r["can_loan"]), flag(r["can_member"]), flag(r["can_book"]),
            flag(r["can_config"]), flag(r["can_report"]),
        ] for r in rows]
        meta.insert(0, "列印時間：{}".format(datetime.now().strftime("%Y/%m/%d %H:%M")))
        meta.append("共 {} 位".format(len(rows)))
        self._send_table_export(
            self._export_format(query), "成員清單", meta,
            ["帳號", "姓名", "角色", "學年", "班級", "Email",
             "可借書", "可管成員", "可圖書管理", "可系統設定", "可報表"],
            table,
            widths=[0.09, 0.11, 0.09, 0.07, 0.10, 0.20, 0.07, 0.09, 0.10, 0.10, 0.08],
            landscape=True, base="成員清單",
        )

    def api_export_reservations(self, conn, query):
        """預約清單匯出（pdf／xlsx／csv）：支援 status 篩選。"""
        status = (query.get("status") or [""])[0].strip()
        reserver = (query.get("user") or query.get("userName") or query.get("reserver") or [""])[0].strip()
        conditions, params, meta = [], [], []
        if status:
            conditions.append("status = ?")
            params.append(status)
            meta.append("預約狀態：{}".format(status))
        if reserver:
            conditions.append("user_name LIKE ?")
            params.append("%" + reserver + "%")
            meta.append("預約人：{}".format(reserver))
        where_sql = (" WHERE " + " AND ".join(conditions)) if conditions else ""
        rows = conn.execute(
            "SELECT id, created_at, barcode, title, asset_id, class_name, user_name, status "
            "FROM reservations" + where_sql + " ORDER BY id DESC",
            params,
        ).fetchall()
        status_text = {
            "pending": "排隊中", "ready": "可借預約", "fulfilled": "已借出",
            "cancelled": "已取消", "expired": "已過期",
        }
        table = [[
            r["id"], r["created_at"], r["barcode"], r["title"], r["asset_id"],
            r["class_name"], r["user_name"], status_text.get(r["status"], r["status"]),
        ] for r in rows]
        meta.insert(0, "列印時間：{}".format(datetime.now().strftime("%Y/%m/%d %H:%M")))
        meta.append("共 {} 筆".format(len(rows)))
        self._send_table_export(
            self._export_format(query), "預約清單", meta,
            ["編號", "預約時間", "條碼", "書名", "財產編號", "班級", "預約人", "狀態"],
            table,
            widths=[0.06, 0.16, 0.09, 0.28, 0.1, 0.1, 0.11, 0.1],
            landscape=True, base="預約清單",
        )

    def api_report_overdue_pdf(self, conn, query):
        cls = (query.get("className") or [""])[0].strip()
        mtype = (query.get("memberType") or [""])[0].strip()
        if mtype and mtype not in ("student", "teacher"):
            raise ApiError(400, "memberType 無效")
        rows = conn.execute(
            "SELECT asset_id, title, loan_class, loaned_to, due_at "
            "FROM books WHERE status = '借出' AND due_at IS NOT NULL AND due_at < ? "
            "ORDER BY due_at ASC",
            (now_display(),),
        ).fetchall()
        now = datetime.now()
        filtered = []
        for r in rows:
            loan_class = r["loan_class"] or ""
            if cls and loan_class != cls:
                continue
            if mtype and self._member_role(conn, loan_class, r["loaned_to"]) != mtype:
                continue
            filtered.append(r)
        rows = filtered
        table = []
        for r in rows:
            days = ""
            if r["due_at"]:
                try:
                    due = datetime.strptime(r["due_at"], "%Y/%m/%d %H:%M:%S")
                    days = str(max(0, int((now - due).total_seconds() // 86400)))
                except ValueError:
                    days = ""
            table.append([
                r["asset_id"], r["title"], r["loan_class"] or "",
                r["loaned_to"] or "", r["due_at"] or "", days,
            ])
        meta = [
            "列印時間：{}".format(now.strftime("%Y/%m/%d %H:%M")),
            "共 {} 筆{}".format(len(rows), ("（班級：{}）".format(cls) if cls else "")),
        ]
        self._send_table_export(
            self._export_format(query), "逾期未還清單", meta,
            ["財產編號", "書名", "班級", "借閱人", "應還日期", "逾期天數"], table,
            widths=[0.15, 0.3, 0.12, 0.13, 0.2, 0.1],
            base="逾期清單",
        )

    def api_report_overdue_returned_pdf(self, conn, query):
        """逾期已還紀錄清冊（設定期間）：依班級／師生篩選，以借閱人為標題列出。"""
        cls = (query.get("className") or [""])[0].strip()
        mtype = (query.get("memberType") or [""])[0].strip()
        if mtype and mtype not in ("student", "teacher"):
            raise ApiError(400, "memberType 無效")
        conds, params = ["action = '還書'", "was_overdue = 1"], []
        if cls:
            conds.append("class_name = ?")
            params.append(cls)
        date_conds, date_params, _ = self._date_range_conds(query)
        conds.extend(date_conds)
        params.extend(date_params)
        rows = conn.execute(
            "SELECT * FROM loan_logs WHERE " + " AND ".join(conds) + " "
            "ORDER BY user_name, occurred_at DESC",
            params,
        ).fetchall()
        # 依班級／師生過濾（以成員表為準）
        filtered = []
        for r in rows:
            role = self._member_role(conn, r["class_name"], r["user_name"])
            if mtype and role != mtype:
                continue
            filtered.append((r, role))
        now = datetime.now()
        # 聚合：以 (班級, 姓名, 角色) 分組，組內各列出逾期已還紀錄
        groups = {}
        for r, role in filtered:
            groups.setdefault((r["class_name"], r["user_name"], role), []).append(r)
        table = []
        current = None
        for (cls_name, user_name, role), items in sorted(groups.items()):
            role_label = "老師" if role == "teacher" else "學生"
            table.append(["■ {}｜{}（{}）".format(cls_name or "教職員", user_name, role_label), "", "", "", ""])
            for r in items:
                days = ""
                if r["due_at"]:
                    try:
                        due = datetime.strptime(r["due_at"], "%Y/%m/%d %H:%M:%S")
                        occurred = datetime.strptime(r["occurred_at"], "%Y/%m/%d %H:%M:%S")
                        days = str(max(0, (occurred - due).days))
                    except ValueError:
                        days = ""
                table.append([
                    "　　{}".format(r["occurred_at"][:10]),
                    "　　{}".format(r["title"]),
                    r["asset_id"] or "",
                    r["due_at"] or "",
                    days,
                ])
        meta = [
            "列印時間：{}".format(now.strftime("%Y/%m/%d %H:%M")),
            "共 {} 位成員、{} 筆逾期紀錄{}".format(
                len(groups), len(filtered),
                ("（班級：{}）".format(cls) if cls else ""),
            ),
        ]
        self._send_table_export(
            self._export_format(query), "逾期已還紀錄清冊", meta,
            ["還書日期", "書名", "財產編號", "應還日期", "逾期天數"], table,
            widths=[0.16, 0.4, 0.16, 0.18, 0.1],
            landscape=True, base="逾期已還清冊",
        )

    # ------------------------------------------------------------------
    # 大批：QR Code 條碼名冊（從 docs/*.xlsx 讀取，不進版控）
    # ------------------------------------------------------------------
    def _pil_cjk_font(self, size, index=0):
        from PIL import ImageFont
        candidates = [
            "/System/Library/Fonts/PingFang.ttc",
            "/System/Library/Fonts/STHeiti Light.ttc",
            "/System/Library/Fonts/STHeiti Medium.ttc",
            "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
            "/Library/Fonts/Arial Unicode.ttf",
            "/System/Library/Fonts/Supplemental/Songti.ttc",
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
            os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts", "msjh.ttc"),
            os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts", "msjhbd.ttc"),
            os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts", "mingliu.ttc"),
            os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts", "kaiu.ttf"),
            os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts", "simsun.ttc"),
        ]
        for p in candidates:
            if not os.path.exists(p):
                continue
            try:
                return ImageFont.truetype(p, size, index=index)
            except Exception:
                try:
                    return ImageFont.truetype(p, size)
                except Exception:
                    pass
        return ImageFont.load_default()

    def _qr_png_bytes(self, text, module_size=5, border=2):
        matrix, _v, _size, _ec, _mask = qr_encode(text, "M")
        return qr_png(matrix, module_size=module_size, border=border)

    def _make_qr_label_pdf(self, items, title, filename, per_page=12,
                           label_w_mm=45, label_h_mm=55, gap_mm=6,
                           margin_mm=15, font_name="PingFang.ttc"):
        """將 (條碼文字, 顯示名稱) 列表合併成 A4 QR 名冊 PDF。
        items: [(barcode_text, display_name), ...]
        """
        from PIL import Image, ImageDraw, ImageFont
        import io, math

        # A4 點陣（72 dpi → 1pt = 1/72 英寸，1mm ≈ 2.83465 pt）
        MM_TO_PT = 2.83465
        page_w_pt = 210 * MM_TO_PT
        page_h_pt = 297 * MM_TO_PT
        margin_pt = margin_mm * MM_TO_PT
        label_w_pt = label_w_mm * MM_TO_PT
        label_h_pt = label_h_mm * MM_TO_PT
        gap_pt = gap_mm * MM_TO_PT

        usable_w = page_w_pt - 2 * margin_pt
        usable_h = page_h_pt - 2 * margin_pt
        cols = max(1, int(usable_w // (label_w_pt + gap_pt)))
        rows = max(1, int(usable_h // (label_h_pt + gap_pt)))
        per_page = cols * rows

        pages = []
        total = len(items)
        for page_start in range(0, total, per_page):
            page_items = items[page_start:page_start + per_page]
            img = Image.new("RGB", (int(page_w_pt), int(page_h_pt)), "white")
            draw = ImageDraw.Draw(img)
            font = self._pil_cjk_font(int(3.8 * MM_TO_PT))
            font_small = self._pil_cjk_font(int(3.0 * MM_TO_PT))

            idx = 0
            for r in range(rows):
                for c in range(cols):
                    if idx >= len(page_items):
                        break
                    barcode, name = page_items[idx]
                    x = margin_pt + c * (label_w_pt + gap_pt)
                    y = margin_pt + r * (label_h_pt + gap_pt)

                    # 生成 QR Code PNG
                    qr_png_bytes = self._qr_png_bytes(barcode, module_size=1, border=4)
                    qr_img = Image.open(io.BytesIO(qr_png_bytes)).convert("RGB")
                    qr_w, qr_h = qr_img.size
                    # QR 碼居中，留出文字空間
                    qr_max_w = label_w_pt - 20
                    scale = max(1, int(qr_max_w / qr_w))
                    qr_display_w = qr_w * scale
                    qr_display_h = qr_h * scale
                    qr_img = qr_img.resize((int(qr_display_w), int(qr_display_h)), Image.NEAREST)
                    img.paste(qr_img, (int(x + (label_w_pt - qr_display_w) / 2), int(y + 10)))

                    def _centered_x(text, fnt):
                        bbox = draw.textbbox((0, 0), text, font=fnt)
                        tw = bbox[2] - bbox[0]
                        return int(x + max(2, (label_w_pt - tw) / 2))

                    # 條碼文字（上方小字）
                    draw.text((_centered_x(barcode, font_small), int(y + qr_display_h + 2 * MM_TO_PT)),
                              barcode, font=font_small, fill="black")
                    # 書名/名稱（下方）
                    name_y = y + qr_display_h + 7 * MM_TO_PT
                    # 長書名截斷以免超出標籤
                    display_name = name
                    max_w = label_w_pt - 4
                    while display_name and draw.textbbox((0, 0), display_name, font=font)[2] > max_w:
                        display_name = display_name[:-1]
                    if display_name != name and display_name:
                        display_name = display_name[:-1] + '…' if len(display_name) > 1 else display_name
                    draw.text((_centered_x(display_name, font), int(name_y)),
                              display_name, font=font, fill="black")
                    idx += 1

            pages.append(img)

        # PIL 可直接以 append_images 寫出真正的多頁 PDF，不能只回傳第一頁。
        buf = io.BytesIO()
        first, rest = pages[0], pages[1:]
        first.save(buf, format="PDF", save_all=True, append_images=rest, resolution=72.0)
        return buf.getvalue()

    def api_report_inventory_qr_pdf(self, conn, query):
        """書籍財產清單條碼名冊（QR）：從資料庫 books 讀取，依財產編號範圍篩選。"""
        import io
        from PIL import Image, ImageDraw, ImageFont

        code_from = (query.get("codeFrom") or [""])[0].strip()
        code_to = (query.get("codeTo") or [""])[0].strip()
        conditions = []
        params = []
        if code_from:
            conditions.append("asset_id >= ?")
            params.append(code_from)
        if code_to:
            conditions.append("asset_id <= ?")
            params.append(code_to)
        where_sql = (" WHERE " + " AND ".join(conditions)) if conditions else ""
        rows = conn.execute(
            "SELECT barcode, asset_id, title, created_at FROM books" + where_sql +
            " ORDER BY asset_id, barcode", params,
        ).fetchall()
        items = []
        for r in rows:
            code = (r["asset_id"] or r["barcode"] or "").strip()
            title = (r["title"] or "").strip()
            if code:
                items.append((code, title or code))
        if not items:
            raise ApiError(404, "期間內沒有可列印的財產條碼")
        body = self._make_qr_label_pdf(items, "書籍財產清單條碼名冊", "inventory-qr.pdf")
        self.send_pdf(body, "書籍財產清單條碼名冊-{}.pdf".format(
            datetime.now().strftime("%Y%m%d-%H%M")))

    def api_report_members_qr_pdf(self, conn, query):
        """全園學生條碼名冊（QR）：從 users 表讀取，以班級為單位，一班一張 A4。條碼＝5 位數帳號。"""
        import io
        from PIL import Image, ImageDraw, ImageFont

        class_filter = (query.get("class") or [""])[0].strip()
        where = "WHERE u.active = 1 AND u.role = 'student'"
        params = []
        if class_filter:
            where += " AND c.name = ?"
            params.append(class_filter)
        code_from = (query.get("codeFrom") or [""])[0].strip()
        code_to = (query.get("codeTo") or [""])[0].strip()
        if code_from:
            where += " AND u.barcode >= ?"
            params.append(code_from)
        if code_to:
            where += " AND u.barcode <= ?"
            params.append(code_to)
        rows = conn.execute(
            "SELECT u.username, u.barcode, u.name, c.name AS class_name, c.sort_order, c.id "
            "FROM users u LEFT JOIN classes c ON c.id = u.class_id "
            + where + " ORDER BY c.sort_order, c.id, u.name",
            params,
        ).fetchall()

        # 收集學生：(班級名稱 -> [(條碼, 姓名)...])
        students_by_class = {}
        for r in rows:
            key = r["class_name"] or "未分班"
            students_by_class.setdefault(key, []).append(
                (r["barcode"] or r["username"], r["name"])
            )

        if not students_by_class:
            raise ApiError(404, "學生名單中未找到有效數據")

        # 生成 PDF：每個班級一頁（或多頁）
        from PIL import Image, ImageDraw, ImageFont
        MM_TO_PT = 2.83465
        page_w_pt = 210 * MM_TO_PT
        page_h_pt = 297 * MM_TO_PT
        margin_pt = 15 * MM_TO_PT
        label_w_pt = 40 * MM_TO_PT
        label_h_pt = 50 * MM_TO_PT
        gap_pt = 8 * MM_TO_PT

        usable_w = page_w_pt - 2 * margin_pt
        usable_h = page_h_pt - 2 * margin_pt
        cols = max(1, int(usable_w // (label_w_pt + gap_pt)))
        rows_per_page = max(1, int(usable_h // (label_h_pt + gap_pt)))
        per_page = cols * rows_per_page

        all_pages = []
        for class_name, students in students_by_class.items():
            # 分頁
            for page_start in range(0, len(students), per_page):
                page_students = students[page_start:page_start + per_page]
                img = Image.new("RGB", (int(page_w_pt), int(page_h_pt)), "white")
                draw = ImageDraw.Draw(img)
                font = self._pil_cjk_font(int(11 * MM_TO_PT))
                font_small = self._pil_cjk_font(int(9 * MM_TO_PT))
                font_title = self._pil_cjk_font(int(14 * MM_TO_PT))

                # 標題
                title = "{} 班學生條碼名冊".format(class_name)
                tb = draw.textbbox((0, 0), title, font=font_title)
                draw.text((int((page_w_pt - (tb[2]-tb[0])) / 2), int(margin_pt / 2)), title, font=font_title, fill="black")

                idx = 0
                for rr in range(rows_per_page):
                    for cc in range(cols):
                        if idx >= len(page_students):
                            break
                        barcode, name = page_students[idx]
                        x = margin_pt + cc * (label_w_pt + gap_pt)
                        y = margin_pt + 25 + rr * (label_h_pt + gap_pt)

                        qr_png_bytes = self._qr_png_bytes(barcode, module_size=1, border=4)
                        qr_img = Image.open(io.BytesIO(qr_png_bytes)).convert("RGB")
                        qr_w, qr_h = qr_img.size
                        qr_max_w = label_w_pt - 15
                        scale = max(1, int(qr_max_w / qr_w))
                        qr_display_w = qr_w * scale
                        qr_img = qr_img.resize((int(qr_display_w), int(qr_display_w)), Image.NEAREST)
                        img.paste(qr_img, (int(x + (label_w_pt - qr_display_w) / 2), int(y + 8)))

                        def _cx(text, fnt):
                            bb = draw.textbbox((0, 0), text, font=fnt)
                            return int(x + max(2, (label_w_pt - (bb[2]-bb[0])) / 2))
                        draw.text((_cx(barcode, font_small), int(y + qr_display_w + 2 * MM_TO_PT)),
                                  barcode, font=font_small, fill="black")
                        display_name = name
                        max_w = label_w_pt - 4
                        while display_name and draw.textbbox((0, 0), display_name, font=font)[2] > max_w:
                            display_name = display_name[:-1]
                        if display_name != name and display_name:
                            display_name = display_name[:-1] + '…' if len(display_name) > 1 else display_name
                        draw.text((_cx(display_name, font), int(y + qr_display_w + 7 * MM_TO_PT)),
                                  display_name, font=font, fill="black")
                        idx += 1

                buf = io.BytesIO()
                img.save(buf, format="PDF")
                all_pages.append(img)

        if not all_pages:
            raise ApiError(404, "未能生成學生條碼名冊")

        buf = io.BytesIO()
        all_pages[0].save(buf, format="PDF", save_all=True, append_images=all_pages[1:])
        body = buf.getvalue()
        self.send_pdf(body, "全園學生條碼名冊-{}.pdf".format(datetime.now().strftime("%Y%m%d-%H%M")))

    def api_report_teachers_qr_pdf(self, conn, query):
        """全園老師條碼名冊（QR, 不含系統管理者）：從 users 表讀取教職員條碼。"""
        import io
        from PIL import Image, ImageDraw, ImageFont

        conditions = ["active = 1", "role = 'teacher'", "barcode <> ''"]
        params = []
        code_from = (query.get("codeFrom") or [""])[0].strip()
        code_to = (query.get("codeTo") or [""])[0].strip()
        if code_from:
            conditions.append("barcode >= ?")
            params.append(code_from)
        if code_to:
            conditions.append("barcode <= ?")
            params.append(code_to)
        rows = conn.execute(
            "SELECT barcode, name FROM users WHERE " + " AND ".join(conditions) +
            " ORDER BY barcode", params,
        ).fetchall()
        teachers = [(r["barcode"], r["name"]) for r in rows]

        if not teachers:
            raise ApiError(404, "系統中沒有可列印條碼的教職員")

        # 生成單頁或多頁 A4
        MM_TO_PT = 2.83465
        page_w_pt = 210 * MM_TO_PT
        page_h_pt = 297 * MM_TO_PT
        margin_pt = 15 * MM_TO_PT
        label_w_pt = 45 * MM_TO_PT
        label_h_pt = 55 * MM_TO_PT
        gap_pt = 8 * MM_TO_PT

        usable_w = page_w_pt - 2 * margin_pt
        usable_h = page_h_pt - 2 * margin_pt
        cols = max(1, int(usable_w // (label_w_pt + gap_pt)))
        rows_per_page = max(1, int(usable_h // (label_h_pt + gap_pt)))
        per_page = cols * rows_per_page

        all_pages = []
        for page_start in range(0, len(teachers), per_page):
            page_teachers = teachers[page_start:page_start + per_page]
            img = Image.new("RGB", (int(page_w_pt), int(page_h_pt)), "white")
            draw = ImageDraw.Draw(img)
            font = self._pil_cjk_font(int(11 * MM_TO_PT))
            font_small = self._pil_cjk_font(int(9 * MM_TO_PT))
            font_title = self._pil_cjk_font(int(14 * MM_TO_PT))

            title = "全園老師條碼名冊（不含系統管理者）"
            tb = draw.textbbox((0, 0), title, font=font_title)
            draw.text((int((page_w_pt - (tb[2]-tb[0])) / 2), int(margin_pt / 2)), title, font=font_title, fill="black")

            idx = 0
            for rr in range(rows_per_page):
                for cc in range(cols):
                    if idx >= len(page_teachers):
                        break
                    barcode, name = page_teachers[idx]
                    x = margin_pt + cc * (label_w_pt + gap_pt)
                    y = margin_pt + 25 + rr * (label_h_pt + gap_pt)

                    qr_png_bytes = self._qr_png_bytes(barcode, module_size=1, border=4)
                    qr_img = Image.open(io.BytesIO(qr_png_bytes)).convert("RGB")
                    qr_w, qr_h = qr_img.size
                    qr_max_w = label_w_pt - 15
                    scale = max(1, int(qr_max_w / qr_w))
                    qr_display_w = qr_w * scale
                    qr_img = qr_img.resize((int(qr_display_w), int(qr_display_w)), Image.NEAREST)
                    img.paste(qr_img, (int(x + (label_w_pt - qr_display_w) / 2), int(y + 8)))

                    def _cx(text, fnt):
                        bb = draw.textbbox((0, 0), text, font=fnt)
                        return int(x + max(2, (label_w_pt - (bb[2]-bb[0])) / 2))
                    draw.text((_cx(barcode, font_small), int(y + qr_display_w + 2 * MM_TO_PT)),
                              barcode, font=font_small, fill="black")
                    display_name = name
                    max_w = label_w_pt - 4
                    while display_name and draw.textbbox((0, 0), display_name, font=font)[2] > max_w:
                        display_name = display_name[:-1]
                    if display_name != name and display_name:
                        display_name = display_name[:-1] + '…' if len(display_name) > 1 else display_name
                    draw.text((_cx(display_name, font), int(y + qr_display_w + 7 * MM_TO_PT)),
                              display_name, font=font, fill="black")
                    idx += 1

            buf = io.BytesIO()
            img.save(buf, format="PDF")
            all_pages.append(img)

        if not all_pages:
            raise ApiError(404, "未能生成老師條碼名冊")

        buf = io.BytesIO()
        all_pages[0].save(buf, format="PDF", save_all=True, append_images=all_pages[1:])
        body = buf.getvalue()
        self.send_pdf(body, "全園老師條碼名冊-{}.pdf".format(datetime.now().strftime("%Y%m%d-%H%M")))

    def api_report_issues(self, conn):
        from openpyxl import Workbook

        wb = Workbook()
        ws = wb.active
        ws.title = "借閱問題紀錄"
        ws.append(["時間", "班級", "姓名", "書名", "財產編號", "條碼", "動作"])
        rows = conn.execute(
            "SELECT l.occurred_at, l.class_name, l.user_name, l.title, l.asset_id, l.barcode, l.action "
            "FROM loan_logs l JOIN books b ON b.barcode = l.barcode "
            "WHERE b.status IN (?, ?, ?) ORDER BY l.occurred_at DESC",
            ("遺失", "修繕中", "爭議中"),
        ).fetchall()
        for r in rows:
            ws.append([
                r["occurred_at"], r["class_name"], r["user_name"], r["title"],
                r["asset_id"], r["barcode"], r["action"],
            ])
        buf = io.BytesIO()
        wb.save(buf)
        body = buf.getvalue()
        self.send_response(200)
        self.send_header("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
        self.send_header("Content-Disposition", 'attachment; filename="borrow_issues.xlsx"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _member_role(self, conn, class_name, user_name):
        """依班級＋姓名找出該位成員的角色；找不到視為 student。"""
        if not user_name:
            return "student"
        if not class_name or class_name.startswith("教職員"):
            row = conn.execute(
                "SELECT role FROM users WHERE active = 1 AND (username = ? OR name = ?) ORDER BY id LIMIT 1",
                (user_name, user_name),
            ).fetchone()
            return (row["role"] or "student") if row else "student"
        row = conn.execute(
            "SELECT u.role FROM users u JOIN classes c ON c.id = u.class_id "
            "WHERE u.active = 1 AND u.name = ? AND c.name = ?",
            (user_name, class_name),
        ).fetchone()
        return (row["role"] or "student") if row else "student"

    def api_report_overdue(self, conn, query):
        cls = (query.get("className") or [""])[0].strip()
        mtype = (query.get("memberType") or [""])[0].strip()
        if mtype and mtype not in ("student", "teacher"):
            raise ApiError(400, "memberType 無效")
        rows = conn.execute(
            "SELECT barcode, title, asset_id, status, loaned_to, loan_class, due_at "
            "FROM books WHERE status = '借出' AND due_at IS NOT NULL AND due_at < ? "
            "ORDER BY due_at ASC",
            (now_display(),),
        ).fetchall()
        overdue = []
        for r in rows:
            loan_class = r["loan_class"] or ""
            role = self._member_role(conn, loan_class, r["loaned_to"])
            if cls and loan_class != cls:
                continue
            if mtype == "student" and role != "student":
                continue
            if mtype == "teacher" and role != "teacher":
                continue
            due_at = None
            days_over = 0
            if r["due_at"]:
                try:
                    due_at = datetime.strptime(r["due_at"], "%Y/%m/%d %H:%M:%S")
                    days_over = max(0, int((datetime.now() - due_at).total_seconds() // 86400))
                except Exception:
                    due_at = None
            overdue.append({
                "barcode": r["barcode"],
                "title": r["title"],
                "assetId": r["asset_id"],
                "status": r["status"],
                "loanedTo": r["loaned_to"],
                "loanClass": r["loan_class"],
                "dueAt": r["due_at"],
                "daysOverdue": days_over,
                "memberType": role,
            })
        return self.send_json({"overdue": overdue, "total": len(overdue)})

    def api_logs_csv(self, conn, query):
        output = io.StringIO()
        writer = csv.writer(output, lineterminator="\r\n")
        writer.writerow(["時間", "班級", "姓名", "書名", "財產編號", "條碼", "動作"])
        teacher = (query.get("teacher") or [""])[0].strip()
        year = (query.get("year") or [""])[0].strip()
        school_year = (query.get("schoolYear") or [""])[0].strip()
        conditions, params = [], []
        if teacher:
            conditions.append("user_name = ?")
            params.append(teacher)
        if year:
            conditions.append("occurred_at LIKE ?")
            params.append(year + "%")
        if school_year:
            start, end = self._school_year_bounds(school_year)
            conditions.append("occurred_at >= ? AND occurred_at < ?")
            params.extend([start, end])
        date_conds, date_params, _ = self._date_range_conds(query)
        conditions.extend(date_conds)
        params.extend(date_params)
        where_sql = (" WHERE " + " AND ".join(conditions)) if conditions else ""
        for r in conn.execute(
            "SELECT * FROM loan_logs" + where_sql + " ORDER BY id DESC",
            params,
        ):
            writer.writerow([
                r["occurred_at"], r["class_name"], r["user_name"],
                r["title"], r["asset_id"], r["barcode"], r["action"],
            ])

        body = ("\ufeff" + output.getvalue()).encode("utf-8")
        filename = "借閱紀錄-{}.csv".format(datetime.now().strftime("%Y%m%d-%H%M"))
        self.send_response(200)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header(
            "Content-Disposition",
            'attachment; filename="loans.csv"; filename*=UTF-8\'\'{}'.format(
                quote(filename)
            ),
        )
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def api_loan(self, conn, token=None):
        data = self.read_json()
        barcode = _clean_text(data.get("barcode"), "條碼", 128, required=True)
        action = data.get("action")
        _op_id, operator_name = session_actor(conn, token) if token else (None, "系統")
        class_name = _clean_text(data.get("className", ""), "班級", 50)
        user_name = _clean_text(data.get("userName", ""), "姓名", 50)
        if action not in ("借書", "還書"):
            raise ApiError(400, "動作必須是「借書」或「還書」")

        member_type = (data.get("memberType") or "student").strip()
        if member_type not in ("student", "teacher"):
            raise ApiError(400, "memberType must be student or teacher")

        # 權限：共用管理員/admin/root 全允許；具「借還書」權限者可替他人辦理；
        # 個別帳號至少可替自己借還書（不需 can_loan）
        _actor = None
        if token:
            _actor = conn.execute(
                "SELECT s.user_id, u.name, u.username, u.role, u.can_loan FROM sessions s "
                "LEFT JOIN users u ON u.id = s.user_id WHERE s.token = ?", (token,)
            ).fetchone()
        _privileged = (_actor is None) or (_actor and _actor["user_id"] is None) or (_actor and (_actor["role"] or "") in ("admin", "root"))
        _has_loan_perm = bool(_actor and _actor["can_loan"])
        _self_action = False
        if _actor and _actor["user_id"] is not None and not _privileged:
            _aname = (_actor["name"] or _actor["username"] or "").strip()
            if action == "借書" and user_name and user_name == _aname:
                _self_action = True
            elif action == "還書":
                # 還書只需掃書條碼，前端不需送借閱人；是否為自己的書
                # 在下方以實際借閱人（loaned_to）核對
                _self_action = True
        if not (_privileged or _has_loan_perm or _self_action):
            raise ApiError(403, "此帳號僅能為自己借還書／預約，或需開通「借還書」功能")

        # 借閱權限依規格綁定登入者：學生只能借自己；老師可借自己或協助學生，
        # 不能冒用另一位老師。共用管理員／Root／日常管理員維持全權限。
        actor = conn.execute(
            "SELECT u.id, u.username, u.name, u.role, u.class_id, c.name AS class_name "
            "FROM sessions s LEFT JOIN users u ON u.id = s.user_id "
            "LEFT JOIN classes c ON c.id = u.class_id WHERE s.token = ?",
            (token,),
        ).fetchone() if token else None
        if action == "借書" and actor and actor["id"] is not None and actor["role"] not in ("admin", "root"):
            target = None
            if class_name and not class_name.startswith("教職員"):
                target = conn.execute(
                    "SELECT u.id, u.username, u.name, u.role, c.name AS class_name "
                    "FROM users u JOIN classes c ON c.id = u.class_id "
                    "WHERE u.active = 1 AND c.name = ? AND (u.name = ? OR u.username = ? OR u.barcode = ?) "
                    "ORDER BY u.id LIMIT 1",
                    (class_name, user_name, user_name, user_name),
                ).fetchone()
            else:
                target = conn.execute(
                    "SELECT id, username, name, role, '' AS class_name FROM users "
                    "WHERE active = 1 AND (name = ? OR username = ? OR barcode = ?) ORDER BY id LIMIT 1",
                    (user_name, user_name, user_name),
                ).fetchone()
            if not target:
                raise ApiError(400, "借閱人不存在或已停用")
            if actor["role"] == "student":
                if target["id"] != actor["id"]:
                    raise ApiError(403, "學生帳號只能替自己借書")
            elif target["role"] == "teacher" and target["id"] != actor["id"]:
                raise ApiError(403, "老師帳號不能替另一位老師借書")
            member_type = "teacher" if target["role"] == "teacher" else "student"
            user_name = target["name"] or target["username"]
            if target["class_name"]:
                class_name = target["class_name"]
        if member_type == "teacher":
            limit = int(get_setting(conn, "loan_limit_teacher", "90"))
            teacher_term_end = get_setting(conn, "term_teacher_end", "")
            if teacher_term_end:
                try:
                    term_end_dt = datetime.strptime(teacher_term_end, "%Y-%m-%d")
                    # 學期結束日已過期時，退回借閱天數，避免借出即逾期
                    if term_end_dt.date() < datetime.now().date():
                        due_at = None
                    else:
                        due_at = term_end_dt.strftime("%Y/%m/%d 23:59:59")
                except ValueError:
                    due_at = None
            else:
                due_at = None
            if due_at is None:
                loan_days = int(get_setting(conn, "loan_days_teacher", "180"))
                due_at = (datetime.now() + timedelta(days=loan_days)).strftime("%Y/%m/%d %H:%M:%S")
        else:
            limit = int(get_setting(conn, "loan_limit_student", "3"))
            loan_days = int(get_setting(conn, "loan_days_student", "7"))
            due_at = (datetime.now() + timedelta(days=loan_days)).strftime("%Y/%m/%d %H:%M:%S")

        try:
            conn.execute("BEGIN IMMEDIATE")
            # 先惰性清理逾期預約，讓候取狀態與排隊順位正確
            self.expire_reservations(conn)
            row = conn.execute(
                "SELECT * FROM books WHERE barcode = ?", (barcode,)
            ).fetchone()
            if not row:
                raise ApiError(404, "館藏中查不到這本書")

            if row["status"] == "報廢":
                raise ApiError(409, "《{}》已報廢，不可借還".format(row["title"]))
            if row["status"] in ("遺失", "修繕中", "爭議中") and action == "借書":
                raise ApiError(409, "《{}》目前狀態為「{}」，不可借出".format(row["title"], row["status"]))

            # 借書時必須指定借閱人
            if action == "借書" and not user_name:
                raise ApiError(400, "請先選擇借閱人")

            # 還書只需掃書條碼：歸還人一律以實際借閱人（loaned_to）為準，
            # 忽略前端送來的成員（欄位預設帶入操作者本人，或殘留上一位借閱人）
            if action == "還書":
                user_name = (row["loaned_to"] or "").strip()
                if user_name:
                    class_name = (row["loan_class"] or "").strip() or class_name
            if action == "還書" and not user_name:
                # 備援：從借閱紀錄找最後一位借閱人
                log_row = conn.execute(
                    "SELECT user_name, class_name FROM loan_logs WHERE barcode = ? AND action = '借書' ORDER BY id DESC LIMIT 1",
                    (barcode,),
                ).fetchone()
                if log_row and log_row["user_name"]:
                    user_name = log_row["user_name"].strip()
                    class_name = (log_row["class_name"] or "").strip() or class_name
            if action == "還書" and not user_name:
                raise ApiError(400, "無法判斷借閱人，請先選擇成員")

            overdue_at_return = False
            due_at_snapshot = None
            if action == "借書":
                # 多人候取中的書：僅輪到的人可先借閱
                ready = conn.execute(
                    "SELECT * FROM reservations WHERE barcode = ? AND status = 'ready'",
                    (barcode,),
                ).fetchone()
                if ready and (ready["user_name"] or "") != user_name:
                    raise ApiError(
                        409,
                        "《{}》已由 {}（{}）預約候取，請先等候取書或逾期未取再排隊".format(
                            row["title"], ready["user_name"], ready["class_name"] or ""
                        ),
                    )
                if row["status"] == "借出" or row["loaned_to"]:
                    raise ApiError(
                        409,
                        "《{}》已被 {} 借閱中".format(row["title"], row["loaned_to"] or "他人"),
                    )

                active_count = conn.execute(
                    "SELECT COUNT(*) FROM books WHERE status = '借出' AND loaned_to = ?",
                    (user_name,),
                ).fetchone()[0]
                if active_count + 1 > limit:
                    raise ApiError(409, "《{}》借閱上限已達（{} 本），無法再借".format(row["title"], limit))
                conn.execute(
                    "UPDATE books SET status = '借出', loaned_to = ?, loan_class = ?, "
                    "due_at = ?, borrow_count = borrow_count + 1, updated_at = ? WHERE barcode = ?",
                    (user_name, class_name, due_at, now_display(), barcode),
                )
                action_text = "借書"
            else:
                if row["status"] != "借出" and not row["loaned_to"]:
                    raise ApiError(409, "《{}》目前在館內，無需歸還".format(row["title"]))
            if action == "還書":
                if _self_action and not _privileged and not _has_loan_perm:
                    _loaned = (row["loaned_to"] or "").strip()
                    _aname2 = (_actor["name"] or _actor["username"] or "").strip() if _actor and _actor["user_id"] is not None else ""
                    if _loaned and _aname2 and _loaned != _aname2:
                        raise ApiError(403, "此帳號僅能歸還自己借出的書籍，或需開通「借還書」功能")
                # 還書時間與逾期快照：交付「逾期已還紀錄清冊」使用
                returned_at = datetime.now()
                overdue_at_return = False
                if row["due_at"]:
                    try:
                        overdue_at_return = returned_at > datetime.strptime(row["due_at"], "%Y/%m/%d %H:%M:%S")
                    except ValueError:
                        pass
                due_at_snapshot = row["due_at"]
                conn.execute(
                    "UPDATE books SET status = '在館', loaned_to = NULL, loan_class = NULL, due_at = NULL, "
                    "updated_at = ? WHERE barcode = ?",
                    (now_display(), barcode),
                )
                action_text = "還書"

            cursor = conn.execute(
                "INSERT INTO loan_logs (occurred_at, barcode, title, asset_id, "
                "class_name, user_name, action, was_overdue, due_at, operator) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    now_display(), barcode, row["title"], row["asset_id"],
                    class_name, user_name, action_text,
                    (1 if action_text == "還書" and overdue_at_return else
                     (0 if action_text == "還書" else None)),
                    (due_at_snapshot if action_text == "還書" else None),
                    operator_name or "",
                ),
            )
            log_id = cursor.lastrowid
            self._audit(conn, token, action_text, target=barcode,
                        detail="{}（{}）".format(row["title"] or "", user_name or "")) if token else None
            promoted = []
            if action == "借書":
                # 借書成功：優先履約「可取書(ready)」狀態的自己預約，其次履約自己最早的 pending 預約
                my_reservation = conn.execute(
                    "SELECT * FROM reservations WHERE barcode = ? AND user_name = ? AND status = 'ready' "
                    "ORDER BY id ASC LIMIT 1",
                    (barcode, user_name),
                ).fetchone() or conn.execute(
                    "SELECT * FROM reservations WHERE barcode = ? AND user_name = ? AND status = 'pending' "
                    "ORDER BY id ASC LIMIT 1",
                    (barcode, user_name),
                ).fetchone()
                if my_reservation:
                    conn.execute("UPDATE reservations SET status = 'fulfilled' WHERE id = ?", (my_reservation["id"],))
            else:
                # 還書：佇列下一位自動遞補為候取狀態
                promoted = self._promote_ready(conn, [barcode])
            conn.execute("COMMIT")

            # 完成一筆借還書後，自動為教職員開啟「報表」權限，讓老師能看到報表頁籤。
            try:
                self._grant_report_auto(conn)
            except Exception:
                pass

            book = conn.execute(
                "SELECT * FROM books WHERE barcode = ?", (barcode,)
            ).fetchone()
            log = conn.execute(
                "SELECT * FROM loan_logs WHERE id = ?", (log_id,)
            ).fetchone()
            return self.send_json({
                "ok": True,
                "book": book_json(book),
                "log": log_json(log),
                "promoted": promoted,
            })
        except ApiError as err:
            safe_rollback(conn)
            row = conn.execute(
                "SELECT * FROM books WHERE barcode = ?", (barcode,)
            ).fetchone()
            if row:
                err.extra["book"] = book_json(row)
            raise
        except Exception:
            safe_rollback(conn)
            raise

    def _grant_report_auto(self, conn):
        """教職員首次完成借還書後自動開啟報表權限；已開啟或其他角色不變動。"""
        token = self.cookies().get("sid")
        row = conn.execute(
            "SELECT s.user_id, u.role, u.can_report FROM sessions s "
            "JOIN users u ON u.id = s.user_id WHERE s.token = ?",
            (token,),
        ).fetchone()
        if (
            row
            and (row["role"] or "") == "teacher"
            and not row["can_report"]
        ):
            conn.execute(
                "UPDATE users SET can_report = 1, "
                "updated_at = datetime('now', 'localtime') WHERE id = ?",
                (row["user_id"],),
            )

    def expire_reservations(self, conn):
        """惰性清理：待履約超過 expires_at → cancelled；可取書超過期限 → expired（再由歸還/取消/排隊邏輯往後推）。"""
        expired_barcodes = [
            r["barcode"] for r in conn.execute(
                "SELECT DISTINCT barcode FROM reservations "
                "WHERE status = 'ready' AND expires_at IS NOT NULL AND expires_at < ?",
                (now_display(),),
            ).fetchall()
        ]
        conn.execute(
            "UPDATE reservations SET status = 'cancelled' "
            "WHERE status = 'pending' AND expires_at IS NOT NULL AND expires_at < ?",
            (now_display(),),
        )
        conn.execute(
            "UPDATE reservations SET status = 'expired' "
            "WHERE status = 'ready' AND expires_at IS NOT NULL AND expires_at < ?",
            (now_display(),),
        )
        # 排隊中下一位等著取書：每條書若書在館且還沒有 ready 預約，補到 ready 狀態
        for barcode in expired_barcodes:
            self._promote_ready(conn, [barcode])

    def _queue_by_barcode(self, conn):
        """回傳 {barcode: [rows...]}（只含 pending／ready，依 id 由舊到新）。"""
        groups = {}
        for r in conn.execute(
            "SELECT * FROM reservations WHERE status IN ('pending', 'ready') ORDER BY barcode, id"
        ).fetchall():
            groups.setdefault(r["barcode"], []).append(r)
        return groups

    def _reservation_positions(self, conn):
        """回傳 {id: 順位}（同一本書內依 id 順序）。"""
        positions = {}
        for barcode, rows in self._queue_by_barcode(conn).items():
            for i, r in enumerate(rows, start=1):
                positions[r["id"]] = i
        return positions

    def _promote_ready(self, conn, barcodes):
        """歸還後把每條 barcode 的下一位 pending 預約改為 ready（可來取書）；書不在館則不遞補。"""
        promoted = []
        if isinstance(barcodes, str):
            barcodes = [barcodes]
        for barcode in barcodes:
            book = conn.execute(
                "SELECT status FROM books WHERE barcode = ?", (barcode,)
            ).fetchone()
            if not book or book["status"] != "在館":
                continue
            exists_ready = conn.execute(
                "SELECT 1 FROM reservations WHERE barcode = ? AND status = 'ready'",
                (barcode,),
            ).fetchone()
            if exists_ready:
                continue
            nxt = conn.execute(
                "SELECT * FROM reservations WHERE barcode = ? AND status = 'pending' ORDER BY id ASC LIMIT 1",
                (barcode,),
            ).fetchone()
            if not nxt:
                continue
            days = int(get_setting(
                conn,
                "loan_days_teacher" if nxt["member_type"] == "teacher" else "loan_days_student",
                "7",
            ))
            expires_at = (datetime.now() + timedelta(days=days)).strftime("%Y/%m/%d %H:%M:%S")
            conn.execute(
                "UPDATE reservations SET status = 'ready', expires_at = ? WHERE id = ? AND status = 'pending'",
                (expires_at, nxt["id"]),
            )
            promoted.append({
                "id": nxt["id"],
                "userName": nxt["user_name"],
                "className": nxt["class_name"],
                "title": nxt["title"],
                "expiresAt": expires_at,
            })
        return promoted

    def reservation_json(self, row, positions=None):
        return {
            "id": row["id"],
            "createdAt": row["created_at"],
            "expiresAt": row["expires_at"],
            "barcode": row["barcode"],
            "title": row["title"],
            "assetId": row["asset_id"],
            "className": row["class_name"],
            "userName": row["user_name"],
            "memberType": row["member_type"],
            "status": row["status"],
            "queuePos": (positions or {}).get(row["id"]),
        }

    def api_reservations(self, conn, query):
        # 過期預約自動失效，避免清單累積永遠不會成立的「進行中」預約
        self.expire_reservations(conn)
        status_filter = (query.get("status") or [""])[0].strip()
        barcode_filter = (query.get("barcode") or [""])[0].strip()
        conditions = []
        params = []
        if barcode_filter:
            conditions.append("barcode = ?")
            params.append(barcode_filter)
        if status_filter == "active":
            conditions.append("status IN ('pending', 'ready')")
        elif status_filter:
            conditions.append("status = ?")
            params.append(status_filter)
        where_sql = (" WHERE " + " AND ".join(conditions)) if conditions else ""

        positions = self._reservation_positions(conn)
        rows = conn.execute(
            "SELECT * FROM reservations" + where_sql +
            " ORDER BY CASE WHEN status = 'ready' THEN 0 ELSE 1 END, id DESC",
            params,
        ).fetchall()
        reservations = []
        for r in rows:
            reservations.append(self.reservation_json(r, positions))
        return self.send_json({"reservations": reservations, "total": len(reservations)})

    def api_reservation_add(self, conn, token=None):
        data = self.read_json()
        barcode = _clean_text(data.get("barcode"), "條碼", 128, required=True)
        class_name = _clean_text(data.get("className", ""), "班級", 50)
        user_name = _clean_text(data.get("userName", ""), "姓名", 50, required=True)
        member_type = (data.get("memberType") or "student").strip()
        if member_type not in ("student", "teacher"):
            raise ApiError(400, "memberType must be student or teacher")

        # 權限：共用管理員/admin/root 全允許；具「借還書」權限者可替他人預約；
        # 個別帳號至少可替自己預約（不需 can_loan）
        _actor = conn.execute(
            "SELECT s.user_id, u.name, u.username, u.role, u.can_loan FROM sessions s "
            "LEFT JOIN users u ON u.id = s.user_id WHERE s.token = ?", (token,),
        ).fetchone() if token else None
        _privileged = (_actor is None) or (_actor and _actor["user_id"] is None) or (_actor and (_actor["role"] or "") in ("admin", "root"))
        _has_loan_perm = bool(_actor and _actor["can_loan"])
        _self = False
        if _actor and _actor["user_id"] is not None and not _privileged:
            _aname = (_actor["name"] or _actor["username"] or "").strip()
            if user_name == _aname:
                _self = True
        if not (_privileged or _has_loan_perm or _self):
            raise ApiError(403, "此帳號僅能為自己預約，或需開通「借還書」功能")

        expires_days = int(get_setting(conn, "loan_days_teacher" if member_type == "teacher" else "loan_days_student", "7"))

        conn.execute("BEGIN IMMEDIATE")
        # 先清掉逾期預約，讓排隊順序準確
        self.expire_reservations(conn)
        try:
            row = conn.execute("SELECT * FROM books WHERE barcode = ?", (barcode,)).fetchone()
            if not row:
                raise ApiError(404, "館藏中查不到這本書")
            if row["status"] == "報廢":
                raise ApiError(409, "《{}》已報廢，不可預約".format(row["title"]))
            if row["status"] != "借出" or not row["loaned_to"]:
                raise ApiError(409, "《{}》目前在館，無需預約".format(row["title"]))
            dup = conn.execute(
                "SELECT id FROM reservations WHERE barcode = ? AND user_name = ? AND status = 'pending'",
                (barcode, user_name),
            ).fetchone()
            if dup:
                raise ApiError(409, "您已有此書的進行中預約")

            now = now_display()
            expires_at = (datetime.now() + timedelta(days=expires_days)).strftime("%Y/%m/%d %H:%M:%S")
            conn.execute(
                "INSERT INTO reservations (created_at, expires_at, barcode, title, asset_id, class_name, user_name, member_type, status) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending')",
                (now, expires_at, barcode, row["title"], row["asset_id"], class_name, user_name, member_type),
            )
            reservation_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
            # 排隊順位可在同一 transaction 內算出（書仍為借出狀態，佇列依 id 排序）
            positions = self._reservation_positions(conn)
            conn.execute("COMMIT")
            self._audit(conn, token, "新增預約", target=barcode,
                        detail="{}（{}）".format(row["title"] or "", user_name))
            res = conn.execute("SELECT * FROM reservations WHERE id = ?", (reservation_id,)).fetchone()
            return self.send_json({"ok": True, "reservation": self.reservation_json(res, positions)})
        except ApiError as err:
            safe_rollback(conn)
            raise
        except Exception:
            safe_rollback(conn)
            raise

    def api_reservation_cancel(self, conn, reservation_id, token=None):
        conn.execute("BEGIN IMMEDIATE")
        self.expire_reservations(conn)
        try:
            res = conn.execute("SELECT * FROM reservations WHERE id = ?", (reservation_id,)).fetchone()
            if not res:
                raise ApiError(404, "找不到此預約紀錄")
            cancelled_ready = res["status"] == "ready"
            if res["status"] in ("pending", "ready"):
                conn.execute("UPDATE reservations SET status = 'cancelled' WHERE id = ? AND status IN ('pending', 'ready')", (reservation_id,))
                self._audit(conn, token, "取消預約", target=res["barcode"],
                            detail="{}（{}）".format(res["title"] or "", res["user_name"] or ""))
            # 取消的是候取中的預約 → 排隊下一位往前遞補
            if cancelled_ready:
                self._promote_ready(conn, [res["barcode"]])
            positions = self._reservation_positions(conn)
            conn.execute("COMMIT")
            res = conn.execute("SELECT * FROM reservations WHERE id = ?", (reservation_id,)).fetchone()
            return self.send_json({"ok": True, "reservation": self.reservation_json(res, positions)})
        except ApiError as err:
            safe_rollback(conn)
            raise
        except Exception:
            safe_rollback(conn)
            raise

    def api_loan_batch_return(self, conn, token=None):
        data = self.read_json()
        raw_barcodes = data.get("barcodes")
        if not isinstance(raw_barcodes, list) or not raw_barcodes:
            raise ApiError(400, "請提供至少一組條碼")
        barcodes = []
        for b in raw_barcodes:
            if not isinstance(b, str):
                raise ApiError(400, "條碼格式錯誤")
            code = b.strip()
            if code and code not in barcodes:
                barcodes.append(code)

        conn.execute("BEGIN IMMEDIATE")
        self.expire_reservations(conn)
        returned = []
        try:
            for barcode in barcodes:
                row = conn.execute("SELECT * FROM books WHERE barcode = ?", (barcode,)).fetchone()
                if not row:
                    raise ApiError(404, "館藏中查不到這本書：{}".format(barcode))
                if row["status"] != "借出" and not row["loaned_to"]:
                    raise ApiError(409, "《{}》目前在館內，無需歸還".format(row["title"]))
                returned_at = datetime.now()
                overdue_at_return = False
                if row["due_at"]:
                    try:
                        overdue_at_return = returned_at > datetime.strptime(row["due_at"], "%Y/%m/%d %H:%M:%S")
                    except ValueError:
                        pass
                due_at_snapshot = row["due_at"]
                conn.execute(
                    "UPDATE books SET status = '在館', loaned_to = NULL, loan_class = NULL, due_at = NULL, "
                    "updated_at = ? WHERE barcode = ?",
                    (now_display(), barcode),
                )
                _bid, operator_name_batch = session_actor(conn, token) if token else (None, "系統")
                conn.execute(
                    "INSERT INTO loan_logs (occurred_at, barcode, title, asset_id, class_name, user_name, action, was_overdue, due_at, operator) "
                    "VALUES (?, ?, ?, ?, ?, ?, '還書', ?, ?, ?)",
                    (now_display(), barcode, row["title"], row["asset_id"], row["loan_class"] or "", row["loaned_to"] or "",
                     1 if overdue_at_return else 0, due_at_snapshot, operator_name_batch or ""),
                )
                returned.append(barcode)
            promoted = self._promote_ready(conn, returned)
            conn.execute("COMMIT")
            self._audit(conn, token, "批次還書", detail="共 {} 本：{}".format(
                len(returned), "、".join(returned[:10]) + ("…" if len(returned) > 10 else "")))
        except ApiError as err:
            safe_rollback(conn)
            raise
        except Exception:
            safe_rollback(conn)
            raise
        return self.send_json({"ok": True, "returned": returned, "total": len(returned), "promoted": promoted})

    def _roc_date(self, value, label):
        """驗證民國年日期格式（115/05/16）；空字串回傳空字串。"""
        text = (value or "").strip()
        if not text:
            return ""
        if not re.fullmatch(r"\d{2,4}/\d{1,2}/\d{1,2}", text):
            raise ApiError(400, "{}格式錯誤（請用民國年，如 115/05/16）".format(label))
        y, mo, d = (int(g) for g in text.split("/"))
        try:
            if y > 300:  # 西元年也接受但存為未來值，不允許
                raise ValueError()
            datetime(y + 1911, mo, d)
        except ValueError:
            raise ApiError(400, "{}不存在（如 115/02/31）".format(label))
        return "{:03d}/{:02d}/{:02d}".format(y, mo, d)

    def api_book_get(self, conn, barcode):
        """取得單本書籍詳情（供書籍編輯 modal 使用）。"""
        row = conn.execute(
            "SELECT * FROM books WHERE barcode = ?", (barcode,)
        ).fetchone()
        if not row:
            raise ApiError(404, "找不到此圖書")
        resv = conn.execute(
            "SELECT COUNT(*) AS total, "
            "SUM(CASE WHEN status = 'ready' THEN 1 ELSE 0 END) AS ready "
            "FROM reservations WHERE barcode = ? AND status IN ('pending', 'ready') "
            "AND (expires_at IS NULL OR expires_at >= ?)",
            (barcode, now_display()),
        ).fetchone()
        book = {
            "barcode": row["barcode"],
            "title": row["title"],
            "assetId": row["asset_id"],
            "status": row["status"],
            "rawStatus": row["status"],
            "loanedTo": row["loaned_to"],
            "loanClass": row["loan_class"],
            "dueAt": row["due_at"],
            "count": row["borrow_count"] or 0,
            "remarks": row["remarks"] or "",
            "callNo": row["call_no"] or "",
            "category": row["category"] or "",
            "isbn": row["isbn"] or "",
            "publisher": row["publisher"] or "",
            "price": row["price"],
            "quantity": row["quantity"],
            "totalAmount": row["total_amount"],
            "source": row["source"] or "",
            "purchaseDate": row["purchase_date"] or "",
            "keeper": row["keeper"] or "",
            "confirmNote": row["confirm_note"] or "",
            "usefulLife": (row["useful_life"] if ("useful_life" in row.keys() and row["useful_life"] is not None) else 1),
            "inventoryDate": row["inventory_date"] or "",
            "scrapDate": row["scrap_date"] or "",
            "reservationStatus": "有被預約" if resv["total"] else "無被預約",
            "reservationCount": int(resv["total"] or 0),
            "reservationReady": bool(resv["ready"]),
        }
        return self.send_json({"ok": True, "book": book})

    def api_book_upsert(self, conn, barcode, token=None):
        data = self.read_json()
        title = _clean_text(data.get("title"), "書名", 200, required=True)
        asset = _clean_text(data.get("assetId", ""), "財產編號", 64)
        remarks = _clean_text(data.get("remarks") or "", "備註", 500)
        call_no = _clean_text(data.get("callNo") or data.get("call_no") or "", "存放櫃位", 50)
        category = _clean_text(data.get("category") or "", "主題分類", 10)
        valid_codes = {r["code"] for r in conn.execute("SELECT code FROM categories WHERE active = 1")}
        if category and category not in valid_codes:
            raise ApiError(400, "主題分類代碼不合法：{}".format(category))
        # 若未手動指定索書號但有選主題分類，自動產生 [代碼]-[注音]
        if not call_no and category:
            call_no = auto_call_no(category, title)
        isbn = _clean_text(data.get("isbn") or data.get("ISBN") or "", "ISBN", 32)
        publisher = _clean_publisher(_clean_text(data.get("publisher") or "", "出版社", 100))
        source = _clean_text(data.get("source") or "", "來源", 20)
        if source and source not in ("自購", "軍購", "捐贈", "英補", "署補"):
            raise ApiError(400, "來源必須是「自購／軍購／捐贈／英補／署補」")
        try:
            price = int(data.get("price") or 0)
        except (TypeError, ValueError):
            raise ApiError(400, "單價格式錯誤")
        if price < 0 or price > 10_000_000:
            raise ApiError(400, "單價需為 0–10,000,000 元")
        purchase_date = self._roc_date(data.get("purchaseDate"), "書籍購入日期")
        keeper = _clean_text(data.get("keeper") or "", "保管人", 50)
        confirm_note = _clean_text(data.get("confirmNote") or "", "確認", 200)
        inventory_date = self._roc_date(data.get("inventoryDate"), "盤點日期")
        scrap_date = self._roc_date(data.get("scrapDate"), "報廢日期")
        try:
            useful_life = int(data.get("usefulLife") or data.get("useful_life") or 1)
        except (TypeError, ValueError):
            useful_life = 1
        if useful_life < 0 or useful_life > 100:
            raise ApiError(400, "使用年限需為 0–100")
        quantity = 1  # 固定為 1（規格要求不可更改）
        total_amount = price * quantity  # 總金額 = 單價 × 數量
        status = None
        raw_status = data.get("status")
        if isinstance(raw_status, str) and raw_status.strip():
            status = raw_status.strip()
            if status not in ("在館", "借出", "遺失", "修繕中", "爭議中", "報廢"):
                raise ApiError(400, "請求狀態不合法，{}".format(status))

        conn.execute("BEGIN IMMEDIATE")
        was_insert = False
        try:
            row = conn.execute(
                "SELECT * FROM books WHERE barcode = ?", (barcode,)
            ).fetchone()
            if row:
                conn.execute(
                    "UPDATE books SET title = ?, asset_id = ?, call_no = ?, category = ?, isbn = ?, remarks = ?, publisher = ?, price = ?, quantity = ?, total_amount = ?, source = ?, purchase_date = ?, keeper = ?, confirm_note = ?, inventory_date = ?, scrap_date = ?, useful_life = ?, updated_at = ? "
                    "WHERE barcode = ?",
                    (title, asset, call_no, category, isbn, remarks, publisher, price, quantity, total_amount, source,
                     purchase_date, keeper, confirm_note, inventory_date, scrap_date, useful_life,
                     now_display(), barcode),
                )
                if status:
                    conn.execute(
                        "UPDATE books SET status = ? WHERE barcode = ?",
                        (status, barcode),
                    )
            else:
                conn.execute(
                    "INSERT INTO books (barcode, title, asset_id, status, remarks, call_no, category, isbn, publisher, price, quantity, total_amount, source, purchase_date, keeper, confirm_note, inventory_date, scrap_date, useful_life, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (barcode, title, asset, status or "在館", remarks, call_no, category, isbn,
                     publisher, price, quantity, total_amount, source, purchase_date, keeper,
                     confirm_note, inventory_date, scrap_date, useful_life,
                     now_display(), now_display()),
                )
                was_insert = True
            conn.execute("COMMIT")
        except Exception:
            safe_rollback(conn)
            raise
        self._audit(conn, token, "新增圖書" if was_insert else "編輯圖書",
                    target=barcode, detail=title)

        book = conn.execute(
            "SELECT * FROM books WHERE barcode = ?", (barcode,)
        ).fetchone()
        return self.send_json({"ok": True, "barcode": barcode, "book": book_json(book)})

    def api_book_renew(self, conn, barcode, token=None):
        row = conn.execute(
            "SELECT * FROM books WHERE barcode = ?", (barcode,)
        ).fetchone()
        if not row:
            raise ApiError(404, "找不到此圖書")
        if row["status"] != "借出" or not row["loaned_to"]:
            raise ApiError(400, "這本書目前未被借出")
        borrower = row["loaned_to"]
        # 依借閱人決定新到期日：老師（含有任何教師角色的同名帳號）→ 180 天，否則 7 天
        rows = conn.execute(
            "SELECT DISTINCT role FROM users WHERE active = 1 AND name = ?",
            (borrower,),
        ).fetchall()
        roles = {(r["role"] or "") for r in rows}
        is_teacher = "teacher" in roles or (row["loan_class"] or "").startswith("教職員")
        term_based = False
        if is_teacher:
            loan_days = int(get_setting(conn, "loan_days_teacher", "180"))
            member_type = "teacher"
            # 若已設定「老師借閱至學期末」且學期末尚未過去，續借直接沿用該學期末日
            term_end = get_setting(conn, "term_teacher_end", "")
            if term_end:
                try:
                    term_due = datetime.strptime(term_end, "%Y-%m-%d")
                    term_due = term_due.replace(hour=23, minute=59, second=59)
                    if term_due > datetime.now():
                        new_due = term_due.strftime("%Y/%m/%d %H:%M:%S")
                        term_based = True
                except ValueError:
                    pass
        else:
            loan_days = int(get_setting(conn, "loan_days_student", "7"))
            member_type = "student"
        if not term_based:
            new_due = (datetime.now() + timedelta(days=loan_days)).strftime("%Y/%m/%d %H:%M:%S")
        conn.execute(
            "UPDATE books SET due_at = ?, updated_at = ? WHERE barcode = ?",
            (new_due, now_display(), barcode),
        )
        self._audit(conn, token, "續借", target=barcode,
                    detail="{}（{}）到期日延長至 {}".format(row["title"] or "", borrower, new_due[:10]))
        book = conn.execute(
            "SELECT * FROM books WHERE barcode = ?", (barcode,)
        ).fetchone()
        return self.send_json({
            "ok": True,
            "book": book_json(book),
            "newDueAt": new_due,
            "loanDays": loan_days,
            "memberType": member_type,
            "termBased": term_based,
        })

    def api_barcode_next(self, conn, query):
        """依來源自動產生下一個圖書條碼：軍購 AK-000001、自購 BK-000001、英補 CK-000001、署補 DK-000001、捐贈 EK-000001。"""
        source = (query.get("source") or [""])[0].strip()
        prefix_map = {
            "軍購": "AK", "自購": "BK", "英補": "CK", "署補": "DK", "捐贈": "EK",
        }
        if source not in prefix_map:
            raise ApiError(400, "來源必須是「自購／軍購／捐贈／英補／署補」")
        prefix = prefix_map[source]
        # 找出該前綴目前最大的流水號
        max_num = 0
        pattern = prefix + "-%"
        for r in conn.execute(
            "SELECT barcode FROM books WHERE barcode LIKE ?", (pattern,)
        ):
            bc = r["barcode"] or ""
            # 取最後一段數字
            tail = bc.split("-")[-1]
            if tail.isdigit():
                num = int(tail)
                if num > max_num:
                    max_num = num
        next_num = max_num + 1
        return self.send_json({"ok": True, "barcode": "{}-{:06d}".format(prefix, next_num)})

    def api_categories_list(self, conn):
        rows = conn.execute(
            "SELECT * FROM categories ORDER BY sort_order, id"
        ).fetchall()
        return self.send_json({
            "categories": [
                {
                    "id": r["id"], "name": r["name"], "code": r["code"],
                    "color": r["color"], "sortOrder": r["sort_order"],
                    "active": bool(r["active"]),
                }
                for r in rows
            ],
        })

    def api_categories_upsert(self, conn):
        token = self.cookies().get("sid")
        data = self.read_json()
        name = _clean_text(data.get("name"), "分類名稱", 50, required=True)
        code = _clean_text(data.get("code"), "分類代碼", 10, required=True).upper()
        if not re.fullmatch(r"[A-Za-z]{1,2}", code):
            raise ApiError(400, "分類代碼需為 1–2 個英文字母")
        color = _clean_text(data.get("color") or "", "顏色", 20)
        try:
            sort_order = int(data.get("sortOrder") or 0)
        except (TypeError, ValueError):
            sort_order = 0
        active = 1 if data.get("active", True) else 0
        conn.execute("BEGIN IMMEDIATE")
        try:
            existing = conn.execute(
                "SELECT id FROM categories WHERE code = ?", (code,)
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE categories SET name = ?, color = ?, sort_order = ?, active = ?, updated_at = ? "
                    "WHERE code = ?",
                    (name, color, sort_order, active, now_display(), code),
                )
            else:
                conn.execute(
                    "INSERT INTO categories (name, code, color, sort_order, active, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (name, code, color, sort_order, active, now_display(), now_display()),
                )
            conn.execute("COMMIT")
        except Exception:
            safe_rollback(conn)
            raise
        self._audit(conn, token, "儲存主題分類", target=code,
                    detail="{}（{}）".format(name, code))
        return self.send_json({"ok": True, "code": code})

    def api_categories_delete(self, conn, code):
        token = self.cookies().get("sid")
        row = conn.execute(
            "SELECT id FROM categories WHERE code = ?", (code,)
        ).fetchone()
        if not row:
            raise ApiError(404, "找不到此主題分類")
        # 不得刪除尚有書籍採用的分類
        used = conn.execute(
            "SELECT COUNT(*) FROM books WHERE category = ?", (code,)
        ).fetchone()[0]
        if used:
            raise ApiError(409, "已有 {} 本書籍採用此分類，無法刪除".format(used))
        conn.execute("DELETE FROM categories WHERE code = ?", (code,))
        self._audit(conn, token, "刪除主題分類", target=code)
        return self.send_json({"ok": True})

    def api_category_by_barcode(self, conn, query):
        """依條碼查詢對應分類資訊（用於掃描條碼時自動顯示分類）。"""
        token = self.cookies().get("sid")
        require_permission(conn, token, "loan")

        barcode = (query.get("barcode") or [""])[0].strip()
        if not barcode:
            raise ApiError(400, "請提供條碼")

        row = conn.execute(
            "SELECT c.code, c.name, c.color FROM categories c "
            "JOIN books b ON b.category = c.code WHERE b.barcode = ?",
            (barcode,),
        ).fetchone()

        if not row:
            return self.send_json({
                "category": "",
                "categoryName": "",
                "color": "",
            })

        return self.send_json({
            "category": row["code"],
            "categoryName": row["name"],
            "color": row["color"],
        })

    def api_book_action(self, conn, barcode, action, token=None):
        if action not in ("scrap", "restore"):
            raise ApiError(404, "找不到動作：{}".format(action))

        row = conn.execute(
            "SELECT * FROM books WHERE barcode = ?", (barcode,)
        ).fetchone()
        if not row:
            raise ApiError(404, "找不到此圖書")

        if action == "scrap":
            conn.execute(
                "UPDATE books SET status = '報廢', loaned_to = NULL, loan_class = NULL, "
                "updated_at = ? WHERE barcode = ?",
                (now_display(), barcode),
            )
        else:
            conn.execute(
                "UPDATE books SET status = '在館', loaned_to = NULL, loan_class = NULL, "
                "updated_at = ? WHERE barcode = ?",
                (now_display(), barcode),
            )
        self._audit(conn, token, "報廢圖書" if action == "scrap" else "復原圖書",
                    target=barcode, detail=(row["title"] or ""))

        book = conn.execute(
            "SELECT * FROM books WHERE barcode = ?", (barcode,)
        ).fetchone()
        return self.send_json({"ok": True, "book": book_json(book)})

    def api_book_delete(self, conn, barcode, token=None):
        row = conn.execute(
            "SELECT * FROM books WHERE barcode = ?", (barcode,)
        ).fetchone()
        if not row:
            raise ApiError(404, "找不到此圖書")
        if row["status"] != "報廢":
            raise ApiError(409, "只有已報廢的圖書可以永久刪除")
        conn.execute("DELETE FROM books WHERE barcode = ?", (barcode,))
        self._audit(conn, token, "刪除圖書", target=barcode, detail=(row["title"] or ""))
        return self.send_json({"ok": True})

    def api_books_search(self, conn, query):
        keyword = ""
        for key in ("keyword", "q", "title", "isbn", "assetId", "barcode"):
            vals = query.get(key) or []
            if vals and vals[0].strip():
                keyword = vals[0].strip()
                break
        conditions = []
        params = []
        if keyword:
            conditions.append("(title LIKE ? OR asset_id LIKE ? OR barcode LIKE ? OR isbn LIKE ? OR remarks LIKE ?)")
            like = "%" + keyword + "%"
            params.extend([like, like, like, like, like])
        where_sql = (" WHERE " + " AND ".join(conditions)) if conditions else ""
        rows = conn.execute(
            "SELECT * FROM books" + where_sql + " ORDER BY barcode",
            params,
        ).fetchall()
        groups = {}
        reservation_counts = active_reservation_counts(conn)
        empty_reservation = {"reservationCount": 0, "reservationReady": False}
        for r in rows:
            key = (r["title"], r["asset_id"])
            if key not in groups:
                groups[key] = {"title": r["title"], "assetId": r["asset_id"], "callNo": r["call_no"] or "", "isbn": r["isbn"] or "", "publisher": r["publisher"] or "", "copies": []}
            copy = {
                "barcode": r["barcode"],
                "status": r["status"],
                "loanedTo": r["loaned_to"],
                "loanClass": r["loan_class"],
                "borrowCount": r["borrow_count"],
                "remarks": r["remarks"],
                "dueAt": r["due_at"],
            }
            copy.update(reservation_counts.get(r["barcode"], empty_reservation))
            groups[key]["copies"].append(copy)
        books = []
        for g in groups.values():
            copies = g["copies"]
            books.append({
                "title": g["title"],
                "assetId": g["assetId"],
                "callNo": g["callNo"],
                "isbn": g["isbn"],
                "publisher": g.get("publisher", ""),
                "copyCount": len(copies),
                "available": sum(1 for c in copies if c["status"] == "在館"),
                "reservationCount": sum(c["reservationCount"] for c in copies),
                "reservationReady": any(c["reservationReady"] for c in copies),
                "copies": copies,
            })
        return self.send_json({"books": books, "total": len(books)})

    def api_parse_xlsx(self):
        """前端上傳 xlsx（base64）→ 回傳第一張工作表的列陣列，供名單／圖書批次匯入使用。"""
        data = self.read_json(limit=MAX_BODY)
        import base64
        content = data.get("content") or ""
        if not isinstance(content, str) or not content:
            raise ApiError(400, "缺少檔案內容")
        try:
            raw = base64.b64decode(content)
            from openpyxl import load_workbook
            wb = load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
            ws = wb.worksheets[0]
            rows = []
            for row in ws.iter_rows(values_only=True):
                cells = ["" if v is None else str(v).strip() for v in row]
                if any(cells):
                    rows.append(cells)
            wb.close()
        except ApiError:
            raise
        except Exception:
            raise ApiError(400, "Excel 檔案無法解析，請確認是 .xlsx 格式")
        if len(rows) > 5000:
            raise ApiError(400, "單次最多 5000 列")
        return self.send_json({"rows": rows})

    def api_template_members_xlsx(self, conn):
        """規格 2.1：提供名單 Excel 範本（老師＝員工編號、學生＝學號 a01…）。"""
        from openpyxl import Workbook
        from openpyxl.styles import Font

        wb = Workbook()
        ws = wb.active
        ws.title = "老師名單"
        ws.append(["員工編號", "姓名", "班級（可留空）", "角色", "學年"])
        ws.append(["T001", "（範例）王老師", "太陽班", "teacher", "115"])
        for cell in ws[1]:
            cell.font = Font(bold=True)
        ws2 = wb.create_sheet("學生名單")
        ws2.append(["學號", "姓名", "班級", "角色", "學年"])
        ws2.append(["a01", "（範例）林小明", "太陽班", "student", "115"])
        for cell in ws2[1]:
            cell.font = Font(bold=True)
        ws3 = wb.create_sheet("填寫說明")
        for line in [
            "1. 老師名單：每學年以「員工編號」為帳號（如 T001），姓名請填真實稱呼。",
            "2. 學生名單：每學年重新編班後重新編號（如 a01、a02…），第一碼為小寫英文字母＋兩碼數字。",
            "3. 「班級」需與系統「班級清單」完全一致，否則該列會被略過。",
            "4. 角色填 teacher 或 student；留空則依工作表判斷（老師名單＝teacher，學生名單＝student）。",
            "5. 完成後請另存為 CSV（UTF-8）或直接將工作表貼入名單批次匯入。",
        ]:
            ws3.append([line])
        buf = io.BytesIO()
        wb.save(buf)
        self.send_xlsx(buf.getvalue(), "名單匯入範本.xlsx")

    def api_template_books_xlsx(self, conn):
        """規格 4.1：圖書資料 Excel 範本（含 10 個財產欄位）。"""
        from openpyxl import Workbook
        from openpyxl.styles import Font

        wb = Workbook()
        ws = wb.active
        ws.title = "圖書匯入"
        headers = ["條碼", "書名", "財產編號", "出版社", "單價", "ISBN", "存放櫃位",
                   "來源", "書籍購入日期", "保管人", "確認", "盤點日期", "備註"]
        ws.append(headers)
        ws.append(["B0001", "（範例）好餓的毛毛蟲", "圖0001", "上誼", "280",
                   "9789577624505", "注01", "自購", "115/05/16", "總務處", "", "", ""])
        for cell in ws[1]:
            cell.font = Font(bold=True)
        ws2 = wb.create_sheet("填寫說明")
        for line in [
            "1. 條碼必填且不可重複（同條碼視為同一本書的更新）；書名必填。",
            "2. 來源限填：自購／軍購／捐贈／英補／署補（或留空）。",
            "3. 日期欄位使用民國年格式，如 115/05/16。",
            "4. 單價為整數元；數量固定為 1，不需填寫。",
            "5. 報廢日期僅在書籍報廢時填寫。",
        ]:
            ws2.append([line])
        buf = io.BytesIO()
        wb.save(buf)
        self.send_xlsx(buf.getvalue(), "圖書匯入範本.xlsx")

    def api_member_by_barcode(self, conn, barcode):
        row = conn.execute(
            "SELECT id, name, class_id, role FROM users WHERE active = 1 AND (barcode = ? OR username = ?)",
            (barcode, barcode),
        ).fetchone()
        if not row:
            raise ApiError(404, "找不到對應的成員條碼：{}".format(barcode))
        class_name = ""
        if row["class_id"]:
            crow = conn.execute(
                "SELECT name FROM classes WHERE id = ?", (row["class_id"],)
            ).fetchone()
            class_name = crow["name"] if crow else ""
        member_type = "teacher" if row["role"] == "teacher" else "student"
        return self.send_json({
            "ok": True,
            "barcode": barcode,
            "userName": row["name"],
            "className": class_name,
            "memberType": member_type,
        })

    def api_member_search(self, conn, query):
        """借還書頁搜尋成員：姓名／帳號／Email／條碼，僅需借還書權限。"""
        keyword = (query.get("q") or [""])[0].strip()
        if not keyword:
            return self.send_json({"ok": True, "matches": []})
        if len(keyword) > 50:
            raise ApiError(400, "搜尋字串過長")

        like = "%{}%".format(keyword)
        rows = conn.execute(
            "SELECT u.id, u.name, u.username, u.email, u.barcode, u.role, u.class_id, "
            "c.name AS class_name "
            "FROM users u LEFT JOIN classes c ON c.id = u.class_id "
            "WHERE u.active = 1 AND (u.name LIKE ? OR u.username LIKE ? "
            "OR u.email LIKE ? OR u.barcode LIKE ?) "
            "ORDER BY CASE WHEN u.name = ? OR u.username = ? OR u.email = ? OR u.barcode = ? "
            "THEN 0 ELSE 1 END, "
            "CASE WHEN u.class_id IS NULL THEN 1 ELSE 0 END, "
            "c.sort_order, c.id, u.id LIMIT 10",
            (like, like, like, like, keyword, keyword, keyword, keyword),
        ).fetchall()
        matches = [
            {
                "id": r["id"],
                "name": r["name"] or "",
                "username": r["username"] or "",
                "email": r["email"] or "",
                "barcode": r["barcode"] or "",
                "className": r["class_name"] or "",
                "memberType": "teacher" if (r["role"] or "") == "teacher" else "student",
            }
            for r in rows
        ]
        return self.send_json({"ok": True, "matches": matches})

    def api_members_import(self, conn, token):
        data = self.read_json()
        raw = data.get("members")
        if isinstance(raw, dict):
            raw = raw.get("list") or raw.get("items") or []
        if not isinstance(raw, list):
            raise ApiError(400, "批次匯入格式錯誤：members 需為陣列")

        imported = 0
        for item in raw:
            if not isinstance(item, dict):
                continue
            name = _clean_text(item.get("name"), "姓名", 50)
            class_name = _clean_text(item.get("className") or item.get("class") or item.get("班級") or "", "班級", 50)
            member_type = _clean_text(item.get("memberType") or item.get("type") or "", "類型", 20)
            member_id = _clean_text(
                item.get("id") or item.get("barcode") or item.get("employeeId")
                or item.get("studentId") or item.get("學號") or item.get("員工編號") or "",
                "成員編號／條碼", 30,
            )
            if not name or not class_name:
                continue
            row = conn.execute(
                "SELECT id FROM classes WHERE name = ? AND active = 1", (class_name,)
            ).fetchone()
            if not row:
                continue
            exists = conn.execute(
                "SELECT 1 FROM users WHERE class_id = ? AND name = ?",
                (row["id"], name),
            ).fetchone()
            ensure_member_user(conn, row["id"], name, flags=(0, 0, 0, 0, 0), barcode=member_id)
            # 學年：若匯入資料有提供則更新
            sy_raw = item.get("schoolYear") or item.get("school_year") or item.get("學年")
            if sy_raw is not None and str(sy_raw).strip():
                sy = _clean_text(str(sy_raw), "學年", 10)
                if sy and re.match(r'^\d{2,3}$', sy):
                    # 找到對應 user id
                    urow = conn.execute(
                        "SELECT id FROM users WHERE class_id = ? AND name = ? ORDER BY id DESC LIMIT 1",
                        (row["id"], name),
                    ).fetchone()
                    if urow:
                        conn.execute("UPDATE users SET school_year = ? WHERE id = ?", (sy, urow["id"]))
            if not exists:
                imported += 1
        self._audit(conn, token, "批次匯入成員",
                    detail="匯入 {} 筆／總數 {}".format(imported, len(raw)))
        return self.send_json({"ok": True, "imported": imported, "total": len(raw)})

    def api_member_add(self, conn, token):
        data = self.read_json()
        name = _clean_text(data.get("name"), "姓名", 50, required=True)

        raw_role = _clean_text(data.get("role") or "", "角色", 20)
        if raw_role and raw_role not in ("admin", "root", "teacher", "student"):
            raise ApiError(400, "角色不合法")

        if data.get("staff"):
            require_admin(conn, token)
            username = next_username(conn)
            email = _clean_text(data.get("email") or "", "Email", 254)
            is_admin_role = (raw_role or "teacher") in ("admin", "root")
            cursor = conn.execute(
                "INSERT INTO users (username, name, password, role, class_id, email, active, "
                "school_year, can_loan, can_member, can_book, can_config, can_report) "
                "VALUES (?, ?, ?, ?, NULL, ?, 1, ?, ?, ?, ?, ?, ?)",
                (
                    username, name, hash_password(DEFAULT_PASSWORD), raw_role or "teacher", email,
                    _clean_text(data.get("schoolYear") or data.get("school_year") or data.get("學年") or "115", "學年", 10) or "115",
                    1 if (is_admin_role or data.get("canLoan", True)) else 0,
                    1 if (is_admin_role or data.get("canMember")) else 0,
                    1 if (is_admin_role or data.get("canBook")) else 0,
                    1 if (is_admin_role or data.get("canConfig")) else 0,
                    1 if (is_admin_role or data.get("canReport")) else 0,
                ),
            )
            self._audit(conn, token, "新增教職員帳號", target=username,
                        detail="{}｜角色 {}".format(name, raw_role or "teacher"))
            return self.send_json({
                "ok": True,
                "memberDB": build_state(conn)["memberDB"],
                "account": {"id": cursor.lastrowid, "username": username},
            })

        class_name = _clean_text(data.get("className"), "班級", 50, required=True)
        row = conn.execute(
            "SELECT id FROM classes WHERE name = ? AND active = 1", (class_name,)
        ).fetchone()
        if not row:
            raise ApiError(404, "找不到班級：{}".format(class_name))
        member_flags = (
            1 if data.get("canLoan", False) else 0,
            1 if data.get("canMember") else 0,
            1 if data.get("canBook") else 0,
            1 if data.get("canConfig") else 0,
            1 if data.get("canReport") else 0,
        )
        user_id = ensure_member_user(conn, row["id"], name, member_flags)
        if raw_role and raw_role != "student":
            conn.execute("UPDATE users SET role = ? WHERE id = ?", (raw_role, user_id))
        if "schoolYear" in data or "school_year" in data or "學年" in data:
            sy = _clean_text(data.get("schoolYear") or data.get("school_year") or data.get("學年") or "115", "學年", 10) or "115"
            if sy and not re.match(r'^\d{2,3}$', sy):
                raise ApiError(400, "學年格式錯誤（例如 115）")
            conn.execute("UPDATE users SET school_year = ? WHERE id = ?", (sy, user_id))
        account = conn.execute(
            "SELECT username FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        self._audit(conn, token, "新增成員", target=name,
                    detail="{}班（帳號 {}）".format(class_name,
                        account["username"] if account else ""))
        account = conn.execute(
            "SELECT username FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        return self.send_json({
            "ok": True,
            "memberDB": build_state(conn)["memberDB"],
            "account": {"id": user_id, "username": account["username"] if account else ""},
        })

    def api_books_import(self, conn, token):
        data = self.read_json()
        raw = data.get("books")
        if isinstance(raw, dict):
            raw = raw.get("list") or raw.get("items") or []
        if not isinstance(raw, list):
            raise ApiError(400, "批次匯入格式錯誤：books 需為陣列")

        imported = 0
        for item in raw:
            if not isinstance(item, dict):
                continue
            barcode = _clean_text(item.get("barcode"), "條碼", 128)
            title = _clean_text(item.get("title"), "書名", 200)
            asset_id = _clean_text(item.get("assetId") or item.get("財產編號") or "", "財產編號", 64)
            isbn = _clean_text(item.get("isbn") or item.get("ISBN") or item.get("國際書號") or "", "ISBN", 32)
            status = _clean_text(item.get("status") or "在館", "狀態", 20) or "在館"
            publisher = _clean_publisher(_clean_text(item.get("publisher") or item.get("出版社") or "", "出版社", 100))
            source = _clean_text(item.get("source") or item.get("來源") or "", "來源", 20)
            purchase_date = self._roc_date(item.get("purchaseDate") or item.get("書籍購入日期") or item.get("購入日期") or "", "書籍購入日期")
            keeper = _clean_text(item.get("keeper") or item.get("保管人") or "", "保管人", 50)
            confirm_note = _clean_text(item.get("confirmNote") or item.get("確認") or "", "確認", 200)
            inventory_date = self._roc_date(item.get("inventoryDate") or item.get("盤點日期") or "", "盤點日期")
            try:
                price = int(item.get("price") or item.get("單價") or 0)
            except (TypeError, ValueError):
                price = 0
            try:
                useful_life = int(item.get("usefulLife") or item.get("useful_life") or item.get("使用年限") or 1)
            except (TypeError, ValueError):
                useful_life = 1
            if useful_life < 0 or useful_life > 100:
                useful_life = 1
            if not barcode or not title:
                continue
            conn.execute(
                "INSERT INTO books (barcode, title, asset_id, status, remarks, isbn, publisher, source, price, purchase_date, keeper, confirm_note, inventory_date, useful_life, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(barcode) DO UPDATE SET title = excluded.title, asset_id = excluded.asset_id, isbn = excluded.isbn, status = excluded.status, publisher = excluded.publisher, source = excluded.source, price = excluded.price, purchase_date = excluded.purchase_date, keeper = excluded.keeper, confirm_note = excluded.confirm_note, inventory_date = excluded.inventory_date, useful_life = excluded.useful_life, updated_at = excluded.updated_at",
                (barcode, title, asset_id, status, "", isbn, publisher, source, price,
                 purchase_date, keeper, confirm_note, inventory_date, useful_life,
                 now_display(), now_display()),
            )
            imported += 1
        self._audit(conn, token, "批次匯入圖書",
                    detail="匯入 {} 筆／總數 {}".format(imported, len(raw)))
        return self.send_json({"ok": True, "imported": imported, "total": len(raw)})

    def api_member_delete(self, conn, query, token=None):
        class_name = _clean_text(query.get("className", [""])[0], "班級", 50, required=True)
        name = _clean_text(query.get("name", [""])[0], "姓名", 50, required=True)
        # 不直接刪除帳號：改為停用，保留密碼、Email 與歷史；日後重新加入可恢復。
        ids = [
            r["id"]
            for r in conn.execute(
                "SELECT u.id FROM users u JOIN classes c ON c.id = u.class_id "
                "WHERE u.name = ? AND c.name = ?",
                (name, class_name),
            )
        ]
        for user_id in ids:
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        conn.execute(
            "UPDATE users SET active = 0, updated_at = datetime('now', 'localtime') "
            "WHERE id IN (SELECT u.id FROM users u JOIN classes c ON c.id = u.class_id "
            "WHERE u.name = ? AND c.name = ?)",
            (name, class_name),
        )
        self._audit(conn, token, "停用成員", target=name,
                    detail="{}班｜停用帳號 {} 個".format(class_name, len(ids)))
        return self.send_json({"ok": True, "memberDB": build_state(conn)["memberDB"]})

    def api_classes(self, conn, token=None):
        data = self.read_json()
        raw = data.get("classes")
        if not isinstance(raw, list):
            raise ApiError(400, "班級清單格式錯誤")

        classes = []
        for item in raw:
            name = _clean_text(item, "班級名稱", 50)
            if name and name not in classes:
                classes.append(name)
        if not classes:
            raise ApiError(400, "班級清單不可空白")
        if len(classes) > 100:
            raise ApiError(400, "班級數量過多")

        conn.execute("BEGIN IMMEDIATE")
        try:
            existing = {
                r["name"]: r["id"]
                for r in conn.execute("SELECT id, name FROM classes")
            }
            for i, name in enumerate(classes):
                if name in existing:
                    conn.execute(
                        "UPDATE classes SET sort_order = ?, active = 1 WHERE id = ?",
                        (i, existing[name]),
                    )
                else:
                    conn.execute(
                        "INSERT INTO classes (name, sort_order, active) VALUES (?, ?, 1)",
                        (name, i),
                    )
            for name, class_id in existing.items():
                if name not in classes:
                    conn.execute(
                        "UPDATE classes SET active = 0 WHERE id = ?", (class_id,)
                    )
            conn.execute("COMMIT")
        except Exception:
            safe_rollback(conn)
            raise

        self._audit(conn, token, "修改班級清單",
                    detail="班級 {} 個：{}".format(len(classes), "、".join(classes[:12]) + ("…" if len(classes) > 12 else "")))
        return self.send_json({"ok": True, **build_state(conn)})

    def api_profile_get(self, conn, token):
        session = conn.execute(
            "SELECT user_id FROM sessions WHERE token = ?", (token,)
        ).fetchone()
        if not session:
            raise ApiError(401, "請先登入")
        if session["user_id"] is None:
            email = get_setting(conn, "admin_recovery_email", "")
            return self.send_json({
                "sharedAdmin": True,
                "username": "admin",
                "name": "",
                "email": email or "",
                "role": "admin",
            })
        row = conn.execute(
            "SELECT username, name, email, role FROM users WHERE id = ? AND active = 1",
            (session["user_id"],),
        ).fetchone()
        if not row:
            raise ApiError(404, "找不到帳號")
        return self.send_json({
            "sharedAdmin": False,
            "username": row["username"],
            "name": row["name"] or "",
            "email": row["email"] or "",
            "role": row["role"] or "teacher",
        })

    def api_profile_put(self, conn, token):
        data = self.read_json()
        session = conn.execute(
            "SELECT user_id FROM sessions WHERE token = ?", (token,)
        ).fetchone()
        if not session:
            raise ApiError(401, "請先登入")

        if session["user_id"] is None:
            # 共用管理員：僅允許修改密碼（沿用既有邏輯）
            password = data.get("password")
            if password is None or (isinstance(password, str) and not password.strip()):
                raise ApiError(400, "共用管理員僅能修改密碼，請輸入新密碼")
            if not isinstance(password, str) or len(password) < 4:
                raise ApiError(400, "密碼至少需 4 個字元")
            if len(password) > 128:
                raise ApiError(400, "密碼過長")
            confirm = data.get("confirm") or data.get("confirmPassword")
            if confirm is not None and confirm != password:
                raise ApiError(400, "兩次輸入的密碼不一致")
            hashed = hash_password(password)
            conn.execute(
                "UPDATE settings SET value = ? WHERE key = 'admin_password'",
                (hashed,),
            )
            conn.execute("DELETE FROM sessions WHERE token != ?", (token,))
            audit_id, audit_name = session_actor(conn, token)
            log_audit(conn, "修改密碼", audit_id, audit_name,
                      detail="共用管理員", ip=self.client_address[0])
            return self.send_json({"ok": True, "passwordChanged": True})

        user_id = session["user_id"]
        row = conn.execute(
            "SELECT username, name, email, role FROM users WHERE id = ? AND active = 1",
            (user_id,),
        ).fetchone()
        if not row:
            raise ApiError(404, "找不到帳號")

        name = data.get("name", row["name"])
        if name is None:
            name = row["name"]
        name = _clean_text(name, "姓名", 50, required=False)
        email = data.get("email", row["email"])
        if email is None:
            email = row["email"]
        email = (email or "").strip()
        if email and ("@" not in email or "." not in email.split("@")[-1]):
            raise ApiError(400, "Email 格式不正確")

        password = data.get("password")
        password_changed = False
        if isinstance(password, str) and password.strip():
            if len(password) < 4:
                raise ApiError(400, "密碼至少需 4 個字元")
            if len(password) > 128:
                raise ApiError(400, "密碼過長")
            confirm = data.get("confirm") or data.get("confirmPassword")
            if confirm is not None and confirm != password:
                raise ApiError(400, "兩次輸入的密碼不一致")
            hashed = hash_password(password)
            conn.execute(
                "UPDATE users SET password = ?, updated_at = datetime('now', 'localtime') WHERE id = ?",
                (hashed, user_id),
            )
            conn.execute(
                "DELETE FROM sessions WHERE user_id = ? AND token != ?",
                (user_id, token),
            )
            password_changed = True

        conn.execute(
            "UPDATE users SET name = ?, email = ?, updated_at = datetime('now', 'localtime') WHERE id = ?",
            (name, email, user_id),
        )
        audit_id, audit_name = session_actor(conn, token)
        log_audit(conn, "修改個人資料", audit_id, audit_name,
                  detail="姓名／Email" + ("／密碼" if password_changed else ""),
                  ip=self.client_address[0])
        return self.send_json({
            "ok": True,
            "name": name,
            "email": email,
            "passwordChanged": password_changed,
        })

    def api_password(self, conn, token):
        data = self.read_json()
        password = data.get("password")
        if not isinstance(password, str) or len(password) < 4:
            raise ApiError(400, "密碼至少需 4 個字元")
        if len(password) > 128:
            raise ApiError(400, "密碼過長")

        session = conn.execute(
            "SELECT user_id FROM sessions WHERE token = ?", (token,)
        ).fetchone()
        if not session:
            raise ApiError(401, "請先登入")
        hashed = hash_password(password)
        if session["user_id"] is None:
            # 共用管理員：改 settings 的管理密碼
            conn.execute(
                "UPDATE settings SET value = ? WHERE key = 'admin_password'",
                (hashed,),
            )
            conn.execute("DELETE FROM sessions WHERE token != ?", (token,))
        else:
            # 個別帳號：只改自己的密碼，不影響共用管理員
            conn.execute(
                "UPDATE users SET password = ?, updated_at = datetime('now', 'localtime') WHERE id = ?",
                (hashed, session["user_id"]),
            )
            conn.execute(
                "DELETE FROM sessions WHERE user_id = ? AND token != ?",
                (session["user_id"], token),
            )
        self._audit(conn, token, "修改密碼",
                    detail=("共用管理員密碼已變更" if session["user_id"] is None
                            else "個人密碼已變更"))
        return self.send_json({"ok": True})

    def api_update_check(self, conn):
        local = ""
        try:
            local = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=BASE_DIR, stderr=subprocess.STDOUT
            ).decode().strip()
        except Exception:
            local = "unknown"
        remote = ""
        try:
            out = subprocess.check_output(
                ["git", "ls-remote", "origin", "main"], cwd=BASE_DIR,
                stderr=subprocess.STDOUT, timeout=30,
            ).decode().strip()
            # output: "<sha>\trefs/heads/main"
            remote = out.split()[0] if out.split() else ""
        except Exception as e:
            raise ApiError(502, "無法連線 GitHub：{}".format(str(e)[:200]))
        has_update = bool(remote and local and remote != local)
        return self.send_json({
            "ok": True, "local": local[:7], "remote": remote[:7],
            "hasUpdate": has_update,
        })

    def api_update_status(self, conn, token):
        local = ""
        try:
            local = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=BASE_DIR, stderr=subprocess.STDOUT
            ).decode().strip()
        except Exception:
            local = ""
        available = get_setting(conn, "update_available", "0") == "1"
        remote = get_setting(conn, "update_remote_sha", "")
        checked = get_setting(conn, "update_last_check", "")
        # 若尚未檢查過，立即執行一次
        if not checked:
            _do_update_check()
            available = get_setting(conn, "update_available", "0") == "1"
            remote = get_setting(conn, "update_remote_sha", "")
            checked = get_setting(conn, "update_last_check", "")
        return self.send_json({
            "ok": True, "hasUpdate": available, "local": local[:7],
            "remote": remote[:7] if remote else "", "checkedAt": checked,
        })

    def api_update_apply(self, conn, token):
        import threading, time
        # 先 git pull
        try:
            out = subprocess.check_output(
                ["git", "pull", "origin", "main"], cwd=BASE_DIR,
                stderr=subprocess.STDOUT, timeout=120,
            ).decode()
        except subprocess.CalledProcessError as e:
            raise ApiError(500, "git pull 失敗：{}".format(e.output.decode()[:300]))
        except Exception as e:
            raise ApiError(500, "更新失敗：{}".format(e))

        # 排程重啟：等回應送回後再 kill + 重啟（由獨立 shell 處理，避免 Python 程序自我終止）
        def _restart():
            time.sleep(2)
            try:
                srv_host, srv_port = self.server.server_address
                srv_host = srv_host or "0.0.0.0"
                script = (
                    "sleep 2; "
                    "PIDS=$(lsof -iTCP:{port} -sTCP:LISTEN -t -n -P 2>/dev/null); "
                    "for p in $PIDS; do kill $p 2>/dev/null; done; "
                    "sleep 2; "
                    "cd {base} && nohup {py} server.py --host {host} --port {port} >> data/server.log 2>&1 &"
                ).format(base=BASE_DIR, host=srv_host, port=int(srv_port), py=sys.executable)
                subprocess.Popen(
                    ["bash", "-c", script],
                    cwd=BASE_DIR, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
            except Exception:
                pass

        threading.Thread(target=_restart, daemon=True).start()
        return self.send_json({"ok": True, "message": "更新完成，伺服器即將重啟…", "detail": out[:500]})

    def api_password_reset(self, conn):
        data = self.read_json()
        admin_password = data.get("adminPassword") or data.get("password")
        new_password = data.get("newPassword") or data.get("password")
        if not isinstance(admin_password, str) or not isinstance(new_password, str):
            raise ApiError(400, "請提供管理密碼與新密碼")
        if len(new_password) < 4 or len(new_password) > 128:
            raise ApiError(400, "新密碼至少需 4 個字元")
        row = conn.execute("SELECT value FROM settings WHERE key = 'admin_password'").fetchone()
        if not row or not verify_password(admin_password, row["value"]):
            raise ApiError(401, "管理密碼錯誤")
        conn.execute("UPDATE settings SET value = ? WHERE key = 'admin_password'", (hash_password(new_password),))
        conn.execute("DELETE FROM sessions")
        return self.send_json({"ok": True})

    # ------------------------------------------------------------------
    # 忘記密碼／救援
    # ------------------------------------------------------------------

    def api_recovery_info(self, conn, query):
        username = (query.get("username") or [""])[0].strip()
        target = target_email(conn, username)
        email = target[2] if target else ""
        return self.send_json({
            "hasEmail": bool(email),
            "maskedEmail": mask_email(email),
            "smtpConfigured": smtp_configured(conn),
            "localRecoveryAvailable": bool(read_recovery_code()),
        })

    def api_forgot_request(self, conn):
        ip = self.client_address[0]
        rate_limit("forgot-request", ip, 5)
        data = self.read_json()
        username = _clean_text(data.get("username") or "", "帳號", 50)
        target = target_email(conn, username)
        if not target:
            raise ApiError(400, "查無此帳號，或帳號已停用")
        target_key, _target_id, email, label = target
        if not valid_email(email):
            raise ApiError(400, "此帳號尚未設定 Email，請聯絡管理員設定，或改用本機復原碼")
        if not smtp_configured(conn):
            raise ApiError(503, "尚未設定 SMTP 寄件服務，請管理員至「系統設定 → 密碼救援」填寫，或改用本機復原碼")

        code = "{:06d}".format(secrets.randbelow(1_000_000))
        now = time.time()
        conn.execute(
            "UPDATE password_resets SET used = 1 WHERE target_key = ? AND used = 0",
            (target_key,),
        )
        cursor = conn.execute(
            "INSERT INTO password_resets "
            "(target_key, target_email, code_hash, created_at, expires_at, requester_ip) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                target_key,
                email,
                hash_password(code),
                now,
                now + RESET_CODE_TTL,
                ip,
            ),
        )
        try:
            send_recovery_email(conn, email, code, label)
        except Exception:
            conn.execute("DELETE FROM password_resets WHERE id = ?", (cursor.lastrowid,))
            raise

        log_audit(conn, "申請密碼救援", None, label or username,
                  target=username, detail="已寄出驗證碼", ip=ip)
        return self.send_json({
            "ok": True,
            "maskedEmail": mask_email(email),
            "expiresIn": RESET_CODE_TTL,
        })

    def api_forgot_verify(self, conn):
        ip = self.client_address[0]
        rate_limit("forgot-verify", ip, 10)
        data = self.read_json()
        username = _clean_text(data.get("username") or "", "帳號", 50)
        code = str(data.get("code") or "").strip()
        new_password = data.get("newPassword") or data.get("password")
        if len(code) != 6 or not code.isdigit():
            raise ApiError(400, "請輸入 6 位數驗證碼")
        if not isinstance(new_password, str) or len(new_password) < 4:
            raise ApiError(400, "新密碼至少需 4 個字元")
        if len(new_password) > 128:
            raise ApiError(400, "新密碼過長")

        target = target_email(conn, username)
        if not target:
            raise ApiError(400, "驗證碼錯誤或已失效，請重新取得")
        target_key, target_id, _email, _label = target
        now = time.time()
        row = conn.execute(
            "SELECT * FROM password_resets WHERE target_key = ? AND used = 0 "
            "ORDER BY id DESC LIMIT 1",
            (target_key,),
        ).fetchone()
        if not row or row["expires_at"] < now:
            raise ApiError(400, "驗證碼已失效，請重新取得")
        if row["attempts"] >= RESET_MAX_ATTEMPTS:
            conn.execute("UPDATE password_resets SET used = 1 WHERE id = ?", (row["id"],))
            raise ApiError(429, "驗證碼嘗試次數過多，請重新取得")

        conn.execute("UPDATE password_resets SET attempts = attempts + 1 WHERE id = ?", (row["id"],))
        if not verify_password(code, row["code_hash"]):
            raise ApiError(400, "驗證碼錯誤")

        hashed = hash_password(new_password)
        if target_key == "admin":
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES ('admin_password', ?)",
                (hashed,),
            )
        else:
            conn.execute(
                "UPDATE users SET password = ?, updated_at = datetime('now', 'localtime') WHERE id = ?",
                (hashed, target_id),
            )
        conn.execute("UPDATE password_resets SET used = 1 WHERE target_key = ? AND used = 0", (target_key,))
        conn.execute("DELETE FROM sessions")
        clear_rate_limit("forgot-verify", ip)
        log_audit(conn, "密碼救援重設", target_id if target_key != "admin" else None,
                  _label or username, target=username,
                  detail="密碼已重設（電子郵件驗證碼）", ip=ip)
        return self.send_json({"ok": True})

    # ------------------------------------------------------------------
    # 離線安全提問（3.3）：無 Email/SMTP 時的密碼救援備援機制
    # ------------------------------------------------------------------
    DEFAULT_SECURITY_QUESTIONS = [
        "開園日期是哪一天？",
        "園長姓名是什麼？",
        "你寵物的名字是什麼？",
        "你出生的城市是哪裡？",
        "你最好的朋友的名字是什麼？",
        "你母親的娘家姓氏是什麼？",
        "你國小就讀的學校名稱是什麼？",
    ]

    def api_security_question_get(self, conn, query):
        """取得使用者的安全提問題目。
        已登入時自動使用 session 使用者；未登入時依 query username 查詢（公開端點，供忘記密碼使用）。
        不回傳答案。
        """
        token = self.cookies().get("sid")
        sess = conn.execute(
            "SELECT s.user_id FROM sessions s WHERE s.token = ? AND s.expires_at >= ?",
            (token, time.time()),
        ).fetchone()
        if sess and sess["user_id"] is not None:
            user_id = sess["user_id"]
            user = conn.execute(
                "SELECT security_question, security_question_2 FROM users WHERE id = ? AND active = 1",
                (user_id,),
            ).fetchone()
        elif sess and sess["user_id"] is None:
            # 共用管理員：無個人安全提問
            return self.send_json({"hasQuestion": False, "question": ""})
        else:
            username = (query.get("username") or [""])[0].strip()
            if not username:
                raise ApiError(400, "請提供帳號")
            user = conn.execute(
                "SELECT security_question, security_question_2 FROM users WHERE (username = ? OR name = ?) AND active = 1 ORDER BY id LIMIT 1",
                (username, username),
            ).fetchone()
        if not user:
            raise ApiError(404, "查無此啟用中的使用者")
        return self.send_json({
            "hasQuestion": bool(user["security_question"]),
            "question": user["security_question"] or "",
            "hasQuestion2": bool(user["security_question_2"]),
            "question2": user["security_question_2"] or "",
        })

    def api_security_question_put(self, conn):
        """設定安全提問題目與答案（需登入）。"""
        token = self.cookies().get("sid")
        row = conn.execute(
            "SELECT s.user_id FROM sessions s WHERE s.token = ? AND s.expires_at >= ?",
            (token, time.time()),
        ).fetchone()
        if not row or row["user_id"] is None:
            raise ApiError(401, "請先登入")
        user_id = row["user_id"]

        data = self.read_json()
        question = _clean_text(data.get("securityQuestion") or "", "安全提問", 200)
        answer = _clean_text(data.get("securityAnswer") or "", "安全提問答案", 100)
        question2 = _clean_text(data.get("securityQuestion2") or "", "第二個安全提問", 200)
        answer2 = _clean_text(data.get("securityAnswer2") or "", "第二個安全提問答案", 100)
        if not question or not answer or not question2 or not answer2:
            raise ApiError(400, "兩個提問與答案皆不可空白")
        if question not in self.DEFAULT_SECURITY_QUESTIONS or question2 not in self.DEFAULT_SECURITY_QUESTIONS:
            raise ApiError(400, "請從系統提供的提問中選擇")
        if question == question2:
            raise ApiError(400, "兩個安全提問不可相同")
        conn.execute(
            "UPDATE users SET security_question = ?, security_answer_hash = ?, security_question_2 = ?, security_answer_hash_2 = ?, updated_at = datetime('now', 'localtime') WHERE id = ?",
            (question, hash_password(answer), question2, hash_password(answer2), user_id),
        )
        self._audit(conn, token, "設定安全提問", target=str(user_id),
                    detail="已設定離線安全提問救援")
        return self.send_json({"ok": True})

    def api_forgot_security_verify(self, conn):
        """驗證安全提問答案並重設密碼（離線救援，不需 Email）。"""
        ip = self.client_address[0]
        rate_limit("forgot-security", ip, 5)
        data = self.read_json()
        username = _clean_text(data.get("username") or "", "帳號", 50)
        question = _clean_text(data.get("securityQuestion") or "", "安全提問", 200)
        answer = _clean_text(data.get("securityAnswer") or "", "安全提問答案", 100)
        question2 = _clean_text(data.get("securityQuestion2") or "", "第二個安全提問", 200)
        answer2 = _clean_text(data.get("securityAnswer2") or "", "第二個安全提問答案", 100)
        new_password = data.get("newPassword") or data.get("password")
        if not username:
            raise ApiError(400, "請輸入帳號")
        if not question or not answer or not question2 or not answer2:
            raise ApiError(400, "兩個提問與答案皆不可空白")
        if not isinstance(new_password, str) or len(new_password) < 4:
            raise ApiError(400, "新密碼至少需 4 個字元")
        if len(new_password) > 128:
            raise ApiError(400, "新密碼過長")

        user = conn.execute(
            "SELECT * FROM users WHERE (username = ? OR name = ?) AND active = 1 ORDER BY id LIMIT 1",
            (username, username),
        ).fetchone()
        if not user:
            raise ApiError(400, "查無此啟用中的使用者")
        if not user["security_question"] or not user["security_question_2"]:
            raise ApiError(400, "此帳號尚未設定兩個安全提問，請先登入後設定，或改用其他救援方式")
        if user["security_question"] != question or user["security_question_2"] != question2:
            raise ApiError(400, "安全提問題目不符，請確認後再試")
        if (not verify_password(answer, user["security_answer_hash"])
                or not verify_password(answer2, user["security_answer_hash_2"])):
            raise ApiError(400, "安全提問答案錯誤")

        hashed = hash_password(new_password)
        conn.execute(
            "UPDATE users SET password = ?, updated_at = datetime('now', 'localtime') WHERE id = ?",
            (hashed, user["id"]),
        )
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))
        clear_rate_limit("forgot-security", ip)
        log_audit(conn, "密碼救援重設（安全提問）", user["id"], user["name"] or username,
                  target=username, detail="以離線安全提問重設密碼", ip=ip)
        return self.send_json({"ok": True})

    def api_recovery_code(self, conn):
        ip = self.client_address[0]
        rate_limit("recovery-code", ip, 10)
        data = self.read_json()
        code = str(data.get("code") or "").strip()
        new_password = data.get("newPassword") or data.get("password")
        if not code:
            raise ApiError(400, "請輸入本機復原碼")
        if not isinstance(new_password, str) or len(new_password) < 4:
            raise ApiError(400, "新密碼至少需 4 個字元")
        if len(new_password) > 128:
            raise ApiError(400, "新密碼過長")
        expected = read_recovery_code()
        if not expected:
            raise ApiError(503, "本機復原碼尚未建立，請管理員重新產生")
        if not hmac.compare_digest(code, expected):
            raise ApiError(401, "復原碼錯誤")

        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('admin_password', ?)",
            (hash_password(new_password),),
        )
        conn.execute("DELETE FROM sessions")
        clear_rate_limit("recovery-code", ip)
        log_audit(conn, "本機復原碼重設", None, "共用管理員",
                  detail="以復原碼重設共用管理員密碼", ip=ip)
        return self.send_json({"ok": True})

    def api_report_display_get(self, conn):
        try:
            size = int(get_setting(conn, "report_page_size", "20"))
        except (TypeError, ValueError):
            size = 20
        if size < 1 or size > 500:
            size = 20
        return self.send_json({"pageSize": size})

    def api_report_display_put(self, conn, token):
        data = self.read_json()
        try:
            size = int(data.get("pageSize"))
        except (TypeError, ValueError):
            raise ApiError(400, "每頁筆數請輸入數字")
        if size < 5 or size > 200:
            raise ApiError(400, "每頁筆數需介於 5 到 200 之間")
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
            ("report_page_size", str(size)),
        )
        audit_id, audit_name = session_actor(conn, token)
        log_audit(conn, "修改報表顯示設定", audit_id, audit_name,
                  detail="每頁 {} 筆".format(size), ip=self.client_address[0])
        return self.send_json({"ok": True, "pageSize": size})

    def api_recovery_settings_get(self, conn):
        cfg = smtp_config(conn)
        return self.send_json({
            "adminRecoveryEmail": get_setting(conn, "admin_recovery_email", ""),
            "smtp": {
                "host": cfg["host"],
                "port": cfg["port"],
                "security": cfg["security"],
                "username": cfg["username"],
                "from": cfg["from"],
                "hasPassword": bool(cfg["password"]),
            },
            "localRecoveryAvailable": bool(read_recovery_code()),
        })

    def api_recovery_settings_put(self, conn):
        data = self.read_json()
        email = _clean_text(data.get("adminRecoveryEmail") or "", "管理員救援信箱", 254)
        if email and not valid_email(email):
            raise ApiError(400, "管理員救援信箱格式錯誤")

        smtp = data.get("smtp") or {}
        if not isinstance(smtp, dict):
            raise ApiError(400, "SMTP 設定格式錯誤")
        host = _clean_text(smtp.get("host") or "", "SMTP 主機", 255)
        try:
            port = int(smtp.get("port") or 587)
        except (TypeError, ValueError):
            raise ApiError(400, "SMTP 連接埠格式錯誤")
        if port < 1 or port > 65535:
            raise ApiError(400, "SMTP 連接埠需介於 1–65535")
        security = smtp.get("security") or "starttls"
        if security not in ("starttls", "ssl", "none"):
            raise ApiError(400, "SMTP 加密方式不合法")
        smtp_user = _clean_text(smtp.get("username") or "", "SMTP 帳號", 255)
        from_addr = _clean_text(smtp.get("from") or "", "寄件者信箱", 254)
        if from_addr and not valid_email(from_addr):
            raise ApiError(400, "寄件者信箱格式錯誤")

        password = smtp.get("password")
        if isinstance(password, str) and len(password) > 512:
            raise ApiError(400, "SMTP 密碼過長")

        values = {
            "admin_recovery_email": email,
            "smtp_host": host,
            "smtp_port": str(port),
            "smtp_security": security,
            "smtp_username": smtp_user,
            "smtp_from": from_addr,
        }
        for key, value in values.items():
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, value))

        password = smtp.get("password")
        if smtp.get("clearPassword"):
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('smtp_password', '')")
        elif isinstance(password, str) and password:
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('smtp_password', ?)", (password,))

        self._audit(conn, self.cookies().get("sid"), "修改密碼救援設定",
                    target=(email or "（共用管理員）"),
                    detail="SMTP／救援信箱已更新（密碼欄位{}變更）".format("已" if smtp.get("password") or smtp.get("clearPassword") else "未"))
        return self.send_json({"ok": True})

    def api_backup_settings_get(self, conn):
        """取得備份設定（目錄與時間）。"""
        return self.send_json({
            "backupDir": get_setting(conn, "backup_dir", os.path.join("data", "backups")),
            "backupCloudDir": get_setting(conn, "backup_cloud_dir", ""),
            "backupTime": get_setting(conn, "backup_time", "17:50"),
            "backupRetention": BACKUP_RETENTION,
        })

    def api_backup_settings_put(self, conn):
        """更新備份設定（目錄與時間）。"""
        token = self.cookies().get("sid")
        data = self.read_json()
        backup_dir = _clean_text(data.get("backupDir") or "", "備份目錄", 255)
        backup_time = _clean_text(data.get("backupTime") or "", "備份時間", 10)
        backup_cloud_dir = _clean_text(data.get("backupCloudDir") or "", "雲端備份目錄", 255)
        if backup_time:
            try:
                hh, mm = backup_time.split(":")
                hh = int(hh); mm = int(mm)
                if hh < 0 or hh > 23 or mm < 0 or mm > 59:
                    raise ValueError()
            except (ValueError, AttributeError):
                raise ApiError(400, "備份時間格式錯誤（請用 HH:MM，例如 17:50）")
            backup_time = "{:02d}:{:02d}".format(hh, mm)
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('backup_dir', ?)", (backup_dir,))
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('backup_cloud_dir', ?)", (backup_cloud_dir,))
        if backup_time:
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('backup_time', ?)", (backup_time,))
        self._audit(conn, token, "修改備份設定",
                    detail="本機目錄：{}，雲端目錄：{}，時間：{}".format(
                        backup_dir or "(預設)", backup_cloud_dir or "(未設定)", backup_time or "(預設 17:50)"))
        return self.send_json({"ok": True})

    def api_recovery_code_regenerate(self):
        code = regenerate_recovery_code()
        conn = connect()
        try:
            log_audit(conn, "重新產生本機復原碼", None, "共用管理員",
                      detail="舊復原碼已失效", ip=self.client_address[0])
        finally:
            conn.close()
        return self.send_json({"ok": True, "code": code, "filename": "data/recovery_code.txt"})

    def api_accounts_list(self, conn):
        rows = conn.execute(
            "SELECT u.id, u.username, u.name, u.role, u.email, u.active, u.class_id, "
            "c.name AS class_name "
            "FROM users u LEFT JOIN classes c ON c.id = u.class_id ORDER BY u.id"
        ).fetchall()
        return self.send_json({
            "accounts": [
                {
                    "id": r["id"],
                    "username": r["username"],
                    "name": r["name"] or "",
                    "role": r["role"],
                    "email": r["email"] or "",
                    "active": bool(r["active"]),
                    "classId": r["class_id"],
                    "className": r["class_name"] or "",
                }
                for r in rows
            ]
        })

    def api_account_upsert(self, conn, account_id):
        data = self.read_json()
        role = data.get("role") or "teacher"
        if role not in ("admin", "root", "teacher", "student"):
            raise ApiError(400, "角色不合法")
        email = _clean_text(data.get("email") or "", "Email", 254)
        if email and not valid_email(email):
            raise ApiError(400, "Email 格式錯誤")
        password = data.get("password")
        if password is not None and (not isinstance(password, str) or len(password) < 4 or len(password) > 128):
            raise ApiError(400, "密碼需為 4–128 個字元")
        active = 1 if data.get("active", True) else 0

        if account_id is None:
            username = _clean_text(data.get("username") or "", "帳號", 50, required=True)
            name = _clean_text(data.get("name") or "", "姓名", 50)
            if not isinstance(password, str) or not password:
                raise ApiError(400, "新增帳號需設定密碼")
            exists = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
            if exists:
                raise ApiError(409, "帳號已存在")
            cursor = conn.execute(
                "INSERT INTO users (username, name, password, role, email, active) VALUES (?, ?, ?, ?, ?, ?)",
                (username, name, hash_password(password), role, email, active),
            )
            return self.send_json({"ok": True, "id": cursor.lastrowid})

        row = conn.execute("SELECT id, name FROM users WHERE id = ?", (account_id,)).fetchone()
        if not row:
            raise ApiError(404, "找不到帳號")
        if "name" in data:
            name = _clean_text(data.get("name") or "", "姓名", 50)
        else:
            name = row["name"] or ""
        conn.execute(
            "UPDATE users SET name = ?, role = ?, email = ?, active = ?, updated_at = datetime('now', 'localtime') WHERE id = ?",
            (name, role, email, active, account_id),
        )
        if isinstance(password, str) and password:
            conn.execute(
                "UPDATE users SET password = ?, updated_at = datetime('now', 'localtime') WHERE id = ?",
                (hash_password(password), account_id),
            )
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (account_id,))
        if not active:
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (account_id,))
        return self.send_json({"ok": True, "id": account_id})

    def api_account_reset_password(self, conn, account_id, token=None):
        data = self.read_json()
        password = data.get("password")
        if not isinstance(password, str) or len(password) < 4 or len(password) > 128:
            raise ApiError(400, "密碼需為 4–128 個字元")
        row = conn.execute("SELECT id, username FROM users WHERE id = ?", (account_id,)).fetchone()
        if not row:
            raise ApiError(404, "找不到帳號")
        conn.execute(
            "UPDATE users SET password = ?, updated_at = datetime('now', 'localtime') WHERE id = ?",
            (hash_password(password), account_id),
        )
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (account_id,))
        self._audit(conn, token, "重設帳號密碼", target=row["username"],
                    detail="密碼已重設，該帳號所有裝置已登出")
        return self.send_json({"ok": True})

    def api_member_accounts_list(self, conn):
        rows = conn.execute(
            "SELECT u.id, u.username, u.name, u.role, u.email, u.active, u.class_id, u.school_year, "
            "u.can_loan, u.can_member, u.can_book, u.can_config, u.can_report, "
            "CASE WHEN u.password <> '' THEN 1 ELSE 0 END AS has_password, "
            "c.name AS class_name "
            "FROM users u LEFT JOIN classes c ON c.id = u.class_id "
            "WHERE u.active = 1 "
            "ORDER BY CASE WHEN u.class_id IS NULL THEN 1 ELSE 0 END, "
            "c.sort_order, c.id, u.id"
        ).fetchall()
        return self.send_json({
            "accounts": [
                {
                    "id": r["id"],
                    "username": r["username"],
                    "name": r["name"] or "",
                    "role": r["role"],
                    "email": r["email"] or "",
                    "classId": r["class_id"],
                    "className": r["class_name"] or "",
                    "schoolYear": r["school_year"] or "115",
                    "hasPassword": bool(r["has_password"]),
                    "canLoan": bool(r["can_loan"]),
                    "canMember": bool(r["can_member"]),
                    "canBook": bool(r["can_book"]),
                    "canConfig": bool(r["can_config"]),
                    "canReport": bool(r["can_report"]),
                }
                for r in rows
            ]
        })

    def _member_account_row(self, conn, account_id):
        row = conn.execute("SELECT * FROM users WHERE id = ?", (account_id,)).fetchone()
        if not row:
            raise ApiError(404, "找不到成員帳號")
        return row

    def _require_account_manager(self, conn, token, row):
        """班級成員由教職員管理；未分班教職員與管理員帳號僅限系統管理員。"""
        if row["class_id"] is None or (row["role"] or "") in ("admin", "root"):
            require_admin(conn, token)

    def api_member_account_update(self, conn, account_id, token):
        row = self._member_account_row(conn, account_id)
        self._require_account_manager(conn, token, row)
        data = self.read_json()

        username = row["username"]
        if "username" in data:
            username = _clean_text(data.get("username") or "", "帳號", 50, required=True)
            duplicate = conn.execute(
                "SELECT id FROM users WHERE username = ? AND id <> ?",
                (username, account_id),
            ).fetchone()
            if duplicate:
                raise ApiError(409, "帳號已存在")

        name = row["name"] or ""
        if "name" in data:
            name = _clean_text(data.get("name") or "", "姓名", 50, required=True)
            if row["class_id"] is not None:
                duplicate_name = conn.execute(
                    "SELECT id FROM users WHERE class_id = ? AND name = ? AND active = 1 AND id <> ?",
                    (row["class_id"], name, account_id),
                ).fetchone()
                if duplicate_name:
                    raise ApiError(409, "同班級已有同名成員")

        email = row["email"] or ""
        if "email" in data:
            email = _clean_text(data.get("email") or "", "Email", 254)
            if email and not valid_email(email):
                raise ApiError(400, "Email 格式錯誤")

        new_class_id = row["class_id"]
        if "classId" in data or "className" in data:
            raw_class = data.get("classId")
            if raw_class is None and "className" in data:
                raw_name = _clean_text(data.get("className") or "", "班級", 50)
                raw_class = "__staff__" if not raw_name else raw_name
            if isinstance(raw_class, str) and raw_class.strip() == "__staff__":
                new_class_id = None
            elif isinstance(raw_class, int):
                new_class_id = raw_class
            else:
                new_name = _clean_text(str(raw_class or ""), "班級", 50)
                if new_name:
                    class_row = conn.execute("SELECT id FROM classes WHERE name = ?", (new_name,)).fetchone()
                    if not class_row:
                        raise ApiError(400, "找不到班級：{}".format(new_name))
                    new_class_id = class_row["id"]
                else:
                    new_class_id = None
            new_class_id = new_class_id if new_class_id is not None else None

        new_role = row["role"] or "teacher"
        if "role" in data:
            new_role = _clean_text(data.get("role") or "", "角色", 20)
            if new_role not in ("admin", "root", "teacher", "student"):
                raise ApiError(400, "角色不合法")

        new_school_year = row["school_year"] or "115"
        if "schoolYear" in data or "school_year" in data or "學年" in data:
            new_school_year = _clean_text(data.get("schoolYear") or data.get("school_year") or data.get("學年") or "115", "學年", 10) or "115"
            if new_school_year and not re.match(r'^\d{2,3}$', new_school_year):
                raise ApiError(400, "學年格式錯誤（例如 115）")

        password = data.get("password")
        if password is not None and (
            not isinstance(password, str) or len(password) < 4 or len(password) > 128
        ):
            raise ApiError(400, "密碼需為 4–128 個字元")

        can_flags = [
            1 if data.get("canLoan", True) else 0,
            1 if data.get("canMember", False) else 0,
            1 if data.get("canBook", False) else 0,
            1 if data.get("canConfig", False) else 0,
            1 if data.get("canReport", False) else 0,
        ]
        conn.execute(
            "UPDATE users SET class_id = ?, role = ?, name = ?, email = ?, "
            "can_loan = ?, can_member = ?, can_book = ?, can_config = ?, can_report = ?, "
            "school_year = ?, updated_at = datetime('now', 'localtime') WHERE id = ?",
            tuple([
                new_class_id, new_role, name, email, *can_flags, new_school_year, account_id,
            ]),
        )
        if isinstance(password, str) and password:
            conn.execute(
                "UPDATE users SET password = ?, updated_at = datetime('now', 'localtime') WHERE id = ?",
                (hash_password(password), account_id),
            )
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (account_id,))
        self._audit(conn, token, "修改帳號", target=username,
                    detail="姓名「{}」｜角色 {}｜權限 借還書:{} 成員:{} 圖書:{} 設定:{} 報表:{}".format(
                        name, new_role,
                        "✓" if can_flags[0] else "✗", "✓" if can_flags[1] else "✗",
                        "✓" if can_flags[2] else "✗", "✓" if can_flags[3] else "✗",
                        "✓" if can_flags[4] else "✗") + ("｜密碼已同改" if password else ""))
        return self.send_json({"ok": True, "id": account_id})

    def api_member_account_reset_password(self, conn, account_id, token):
        row = self._member_account_row(conn, account_id)
        self._require_account_manager(conn, token, row)
        return self.api_account_reset_password(conn, account_id, token)

    def api_member_account_delete(self, conn, account_id, token):
        row = self._member_account_row(conn, account_id)
        self._require_account_manager(conn, token, row)
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (account_id,))
        conn.execute(
            "UPDATE users SET active = 0, updated_at = datetime('now', 'localtime') WHERE id = ?",
            (account_id,),
        )
        self._audit(conn, token, "停用帳號", target=row["username"],
                    detail="帳號 {}（{}）已停用".format(row["username"], row["name"] or ""))
        return self.send_json({"ok": True, "memberDB": build_state(conn)["memberDB"]})

    def api_import(self, conn, token):
        data = self.read_json(limit=MAX_BODY)
        payload = data.get("data") if isinstance(data.get("data"), dict) else data
        (classes, member_db, books, logs, categories, reservations,
         accounts, safe_settings) = validate_import(payload)

        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM books")
            conn.execute("DELETE FROM loan_logs")
            conn.execute("DELETE FROM loan_logs_archive")
            conn.execute("DELETE FROM reservations")

            # 不刪除 users / classes，避免遺失帳號密碼與 Email。
            # 先全部停用，再依匯入資料恢復；未出現在匯入資料的成員會保持停用。
            conn.execute("UPDATE users SET active = 0 WHERE class_id IS NOT NULL")
            conn.execute("UPDATE classes SET active = 0")

            active = set(classes)
            for index, cls in enumerate(classes):
                row = conn.execute("SELECT id FROM classes WHERE name = ?", (cls,)).fetchone()
                if row:
                    conn.execute(
                        "UPDATE classes SET sort_order = ?, active = 1 WHERE id = ?",
                        (index, row["id"]),
                    )
                else:
                    conn.execute(
                        "INSERT INTO classes (name, sort_order, active) VALUES (?, ?, 1)",
                        (cls, index),
                    )
            # 只有成員、但不在班級清單的班級，以停用方式保留
            for cls in member_db:
                if cls in active:
                    continue
                row = conn.execute("SELECT id FROM classes WHERE name = ?", (cls,)).fetchone()
                if row:
                    conn.execute("UPDATE classes SET active = 0 WHERE id = ?", (row["id"],))
                else:
                    conn.execute(
                        "INSERT INTO classes (name, sort_order, active) VALUES (?, ?, 0)",
                        (cls, len(classes)),
                    )

            class_ids = {
                r["name"]: r["id"]
                for r in conn.execute("SELECT id, name FROM classes")
            }
            for cls, names in member_db.items():
                class_id = class_ids.get(cls)
                if not class_id:
                    continue
                for name in names:
                    ensure_member_user(conn, class_id, name)

            if categories:
                conn.execute("UPDATE categories SET active = 0")
                for order, category in enumerate(categories):
                    row = conn.execute(
                        "SELECT id FROM categories WHERE code = ?", (category["code"],)
                    ).fetchone()
                    if row:
                        conn.execute(
                            "UPDATE categories SET name = ?, color = ?, sort_order = ?, active = 1, "
                            "updated_at = datetime('now', 'localtime') WHERE id = ?",
                            (category["name"], category["color"], order, row["id"]),
                        )
                    else:
                        conn.execute(
                            "INSERT INTO categories (name, code, color, sort_order, active) VALUES (?, ?, ?, ?, 1)",
                            (category["name"], category["code"], category["color"], order),
                        )

            # 還原帳號的識別資料與權限，但絕不覆蓋密碼；舊版備份沒有 accounts 時維持原行為。
            for account in accounts:
                username = _clean_text(account.get("username", ""), "帳號", 50)
                if not username:
                    continue
                role = account.get("role") if account.get("role") in ("admin", "root", "teacher", "student") else "teacher"
                class_id = class_ids.get(_clean_text(account.get("className", ""), "班級", 50))
                row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
                values = (
                    _clean_text(account.get("name", ""), "姓名", 50), role, class_id,
                    _clean_text(account.get("email", ""), "Email", 254),
                    _clean_text(account.get("barcode", ""), "條碼", 128),
                    1 if account.get("active", True) else 0,
                    _clean_text(str(account.get("schoolYear", "115")), "學年", 10),
                    1 if account.get("canLoan") else 0, 1 if account.get("canMember") else 0,
                    1 if account.get("canBook") else 0, 1 if account.get("canConfig") else 0,
                    1 if account.get("canReport") else 0,
                )
                if row:
                    conn.execute(
                        "UPDATE users SET name=?, role=?, class_id=?, email=?, barcode=?, active=?, school_year=?, "
                        "can_loan=?, can_member=?, can_book=?, can_config=?, can_report=?, "
                        "updated_at=datetime('now', 'localtime') WHERE id=?",
                        values + (row["id"],),
                    )
                else:
                    conn.execute(
                        "INSERT INTO users (username, name, password, role, class_id, email, barcode, active, school_year, "
                        "can_loan, can_member, can_book, can_config, can_report) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (username, values[0], hash_password(DEFAULT_PASSWORD), *values[1:]),
                    )

            for key, value in safe_settings.items():
                if key in {"loan_limit_student", "loan_limit_teacher", "loan_days_student", "loan_days_teacher",
                           "term_teacher_start", "term_teacher_end", "report_page_size", "backup_time"}:
                    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                                 (key, str(value)))

            for barcode, book in books.items():
                conn.execute(
                    "INSERT INTO books (barcode, title, asset_id, status, remarks, call_no, category, isbn, "
                    "publisher, price, quantity, total_amount, source, purchase_date, keeper, confirm_note, "
                    "inventory_date, scrap_date, useful_life, loaned_to, loan_class, due_at, borrow_count, "
                    "created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        barcode, book["title"], book["asset_id"], book["status"], book["remarks"],
                        book["call_no"], book["category"], book["isbn"], book["publisher"], book["price"],
                        book["quantity"], book["total_amount"], book["source"], book["purchase_date"],
                        book["keeper"], book["confirm_note"], book["inventory_date"], book["scrap_date"],
                        book["useful_life"], book["loaned_to"], book["loan_class"], book["due_at"],
                        book["count"], now_display(), now_display(),
                    ),
                )

            for log in logs:
                target_table = "loan_logs_archive" if log["archived"] else "loan_logs"
                conn.execute(
                    "INSERT INTO {} (occurred_at, barcode, title, asset_id, class_name, user_name, action, "
                    "was_overdue, due_at, archived) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)".format(target_table),
                    (
                        log["date"], log["barcode"], log["title"], log["assetId"],
                        log["className"], log["userName"], log["action"], log["wasOverdue"],
                        log["dueAt"], log["archived"],
                    ),
                )
            for reservation in reservations:
                conn.execute(
                    "INSERT INTO reservations (created_at, expires_at, barcode, title, asset_id, class_name, "
                    "user_name, member_type, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    tuple(reservation[key] for key in (
                        "created_at", "expires_at", "barcode", "title", "asset_id", "class_name",
                        "user_name", "member_type", "status"
                    )),
                )
            conn.execute("COMMIT")
        except Exception:
            safe_rollback(conn)
            raise

        self._audit(conn, token, "匯入備份", detail="還原書籍、成員與借閱紀錄")
        return self.send_json({"ok": True, **build_state(conn)})


# --------------------------------------------------------------------------
# 啟動
# --------------------------------------------------------------------------

def quote(value):
    from urllib.parse import quote as _quote
    return _quote(value, safe="")


def lan_ip():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def main():
    parser = argparse.ArgumentParser(description="幼兒園圖書資訊管理系統後端")
    parser.add_argument("--host", default="0.0.0.0", help="監聽位址（預設 0.0.0.0）")
    parser.add_argument("--port", type=int, default=8000, help="連接埠（預設 8000）")
    parser.add_argument("--db", default=DEFAULT_DB, help="SQLite 資料庫路徑")
    parser.add_argument("--https", action="store_true", help="啟用 HTTPS")
    parser.add_argument("--cert", help="HTTPS 憑證檔（PEM）")
    parser.add_argument("--key", help="HTTPS 私鑰檔（PEM）")
    args = parser.parse_args()

    global DB_PATH
    DB_PATH = os.path.abspath(args.db)
    init_db(DB_PATH)

    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    threading.Thread(target=auto_backup_worker, daemon=True).start()
    threading.Thread(target=update_check_worker, daemon=True).start()
    httpd.daemon_threads = True

    scheme = "http"
    if args.https:
        if not (args.cert and args.key):
            parser.error("--https 需要同時提供 --cert 與 --key")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(args.cert, args.key)
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        scheme = "https"

    shown_host = "localhost" if args.host in ("0.0.0.0", "::", "") else args.host
    print("=" * 56)
    print("  幼兒園圖書資訊管理系統")
    print("  資料庫：{}".format(DB_PATH))
    print("  本機：  {}://{}:{}".format(scheme, shown_host, args.port))
    if args.host in ("0.0.0.0", "::", ""):
        print("  區網：  {}://{}:{}".format(scheme, lan_ip(), args.port))
        if scheme == "http":
            print("  注意：  其他電腦以 http://IP 開啟時，瀏覽器會封鎖相機；")
            print("          相機掃碼請用本機 localhost，或改用條碼槍／HTTPS。")
    print("  預設密碼：{}（請登入後立即修改）".format(DEFAULT_PASSWORD))
    print("  救援復原碼：{}（請妥善保管，勿公開）".format(recovery_code_path()))
    print("  按 Ctrl+C 停止")
    print("=" * 56)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n伺服器已停止")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
