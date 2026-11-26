import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import time
from collections import defaultdict
from datetime import datetime, timedelta
from urllib.parse import parse_qsl, urlencode

from aiohttp import web
from aiogram import Bot, Dispatcher, F, types
from aiogram.filters import CommandStart
from aiogram.types import (
    BufferedInputFile,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    WebAppInfo,
)

# =====================================================================
# НАСТРОЙКИ БОТА И ЗАЩИТЫ
# =====================================================================
BOT_TOKEN = os.getenv("BOT_TOKEN", "9103161765:AAF83qWFbjwgIKXJ1peKLd0LmW6M0ICSpVk")
OWNER_TG_ID = int(os.getenv("OWNER_TG_ID", "593025957"))

# HTTPS-ссылка на Mini App: на Railway и Fly.io подставляется автоматически
_railway_domain = os.getenv("RAILWAY_PUBLIC_DOMAIN", "").strip()
_fly_app = os.getenv("FLY_APP_NAME", "").strip()
if _railway_domain:
    _default_webapp_url = f"https://{_railway_domain}"
elif _fly_app:
    _default_webapp_url = f"https://{_fly_app}.fly.dev"
else:
    _default_webapp_url = "https://lyqaf-46-160-88-142.free.pinggy.net"
WEBAPP_PUBLIC_URL = os.getenv("WEBAPP_PUBLIC_URL", _default_webapp_url)
API_PUBLIC_URL = os.getenv("API_PUBLIC_URL", "").strip().rstrip("/")

# Параметры защиты от спама и злоупотреблений
MAX_ACTIVE_BOOKINGS_PER_USER = int(os.getenv("MAX_ACTIVE_BOOKINGS_PER_USER", "1"))
ACTION_COOLDOWN_SECONDS = int(os.getenv("ACTION_COOLDOWN_SECONDS", "15"))
MAX_ACTIONS_PER_HOUR = int(os.getenv("MAX_ACTIONS_PER_HOUR", "5"))
INIT_DATA_MAX_AGE_SECONDS = int(os.getenv("INIT_DATA_MAX_AGE_SECONDS", "86400"))
MAX_PHOTO_BYTES = 3 * 1024 * 1024  # 3 МБ после сжатия на клиенте

PORT = int(os.getenv("PORT", "8080"))
_default_db_path = (
    "/data/manicure.db"
    if os.path.isdir("/data")
    else os.path.join(os.path.dirname(os.path.abspath(__file__)), "manicure.db")
)
DB_PATH = os.getenv("DB_PATH", _default_db_path)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("manicure_bot")

bot = Bot(token=BOT_TOKEN)
dp = Dispatcher()

BOT_USERNAME = ""
USER_ACTION_LOG: dict[int, list[float]] = defaultdict(list)


def build_webapp_url() -> str:
    base = WEBAPP_PUBLIC_URL.strip()
    if API_PUBLIC_URL:
        sep = "&" if "?" in base else "?"
        return f"{base}{sep}{urlencode({'api': API_PUBLIC_URL})}"
    return base


# =====================================================================
# АНТИСПАМ (RATE LIMITING)
# =====================================================================
def check_rate_limit(user_id: int) -> str | None:
    if user_id == OWNER_TG_ID:
        return None
    now = time.time()
    recent = [ts for ts in USER_ACTION_LOG[user_id] if now - ts < 3600]
    USER_ACTION_LOG[user_id] = recent

    if recent and (now - recent[-1]) < ACTION_COOLDOWN_SECONDS:
        wait_sec = int(ACTION_COOLDOWN_SECONDS - (now - recent[-1])) + 1
        return f"Подождите {wait_sec} сек. перед следующим действием."

    if len(recent) >= MAX_ACTIONS_PER_HOUR:
        return "Слишком много записей и отмен за последний час. Попробуйте позже."

    return None


def record_user_action(user_id: int):
    if user_id != OWNER_TG_ID:
        USER_ACTION_LOG[user_id].append(time.time())


# =====================================================================
# CORS MIDDLEWARE
# =====================================================================
@web.middleware
async def cors_middleware(request: web.Request, handler):
    cors_headers = {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, X-Telegram-Init-Data, ngrok-skip-browser-warning, X-Pinggy-No-Screen",
    }
    if request.method == "OPTIONS":
        return web.Response(status=204, headers=cors_headers)

    try:
        response = await handler(request)
    except web.HTTPException as ex:
        response = ex

    response.headers.update(cors_headers)
    return response


# =====================================================================
# ПРОВЕРКА ПОДЛИННОСТИ TELEGRAM WEBAPP (HMAC-SHA256 + СРОК ЖИЗНИ)
# =====================================================================
def verify_init_data(init_data: str) -> dict | None:
    if not init_data:
        return None
    try:
        parsed = dict(parse_qsl(init_data, strict_parsing=True))
    except ValueError:
        return None

    received_hash = parsed.pop("hash", None)
    if not received_hash:
        return None

    try:
        auth_date = int(parsed.get("auth_date", "0"))
    except ValueError:
        return None
    if auth_date <= 0 or (time.time() - auth_date) > INIT_DATA_MAX_AGE_SECONDS:
        return None

    data_check_string = "\n".join(f"{k}={v}" for k, v in sorted(parsed.items()))
    secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode("utf-8"), hashlib.sha256).digest()
    calculated_hash = hmac.new(
        secret_key, data_check_string.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(calculated_hash, received_hash):
        return None

    user_raw = parsed.get("user")
    if not user_raw:
        return None
    try:
        return json.loads(user_raw)
    except json.JSONDecodeError:
        return None


def get_request_user(request: web.Request) -> dict | None:
    init_data = request.headers.get("X-Telegram-Init-Data", "")
    return verify_init_data(init_data)


# =====================================================================
# БАЗА ДАННЫХ (SQLite) + АВТОМИГРАЦИЯ
# =====================================================================
def init_db():
    db_dir = os.path.dirname(os.path.abspath(DB_PATH))
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS masters (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                bio TEXT DEFAULT '',
                tg_id INTEGER,
                tg_username TEXT DEFAULT '',
                invite_token TEXT UNIQUE NOT NULL,
                is_active INTEGER DEFAULT 1,
                created_at TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS banned_users (
                tg_id INTEGER PRIMARY KEY,
                name TEXT,
                banned_at TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )

        table_exists = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='slots'"
        ).fetchone()

        if not table_exists:
            conn.execute(
                """
                CREATE TABLE slots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    master_id INTEGER NOT NULL,
                    date_iso TEXT NOT NULL,
                    time_str TEXT NOT NULL,
                    is_booked INTEGER DEFAULT 0,
                    client_name TEXT,
                    client_phone TEXT,
                    client_wishes TEXT,
                    client_tg_id INTEGER,
                    client_username TEXT,
                    created_at TEXT,
                    reminded_24h INTEGER DEFAULT 0,
                    reminded_2h INTEGER DEFAULT 0,
                    confirmed INTEGER DEFAULT 0,
                    UNIQUE(master_id, date_iso, time_str)
                )
                """
            )
        else:
            cols = [r[1] for r in conn.execute("PRAGMA table_info(slots)").fetchall()]
            if "master_id" not in cols:
                logger.info("Миграция БД: добавляем поддержку мастеров...")
                m_row = conn.execute("SELECT id FROM masters LIMIT 1").fetchone()
                if not m_row:
                    now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
                    cur = conn.execute(
                        "INSERT INTO masters (name, bio, tg_id, invite_token, is_active, created_at) VALUES (?, ?, ?, ?, 1, ?)",
                        ("Основной мастер", "Маникюр и покрытие", OWNER_TG_ID, secrets.token_urlsafe(8), now_str),
                    )
                    default_master_id = cur.lastrowid
                else:
                    default_master_id = m_row[0]

                conn.execute(
                    """
                    CREATE TABLE slots_new (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        master_id INTEGER NOT NULL,
                        date_iso TEXT NOT NULL,
                        time_str TEXT NOT NULL,
                        is_booked INTEGER DEFAULT 0,
                        client_name TEXT,
                        client_phone TEXT,
                        client_wishes TEXT,
                        client_tg_id INTEGER,
                        client_username TEXT,
                        created_at TEXT,
                        reminded_24h INTEGER DEFAULT 0,
                        reminded_2h INTEGER DEFAULT 0,
                        confirmed INTEGER DEFAULT 0,
                        UNIQUE(master_id, date_iso, time_str)
                    )
                    """
                )
                conn.execute(
                    """
                    INSERT INTO slots_new (
                        id, master_id, date_iso, time_str, is_booked,
                        client_name, client_phone, client_wishes,
                        client_tg_id, client_username, created_at
                    )
                    SELECT
                        id, ?, date_iso, time_str, is_booked,
                        client_name, client_phone, client_wishes,
                        client_tg_id, client_username, created_at
                    FROM slots
                    """,
                    (default_master_id,),
                )
                conn.execute("DROP TABLE slots")
                conn.execute("ALTER TABLE slots_new RENAME TO slots")
            else:
                # Безопасно добавляем новые колонки напоминаний и подтверждения
                for col_name, col_def in [
                    ("reminded_24h", "INTEGER DEFAULT 0"),
                    ("reminded_2h", "INTEGER DEFAULT 0"),
                    ("confirmed", "INTEGER DEFAULT 0"),
                ]:
                    if col_name not in cols:
                        conn.execute(f"ALTER TABLE slots ADD COLUMN {col_name} {col_def}")

        conn.commit()


def is_slot_in_past(date_iso: str, time_str: str) -> bool:
    try:
        slot_dt = datetime.strptime(f"{date_iso} {time_str}", "%Y-%m-%d %H:%M")
        return slot_dt <= datetime.now()
    except ValueError:
        return True


def is_user_banned(tg_id: int) -> bool:
    if tg_id == OWNER_TG_ID:
        return False
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT 1 FROM banned_users WHERE tg_id = ?", (tg_id,)).fetchone()
        return row is not None


def get_banned_users() -> list[dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM banned_users ORDER BY banned_at DESC").fetchall()
        return [dict(r) for r in rows]


def ban_user(tg_id: int, name: str = ""):
    if tg_id == OWNER_TG_ID:
        return {"ok": False, "error": "Нельзя заблокировать владельца"}
    now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO banned_users (tg_id, name, banned_at) VALUES (?, ?, ?)",
            (tg_id, name[:60], now_str),
        )
        conn.commit()
    return {"ok": True}


def unban_user(tg_id: int):
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM banned_users WHERE tg_id = ?", (tg_id,))
        conn.commit()
    return {"ok": True}


# =====================================================================
# РАБОТА С МАСТЕРАМИ
# =====================================================================
def get_all_masters(is_owner: bool = False, current_user_id: int = 0) -> list[dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM masters WHERE is_active = 1 ORDER BY id ASC"
        ).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            is_self = bool(d["tg_id"]) and int(d["tg_id"]) == int(current_user_id)
            if is_owner:
                invite_url = (
                    f"https://t.me/{BOT_USERNAME}?start=master_{d['invite_token']}"
                    if BOT_USERNAME
                    else ""
                )
                result.append(
                    {
                        "id": d["id"],
                        "name": d["name"],
                        "bio": d["bio"] or "",
                        "is_self": is_self,
                        "tg_connected": bool(d["tg_id"]),
                        "tg_username": d["tg_username"] or "",
                        "invite_url": invite_url,
                    }
                )
            else:
                result.append(
                    {
                        "id": d["id"],
                        "name": d["name"],
                        "bio": d["bio"] or "",
                        "is_self": is_self,
                    }
                )
        return result


def get_master_by_id(master_id: int) -> dict | None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM masters WHERE id = ? AND is_active = 1", (master_id,)
        ).fetchone()
        return dict(row) if row else None


def add_master(name: str, bio: str = "") -> dict:
    now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
    token = secrets.token_urlsafe(8).replace("-", "").replace("_", "")[:12]
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(
            "INSERT INTO masters (name, bio, invite_token, is_active, created_at) VALUES (?, ?, ?, 1, ?)",
            (name[:40], bio[:100], token, now_str),
        )
        conn.commit()
        return {"ok": True, "master_id": cur.lastrowid}


def delete_master(master_id: int) -> dict:
    now_dt = datetime.now()
    today_iso = now_dt.date().isoformat()
    now_hm = now_dt.strftime("%H:%M")
    with sqlite3.connect(DB_PATH) as conn:
        active_cnt = conn.execute(
            """
            SELECT COUNT(*) FROM slots
            WHERE master_id = ? AND is_booked = 1
              AND (date_iso > ? OR (date_iso = ? AND time_str > ?))
            """,
            (master_id, today_iso, today_iso, now_hm),
        ).fetchone()[0]
        if active_cnt > 0:
            return {
                "ok": False,
                "error": f"У этого мастера есть активные записи ({active_cnt}). Сначала отмените их.",
            }
        conn.execute("DELETE FROM slots WHERE master_id = ? AND is_booked = 0", (master_id,))
        conn.execute("UPDATE masters SET is_active = 0 WHERE id = ?", (master_id,))
        conn.commit()
        return {"ok": True}


def link_master_telegram(invite_token: str, tg_id: int, tg_username: str = "") -> dict | None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM masters WHERE invite_token = ? AND is_active = 1",
            (invite_token,),
        ).fetchone()
        if not row:
            return None
        conn.execute(
            "UPDATE masters SET tg_id = ?, tg_username = ? WHERE id = ?",
            (tg_id, tg_username or "", row["id"]),
        )
        conn.commit()
        return dict(row)


# =====================================================================
# РАБОТА СО СЛОТАМИ И ЗАПИСЯМИ
# =====================================================================
def get_all_slots():
    today_iso = datetime.now().date().isoformat()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT s.*, m.name AS master_name
            FROM slots s
            JOIN masters m ON m.id = s.master_id
            WHERE m.is_active = 1 AND s.date_iso >= ?
            ORDER BY s.date_iso ASC, s.time_str ASC
            """,
            (today_iso,),
        ).fetchall()
        return [dict(r) for r in rows]


def serialize_slots_for_user(slots: list[dict], user_id: int, is_owner: bool) -> list[dict]:
    result = []
    for row in slots:
        if not is_owner and not row["is_booked"] and is_slot_in_past(row["date_iso"], row["time_str"]):
            continue

        is_mine = bool(row["is_booked"]) and row["client_tg_id"] == user_id
        if is_owner or is_mine:
            result.append({**row, "is_mine": is_mine})
        else:
            result.append(
                {
                    "id": row["id"],
                    "master_id": row["master_id"],
                    "master_name": row["master_name"],
                    "date_iso": row["date_iso"],
                    "time_str": row["time_str"],
                    "is_booked": row["is_booked"],
                    "is_mine": False,
                }
            )
    return result


def toggle_owner_slot(master_id: int, date_iso: str, time_str: str):
    if not get_master_by_id(master_id):
        return {"ok": False, "error": "Мастер не найден"}
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute(
            "SELECT id, is_booked FROM slots WHERE master_id = ? AND date_iso = ? AND time_str = ?",
            (master_id, date_iso, time_str),
        ).fetchone()
        if row:
            if row[1] == 1:
                return {
                    "ok": False,
                    "error": "Слот уже занят клиентом. Сначала отмените запись.",
                }
            conn.execute("DELETE FROM slots WHERE id = ?", (row[0],))
            conn.commit()
            return {"ok": True, "action": "removed"}
        else:
            conn.execute(
                "INSERT INTO slots (master_id, date_iso, time_str, is_booked) VALUES (?, ?, ?, 0)",
                (master_id, date_iso, time_str),
            )
            conn.commit()
            return {"ok": True, "action": "added"}


def bulk_add_slots(master_id: int, date_iso: str, times: list[str]):
    if not get_master_by_id(master_id):
        return {"ok": False, "error": "Мастер не найден"}
    with sqlite3.connect(DB_PATH) as conn:
        for t_str in times:
            t_clean = str(t_str).strip()
            if len(t_clean) == 5 and ":" in t_clean:
                conn.execute(
                    "INSERT OR IGNORE INTO slots (master_id, date_iso, time_str, is_booked) VALUES (?, ?, ?, 0)",
                    (master_id, date_iso, t_clean),
                )
        conn.commit()
    return {"ok": True}


def clear_free_slots(master_id: int, date_iso: str):
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "DELETE FROM slots WHERE master_id = ? AND date_iso = ? AND is_booked = 0",
            (master_id, date_iso),
        )
        conn.commit()
    return {"ok": True}


DEFAULT_STANDARD_TIMES = ["10:30", "12:00", "13:30", "15:00", "16:30", "18:00"]


def get_standard_times() -> list[str]:
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute(
            "SELECT value FROM settings WHERE key = 'standard_day_times'"
        ).fetchone()
        if row:
            try:
                parsed = json.loads(row[0])
                if isinstance(parsed, list) and len(parsed) > 0:
                    return sorted(set(str(t).strip() for t in parsed if len(str(t).strip()) == 5 and ":" in str(t)))
            except Exception:
                pass
    return list(DEFAULT_STANDARD_TIMES)


def set_standard_times(times: list[str]) -> dict:
    clean = sorted(set(str(t).strip() for t in times if len(str(t).strip()) == 5 and ":" in str(t)))
    if not clean:
        return {"ok": False, "error": "Выберите хотя бы одно время для стандартного дня"}
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('standard_day_times', ?)",
            (json.dumps(clean),),
        )
        conn.commit()
    return {"ok": True, "standard_times": clean}


def fill_week_schedule(master_id: int, start_date_iso: str = "") -> dict:
    """Заполняет 7 дней начиная с start_date_iso (или с сегодня) слотами стандартного дня."""
    if not get_master_by_id(master_id):
        return {"ok": False, "error": "Мастер не найден"}
    times = get_standard_times()
    if not times:
        return {"ok": False, "error": "Шаблон стандартного дня пуст"}

    try:
        start_date = datetime.strptime(start_date_iso, "%Y-%m-%d").date() if start_date_iso else datetime.now().date()
    except ValueError:
        start_date = datetime.now().date()

    added_count = 0
    with sqlite3.connect(DB_PATH) as conn:
        for offset in range(7):
            d_iso = (start_date + timedelta(days=offset)).isoformat()
            for t_str in times:
                cur = conn.execute(
                    "INSERT OR IGNORE INTO slots (master_id, date_iso, time_str, is_booked) VALUES (?, ?, ?, 0)",
                    (master_id, d_iso, t_str),
                )
                if cur.rowcount > 0:
                    added_count += 1
        conn.commit()
    return {"ok": True, "added_count": added_count}


def book_slot(
    master_id: int,
    date_iso: str,
    time_str: str,
    name: str,
    phone: str,
    wishes: str,
    client_tg_id: int,
    client_username: str = "",
):
    master = get_master_by_id(master_id)
    if not master:
        return {"ok": False, "error": "Выбранный мастер недоступен"}

    # Запрещаем мастеру записываться к самому себе (к другим мастерам можно)
    if master.get("tg_id") and int(master["tg_id"]) == int(client_tg_id):
        return {
            "ok": False,
            "error": "Вы не можете записаться к самому себе. Выберите другого мастера.",
        }

    if is_user_banned(client_tg_id):
        return {"ok": False, "error": "Запись для вашего аккаунта ограничена мастером."}

    if is_slot_in_past(date_iso, time_str):
        return {"ok": False, "error": "Это время уже прошло. Выберите другое окошко."}

    now_dt = datetime.now()
    today_iso = now_dt.date().isoformat()
    now_hm = now_dt.strftime("%H:%M")

    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN IMMEDIATE")

        if client_tg_id != OWNER_TG_ID:
            active_rows = conn.execute(
                """
                SELECT s.date_iso, s.time_str, m.name AS master_name
                FROM slots s
                JOIN masters m ON m.id = s.master_id
                WHERE s.is_booked = 1
                  AND s.client_tg_id = ?
                  AND (s.date_iso > ? OR (s.date_iso = ? AND s.time_str > ?))
                ORDER BY s.date_iso ASC, s.time_str ASC
                """,
                (client_tg_id, today_iso, today_iso, now_hm),
            ).fetchall()

            if len(active_rows) >= MAX_ACTIVE_BOOKINGS_PER_USER:
                ex = active_rows[0]
                conn.rollback()
                return {
                    "ok": False,
                    "error": (
                        f"У вас уже есть активная запись ({ex['master_name']}, {ex['date_iso']} в {ex['time_str']}). "
                        "Сначала отмените её в разделе «Мои записи», чтобы выбрать другое время."
                    ),
                }

        slot_row = conn.execute(
            "SELECT id FROM slots WHERE master_id = ? AND date_iso = ? AND time_str = ? AND is_booked = 0",
            (master_id, date_iso, time_str),
        ).fetchone()
        if not slot_row:
            conn.rollback()
            return {"ok": False, "error": "К сожалению, это время уже заняли или оно недоступно."}

        slot_id = slot_row["id"]
        now_str = now_dt.strftime("%d.%m.%Y %H:%M")
        conn.execute(
            """
            UPDATE slots
            SET is_booked = 1,
                client_name = ?,
                client_phone = ?,
                client_wishes = ?,
                client_tg_id = ?,
                client_username = ?,
                created_at = ?,
                reminded_24h = 0,
                reminded_2h = 0,
                confirmed = 0
            WHERE id = ?
            """,
            (name, phone, wishes, client_tg_id, client_username, now_str, slot_id),
        )
        conn.commit()
        return {"ok": True, "master": master, "slot_id": slot_id}


def cancel_booking(slot_id: int, requester_id: int, is_owner: bool, allow_assigned_master: bool = False):
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            """
            SELECT s.*, m.name AS master_name, m.tg_id AS master_tg_id
            FROM slots s
            JOIN masters m ON m.id = s.master_id
            WHERE s.id = ?
            """,
            (slot_id,),
        ).fetchone()
        if not row or not row["is_booked"]:
            return {"ok": False, "error": "Запись уже отменена или не найдена"}

        is_assigned_master = bool(row["master_tg_id"]) and int(row["master_tg_id"]) == int(requester_id)
        is_client = bool(row["client_tg_id"]) and int(row["client_tg_id"]) == int(requester_id)

        if not (is_owner or is_client or (allow_assigned_master and is_assigned_master)):
            return {"ok": False, "error": "Нет прав для отмены этой записи"}

        info = dict(row)
        conn.execute(
            """
            UPDATE slots
            SET is_booked = 0,
                client_name = NULL,
                client_phone = NULL,
                client_wishes = NULL,
                client_tg_id = NULL,
                client_username = NULL,
                created_at = NULL,
                reminded_24h = 0,
                reminded_2h = 0,
                confirmed = 0
            WHERE id = ?
            """,
            (slot_id,),
        )
        conn.commit()
        return {"ok": True, "info": info}


def confirm_booking_by_client(slot_id: int, client_tg_id: int) -> dict:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            """
            SELECT s.*, m.name AS master_name, m.tg_id AS master_tg_id
            FROM slots s
            JOIN masters m ON m.id = s.master_id
            WHERE s.id = ? AND s.is_booked = 1
            """,
            (slot_id,),
        ).fetchone()
        if not row:
            return {"ok": False, "error": "Запись уже отменена или не найдена."}
        if int(row["client_tg_id"] or 0) != int(client_tg_id):
            return {"ok": False, "error": "Это не ваша запись."}
        if row["confirmed"]:
            return {"ok": True, "already": True, "info": dict(row)}

        conn.execute("UPDATE slots SET confirmed = 1 WHERE id = ?", (slot_id,))
        conn.commit()
        return {"ok": True, "already": False, "info": dict(row)}


def escape_html(text: str) -> str:
    return (
        str(text or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def build_staff_booking_kb(slot_id: int, client_tg_id: int, client_username: str) -> InlineKeyboardMarkup:
    contact_url = f"https://t.me/{client_username}" if client_username else f"tg://user?id={client_tg_id}"
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="💬 Написать клиенту", url=contact_url),
                InlineKeyboardButton(text="❌ Отменить запись", callback_data=f"staff_cancel_{slot_id}"),
            ]
        ]
    )


def decode_design_photo(data_url: str) -> bytes | None:
    if not data_url or not isinstance(data_url, str):
        return None
    if "," in data_url:
        _, b64_part = data_url.split(",", 1)
    else:
        b64_part = data_url
    try:
        raw = base64.b64decode(b64_part, validate=True)
    except Exception:
        return None
    if len(raw) == 0 or len(raw) > MAX_PHOTO_BYTES:
        return None
    return raw


async def notify_cancellation(info: dict, cancelled_by_label: str, notify_client: bool = False):
    cancel_msg = (
        f"⚠️ <b>Запись отменена ({cancelled_by_label})</b>\n\n"
        f"👩‍🎨 <b>Мастер:</b> {escape_html(info['master_name'])}\n"
        f"📅 <b>Дата:</b> {escape_html(info['date_iso'])} в {escape_html(info['time_str'])}\n"
        f"👤 <b>Клиент:</b> {escape_html(info['client_name'])} ({escape_html(info['client_phone'])})\n"
        f"<i>Окошко снова открыто для записи.</i>"
    )
    try:
        await bot.send_message(chat_id=OWNER_TG_ID, text=cancel_msg, parse_mode="HTML")
    except Exception as e:
        logger.error("Ошибка отправки отмены владельцу: %s", e)

    master_tg_id = info.get("master_tg_id")
    if master_tg_id and int(master_tg_id) != OWNER_TG_ID:
        try:
            await bot.send_message(chat_id=int(master_tg_id), text=cancel_msg, parse_mode="HTML")
        except Exception as e:
            logger.error("Ошибка отправки отмены мастеру: %s", e)

    if notify_client and info.get("client_tg_id") and int(info["client_tg_id"]) != OWNER_TG_ID:
        try:
            await bot.send_message(
                chat_id=int(info["client_tg_id"]),
                text=(
                    f"⚠️ <b>Ваша запись к мастеру {escape_html(info['master_name'])} "
                    f"на {escape_html(info['date_iso'])} в {escape_html(info['time_str'])} отменена.</b>\n"
                    f"Вы можете выбрать другое свободное время в приложении."
                ),
                parse_mode="HTML",
            )
        except Exception as e:
            logger.warning("Не удалось уведомить клиента об отмене: %s", e)


# =====================================================================
# ФОНОВЫЕ АВТОНАПОМИНАНИЯ (ЗА 24 ЧАСА И ЗА 2 ЧАСА)
# =====================================================================
async def reminder_worker():
    logger.info("Фоновая служба автонапоминаний запущена (проверка каждую минуту).")
    while True:
        try:
            now = datetime.now()
            today_iso = now.date().isoformat()
            with sqlite3.connect(DB_PATH) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    """
                    SELECT s.*, m.name AS master_name
                    FROM slots s
                    JOIN masters m ON m.id = s.master_id
                    WHERE s.is_booked = 1
                      AND s.client_tg_id IS NOT NULL
                      AND s.date_iso >= ?
                      AND (s.reminded_24h = 0 OR s.reminded_2h = 0)
                    """,
                    (today_iso,),
                ).fetchall()

            for row in rows:
                try:
                    slot_dt = datetime.strptime(f"{row['date_iso']} {row['time_str']}", "%Y-%m-%d %H:%M")
                except ValueError:
                    continue

                diff_sec = (slot_dt - now).total_seconds()
                if diff_sec <= 0:
                    continue

                slot_id = row["id"]
                client_id = int(row["client_tg_id"])
                confirmed = bool(row["confirmed"])

                # Напоминание за 2 часа (когда осталось от 5 мин до 2 часов)
                if diff_sec <= 2 * 3600 and not row["reminded_2h"]:
                    buttons = []
                    if not confirmed:
                        buttons.append(InlineKeyboardButton(text="✅ Приду", callback_data=f"confirm_{slot_id}"))
                    buttons.append(InlineKeyboardButton(text="❌ Отменить", callback_data=f"client_cancel_{slot_id}"))
                    kb = InlineKeyboardMarkup(inline_keyboard=[buttons])

                    status_line = "\n✅ <i>Вы уже подтвердили этот визит.</i>" if confirmed else "\nПожалуйста, подтвердите, что всё в силе:"
                    try:
                        await bot.send_message(
                            chat_id=client_id,
                            text=(
                                f"⏰ <b>Напоминание: запись через 2 часа!</b>\n\n"
                                f"👩‍🎨 <b>Мастер:</b> {escape_html(row['master_name'])}\n"
                                f"📅 <b>Сегодня в {escape_html(row['time_str'])}</b>"
                                f"{status_line}"
                            ),
                            reply_markup=kb,
                            parse_mode="HTML",
                        )
                    except Exception as e:
                        logger.warning("Не удалось отправить 2h-напоминание клиенту %s: %s", client_id, e)
                    with sqlite3.connect(DB_PATH) as conn:
                        conn.execute("UPDATE slots SET reminded_2h = 1, reminded_24h = 1 WHERE id = ?", (slot_id,))
                        conn.commit()

                # Напоминание за 24 часа (когда осталось от 2 до 24 часов)
                elif 2 * 3600 < diff_sec <= 24 * 3600 and not row["reminded_24h"]:
                    kb = InlineKeyboardMarkup(
                        inline_keyboard=[
                            [
                                InlineKeyboardButton(text="✅ Приду", callback_data=f"confirm_{slot_id}"),
                                InlineKeyboardButton(text="❌ Отменить", callback_data=f"client_cancel_{slot_id}"),
                            ]
                        ]
                    )
                    try:
                        await bot.send_message(
                            chat_id=client_id,
                            text=(
                                f"⏰ <b>Напоминание о записи на маникюр!</b>\n\n"
                                f"👩‍🎨 <b>Мастер:</b> {escape_html(row['master_name'])}\n"
                                f"📅 <b>Дата:</b> {escape_html(row['date_iso'])} в {escape_html(row['time_str'])}\n\n"
                                f"Подтвердите, пожалуйста, ваш визит кнопкой ниже:"
                            ),
                            reply_markup=kb,
                            parse_mode="HTML",
                        )
                    except Exception as e:
                        logger.warning("Не удалось отправить 24h-напоминание клиенту %s: %s", client_id, e)
                    with sqlite3.connect(DB_PATH) as conn:
                        conn.execute("UPDATE slots SET reminded_24h = 1 WHERE id = ?", (slot_id,))
                        conn.commit()
        except Exception as e:
            logger.error("Ошибка в reminder_worker: %s", e)

        await asyncio.sleep(60)


# =====================================================================
# КОМАНДЫ И CALLBACK-КНОПКИ TELEGRAM БОТА
# =====================================================================
@dp.message(CommandStart())
async def cmd_start(message: types.Message):
    parts = (message.text or "").split(maxsplit=1)
    start_arg = parts[1].strip() if len(parts) > 1 else ""

    if start_arg.startswith("master_"):
        invite_token = start_arg[len("master_"):].strip()
        master = link_master_telegram(
            invite_token,
            message.from_user.id,
            message.from_user.username or "",
        )
        if master:
            await message.answer(
                f"✅ <b>Готово! Вы подключены как мастер «{escape_html(master['name'])}».</b>\n\n"
                "Теперь уведомления о новых записях, подтверждениях и отменах ваших клиентов будут приходить прямо в этот чат.",
                parse_mode="HTML",
            )
            if message.from_user.id != OWNER_TG_ID:
                uname = f" (@{escape_html(message.from_user.username)})" if message.from_user.username else ""
                try:
                    await bot.send_message(
                        chat_id=OWNER_TG_ID,
                        text=(
                            f"🔗 <b>Мастер «{escape_html(master['name'])}» подключил Telegram!</b>\n"
                            f"Аккаунт: {escape_html(message.from_user.full_name)}{uname}"
                        ),
                        parse_mode="HTML",
                    )
                except Exception as e:
                    logger.error("Не удалось уведомить владельца о подключении мастера: %s", e)
            return
        else:
            await message.answer(
                "⚠️ Эта ссылка-приглашение недействительна или устарела. Попросите владельца отправить новую.",
                parse_mode="HTML",
            )
            return

    is_owner = message.from_user.id == OWNER_TG_ID
    kb = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="👑 Управление студией и запись" if is_owner else "💅 Записаться на маникюр",
                    web_app=WebAppInfo(url=build_webapp_url()),
                )
            ]
        ]
    )
    if is_owner:
        await message.answer(
            "👑 <b>Панель владельца</b>\n\n"
            "Откройте приложение кнопкой ниже, чтобы добавлять мастеров, выставлять свободные окошки и просматривать записи.",
            reply_markup=kb,
            parse_mode="HTML",
        )
    else:
        await message.answer(
            "✨ <b>Добро пожаловать!</b>\n\n"
            "Нажмите кнопку ниже, чтобы выбрать мастера, посмотреть свободные окошки и оставить пожелания к записи.",
            reply_markup=kb,
            parse_mode="HTML",
        )


@dp.callback_query(F.data.startswith("confirm_"))
async def cb_client_confirm(callback: types.CallbackQuery):
    slot_id_str = callback.data.replace("confirm_", "", 1)
    if not slot_id_str.isdigit():
        await callback.answer("Некорректная запись", show_alert=True)
        return

    res = confirm_booking_by_client(int(slot_id_str), callback.from_user.id)
    if not res.get("ok"):
        await callback.answer(res.get("error", "Запись не найдена"), show_alert=True)
        return

    info = res["info"]
    await callback.answer("Спасибо! Запись подтверждена ✅")
    try:
        await callback.message.edit_reply_markup(reply_markup=None)
        await callback.message.answer(
            f"✅ <b>Вы подтвердили визит!</b> Ждём вас {escape_html(info['date_iso'])} в {escape_html(info['time_str'])} у мастера {escape_html(info['master_name'])}.",
            parse_mode="HTML",
        )
    except Exception:
        pass

    if not res.get("already"):
        confirm_msg = (
            f"✅ <b>Клиент подтвердил запись!</b>\n\n"
            f"👩‍🎨 <b>Мастер:</b> {escape_html(info['master_name'])}\n"
            f"📅 <b>Дата:</b> {escape_html(info['date_iso'])} в {escape_html(info['time_str'])}\n"
            f"👤 <b>Клиент:</b> {escape_html(info['client_name'])} ({escape_html(info['client_phone'])})"
        )
        try:
            await bot.send_message(chat_id=OWNER_TG_ID, text=confirm_msg, parse_mode="HTML")
        except Exception:
            pass
        if info.get("master_tg_id") and int(info["master_tg_id"]) != OWNER_TG_ID:
            try:
                await bot.send_message(chat_id=int(info["master_tg_id"]), text=confirm_msg, parse_mode="HTML")
            except Exception:
                pass


@dp.callback_query(F.data.startswith("client_cancel_"))
async def cb_client_cancel(callback: types.CallbackQuery):
    slot_id_str = callback.data.replace("client_cancel_", "", 1)
    if not slot_id_str.isdigit():
        await callback.answer("Некорректная запись", show_alert=True)
        return

    res = cancel_booking(int(slot_id_str), callback.from_user.id, is_owner=False)
    if not res.get("ok"):
        await callback.answer(res.get("error", "Не удалось отменить"), show_alert=True)
        return

    info = res["info"]
    await callback.answer("Запись отменена")
    try:
        await callback.message.edit_reply_markup(reply_markup=None)
        await callback.message.answer(
            f"❌ <b>Ваша запись на {escape_html(info['date_iso'])} в {escape_html(info['time_str'])} отменена.</b>",
            parse_mode="HTML",
        )
    except Exception:
        pass

    await notify_cancellation(info, cancelled_by_label="клиентом из напоминания", notify_client=False)


@dp.callback_query(F.data.startswith("staff_cancel_"))
async def cb_staff_cancel(callback: types.CallbackQuery):
    slot_id_str = callback.data.replace("staff_cancel_", "", 1)
    if not slot_id_str.isdigit():
        await callback.answer("Некорректная запись", show_alert=True)
        return

    is_owner = callback.from_user.id == OWNER_TG_ID
    res = cancel_booking(
        int(slot_id_str),
        callback.from_user.id,
        is_owner=is_owner,
        allow_assigned_master=True,
    )
    if not res.get("ok"):
        await callback.answer(res.get("error", "Запись уже отменена"), show_alert=True)
        return

    info = res["info"]
    await callback.answer("Запись отменена, окошко снова свободно")
    try:
        await callback.message.edit_reply_markup(reply_markup=None)
    except Exception:
        pass

    who = "владельцем" if is_owner else f"мастером {info['master_name']}"
    await notify_cancellation(info, cancelled_by_label=who, notify_client=True)


# =====================================================================
# HTTP API ДЛЯ TELEGRAM MINI APP (aiohttp)
# =====================================================================
async def handle_index(request: web.Request):
    index_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html")
    return web.FileResponse(
        index_file,
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "Pragma": "no-cache",
        },
    )


async def api_get_state(request: web.Request):
    user = get_request_user(request)
    if not user:
        return web.json_response(
            {"ok": False, "error": "Откройте приложение через Telegram-бота"},
            status=401,
        )
    user_id = int(user["id"])
    is_owner = user_id == OWNER_TG_ID
    slots = serialize_slots_for_user(get_all_slots(), user_id, is_owner)
    payload = {
        "ok": True,
        "is_owner": is_owner,
        "is_banned": is_user_banned(user_id),
        "max_bookings": MAX_ACTIVE_BOOKINGS_PER_USER,
        "masters": get_all_masters(is_owner=is_owner, current_user_id=user_id),
        "slots": slots,
    }
    if is_owner:
        payload["banned_users"] = get_banned_users()
        payload["standard_times"] = get_standard_times()
    return web.json_response(payload)


async def api_owner_add_master(request: web.Request):
    user = get_request_user(request)
    if not user or int(user["id"]) != OWNER_TG_ID:
        return web.json_response({"ok": False, "error": "Доступ только для владельца"}, status=403)

    data = await request.json()
    name = str(data.get("name", "")).strip()
    bio = str(data.get("bio", "")).strip()
    if len(name) < 2:
        return web.json_response({"ok": False, "error": "Введите имя мастера (минимум 2 символа)"}, status=400)

    res = add_master(name, bio)
    return web.json_response(
        {
            **res,
            "masters": get_all_masters(is_owner=True, current_user_id=OWNER_TG_ID),
            "slots": serialize_slots_for_user(get_all_slots(), OWNER_TG_ID, True),
        }
    )


async def api_owner_delete_master(request: web.Request):
    user = get_request_user(request)
    if not user or int(user["id"]) != OWNER_TG_ID:
        return web.json_response({"ok": False, "error": "Доступ только для владельца"}, status=403)

    data = await request.json()
    master_id = data.get("master_id")
    if not str(master_id).isdigit():
        return web.json_response({"ok": False, "error": "Некорректный ID мастера"}, status=400)

    res = delete_master(int(master_id))
    return web.json_response(
        {
            **res,
            "masters": get_all_masters(is_owner=True, current_user_id=OWNER_TG_ID),
            "slots": serialize_slots_for_user(get_all_slots(), OWNER_TG_ID, True),
        }
    )


async def api_owner_toggle_slot(request: web.Request):
    user = get_request_user(request)
    if not user or int(user["id"]) != OWNER_TG_ID:
        return web.json_response({"ok": False, "error": "Доступ только для владельца"}, status=403)

    data = await request.json()
    master_id = data.get("master_id")
    date_iso = str(data.get("date_iso", "")).strip()
    time_str = str(data.get("time_str", "")).strip()
    if not str(master_id).isdigit() or not date_iso or not time_str:
        return web.json_response({"ok": False, "error": "Не указаны мастер, дата или время"}, status=400)

    res = toggle_owner_slot(int(master_id), date_iso, time_str)
    slots = serialize_slots_for_user(get_all_slots(), OWNER_TG_ID, True)
    return web.json_response({**res, "slots": slots})


async def api_owner_bulk_slots(request: web.Request):
    user = get_request_user(request)
    if not user or int(user["id"]) != OWNER_TG_ID:
        return web.json_response({"ok": False, "error": "Доступ только для владельца"}, status=403)

    data = await request.json()
    master_id = data.get("master_id")
    date_iso = str(data.get("date_iso", "")).strip()
    times = data.get("times") or get_standard_times()
    if not str(master_id).isdigit() or not date_iso:
        return web.json_response({"ok": False, "error": "Не указаны мастер или дата"}, status=400)

    bulk_add_slots(int(master_id), date_iso, times)
    slots = serialize_slots_for_user(get_all_slots(), OWNER_TG_ID, True)
    return web.json_response({"ok": True, "slots": slots})


async def api_owner_clear_slots(request: web.Request):
    user = get_request_user(request)
    if not user or int(user["id"]) != OWNER_TG_ID:
        return web.json_response({"ok": False, "error": "Доступ только для владельца"}, status=403)

    data = await request.json()
    master_id = data.get("master_id")
    date_iso = str(data.get("date_iso", "")).strip()
    if not str(master_id).isdigit() or not date_iso:
        return web.json_response({"ok": False, "error": "Не указаны мастер или дата"}, status=400)

    clear_free_slots(int(master_id), date_iso)
    slots = serialize_slots_for_user(get_all_slots(), OWNER_TG_ID, True)
    return web.json_response({"ok": True, "slots": slots})


async def api_owner_fill_week(request: web.Request):
    user = get_request_user(request)
    if not user or int(user["id"]) != OWNER_TG_ID:
        return web.json_response({"ok": False, "error": "Доступ только для владельца"}, status=403)

    data = await request.json()
    master_id = data.get("master_id")
    start_date_iso = str(data.get("start_date_iso", "")).strip()
    if not str(master_id).isdigit():
        return web.json_response({"ok": False, "error": "Не указан мастер"}, status=400)

    res = fill_week_schedule(int(master_id), start_date_iso)
    slots = serialize_slots_for_user(get_all_slots(), OWNER_TG_ID, True)
    return web.json_response({**res, "slots": slots})


async def api_owner_set_standard_times(request: web.Request):
    user = get_request_user(request)
    if not user or int(user["id"]) != OWNER_TG_ID:
        return web.json_response({"ok": False, "error": "Доступ только для владельца"}, status=403)

    data = await request.json()
    times = data.get("times", [])
    res = set_standard_times(times)
    return web.json_response(res)


async def api_owner_ban_user(request: web.Request):
    user = get_request_user(request)
    if not user or int(user["id"]) != OWNER_TG_ID:
        return web.json_response({"ok": False, "error": "Доступ только для владельца"}, status=403)

    data = await request.json()
    target_id = data.get("tg_id")
    name = str(data.get("name", "")).strip()
    if not str(target_id).isdigit():
        return web.json_response({"ok": False, "error": "Некорректный ID пользователя"}, status=400)

    res = ban_user(int(target_id), name)
    return web.json_response({**res, "banned_users": get_banned_users()})


async def api_owner_unban_user(request: web.Request):
    user = get_request_user(request)
    if not user or int(user["id"]) != OWNER_TG_ID:
        return web.json_response({"ok": False, "error": "Доступ только для владельца"}, status=403)

    data = await request.json()
    target_id = data.get("tg_id")
    if not str(target_id).isdigit():
        return web.json_response({"ok": False, "error": "Некорректный ID пользователя"}, status=400)

    res = unban_user(int(target_id))
    return web.json_response({**res, "banned_users": get_banned_users()})


async def api_book_slot(request: web.Request):
    user = get_request_user(request)
    if not user:
        return web.json_response(
            {"ok": False, "error": "Откройте приложение через Telegram-бота"},
            status=401,
        )

    user_id = int(user["id"])
    is_owner = user_id == OWNER_TG_ID
    tg_username = user.get("username", "")

    rate_err = check_rate_limit(user_id)
    if rate_err:
        return web.json_response({"ok": False, "error": rate_err}, status=429)

    data = await request.json()
    master_id = data.get("master_id")
    date_iso = str(data.get("date_iso", "")).strip()
    human_date = str(data.get("human_date", date_iso)).strip()[:40]
    time_str = str(data.get("time_str", "")).strip()
    name = str(data.get("name", "")).strip()[:60]
    phone = str(data.get("phone", "")).strip()[:40]
    wishes = str(data.get("wishes", "")).strip()[:400]
    design_photo_raw = data.get("design_photo")

    if not str(master_id).isdigit() or not (date_iso and time_str and name and phone):
        return web.json_response({"ok": False, "error": "Заполните обязательные поля"}, status=400)
    if len(name) < 2 or len(phone) < 3:
        return web.json_response({"ok": False, "error": "Укажите корректное имя и контакт"}, status=400)

    photo_bytes = decode_design_photo(design_photo_raw) if design_photo_raw else None

    res = book_slot(int(master_id), date_iso, time_str, name, phone, wishes, user_id, tg_username)
    if not res.get("ok"):
        slots = serialize_slots_for_user(get_all_slots(), user_id, is_owner)
        return web.json_response({**res, "slots": slots}, status=400)

    record_user_action(user_id)
    master = res["master"]
    slot_id = res["slot_id"]
    wishes_block = escape_html(wishes) if wishes else "Без дополнительных пожеланий"
    tg_link = f" (@{escape_html(tg_username)})" if tg_username else ""

    booking_msg = (
        f"💅 <b>Новая запись на маникюр!</b>\n\n"
        f"👩‍🎨 <b>Мастер:</b> {escape_html(master['name'])}\n"
        f"📅 <b>Дата:</b> {escape_html(human_date)} ({escape_html(date_iso)})\n"
        f"🕒 <b>Время:</b> {escape_html(time_str)}\n"
        f"👤 <b>Клиент:</b> {escape_html(name)}{tg_link}\n"
        f"📞 <b>Контакт:</b> {escape_html(phone)}\n\n"
        f"💬 <b>Пожелания клиента:</b>\n"
        f"<blockquote>{wishes_block}</blockquote>"
    )
    staff_kb = build_staff_booking_kb(slot_id, user_id, tg_username)

    async def send_staff_notice(target_chat_id: int):
        try:
            if photo_bytes:
                await bot.send_photo(
                    chat_id=target_chat_id,
                    photo=BufferedInputFile(photo_bytes, filename="design.jpg"),
                    caption=booking_msg[:1024],
                    parse_mode="HTML",
                    reply_markup=staff_kb,
                )
            else:
                await bot.send_message(
                    chat_id=target_chat_id,
                    text=booking_msg,
                    parse_mode="HTML",
                    reply_markup=staff_kb,
                )
        except Exception as e:
            logger.error("Ошибка отправки уведомления в чат %s: %s", target_chat_id, e)

    # 1. Владельцу
    await send_staff_notice(OWNER_TG_ID)

    # 2. Мастеру (если подключён и это не владелец)
    master_tg_id = master.get("tg_id")
    if master_tg_id and int(master_tg_id) != OWNER_TG_ID:
        await send_staff_notice(int(master_tg_id))

    # 3. Подтверждение клиенту
    if not is_owner:
        try:
            await bot.send_message(
                chat_id=user_id,
                text=(
                    f"✅ <b>Вы записаны на маникюр!</b>\n\n"
                    f"👩‍🎨 <b>Мастер:</b> {escape_html(master['name'])}\n"
                    f"📅 <b>Дата:</b> {escape_html(human_date)}\n"
                    f"🕒 <b>Время:</b> {escape_html(time_str)}\n"
                    f"💬 <b>Ваши пожелания:</b> {wishes_block}\n\n"
                    f"<i>Мы напомним вам о визите за сутки и за 2 часа.</i>"
                ),
                parse_mode="HTML",
            )
        except Exception as e:
            logger.warning("Не удалось отправить подтверждение клиенту %s: %s", user_id, e)

    slots = serialize_slots_for_user(get_all_slots(), user_id, is_owner)
    return web.json_response({"ok": True, "slots": slots})


async def api_cancel_booking(request: web.Request):
    user = get_request_user(request)
    if not user:
        return web.json_response(
            {"ok": False, "error": "Откройте приложение через Telegram-бота"},
            status=401,
        )

    user_id = int(user["id"])
    is_owner = user_id == OWNER_TG_ID

    rate_err = check_rate_limit(user_id)
    if rate_err:
        return web.json_response({"ok": False, "error": rate_err}, status=429)

    data = await request.json()
    slot_id = data.get("slot_id")

    if not str(slot_id).isdigit():
        return web.json_response({"ok": False, "error": "Некорректный ID записи"}, status=400)

    res = cancel_booking(int(slot_id), user_id, is_owner)
    if res.get("ok"):
        record_user_action(user_id)
        info = res["info"]
        who = "владельцем" if is_owner else "клиентом"
        await notify_cancellation(info, cancelled_by_label=who, notify_client=is_owner)

    slots = serialize_slots_for_user(get_all_slots(), user_id, is_owner)
    return web.json_response({**res, "slots": slots})


async def main():
    global BOT_USERNAME
    init_db()

    me = await bot.get_me()
    BOT_USERNAME = me.username or ""
    logger.info("Бот авторизован как @%s", BOT_USERNAME)

    # Увеличенный client_max_size (6 МБ) для приёма сжатых фото дизайна
    app = web.Application(middlewares=[cors_middleware], client_max_size=6 * 1024 * 1024)
    app.router.add_get("/", handle_index)
    app.router.add_get("/health", lambda req: web.Response(text="ok"))
    app.router.add_get("/api/state", api_get_state)
    app.router.add_post("/api/owner/masters/add", api_owner_add_master)
    app.router.add_post("/api/owner/masters/delete", api_owner_delete_master)
    app.router.add_post("/api/owner/toggle", api_owner_toggle_slot)
    app.router.add_post("/api/owner/bulk", api_owner_bulk_slots)
    app.router.add_post("/api/owner/clear", api_owner_clear_slots)
    app.router.add_post("/api/owner/fill_week", api_owner_fill_week)
    app.router.add_post("/api/owner/copy_week", api_owner_fill_week)
    app.router.add_post("/api/owner/settings/standard_times", api_owner_set_standard_times)
    app.router.add_post("/api/owner/ban", api_owner_ban_user)
    app.router.add_post("/api/owner/unban", api_owner_unban_user)
    app.router.add_post("/api/book", api_book_slot)
    app.router.add_post("/api/cancel", api_cancel_booking)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", PORT)
    await site.start()
    logger.info("Сервер Mini App v4 (автонапоминания + фото + копирование недели + запрет записи к себе) запущен на порту %s", PORT)

    reminder_task = asyncio.create_task(reminder_worker())
    try:
        await dp.start_polling(bot)
    finally:
        reminder_task.cancel()


if __name__ == "__main__":
    asyncio.run(main())
