import asyncio
import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import time
from collections import defaultdict
from datetime import datetime
from urllib.parse import parse_qsl, urlencode

from aiohttp import web
from aiogram import Bot, Dispatcher, types
from aiogram.filters import CommandStart
from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup, WebAppInfo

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
MAX_ACTIVE_BOOKINGS_PER_USER = int(os.getenv("MAX_ACTIVE_BOOKINGS_PER_USER", "1"))  # 1 активная запись на человека в целом
ACTION_COOLDOWN_SECONDS = int(os.getenv("ACTION_COOLDOWN_SECONDS", "15"))           # Пауза между записью/отменой (сек)
MAX_ACTIONS_PER_HOUR = int(os.getenv("MAX_ACTIONS_PER_HOUR", "5"))                  # Макс. записей/отмен в час на клиента
INIT_DATA_MAX_AGE_SECONDS = int(os.getenv("INIT_DATA_MAX_AGE_SECONDS", "86400"))    # Срок жизни подписи Telegram (24ч)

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

        # Проверяем, существует ли таблица slots и есть ли в ней колонка master_id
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
                    UNIQUE(master_id, date_iso, time_str)
                )
                """
            )
        else:
            cols = [r[1] for r in conn.execute("PRAGMA table_info(slots)").fetchall()]
            if "master_id" not in cols:
                logger.info("Миграция базы данных: добавляем поддержку нескольких мастеров...")
                # Создаём дефолтного мастера, если список мастеров пуст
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
                logger.info("Миграция базы данных завершена успешно.")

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
def get_all_masters(is_owner: bool = False) -> list[dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM masters WHERE is_active = 1 ORDER BY id ASC"
        ).fetchall()
        result = []
        for r in rows:
            d = dict(r)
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

        # 1 активная запись на человека В ЦЕЛОМ по всей студии (владелец не ограничен)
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

        now_str = now_dt.strftime("%d.%m.%Y %H:%M")
        cur = conn.execute(
            """
            UPDATE slots
            SET is_booked = 1,
                client_name = ?,
                client_phone = ?,
                client_wishes = ?,
                client_tg_id = ?,
                client_username = ?,
                created_at = ?
            WHERE master_id = ? AND date_iso = ? AND time_str = ? AND is_booked = 0
            """,
            (name, phone, wishes, client_tg_id, client_username, now_str, master_id, date_iso, time_str),
        )
        if cur.rowcount == 0:
            conn.rollback()
            return {"ok": False, "error": "К сожалению, это время уже заняли или оно недоступно."}

        conn.commit()
        return {"ok": True, "master": master}


def cancel_booking(slot_id: int, requester_id: int, is_owner: bool):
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
            return {"ok": False, "error": "Запись не найдена"}

        if not is_owner and row["client_tg_id"] != requester_id:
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
                created_at = NULL
            WHERE id = ?
            """,
            (slot_id,),
        )
        conn.commit()
        return {"ok": True, "info": info}


def escape_html(text: str) -> str:
    return (
        str(text or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


# =====================================================================
# КОМАНДЫ TELEGRAM БОТА (Включая авто-привязку мастеров по ссылке!)
# =====================================================================
@dp.message(CommandStart())
async def cmd_start(message: types.Message):
    parts = (message.text or "").split(maxsplit=1)
    start_arg = parts[1].strip() if len(parts) > 1 else ""

    # Авто-подключение Telegram мастера по ссылке-приглашению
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
                "Теперь уведомления о всех новых записях и отменах ваших клиентов будут приходить прямо в этот чат.",
                parse_mode="HTML",
            )
            if message.from_user.id != OWNER_TG_ID:
                uname = f" (@{escape_html(message.from_user.username)})" if message.from_user.username else ""
                try:
                    await bot.send_message(
                        chat_id=OWNER_TG_ID,
                        text=(
                            f"🔗 <b>Мастер «{escape_html(master['name'])}» подключил Telegram!</b>\n"
                            f"Аккаунт: {escape_html(message.from_user.full_name)}{uname}\n"
                            "Теперь уведомления по его клиентам будут приходить ему автоматически."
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
            "Откройте приложение кнопкой ниже, чтобы добавлять мастеров, выставлять свободные окошки и просматривать записи.\n"
            "Уведомления о новых записях будут приходить вам и подключённому мастеру.",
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


# =====================================================================
# HTTP API ДЛЯ TELEGRAM MINI APP (aiohttp)
# =====================================================================
async def handle_index(request: web.Request):
    index_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html")
    return web.FileResponse(index_file)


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
        "masters": get_all_masters(is_owner=is_owner),
        "slots": slots,
    }
    if is_owner:
        payload["banned_users"] = get_banned_users()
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
            "masters": get_all_masters(is_owner=True),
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
            "masters": get_all_masters(is_owner=True),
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
    times = data.get("times", ["10:30", "12:00", "13:30", "15:00", "16:30", "18:00"])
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

    if not str(master_id).isdigit() or not (date_iso and time_str and name and phone):
        return web.json_response({"ok": False, "error": "Заполните обязательные поля"}, status=400)
    if len(name) < 2 or len(phone) < 3:
        return web.json_response({"ok": False, "error": "Укажите корректное имя и контакт"}, status=400)

    res = book_slot(int(master_id), date_iso, time_str, name, phone, wishes, user_id, tg_username)
    if not res.get("ok"):
        slots = serialize_slots_for_user(get_all_slots(), user_id, is_owner)
        return web.json_response({**res, "slots": slots}, status=400)

    record_user_action(user_id)
    master = res["master"]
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

    # 1. Уведомление владельцу
    try:
        await bot.send_message(chat_id=OWNER_TG_ID, text=booking_msg, parse_mode="HTML")
    except Exception as e:
        logger.error("Ошибка отправки уведомления владельцу: %s", e)

    # 2. Уведомление подключённому мастеру (если это не сам владелец)
    master_tg_id = master.get("tg_id")
    if master_tg_id and int(master_tg_id) != OWNER_TG_ID:
        try:
            await bot.send_message(chat_id=int(master_tg_id), text=booking_msg, parse_mode="HTML")
        except Exception as e:
            logger.error("Ошибка отправки уведомления мастеру %s: %s", master_tg_id, e)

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
                    f"💬 <b>Ваши пожелания:</b> {wishes_block}"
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
        cancel_msg = (
            f"⚠️ <b>Запись отменена ({who})</b>\n\n"
            f"👩‍🎨 <b>Мастер:</b> {escape_html(info['master_name'])}\n"
            f"📅 <b>Дата:</b> {escape_html(info['date_iso'])} в {escape_html(info['time_str'])}\n"
            f"👤 <b>Клиент:</b> {escape_html(info['client_name'])} ({escape_html(info['client_phone'])})\n"
            f"<i>Окошко снова открыто для записи.</i>"
        )
        # 1. Владельцу
        try:
            await bot.send_message(chat_id=OWNER_TG_ID, text=cancel_msg, parse_mode="HTML")
        except Exception as e:
            logger.error("Ошибка отправки уведомления об отмене владельцу: %s", e)

        # 2. Мастеру
        master_tg_id = info.get("master_tg_id")
        if master_tg_id and int(master_tg_id) != OWNER_TG_ID:
            try:
                await bot.send_message(chat_id=int(master_tg_id), text=cancel_msg, parse_mode="HTML")
            except Exception as e:
                logger.error("Ошибка отправки уведомления об отмене мастеру: %s", e)

        # 3. Клиенту (если отменил владелец)
        if is_owner and info.get("client_tg_id") and info["client_tg_id"] != OWNER_TG_ID:
            try:
                await bot.send_message(
                    chat_id=info["client_tg_id"],
                    text=(
                        f"⚠️ <b>Ваша запись к мастеру {escape_html(info['master_name'])} "
                        f"на {escape_html(info['date_iso'])} в {escape_html(info['time_str'])} отменена.</b>\n"
                        f"Вы можете выбрать другое свободное время в приложении."
                    ),
                    parse_mode="HTML",
                )
            except Exception as e:
                logger.warning("Не удалось уведомить клиента об отмене: %s", e)

    slots = serialize_slots_for_user(get_all_slots(), user_id, is_owner)
    return web.json_response({**res, "slots": slots})


async def main():
    global BOT_USERNAME
    init_db()

    me = await bot.get_me()
    BOT_USERNAME = me.username or ""
    logger.info("Бот авторизован как @%s", BOT_USERNAME)

    app = web.Application(middlewares=[cors_middleware])
    app.router.add_get("/", handle_index)
    app.router.add_get("/health", lambda req: web.Response(text="ok"))
    app.router.add_get("/api/state", api_get_state)
    app.router.add_post("/api/owner/masters/add", api_owner_add_master)
    app.router.add_post("/api/owner/masters/delete", api_owner_delete_master)
    app.router.add_post("/api/owner/toggle", api_owner_toggle_slot)
    app.router.add_post("/api/owner/bulk", api_owner_bulk_slots)
    app.router.add_post("/api/owner/clear", api_owner_clear_slots)
    app.router.add_post("/api/owner/ban", api_owner_ban_user)
    app.router.add_post("/api/owner/unban", api_owner_unban_user)
    app.router.add_post("/api/book", api_book_slot)
    app.router.add_post("/api/cancel", api_cancel_booking)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", PORT)
    await site.start()
    logger.info(
        "Сервер Mini App v3 (мастера + авто-ссылки + защита, лимит=%s) запущен на порту %s",
        MAX_ACTIVE_BOOKINGS_PER_USER,
        PORT,
    )

    await dp.start_polling(bot)


if __name__ == "__main__":
    asyncio.run(main())
