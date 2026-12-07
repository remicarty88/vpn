import os

from dotenv import load_dotenv

load_dotenv()

BOT_TOKEN = (os.getenv("BOT_TOKEN") or "").strip()
BOT_NAME = (os.getenv("BOT_NAME") or "VPN").strip() or "VPN"

# Запускать ли Telegram-бота (polling/webhook). Если 0 — работает только
# веб-сервер со ссылками-подписками и Mini App, Telegram не трогаем.
TELEGRAM_ENABLED = (os.getenv("TELEGRAM_ENABLED") or "1").strip().lower() not in ("0", "false", "no")

PORT = int(os.getenv("PORT") or "8080")

# Публичный домен для ссылок-подписок. На Railway его всегда отдаёт платформа
# в RAILWAY_PUBLIC_DOMAIN — он приоритетнее ручного PUBLIC_URL, иначе старый
# адрес туннеля из .env «утекает» в боевую ссылку. Локально (без Railway)
# используем PUBLIC_URL.
PUBLIC_DOMAIN = (os.getenv("RAILWAY_PUBLIC_DOMAIN") or "").strip()
PUBLIC_URL = (os.getenv("PUBLIC_URL") or "").strip()
if PUBLIC_DOMAIN:
    PUBLIC_URL = "https://" + PUBLIC_DOMAIN
PUBLIC_URL = PUBLIC_URL.rstrip("/")

# Секрет для подписи ссылок-подписок (по умолчанию — токен бота).
SECRET = (os.getenv("SECRET") or "").strip() or BOT_TOKEN

ADMIN_ID = int((os.getenv("ADMIN_ID") or "0").strip() or "0")

# Сколько конфигов показывать в чате и сколько класть в подписку.
# Оставляем только 10 самых быстрых рабочих — и в чате, и в подписке, и в UI.
TOP_N = int(os.getenv("TOP_N") or "10")
SUB_N = int(os.getenv("SUB_N") or "10")

# Отсекаем слабые сервера: максимальная задержка (мс) и лимит количества в выдаче.
# Жёсткий фильтр: в подписку/UI попадают только самые быстрые.
# Задержка тут — РЕАЛЬНЫЙ round-trip через прокси (не TCP-хендшейк), поэтому порог
# заметно выше «пинга» из Hiddify. 0 = без абсолютного порога (только топ по скорости).
MAX_LATENCY = int(os.getenv("MAX_LATENCY") or "1000")
MAX_SERVERS = int(os.getenv("MAX_SERVERS") or "10")

# Реальная проверка узлов через ядро sing-box: сколько кандидатов (после быстрого
# TCP-префильтра) прогонять через настоящий прокси-запрос. Большое значение нужно
# потому, что самые «быстрые» по TCP — это часто edge Cloudflare, которые не проксируют.
# На Railway лучше 150-200: больше — лишний CPU/RAM.
VERIFY_N = int(os.getenv("VERIFY_N") or "200")
SINGBOX_PATH = (os.getenv("SINGBOX_PATH") or "").strip()

# Оставлять только зарубежные узлы (сервера, расположенные НЕ в России): 1 = вкл.
GEO_FILTER = (os.getenv("GEO_FILTER") or "1").strip().lower() not in ("0", "false", "no")

# TTL кэша рабочих конфигов, секунды.
REFRESH_TTL = int(os.getenv("REFRESH_TTL") or "1200")

# BOT_TOKEN не обязателен: если Telegram отключён (TELEGRAM_ENABLED=0),
# бот не запускается, а для подписи ссылок используется SECRET (или BOT_TOKEN,
# если он задан).
