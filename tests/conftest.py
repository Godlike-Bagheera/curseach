import os
import uuid
from urllib.parse import urlsplit, urlunsplit

import pytest

# Тестовая БД — настоящий PostgreSQL. DATABASE_URL берётся из окружения
# (CI поднимает сервис-контейнер postgres:16-alpine). Если не задан —
# поднимаем временный Postgres через pgserver (не работает под root).
if not os.environ.get("DATABASE_URL"):
    try:
        import pgserver
    except ImportError:
        raise SystemExit(
            "DATABASE_URL не задан, а pgserver не установлен (нет колеса для этой версии Python). "
            "Задайте DATABASE_URL с доступным PostgreSQL, например: "
            "postgresql://curseach:curseach@localhost:5432/curseach"
        ) from None

    _pg = pgserver.get_server("/tmp/curseach_test_pgdata", cleanup_mode="stop")
    os.environ["DATABASE_URL"] = _pg.get_uri()
# Тесты гоняют сканы локально — RPS-лимит не нужен, таймаут побольше.
os.environ.setdefault("SCAN_RPS", "0")
os.environ.setdefault("SCAN_TOTAL_TIMEOUT", "180")


def make_test_db() -> str:
    """Пустая БД test_<uuid> на том же сервере — аналог tmp-файла SQLite."""
    import psycopg2

    name = "test_" + uuid.uuid4().hex[:12]
    conn = psycopg2.connect(os.environ["DATABASE_URL"], connect_timeout=5)
    conn.autocommit = True
    conn.cursor().execute(f'CREATE DATABASE "{name}"')
    conn.close()
    return urlunsplit(urlsplit(os.environ["DATABASE_URL"])._replace(path="/" + name))


def drop_test_db(url: str) -> None:
    import psycopg2

    name = urlsplit(url).path.lstrip("/")
    conn = psycopg2.connect(os.environ["DATABASE_URL"], connect_timeout=5)
    conn.autocommit = True
    conn.cursor().execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
    conn.close()


@pytest.fixture()
def fresh_db(monkeypatch):
    """Изолированная пустая БД на один тест (замена monkeypatch DB_PATH)."""
    import database

    url = make_test_db()
    monkeypatch.setattr(database, "DATABASE_URL", url)
    database.init_db()
    yield url
    drop_test_db(url)


@pytest.fixture(autouse=True)
def _reset_auth_state():
    """Изоляция тестов: глобальные сессии и rate-limit логина не протекают между тестами."""
    from scanner import security

    security._login_attempts.clear()
    security.sessions.clear()
    yield
    security._login_attempts.clear()
    security.sessions.clear()


@pytest.fixture(autouse=True)
def _ensure_db_schema():
    """Схема тестовой БД не должна зависеть от порядка запуска файлов.

    init_db() идемпотентен (CREATE TABLE IF NOT EXISTS).
    """
    import database

    database.init_db()
    yield
