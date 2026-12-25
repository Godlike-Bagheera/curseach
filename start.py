"""Единая точка входа: учебная цель + сканер одной командой.

Ставит зависимости СТРОГО по requirements.txt (с пинами), поднимает оба
сервиса, сам находит свободные порты и открывает браузер. Ctrl+C гасит оба.

PDF рендерится через Playwright/Chromium. Пакет playwright ставится
отдельным шагом (не в requirements.txt — у него разные sha256 на разных
платформах, а pip --require-hashes требует хеш для каждого пакета в файле).
Chromium скачивается автоматически при первом запуске.
"""

import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from urllib.parse import urlparse

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
REQ_FILE = os.path.join(REPO_ROOT, "requirements.txt")
os.chdir(REPO_ROOT)
sys.path.insert(0, REPO_ROOT)
if os.name == "nt":
    os.system("")  # включить ANSI-цвета в консоли Windows 10+

PLAYWRIGHT_VERSION = "1.65.2"


def _parse_pins(text):
    """name==version из requirements.txt (комментарии/-r/extras/маркеры игнорируем)."""
    pins = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*==\s*([^\s;]+)", line)
        if m:
            pins.append((m.group(1), m.group(3)))
    return pins


def _installed_version(name):
    try:
        from importlib import metadata

        return metadata.version(name)
    except Exception:
        return None


def _ensure_pip():
    try:
        import pip  # noqa: F401
    except Exception:
        subprocess.check_call([sys.executable, "-m", "ensurepip", "--upgrade"])
        return
    try:
        major = int(pip.__version__.split(".")[0])
    except Exception:
        major = 0
    if major < 21:
        subprocess.call([sys.executable, "-m", "pip", "install", "--upgrade", "pip>=23"])


def _pip_install_cmd(*extra):
    return [sys.executable, "-m", "pip", "install", "--disable-pip-version-check", *extra, "-r", REQ_FILE]


def _run_pip(cmd):
    """pip с перехватом вывода: диагностика без простыни gcc-ошибок в консоли."""
    return subprocess.run(cmd, capture_output=True, text=True)


def _devel_packages_hint():
    """Команда установки заголовков Python/компилятора под платформу."""
    if sys.platform == "win32":
        return (
            "Windows: Python 3.12/3.13 с python.org (галочка 'Add python.exe to PATH') "
            "или Docker/WSL2 — компилятор не нужен"
        )
    if sys.platform == "darwin":
        return "macOS: xcode-select --install (или Docker)."
    distro = ""
    try:
        with open("/etc/os-release", encoding="utf-8") as f:
            for line in f:
                if line.startswith("ID="):
                    distro = line.strip().split("=", 1)[1].strip('"')
                    break
    except OSError:
        pass
    if distro in ("fedora", "rhel", "centos", "rocky", "almalinux", "ol"):
        return "sudo dnf install python3-devel gcc libffi-devel libjpeg-turbo-devel zlib-devel"
    if distro in ("debian", "ubuntu", "linuxmint", "pop"):
        return "sudo apt-get install python3-dev build-essential libffi-dev libjpeg-dev zlib1g-dev"
    if distro == "alpine":
        return "sudo apk add python3-dev gcc musl-dev libffi-dev jpeg-dev zlib-dev"
    return "sudo apt-get install python3-dev build-essential libffi-dev  # или sudo dnf install python3-devel gcc"


def ensure_dependencies():
    _ensure_pip()
    with open(REQ_FILE, encoding="utf-8") as f:
        pins = _parse_pins(f.read())
    missing = [(n, v) for n, v in pins if _installed_version(n) != v]
    if not missing:
        return
    print(
        f"[start] доустанавливаю {len(missing)} пакетов строго по requirements.txt: "
        + ", ".join(f"{n}=={v}" for n, v in missing)
    )
    res = _run_pip(_pip_install_cmd("--only-binary", ":all:"))
    if res.returncode != 0:
        print("[start] wheels не подошли — пробую сборку из исходников (может занять несколько минут)...")
        res = _run_pip(_pip_install_cmd())
    if res.returncode != 0:
        out = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
        print("\n".join(out.splitlines()[-20:]))
        print("\n\033[31m[start] Не удалось установить зависимости.\033[0m")
        if "Python.h" in out:
            print("[start] Не хватает заголовков Python (Python.h). Установите их и перезапустите start.py:")
        else:
            print("[start] Готовые wheels захэшированы для Linux/Windows/macOS, Python 3.11–3.13.")
            print("[start] Варианты: Python 3.12/3.13, Docker (docker build -t curseach .) или компилятор:")
        print("    " + _devel_packages_hint())
        raise SystemExit(1)


def ensure_playwright():
    """Гарантирует: пакет playwright установлен + Chromium скачан.

    playwright НЕ в requirements.txt (у него разные sha256 по платформам, а
    pip --require-hashes требует хеш для каждого пакета в файле). Ставим
    его отдельным шагом — и локально, и в Dockerfile.
    """
    if _installed_version("playwright") is None:
        print(f"[start] доустанавливаю playwright=={PLAYWRIGHT_VERSION}...")
        try:
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pip",
                    "install",
                    "--disable-pip-version-check",
                    f"playwright=={PLAYWRIGHT_VERSION}",
                ],
                check=True,
            )
        except Exception as e:
            print(f"\033[31m[start] Не удалось установить playwright ({e}). PDF будет недоступен.\033[0m")
            return
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            p.chromium.launch().close()
        return
    except Exception:
        pass
    print("[start] Первый запуск: скачиваю Chromium для PDF-экспорта (~150 МБ)...")
    try:
        subprocess.run(
            [sys.executable, "-m", "playwright", "install", "chromium"],
            check=True,
        )
    except Exception as e:
        print(f"[start] ВНИМАНИЕ: не удалось установить Chromium ({e}). PDF будет недоступен.")


def _pick_ports(api_preferred, web_preferred):
    """Два РАЗНЫХ свободных порта: цель и сканер не должны занять один и тот же."""
    api_port = _free_port(api_preferred)
    web_port = _free_port(web_preferred)
    if web_port == api_port:
        web_port = _free_port(web_port + 1)
    return api_port, web_port


def _free_port(preferred):
    for port in range(preferred, preferred + 50):
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise RuntimeError("не нашёл свободный порт")


def _ensure_postgres():
    """Гарантирует доступный PostgreSQL ДО импорта приложений.

    Без БД lifespan сканера падает и uvicorn завершается, но браузер всё равно
    открывался («не удаётся подключиться к 127.0.0.1»). Теперь: если БД на
    localhost недоступна и есть docker — поднимаем контейнер curseach-pg и ждём
    готовности; иначе печатаем понятную инструкцию и завершаем процесс.
    """
    dsn = os.environ.get("DATABASE_URL", "postgresql://curseach:curseach@localhost:5432/curseach")
    try:
        import psycopg2
    except ImportError:
        print("\033[31m[start] psycopg2 не установлен — запустите start.py без --skip-install.\033[0m")
        raise SystemExit(1)
    try:
        host = (urlparse(dsn).hostname or "localhost").lower()
    except ValueError:
        host = "localhost"

    def _ok(timeout=3):
        try:
            conn = psycopg2.connect(dsn, connect_timeout=timeout)
            conn.close()
            return True
        except Exception:
            return False

    if _ok():
        return

    if host in ("localhost", "127.0.0.1", "::1") and shutil.which("docker"):
        print("[start] PostgreSQL недоступен — поднимаю контейнер curseach-pg (postgres:16-alpine)...")
        res = subprocess.run(
            [
                "docker", "run", "-d", "--name", "curseach-pg", "-p", "5432:5432",
                "-e", "POSTGRES_USER=curseach", "-e", "POSTGRES_PASSWORD=curseach",
                "-e", "POSTGRES_DB=curseach",
                "-v", "curseach_pgdata:/var/lib/postgresql/data", "postgres:16-alpine",
            ],
            capture_output=True, text=True,
        )
        if res.returncode != 0:
            subprocess.run(["docker", "start", "curseach-pg"], capture_output=True, text=True)
        for _ in range(60):
            if _ok():
                print("[start] PostgreSQL готов.")
                return
            time.sleep(1)
        print("\033[31m[start] PostgreSQL не поднялся за 60с. Проверьте: docker ps / docker logs curseach-pg\033[0m")
        raise SystemExit(1)

    print("\033[31m[start] PostgreSQL недоступен по адресу:\033[0m " + dsn)
    print("  Варианты запуска:")
    print("  1) Docker (проще всего): docker compose up -d --build  (поднимет db + сканер + Juice Shop)")
    print("  2) Отдельный контейнер БД:")
    print("     docker run -d --name curseach-pg -p 5432:5432 \\")
    print("       -e POSTGRES_USER=curseach -e POSTGRES_PASSWORD=curseach -e POSTGRES_DB=curseach \\")
    print("       -v curseach_pgdata:/var/lib/postgresql/data postgres:16-alpine")
    print("  3) Готовая БД: DATABASE_URL=postgresql://user:pass@host:5432/db python start.py")
    raise SystemExit(1)


def main():
    args = sys.argv[1:]
    if "--skip-install" not in args:
        ensure_dependencies()
        ensure_playwright()

    _ensure_postgres()

    import uvicorn

    from main import app as target_app
    from scanner.app import app as scanner_app

    api_port, web_port = _pick_ports(
        int(os.environ.get("API_PORT", "8000")), int(os.environ.get("SCANNER_PORT", "8001"))
    )
    api_host = os.environ.get("API_HOST", "127.0.0.1")
    web_host = os.environ.get("SCANNER_HOST", "127.0.0.1")
    if web_host not in ("127.0.0.1", "localhost", "::1") and not os.environ.get("SCANNER_ADMIN_PASSWORD"):
        print("\n\033[31m[ВНИМАНИЕ] Сканер слушает публичный интерфейс с паролем по умолчанию admin/admin!\033[0m")
        print("  Задайте SCANNER_ADMIN_PASSWORD и SCANNER_GUEST_PASSWORD перед публичным деплоем.\n")

    servers = [
        uvicorn.Server(uvicorn.Config(target_app, host=api_host, port=api_port, log_level="warning")),
        uvicorn.Server(uvicorn.Config(scanner_app, host=web_host, port=web_port, log_level="warning")),
    ]
    threads = [threading.Thread(target=s.run, daemon=True) for s in servers]
    for t in threads:
        t.start()
    for s in servers:
        for _ in range(100):
            if s.started:
                break
            time.sleep(0.1)

    if not all(s.started for s in servers):
        print("\n\033[31m[start] Сервисы не поднялись (чаще всего — недоступен PostgreSQL).\033[0m")
        print("  Проверьте DATABASE_URL и доступность БД. Браузер не открываю.")
        raise SystemExit(1)

    url = f"http://{'127.0.0.1' if web_host == '0.0.0.0' else web_host}:{web_port}"
    print("\n\033[32m=== DevSecOps Scanner запущен ===\033[0m")
    print(f"  Цель (уязвимое API): http://127.0.0.1:{api_port}  (Swagger: /docs)")
    print(f"  Сканер:              {url}")
    print("  Вход: admin / admin  (пароль можно задать через SCANNER_ADMIN_PASSWORD)")
    print("  Ctrl+C — остановить оба сервиса\n")
    if "--no-browser" not in args:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        while any(t.is_alive() for t in threads):
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n[start] останавливаю сервисы...")
        for s in servers:
            s.should_exit = True
        for t in threads:
            t.join(timeout=5)


if __name__ == "__main__":
    main()
