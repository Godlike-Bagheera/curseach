# curseach — DevSecOps-сканер API

<!-- JUICE_SHOP_QUICKSTART_START -->
## Быстрый старт: сканирование OWASP Juice Shop (Linux / Red OS / Docker)

Этот раздел — как правильно запустить, начать скан и проверить, что всё работает.
Преподавателю достаточно: поднять два контейнера, ввести URL цели + два аккаунта, нажать «Полное».
Никакие файлы подкладывать и спеки грузить не нужно — сканер сам распознаёт цель, находит
спеку и логинится.

### 0. Свежий код в образе (обязательно)
Патч должен попасть внутрь контейнера, иначе будет старый код:
```bash
git pull origin main
docker compose up -d --build
```

### 1. Подними Juice Shop и сканер в ОДНОЙ сети
На Linux (в т.ч. Red OS) `host.docker.internal` по умолчанию НЕ работает. Надёжнее всего —
общая docker-сеть и обращение к цели по имени контейнера:
```bash
docker network create scanlab
docker run -d --name juice --network scanlab -p 3000:3000 bkimminich/juice-shop
docker compose up -d --build
docker ps --format '{{.Names}}\t{{.Ports}}'      # найди контейнер сканера (порт 8001)
docker network connect scanlab <ИМЯ_КОНТЕЙНЕРА_СКАНЕРА>
```
Цель в UI сканера: **http://juice:3000**.
Альтернатива: добавь в compose.yaml `extra_hosts: ["host.docker.internal:host-gateway"]`,
пересобери и используй `http://host.docker.internal:3000`. Если сканер на хосте — `http://localhost:3000`.

### 2. Preflight: как понять, что всё сработает
а) Патч внутри образа сканера:
```bash
SCANNER=<ИМЯ_КОНТЕЙНЕРА_СКАНЕРА>
docker exec "$SCANNER" python -c "import scanner.tasks as t; print('patch OK' if hasattr(t,'discover_spec') and hasattr(t,'_extract_login_token') else 'NO PATCH')"
```
Ожидаемо: `patch OK`. Если `NO PATCH` — пересобери образ (`--build`).

б) Один скрипт проверяет всё сразу (доступность цели, распознавание, спеку, оба логина, SQLi):
```bash
docker exec "$SCANNER" python - <<'PY'
import json, urllib.request, urllib.error
B = "http://juice:3000"
def get(p): return urllib.request.urlopen(B + p, timeout=5).read().decode()
def login(email, pw):
    req = urllib.request.Request(B + "/rest/user/login",
        data=json.dumps({"email": email, "password": pw}).encode(),
        headers={"Content-Type": "application/json"})
    return json.loads(urllib.request.urlopen(req, timeout=5).read())
ok = []
try: ok.append(("цель доступна + title Juice Shop", "<title>OWASP Juice Shop</title>" in get("/")))
except Exception as e: ok.append(("цель доступна", False)); print("ERR:", e)
try: ok.append(("swagger-ui-init.js содержит swaggerDoc", "swaggerDoc" in get("/api-docs/swagger-ui-init.js")))
except Exception: ok.append(("swaggerDoc", False))
try: ok.append(("логин admin -> token", bool(login("admin@juice-sh.op","admin123").get("authentication",{}).get("token"))))
except Exception: ok.append(("логин admin", False))
try: ok.append(("логин jim -> token", bool(login("jim@juice-sh.op","ncc-1701").get("authentication",{}).get("token"))))
except Exception: ok.append(("логин jim", False))
try:
    get("/rest/products/search?q='"); ok.append(("SQLi-поверхность 500", False))
except urllib.error.HTTPError as e:
    ok.append(("SQLi: 500 + SQLITE_ERROR", e.code == 500 and "SQLITE_ERROR" in e.read().decode()))
except Exception: ok.append(("SQLi", False))
for n, r in ok: print(("PASS" if r else "FAIL"), n)
print("ALL PASS — скан сработает" if all(r for _, r in ok) else "ЕСТЬ ПРОБЛЕМЫ — см. troubleshooting")
PY
```
Ожидаемо: все строки `PASS` и `ALL PASS — скан сработает`.

в) CI зелёный: все job GitHub Actions conclusion=success, origin/main содержит коммит.

### 3. Запусти скан
UI: http://127.0.0.1:8001 (admin/admin). Заполни:
- Цель: `http://juice:3000`
- Режим: «Полное сканирование»
- Аккаунт 1: `jim@juice-sh.op / ncc-1701`
- Аккаунт 2: `admin@juice-sh.op / admin123`

Ожидаемый лог:
```
[OK] Спека найдена: /api-docs/swagger-ui-init.js (1 путей)
[ИНФО] Цель распознана: OWASP Juice Shop. Применён встроенный профиль (36 эндпоинтов).
[OK] Найдено эндпоинтов: 37
Аккаунт 1: OK
Аккаунт 2: OK
```
Ожидаемый результат: ~12–14 находок (5 CRITICAL / 2 HIGH / 5 MEDIUM / 1 LOW), скан completed
без partial, Score цели ~0 (это оценка защищённости намеренно уязвимого приложения, не «оценка сканера»).
Выгрузи HTML/PDF/SARIF-отчёт.

### 4. Ручная проверка находок (для преподавателя)
```bash
curl -i "http://localhost:3000/rest/products/search?q='"             # 500 SQLITE_ERROR — SQLi
curl -i "http://localhost:3000/rest/admin/application-configuration"  # 200 без токена — доступ
```

### 5. Troubleshooting
| Симптом | Что делать |
|---|---|
| NO PATCH в проверке (а) | git pull + docker compose up -d --build; коммит должен быть в main |
| FAIL цель доступна | сканер не в сети scanlab (docker network connect) или juice не запущен |
| FAIL логин jim | у jim изменён пароль — зарегистрируй нового юзера в UI Juice Shop |
| Аккаунт ОШИБКА в UI, но preflight PASS | образ сканера старый — пересобери |
| Скан partial | подними SCAN_TOTAL_TIMEOUT в окружении сканера |
| Цель заблокирована как private | SCANNER_ALLOW_PRIVATE_TARGETS=1 (по умолчанию так) |

### Как это работает (для защиты)
Три механизма: автопоиск спеки (вкл. swagger-ui-init.js), адаптивный логин, профиль известной
цели. Профиль — только карта эндпоинтов (аналог импорта спеки/коллекции в ZAP/Postman), НЕ
результаты: все находки добываются реальными запросами и подтверждаются evidence. Применение
профиля пишется в лог. Часть проверок честно возвращает «не обнаружено» (JWT RS256 проверяется,
SCA-манифест не отдаётся, stored XSS закрыт капчей) — 100% срабатывание было бы фальсификацией.
<!-- JUICE_SHOP_QUICKSTART_END -->


[![CI](https://github.com/Godlike-Bagheera/curseach/actions/workflows/ci.yml/badge.svg)](https://github.com/Godlike-Bagheera/curseach/actions/workflows/ci.yml)
[![Security Scan](https://github.com/Godlike-Bagheera/curseach/actions/workflows/security-scan.yml/badge.svg)](https://github.com/Godlike-Bagheera/curseach/actions/workflows/security-scan.yml)

Учебный DAST-сканер безопасности API + намеренно уязвимая цель («Damn Vulnerable API»)
в одном репозитории. Сканер читает OpenAPI-спеку цели и прогоняет **36 проверок**
(SQLi, XSS, IDOR/BOLA/BFLA, JWT alg=none, заголовки, TLS/сертификат, CORS, rate-limit,
SCA через OSV.dev и др.), показывая live-логи по WebSocket и собирая отчёты
HTML / PDF / CSV / XLSX / SARIF / ZIP — с **evidence (запрос/ответ), CWE и OWASP API Top 10**.

> ⚠️ Только для учебных целей и сканирования СВОИХ сервисов. Не используйте
> против чужих систем без письменного разрешения.

## Возможности

- **Полное покрытие OpenAPI**: path-, query- и body-параметры, методы GET/POST/PUT/PATCH/DELETE
  (тела генерируются из JSON-схем requestBody).
- **Параллельное сканирование**: `asyncio.gather` + семафор, общий бюджет запросов,
  RPS-лимит и таймаут — быстро и «вежливо» к цели.
- **Evidence + классификация**: каждая находка несёт запрос/ответ, уверенность (confidence),
  CWE и OWASP API Top 10 / OWASP Top 10; дубликаты схлопываются.
- **Настоящий SCA**: пиннутые версии из манифестов сверяются с базой [OSV.dev](https://osv.dev) (CVE/GHSA).
- **Отмена скана** кнопкой «Остановить», лимит одновременных сканов.
- **SARIF → GitHub Security tab**: workflow self-scan сканирует учебную цель и грузит SARIF.
- **Детерминированная цель**: заголовок `X-Scan-Seed` фиксирует профиль уязвимостей (воспроизводимые тесты).
- **Серверный PDF** через Playwright/Chromium — работает на Windows, Linux и в Docker без
  системных библиотек (GTK/Pango больше не нужны). Chromium скачивается автоматически
  при первом запуске `start.py` или собирается в Docker-образе.
- Anti-SSRF (включая пиннинг проверенного IP от DNS-rebinding), CSRF-Origin-политика, CSP,
  PBKDF2-пароли, HttpOnly-cookie, rate-limit логина.
- **Справочник `/vulns`**: EN + RU-название и смысл популярных уязвимостей, рекомендации,
  CWE/OWASP API Top 10 и реестр всех проверок; поиск без перезагрузки, доступен гостю.
- **Фильтр истории по датам**: период «С/По», пресеты «Сегодня/7/30 дней», счётчик,
  экспорт XLSX за выбранный период; выбор сохраняется в localStorage.
- **JetBrains Mono self-hosted** (`static/fonts/`) — строгая CSP без внешних CDN, работа офлайн.

## Быстрый старт

    python start.py

Поднимет уязвимую цель (http://127.0.0.1:8000, Swagger — `/docs`) и сканер
(http://127.0.0.1:8001). Зависимости доустановятся автоматически.

**Нужен PostgreSQL** (хранилище истории сканов). Подключение задаётся переменной
`DATABASE_URL` (по умолчанию `postgresql://curseach:curseach@localhost:5432/curseach`).
Поднять Postgres для локального запуска без Docker-приложения:

    docker run -d --name curseach-pg -p 5432:5432 \
      -e POSTGRES_USER=curseach -e POSTGRES_PASSWORD=curseach -e POSTGRES_DB=curseach \
      -v curseach_pgdata:/var/lib/postgresql/data postgres:16-alpine

Либо используйте уже установленный PostgreSQL: создайте роль и БД
(`CREATE ROLE curseach LOGIN PASSWORD 'curseach'; CREATE DATABASE curseach OWNER curseach;`)
и при необходимости задайте свой `DATABASE_URL`. База создаётся с нуля при первом
запуске (`init_db()`), перенос старых данных не требуется. Если Postgres недоступен,
сканер печатает понятное сообщение и завершается, а не падает с трейсбеком.

**Первый запуск:** `start.py` дополнительно скачает Chromium (~150 МБ) для PDF-экспорта
в `%LOCALAPPDATA%\ms-playwright` (Windows) или `~/.cache/ms-playwright` (Linux/macOS).
Это разовая операция. Если интернета нет — сканер запустится, все отчёты кроме PDF
будут работать; чтобы доустановить Chromium вручную: `python -m playwright install chromium`.

## Docker

Стенд разворачивается на любой машине с Docker (Linux-сервер Ubuntu/Debian,
macOS, Windows с Docker Desktop) — Python, зависимости и Chromium ставить
не нужно, всё уже внутри образа. Compose поднимает два контейнера: приложение
(сканер, порт 8001, и учебная цель, порт 8000, доступна сканеру изнутри контейнера)
и PostgreSQL 16 (`db`) для истории сканов.

### Требования

- Docker Engine 20.10+
- Docker Compose V2

### Запуск

    git clone https://github.com/Godlike-Bagheera/curseach.git
    cd curseach
    docker compose up -d --build

Первая сборка занимает 5–10 минут: внутри образа скачивается Chromium (~150 МБ)
и его системные библиотеки (~200 МБ apt-пакетов), итоговый образ — ~800–900 МБ.
Повторные сборки проходят за секунды благодаря кэшу слоёв. Для сборки нужен
интернет: установка Chromium — часть `RUN`-цепочки через `&&`, поэтому без
доступа к apt-репозиториям или CDN Playwright сборка упадёт на шаге
`playwright install --with-deps chromium` («образа без PDF» не получится).

### Доступ

| Что | Адрес |
|---|---|
| Сканер (веб-интерфейс) | http://127.0.0.1:8001 — вход `admin / admin` |
| Учебная цель | http://127.0.0.1:8000 — этот адрес вводите в сканер |

Оба сервиса живут в одном контейнере, поэтому адрес цели `127.0.0.1:8000`
работает прямо из интерфейса сканера. Наружу порт 8000 по умолчанию
**не публикуется** — это намеренно уязвимое приложение. Если он всё же нужен
снаружи, раскомментируйте строку `8000:8000` в `compose.yaml`.

### Запуск на сервере (доступ по IP/домену)

Если открывать сканер по адресу сервера (`http://<IP_СЕРВЕРА>:8001`), добавьте
этот хост в `ALLOWED_HOSTS` — иначе вход вернёт `403 Origin not allowed`.
Всё настраивается через файл `.env` рядом с `compose.yaml`:

    ALLOWED_HOSTS=127.0.0.1,localhost,<IP_СЕРВЕРА>
    SCANNER_ADMIN_PASSWORD=strong-admin-pass
    SCANNER_GUEST_PASSWORD=strong-guest-pass
    POSTGRES_PASSWORD=strong-db-pass

Затем `docker compose up -d`. Пароли по умолчанию — `admin` / `guest`,
для публичного сервера обязательно смените их. Полный список переменных —
в разделе «Переменные окружения» ниже, про защиту — в «Безопасность
при публичном деплое».

### Остановка и перезапуск

    docker compose stop     # пауза с сохранением данных
    docker compose start    # продолжить работу
    docker compose down     # удалить контейнеры (история сканов в томе pgdata сохраняется)
    docker compose down -v  # удалить контейнеры И историю сканов

Логи: `docker compose logs -f`. Статус: `docker compose ps` — в колонке STATUS
должно быть `healthy` (в образ встроен `HEALTHCHECK` на `GET /healthz`
без авторизации, раз в 30 секунд).

### Ручной запуск без compose (альтернатива)

    docker build -t curseach .
    docker network create curseach-net
    docker run -d --name curseach-pg --network curseach-net \
      -e POSTGRES_USER=curseach -e POSTGRES_PASSWORD=curseach -e POSTGRES_DB=curseach \
      -v curseach_pgdata:/var/lib/postgresql/data postgres:16-alpine
    docker run -d --name curseach --network curseach-net \
      -p 8001:8001 \
      -e DATABASE_URL=postgresql://curseach:curseach@curseach-pg:5432/curseach \
      curseach

Логи: `docker logs -f curseach`, остановить: `docker stop curseach`.
Нужен запуск на переднем плане — вместо `-d --name curseach` подставьте `--rm`.
Переменные задаются через `-e` (например, `-e SCANNER_ADMIN_PASSWORD=...`).
В образе уже предустановлены дефолты для контейнера: `SCANNER_HOST=0.0.0.0`,
`SCANNER_PORT=8001`, `API_HOST=0.0.0.0`, `API_PORT=8000`,
`DATABASE_URL=postgresql://curseach:curseach@db:5432/curseach` (хост `db` — имя
сервиса в `compose.yaml`; при ручном запуске переопределите через `-e`),
`SCANNER_ALLOW_PRIVATE_TARGETS=1`.

### Тома: `pgdata` (история) и `/data`

История сканов хранится в PostgreSQL — сервис `db` в `compose.yaml` с именованным
томом `pgdata:/var/lib/postgresql/data`. Том переживает `docker rm` /
`docker compose down` и создаётся с нужными правами автоматически.

Том `curseach_data:/data` в сервисе сканера сохранён для совместимости (файлы,
которые вы могли складывать рядом со старой SQLite-базой); сама история в нём
больше не лежит. Bind-mount папки с хоста для `/data` по-прежнему работает, но
контейнер живёт под непривилегированным пользователем `appuser` (uid **10001**),
и папка должна быть доступна ему на запись:

    mkdir -p data && sudo chown 10001:10001 data

### Сканирование целей вне контейнера

`127.0.0.1` из контейнера — это сам контейнер. Цель, запущенную на хосте,
сканируйте через `http://host.docker.internal:<порт>` (Docker Desktop),
а на Linux добавьте сервису в `compose.yaml`:

    extra_hosts:
      - "host.docker.internal:host-gateway"

(при ручном запуске — флаг `--add-host=host.docker.internal:host-gateway`).

### Проверка, что PDF работает в контейнере

После сборки (`docker compose build` или `docker build`):

    docker run --rm curseach python -c "from playwright.sync_api import sync_playwright; p = sync_playwright().start(); b = p.chromium.launch(args=['--no-sandbox', '--disable-dev-shm-usage']); print('Chromium OK'); b.close(); p.stop()"

Если выведет `Chromium OK` — PDF-экспорт в контейнере работает. Флаги
`--no-sandbox --disable-dev-shm-usage` — ровно те, что использует сам сканер
(`scanner/pdf.py`): они нужны для Chromium под non-root в контейнере.

## Вход в сканер

| Роль  | Логин | Пароль | Права                         |
|-------|-------|--------|-------------------------------|
| admin | admin | admin  | сканирование, история, отчёты |
| guest | guest | guest  | только просмотр (справочник, «О проекте»)   |

Креды учебные. Для публичного деплоя **обязательно** переопределите их через env
(`SCANNER_ADMIN_PASSWORD`, `SCANNER_GUEST_PASSWORD`) и настройте `ALLOWED_HOSTS`.

## Как сканировать

1. Войдите как admin.
2. Укажите URL цели (для встроенной — `http://127.0.0.1:8000`).
3. Для проверок контроля доступа задайте два аккаунта цели: `alice / alice123` и `bob / bob123`.
4. Выберите режим (quick / full / custom) и запустите. Логи идут live, скан можно остановить.

## Переменные окружения

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `SCANNER_ADMIN_PASSWORD` / `SCANNER_GUEST_PASSWORD` | admin / guest | пароли входа в сканер |
| `SCAN_CONCURRENCY` | 8 | одновременных запросов внутри скана |
| `SCAN_MAX_REQUESTS` | 3000 | бюджет запросов на скан |
| `SCAN_RPS` | 20 | запросов в секунду (0 — без лимита) |
| `SCAN_TOTAL_TIMEOUT` | 300 | общий таймаут скана, сек |
| `MAX_CONCURRENT_SCANS` | 3 | одновременных сканов на процесс |
| `SCAN_PIN_DNS` | 1 | пиннить проверенный IP (anti-DNS-rebinding) |
| `SCANNER_ALLOW_PRIVATE_TARGETS` | 1 | разрешить private/loopback цели (учебный стенд) |
| `ALLOWED_HOSTS` | localhost + Codespaces | разрешённые Origin/хосты |
| `DATABASE_URL` | postgresql://curseach:curseach@localhost:5432/curseach | подключение к PostgreSQL (история сканов); в compose — хост `db` |
| `SCANNER_HOST` / `SCANNER_PORT` | 127.0.0.1 / 8001 | адрес и порт сканера (в образе host — `0.0.0.0`) |
| `API_HOST` / `API_PORT` | 127.0.0.1 / 8000 | адрес и порт учебной цели (в образе host — `0.0.0.0`) |

**Важно:** сессии и задачи хранятся в памяти процесса — запускайте сканер
в **один воркер** (`uvicorn --workers 1`, как в `start.py`/Docker).

## Отчёты

HTML (с evidence и классификацией), PDF на сервере (Playwright/Chromium, без колонтитулов),
CSV / XLSX (колонки confidence/CWE/OWASP/evidence), JSON, SARIF 2.1.0
(теги CWE/OWASP, security-severity) и ZIP-бандл со всем сразу.

## Тесты и CI

    pip install -r requirements-dev.txt
    pytest -q

Тестам нужен настоящий PostgreSQL: задайте `DATABASE_URL` (в CI поднимается
сервис-контейнер `postgres:16-alpine`). Если `DATABASE_URL` не задан, `conftest.py`
сам поднимет временный Postgres через `pgserver` (не работает под root).

Юнит-тесты проверок (httpx.MockTransport, без сети) + **e2e-тест**: поднимается
учебная цель и сканируется движком с фиксированным seed. В CI: ruff, mypy,
coverage, smoke-import. Отдельный workflow **Security Scan** сканирует цель
и загружает SARIF во вкладку **Security** репозитория.

## Структура

- `main.py` — уязвимая цель (FastAPI), профиль уязвимостей рандомизируется на скан (или фиксируется seed-ом)
- `scanner/` — веб-приложение сканера: `app`, `config`, `security` (anti-SSRF/сессии), `tasks` (движок),
  `reporting`, `pdf` (Playwright), `vuln_guide` (справочник `/vulns`), `routes/` (auth/scan/history/misc)
- `checks/` — 16 файлов проверок (36 отдельных проверок) + поверхности атаки из OpenAPI (`surface.py`),
  описания и CWE/OWASP (`descriptions.py`)
- `scripts/self_scan.py` — self-scan для CI (SARIF)
- `templates/` — index, login, `vulns` (справочник), отчёты и диаграмма
- `static/` — UI: `style.css`, `fonts.css` + `fonts/` (self-hosted JetBrains Mono), `script.js`,
  `history_filter.*` (фильтр истории), `vulns.js` (поиск по справочнику)
- `database.py` — история сканов (PostgreSQL, psycopg2, соединение на операцию)
- `tests/` — pytest: юнит-тесты проверок и роутов + e2e-скан
- `Dockerfile`, `compose.yaml`, `.devcontainer/`, `.github/workflows/` — контейнер, Compose, Codespaces, CI и Security Scan

## Безопасность при публичном деплое

Сканер по умолчанию локальный (`127.0.0.1`, admin/admin). Если выставляете его наружу:

- задайте `SCANNER_ADMIN_PASSWORD` и `SCANNER_GUEST_PASSWORD` (start.py предупредит, если забыли);
- `SCANNER_COOKIE_SECURE=1`, `SCANNER_HSTS=1`, за TLS-прокси — `SCANNER_TRUST_PROXY=1`;
- `SCANNER_ALLOW_PRIVATE_TARGETS=0` — строгая SSRF-защита (fail-closed);
- ограничьте `ALLOWED_HOSTS` своим доменом.

Учебную цель (`main.py`) **не публикуйте** — она уязвима по замыслу. Подробнее: [SECURITY.md](SECURITY.md).

## Покрытие проверок учебной целью

Все 36 проверок демонстрируются на встроенной цели (кроме TLS — нужна https-цель).
Матрица «проверка ↔ эндпоинт ↔ условие»: [docs/COVERAGE.md](docs/COVERAGE.md).
Демо-режим «всё включено»: заголовок `X-Scan-Seed: 0`.

## Лицензия

MIT — см. [LICENSE](LICENSE).
