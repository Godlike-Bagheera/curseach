# Changelog

## Juice Shop: расширенное покрытие (36 проверок)
- Профиль OWASP Juice Shop расширен с 14 до 36 эндпоинтов (39 методов, ≤40 поверхностей):
  admin-config/version, order-history, Users/Products/Challenges/Feedbacks, security-question,
  reset-password, reviews, captcha, wallet/memories/deluxe, Cards/Addresss/BasketItems/Complaints, redirect и др.
- Новые проверки: `check_nosqli` (NoSQL-инъекция в MarsDB `$where`, CRITICAL) и
  `check_null_byte` (null-byte обход фильтра файлов + OSV по `package.json.bak`, HIGH). Итого 36 проверок.
- `start.py`: `_ensure_postgres()` поднимает контейнер `curseach-pg` при недоступной локальной БД;
  браузер не открывается, если серверы не стартовали.
- `security.py`: одноуровневые DNS-имена (`juice`, `db`) больше не отклоняются как «некорректный хост».
- Профиль `change-password`: безопасные параметры `current/new/repeat` (`new≠repeat`) — скан не меняет пароль аккаунта.
- IDOR: добавлен `basket`, `whoami/order-history`, cookie warm-up и пропуск публичных эндпоинтов (без FP на track-order).
- Утечки данных: массовое раскрытие email и избыточные поля (`?fields=password` → хеш пароля).
- Скрытые пути: `/ftp`, `/api-docs`, `/encryptionkeys`, `/support/logs` (`Accept: text/html` для serve-index).
- `compose.yaml`: сервис `juice` (`bkimminich/juice-shop`) в одной сети + `extra_hosts host.docker.internal`.
- `about.html` перегенерирован (36 проверок); обновлены README/COVERAGE; новые тесты `tests/test_juice_coverage.py`.

## Аудит (проход 1): логика бэкенда, планировщик, отчёты, точность проверок
- Исправлен баг профилей авторизации: `form_fields` из БД терялись (JSON-объект
  отбрасывался list-парсером) — form-логин по сохранённому профилю шёл без кастомных полей.
- Цель с хвостовым слэшем (`http://host:8000/`) больше не ломает получение OpenAPI
  (`//openapi.json` → 404 → fallback-discovery): URL нормализуется в `ScanTask`.
- Webhook-сводка теперь шлёт `status: "completed"` (раньше уходил `"running"`,
  т.к. сводка строилась до перевода задачи в завершённое состояние).
- WebSocket `/ws/scan/{id}` для отменённого скана сразу отдаёт `complete`
  (раньше соединение висело вечно, т.к. `cancelled` не считался финальным статусом).
- Планировщик: задача получает `loop` для потокобезопасной очереди событий;
  `/schedules` отвергает `mode=custom` (без списка проверок скан обречён на failure)
  и валидирует `webhook_url` той же SSRF-политикой, что и `/scan`.
- Экспорты истории (JSON/CSV/XLSX) показывают реальный режим скана вместо «full».
- PDF/ZIP-бандл рендерятся в threadpool — долгий WeasyPrint больше не блокирует event loop.
- GC чистит протухшие бакеты rate-limit логина (словарь рос неограниченно по IP).
- Cookie-флаги ищются как атрибуты `Set-Cookie`, а не подстрокой: имя `secure_id`
  больше не маскирует отсутствие `Secure`/`HttpOnly`/`SameSite`.
- Stored-XSS не падает на бинарных ответах; bearer-логин уважает `login_path` профиля.
- Актуализировано число проверок в README/COVERAGE (34).
- Регрессионные тесты: tests/test_audit_pass1.py.

## UX-полировка: выравнивание «?», центровка статистики, робастность PDF-тестов
- «?» выровнен по центру текста панелей и заголовков аккаунтов; подписи статистики снова по центру.
- PDF-тесты пропускаются локально без WeasyPrint (в CI выполняются полностью).
- Сброс флага скана при ошибке старта; help.js добавлен в CI node --check.

## Unreleased

### Единое время МСК (UTC+3) и единый JSON-контракт scan_date
- **Breaking (SARIF):** `runs[].automationDetails.id` больше не содержит время прогона
  (`devsecops/<МСК-стампа>`, а до этого — сырой ISO). Теперь это стабильная категория
  по цели: `devsecops/<host-port>`. Время прогона переехало в `runs[].invocations[0].endTimeUtc`
  (UTC, суффикс `Z`, как требует спека SARIF) и `invocations[0].properties.scanDateMsk`
  (строка МСК для человека). Причина: GitHub Code Scanning трактует `automationDetails.id`
  как категорию — меняющийся во времени id создавал новую категорию на каждый аплоад
  и ломал дедупликацию алертов между сканами. CI, который кэшировал/сравнивал findings
  по старому id, должен перейти на `partialFingerprints["scannerFinding/v1"]` (он не менялся)
  либо на новый стабильный id.
- **JSON-контракт:** `scan_date` во всех JSON-ответах (`/report/json/{task_id}`,
  `/history/{id}/json`, `/history`, `/history/{id}`, `/history/diff`, webhook-сводка) —
  машинный aware UTC ISO; человекочитаемая строка МСК вынесена в соседнее поле
  `scan_date_display` (`YYYY-MM-DD HH:MM:SS`). Раньше `/report/json/...` отдавал ISO,
  а `scan_json_payload` — строку МСК: две несовместимые конвенции в одном API.
  UI (`static/script.js`, `templates/diff.html`) читает `scan_date_display`.
- Пресеты фильтра истории (`static/history_filter.js`) считаются по календарным суткам
  МСК: сдвиг +3 часа и `setUTCDate` вместо локальных `new Date()/setDate()` — раньше
  «Сегодня»/«7 дней»/«30 дней» съезжали на день у зрителя не в МСК. Подписи и `title`
  панели явно говорят «МСК (UTC+3)».
- `database.get_trend` группирует по дню МСК (`date(scan_date, '+3 hours')`), а не по
  UTC-дню: скан в 23:30 МСК больше не попадает в чужой день на графике трендов.
- `database.query_scans`: границы суток МСК пишутся в SQL без offset — корректно
  работают и aware-ISO (`+00:00`), и legacy-naive строки, и микросекунды на границах.
- `format_msk`/новый `utc_iso` понимают aware, legacy-naive ( трактуется как UTC),
  суффикс `Z` и микросекунды.
- Сводный XLSX истории: «Сформирован» — в МСК (было локальное время сервера), дата строки
  конвертируется из ISO, если пришла машинным форматом; колонка «Дата (МСК)».
  CSV/XLSX-метаданные и документные шаблоны подписаны «(МСК)».
- CLI/self-scan (`scripts/cli.py`, `scripts/self_scan*.py`) передают в SARIF aware UTC ISO
  вместо naive-строки локального времени сервера.
- Регрессии: `tests/test_time_msk.py` (переход суток, legacy-naive, микросекунды,
  високосный год/Новый год, тренд, JSON-контракт, SARIF-категория, webhook).

### UX: «?»-подсказки для нетехнических пользователей
- К каждому пункту главной (URL/проект/режим/авторизация/webhook, режимы, аккаунты, шкалы важности) и к каждой проверке добавлена кнопка «?» с простым объяснением (RU/EN).
- Тултип: наведение + фокус с клавиатуры + тап на телефоне, Esc закрывает; CRT-стиль, aria-атрибуты.
- static/help.js (тексты + движок), правки index.html/script.js/style.css; тесты покрытия + Playwright-проверка тултипа.

### Кроссплатформенный запуск (Windows / macOS / Linux)
- requirements.txt: добавлены sha256 win_amd64 и macosx (x86_64/arm64/universal2) wheels для compiled-пакетов — установка без компиляции на Windows и macOS.
- uvloop: маркер `; sys_platform != "win32"` (Unix-only; на macOS/Linux остаётся).
- start.py: платформенная диагностика (Windows/macOS/Linux), ANSI-цвета в консоли Windows.

### Точность детектирования (дожатые эвристики)
- Path traversal: голые «/bin/sh»/«/bin/bash» больше не сигнатура — только passwd-структура (root:…:0:0) или shell-путь в passwd-контексте; win.ini/boot.ini сохранены.
- Sensitive data: placeholder/маски («string», «********», «<hidden>», короткие) не флагуются как утечка; реальные пароли/ключи — по-прежнему HIGH.
- IDOR без 2 токенов: param-loop и idor_auth(MEDIUM) флагуют только owner-scoped/чувствительные данные; публичный каталог — не IDOR.
- Rate-limit: проверяется только на API/auth-маршрутах, голый корень/статика не флагуются.
- Регрессии: tests/test_heuristic_hardening.py (healthy → нет находки, уязвимый → есть).

### Точность детектирования (JWT baseline)
- JWT-проверки (alg=none / exp / weak-secret) больше не флагуют публичные эндпоинты: перед детекцией подтверждается, что эндпоинт реально требует auth (аноним без токена → не 200). Раньше любой 200-эндпоинт (включая публичный каталог) ложно помечался как JWT-уязвимость. Исправлен тест, ассертивший это ложное срабатывание. Регрессии: tests/test_jwt_baseline.py.

### Точность детектирования (6 ложных срабатываний)
- SQLi: HTTP 500 на payload флагуется только при не-500 baseline (безобидное «1» в тот же параметр); error-text детекция сохранена.
- IDOR: параметрические эндпоинты с security: [] в спеке (публичный каталог) пропускаются.
- CSRF: Bearer-only API без cookies не флагуется; cookie-сессии детектируются как раньше.
- CAPTCHA: только реальные login-пути (404/405 отсекаются; считаются ответы валидации 400/401/422).
- HTTP without HTTPS: LOW для loopback/приватных хостов, MEDIUM для публичных.
- OS Command Injection: сигнатуры uid=+gid= / root:x:0:0 / Windows вместо голого «root:».
- Регрессионные тесты: tests/test_falsepositive_fixes.py (здоровый сервис → нет находки, уязвимый → есть).

### Исправления запуска
- start.py: зависимости ставятся только из готовых wheels (--only-binary :all:) — компиляция и python3-devel/gcc не нужны; fallback на исходники и понятная диагностика (Python.h → команда установки заголовков под дистрибутив).
- requirements.txt: добавлены sha256 manylinux-wheels для Python 3.11 (x86_64/aarch64) — запуск на системном Python 3.11 без сборки brotli/cffi/httptools/pillow/uvloop.

### Бюджет и покрытие
- Per-check квоты бюджета запросов: «прожорливые» проверки (SQLi/SSRF) больше не съедают весь бюджет раньше остальных.
- Статистика покрытия в отчёте: «Покрытие: эндпоинтов N, поверхностей M, запросов X/бюджет Y» (HTML/PDF, история).

### Операционные фичи
- Webhook-уведомления: POST JSON-сводки по завершении скана (таймаут 5s, 1 retry, ошибка не валит скан).

### Прочее
- Docker base-image запинен по digest; pip install --require-hashes (hash-locked requirements.txt/dev).
- httpx2 проверен: легитимный преемник httpx (Pydantic / Tom Christie), нужен starlette TestClient — оставлен.
- Генерация секции проверок about.html из единого источника (scripts/gen_about.py, CI-гейт --check).
- Auth-профили: bearer/form/apikey, refresh при 401; таблица auth_profiles + CRUD /auth-profiles — только REST API (выбор/сохранение в UI удалены).
- Тренд-график по истории (/history/trend, Chart.js) — в веб-интерфейсе.
- Расписания (повторные сканы, тик/минута) и проекты (мульти-цели) — только REST API (/schedules, /projects) и фоновый планировщик; из веб-интерфейса удалены.
- i18n: каркас static/i18n.js и атрибуты data-i18n сохранены как стабильные селекторы для подсказок и тестов.
- Переключатель EN/RU и переводы удалены: интерфейс только на русском, RU-тексты зашиты в шаблоны.

### Удалено из веб-интерфейса
- Проекты (мульти-цели), расписания повторных сканов и выбор/сохранение auth-профилей: элементы UI убраны.
  REST API (/projects, /schedules, /auth-profiles), фоновый планировщик (scanner/scheduler.py) и таблицы БД
  сохранены для автоматизации через API.
- Переключатель EN/RU: интерфейс только на русском (static/i18n.js — заглушка, data-i18n оставлены как селекторы).

## 1.2.0

### Точность детектирования
- BFLA эмитит точный тип «Broken Function Level Authorization» (API5).
- TLS Certificate Expired достижим; Mass Assignment — read-back; Hidden Paths — baseline/documented.
- SCA — валидация манифеста; OSV — CVSS-векторы и exact-pins; IDOR — нормализация динамики.
- Пагинация ищет коллекции; Unsafe Methods — TRACE/WebDAV; HSTS только на https.

### Безопасность сканера
- SSRF: IPv4-mapped IPv6 нормализация, fail-closed DNS; cookie secure за прокси + sliding; logout POST.
- CSP form-action, Referrer/Permissions-Policy, HSTS(env); CSV/XLSX formula-injection; SARIF evidence-редакция+helpUri+fingerprints; WeasyPrint url_fetcher.

### Учебная цель
- Новые симулированные уязвимости (XSS, Command Injection, GraphQL, SCA, Pagination, Mass Assignment, CSRF, Unsafe Methods, Content-Type, Hidden Paths, Open CORS); демо-seed 0.

### Качество
- Режим скана в истории; единый источник VERSION/подписей/оценки; .ruff_cache удалён; ruff clean.
