'use strict';

// ---------- Guest detection ----------
const appEl = document.getElementById('app');
const isGuest = document.body.dataset.guest === 'true';

// ---------- DOM helpers ----------
function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
        for (const [k, v] of Object.entries(attrs)) {
            if (k === 'text') node.textContent = v;
            else if (k === 'className') node.className = v;
            else if (k === 'dataset') Object.assign(node.dataset, v);
            else if (k.startsWith('on') && typeof v === 'function') {
                node.addEventListener(k.slice(2).toLowerCase(), v);
            } else if (k === 'disabled') node.disabled = !!v;
            else node.setAttribute(k, v);
        }
    }
    if (children) {
        for (const c of children) {
            if (c == null) continue;
            if (typeof c === 'string') node.appendChild(document.createTextNode(c));
            else node.appendChild(c);
        }
    }
    return node;
}

function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
}

// =============================================================
//   ЭКРАН ЗАГРУЗКИ — CRT-эффект
// =============================================================

function initLoadingScreen() {
    const screen = document.getElementById('loading-screen');
    const fill = document.getElementById('loading-bar-fill');
    const status = document.getElementById('loading-status');

    if (!screen || !fill || !status) {
        document.documentElement.classList.remove('is-loading');
        return;
    }

    const phrases = [
        'ПРОВЕРКА СИСТЕМ...',
        'ЗАГРУЗКА МОДУЛЕЙ...',
        'ИНИЦИАЛИЗАЦИЯ...',
        'ПОЧТИ ГОТОВО...',
        'ДОБРО ПОЖАЛОВАТЬ',
    ];

    let progress = 0;
    let phraseIndex = -1;

    const FADE_MS = 550;

    const finish = () => {
        setTimeout(() => {
            screen.classList.add('is-hidden');
            setTimeout(() => {
                document.documentElement.classList.remove('is-loading');
                if (screen.parentNode) screen.parentNode.removeChild(screen);
            }, FADE_MS + 50);
        }, 420);
    };

    const updateProgress = () => {
        progress += Math.random() * 16 + 6;
        if (progress > 100) progress = 100;

        fill.style.width = progress + '%';

        const idx = Math.min(
            phrases.length - 1,
            Math.floor((progress / 100) * phrases.length)
        );
        if (idx !== phraseIndex) {
            phraseIndex = idx;
            status.textContent = phrases[idx];
        }

        if (progress < 100) {
            setTimeout(updateProgress, Math.random() * 180 + 90);
        } else {
            finish();
        }
    };

    setTimeout(updateProgress, 1200);
}

// ---------- State ----------
let taskId = null;
let ws = null;
let availableChecks = [];
let historyChart = null;
let cachedScans = [];

const $ = id => document.getElementById(id);
const urlInput = $('urlInput');
const scanBtn = $('scanBtn');
const progressBar = $('progressBar');
const cancelBtn = $('cancelBtn');
const critCount = $('critCount');
const highCount = $('highCount');
const medCount = $('medCount');
const lowCount = $('lowCount');
const statusValue = $('statusValue');
const terminal = $('terminal');
const htmlBtn = $('htmlBtn');
const jsonBtn = $('jsonBtn');
const csvBtn = $('csvBtn');
const xlsxBtn = $('xlsxBtn');
const customBlock = $('customBlock');
const checksList = $('checksList');
const checksCountEl = $('checksCount');

const acc1User = $('acc1User');
const acc1Pass = $('acc1Pass');
const acc2User = $('acc2User');
const acc2Pass = $('acc2Pass');

// ---------- Tabs ----------
document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        if (btn.disabled) return;
        document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
        document.getElementById(btn.dataset.tab).classList.add('active');
        if (btn.dataset.tab === 'history' && !isGuest) { loadHistory(); loadHistoryChart(); }
    });
});

// ---------- Mode ----------
document.querySelectorAll('input[name="scanMode"]').forEach(radio => {
    radio.addEventListener('change', () => {
        if (isGuest) return;
        document.querySelectorAll('.mode-item').forEach(m => {
            m.classList.toggle('active', m.dataset.mode === radio.value);
        });
        if (radio.value === 'custom') {
            customBlock.classList.remove('hidden');
            if (availableChecks.length === 0) loadAvailableChecks();
        } else {
            customBlock.classList.add('hidden');
        }
    });
});

function getMode() {
    const checked = document.querySelector('input[name="scanMode"]:checked');
    return checked ? checked.value : 'full';
}

function getSelectedChecks() {
    return Array.from(checksList.querySelectorAll('input[type="checkbox"]:checked'))
        .map(cb => cb.dataset.id);
}

// ---------- Auth ----------
function buildAccount(userEl, passEl) {
    if (isGuest) return null;
    const u = (userEl.value || '').trim();
    const p = (passEl.value || '').trim();
    if (!u || !p) return null;
    return { auth_type: 'bearer', username: u, password: p };
}

// ---------- Available checks ----------
async function loadAvailableChecks() {
    if (isGuest) return;
    try {
        const resp = await fetch('/available-checks');
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        availableChecks = await resp.json();
        renderChecks();
    } catch (e) {
        clear(checksList);
        checksList.appendChild(el('div', { className: 'empty-history', text: 'Не удалось загрузить проверки' }));
    }
}

function renderChecks() {
    clear(checksList);
    const sorted = [...availableChecks].sort((a, b) => {
        if (a.quick !== b.quick) return a.quick ? -1 : 1;
        return a.name.localeCompare(b.name, 'ru');
    });
    for (const c of sorted) {
        const cb = el('input', { type: 'checkbox', dataset: { id: c.id } });
        const help = document.createElement('button');
        help.type = 'button';
        help.className = 'help-q';
        help.dataset.help = 'check:' + c.id;
        help.setAttribute('aria-label', 'Что это?');
        help.textContent = '?';
        const label = el('label', { className: 'check-item' }, [
            cb,
            el('span', { className: 'name', text: c.name }),
            el('span', { className: 'check-level ' + c.level, text: c.level }),
            help,
        ]);
        cb.addEventListener('change', () => {
            label.classList.toggle('checked', cb.checked);
            updateCounter();
        });
        checksList.appendChild(label);
    }
    updateCounter();
}

function updateCounter() {
    const total = checksList.querySelectorAll('input[type="checkbox"]').length;
    const selected = checksList.querySelectorAll('input[type="checkbox"]:checked').length;
    checksCountEl.textContent = `${selected} / ${total}`;
}

$('selectAll').addEventListener('click', () => {
    if (isGuest) return;
    checksList.querySelectorAll('input[type="checkbox"]').forEach(cb => {
        cb.checked = true;
        cb.closest('.check-item').classList.add('checked');
    });
    updateCounter();
});
$('selectNone').addEventListener('click', () => {
    if (isGuest) return;
    checksList.querySelectorAll('input[type="checkbox"]').forEach(cb => {
        cb.checked = false;
        cb.closest('.check-item').classList.remove('checked');
    });
    updateCounter();
});

// ---------- Terminal ----------
function classifyLine(msg) {
    if (msg.startsWith('[!]') || msg.includes('КРИТИЧНО') || msg.includes('CRITICAL')) return 'terminal-crit';
    if (msg.startsWith('[ОШИБКА]') || msg.startsWith('[ERROR]') || msg.startsWith('[-]')) return 'terminal-error';
    if (msg.startsWith('[ВНИМАНИЕ]') || msg.startsWith('[WARN]') || msg.startsWith('[?]')) return 'terminal-warn';
    if (msg.startsWith('[OK]') || msg.startsWith('[+]')) return 'terminal-ok';
    if (msg.startsWith('===')) return 'terminal-sys';
    if (msg.startsWith('[ИНФО]') || msg.startsWith('[INFO]')) return 'terminal-info';
    return 'terminal-info';
}

function appendTerminal(msg) {
    const line = el('div', { className: 'terminal-line ' + classifyLine(msg), text: msg });
    terminal.appendChild(line);
    terminal.scrollTop = terminal.scrollHeight;
}

function clearTerminal() {
    clear(terminal);
}

// ---------- Status ----------
const STATUS_MAP = {
    pending:   'ОЖИДАНИЕ',
    running:   'СКАНИРОВАНИЕ',
    completed: 'ГОТОВО',
    failed:    'ОШИБКА',
    cancelled: 'ОСТАНОВЛЕНО',
};

function applyScoreStyle(score) {
    const box = document.getElementById('scoreBox');
    const val = document.getElementById('scoreValue');
    if (!box || !val) return;

    val.textContent = score;
    box.classList.remove('score-safe', 'score-medium', 'score-high', 'score-critical');

    if (score >= 80) box.classList.add('score-safe');
    else if (score >= 50) box.classList.add('score-medium');
    else if (score >= 20) box.classList.add('score-high');
    else box.classList.add('score-critical');
}

function setStatus(data) {
    if (typeof data.critical_count === 'number' && critCount) critCount.textContent = data.critical_count;
    if (typeof data.high_count === 'number' && highCount) highCount.textContent = data.high_count;
    if (typeof data.medium_count === 'number' && medCount) medCount.textContent = data.medium_count;
    if (typeof data.low_count === 'number' && lowCount) lowCount.textContent = data.low_count;
    if (typeof data.score === 'number') applyScoreStyle(data.score);
    if (typeof data.progress === 'number' && progressBar) { progressBar.style.width = (data.progress * 100) + '%'; progressBar.setAttribute('aria-valuenow', String(Math.round(data.progress * 100))); }
    const reqEl = $('progressRequests');
    if (reqEl && typeof data.requests_used === 'number') {
        reqEl.textContent = 'ЗАПРОСОВ ' + data.requests_used + ' / ' + (data.requests_max || '—');
    }
    if (data.status) {
        scanFinalStatus = data.status;
        if (statusValue) statusValue.textContent = STATUS_MAP[data.status] || data.status.toUpperCase();
    }
}

// ---------- WebSocket ----------
const WS_RECONNECT_MAX_ATTEMPTS = 10;
const WS_RECONNECT_BASE_DELAY = 1000;
const WS_RECONNECT_MAX_DELAY = 30000;
let wsReconnectAttempts = 0;
let wsReconnectTimer = null;
let wsReconnecting = false;
let scanComplete = false;
let scanInProgress = false;
let scanCompleteToastShown = false;   // защита от двойного тоста «Проверка завершена»
let scanFinalStatus = null;           // последний статус скана (для текста тоста)
let lastSeq = 0;                      // последний обработанный seq WS-события (дедуп реплея)

function scheduleWsReconnect() {
    if (!scanInProgress || scanComplete || !taskId) return;
    if (wsReconnectAttempts >= WS_RECONNECT_MAX_ATTEMPTS) {
        appendTerminal('[ОШИБКА] Соединение потеряно — переподключение не удалось. Перезагрузите страницу.');
        showToast('Ошибка соединения — перезагрузите страницу');
        return;
    }
    const delay = Math.min(WS_RECONNECT_BASE_DELAY * Math.pow(2, wsReconnectAttempts), WS_RECONNECT_MAX_DELAY);
    wsReconnectAttempts += 1;
    wsReconnecting = true;
    appendTerminal(`[СИСТЕМА] Соединение потеряно — переподключение… (попытка ${wsReconnectAttempts}/${WS_RECONNECT_MAX_ATTEMPTS})`);
    showToast('Соединение потеряно — переподключение…');
    wsReconnectTimer = setTimeout(() => openWebSocket(taskId), delay);
}

function openWebSocket(id) {
    closeWebSocket();
    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    ws = new WebSocket(`${proto}://${location.host}/ws/scan/${id}`);

    ws.onmessage = (event) => {
        let data;
        try { data = JSON.parse(event.data); } catch (e) { return; }
        handleWsEvent(data);
    };
    ws.onopen = () => {
        if (wsReconnecting) {
            wsReconnecting = false;
            wsReconnectAttempts = 0;
            appendTerminal('[СИСТЕМА] Соединение восстановлено');
            const toast = $('crt-toast');
            if (toast) toast.classList.remove('show');
        }
    };
    ws.onerror = () => appendTerminal('[ОШИБКА] Ошибка WebSocket');
    ws.onclose = () => {
        ws = null;
        scheduleWsReconnect();
    };
}

function closeWebSocket() {
    if (wsReconnectTimer) {
        clearTimeout(wsReconnectTimer);
        wsReconnectTimer = null;
    }
    if (ws) {
        try { ws.close(); } catch (e) { /* ignore */ }
        ws = null;
    }
}

// Показывает тост «Проверка завершена» один раз за скан — что бы ни сработало раньше
// (WS-событие 'complete' или MutationObserver на кнопке HTML), второй раз не покажет.
function showScanCompleteToastOnce() {
    if (scanCompleteToastShown) return;
    scanCompleteToastShown = true;
    showToast(scanFinalStatus === 'cancelled' ? 'Скан остановлен' : 'Проверка завершена ✓');
}

function handleWsEvent(data) {
    // Дедупликация реплея: события из очереди с seq <= lastSeq уже покрыты init-снапшотом.
    if (data.type !== 'init' && data.seq) {
        if (data.seq <= lastSeq) return;
        lastSeq = data.seq;
    }
    switch (data.type) {
        case 'init':
            lastSeq = data.seq || 0;
            clearTerminal();
            (data.logs || []).forEach(appendTerminal);
            setStatus(data);
            break;
        case 'log':
            appendTerminal(data.message);
            break;
        case 'status':
            setStatus(data);
            break;
        case 'complete':
            scanComplete = true;
            setStatus({ status: data.status });
            if (scanInProgress) { scanInProgress = false; showScanCompleteToastOnce(); }
            scanBtn.disabled = false;
            scanBtn.textContent = 'ЗАПУСТИТЬ';
            if (cancelBtn) cancelBtn.classList.add('hidden');
            htmlBtn.disabled = false;
            jsonBtn.disabled = false;
            csvBtn.disabled = false;
            xlsxBtn.disabled = false;
            closeWebSocket();
            break;
        case 'error':
            appendTerminal('[ОШИБКА] ' + (data.message || 'неизвестно'));
            break;
    }
}

// ---------- Scan ----------
async function startScan() {
    if (isGuest) {
        appendTerminal('[ОШИБКА] Гостевой режим — действие недоступно');
        return;
    }
    const url = urlInput.value.trim();
    if (!url) { alert('Введите целевой URL'); return; }

    if (!/^https?:\/\//i.test(url)) {
        alert('URL должен начинаться с http:// или https://');
        urlInput.focus();
        return;
    }
    if (/\s/.test(url)) {
        alert('URL не должен содержать пробелов');
        urlInput.focus();
        return;
    }

    const mode = getMode();
    let checks_ = null;
    if (mode === 'custom') {
        checks_ = getSelectedChecks();
        if (checks_.length === 0) { alert('Выберите хотя бы одну проверку'); return; }
    }

    scanInProgress = true;
    scanComplete = false;
    scanCompleteToastShown = false;   // сброс флага тоста на новый скан
    lastSeq = 0;                      // новый скан — нумерация событий начинается заново
    wsReconnectAttempts = 0;
    wsReconnecting = false;
    showToast('Сканирование запущено…');
    clearTerminal();
    appendTerminal('[SYS] Инициализация сканирования...');
    progressBar.style.width = '0%'; progressBar.setAttribute('aria-valuenow', '0');
    critCount.textContent = '0';
    if (highCount) highCount.textContent = '0';
    medCount.textContent = '0';
    lowCount.textContent = '0';
    applyScoreStyle(100);
    statusValue.textContent = 'ОЖИДАНИЕ';
    htmlBtn.disabled = true;
    jsonBtn.disabled = true;
    csvBtn.disabled = true;
    xlsxBtn.disabled = true;
    scanBtn.disabled = true;
    scanBtn.textContent = 'ВЫПОЛНЯЕТСЯ';
    if (cancelBtn) { cancelBtn.classList.remove('hidden'); cancelBtn.disabled = false; }

    try {
        const body = { url, mode };
        if (checks_) body.checks = checks_;

        const a1 = buildAccount(acc1User, acc1Pass);
        if (a1) body.account1 = a1;
        const a2 = buildAccount(acc2User, acc2Pass);
        if (a2) body.account2 = a2;

        if (a1) appendTerminal(`[SYS] Аккаунт 1: ${a1.username}`);
        else appendTerminal('[SYS] Аккаунт 1: не задан (анонимно)');
        if (a2) appendTerminal(`[SYS] Аккаунт 2: ${a2.username}`);
        else appendTerminal('[SYS] Аккаунт 2: не задан (без cross-user проверок)');

        const resp = await fetch('/scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
        });
        if (!resp.ok) {
            const err = await resp.json().catch(() => ({}));
            throw new Error(err.detail || ('HTTP ' + resp.status));
        }
        const data = await resp.json();
        taskId = data.task_id;
        openWebSocket(taskId);
    } catch (e) {
        scanInProgress = false;
        appendTerminal('[ОШИБКА] ' + e.message);
        scanBtn.disabled = false;
        scanBtn.textContent = 'ЗАПУСТИТЬ';
        if (cancelBtn) cancelBtn.classList.add('hidden');
        statusValue.textContent = 'ОШИБКА';
    }
}

async function cancelScan() {
    if (!taskId || !cancelBtn) return;
    cancelBtn.disabled = true;
    appendTerminal('[SYS] Отмена скана...');
    try {
        const resp = await fetch(`/scan/${taskId}/cancel`, { method: 'POST' });
        if (!resp.ok) {
            const err = await resp.json().catch(() => ({}));
            appendTerminal('[ОШИБКА] Отмена: ' + (err.detail || ('HTTP ' + resp.status)));
            cancelBtn.disabled = false;
        }
    } catch (e) {
        appendTerminal('[ОШИБКА] Отмена: ' + e.message);
        cancelBtn.disabled = false;
    }
}

// Единый JSON-контракт истории/отчётов: scan_date — машинный aware UTC ISO,
// scan_date_display — готовая строка МСК (UTC+3). Показываем всегда МСК;
// fallback на scan_date нужен только для старых ответов без display-поля.
function scanDateMsk(s) {
    const raw = (s && (s.scan_date_display || s.scan_date)) || '';
    return String(raw).replace('T', ' ').slice(0, 19);
}

// Имя файла JSON-отчёта: report_<host>_<YYYY-MM-DD>.json (как у CSV/XLSX).
function jsonReportFilename(data) {
    try {
        if (!data || !data.target) return 'ci_cd_report.json';
        let host;
        try { host = new URL(data.target).host; } catch (e) { host = null; }
        if (!host) return 'ci_cd_report.json';
        // Дата в имени файла — МСК (UTC+3), как у CSV/XLSX. Сервер уже отдаёт
        // scan_date_display в МСК; иначе считаем фиксированным сдвигом и UTC-срезом,
        // чтобы имя не зависело от часового пояса браузера.
        let datePart;
        if (data.scan_date_display) {
            datePart = String(data.scan_date_display).slice(0, 10);
        } else {
            const date = (data.scan_date ? new Date(data.scan_date) : new Date());
            if (isNaN(date.getTime())) return 'ci_cd_report.json';
            datePart = new Date(date.getTime() + 3 * 60 * 60 * 1000).toISOString().slice(0, 10);
        }
        const hostPart = host.replace(/[^a-zA-Z0-9]+/g, '_');
        return `report_${hostPart}_${datePart}.json`;
    } catch (e) {
        return 'ci_cd_report.json';
    }
}

async function exportReport(type) {
    if (isGuest) return;
    if (!taskId) return;
    try {
        if (type === 'html') {
            window.open(`/report/html/${taskId}`, '_blank');
        } else if (type === 'json') {
            const resp = await fetch(`/report/json/${taskId}`);
            if (!resp.ok) throw new Error('Ошибка экспорта');
            const data = await resp.json();
            const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
            const a = document.createElement('a');
            a.href = URL.createObjectURL(blob);
            a.download = jsonReportFilename(data);
            a.click();
            URL.revokeObjectURL(a.href);
        } else if (type === 'csv') {
            window.location.href = `/report/csv/${taskId}`;
        } else if (type === 'xlsx') {
            window.location.href = `/report/xlsx/${taskId}`;
        }
    } catch (e) {
        appendTerminal('[ОШИБКА] Экспорт: ' + e.message);
    }
}

// ---------- График динамики ----------
function renderHistoryChart(scans) {
    const canvas = document.getElementById('historyChart');
    const emptyEl = document.getElementById('chartEmpty');
    if (!canvas) return;

    if (typeof Chart === 'undefined') {
        canvas.style.display = 'none';
        if (emptyEl) {
            emptyEl.style.display = 'block';
            emptyEl.innerHTML = 'Библиотека графиков не загружена.<br>Проверьте соединение с интернетом.';
        }
        return;
    }

    if (!scans || scans.length < 2) {
        canvas.style.display = 'none';
        if (emptyEl) {
            emptyEl.style.display = 'block';
            emptyEl.innerHTML = 'Недостаточно данных для построения графика.<br>Выполните минимум 2 сканирования.';
        }
        if (historyChart) { historyChart.destroy(); historyChart = null; }
        return;
    }

    canvas.style.display = 'block';
    if (emptyEl) emptyEl.style.display = 'none';

    const ordered = [...scans].reverse().slice(-20);

    const labels = ordered.map(s => scanDateMsk(s).slice(5, 16));

    const crit  = ordered.map(s => s.critical ?? 0);
    const high  = ordered.map(s => s.high ?? 0);
    const med   = ordered.map(s => s.medium ?? 0);
    const low   = ordered.map(s => s.low ?? 0);
    const score = ordered.map(s => {
        const p = (s.critical ?? 0) * 20 + (s.high ?? 0) * 10 + (s.medium ?? 0) * 5 + (s.low ?? 0) * 2;
        return Math.max(0, 100 - p);
    });

    if (historyChart) historyChart.destroy();

    const mono = 'JetBrains Mono, monospace';

    historyChart = new Chart(canvas, {
        type: 'line',
        data: {
            labels,
            datasets: [
                { label: 'КРИТИЧНО', data: crit,  borderColor: '#ff0044', backgroundColor: 'rgba(255, 0, 68, 0.15)',  pointBackgroundColor: '#ff0044', pointBorderColor: '#ff0044', borderWidth: 2, tension: 0.25, pointRadius: 4, yAxisID: 'y', order: 1 },
                { label: 'ВЫСОКО',   data: high,  borderColor: '#d500f9', backgroundColor: 'rgba(213, 0, 249, 0.15)', pointBackgroundColor: '#d500f9', pointBorderColor: '#d500f9', borderWidth: 2, tension: 0.25, pointRadius: 4, yAxisID: 'y', order: 2 },
                { label: 'СРЕДНЕ',   data: med,   borderColor: '#ffb300', backgroundColor: 'rgba(255, 179, 0, 0.15)', pointBackgroundColor: '#ffb300', pointBorderColor: '#ffb300', borderWidth: 2, tension: 0.25, pointRadius: 4, yAxisID: 'y', order: 3 },
                { label: 'НИЗКО',    data: low,   borderColor: '#00ff41', backgroundColor: 'rgba(0, 255, 65, 0.15)',  pointBackgroundColor: '#00ff41', pointBorderColor: '#00ff41', borderWidth: 2, tension: 0.25, pointRadius: 4, yAxisID: 'y', order: 4 },
                { label: 'ОЦЕНКА',   data: score, borderColor: '#00bfff', backgroundColor: 'rgba(0, 191, 255, 0.12)', pointBackgroundColor: '#00bfff', pointBorderColor: '#00bfff', borderWidth: 3, tension: 0.3,  pointRadius: 5, yAxisID: 'yScore', order: 0 },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: { mode: 'index', intersect: false },
            plugins: {
                legend: {
                    labels: {
                        color: '#00ff41',
                        font: { family: mono, size: 14, weight: '800' },
                        boxWidth: 22,
                        padding: 18,
                    }
                },
                tooltip: {
                    backgroundColor: '#0a1f0a',
                    borderColor: '#00ff41',
                    borderWidth: 2,
                    titleColor: '#00ff41',
                    bodyColor: '#7fbf80',
                    titleFont: { family: mono, size: 13, weight: '800' },
                    bodyFont: { family: mono, size: 13 },
                    padding: 12,
                    callbacks: {
                        label: function (context) {
                            const label = context.dataset.label || '';
                            const value = context.parsed.y;
                            if (context.dataset.yAxisID === 'yScore') {
                                return `${label}: ${value} / 100`;
                            }
                            return `${label}: ${value} шт.`;
                        },
                        afterBody: function (items) {
                            let total = 0;
                            for (const item of items) {
                                if (item.dataset.yAxisID === 'y') {
                                    total += item.parsed.y;
                                }
                            }
                            return ['', `─ Всего уязвимостей: ${total}`];
                        },
                    },
                },
            },
            scales: {
                x: {
                    ticks: { color: '#7fbf80', font: { family: mono, size: 12 }, maxRotation: 0 },
                    grid: { color: 'rgba(31, 95, 31, 0.4)' },
                },
                y: {
                    beginAtZero: true,
                    position: 'left',
                    title: {
                        display: true,
                        text: 'УЯЗВИМОСТИ (шт.)',
                        color: '#7fbf80',
                        font: { family: mono, size: 11, weight: '800' },
                    },
                    ticks: { color: '#7fbf80', font: { family: mono, size: 12 }, stepSize: 1, precision: 0 },
                    grid: { color: 'rgba(31, 95, 31, 0.4)' },
                },
                yScore: {
                    beginAtZero: true,
                    max: 100,
                    position: 'right',
                    title: {
                        display: true,
                        text: 'ОЦЕНКА (0-100)',
                        color: '#00bfff',
                        font: { family: mono, size: 11, weight: '800' },
                    },
                    ticks: { color: '#00bfff', font: { family: mono, size: 12 }, stepSize: 20 },
                    grid: { display: false },
                },
            },
        },
    });
}

// ---------- History ----------
let historyPage = 0;
const HISTORY_PAGE_SIZE = 25;

function historyFilterState() {
    try { return JSON.parse(localStorage.getItem('curseach.historyRange') || '{}'); } catch (e) { return {}; }
}

async function loadHistory(page) {
    if (isGuest) return;
    if (typeof page === 'number') historyPage = Math.max(0, page);
    const container = $('historyList');
    clear(container);
    container.appendChild(el('div', { className: 'empty-history', text: 'Загрузка...' }));

    const f = historyFilterState();
    const targetInput = $('historyTargetFilter');
    const target = targetInput ? targetInput.value.trim() : '';
    const p = new URLSearchParams();
    if (f.from) p.set('from', f.from);
    if (f.to) p.set('to', f.to);
    if (target) p.set('target', target);
    p.set('limit', String(HISTORY_PAGE_SIZE));
    p.set('offset', String(historyPage * HISTORY_PAGE_SIZE));

    try {
        const resp = await fetch('/history?' + p.toString());
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        const scans = await resp.json();
        const total = parseInt(resp.headers.get('X-Total-Count') || String(scans.length), 10);
        cachedScans = scans;

        clear(container);
        if (!scans.length) {
            const filtered = !!(f.from || f.to || target);
            container.appendChild(el('div', { className: 'empty-history',
                text: filtered ? 'За выбранный период проверок нет' : 'История пуста' }));
        } else {
            const table = el('table', { className: 'history-table' });
            const thead = el('thead', null, [
                el('tr', null, [
                    el('th', { className: 'col-diff', text: 'DIFF', title: 'Отметьте два скана одной цели и нажмите «Сравнить»' }),
                    el('th', { className: 'col-id', text: 'ID', title: 'Номер скана в истории' }),
                    el('th', { className: 'col-date', text: 'ДАТА (МСК)', title: 'Когда выполнялось сканирование (московское время, UTC+3)' }),
                    el('th', { className: 'col-target', text: 'ЦЕЛЬ', title: 'Адрес просканированного API' }),
                    el('th', { className: 'col-sev th-crit', text: 'КРИТ', title: 'Критические находки: возможен полный взлом — чинить немедленно' }),
                    el('th', { className: 'col-sev th-high', text: 'ВЫС', title: 'Высокий риск: реальная утечка данных или доступ к чужим аккаунтам' }),
                    el('th', { className: 'col-sev th-med', text: 'СРЕД', title: 'Средний риск: опасно при определённых условиях' }),
                    el('th', { className: 'col-sev th-low', text: 'НИЗК', title: 'Низкий риск: мелкие недочёты и «гигиена» безопасности' }),
                    el('th', { className: 'col-actions', text: 'ДЕЙСТВИЯ' }),
                ]),
            ]);
            const sevBadge = (cls, n) => el('span', {
                className: 'badge ' + cls + ((n ?? 0) > 0 ? '' : ' badge-zero'),
                text: String(n ?? 0),
            });
            const tbody = el('tbody');
            for (const s of scans) {
                const viewBtn = el('button', { className: 'btn-view', text: 'ПРОСМОТР', title: 'Открыть полный отчёт по скану',
                    onclick: () => window.open(`/history/${s.id}/view`, '_blank') });
                const chartBtn = el('button', { className: 'btn-chart', text: 'ДИАГРАММА', title: 'Диаграмма найденных уязвимостей',
                    onclick: () => window.open(`/history/${s.id}/chart`, '_blank', 'width=1200,height=800') });
                const bundleBtn = el('button', { className: 'btn-bundle', text: 'ZIP', title: 'Скачать все форматы отчёта одним архивом',
                    onclick: () => window.location.href = `/history/${s.id}/bundle` });
                const delBtn = el('button', { className: 'btn-delete', text: 'УДАЛИТЬ', title: 'Удалить этот скан из истории',
                    onclick: async () => {
                        if (!confirm('Удалить скан #' + s.id + '?')) return;
                        try {
                            const r = await fetch(`/history/${s.id}`, { method: 'DELETE' });
                            if (r.ok) {
                                // Удалён последний скан на странице — уходим на предыдущую,
                                // иначе список пустеет до следующего клика.
                                if (cachedScans.length <= 1 && historyPage > 0) historyPage -= 1;
                                loadHistory(); loadHistoryChart();
                            } else alert('Ошибка удаления');
                        } catch (e) { alert('Ошибка: ' + e.message); }
                    } });
                const targetCell = el('td', { className: 'col-target url-cell', title: s.target_url }, [
                    el('span', { className: 'url-text', text: s.target_url }),
                ]);
                if (s.partial_reason === 'скан отменён') {
                    targetCell.appendChild(el('span', { className: 'scan-flag scan-flag-stopped', text: '(ОСТАНОВЛЕН)',
                        title: 'Скан остановлен пользователем — показаны частичные результаты' }));
                } else if (s.partial) {
                    targetCell.appendChild(el('span', { className: 'scan-flag scan-flag-partial', text: '(ЧАСТИЧНЫЙ)',
                        title: s.partial_reason || 'Скан выполнен частично' }));
                }
                const row = el('tr', null, [
                    el('td', { className: 'col-diff diff-cell' }, [el('input', { type: 'checkbox', className: 'diff-check',
                        dataset: { id: String(s.id), target: s.target_url }, title: 'Выбрать для сравнения' })]),
                    el('td', { className: 'col-id', text: String(s.id) }),
                    el('td', { className: 'col-date', text: scanDateMsk(s), title: 'Время сканирования (МСК, UTC+3)' }),
                    targetCell,
                    el('td', { className: 'col-sev' }, [sevBadge('badge-crit', s.critical)]),
                    el('td', { className: 'col-sev' }, [sevBadge('badge-high', s.high)]),
                    el('td', { className: 'col-sev' }, [sevBadge('badge-med', s.medium)]),
                    el('td', { className: 'col-sev' }, [sevBadge('badge-low', s.low)]),
                    el('td', { className: 'col-actions actions-cell' }, [
                        el('div', { className: 'row-actions' }, [viewBtn, chartBtn, bundleBtn, delBtn]),
                    ]),
                ]);
                tbody.appendChild(row);
            }
            table.appendChild(thead);
            table.appendChild(tbody);
            container.appendChild(table);
        }
        renderHistoryPager(total);
        updateDiffButton();
        const cnt = document.querySelector('.hf-count');
        if (cnt) cnt.textContent = `Показано ${scans.length} из ${total}`;
    } catch (e) {
        clear(container);
        container.appendChild(el('div', { className: 'empty-history', text: 'Ошибка: ' + e.message }));
    }
}

async function loadHistoryChart() {
    if (isGuest) return;
    const f = historyFilterState();
    const targetInput = $('historyTargetFilter');
    const target = targetInput ? targetInput.value.trim() : '';
    const p = new URLSearchParams();
    if (f.from) p.set('from', f.from);
    if (f.to) p.set('to', f.to);
    if (target) p.set('target', target);
    p.set('limit', '60');
    p.set('offset', '0');
    try {
        const resp = await fetch('/history?' + p.toString());
        if (!resp.ok) return;
        renderHistoryChart(await resp.json());
    } catch (e) { /* график не критичен — молча пропускаем */ }
}

function updateDiffButton() {
    const btn = $('diffHistoryBtn');
    if (!btn) return;
    const checked = document.querySelectorAll('.diff-check:checked');
    btn.textContent = `СРАВНИТЬ (${checked.length}/2)`;
    btn.disabled = checked.length !== 2;
}

function openDiff() {
    const checked = [...document.querySelectorAll('.diff-check:checked')];
    if (checked.length !== 2) return;
    const targets = new Set(checked.map(c => c.dataset.target));
    if (targets.size > 1) { alert('Выберите два скана одной цели'); return; }
    const ids = checked.map(c => parseInt(c.dataset.id, 10)).sort((x, y) => x - y);
    window.open(`/history/diff/view?a=${ids[0]}&b=${ids[1]}`, '_blank');
}

function renderHistoryPager(total) {
    let pager = $('historyPager');
    if (!pager) {
        pager = el('div', { className: 'history-pager', id: 'historyPager' });
        const actions = document.querySelector('.history-actions');
        if (actions && actions.parentNode) actions.parentNode.insertBefore(pager, actions);
        else return;
    }
    clear(pager);
    const pages = Math.max(1, Math.ceil(total / HISTORY_PAGE_SIZE));
    if (historyPage >= pages) historyPage = pages - 1;
    const prev = el('button', { className: 'action-btn', text: '← НАЗАД', disabled: historyPage <= 0,
        onclick: () => loadHistory(historyPage - 1) });
    const next = el('button', { className: 'action-btn', text: 'ВПЕРЁД →', disabled: historyPage >= pages - 1,
        onclick: () => loadHistory(historyPage + 1) });
    const info = el('span', { className: 'history-pager-info', text: `СТРАНИЦА ${historyPage + 1} / ${pages} · ВСЕГО ${total}` });
    pager.appendChild(prev); pager.appendChild(info); pager.appendChild(next);
}

window.__curseachHistoryReload = () => { loadHistory(0); loadHistoryChart(); };

// ---------- Clear all history ----------
async function clearAllHistory() {
    if (isGuest) return;

    if (!confirm('Удалить ВСЮ историю сканирований?')) return;
    if (!confirm('Это действие НЕОБРАТИМО. Продолжить?')) return;

    try {
        const resp = await fetch('/history', { method: 'DELETE' });
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        const data = await resp.json();
        alert(`Удалено записей: ${data.count}`);
        loadHistory();
        loadHistoryChart();
    } catch (e) {
        alert('Ошибка: ' + e.message);
    }
}

// ---------- Export history ----------
function exportHistory() {
    if (isGuest) return;
    let url = '/history/export.xlsx';
    try {
        const r = JSON.parse(localStorage.getItem('curseach.historyRange') || '{}');
        const p = new URLSearchParams();
        if (r.from) p.set('from', r.from);
        if (r.to) p.set('to', r.to);
        if (p.toString()) url += '?' + p.toString();
    } catch (e) { /* фильтр не задан — экспортируем всё */ }
    window.location.href = url;
}

// ---------- Тост сканирования (CRT, слева снизу) ----------
let toastTimer = null;

function showToast(message) {
    let toast = $('crt-toast');
    if (!toast) {
        toast = el('div', { id: 'crt-toast', className: 'crt-toast', role: 'status' });
        toast.setAttribute('aria-live', 'polite');
        document.body.appendChild(toast);
    }
    toast.textContent = message;
    toast.classList.add('show');
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove('show'), 5000);
}

// Fallback: кнопка HTML-отчёта разблокируется при завершении скана.
// Показываем тост через showScanCompleteToastOnce() — двойного тоста не будет,
// даже если WS-событие 'complete' придёт позже (или раньше) этого observer'а.
if (htmlBtn) {
    const htmlBtnObserver = new MutationObserver(() => {
        if (scanInProgress && !htmlBtn.disabled) {
            scanInProgress = false;
            showScanCompleteToastOnce();
        }
    });
    htmlBtnObserver.observe(htmlBtn, { attributes: true, attributeFilter: ['disabled'] });
}

// ---------- Wire up ----------
if (!isGuest) {
    scanBtn.addEventListener('click', startScan);
    if (cancelBtn) cancelBtn.addEventListener('click', cancelScan);
    urlInput.addEventListener('keydown', e => { if (e.key === 'Enter') startScan(); });
    htmlBtn.addEventListener('click', () => exportReport('html'));
    jsonBtn.addEventListener('click', () => exportReport('json'));
    csvBtn.addEventListener('click', () => exportReport('csv'));
    xlsxBtn.addEventListener('click', () => exportReport('xlsx'));
    $('refreshHistoryBtn').addEventListener('click', () => { loadHistory(historyPage); loadHistoryChart(); });
    const historyTargetFilter = $('historyTargetFilter');
    if (historyTargetFilter) {
        historyTargetFilter.addEventListener('change', () => { loadHistory(0); loadHistoryChart(); });
        historyTargetFilter.addEventListener('keydown', e => { if (e.key === 'Enter') { loadHistory(0); loadHistoryChart(); } });
    }
    $('clearAllHistoryBtn').addEventListener('click', clearAllHistory);
    $('historyList').addEventListener('change', e => { if (e.target.classList.contains('diff-check')) updateDiffButton(); });
    const diffBtn = $('diffHistoryBtn');
    if (diffBtn) diffBtn.addEventListener('click', openDiff);
    const exportBtn = $('exportHistoryBtn');
    if (exportBtn) exportBtn.addEventListener('click', exportHistory);
} else {
    scanBtn.disabled = true;
    htmlBtn.disabled = true;
    jsonBtn.disabled = true;
    csvBtn.disabled = true;
    xlsxBtn.disabled = true;
    urlInput.disabled = true;
    document.querySelectorAll('input[name="scanMode"]').forEach(r => r.disabled = true);
    if ($('refreshHistoryBtn')) $('refreshHistoryBtn').disabled = true;
    if ($('clearAllHistoryBtn')) $('clearAllHistoryBtn').disabled = true;
    if ($('exportHistoryBtn')) $('exportHistoryBtn').disabled = true;
}


// ---------- Старт при загрузке страницы ----------
window.addEventListener('load', initLoadingScreen);

// ---------- Cleanup ----------
window.addEventListener('beforeunload', closeWebSocket);
