/* ============================================================
 * Flame — VPN management panel (embedded single-page UI)
 * Vanilla JS (ES2017+), no build step, works fully offline.
 *
 * Sections:
 *   1. Constants & static data
 *   2. Utilities (escaping, formatting, copy/download)
 *   3. Toast notifications & modal infrastructure
 *   4. API wrapper & session handling
 *   5. Routing, shell & login screen
 *   6. Pages: dashboard, clients, groups, nodes, inbounds,
 *      domains, accounts, settings, audit
 *   7. Global event delegation & boot
 * ============================================================ */
'use strict';

/* ============================================================
 * 1. Constants & static data
 * ============================================================ */

var GB = 1073741824;

var PAGES = {
  dashboard: { title: 'Обзор', icon: 'dashboard' },
  clients: { title: 'Клиенты', icon: 'clients' },
  groups: { title: 'Группы', icon: 'groups' },
  nodes: { title: 'Ноды', icon: 'nodes', admin: true },
  inbounds: { title: 'Инбаунды', icon: 'inbounds', admin: true },
  domains: { title: 'Домены', icon: 'domains', admin: true },
  accounts: { title: 'Аккаунты', icon: 'accounts', admin: true },
  settings: { title: 'Настройки', icon: 'settings', admin: true },
  audit: { title: 'Аудит', icon: 'audit' }
};
var NAV_ORDER = ['dashboard', 'clients', 'groups', 'nodes', 'inbounds', 'domains', 'accounts', 'settings', 'audit'];

var CLIENT_STATUS = {
  active: { label: 'Активен', cls: 'green' },
  disabled: { label: 'Отключён', cls: 'grey' },
  expired: { label: 'Истёк', cls: 'amber' },
  exhausted: { label: 'Исчерпан', cls: 'red' }
};
var NODE_STATUS = {
  online: { label: 'Онлайн', cls: 'green' },
  offline: { label: 'Офлайн', cls: 'red' },
  unknown: { label: 'Неизвестно', cls: 'grey' }
};

var PROTOCOLS = {
  vless: { label: 'VLESS', network: 'tcp', defaultPort: 443, defaultSecurity: 'reality', securities: ['reality', 'tls', 'none'], color: 'violet' },
  trojan: { label: 'Trojan', network: 'tcp', defaultPort: 8443, defaultSecurity: 'tls', securities: ['tls'], color: 'red' },
  hysteria2: { label: 'Hysteria2', network: 'udp', defaultPort: 8443, defaultSecurity: 'tls', securities: ['tls'], color: 'cyan' },
  socks: { label: 'SOCKS', network: 'tcp', defaultPort: 1080, defaultSecurity: 'none', securities: ['none'], color: 'green' },
  wireguard: { label: 'WireGuard', network: 'udp', defaultPort: 51820, defaultSecurity: 'none', securities: ['none'], color: 'amber' },
  sstp: { label: 'SSTP', network: 'tcp', defaultPort: 8444, defaultSecurity: 'tls', securities: ['tls'], color: 'blue' }
};
var PROTOCOL_ORDER = ['vless', 'trojan', 'hysteria2', 'socks', 'wireguard', 'sstp'];
var SECURITY_LABELS = { reality: 'Reality', tls: 'TLS', none: 'Без TLS (none)' };
var SECURITY_BADGES = { reality: { label: 'Reality', cls: 'violet' }, tls: { label: 'TLS', cls: 'cyan' }, none: { label: 'none', cls: 'grey' } };

var AUDIT_ACTIONS = {
  'auth.login': 'Вход в панель',
  'auth.password_changed': 'Смена пароля',
  'client.create': 'Создание клиента',
  'client.update': 'Изменение клиента',
  'client.delete': 'Удаление клиента',
  'client.reset_traffic': 'Сброс трафика клиента',
  'client.rotate_token': 'Перевыпуск токена клиента',
  'group.create': 'Создание группы',
  'group.update': 'Изменение группы',
  'group.delete': 'Удаление группы',
  'node.create': 'Добавление ноды',
  'node.update': 'Изменение ноды',
  'node.delete': 'Удаление ноды',
  'node.rotate_token': 'Перевыпуск токена ноды',
  'inbound.create': 'Создание инбаунда',
  'inbound.update': 'Изменение инбаунда',
  'inbound.delete': 'Удаление инбаунда',
  'settings.update': 'Изменение настроек',
  'domain.create': 'Добавление домена',
  'domain.update': 'Изменение домена',
  'domain.delete': 'Удаление домена',
  'account.create': 'Создание аккаунта',
  'account.update': 'Изменение аккаунта',
  'account.delete': 'Удаление аккаунта',
  'agent.report': 'Отчёт агента ноды',
  'agent.config': 'Выдача конфигурации агенту',
  'agent.cert': 'Выдача сертификата агенту'
};

/* Inner markup for 24x24 stroke icons. */
var ICONS = {
  dashboard: '<rect x="3" y="3" width="7" height="9" rx="1.6"/><rect x="14" y="3" width="7" height="5" rx="1.6"/><rect x="14" y="12" width="7" height="9" rx="1.6"/><rect x="3" y="16" width="7" height="5" rx="1.6"/>',
  clients: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
  groups: '<path d="M12 2 2 7l10 5 10-5-10-5z"/><path d="m2 12 10 5 10-5"/><path d="m2 17 10 5 10-5"/>',
  nodes: '<rect x="2" y="3" width="20" height="7" rx="2"/><rect x="2" y="14" width="20" height="7" rx="2"/><path d="M6 6.5h.01M6 17.5h.01"/>',
  inbounds: '<path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"/>',
  domains: '<circle cx="12" cy="12" r="10"/><path d="M2 12h20"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
  accounts: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.09a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.09a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
  audit: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M16 13H8M16 17H8M10 9H8"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z"/>',
  trash: '<path d="M3 6h18"/><path d="M8 6V4a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v2"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/>',
  link: '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
  key: '<path d="m21 2-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4"/>',
  reset: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/>',
  copy: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/><path d="M12 15V3"/>',
  external: '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><path d="M15 3h6v6"/><path d="M10 14 21 3"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>',
  lock: '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
  refresh: '<path d="M21 12a9 9 0 0 1-15.5 6.2L3 16"/><path d="M3 12a9 9 0 0 1 15.5-6.2L21 8"/><path d="M21 3v5h-5M3 21v-5h5"/>',
  x: '<path d="M18 6 6 18M6 6l12 12"/>',
  check: '<path d="M20 6 9 17l-5-5"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/>',
  info: '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>',
  alert: '<path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/>',
  chev: '<path d="m9 18 6-6-6-6"/>',
  chevDown: '<path d="m6 9 6 6 6-6"/>',
  bolt: '<path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/>',
  wallet: '<path d="M20 12V8H6a2 2 0 0 1 0-4h12v4"/><path d="M4 6v12a2 2 0 0 0 2 2h14v-4"/><path d="M18 12a2 2 0 0 0 0 4h4v-4Z"/>',
  gauge: '<path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/>'
};

function icon(name) {
  var body = ICONS[name] || '';
  return '<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + body + '</svg>';
}

function flameSvg() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">' +
    '<defs><linearGradient id="flameGrad" x1="0" y1="1" x2="1" y2="0">' +
    '<stop offset="0" stop-color="#ff6a00"/><stop offset="0.55" stop-color="#ff9a1f"/><stop offset="1" stop-color="#ffd25a"/>' +
    '</linearGradient></defs>' +
    '<path fill="url(#flameGrad)" d="M12 1.3c.7 3.7 2.9 5.5 5.1 7.9 1.9 2.1 3.2 4.2 3.2 6.5a8.3 8.3 0 0 1-16.6 0c0-2.2.9-3.9 2.3-5.5.5 1.1 1.3 2 2.3 2.5.2-3.8 1.5-7.6 3.7-11.4z"/>' +
    '<path fill="#fff3d6" fill-opacity="0.92" d="M12 21.8a4 4 0 0 1-4-4c0-1.6 1-2.9 2.1-4 .9-.9 1.6-1.8 1.9-3.1 1.7 1.7 4 3.9 4 7.1a4 4 0 0 1-4 4z"/>' +
    '</svg>';
}

/* ============================================================
 * 2. Utilities
 * ============================================================ */

var ESC_MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

/* Escape any untrusted value before injecting it into HTML. */
function esc(value) {
  if (value === null || value === undefined) return '';
  return String(value).replace(/[&<>"']/g, function (ch) { return ESC_MAP[ch]; });
}

function pad2(n) { return n < 10 ? '0' + n : '' + n; }

function trimNum(str) {
  if (str.indexOf('.') === -1) return str;
  return str.replace(/\.?0+$/, '');
}

function fmtInt(n) {
  n = Number(n) || 0;
  return String(Math.round(n)).replace(/\B(?=(\d{3})+(?!\d))/g, '\u00A0');
}

function fmtDec(n, digits) {
  n = Number(n) || 0;
  return trimNum(n.toFixed(digits)).replace('.', ',');
}

function fmtBytes(n) {
  n = Number(n) || 0;
  if (n <= 0) return '0\u00A0Б';
  var units = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ', 'ПБ'];
  var i = 0;
  var v = n;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  var digits = i === 0 ? 0 : (v >= 100 ? 0 : (v >= 10 ? 1 : 2));
  return fmtDec(v, digits) + '\u00A0' + units[i];
}

function fmtSpeed(mbps) {
  mbps = Number(mbps) || 0;
  return mbps > 0 ? fmtInt(mbps) + '\u00A0Мбит/с' : '∞';
}

function parseDate(value) {
  if (!value) return null;
  var d = new Date(value);
  return isNaN(d.getTime()) ? null : d;
}

/* DD.MM.YYYY in UTC (used for date-only values such as expiry dates). */
function fmtDateUTC(value) {
  var d = parseDate(value);
  if (!d) return '—';
  return pad2(d.getUTCDate()) + '.' + pad2(d.getUTCMonth() + 1) + '.' + d.getUTCFullYear();
}

/* DD.MM.YYYY HH:MM in the browser's local timezone. */
function fmtDateTime(value) {
  var d = parseDate(value);
  if (!d) return '—';
  return pad2(d.getDate()) + '.' + pad2(d.getMonth() + 1) + '.' + d.getFullYear() + ' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes());
}

function relTime(value) {
  var d = parseDate(value);
  if (!d) return '—';
  var diff = (Date.now() - d.getTime()) / 1000;
  if (diff < 60) return 'только что';
  if (diff < 3600) return Math.floor(diff / 60) + ' мин назад';
  if (diff < 86400) return Math.floor(diff / 3600) + ' ч назад';
  if (diff < 86400 * 30) return Math.floor(diff / 86400) + ' дн назад';
  return fmtDateUTC(value);
}

/* RFC3339 → value for <input type="date"> (UTC calendar day). */
function toDateInput(value) {
  var d = parseDate(value);
  if (!d) return '';
  return d.getUTCFullYear() + '-' + pad2(d.getUTCMonth() + 1) + '-' + pad2(d.getUTCDate());
}

function dateInputPlusDays(days) {
  var d = new Date(Date.now() + days * 86400000);
  return d.getUTCFullYear() + '-' + pad2(d.getUTCMonth() + 1) + '-' + pad2(d.getUTCDate());
}

function bytesToGb(value) {
  value = Number(value) || 0;
  if (value <= 0) return 0;
  return Math.round(value / GB * 100) / 100;
}

function gbToBytes(gb) {
  return Math.round(Number(gb) * GB);
}

function dayLabel(day) {
  var parts = String(day || '').split('-');
  return parts.length === 3 ? parts[2] + '.' + parts[1] : String(day || '');
}

function plural(n, one, few, many) {
  n = Math.abs(Number(n) || 0);
  var n10 = n % 10;
  var n100 = n % 100;
  if (n10 === 1 && n100 !== 11) return one;
  if (n10 >= 2 && n10 <= 4 && (n100 < 10 || n100 >= 20)) return few;
  return many;
}

function debounce(fn, ms) {
  var timer = null;
  return function () {
    var args = arguments;
    var self = this;
    clearTimeout(timer);
    timer = setTimeout(function () { fn.apply(self, args); }, ms);
  };
}

function findById(list, id) {
  var num = Number(id);
  for (var i = 0; i < (list || []).length; i++) {
    if (Number(list[i].id) === num) return list[i];
  }
  return null;
}

function isStale(seq) { return seq !== state.seq; }

function statusInfo(status) {
  return CLIENT_STATUS[status] || { label: status || 'Неизвестно', cls: 'grey' };
}

function nodeStatusInfo(node) {
  if (node && node.enabled === false) return { label: 'Отключена', cls: 'grey' };
  return NODE_STATUS[(node && node.status) || 'unknown'] || NODE_STATUS.unknown;
}

function coreLabel(name) {
  var k = String(name || '').toLowerCase();
  if (k === 'wireguard') return 'WireGuard';
  if (k === 'sstp') return 'SSTP';
  return String(name || '—');
}

function optionsHTML(options, selected) {
  var sel = selected === null || selected === undefined ? '' : String(selected);
  return options.map(function (o) {
    var value = String(o.value);
    var dis = o.disabled ? ' disabled' : '';
    return '<option value="' + esc(value) + '"' + (value === sel ? ' selected' : '') + dis + '>' + esc(o.label) + '</option>';
  }).join('');
}

/* Copy text to the clipboard with a fallback for non-secure contexts. */
function copyText(text, okMessage) {
  var value = text === null || text === undefined ? '' : String(text);
  function fallback() {
    var ta = document.createElement('textarea');
    ta.value = value;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '0';
    ta.style.left = '0';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    if (!ok) throw new Error('copy failed');
  }
  function done() { toast(okMessage || 'Скопировано в буфер обмена', 'success'); }
  function fail() { toast('Не удалось скопировать автоматически. Выделите текст и скопируйте вручную.', 'error'); }
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(value).then(done).catch(function () {
      try { fallback(); done(); } catch (e) { fail(); }
    });
  } else {
    try { fallback(); done(); } catch (e) { fail(); }
  }
}

function downloadJSON(filename, data) {
  var blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  var url = URL.createObjectURL(blob);
  var a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.style.display = 'none';
  document.body.appendChild(a);
  a.click();
  setTimeout(function () {
    if (a.parentNode) a.parentNode.removeChild(a);
    URL.revokeObjectURL(url);
  }, 1500);
}

function loaderHTML(text) {
  return '<div class="loader"><span class="spinner"></span><span>' + esc(text || 'Загрузка…') + '</span></div>';
}

function emptyState(iconName, title, text, extraHTML) {
  return '<div class="empty">' +
    '<div class="empty-icon">' + icon(iconName) + '</div>' +
    '<div class="empty-title">' + esc(title) + '</div>' +
    (text ? '<div class="empty-text">' + esc(text) + '</div>' : '') +
    (extraHTML ? '<div class="empty-action">' + extraHTML + '</div>' : '') +
    '</div>';
}

function setBusy(btn, busy, busyLabel) {
  if (!btn) return;
  if (busy) {
    if (!btn.dataset.orig) btn.dataset.orig = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner spinner-sm"></span>' + esc(busyLabel || 'Подождите…');
  } else if (btn.dataset.orig) {
    btn.disabled = false;
    btn.innerHTML = btn.dataset.orig;
    delete btn.dataset.orig;
  }
}

function showFormError(el, message) {
  if (!el) return;
  if (!message) { el.hidden = true; el.textContent = ''; return; }
  el.hidden = false;
  el.textContent = message;
}

/* ============================================================
 * 3. Toasts & modals
 * ============================================================ */

function toast(message, type) {
  type = type || 'info';
  var root = document.getElementById('toasts');
  if (!root) return;
  var el = document.createElement('div');
  el.className = 'toast toast-' + type;
  el.setAttribute('role', type === 'error' ? 'alert' : 'status');

  var dot = document.createElement('span');
  dot.className = 'toast-dot';
  el.appendChild(dot);

  var text = document.createElement('span');
  text.className = 'toast-text';
  text.textContent = String(message === null || message === undefined ? '' : message);
  el.appendChild(text);

  var removed = false;
  function remove() {
    if (removed) return;
    removed = true;
    clearTimeout(timer);
    el.classList.add('toast-out');
    setTimeout(function () { if (el.parentNode) el.parentNode.removeChild(el); }, 200);
  }

  var close = document.createElement('button');
  close.type = 'button';
  close.className = 'toast-x';
  close.setAttribute('aria-label', 'Закрыть уведомление');
  close.innerHTML = icon('x');
  close.addEventListener('click', remove);
  el.appendChild(close);

  root.appendChild(el);
  var timer = setTimeout(remove, 4500);
  el.addEventListener('mouseenter', function () { clearTimeout(timer); });
  el.addEventListener('mouseleave', function () { if (!removed) timer = setTimeout(remove, 2200); });
}

function toastError(err) {
  if (err && err.handled) return;
  var msg = (err && err.message) ? err.message : 'Произошла ошибка. Попробуйте ещё раз.';
  toast(msg, 'error');
}

/* ---------- modal infrastructure ---------- */

var modalState = null;   // { dismissible, onClose, prevFocus, token }
var modalToken = 0;
var backdropPressed = false;

/*
 * openModal({ title, sub, body, foot, size, dismissible, onMount, onClose, focus })
 * `sub` and `body`/`foot` are raw HTML: callers must escape dynamic data with esc().
 * `title` is plain text and is escaped here.
 */
function openModal(opts) {
  var root = document.getElementById('modal-root');
  var prev = modalState;
  modalState = null;
  modalToken++;
  if (prev && typeof prev.onClose === 'function') {
    try { prev.onClose(); } catch (e) { /* ignore */ }
  }
  var prevFocus = (prev && prev.prevFocus) || document.activeElement;
  var sizeCls = opts.size === 'wide' ? ' modal-wide' : (opts.size === 'sm' ? ' modal-sm' : '');
  var dismissible = opts.dismissible !== false;
  var title = opts.title ? String(opts.title) : 'Диалог';

  root.innerHTML =
    '<div class="modal-backdrop" data-backdrop="1">' +
      '<div class="modal' + sizeCls + '" role="dialog" aria-modal="true" aria-label="' + esc(title) + '">' +
        '<div class="modal-head">' +
          '<div><div class="modal-title">' + esc(title) + '</div>' + (opts.sub ? '<div class="modal-sub">' + opts.sub + '</div>' : '') + '</div>' +
          (dismissible ? '<button type="button" class="btn-icon" data-modal-x="1" aria-label="Закрыть">' + icon('x') + '</button>' : '') +
        '</div>' +
        '<div class="modal-body">' + (opts.body || '') + '</div>' +
        (opts.foot ? '<div class="modal-foot">' + opts.foot + '</div>' : '') +
      '</div>' +
    '</div>';

  modalState = {
    dismissible: dismissible,
    onClose: typeof opts.onClose === 'function' ? opts.onClose : null,
    prevFocus: prevFocus,
    token: modalToken
  };
  document.body.classList.add('modal-open');
  var modalEl = root.querySelector('.modal');
  if (typeof opts.onMount === 'function') opts.onMount(modalEl);
  if (opts.focus !== false) {
    var target = modalEl.querySelector('[autofocus]') ||
      modalEl.querySelector('.modal-body input:not([type=hidden]):not([disabled]), .modal-body select:not([disabled]), .modal-body textarea:not([disabled])');
    if (target) {
      try {
        target.focus();
        if (target.tagName === 'INPUT' && target.type !== 'checkbox' && target.type !== 'radio' && target.type !== 'date') target.select();
      } catch (e) { /* ignore */ }
    }
  }
}

/* force=true closes even a non-dismissible modal (used by explicit buttons). */
function closeModal(force) {
  if (!modalState) return;
  if (!force && !modalState.dismissible) return;
  var st = modalState;
  modalState = null;
  modalToken++;
  var root = document.getElementById('modal-root');
  if (root) root.innerHTML = '';
  document.body.classList.remove('modal-open');
  if (st.prevFocus && document.contains(st.prevFocus) && typeof st.prevFocus.focus === 'function') {
    try { st.prevFocus.focus(); } catch (e) { /* ignore */ }
  }
  if (typeof st.onClose === 'function') {
    try { st.onClose(); } catch (e) { /* ignore */ }
  }
}

function initModalRoot() {
  var root = document.getElementById('modal-root');
  root.addEventListener('mousedown', function (e) {
    backdropPressed = !!(e.target && e.target.getAttribute && e.target.getAttribute('data-backdrop') === '1');
  });
  root.addEventListener('click', function (e) {
    var t = e.target;
    if (!t || !t.closest) return;
    var copyBtn = t.closest('[data-copy]');
    if (copyBtn) {
      copyText(copyBtn.getAttribute('data-copy'), copyBtn.getAttribute('data-copy-msg'));
      return;
    }
    if (t.closest('[data-modal-x]')) { closeModal(); return; }
    if (t.closest('[data-modal-close]')) { closeModal(true); return; }
    if (t.getAttribute && t.getAttribute('data-modal-nav')) {
      var dest = t.getAttribute('data-modal-nav');
      closeModal(true);
      navigate(dest);
      return;
    }
    if (backdropPressed && t.getAttribute && t.getAttribute('data-backdrop') === '1') closeModal();
    backdropPressed = false;
  });
}

/* Promise-based confirmation dialog. Resolves true only when confirmed. */
function confirmDialog(opts) {
  return new Promise(function (resolve) {
    var settled = false;
    function done(value) {
      if (settled) return;
      settled = true;
      closeModal(true);
      resolve(value);
    }
    openModal({
      title: opts.title,
      size: 'sm',
      body: '<div class="confirm-text">' + (opts.html || esc(opts.message || '')) + '</div>',
      foot: '<button type="button" class="btn btn-ghost" data-cancel>' + esc(opts.cancelText || 'Отмена') + '</button>' +
        '<button type="button" class="btn ' + (opts.danger === false ? 'btn-primary' : 'btn-danger') + '" data-ok>' + esc(opts.confirmText || 'Подтвердить') + '</button>',
      focus: false,
      onClose: function () { if (!settled) { settled = true; resolve(false); } },
      onMount: function (m) {
        m.querySelector('[data-cancel]').addEventListener('click', function () { done(false); });
        var ok = m.querySelector('[data-ok]');
        ok.addEventListener('click', function () { done(true); });
        try { ok.focus(); } catch (e) { /* ignore */ }
      }
    });
  });
}

/* ============================================================
 * 4. API wrapper & session
 * ============================================================ */

function ApiError(message, status) {
  var err = Error.call(this, message);
  this.message = message || 'Ошибка запроса';
  this.name = 'ApiError';
  this.status = status || 0;
  this.handled = false;
  if (err.stack) this.stack = err.stack;
}
ApiError.prototype = Object.create(Error.prototype);
ApiError.prototype.constructor = ApiError;

var ERROR_MAP = {
  'authentication required': 'Требуется вход в панель.',
  'session expired': 'Сессия истекла. Войдите снова.',
  'admin access required': 'Недостаточно прав: требуется аккаунт администратора.',
  'access denied': 'Доступ запрещён.',
  'invalid id': 'Некорректный идентификатор.',
  'client not found': 'Клиент не найден. Возможно, он уже удалён.',
  'group not found': 'Группа не найдена.',
  'node not found': 'Нода не найдена.',
  'inbound not found': 'Инбаунд не найден.',
  'domain not found': 'Домен не найден.',
  'account not found': 'Аккаунт не найден.'
};

function translateError(message) {
  return ERROR_MAP[message] || message;
}

/*
 * api('/clients', { method: 'POST', body: {...} })
 * Adds the CSRF header on every non-GET request, parses JSON errors and
 * redirects to the login screen on 401 (unless noAuthRedirect is set).
 */
function api(path, opts) {
  opts = opts || {};
  var method = String(opts.method || 'GET').toUpperCase();
  var headers = {};
  if (method !== 'GET' && method !== 'HEAD') {
    headers['X-Requested-With'] = 'flame';
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  }
  var init = { method: method, headers: headers, credentials: 'same-origin' };
  if (opts.body !== undefined) init.body = JSON.stringify(opts.body);

  return fetch('/api/v1' + path, init).then(function (res) {
    return res.text().then(function (text) {
      var data = null;
      if (text) {
        try { data = JSON.parse(text); } catch (e) { data = null; }
      }
      if (!res.ok) {
        var raw = data && (data.error || data.message) ? String(data.error || data.message) : ('Ошибка сервера (' + res.status + ')');
        var err = new ApiError(translateError(raw), res.status);
        if (res.status === 401 && !opts.noAuthRedirect) {
          err.handled = true;
          handleSessionExpired();
        }
        throw err;
      }
      return data;
    });
  }, function () {
    throw new ApiError('Нет соединения с сервером. Проверьте сеть и попробуйте снова.', 0);
  });
}

/* ============================================================
 * State
 * ============================================================ */

var state = {
  me: null,              // /auth/me payload (account, panel_name, version, ...)
  page: 'dashboard',
  query: {},
  seq: 0,
  bootError: '',
  loginBusy: false,
  loginError: '',
  dash: { days: 14, data: null },
  clients: { search: '', status: '', groupId: null, list: [], groups: [], reqId: 0 },
  groups: [],
  nodes: [],
  inbounds: { list: [], nodeId: 0 },
  domains: { list: [], panel_base_url: '', sub_base_url: '' },
  accounts: [],
  settings: null
};

function account() { return state.me && state.me.account ? state.me.account : null; }
function isAdmin() { var a = account(); return !!(a && a.role === 'admin'); }
function panelName() { return (state.me && state.me.panel_name) ? state.me.panel_name : 'Flame'; }

function resetCaches() {
  state.dash = { days: 14, data: null };
  state.clients = { search: '', status: '', groupId: null, list: [], groups: [], reqId: 0 };
  state.groups = [];
  state.nodes = [];
  state.inbounds = { list: [], nodeId: 0 };
  state.domains = { list: [], panel_base_url: '', sub_base_url: '' };
  state.accounts = [];
  state.settings = null;
  state.query = {};
  state.loginError = '';
  state.loginBusy = false;
}

function refreshMe() {
  return api('/auth/me', { noAuthRedirect: true }).then(function (data) {
    state.me = data;
    return data;
  });
}

function handleSessionExpired() {
  var wasLoggedIn = !!state.me;
  state.me = null;
  resetCaches();
  closeModal(true);
  state.seq++;
  if (wasLoggedIn) toast('Сессия истекла. Войдите снова.', 'error');
  render();
}

/* ============================================================
 * 5. Routing, shell & login
 * ============================================================ */

function parseHash() {
  var raw = String(location.hash || '').replace(/^#\/?/, '');
  var qi = raw.indexOf('?');
  var path = qi >= 0 ? raw.slice(0, qi) : raw;
  var qs = qi >= 0 ? raw.slice(qi + 1) : '';
  var query = {};
  try {
    var params = new URLSearchParams(qs);
    params.forEach(function (value, key) { query[key] = value; });
  } catch (e) { /* ignore malformed query */ }
  return { page: path || '', query: query };
}

function resolvePage(page) {
  if (page === 'login' || !page) return 'dashboard';
  if (!Object.prototype.hasOwnProperty.call(PAGES, page)) return 'dashboard';
  if (PAGES[page].admin && !isAdmin()) return 'dashboard';
  return page;
}

function buildHash(page, query) {
  var parts = [];
  if (query) {
    Object.keys(query).forEach(function (k) {
      var v = query[k];
      if (v === null || v === undefined || v === '') return;
      parts.push(encodeURIComponent(k) + '=' + encodeURIComponent(v));
    });
  }
  return '#/' + page + (parts.length ? '?' + parts.join('&') : '');
}

function navigate(page, query) {
  var target = buildHash(page, query);
  if (location.hash === target) {
    onHashChange();
  } else {
    location.hash = target;
  }
}

function onHashChange() {
  if (modalState) closeModal(true);
  render();
}

function updateDocTitle() {
  if (!state.me) {
    document.title = 'Вход — ' + panelName();
    return;
  }
  var meta = PAGES[state.page] || PAGES.dashboard;
  document.title = meta.title + ' — ' + panelName();
}

/* ---------- login screen ---------- */

function loginHTML() {
  return '<div class="login-wrap">' +
    '<div class="login-card">' +
      '<div class="login-brand"><span class="brand-mark brand-mark-lg">' + flameSvg() + '</span></div>' +
      '<h1 class="login-title">' + esc(panelName()) + '</h1>' +
      '<p class="login-sub">Панель управления VPN</p>' +
      '<form id="login-form" novalidate autocomplete="on">' +
        '<div class="field">' +
          '<label for="login-username">Логин</label>' +
          '<input class="input" id="login-username" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="64" placeholder="Введите логин" autofocus>' +
        '</div>' +
        '<div class="field">' +
          '<label for="login-password">Пароль</label>' +
          '<input class="input" id="login-password" name="password" type="password" autocomplete="current-password" placeholder="Введите пароль">' +
        '</div>' +
        '<div class="form-error" id="login-error" role="alert"' + (state.loginError ? '' : ' hidden') + '>' + esc(state.loginError || '') + '</div>' +
        '<button class="btn btn-primary btn-lg btn-block" id="login-submit" type="submit">Войти</button>' +
      '</form>' +
      '<div class="login-foot">Flame VPN Panel</div>' +
    '</div>' +
  '</div>';
}

function showLoginError(message) {
  state.loginError = message || '';
  var el = document.getElementById('login-error');
  if (el) {
    el.textContent = state.loginError;
    el.hidden = !state.loginError;
  }
}

function bindLoginForm() {
  var form = document.getElementById('login-form');
  if (!form) return;
  form.addEventListener('submit', function (ev) {
    ev.preventDefault();
    if (state.loginBusy) return;
    var username = form.elements.username.value.trim();
    var password = form.elements.password.value;
    if (!username || !password) {
      showLoginError('Введите логин и пароль.');
      (username ? form.elements.password : form.elements.username).focus();
      return;
    }
    var btn = document.getElementById('login-submit');
    state.loginBusy = true;
    showLoginError('');
    setBusy(btn, true, 'Вход…');
    api('/auth/login', { method: 'POST', body: { username: username, password: password }, noAuthRedirect: true }).then(function () {
      return refreshMe().then(function () {
        state.loginBusy = false;
        resetCaches();
        state.loginBusy = false;
        render();
      });
    }).catch(function (err) {
      state.loginBusy = false;
      setBusy(btn, false);
      var msg;
      if (err.status === 401) msg = 'Неверный логин или пароль.';
      else if (err.status === 403) msg = 'Аккаунт отключён. Обратитесь к администратору.';
      else if (err.status === 429) msg = 'Слишком много попыток входа. Попробуйте через несколько минут.';
      else msg = err.message || 'Не удалось войти. Попробуйте ещё раз.';
      showLoginError(msg);
      var pw = document.getElementById('login-password');
      if (pw && err.status === 401) { pw.value = ''; pw.focus(); }
    });
  });
}

/* ---------- shell ---------- */

function shellHTML(page) {
  var admin = isAdmin();
  var acc = account() || {};
  var pname = panelName();
  var nav = NAV_ORDER.filter(function (k) { return admin || !PAGES[k].admin; }).map(function (k) {
    var p = PAGES[k];
    var active = k === page;
    return '<a class="nav-item' + (active ? ' active' : '') + '" href="#/' + k + '" data-nav="' + k + '"' + (active ? ' aria-current="page"' : '') + '>' +
      icon(p.icon) + '<span>' + esc(p.title) + '</span></a>';
  }).join('');
  var username = acc.username ? String(acc.username) : '';
  var initial = username ? username.trim().charAt(0).toUpperCase() : '?';
  var version = state.me && state.me.version ? 'Flame · v' + esc(state.me.version) : 'Flame';

  return '<div class="layout">' +
    '<aside class="sidebar" aria-label="Навигация">' +
      '<a class="brand" href="#/dashboard" data-nav="dashboard" title="' + esc(pname) + '"><span class="brand-mark">' + flameSvg() + '</span><span class="brand-name">' + esc(pname) + '</span></a>' +
      '<nav class="nav">' + nav + '</nav>' +
      '<div class="sidebar-foot">' + version + '</div>' +
    '</aside>' +
    '<div class="content">' +
      '<header class="topbar">' +
        '<h1 class="page-title">' + esc(PAGES[page].title) + '</h1>' +
        '<div class="topbar-right">' +
          '<div class="user-chip" title="' + esc(username) + '">' +
            '<span class="user-avatar" aria-hidden="true">' + esc(initial) + '</span>' +
            '<span class="user-name">' + esc(username) + '</span>' +
            '<span class="badge badge-' + (admin ? 'accent' : 'blue') + '">' + (admin ? 'Администратор' : 'Реселлер') + '</span>' +
          '</div>' +
          '<button type="button" class="btn btn-ghost btn-sm" data-action="open-password" title="Изменить пароль">' + icon('lock') + '<span class="btn-label">Изменить пароль</span></button>' +
          '<button type="button" class="btn btn-ghost btn-sm" data-action="logout" title="Выйти из панели">' + icon('logout') + '<span class="btn-label">Выйти</span></button>' +
        '</div>' +
      '</header>' +
      '<main id="main" class="main" tabindex="-1"></main>' +
    '</div>' +
  '</div>';
}

function render() {
  var seq = ++state.seq;
  var route = parseHash();
  var app = document.getElementById('app');

  if (!state.me) {
    state.page = 'dashboard';
    updateDocTitle();
    app.innerHTML = loginHTML();
    bindLoginForm();
    return Promise.resolve();
  }

  var page = resolvePage(route.page);
  state.page = page;
  state.query = route.query;
  updateDocTitle();

  app.innerHTML = shellHTML(page);
  var main = document.getElementById('main');
  main.innerHTML = loaderHTML('Загрузка…');
  window.scrollTo(0, 0);

  var renderer = PAGE_RENDERERS[page] || renderDashboard;
  return Promise.resolve().then(function () {
    return renderer(main, seq);
  }).catch(function (err) {
    if (isStale(seq) || (err && err.handled)) return;
    main.innerHTML = '<div class="card">' + emptyState('alert', 'Не удалось загрузить раздел', (err && err.message) ? err.message : 'Произошла ошибка.', '<button type="button" class="btn btn-primary" data-action="reload-page">' + icon('refresh') + 'Повторить</button>') + '</div>';
  });
}

/* ---------- logout & change password ---------- */

function actionLogout() {
  api('/auth/logout', { method: 'POST', body: {}, noAuthRedirect: true }).catch(function () { /* local logout still proceeds */ }).then(function () {
    state.me = null;
    resetCaches();
    closeModal(true);
    state.seq++;
    render();
  });
}

function openPasswordModal() {
  openModal({
    title: 'Изменить пароль',
    sub: 'Новый пароль должен содержать не менее 8 символов.',
    size: 'sm',
    body: '<form id="password-form" novalidate>' +
      '<div class="form-error" id="password-form-error" role="alert" hidden></div>' +
      '<div class="form-grid">' +
        '<div class="field span-2"><label for="pw-current">Текущий пароль</label><input class="input" id="pw-current" name="current_password" type="password" autocomplete="current-password" placeholder="Введите текущий пароль"></div>' +
        '<div class="field span-2"><label for="pw-new">Новый пароль</label><input class="input" id="pw-new" name="new_password" type="password" autocomplete="new-password" placeholder="Не менее 8 символов"></div>' +
        '<div class="field span-2"><label for="pw-confirm">Повторите новый пароль</label><input class="input" id="pw-confirm" name="confirm_password" type="password" autocomplete="new-password" placeholder="Ещё раз новый пароль"></div>' +
      '</div>' +
    '</form>',
    foot: '<button type="button" class="btn btn-ghost" data-modal-close>Отмена</button>' +
      '<button type="submit" form="password-form" class="btn btn-primary" id="password-submit">Изменить пароль</button>',
    onMount: function (m) {
      try { m.querySelector('#pw-current').focus(); } catch (e) { /* ignore */ }
      m.querySelector('#password-form').addEventListener('submit', function (ev) {
        ev.preventDefault();
        var errEl = m.querySelector('#password-form-error');
        var cur = m.querySelector('#pw-current').value;
        var next = m.querySelector('#pw-new').value;
        var confirm = m.querySelector('#pw-confirm').value;
        showFormError(errEl, '');
        if (!cur) { showFormError(errEl, 'Введите текущий пароль.'); return; }
        if (next.length < 8) { showFormError(errEl, 'Новый пароль должен быть не короче 8 символов.'); return; }
        if (next !== confirm) { showFormError(errEl, 'Новый пароль и его подтверждение не совпадают.'); return; }
        var btn = m.querySelector('#password-submit');
        setBusy(btn, true, 'Сохранение…');
        api('/auth/password', { method: 'POST', body: { current_password: cur, new_password: next } }).then(function () {
          closeModal(true);
          toast('Пароль изменён', 'success');
        }).catch(function (err) {
          setBusy(btn, false);
          if (err.handled) return;
          var msg = err.message || 'Не удалось изменить пароль.';
          if (err.status === 400 && /current password/i.test(msg)) msg = 'Текущий пароль указан неверно.';
          showFormError(errEl, msg);
        });
      });
    }
  });
}

/* ============================================================
 * 6. Pages
 * ============================================================ */

var PAGE_RENDERERS = {
  dashboard: renderDashboard,
  clients: renderClients,
  groups: renderGroups,
  nodes: renderNodes,
  inbounds: renderInbounds,
  domains: renderDomains,
  accounts: renderAccounts,
  settings: renderSettings,
  audit: renderAudit
};

/* ---------- 6.1 Dashboard ---------- */

function renderDashboard(main, seq) {
  var days = state.dash.days || 14;
  return api('/dashboard').then(function (dash) {
    if (isStale(seq)) return;
    state.dash.data = dash;
    if (days === 14) {
      paintDashboard(main, dash, dash.series || [], days);
      return;
    }
    return api('/traffic?days=' + encodeURIComponent(days)).then(function (t) {
      if (isStale(seq)) return;
      paintDashboard(main, dash, (t && t.series) || [], days);
    }).catch(function (err) {
      if (isStale(seq) || err.handled) return;
      toastError(err);
      state.dash.days = 14;
      paintDashboard(main, dash, dash.series || [], 14);
    });
  });
}

function paintDashboard(main, dash, series, days) {
  main.innerHTML = dashboardHTML(dash, series, days);
}

function statCard(label, iconName, value, sub, chips) {
  return '<div class="card stat">' +
    '<div class="stat-top"><span class="stat-label">' + esc(label) + '</span><span class="stat-icon">' + icon(iconName) + '</span></div>' +
    '<div class="stat-value">' + value + '</div>' +
    '<div class="stat-sub">' + sub + '</div>' +
    (chips ? '<div class="stat-chips">' + chips + '</div>' : '') +
  '</div>';
}

function dashboardHTML(d, series, days) {
  var admin = isAdmin();
  var c = d.clients || {};
  var t = d.traffic || {};
  var up = Number(t.up_bytes) || 0;
  var down = Number(t.down_bytes) || 0;
  var todayUp = Number(t.today_up_bytes) || 0;
  var todayDown = Number(t.today_down_bytes) || 0;
  var todayTotal = todayUp + todayDown;
  var allTotal = up + down;
  var nodes = admin && d.nodes ? d.nodes : null;

  var cards = [];
  cards.push(statCard('Клиенты', 'clients', fmtInt(c.total), 'Активных: <b>' + fmtInt(c.active) + '</b> из ' + fmtInt(c.total),
    '<span class="badge badge-green"><i class="dot"></i>Активны ' + fmtInt(c.active) + '</span>' +
    '<span class="badge badge-grey"><i class="dot"></i>Отключены ' + fmtInt(c.disabled) + '</span>' +
    '<span class="badge badge-amber"><i class="dot"></i>Истекли ' + fmtInt(c.expired) + '</span>' +
    '<span class="badge badge-red"><i class="dot"></i>Исчерпаны ' + fmtInt(c.exhausted) + '</span>'));
  if (admin && nodes) {
    cards.push(statCard('Ноды онлайн', 'nodes', fmtInt(nodes.online) + ' <span class="muted" style="font-weight:600;font-size:18px">/ ' + fmtInt(nodes.total) + '</span>',
      'Групп: <b>' + fmtInt(d.groups_total) + '</b> · инбаундов: <b>' + fmtInt(d.inbounds_total) + '</b>', ''));
  }
  cards.push(statCard('Трафик сегодня', 'bolt', fmtBytes(todayTotal), 'Отдача ' + fmtBytes(todayUp) + ' · загрузка ' + fmtBytes(todayDown), ''));
  cards.push(statCard('Трафик всего', 'gauge', fmtBytes(allTotal), 'Отдача ' + fmtBytes(up) + ' · загрузка ' + fmtBytes(down) +
    (Number(t.used_total_bytes) > 0 ? ' · по клиентам ' + fmtBytes(t.used_total_bytes) : ''), ''));

  var bottom = '<div class="grid-2">' +
    '<section class="card">' +
      '<div class="card-head"><div><div class="card-title">Топ клиентов по трафику</div><div class="card-sub">Израсходовано за всё время</div></div></div>' +
      topClientsHTML(d.top_clients || []) +
    '</section>' +
    (admin ? dashNodesHTML(d.node_list || []) : dashStatusesHTML(c)) +
  '</div>';

  return '<div class="page-head"><div><div class="page-title-lg">Сводка по панели</div>' +
      '<div class="page-desc">' + (admin ? 'Клиенты, трафик, ноды и состояние инфраструктуры.' : 'Ваши клиенты, трафик и состояние подписок.') + '</div></div></div>' +
    '<div class="stats">' + cards.join('') + '</div>' +
    chartCardHTML(series, days) +
    bottom;
}

function chartCardHTML(series, days) {
  var list = Array.isArray(series) ? series : [];
  var max = 0;
  list.forEach(function (p) {
    var total = (Number(p.up_bytes) || 0) + (Number(p.down_bytes) || 0);
    if (total > max) max = total;
  });
  var hasData = max > 0;
  var n = list.length;
  var step = Math.max(1, Math.ceil(n / 8));
  var minW = n > 31 ? n * 10 : 0;

  var cols = list.map(function (p, i) {
    var upB = Number(p.up_bytes) || 0;
    var downB = Number(p.down_bytes) || 0;
    var total = upB + downB;
    var label = dayLabel(p.day);
    var dt = fmtDateUTC(p.day + 'T00:00:00Z');
    var title = dt + ': отдача ' + fmtBytes(upB) + ', загрузка ' + fmtBytes(downB);
    var showLabel = i === 0 || i === n - 1 || i % step === 0;
    var stack = '';
    if (total > 0 && max > 0) {
      var h = Math.max(1.5, (total / max) * 100);
      var upPct = (upB / total) * 100;
      stack = '<div class="bar-stack" style="height:' + h.toFixed(2) + '%">' +
        (upB > 0 ? '<div class="seg-up" style="height:' + upPct.toFixed(2) + '%"></div>' : '') +
        (downB > 0 ? '<div class="seg-down"></div>' : '') +
      '</div>';
    }
    return '<div class="bar-col" title="' + esc(title) + '">' +
      '<div class="bar-area">' + stack + '</div>' +
      '<div class="bar-label">' + (showLabel ? esc(label) : '') + '</div>' +
    '</div>';
  }).join('');

  var ranges = [7, 14, 30, 90].map(function (d) {
    return '<button type="button" class="seg-btn' + (d === days ? ' active' : '') + '" data-action="dash-range" data-days="' + d + '" aria-pressed="' + (d === days ? 'true' : 'false') + '">' + d + ' дн.</button>';
  }).join('');

  return '<section class="card chart-card">' +
    '<div class="card-head">' +
      '<div><div class="card-title">Трафик по дням</div><div class="card-sub">Отдача и загрузка за выбранный период</div></div>' +
      '<div class="chart-controls">' +
        '<div class="legend"><span class="legend-item"><i class="legend-dot up"></i>Отдача</span><span class="legend-item"><i class="legend-dot down"></i>Загрузка</span></div>' +
        '<div class="segmented" role="group" aria-label="Период графика">' + ranges + '</div>' +
      '</div>' +
    '</div>' +
    '<div class="chart-wrap">' +
      '<div class="chart-scroll"><div class="chart"' + (minW ? ' style="min-width:' + minW + 'px"' : '') + '>' + cols + '</div></div>' +
      (hasData ? '' : '<div class="chart-empty">' + (n ? 'За выбранный период трафика пока нет' : 'Нет данных о трафике') + '</div>') +
    '</div>' +
  '</section>';
}

function topClientsHTML(list) {
  if (!list.length) {
    return emptyState('clients', 'Клиентов пока нет', 'Создайте первого клиента в разделе «Клиенты», чтобы увидеть статистику.');
  }
  var maxUsed = 1;
  list.forEach(function (c) { if ((Number(c.used_bytes) || 0) > maxUsed) maxUsed = Number(c.used_bytes) || 0; });
  return '<div class="client-list">' + list.map(function (c) {
    var used = Number(c.used_bytes) || 0;
    var limit = Number(c.traffic_limit_bytes) || 0;
    var raw = limit > 0 ? (used / limit) * 100 : 0;
    var pct = limit > 0 ? Math.min(100, raw) : Math.min(100, (used / maxUsed) * 100);
    var danger = limit > 0 && raw >= 90;
    var st = statusInfo(c.status);
    return '<a class="client-row" href="#/clients" data-action="goto-client" data-email="' + esc(c.email) + '" title="Показать в списке клиентов">' +
      '<div class="client-row-top"><span class="client-row-name">' + esc(c.email) + '</span><span class="badge badge-' + st.cls + '"><i class="dot"></i>' + esc(st.label) + '</span></div>' +
      (limit > 0 ? '<div class="progress"><div class="progress-bar' + (danger ? ' danger' : '') + '" style="width:' + pct.toFixed(1) + '%"></div></div>' : '') +
      '<div class="client-row-bottom"><span>' + fmtBytes(used) + (limit > 0 ? ' из ' + fmtBytes(limit) : ' · без лимита') + '</span><span>' + (limit > 0 ? (raw >= 999 ? '999%+' : Math.round(raw) + '%') : '') + '</span></div>' +
    '</a>';
  }).join('') + '</div>';
}

function coreChip(core) {
  core = core || {};
  var running = !!core.running;
  var name = core.name || 'core';
  var title = coreLabel(name) + ': ' + (running ? 'работает' : 'остановлено');
  if (core.version) title += ' · версия ' + core.version;
  if (core.error) title += ' · ошибка: ' + core.error;
  if (Array.isArray(core.ports) && core.ports.length) title += ' · порты: ' + core.ports.join(', ');
  return '<span class="core-chip ' + (running ? 'on' : 'off') + '" title="' + esc(title) + '"><i class="dot"></i>' + esc(coreLabel(name)) + '</span>';
}

function dashNodesHTML(nodes) {
  var rows;
  if (!nodes.length) {
    rows = emptyState('nodes', 'Нод пока нет', 'Добавьте первую ноду в разделе «Ноды».');
  } else {
    rows = '<div class="node-list">' + nodes.map(function (n) {
      var st = nodeStatusInfo(n);
      var cores = (n.cores || []).map(coreChip).join('');
      return '<div class="node-row">' +
        '<div class="node-row-main"><span class="node-row-name">' + esc(n.name) + '</span><span class="node-row-addr">' + esc(n.address) + '</span></div>' +
        '<div class="node-row-side"><span class="badge badge-' + st.cls + '"><i class="dot"></i>' + esc(st.label) + '</span>' + cores + '</div>' +
      '</div>';
    }).join('') + '</div>';
  }
  return '<section class="card">' +
    '<div class="card-head"><div><div class="card-title">Ноды</div><div class="card-sub">Состояние серверов и ядер</div></div>' +
    '<a class="btn btn-ghost btn-sm" href="#/nodes" data-nav="nodes">Все ноды' + icon('chev') + '</a></div>' +
    rows + '</section>';
}

function dashStatusesHTML(c) {
  var rows = ['active', 'disabled', 'expired', 'exhausted'].map(function (key) {
    var st = CLIENT_STATUS[key];
    var count = Number(c[key]) || 0;
    var total = Number(c.total) || 0;
    var pct = total > 0 ? (count / total) * 100 : 0;
    var barCls = key === 'active' ? '' : (key === 'exhausted' ? ' danger' : '');
    return '<div class="breakdown-row">' +
      '<span class="badge badge-' + st.cls + '" style="justify-content:flex-start"><i class="dot"></i>' + esc(st.label) + '</span>' +
      '<div class="progress' + barCls + '" style="margin:0"><div class="progress-bar' + barCls + '" style="width:' + pct.toFixed(1) + '%"></div></div>' +
      '<span class="breakdown-count">' + fmtInt(count) + '</span>' +
    '</div>';
  }).join('');
  return '<section class="card">' +
    '<div class="card-head"><div><div class="card-title">Статусы клиентов</div><div class="card-sub">Распределение по состояниям</div></div></div>' +
    '<div class="breakdown">' + rows + '</div></section>';
}

/* ---------- 6.2 Clients ---------- */

function clientsQuery() {
  var f = state.clients;
  var qs = [];
  if (f.search) qs.push('search=' + encodeURIComponent(f.search));
  if (f.status) qs.push('status=' + encodeURIComponent(f.status));
  if (f.groupId) qs.push('group_id=' + encodeURIComponent(f.groupId));
  return qs.length ? '?' + qs.join('&') : '';
}

function renderClients(main, seq) {
  var q = state.query || {};
  state.clients.groupId = q.group_id ? (Number(q.group_id) || null) : null;
  state.clients.search = q.search !== undefined ? String(q.search) : '';
  state.clients.status = '';
  main.innerHTML = loaderHTML('Загружаем клиентов…');
  return Promise.all([api('/groups'), api('/clients' + clientsQuery())]).then(function (res) {
    if (isStale(seq)) return;
    state.clients.groups = (res[0] && res[0].groups) || [];
    state.clients.list = (res[1] && res[1].clients) || [];
    main.innerHTML = clientsPageHTML();
  });
}

function clientsChipsHTML() {
  var f = state.clients;
  if (!f.groupId) return '';
  var g = findById(f.groups, f.groupId);
  return '<span class="chip">Группа: ' + esc(g ? g.name : ('#' + f.groupId)) +
    '<button type="button" class="chip-x" data-action="clients-clear-group" aria-label="Сбросить фильтр по группе" title="Сбросить фильтр">' + icon('x') + '</button></span>';
}

function clientsPageHTML() {
  var f = state.clients;
  var statusOpts = [{ value: '', label: 'Все статусы' }];
  Object.keys(CLIENT_STATUS).forEach(function (k) { statusOpts.push({ value: k, label: CLIENT_STATUS[k].label }); });
  var groupOpts = [{ value: '', label: 'Все группы' }];
  f.groups.forEach(function (g) { groupOpts.push({ value: String(g.id), label: g.name }); });

  return '<div class="page-head">' +
      '<div><div class="page-title-lg">Клиенты</div><div class="page-desc">VPN-пользователи, их лимиты, сроки действия и ссылки для подключения.</div></div>' +
      '<button type="button" class="btn btn-primary" data-action="client-create">' + icon('plus') + 'Создать клиента</button>' +
    '</div>' +
    '<div class="toolbar card">' +
      '<div class="search-box">' + icon('search') + '<input id="clients-search" class="input" type="search" placeholder="Поиск по email, имени или заметке" value="' + esc(f.search) + '" autocomplete="off" aria-label="Поиск клиентов"></div>' +
      '<select id="clients-status" class="select" aria-label="Фильтр по статусу">' + optionsHTML(statusOpts, f.status) + '</select>' +
      '<select id="clients-group" class="select" aria-label="Фильтр по группе">' + optionsHTML(groupOpts, f.groupId ? String(f.groupId) : '') + '</select>' +
      '<button type="button" class="btn btn-ghost" data-action="clients-refresh" title="Обновить список">' + icon('refresh') + '<span class="btn-label">Обновить</span></button>' +
    '</div>' +
    '<div id="clients-chips" class="filter-chips">' + clientsChipsHTML() + '</div>' +
    '<div id="clients-table-wrap">' + clientsTableHTML() + '</div>';
}

function trafficCellHTML(c) {
  var used = Number(c.used_bytes) || 0;
  var limit = Number(c.traffic_limit_bytes) || 0;
  if (limit > 0) {
    var raw = (used / limit) * 100;
    var pct = Math.min(100, raw);
    var danger = raw >= 90;
    return '<div class="traffic-cell">' +
      '<div class="traffic-text"><span>' + fmtBytes(used) + ' <span class="muted">/ ' + fmtBytes(limit) + '</span></span>' +
      '<span class="traffic-pct' + (danger ? ' danger' : '') + '">' + (raw >= 999 ? '999%+' : Math.round(raw) + '%') + '</span></div>' +
      '<div class="progress"><div class="progress-bar' + (danger ? ' danger' : '') + '" style="width:' + pct.toFixed(1) + '%"></div></div>' +
    '</div>';
  }
  return '<div class="traffic-cell">' +
    '<div class="traffic-text"><span>' + fmtBytes(used) + ' <span class="muted">/ ∞</span></span><span class="traffic-pct">без лимита</span></div>' +
  '</div>';
}

function speedPillsHTML(down, up, title) {
  return '<span class="speed-pill"' + (title ? ' title="' + esc(title) + '"' : '') + '>' +
    '<span class="speed-down">↓ ' + esc(down > 0 ? fmtInt(down) : '∞') + '</span>' +
    '<span class="speed-up">↑ ' + esc(up > 0 ? fmtInt(up) : '∞') + '</span>' +
  '</span>';
}

function clientRowHTML(c) {
  var st = statusInfo(c.status);
  var admin = isAdmin();
  var expDate = c.expires_at ? fmtDateUTC(c.expires_at) : 'Бессрочно';
  var expCls = '';
  if (c.expires_at) {
    if (c.status === 'expired') expCls = 'text-amber';
    else {
      var left = new Date(c.expires_at).getTime() - Date.now();
      if (left < 3 * 86400000) expCls = 'text-amber';
    }
  }
  var sub = esc(c.name || '—');
  if (admin && c.reseller_name) sub += ' · реселлер: ' + esc(c.reseller_name);
  var id = esc(c.id);
  return '<tr>' +
    '<td><div class="cell-main">' + esc(c.email) + '</div><div class="cell-sub">' + sub + '</div></td>' +
    '<td><span class="badge badge-' + st.cls + '"><i class="dot"></i>' + esc(st.label) + '</span></td>' +
    '<td>' + (c.group_name ? esc(c.group_name) : '<span class="muted">Без группы</span>') + '</td>' +
    '<td>' + speedPillsHTML(Number(c.effective_speed_down_mbps) || 0, Number(c.effective_speed_up_mbps) || 0, 'Итоговая скорость: скачивание ' + fmtSpeed(c.effective_speed_down_mbps) + ', отдача ' + fmtSpeed(c.effective_speed_up_mbps)) + '</td>' +
    '<td>' + trafficCellHTML(c) + '</td>' +
    '<td class="nowrap' + (expCls ? ' ' + expCls : '') + '"' + (c.expires_at ? ' title="' + esc(fmtDateTime(c.expires_at)) + '"' : '') + '>' + esc(expDate) + '</td>' +
    '<td class="td-actions">' +
      '<button type="button" class="btn-icon" data-action="client-edit" data-id="' + id + '" title="Редактировать" aria-label="Редактировать">' + icon('edit') + '</button>' +
      '<button type="button" class="btn-icon" data-action="client-links" data-id="' + id + '" title="Подписка и ссылки" aria-label="Подписка и ссылки">' + icon('link') + '</button>' +
      '<button type="button" class="btn-icon" data-action="client-reset" data-id="' + id + '" title="Сбросить трафик" aria-label="Сбросить трафик">' + icon('reset') + '</button>' +
      '<button type="button" class="btn-icon" data-action="client-rotate" data-id="' + id + '" title="Перевыпустить токен подписки" aria-label="Перевыпустить токен подписки">' + icon('key') + '</button>' +
      '<button type="button" class="btn-icon danger" data-action="client-delete" data-id="' + id + '" title="Удалить" aria-label="Удалить">' + icon('trash') + '</button>' +
    '</td>' +
  '</tr>';
}

function clientsTableHTML() {
  var f = state.clients;
  var list = f.list;
  var filtered = !!(f.search || f.status || f.groupId);
  if (!list.length) {
    if (filtered) {
      var extra = '';
      if (f.groupId && findById(f.groups, f.groupId)) {
        extra = '<button type="button" class="btn btn-sm" data-action="group-clients-clear">Показать всех клиентов</button>';
      } else {
        extra = '<button type="button" class="btn btn-sm" data-action="clients-reset-filters">Сбросить фильтры</button>';
      }
      return '<div class="card">' + emptyState('search', 'Ничего не найдено', 'Попробуйте изменить запрос или сбросить фильтры.', extra) + '</div>';
    }
    return '<div class="card">' + emptyState('clients', 'Клиентов пока нет', 'Нажмите «Создать клиента», чтобы добавить первого пользователя.',
      '<button type="button" class="btn btn-primary" data-action="client-create">' + icon('plus') + 'Создать клиента</button>') + '</div>';
  }
  return '<div class="table-wrap"><table class="table clients-table">' +
    '<thead><tr><th>Клиент</th><th>Статус</th><th>Группа</th><th>Скорость ↓ / ↑</th><th>Трафик</th><th>Истекает</th><th class="th-actions">Действия</th></tr></thead>' +
    '<tbody>' + list.map(clientRowHTML).join('') + '</tbody>' +
  '</table></div>' +
  '<div class="table-foot">Показано клиентов: ' + fmtInt(list.length) + '</div>';
}

/* Reloads only the table body; used after filters change or a client is mutated. */
function loadClientsList(showLoader) {
  var f = state.clients;
  var reqId = ++f.reqId;
  var seq = state.seq;
  var wrap = document.getElementById('clients-table-wrap');
  if (wrap && showLoader) wrap.innerHTML = loaderHTML('Обновляем список…');
  return api('/clients' + clientsQuery()).then(function (res) {
    if (seq !== state.seq || reqId !== f.reqId) return;
    f.list = (res && res.clients) || [];
    var w = document.getElementById('clients-table-wrap');
    if (w) { w.classList.remove('is-loading'); w.innerHTML = clientsTableHTML(); }
  }).catch(function (err) {
    if (err.handled || seq !== state.seq || reqId !== f.reqId) return;
    var w = document.getElementById('clients-table-wrap');
    if (w) { w.classList.remove('is-loading'); w.innerHTML = clientsTableHTML(); }
    toastError(err);
  });
}

function applyClientsGroup(id) {
  var f = state.clients;
  id = id ? (Number(id) || null) : null;
  f.groupId = id;
  state.query = id ? { group_id: String(id) } : {};
  try { history.replaceState(null, '', buildHash('clients', state.query)); } catch (e) { /* ignore */ }
  var sel = document.getElementById('clients-group');
  if (sel) sel.value = id ? String(id) : '';
  var chips = document.getElementById('clients-chips');
  if (chips) chips.innerHTML = clientsChipsHTML();
  if (id) {
    f.search = '';
    f.status = '';
    var searchEl = document.getElementById('clients-search'); if (searchEl) searchEl.value = '';
    var statusEl = document.getElementById('clients-status'); if (statusEl) statusEl.value = '';
  }
  loadClientsList(true);
}

function refreshAfterClientChange() {
  if (state.page === 'clients') loadClientsList(false);
  else render();
}

/* ---------- client create / edit modal ---------- */

function openClientForm(client) {
  var editing = !!client;
  openModal({
    title: editing ? 'Редактирование клиента' : 'Новый клиент',
    sub: editing ? esc(client.email) : 'Создание VPN-клиента',
    size: 'wide',
    body: loaderHTML('Загрузка данных…')
  });
  var myToken = modalToken;
  var admin = isAdmin();
  var reqs = [api('/groups')];
  if (admin) { reqs.push(api('/accounts')); reqs.push(api('/settings')); }
  Promise.all(reqs).then(function (res) {
    if (myToken !== modalToken) return;
    var groups = (res[0] && res[0].groups) || [];
    var accounts = admin && res[1] ? (res[1].accounts || []) : [];
    var settings = admin && res[2] ? (res[2].settings || {}) : {};
    state.clients.groups = groups;
    showClientForm(client, groups, accounts, settings);
  }).catch(function (err) {
    if (myToken !== modalToken) return;
    if (!err.handled) { toastError(err); closeModal(true); }
  });
}

function showClientForm(client, groups, accounts, settings) {
  var editing = !!client;
  var admin = isAdmin();
  var st = settings || {};
  var cur = client || {};
  var resellers = (accounts || []).filter(function (a) { return a.role === 'reseller'; });

  var defGroup = null;
  if (!editing && admin && Number(st.default_group_id) > 0) defGroup = findById(groups, st.default_group_id);
  var groupOpts = [{ value: '', label: editing ? 'По умолчанию' : ('По умолчанию' + (defGroup ? ' — ' + defGroup.name : (admin ? ' — без группы' : ''))) }, { value: '0', label: 'Без группы' }];
  groups.forEach(function (g) { groupOpts.push({ value: String(g.id), label: g.name }); });
  var resellerOpts = [{ value: '0', label: 'Без реселлера (админ)' }];
  resellers.forEach(function (a) { resellerOpts.push({ value: String(a.id), label: a.username + (a.enabled ? '' : ' (отключён)') }); });

  var initGroup = editing ? (cur.group_id ? String(cur.group_id) : '0') : '';
  var initExpires = editing && cur.expires_at ? toDateInput(cur.expires_at) : '';
  var initTraffic = editing ? ((Number(cur.traffic_limit_bytes) || 0) > 0 ? String(bytesToGb(cur.traffic_limit_bytes)) : '0') : '';
  var initDown = editing ? String(Number(cur.speed_down_mbps) || 0) : '';
  var initUp = editing ? String(Number(cur.speed_up_mbps) || 0) : '';
  var initEnabled = editing ? !!cur.enabled : true;
  var initReseller = editing && cur.reseller_id ? String(cur.reseller_id) : '0';
  var noExpiry = editing && !initExpires;

  var body = '<form id="client-form" novalidate>' +
    '<div class="form-error" id="client-form-error" role="alert" hidden></div>' +
    '<div class="form-grid">' +
      '<div class="field"><label for="cf-email">Email</label>' +
        '<input class="input" id="cf-email" name="email" type="email" maxlength="96" autocomplete="off" spellcheck="false" placeholder="user@example.com" value="' + esc(editing ? (cur.email || '') : '') + '">' +
        '<div class="field-help">Используется как логин для подключения.</div></div>' +
      '<div class="field"><label for="cf-name">Имя</label>' +
        '<input class="input" id="cf-name" name="name" maxlength="100" autocomplete="off" placeholder="Отображаемое имя" value="' + esc(editing ? (cur.name || '') : '') + '"></div>' +
      '<div class="field"><label for="cf-group">Группа</label>' +
        '<select class="select" id="cf-group" name="group_id">' + optionsHTML(groupOpts, initGroup) + '</select>' +
        '<div class="field-help">Группа задаёт общие лимиты скорости.</div></div>' +
      (admin ?
        '<div class="field"><label for="cf-reseller">Реселлер</label>' +
          '<select class="select" id="cf-reseller" name="reseller_id">' + optionsHTML(resellerOpts, initReseller) + '</select>' +
          '<div class="field-help">Кто из сотрудников сможет управлять клиентом.</div></div>' : '') +
      '<div class="field"><label for="cf-expires">Действует до</label>' +
        '<div class="date-row"><input class="input" id="cf-expires" name="expires_at" type="date" value="' + esc(initExpires) + '"' + (noExpiry ? ' data-never="1"' : '') + '>' +
        '<button type="button" class="btn btn-sm' + (noExpiry ? ' is-active' : '') + '" data-clear-date title="Сделать клиента бессрочным">Бессрочно</button></div>' +
        '<div class="field-help">' + (editing ? 'Очистите поле, чтобы снять ограничение по сроку.' : 'Пусто — срок по умолчанию из настроек панели. Кнопка «Бессрочно» — без ограничения срока.') + '</div></div>' +
      '<div class="field field-switch"><div class="field-label">Доступ</div>' +
        '<label class="switch"><input type="checkbox" id="cf-enabled" name="enabled"' + (initEnabled ? ' checked' : '') + '><span class="track"></span><span>Клиент включён</span></label></div>' +
    '</div>' +
    '<div class="form-grid cols-3">' +
      '<div class="field"><label for="cf-traffic">Лимит трафика, ГБ</label>' +
        '<input class="input" id="cf-traffic" name="traffic_gb" type="number" min="0" step="any" inputmode="decimal" placeholder="' + (editing ? '0 — без лимита' : 'По умолчанию') + '" value="' + esc(initTraffic) + '">' +
        '<div class="field-help">0 — без лимита.</div></div>' +
      '<div class="field"><label for="cf-down">Скачивание, Мбит/с</label>' +
        '<input class="input" id="cf-down" name="speed_down" type="number" min="0" max="1000000" step="1" inputmode="numeric" placeholder="0 — как в группе" value="' + esc(initDown) + '"></div>' +
      '<div class="field"><label for="cf-up">Отдача, Мбит/с</label>' +
        '<input class="input" id="cf-up" name="speed_up" type="number" min="0" max="1000000" step="1" inputmode="numeric" placeholder="0 — как в группе" value="' + esc(initUp) + '"></div>' +
    '</div>' +
    '<div class="form-grid"><div class="field span-2"><label for="cf-note">Заметка</label>' +
      '<textarea class="textarea" id="cf-note" name="note" maxlength="500" placeholder="Необязательно: тариф, контакт, комментарий">' + esc(editing ? (cur.note || '') : '') + '</textarea></div></div>' +
    '<div class="hint hint-sm">' + icon('info') + '<div>Скорость 0 — «как в группе»; итоговая скорость также ограничивается потолком реселлера. ' +
      (editing ? '' : 'Пустые поля при создании заполняются значениями по умолчанию из настроек панели.') + '</div></div>' +
  '</form>';

  var foot = '<button type="button" class="btn btn-ghost" data-modal-close>Отмена</button>' +
    '<button type="submit" form="client-form" class="btn btn-primary" id="client-form-submit">' + (editing ? 'Сохранить' : 'Создать клиента') + '</button>';

  openModal({
    title: editing ? 'Редактирование клиента' : 'Новый клиент',
    sub: editing ? esc(cur.email) : 'Создание VPN-клиента',
    size: 'wide', body: body, foot: foot,
    onMount: function (m) {
      var form = m.querySelector('#client-form');
      var errEl = m.querySelector('#client-form-error');
      var dateInput = m.querySelector('#cf-expires');
      var neverBtn = m.querySelector('[data-clear-date]');
      function syncNever() { neverBtn.classList.toggle('is-active', dateInput.getAttribute('data-never') === '1'); }
      neverBtn.addEventListener('click', function () {
        dateInput.value = '';
        dateInput.setAttribute('data-never', '1');
        syncNever();
      });
      dateInput.addEventListener('input', function () { dateInput.removeAttribute('data-never'); syncNever(); });
      dateInput.addEventListener('change', function () { if (dateInput.value) dateInput.removeAttribute('data-never'); syncNever(); });

      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        showFormError(errEl, '');
        var email = form.elements.email.value.trim();
        var name = form.elements.name.value.trim();
        var note = form.elements.note.value.trim();
        var groupVal = form.elements.group_id.value;
        var enabled = form.elements.enabled.checked;
        var dateVal = dateInput.value;
        var neverFlag = dateInput.getAttribute('data-never') === '1';
        var trafficRaw = form.elements.traffic_gb.value.trim();
        var downRaw = form.elements.speed_down.value.trim();
        var upRaw = form.elements.speed_up.value.trim();
        var resellerVal = admin && form.elements.reseller_id ? form.elements.reseller_id.value : '0';

        if (!email) { showFormError(errEl, 'Укажите email клиента.'); form.elements.email.focus(); return; }
        if (!/^[^\s@]+@[^\s@]+$/.test(email)) { showFormError(errEl, 'Email должен быть в формате user@example.com.'); form.elements.email.focus(); return; }
        var traffic = null;
        if (trafficRaw !== '') {
          traffic = Number(trafficRaw);
          if (!isFinite(traffic) || traffic < 0) {
            showFormError(errEl, 'Лимит трафика должен быть числом не меньше 0 (0 — без лимита).');
            form.elements.traffic_gb.focus();
            return;
          }
        }
        var speedFields = [['speed_down', downRaw, 'Скорость скачивания'], ['speed_up', upRaw, 'Скорость отдачи']];
        for (var i = 0; i < speedFields.length; i++) {
          var raw = speedFields[i][1];
          if (raw === '') continue;
          var sp = Number(raw);
          if (!isFinite(sp) || sp < 0 || sp > 1000000 || Math.floor(sp) !== sp) {
            showFormError(errEl, speedFields[i][2] + ' должна быть целым числом от 0 до 1 000 000 (0 — как в группе).');
            form.elements[speedFields[i][0]].focus();
            return;
          }
        }

        var payload = { email: email, name: name, enabled: enabled, note: note };
        if (editing) {
          payload.group_id = Number(groupVal) || 0;
          payload.expires_at = dateVal || '';
          payload.traffic_limit_bytes = traffic === null ? 0 : gbToBytes(traffic);
          payload.speed_down_mbps = downRaw === '' ? 0 : Number(downRaw);
          payload.speed_up_mbps = upRaw === '' ? 0 : Number(upRaw);
          if (admin) payload.reseller_id = Number(resellerVal) || 0;
        } else {
          if (groupVal !== '') payload.group_id = Number(groupVal) || 0;
          if (dateVal) payload.expires_at = dateVal;
          else if (neverFlag) payload.expires_at = '';
          if (traffic !== null) payload.traffic_limit_bytes = gbToBytes(traffic);
          if (downRaw !== '') payload.speed_down_mbps = Number(downRaw);
          if (upRaw !== '') payload.speed_up_mbps = Number(upRaw);
          if (admin) payload.reseller_id = Number(resellerVal) || 0;
        }

        var btn = m.querySelector('#client-form-submit');
        setBusy(btn, true, editing ? 'Сохранение…' : 'Создание…');
        var req = editing
          ? api('/clients/' + encodeURIComponent(cur.id), { method: 'PATCH', body: payload })
          : api('/clients', { method: 'POST', body: payload });
        req.then(function () {
          closeModal(true);
          toast(editing ? 'Изменения сохранены' : 'Клиент создан', 'success');
          refreshAfterClientChange();
        }).catch(function (err) {
          setBusy(btn, false);
          if (err.handled) return;
          showFormError(errEl, err.message || 'Не удалось сохранить клиента.');
          toastError(err);
        });
      });
    }
  });
}

/* ---------- client actions ---------- */

function findClient(id) { return findById(state.clients.list, id); }

function actionClientReset(el) {
  var c = findClient(el.getAttribute('data-id'));
  if (!c) return;
  confirmDialog({
    title: 'Сбросить трафик?',
    message: 'Счётчик израсходованного трафика клиента «' + c.email + '» будет сброшен до нуля. Если лимит был исчерпан, клиент снова сможет подключаться.',
    confirmText: 'Сбросить трафик', danger: false
  }).then(function (ok) {
    if (!ok) return;
    return api('/clients/' + encodeURIComponent(c.id) + '/reset-traffic', { method: 'POST', body: {} }).then(function () {
      toast('Трафик клиента сброшен', 'success');
      refreshAfterClientChange();
    }).catch(function (err) { toastError(err); });
  });
}

function actionClientRotate(el) {
  var c = findClient(el.getAttribute('data-id'));
  if (!c) return;
  confirmDialog({
    title: 'Перевыпустить токен подписки?',
    message: 'Старая ссылка подписки клиента «' + c.email + '» перестанет работать. Клиенту нужно будет заново добавить подписку по новой ссылке.',
    confirmText: 'Перевыпустить'
  }).then(function (ok) {
    if (!ok) return;
    return api('/clients/' + encodeURIComponent(c.id) + '/rotate-token', { method: 'POST', body: {} }).then(function () {
      toast('Токен подписки перевыпущен', 'success');
      refreshAfterClientChange();
    }).catch(function (err) { toastError(err); });
  });
}

function actionClientDelete(el) {
  var c = findClient(el.getAttribute('data-id'));
  if (!c) return;
  confirmDialog({
    title: 'Удалить клиента?',
    message: 'Клиент «' + c.email + '» будет удалён без возможности восстановления. Его подписка и подключения перестанут работать.',
    confirmText: 'Удалить'
  }).then(function (ok) {
    if (!ok) return;
    return api('/clients/' + encodeURIComponent(c.id), { method: 'DELETE' }).then(function () {
      toast('Клиент удалён', 'success');
      refreshAfterClientChange();
    }).catch(function (err) { toastError(err); });
  });
}

/* ---------- subscription / links modal ---------- */

function absUrl(u) {
  u = String(u || '');
  if (!u) return '';
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(u)) return u;
  return location.origin + (u.charAt(0) === '/' ? '' : '/') + u;
}

function openLinksModal(client) {
  openModal({ title: 'Подписка клиента', sub: esc(client.email), size: 'wide', body: loaderHTML('Готовим ссылки…') });
  var myToken = modalToken;
  api('/clients/' + encodeURIComponent(client.id) + '/links').then(function (data) {
    if (myToken !== modalToken) return;
    showLinksModal(client, data || {});
  }).catch(function (err) {
    if (myToken !== modalToken) return;
    if (!err.handled) { toastError(err); closeModal(true); }
  });
}

function showLinksModal(client, data) {
  var subUrl = absUrl(data.subscription_url || client.subscription_path || '');
  var singBoxUrl = absUrl(data.sing_box_url || (subUrl ? subUrl + '/sing-box' : ''));
  var v2rayUrl = absUrl(data.v2ray_url || (subUrl ? subUrl + '/v2ray' : ''));
  var links = Array.isArray(data.links) ? data.links : [];
  var st = statusInfo(data.status || client.status);
  var cfg = data.sing_box_config;
  var cfgObj = cfg && typeof cfg === 'object' ? cfg : {};
  var tokenHint = data.token_hint || (data.token ? ('••••' + String(data.token).slice(-4)) : '');

  var linkRows = links.map(function (link) {
    var s = String(link || '');
    var scheme = s.split('://')[0].toLowerCase();
    var meta = PROTOCOLS[scheme] || { label: scheme ? scheme.toUpperCase() : 'URI', color: 'grey' };
    return '<div class="link-row">' +
      '<span class="badge badge-' + meta.color + '">' + esc(meta.label) + '</span>' +
      '<code class="link-code" title="' + esc(s) + '">' + esc(s) + '</code>' +
      '<button type="button" class="btn btn-sm" data-copy="' + esc(s) + '" data-copy-msg="Ссылка скопирована">' + icon('copy') + 'Копировать</button>' +
    '</div>';
  }).join('');

  var body =
    '<div class="sub-url-box">' +
      '<div class="sub-url-label">Ссылка подписки</div>' +
      '<code class="code-block" id="sub-url">' + esc(subUrl || '—') + '</code>' +
      '<div class="btn-row">' +
        '<button type="button" class="btn btn-primary" data-copy="' + esc(subUrl) + '" data-copy-msg="Ссылка подписки скопирована"' + (subUrl ? '' : ' disabled') + '>' + icon('copy') + 'Копировать ссылку</button>' +
        (singBoxUrl ? '<a class="btn" href="' + esc(singBoxUrl) + '" target="_blank" rel="noopener noreferrer">' + icon('external') + 'Открыть sing-box JSON</a>' : '') +
        '<button type="button" class="btn" data-links-download>' + icon('download') + 'Скачать sing-box</button>' +
      '</div>' +
      '<div class="sub-meta">' +
        '<span>Статус: <span class="badge badge-' + st.cls + '"><i class="dot"></i>' + esc(st.label) + '</span></span>' +
        '<span>Подключений: <b>' + fmtInt(data.entries !== undefined ? data.entries : links.length) + '</b></span>' +
        (tokenHint ? '<span>Токен: <b class="mono">' + esc(tokenHint) + '</b></span>' : '') +
      '</div>' +
    '</div>' +
    '<h3 class="modal-section-title">Прямые ссылки <span class="count">' + fmtInt(links.length) + '</span></h3>' +
    (links.length
      ? '<div class="link-list">' + linkRows + '</div>'
      : '<div class="hint hint-sm" style="margin-bottom:0">' + icon('info') + '<div>Пока нет доступных подключений. Добавьте и включите инбаунды на нодах, чтобы ссылки появились.</div></div>') +
    '<p class="note">' + icon('info') + '<div>WireGuard доступен только в профиле sing-box — в списке прямых ссылок его нет. Кнопка «Скачать sing-box» сохранит готовый JSON-конфиг для клиента.' +
      (v2rayUrl ? ' Ссылка для v2ray-совместимых клиентов: <code>' + esc(v2rayUrl) + '</code>' : '') + '</div></p>';

  var foot = '<button type="button" class="btn btn-ghost" data-modal-close>Закрыть</button>';

  openModal({
    title: 'Подписка клиента', sub: esc(client.email), size: 'wide', body: body, foot: foot,
    onMount: function (m) {
      var dl = m.querySelector('[data-links-download]');
      if (dl) dl.addEventListener('click', function () {
        var safe = String(client.email || ('client-' + client.id)).replace(/[^a-zA-Z0-9._@-]+/g, '_');
        downloadJSON('flame-' + safe + '-sing-box.json', cfgObj);
        toast('Профиль sing-box скачан', 'success');
      });
    }
  });
}

/* ---------- 6.3 Groups ---------- */

function renderGroups(main, seq) {
  main.innerHTML = loaderHTML('Загружаем группы…');
  return api('/groups').then(function (res) {
    if (isStale(seq)) return;
    state.groups = (res && res.groups) || [];
    main.innerHTML = groupsPageHTML();
  });
}

function groupsPageHTML() {
  var admin = isAdmin();
  var list = state.groups;
  var content;
  if (list.length) {
    content = '<div class="cards-grid">' + list.map(groupCardHTML).join('') + '</div>';
  } else {
    content = '<div class="card">' + emptyState('groups', 'Групп пока нет',
      admin ? 'Создайте первую группу, чтобы управлять лимитами скорости клиентов централизованно.' : 'Администратор ещё не создал ни одной группы.',
      admin ? '<button type="button" class="btn btn-primary" data-action="group-create">' + icon('plus') + 'Создать группу</button>' : '') + '</div>';
  }
  return '<div class="page-head">' +
      '<div><div class="page-title-lg">Группы</div><div class="page-desc">Группы объединяют клиентов с общими лимитами скорости.</div></div>' +
      (admin ? '<button type="button" class="btn btn-primary" data-action="group-create">' + icon('plus') + 'Создать группу</button>' : '') +
    '</div>' +
    '<div class="hint">' + icon('info') + '<div>Лимиты скорости группы действуют на всех её участников, если у клиента не задана собственная скорость. Ограничение применяется к новым протоколам на базе sing-box (VLESS, Trojan, Hysteria2, SOCKS); WireGuard и SSTP не шейпятся.</div></div>' +
    content;
}

function groupCardHTML(g) {
  var admin = isAdmin();
  var members = Number(g.members) || 0;
  var memberLabel = fmtInt(members) + ' ' + plural(members, 'участник', 'участника', 'участников');
  var down = Number(g.speed_down_mbps) || 0;
  var up = Number(g.speed_up_mbps) || 0;
  var id = esc(g.id);
  return '<article class="card group-card">' +
    '<div class="group-card-head"><h3 class="group-name">' + esc(g.name) + '</h3><span class="badge badge-grey">' + esc(memberLabel) + '</span></div>' +
    '<p class="group-desc">' + (g.description ? esc(g.description) : '<span class="muted">Без описания</span>') + '</p>' +
    '<div class="speed-pills">' +
      '<span class="speed-pill big"><span class="speed-down">↓</span> ' + (down > 0 ? esc(fmtInt(down)) + ' Мбит/с' : 'Без ограничений') + '</span>' +
      '<span class="speed-pill big"><span class="speed-up">↑</span> ' + (up > 0 ? esc(fmtInt(up)) + ' Мбит/с' : 'Без ограничений') + '</span>' +
    '</div>' +
    '<div class="group-card-foot">' +
      '<button type="button" class="btn btn-sm" data-action="group-clients" data-id="' + id + '">' + icon('clients') + 'Клиенты группы</button>' +
      (admin ?
        '<span class="spacer"></span>' +
        '<button type="button" class="btn-icon" data-action="group-edit" data-id="' + id + '" title="Редактировать" aria-label="Редактировать группу">' + icon('edit') + '</button>' +
        '<button type="button" class="btn-icon danger" data-action="group-delete" data-id="' + id + '" title="Удалить" aria-label="Удалить группу">' + icon('trash') + '</button>' : '') +
    '</div>' +
  '</article>';
}

function openGroupForm(group) {
  var editing = !!group;
  var g = group || { name: '', description: '', speed_down_mbps: 0, speed_up_mbps: 0 };
  var body = '<form id="group-form" novalidate>' +
    '<div class="form-error" id="group-form-error" role="alert" hidden></div>' +
    '<div class="form-grid">' +
      '<div class="field span-2"><label for="gf-name">Название</label>' +
        '<input class="input" id="gf-name" name="name" maxlength="64" autocomplete="off" placeholder="Например, «Стандарт»" value="' + esc(g.name || '') + '"></div>' +
      '<div class="field span-2"><label for="gf-desc">Описание</label>' +
        '<textarea class="textarea" id="gf-desc" name="description" maxlength="500" placeholder="Необязательно">' + esc(g.description || '') + '</textarea></div>' +
      '<div class="field"><label for="gf-down">Скачивание, Мбит/с</label>' +
        '<input class="input" id="gf-down" name="speed_down_mbps" type="number" min="0" max="1000000" step="1" inputmode="numeric" value="' + esc(Number(g.speed_down_mbps) || 0) + '">' +
        '<div class="field-help">0 — без ограничений.</div></div>' +
      '<div class="field"><label for="gf-up">Отдача, Мбит/с</label>' +
        '<input class="input" id="gf-up" name="speed_up_mbps" type="number" min="0" max="1000000" step="1" inputmode="numeric" value="' + esc(Number(g.speed_up_mbps) || 0) + '">' +
        '<div class="field-help">0 — без ограничений.</div></div>' +
    '</div>' +
    '<div class="hint hint-sm">' + icon('info') + '<div>Собственная скорость клиента имеет приоритет над лимитом группы. Для клиентов реселлера итоговая скорость дополнительно ограничивается потолком реселлера.</div></div>' +
  '</form>';
  var foot = '<button type="button" class="btn btn-ghost" data-modal-close>Отмена</button>' +
    '<button type="submit" form="group-form" class="btn btn-primary" id="group-form-submit">' + (editing ? 'Сохранить' : 'Создать группу') + '</button>';

  openModal({
    title: editing ? 'Редактирование группы' : 'Новая группа',
    sub: editing ? esc(g.name) : 'Общие лимиты скорости для клиентов',
    body: body, foot: foot, focus: false,
    onMount: function (m) {
      try { m.querySelector('#gf-name').focus(); } catch (e) { /* ignore */ }
      var form = m.querySelector('#group-form');
      var errEl = m.querySelector('#group-form-error');
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        showFormError(errEl, '');
        var name = form.elements.name.value.trim();
        var description = form.elements.description.value.trim();
        var downRaw = form.elements.speed_down_mbps.value.trim();
        var upRaw = form.elements.speed_up_mbps.value.trim();
        if (!name) { showFormError(errEl, 'Укажите название группы.'); form.elements.name.focus(); return; }
        if (name.length > 64) { showFormError(errEl, 'Название группы не должно превышать 64 символа.'); form.elements.name.focus(); return; }
        var down = downRaw === '' ? 0 : Number(downRaw);
        var up = upRaw === '' ? 0 : Number(upRaw);
        if (!isFinite(down) || down < 0 || down > 1000000 || Math.floor(down) !== down) { showFormError(errEl, 'Скорость скачивания должна быть целым числом от 0 до 1 000 000 Мбит/с.'); form.elements.speed_down_mbps.focus(); return; }
        if (!isFinite(up) || up < 0 || up > 1000000 || Math.floor(up) !== up) { showFormError(errEl, 'Скорость отдачи должна быть целым числом от 0 до 1 000 000 Мбит/с.'); form.elements.speed_up_mbps.focus(); return; }
        var payload = { name: name, description: description, speed_down_mbps: down, speed_up_mbps: up };
        var btn = m.querySelector('#group-form-submit');
        setBusy(btn, true, editing ? 'Сохранение…' : 'Создание…');
        var req = editing ? api('/groups/' + encodeURIComponent(g.id), { method: 'PATCH', body: payload }) : api('/groups', { method: 'POST', body: payload });
        req.then(function () {
          closeModal(true);
          toast(editing ? 'Группа сохранена' : 'Группа создана', 'success');
          if (state.page === 'groups') render(); else refreshAfterClientChange();
        }).catch(function (err) {
          setBusy(btn, false);
          if (err.handled) return;
          showFormError(errEl, err.message || 'Не удалось сохранить группу.');
          toastError(err);
        });
      });
    }
  });
}

function actionGroupDelete(el) {
  var g = findById(state.groups, el.getAttribute('data-id'));
  if (!g) return;
  confirmDialog({
    title: 'Удалить группу?',
    message: 'Группа «' + g.name + '» будет удалена. Участники (' + (Number(g.members) || 0) + ') останутся в панели, но без группы, а лимиты скорости группы перестанут на них действовать.',
    confirmText: 'Удалить группу'
  }).then(function (ok) {
    if (!ok) return;
    return api('/groups/' + encodeURIComponent(g.id), { method: 'DELETE' }).then(function () {
      toast('Группа удалена', 'success');
      render();
    }).catch(function (err) { toastError(err); });
  });
}

/* ---------- 6.4 Nodes ---------- */

function renderNodes(main, seq) {
  main.innerHTML = loaderHTML('Загружаем ноды…');
  return api('/nodes').then(function (res) {
    if (isStale(seq)) return;
    state.nodes = (res && res.nodes) || [];
    main.innerHTML = nodesPageHTML();
  });
}

function nodesPageHTML() {
  var list = state.nodes;
  var content;
  if (list.length) {
    content = '<div class="cards-grid">' + list.map(nodeCardHTML).join('') + '</div>';
  } else {
    content = '<div class="card">' + emptyState('nodes', 'Нод пока нет', 'Добавьте первую ноду: панель сгенерирует токен и команду установки для её сервера.',
      '<button type="button" class="btn btn-primary" data-action="node-create">' + icon('plus') + 'Добавить ноду</button>') + '</div>';
  }
  return '<div class="page-head">' +
      '<div><div class="page-title-lg">Ноды</div><div class="page-desc">Серверы, на которых работают ядра и инбаунды.</div></div>' +
      '<div class="btn-row"><button type="button" class="btn btn-ghost" data-action="nodes-refresh">' + icon('refresh') + 'Обновить</button>' +
      '<button type="button" class="btn btn-primary" data-action="node-create">' + icon('plus') + 'Добавить ноду</button></div>' +
    '</div>' +
    '<div class="hint">' + icon('info') + '<div>Для домена ноды нужна DNS-запись A/AAAA, указывающая на IP-адрес сервера ноды. Этот же домен используется для TLS-сертификатов: порты 80 и 443 на панели должны быть свободны для ACME, а нода получает свой сертификат от панели.</div></div>' +
    content;
}

function nodeCardHTML(n) {
  var st = nodeStatusInfo(n);
  var id = esc(n.id);
  var cores = (Array.isArray(n.cores) && n.cores.length) ? n.cores.map(coreChip).join('') : '<span class="muted">нет данных</span>';
  return '<article class="card node-card">' +
    '<div class="node-card-head">' +
      '<div class="node-card-title"><h3>' + esc(n.name) + '</h3><div class="mono">' + esc(n.address) + '</div></div>' +
      '<span class="badge badge-' + st.cls + '"><i class="dot"></i>' + esc(st.label) + '</span>' +
    '</div>' +
    (n.enabled === false ? '<div class="node-disabled-note">Нода отключена: агент не получает конфигурацию, подключения через неё не работают.</div>' : '') +
    '<dl class="meta-grid">' +
      '<div><dt>Версия</dt><dd>' + (n.version ? esc(n.version) : '—') + '</dd></div>' +
      '<div><dt>Последняя связь</dt><dd title="' + esc(n.last_seen_at ? fmtDateTime(n.last_seen_at) : 'Нода ещё не подключалась') + '">' + (n.last_seen_at ? esc(relTime(n.last_seen_at)) : 'Никогда') + '</dd></div>' +
      '<div><dt>Ревизия конфигурации</dt><dd class="mono">' + (n.applied_revision ? esc(n.applied_revision) : '—') + '</dd></div>' +
      '<div><dt>Инбаунды / клиенты</dt><dd>' + fmtInt(n.inbounds) + ' / ' + fmtInt(n.clients) + '</dd></div>' +
    '</dl>' +
    '<div class="cores-row"><span class="cores-label">Ядра:</span>' + cores + '</div>' +
    '<div class="node-card-foot">' +
      '<button type="button" class="btn btn-sm" data-action="node-inbounds" data-id="' + id + '">' + icon('inbounds') + 'Инбаунды</button>' +
      '<span class="spacer"></span>' +
      '<button type="button" class="btn btn-sm" data-action="node-rotate" data-id="' + id + '" title="Перевыпустить токен и команду установки">' + icon('key') + 'Сменить токен</button>' +
      '<button type="button" class="btn-icon" data-action="node-edit" data-id="' + id + '" title="Редактировать" aria-label="Редактировать ноду">' + icon('edit') + '</button>' +
      '<button type="button" class="btn-icon danger" data-action="node-delete" data-id="' + id + '" title="Удалить" aria-label="Удалить ноду">' + icon('trash') + '</button>' +
    '</div>' +
  '</article>';
}

/* Hostname check for node addresses and domains: DNS-style labels, at least one letter (rejects IPv4 literals). */
function isHostname(value) {
  if (typeof value !== 'string' || !value || value.length > 253) return false;
  if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/.test(value)) return false;
  return /[a-z]/.test(value);
}

function openNodeForm(node) {
  var editing = !!node;
  var n = node || { name: '', address: '', enabled: true };
  var body = '<form id="node-form" novalidate>' +
    '<div class="form-error" id="node-form-error" role="alert" hidden></div>' +
    '<div class="form-grid">' +
      '<div class="field"><label for="nf-name">Название</label>' +
        '<input class="input" id="nf-name" name="name" maxlength="64" autocomplete="off" placeholder="Например, «Германия-1»" value="' + esc(n.name || '') + '"></div>' +
      '<div class="field"><label for="nf-address">Домен ноды</label>' +
        '<input class="input mono" id="nf-address" name="address" maxlength="253" autocomplete="off" spellcheck="false" placeholder="node.example.com" value="' + esc(n.address || '') + '">' +
        '<div class="field-help">DNS-запись A/AAAA этого домена должна указывать на сервер ноды.</div></div>' +
      (editing ?
        '<div class="field field-switch span-2"><div class="field-label">Доступ</div>' +
          '<label class="switch"><input type="checkbox" id="nf-enabled" name="enabled"' + (n.enabled !== false ? ' checked' : '') + '><span class="track"></span><span>Нода включена</span></label>' +
          '<div class="field-help">Отключённая нода не получает конфигурацию и не обслуживает клиентов.</div></div>'
        :
        '<div class="field field-switch span-2"><div class="field-label">Инбаунды</div>' +
          '<label class="switch"><input type="checkbox" id="nf-auto" name="auto_inbounds" checked><span class="track"></span><span>Создать стандартные инбаунды</span></label>' +
          '<div class="field-help">VLESS Reality, Trojan, Hysteria2, SOCKS и WireGuard (а также SSTP, если он включён в настройках). Их можно изменить или удалить позже.</div></div>') +
    '</div>' +
    '<div class="hint hint-sm">' + icon('info') + '<div>Домен ноды используется и для TLS-сертификатов: панель выдаёт их ноде автоматически (ACME). Порты 80 и 443 на панели должны быть свободны для ACME.</div></div>' +
  '</form>';
  var foot = '<button type="button" class="btn btn-ghost" data-modal-close>Отмена</button>' +
    '<button type="submit" form="node-form" class="btn btn-primary" id="node-form-submit">' + (editing ? 'Сохранить' : 'Добавить ноду') + '</button>';

  openModal({
    title: editing ? 'Редактирование ноды' : 'Новая нода',
    sub: editing ? esc(n.name) : 'Подключение нового сервера к панели',
    body: body, foot: foot, focus: false,
    onMount: function (m) {
      try { m.querySelector('#nf-name').focus(); } catch (e) { /* ignore */ }
      var form = m.querySelector('#node-form');
      var errEl = m.querySelector('#node-form-error');
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        showFormError(errEl, '');
        var name = form.elements.name.value.trim();
        var address = form.elements.address.value.trim().toLowerCase();
        if (!name) { showFormError(errEl, 'Укажите название ноды.'); form.elements.name.focus(); return; }
        if (name.length > 64) { showFormError(errEl, 'Название ноды не должно превышать 64 символа.'); form.elements.name.focus(); return; }
        if (!isHostname(address)) {
          showFormError(errEl, 'Укажите доменное имя ноды, например node.example.com (IP-адрес не подходит).');
          form.elements.address.focus();
          return;
        }
        var payload = editing
          ? { name: name, address: address, enabled: form.elements.enabled.checked }
          : { name: name, address: address, auto_inbounds: form.elements.auto_inbounds.checked };
        var btn = m.querySelector('#node-form-submit');
        setBusy(btn, true, editing ? 'Сохранение…' : 'Создание…');
        var req = editing ? api('/nodes/' + encodeURIComponent(n.id), { method: 'PATCH', body: payload }) : api('/nodes', { method: 'POST', body: payload });
        req.then(function (res) {
          closeModal(true);
          if (editing) {
            toast('Нода сохранена', 'success');
          } else {
            toast('Нода создана', 'success');
            showOneTimeNodeModal(res || {});
          }
          render();
        }).catch(function (err) {
          setBusy(btn, false);
          if (err.handled) return;
          showFormError(errEl, err.message || 'Не удалось сохранить ноду.');
          toastError(err);
        });
      });
    }
  });
}

/* Shown once after node creation or token rotation: install command + token. */
function showOneTimeNodeModal(res) {
  var node = res.node || {};
  var cmd = res.install_command || '';
  var token = res.token || '';
  var created = '';
  if (Array.isArray(res.inbounds) && res.inbounds.length) {
    created = '<div class="hint hint-sm" style="margin-bottom:14px">' + icon('check') + '<div>Созданы стандартные инбаунды: ' +
      res.inbounds.map(function (i) { return '<code>' + esc(i.tag) + '</code> (' + esc(i.listen_port) + '/' + esc(i.network) + ')'; }).join(', ') + '.</div></div>';
  }
  var body =
    '<div class="warn-banner">' + icon('alert') + '<div><b>Токен и команда установки показываются только один раз.</b> Скопируйте их сейчас. Если потеряете — перевыпустите токен ноды, и старая команда перестанет работать.</div></div>' +
    created +
    '<div class="ot-section">' +
      '<div class="ot-label">Команда установки</div>' +
      '<div class="ot-code"><code>' + esc(cmd) + '</code></div>' +
      '<button type="button" class="btn btn-primary" data-copy="' + esc(cmd) + '" data-copy-msg="Команда установки скопирована">' + icon('copy') + 'Копировать команду</button>' +
    '</div>' +
    '<div class="ot-section">' +
      '<div class="ot-label">Токен ноды</div>' +
      '<div class="ot-code"><code>' + esc(token) + '</code></div>' +
      '<button type="button" class="btn" data-copy="' + esc(token) + '" data-copy-msg="Токен ноды скопирован">' + icon('copy') + 'Копировать токен</button>' +
    '</div>' +
    '<div class="hint hint-sm">' + icon('info') + '<div>Выполните команду на сервере ноды от пользователя с правами sudo. Агент сам получит конфигурацию и сертификат с панели.</div></div>';

  openModal({
    title: 'Нода «' + (node.name || '') + '» готова',
    sub: esc(node.address || ''),
    size: 'wide',
    dismissible: false,
    body: body,
    foot: '<button type="button" class="btn btn-primary" data-modal-close autofocus>Готово, данные сохранены</button>',
    focus: false,
    onMount: function (m) {
      var b = m.querySelector('.modal-foot [data-modal-close]');
      if (b) { try { b.focus(); } catch (e) { /* ignore */ } }
    }
  });
}

function actionNodeRotate(el) {
  var n = findById(state.nodes, el.getAttribute('data-id'));
  if (!n) return;
  confirmDialog({
    title: 'Сменить токен ноды?',
    message: 'Старый токен и команда установки для ноды «' + n.name + '» перестанут работать. Агент на сервере потеряет доступ к панели, пока вы не перенастроите его с новым токеном. Новая команда установки будет показана один раз.',
    confirmText: 'Сменить токен'
  }).then(function (ok) {
    if (!ok) return;
    return api('/nodes/' + encodeURIComponent(n.id) + '/rotate-token', { method: 'POST', body: {} }).then(function (res) {
      toast('Токен ноды перевыпущен', 'success');
      showOneTimeNodeModal(res || {});
      render();
    }).catch(function (err) { toastError(err); });
  });
}

function actionNodeDelete(el) {
  var n = findById(state.nodes, el.getAttribute('data-id'));
  if (!n) return;
  var inb = Number(n.inbounds) || 0;
  confirmDialog({
    title: 'Удалить ноду?',
    message: 'Нода «' + n.name + '» будет удалена' + (inb > 0 ? ' вместе со всеми её инбаундами (' + inb + ')' : '') + '. Клиенты останутся в панели, но подключения через эту ноду исчезнут.',
    confirmText: 'Удалить ноду'
  }).then(function (ok) {
    if (!ok) return;
    return api('/nodes/' + encodeURIComponent(n.id), { method: 'DELETE' }).then(function () {
      toast('Нода удалена', 'success');
      render();
    }).catch(function (err) { toastError(err); });
  });
}

/* ---------- 6.5 Inbounds ---------- */

function renderInbounds(main, seq) {
  var nodeId = state.query.node_id ? (Number(state.query.node_id) || 0) : 0;
  state.inbounds.nodeId = nodeId;
  main.innerHTML = loaderHTML('Загружаем инбаунды…');
  return Promise.all([api('/nodes'), api('/inbounds' + (nodeId ? '?node_id=' + encodeURIComponent(nodeId) : ''))]).then(function (res) {
    if (isStale(seq)) return;
    state.nodes = (res[0] && res[0].nodes) || [];
    state.inbounds.list = (res[1] && res[1].inbounds) || [];
    state.inbounds.nodeId = nodeId;
    main.innerHTML = inboundsPageHTML();
  });
}

function inboundsPageHTML() {
  var list = state.inbounds.list;
  var nodes = state.nodes;
  var nodeId = state.inbounds.nodeId;
  var nodeOpts = [{ value: '0', label: 'Все ноды' }];
  nodes.forEach(function (n) { nodeOpts.push({ value: String(n.id), label: n.name + ' — ' + n.address }); });

  var content;
  if (!nodes.length) {
    content = '<div class="card">' + emptyState('nodes', 'Сначала добавьте ноду', 'Инбаунды создаются на нодах. Добавьте сервер, и панель создаст для него стандартный набор подключений.',
      '<button type="button" class="btn btn-primary" data-action="go-nodes">' + icon('plus') + 'Перейти к нодам</button>') + '</div>';
  } else if (!list.length) {
    content = '<div class="card">' + emptyState('inbounds', nodeId ? 'У этой ноды пока нет инбаундов' : 'Инбаундов пока нет',
      nodeId ? 'Создайте инбаунд или выберите другую ноду в фильтре.' : 'Создайте первый инбаунд: выберите ноду и протокол, остальное панель настроит по умолчанию.',
      '<button type="button" class="btn btn-primary" data-action="inbound-create">' + icon('plus') + 'Создать инбаунд</button>') + '</div>';
  } else {
    content = '<div class="table-wrap"><table class="table inbounds-table">' +
      '<thead><tr><th>Тег</th><th>Протокол</th><th>Порт / сеть</th><th>Безопасность</th><th>SNI</th><th>Нода</th><th>Вкл.</th><th class="th-actions">Действия</th></tr></thead>' +
      '<tbody>' + list.map(inboundRowHTML).join('') + '</tbody>' +
    '</table></div>' +
    '<div class="table-foot">Показано инбаундов: ' + fmtInt(list.length) + '</div>';
  }

  return '<div class="page-head">' +
      '<div><div class="page-title-lg">Инбаунды</div><div class="page-desc">Точки входа на нодах: протоколы, порты и параметры безопасности.</div></div>' +
      '<div class="btn-row"><button type="button" class="btn btn-ghost" data-action="inbounds-refresh">' + icon('refresh') + 'Обновить</button>' +
      '<button type="button" class="btn btn-primary" data-action="inbound-create">' + icon('plus') + 'Создать инбаунд</button></div>' +
    '</div>' +
    '<div class="hint">' + icon('info') + '<div>Порт должен быть свободен на ноде в пределах своей сети (TCP и UDP независимы), тег — уникален на ноде. Если у ноды ещё нет сертификата (ACME выключен или сертификат не выпущен), TLS-инбаунды пропускаются агентом. WireGuard требует на ноде <code>wg</code>, <code>ip</code> и iptables, SSTP — установленный <code>sstpd</code>.</div></div>' +
    '<div class="toolbar card">' +
      '<label class="toolbar-label" for="inbounds-node-filter">Нода:</label>' +
      '<select id="inbounds-node-filter" class="select toolbar-select">' + optionsHTML(nodeOpts, nodeId ? String(nodeId) : '0') + '</select>' +
      '<span class="toolbar-count">' + fmtInt(list.length) + ' ' + plural(list.length, 'инбаунд', 'инбаунда', 'инбаундов') + '</span>' +
    '</div>' +
    content;
}

function inboundRowHTML(inb) {
  var meta = PROTOCOLS[inb.protocol] || { label: inb.protocol || '—', color: 'grey' };
  var sec = SECURITY_BADGES[inb.security] || { label: inb.security || '—', cls: 'grey' };
  var id = esc(inb.id);
  var sniCell = inb.sni ? esc(inb.sni) : '<span class="muted" title="Значение по умолчанию: адрес ноды, для VLESS Reality — www.microsoft.com">по умолчанию</span>';
  return '<tr>' +
    '<td><span class="mono">' + esc(inb.tag) + '</span></td>' +
    '<td><span class="badge badge-' + meta.color + '">' + esc(meta.label) + '</span></td>' +
    '<td class="nowrap"><span class="mono">' + esc(inb.listen_port) + '</span><span class="muted">/' + esc(inb.network) + '</span></td>' +
    '<td><span class="badge badge-' + sec.cls + '">' + esc(sec.label) + '</span></td>' +
    '<td class="cell-sub" style="margin-top:0">' + sniCell + '</td>' +
    '<td>' + esc(inb.node_name || ('#' + inb.node_id)) + '</td>' +
    '<td><label class="switch switch-sm" title="Включить или выключить инбаунд"><input type="checkbox" data-action="inbound-toggle" data-id="' + id + '"' + (inb.enabled ? ' checked' : '') + ' aria-label="Инбаунд включён"><span class="track"></span></label></td>' +
    '<td class="td-actions">' +
      '<button type="button" class="btn-icon" data-action="inbound-edit" data-id="' + id + '" title="Редактировать" aria-label="Редактировать инбаунд">' + icon('edit') + '</button>' +
      '<button type="button" class="btn-icon danger" data-action="inbound-delete" data-id="' + id + '" title="Удалить" aria-label="Удалить инбаунд">' + icon('trash') + '</button>' +
    '</td>' +
  '</tr>';
}

function sniVisible(protocol, security) {
  if (protocol === 'vless') return security === 'reality' || security === 'tls';
  return protocol === 'trojan' || protocol === 'hysteria2' || protocol === 'sstp';
}

function flowVisible(protocol, security) {
  return protocol === 'vless' && (security === 'reality' || security === 'tls');
}

function sniPlaceholder(protocol, security) {
  if (protocol === 'vless' && security === 'reality') return 'www.microsoft.com (по умолчанию)';
  return 'По умолчанию — домен ноды';
}

function secOptionsHTML(protocol, selected) {
  var meta = PROTOCOLS[protocol] || PROTOCOLS.vless;
  return meta.securities.map(function (s) {
    return '<option value="' + s + '"' + (s === selected ? ' selected' : '') + '>' + esc(SECURITY_LABELS[s] || s) + '</option>';
  }).join('');
}

function roRowHTML(label, value, copyMsg) {
  var v = value === null || value === undefined ? '' : String(value);
  return '<div class="ro-row"><div class="ro-label">' + esc(label) + '</div><div class="ro-value">' +
    (v ? '<code class="ro-code">' + esc(v) + '</code><button type="button" class="btn-icon btn-icon-sm" data-copy="' + esc(v) + '" data-copy-msg="' + esc(copyMsg || 'Скопировано') + '" title="Копировать" aria-label="Копировать">' + icon('copy') + '</button>'
       : '<span class="muted">—</span>') +
  '</div></div>';
}

/* Dynamic settings block inside the inbound modal (depends on protocol + security). */
function inboundDynamicHTML(protocol, security, inb) {
  var s = (inb && inb.settings && typeof inb.settings === 'object') ? inb.settings : {};
  if (protocol === 'vless' && security === 'reality') {
    if (!inb) {
      return '<div class="hint hint-sm">' + icon('info') + '<div>Ключи Reality (публичный ключ, short id и handshake server) будут сгенерированы автоматически после создания инбаунда. Приватный ключ хранится только на панели.</div></div>';
    }
    var hs = s.handshake_server || inb.sni || '';
    if (hs && s.handshake_port) hs += ':' + s.handshake_port;
    return '<div class="settings-box"><div class="settings-title">Параметры Reality</div>' +
      roRowHTML('Публичный ключ (pbk)', s.reality_public_key || '', 'Публичный ключ скопирован') +
      roRowHTML('Short ID (sid)', s.short_id || '', 'Short ID скопирован') +
      roRowHTML('Handshake server', hs, 'Handshake server скопирован') +
      '<div class="field-help">Приватный ключ Reality не показывается. Публичный ключ и short id уже подставляются в ссылки и профили клиентов.</div></div>';
  }
  if (protocol === 'hysteria2') {
    var obfs = s.obfs_type || '';
    return '<div class="settings-box"><div class="settings-title">Параметры Hysteria2</div><div class="form-grid">' +
      '<div class="field"><label for="if-obfs">Обфускация (obfs)</label>' +
        '<select class="select" id="if-obfs" name="obfs_type">' + optionsHTML([{ value: '', label: 'Без обфускации' }, { value: 'salamander', label: 'Salamander' }], obfs) + '</select></div>' +
      '<div class="field' + (obfs === 'salamander' ? '' : ' hidden') + '" id="if-obfs-pw-field"><label for="if-obfs-pw">Пароль обфускации</label>' +
        '<input class="input" id="if-obfs-pw" name="obfs_password" autocomplete="off" spellcheck="false" placeholder="Сгенерируется автоматически" value="' + esc(s.obfs_password || '') + '">' +
        '<div class="field-help">Оставьте пустым — панель сгенерирует пароль сама.</div></div>' +
    '</div></div>';
  }
  if (protocol === 'wireguard') {
    if (!inb) {
      return '<div class="hint hint-sm">' + icon('info') + '<div>Приватный и публичный ключи WireGuard, а также MTU 1408 будут сгенерированы автоматически после создания инбаунда.</div></div>';
    }
    return '<div class="settings-box"><div class="settings-title">Параметры WireGuard</div>' +
      roRowHTML('Публичный ключ', s.public_key || '', 'Публичный ключ скопирован') +
      '<div class="form-grid" style="margin-top:10px">' +
        '<div class="field"><label for="if-wg-priv">Приватный ключ</label>' +
          '<input class="input mono" id="if-wg-priv" name="private_key" type="password" autocomplete="new-password" spellcheck="false" value="' + esc(s.private_key || '') + '">' +
          '<div class="field-help">При изменении приватного ключа публичный ключ будет пересчитан.</div></div>' +
        '<div class="field"><label for="if-wg-mtu">MTU</label>' +
          '<input class="input" id="if-wg-mtu" name="mtu" type="number" min="576" max="65535" step="1" inputmode="numeric" value="' + esc(Number(s.mtu) || 1408) + '">' +
          '<div class="field-help">По умолчанию 1408.</div></div>' +
      '</div></div>';
  }
  if (protocol === 'socks') {
    return '<div class="hint hint-sm">' + icon('info') + '<div>В SOCKS-инбаунде используются логин (email) и пароль всех активных клиентов.</div></div>';
  }
  if (protocol === 'sstp') {
    return '<div class="hint hint-sm">' + icon('info') + '<div>SSTP требует установленный <code>sstpd</code> на ноде. Трафик SSTP не шейпится и не учитывается в статистике.</div></div>';
  }
  return '';
}

function updateInboundTagPlaceholder(m) {
  var editing = m.getAttribute('data-editing') === '1';
  var protocol = editing ? m.getAttribute('data-protocol') : m.querySelector('#if-protocol').value;
  var meta = PROTOCOLS[protocol] || PROTOCOLS.vless;
  var portInput = m.querySelector('#if-port');
  var port = portInput.value.trim() || String(meta.defaultPort);
  m.querySelector('#if-tag').placeholder = 'Автоматически: ' + protocol + '-' + port;
}

/* Re-applies protocol/security dependent visibility and placeholders. */
function refreshInboundForm(m, resetSecurity) {
  var editing = m.getAttribute('data-editing') === '1';
  var protocol = editing ? m.getAttribute('data-protocol') : m.querySelector('#if-protocol').value;
  var meta = PROTOCOLS[protocol] || PROTOCOLS.vless;
  var secSel = m.querySelector('#if-security');
  if (resetSecurity) secSel.innerHTML = secOptionsHTML(protocol, meta.defaultSecurity);
  var security = secSel.value || meta.defaultSecurity;

  m.querySelector('#if-sni-field').classList.toggle('hidden', !sniVisible(protocol, security));
  m.querySelector('#if-sni').placeholder = sniPlaceholder(protocol, security);
  m.querySelector('#if-flow-field').classList.toggle('hidden', !flowVisible(protocol, security));
  m.querySelector('#if-flow').options[0].textContent = security === 'reality' ? 'По умолчанию (xtls-rprx-vision)' : 'Не задан';
  m.querySelector('#if-port').placeholder = String(meta.defaultPort);
  m.querySelector('#if-port-help').textContent = 'Сеть: ' + meta.network.toUpperCase() + '. По умолчанию для ' + meta.label + ': ' + meta.defaultPort + '.';
  updateInboundTagPlaceholder(m);

  m.querySelector('#if-dynamic').innerHTML = inboundDynamicHTML(protocol, security, m._inboundData || null);
  var obfsSel = m.querySelector('#if-obfs');
  if (obfsSel) {
    obfsSel.addEventListener('change', function () {
      var show = obfsSel.value === 'salamander';
      m.querySelector('#if-obfs-pw-field').classList.toggle('hidden', !show);
      if (show) { var p = m.querySelector('#if-obfs-pw'); if (p) { try { p.focus(); } catch (e) { /* ignore */ } } }
    });
  }
  var privInput = m.querySelector('#if-wg-priv');
  if (privInput) privInput.setAttribute('data-initial', privInput.value);
}

function openInboundForm(inbound) {
  var editing = !!inbound;
  openModal({
    title: editing ? 'Редактирование инбаунда' : 'Новый инбаунд',
    sub: editing ? esc(inbound.tag) : 'Точка входа на ноде',
    size: 'wide',
    body: loaderHTML('Загрузка данных…')
  });
  var myToken = modalToken;
  var reqs = [api('/nodes')];
  reqs.push(editing ? api('/inbounds/' + encodeURIComponent(inbound.id)) : api('/settings'));
  Promise.all(reqs).then(function (res) {
    if (myToken !== modalToken) return;
    var nodes = (res[0] && res[0].nodes) || [];
    if (editing) {
      showInboundForm(res[1] || inbound, nodes, {});
    } else {
      if (!nodes.length) {
        openModal({
          title: 'Сначала добавьте ноду',
          size: 'sm',
          body: '<div class="confirm-text">Инбаунд создаётся на ноде. Добавьте хотя бы один сервер, чтобы продолжить.</div>',
          foot: '<button type="button" class="btn btn-ghost" data-modal-close>Закрыть</button><button type="button" class="btn btn-primary" data-modal-nav="nodes">Перейти к нодам</button>',
          focus: false
        });
        return;
      }
      showInboundForm(null, nodes, (res[1] && res[1].settings) || {});
    }
  }).catch(function (err) {
    if (myToken !== modalToken) return;
    if (!err.handled) { toastError(err); closeModal(true); }
  });
}

function showInboundForm(inb, nodes, settings) {
  var editing = !!inb;
  var cur = inb || {};
  var protocol = editing ? (cur.protocol || 'vless') : 'vless';
  var meta = PROTOCOLS[protocol] || PROTOCOLS.vless;
  var security = editing ? (cur.security || meta.defaultSecurity) : meta.defaultSecurity;
  var sstpEnabled = editing ? true : String(settings.sstp_backend_enabled) === '1';
  var node = editing ? findById(nodes, cur.node_id) : null;
  var nodeLabel = editing ? (((cur.node_name || (node && node.name) || ('#' + cur.node_id))) + (node ? ' — ' + node.address : '')) : '';
  var selNodeId = state.inbounds.nodeId && findById(nodes, state.inbounds.nodeId) ? state.inbounds.nodeId : (nodes[0] ? nodes[0].id : 0);
  var nodeOpts = nodes.map(function (n) { return { value: n.id, label: n.name + ' — ' + n.address }; });
  var protoOpts = PROTOCOL_ORDER.map(function (p) {
    var dis = p === 'sstp' && !sstpEnabled;
    return { value: p, label: PROTOCOLS[p].label + (dis ? ' — выключен в настройках' : ''), disabled: dis };
  });
  var flowOpts = [{ value: '', label: 'Не задан' }, { value: 'xtls-rprx-vision', label: 'xtls-rprx-vision' }];
  if (editing && cur.flow && cur.flow !== 'xtls-rprx-vision') flowOpts.push({ value: cur.flow, label: cur.flow });

  var body = '<form id="inbound-form" novalidate>' +
    '<div class="form-error" id="inbound-form-error" role="alert" hidden></div>' +
    '<div class="form-grid">' +
      '<div class="field"><label for="if-node">Нода</label>' +
        (editing
          ? '<input class="input" id="if-node" value="' + esc(nodeLabel) + '" disabled>'
          : '<select class="select" id="if-node" name="node_id">' + optionsHTML(nodeOpts, selNodeId) + '</select>') +
      '</div>' +
      '<div class="field"><label for="if-protocol">Протокол</label>' +
        (editing
          ? '<input class="input" id="if-protocol" value="' + esc(meta.label + ' · ' + meta.network.toUpperCase()) + '" disabled>'
          : '<select class="select" id="if-protocol" name="protocol">' + optionsHTML(protoOpts, protocol) + '</select>') +
      '</div>' +
      '<div class="field"><label for="if-port">Порт</label>' +
        '<input class="input" id="if-port" name="listen_port" type="number" min="1" max="65535" step="1" inputmode="numeric" autocomplete="off" placeholder="' + meta.defaultPort + '" value="' + esc(editing ? (Number(cur.listen_port) || '') : '') + '">' +
        '<div class="field-help" id="if-port-help"></div></div>' +
      '<div class="field"><label for="if-security">Безопасность</label>' +
        '<select class="select" id="if-security" name="security">' + secOptionsHTML(protocol, security) + '</select>' +
        '<div class="field-help">Набор доступных режимов зависит от протокола.</div></div>' +
      '<div class="field" id="if-sni-field"><label for="if-sni">SNI</label>' +
        '<input class="input mono" id="if-sni" name="sni" maxlength="253" autocomplete="off" spellcheck="false" value="' + esc(editing ? (cur.sni || '') : '') + '">' +
        '<div class="field-help">Домен маскировки / TLS. Пусто — значение по умолчанию.</div></div>' +
      '<div class="field" id="if-flow-field"><label for="if-flow">Flow</label>' +
        '<select class="select" id="if-flow" name="flow">' + optionsHTML(flowOpts, editing ? (cur.flow || '') : '') + '</select>' +
        '<div class="field-help">xtls-rprx-vision рекомендуется для VLESS с Reality и TLS.</div></div>' +
      '<div class="field"><label for="if-tag">Тег</label>' +
        '<input class="input mono" id="if-tag" name="tag" maxlength="64" autocomplete="off" spellcheck="false" value="' + esc(editing ? (cur.tag || '') : '') + '">' +
        '<div class="field-help">Уникальное имя инбаунда на ноде. Можно оставить пустым.</div></div>' +
      '<div class="field field-switch"><div class="field-label">Состояние</div>' +
        '<label class="switch"><input type="checkbox" id="if-enabled" name="enabled"' + ((editing ? !!cur.enabled : true) ? ' checked' : '') + '><span class="track"></span><span>Инбаунд включён</span></label></div>' +
    '</div>' +
    '<div id="if-dynamic" class="inbound-dynamic"></div>' +
  '</form>';
  var foot = '<button type="button" class="btn btn-ghost" data-modal-close>Отмена</button>' +
    '<button type="submit" form="inbound-form" class="btn btn-primary" id="inbound-form-submit">' + (editing ? 'Сохранить' : 'Создать инбаунд') + '</button>';

  openModal({
    title: editing ? 'Редактирование инбаунда' : 'Новый инбаунд',
    sub: editing ? esc(cur.tag + ' · ' + meta.label) : 'Точка входа на ноде',
    size: 'wide', body: body, foot: foot,
    onMount: function (m) {
      var form = m.querySelector('#inbound-form');
      var errEl = m.querySelector('#inbound-form-error');
      var protocolSel = m.querySelector('#if-protocol');
      var secSel = m.querySelector('#if-security');
      var portInput = m.querySelector('#if-port');
      var tagInput = m.querySelector('#if-tag');
      if (editing) {
        m.setAttribute('data-editing', '1');
        m.setAttribute('data-protocol', protocol);
        m._inboundData = cur;
      } else {
        m._inboundData = null;
        protocolSel.addEventListener('change', function () { refreshInboundForm(m, true); });
      }
      secSel.addEventListener('change', function () { refreshInboundForm(m, false); });
      portInput.addEventListener('input', function () { updateInboundTagPlaceholder(m); });
      refreshInboundForm(m, false);

      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        showFormError(errEl, '');
        var proto = editing ? protocol : protocolSel.value;
        var metaP = PROTOCOLS[proto] || PROTOCOLS.vless;
        var sec = secSel.value || metaP.defaultSecurity;

        var portRaw = portInput.value.trim();
        var port = portRaw === '' ? (editing ? (Number(cur.listen_port) || metaP.defaultPort) : 0) : Number(portRaw);
        if (portRaw !== '' && (!isFinite(port) || Math.floor(port) !== port || port < 1 || port > 65535)) {
          showFormError(errEl, 'Порт должен быть целым числом от 1 до 65535.');
          portInput.focus();
          return;
        }
        var tag = tagInput.value.trim();
        if (tag.length > 64) { showFormError(errEl, 'Тег не должен превышать 64 символа.'); tagInput.focus(); return; }
        var sni = m.querySelector('#if-sni').value.trim();
        var flow = m.querySelector('#if-flow').value;
        var enabled = m.querySelector('#if-enabled').checked;
        var payloadSettings = {};

        if (proto === 'hysteria2') {
          var obfsSel = m.querySelector('#if-obfs');
          if (obfsSel) {
            var initObfs = editing ? String((cur.settings && cur.settings.obfs_type) || '') : '';
            var initPw = editing ? String((cur.settings && cur.settings.obfs_password) || '') : '';
            var obfs = obfsSel.value;
            if (obfs === 'salamander') {
              var pwEl = m.querySelector('#if-obfs-pw');
              var pw = pwEl ? pwEl.value.trim() : '';
              payloadSettings.obfs_type = 'salamander';
              if (!editing || pw !== initPw || initObfs !== 'salamander') payloadSettings.obfs_password = pw;
            } else if (editing && initObfs) {
              payloadSettings.obfs_type = null;
              payloadSettings.obfs_password = null;
            }
          }
        }

        if (proto === 'wireguard' && editing) {
          var privInput = m.querySelector('#if-wg-priv');
          var mtuInput = m.querySelector('#if-wg-mtu');
          var initPriv = String((cur.settings && cur.settings.private_key) || '');
          var initMtu = Number(cur.settings && cur.settings.mtu) || 1408;
          var priv = privInput ? privInput.value.trim() : initPriv;
          var mtuRaw = mtuInput ? mtuInput.value.trim() : String(initMtu);
          var mtu = mtuRaw === '' ? initMtu : Number(mtuRaw);
          if (!isFinite(mtu) || Math.floor(mtu) !== mtu || mtu < 576 || mtu > 65535) {
            showFormError(errEl, 'MTU должен быть целым числом от 576 до 65535.');
            if (mtuInput) mtuInput.focus();
            return;
          }
          if (priv !== initPriv) {
            if (!priv) { showFormError(errEl, 'Приватный ключ WireGuard не может быть пустым.'); if (privInput) privInput.focus(); return; }
            payloadSettings.private_key = priv;
            payloadSettings.public_key = null;
          }
          if (mtu !== initMtu) payloadSettings.mtu = mtu;
        }

        var payload;
        if (editing) {
          payload = {
            tag: tag || cur.tag,
            listen_port: port,
            security: sec,
            sni: sniVisible(proto, sec) ? sni : '',
            flow: flowVisible(proto, sec) ? flow : '',
            enabled: enabled,
            settings: payloadSettings
          };
        } else {
          payload = {
            node_id: Number(m.querySelector('#if-node').value),
            protocol: proto,
            security: sec,
            enabled: enabled,
            settings: payloadSettings
          };
          if (portRaw !== '') payload.listen_port = port;
          if (tag) payload.tag = tag;
          if (sni && sniVisible(proto, sec)) payload.sni = sni;
          if (flow && flowVisible(proto, sec)) payload.flow = flow;
        }

        var btn = m.querySelector('#inbound-form-submit');
        setBusy(btn, true, editing ? 'Сохранение…' : 'Создание…');
        var req = editing
          ? api('/inbounds/' + encodeURIComponent(cur.id), { method: 'PATCH', body: payload })
          : api('/inbounds', { method: 'POST', body: payload });
        req.then(function () {
          closeModal(true);
          toast(editing ? 'Инбаунд сохранён' : 'Инбаунд создан', 'success');
          render();
        }).catch(function (err) {
          setBusy(btn, false);
          if (err.handled) return;
          showFormError(errEl, err.message || 'Не удалось сохранить инбаунд.');
          toastError(err);
        });
      });
    }
  });
}

function actionInboundToggle(el) {
  var inb = findById(state.inbounds.list, el.getAttribute('data-id'));
  if (!inb) return;
  var want = !!el.checked;
  el.disabled = true;
  api('/inbounds/' + encodeURIComponent(inb.id), { method: 'PATCH', body: { enabled: want } }).then(function (updated) {
    inb.enabled = updated && updated.enabled !== undefined ? !!updated.enabled : want;
    el.checked = inb.enabled;
    el.disabled = false;
    toast(inb.enabled ? 'Инбаунд включён' : 'Инбаунд выключен', 'success');
  }).catch(function (err) {
    el.checked = !want;
    el.disabled = false;
    toastError(err);
  });
}

function actionInboundDelete(el) {
  var inb = findById(state.inbounds.list, el.getAttribute('data-id'));
  if (!inb) return;
  confirmDialog({
    title: 'Удалить инбаунд?',
    message: 'Инбаунд «' + inb.tag + '» (' + inb.protocol + ', порт ' + inb.listen_port + '/' + inb.network + ') на ноде «' + (inb.node_name || ('#' + inb.node_id)) + '» будет удалён. Подключения через него исчезнут из подписок клиентов.',
    confirmText: 'Удалить инбаунд'
  }).then(function (ok) {
    if (!ok) return;
    return api('/inbounds/' + encodeURIComponent(inb.id), { method: 'DELETE' }).then(function () {
      toast('Инбаунд удалён', 'success');
      render();
    }).catch(function (err) { toastError(err); });
  });
}

/* ---------- 6.6 Domains ---------- */

function renderDomains(main, seq) {
  main.innerHTML = loaderHTML('Загружаем домены…');
  return api('/domains').then(function (res) {
    if (isStale(seq)) return;
    state.domains = {
      list: (res && res.domains) || [],
      panel_base_url: (res && res.panel_base_url) || '',
      sub_base_url: (res && res.sub_base_url) || ''
    };
    main.innerHTML = domainsPageHTML();
  });
}

function domainsPageHTML() {
  var d = state.domains;
  var content;
  if (d.list.length) {
    content = '<div class="table-wrap"><table class="table domains-table">' +
      '<thead><tr><th>Домен</th><th>Панель</th><th>Подписки</th><th>Сертификат</th><th>Проверка</th><th class="th-actions">Действия</th></tr></thead>' +
      '<tbody>' + d.list.map(domainRowHTML).join('') + '</tbody>' +
    '</table></div>';
  } else {
    content = '<div class="card">' + emptyState('domains', 'Домены пока не добавлены', 'Добавьте домен, который указывает на этот сервер, чтобы открывать панель и выдавать подписки по HTTPS.',
      '<button type="button" class="btn btn-primary" data-action="domain-create">' + icon('plus') + 'Добавить домен</button>') + '</div>';
  }
  return '<div class="page-head">' +
      '<div><div class="page-title-lg">Домены</div><div class="page-desc">Домены панели и подписок с автоматическими сертификатами Let\'s Encrypt.</div></div>' +
      '<button type="button" class="btn btn-primary" data-action="domain-create">' + icon('plus') + 'Добавить домен</button>' +
    '</div>' +
    '<div class="hint">' + icon('info') + '<div>Все домены должны иметь DNS-запись, указывающую на этот сервер. Основной домен панели используется для ссылок на панель, основной домен подписок — для ссылок подписок. Сертификаты выпускаются автоматически через Let\'s Encrypt (HTTP-01) по порту 80.</div></div>' +
    '<div class="hint hint-sm" style="margin-bottom:16px">' + icon('link') + '<div>Текущие адреса: панель — <code>' + esc(d.panel_base_url || 'не задан') + '</code>, подписки — <code>' + esc(d.sub_base_url || 'не заданы') + '</code></div></div>' +
    content;
}

function certBadgeHTML(d) {
  var st = String(d.cert_status || '').toLowerCase();
  var cls = 'grey';
  var label = 'Ожидает';
  if (st === 'issued') { cls = 'green'; label = 'Выпущен'; }
  else if (st === 'error') { cls = 'red'; label = 'Ошибка'; }
  else if (st === 'pending') { cls = 'amber'; label = 'Ожидает'; }
  else if (st) { cls = 'grey'; label = d.cert_status; }
  var title = d.cert_error ? ('Ошибка: ' + d.cert_error) : (d.last_check_at ? ('Проверено: ' + fmtDateTime(d.last_check_at)) : 'Сертификат ещё не проверялся');
  return '<span class="badge badge-' + cls + '" title="' + esc(title) + '"><i class="dot"></i>' + esc(label) + '</span>' +
    (d.cert_error ? '<div class="cell-sub text-red">' + esc(d.cert_error) + '</div>' : '');
}

function domainRowHTML(d) {
  var flags = '';
  if (d.is_primary_admin) flags += '<span class="badge badge-accent" title="Основной домен панели">Основной · панель</span>';
  if (d.is_primary_sub) flags += '<span class="badge badge-accent" title="Основной домен подписок">Основной · подписки</span>';
  var id = esc(d.id);
  var adminBadge = d.admin_enabled ? '<span class="badge badge-green"><i class="dot"></i>Панель</span>' : '<span class="badge badge-grey"><i class="dot"></i>Выкл.</span>';
  var subBadge = d.sub_enabled ? '<span class="badge badge-green"><i class="dot"></i>Подписки</span>' : '<span class="badge badge-grey"><i class="dot"></i>Выкл.</span>';
  return '<tr>' +
    '<td><div class="cell-main mono">' + esc(d.hostname) + '</div>' + (flags ? '<div class="cell-stack" style="margin-top:6px;flex-direction:row;flex-wrap:wrap;gap:4px">' + flags + '</div>' : '') +
      '<div class="cell-sub">Режим TLS: ' + esc(d.tls_mode || 'acme') + '</div></td>' +
    '<td>' + adminBadge + '</td>' +
    '<td>' + subBadge + '</td>' +
    '<td>' + certBadgeHTML(d) + '</td>' +
    '<td class="td-time">' + (d.last_check_at ? esc(fmtDateTime(d.last_check_at)) : '—') + '</td>' +
    '<td class="td-actions">' +
      '<button type="button" class="btn-icon" data-action="domain-edit" data-id="' + id + '" title="Редактировать" aria-label="Редактировать домен">' + icon('edit') + '</button>' +
      '<button type="button" class="btn-icon danger" data-action="domain-delete" data-id="' + id + '" title="Удалить" aria-label="Удалить домен">' + icon('trash') + '</button>' +
    '</td>' +
  '</tr>';
}

function openDomainForm(domain) {
  var editing = !!domain;
  var d = domain || { hostname: '', admin_enabled: true, sub_enabled: true, is_primary_admin: false, is_primary_sub: false, tls_mode: 'acme' };
  var body = '<form id="domain-form" novalidate>' +
    '<div class="form-error" id="domain-form-error" role="alert" hidden></div>' +
    '<div class="form-grid">' +
      '<div class="field span-2"><label for="df-hostname">Доменное имя</label>' +
        '<input class="input mono" id="df-hostname" name="hostname" maxlength="253" autocomplete="off" spellcheck="false" placeholder="panel.example.com" value="' + esc(d.hostname || '') + '">' +
        '<div class="field-help">DNS-запись A/AAAA этого домена должна указывать на IP-адрес этого сервера.</div></div>' +
      '<div class="field field-switch"><div class="field-label">Панель</div>' +
        '<label class="switch"><input type="checkbox" id="df-admin" name="admin_enabled"' + (d.admin_enabled ? ' checked' : '') + '><span class="track"></span><span>Домен обслуживает панель</span></label></div>' +
      '<div class="field field-switch"><div class="field-label">Подписки</div>' +
        '<label class="switch"><input type="checkbox" id="df-sub" name="sub_enabled"' + (d.sub_enabled ? ' checked' : '') + '><span class="track"></span><span>Домен обслуживает подписки</span></label></div>' +
      '<div class="field field-switch"><div class="field-label">Основной домен панели</div>' +
        '<label class="switch"><input type="checkbox" id="df-primary-admin" name="is_primary_admin"' + (d.is_primary_admin ? ' checked' : '') + '><span class="track"></span><span>Использовать для ссылок панели</span></label>' +
        '<div class="field-help">Основной домен можно выбрать только среди включённых для панели.</div></div>' +
      '<div class="field field-switch"><div class="field-label">Основной домен подписок</div>' +
        '<label class="switch"><input type="checkbox" id="df-primary-sub" name="is_primary_sub"' + (d.is_primary_sub ? ' checked' : '') + '><span class="track"></span><span>Использовать для ссылок подписок</span></label>' +
        '<div class="field-help">Основной домен можно выбрать только среди включённых для подписок.</div></div>' +
      '<div class="field span-2"><label for="df-tls">Режим TLS</label>' +
        '<input class="input mono" id="df-tls" name="tls_mode" maxlength="32" autocomplete="off" spellcheck="false" placeholder="acme" value="' + esc(d.tls_mode || 'acme') + '">' +
        '<div class="field-help">Обычно оставляют <code>acme</code> — автоматический выпуск через Let\'s Encrypt (HTTP-01, порт 80).</div></div>' +
    '</div>' +
    '<div class="hint hint-sm">' + icon('info') + '<div>Сертификат выпускается автоматически после того, как DNS домена начнёт указывать на этот сервер. Если домен используется и для панели, и для подписок, включите оба переключателя.</div></div>' +
  '</form>';
  var foot = '<button type="button" class="btn btn-ghost" data-modal-close>Отмена</button>' +
    '<button type="submit" form="domain-form" class="btn btn-primary" id="domain-form-submit">' + (editing ? 'Сохранить' : 'Добавить домен') + '</button>';

  openModal({
    title: editing ? 'Редактирование домена' : 'Новый домен',
    sub: editing ? esc(d.hostname) : 'Домен для панели и/или подписок',
    body: body, foot: foot, focus: false,
    onMount: function (m) {
      try { m.querySelector('#df-hostname').focus(); } catch (e) { /* ignore */ }
      var form = m.querySelector('#domain-form');
      var errEl = m.querySelector('#domain-form-error');
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        showFormError(errEl, '');
        var hostname = form.elements.hostname.value.trim().toLowerCase();
        if (!isHostname(hostname)) {
          showFormError(errEl, 'Укажите корректное доменное имя, например panel.example.com.');
          form.elements.hostname.focus();
          return;
        }
        var payload = {
          hostname: hostname,
          admin_enabled: form.elements.admin_enabled.checked,
          sub_enabled: form.elements.sub_enabled.checked,
          is_primary_admin: form.elements.is_primary_admin.checked,
          is_primary_sub: form.elements.is_primary_sub.checked,
          tls_mode: form.elements.tls_mode.value.trim() || 'acme'
        };
        if (payload.is_primary_admin && !payload.admin_enabled) { showFormError(errEl, 'Основной домен панели должен быть включён для панели.'); return; }
        if (payload.is_primary_sub && !payload.sub_enabled) { showFormError(errEl, 'Основной домен подписок должен быть включён для подписок.'); return; }
        var btn = m.querySelector('#domain-form-submit');
        setBusy(btn, true, editing ? 'Сохранение…' : 'Добавление…');
        var req = editing ? api('/domains/' + encodeURIComponent(d.id), { method: 'PATCH', body: payload }) : api('/domains', { method: 'POST', body: payload });
        req.then(function () {
          closeModal(true);
          toast(editing ? 'Домен сохранён' : 'Домен добавлен', 'success');
          return refreshMe().catch(function () { /* keep old session info */ });
        }).then(function () {
          if (!state.me) return;
          render();
        }).catch(function (err) {
          setBusy(btn, false);
          if (err.handled) return;
          showFormError(errEl, err.message || 'Не удалось сохранить домен.');
          toastError(err);
        });
      });
    }
  });
}

function actionDomainDelete(el) {
  var d = findById(state.domains.list, el.getAttribute('data-id'));
  if (!d) return;
  var extra = d.is_primary_admin ? ' Это основной домен панели — после удаления ссылки панели будут строиться по другому домену.' : '';
  confirmDialog({
    title: 'Удалить домен?',
    message: 'Домен «' + d.hostname + '» будет удалён из панели. Панель и подписки перестанут отвечать на этом домене, сертификат перестанет продлеваться.' + extra,
    confirmText: 'Удалить домен'
  }).then(function (ok) {
    if (!ok) return;
    return api('/domains/' + encodeURIComponent(d.id), { method: 'DELETE' }).then(function () {
      toast('Домен удалён', 'success');
      return refreshMe().catch(function () { /* ignore */ });
    }).then(function () {
      if (!state.me) return;
      render();
    }).catch(function (err) { toastError(err); });
  });
}

/* ---------- 6.7 Accounts ---------- */

function renderAccounts(main, seq) {
  main.innerHTML = loaderHTML('Загружаем аккаунты…');
  return api('/accounts').then(function (res) {
    if (isStale(seq)) return;
    state.accounts = (res && res.accounts) || [];
    main.innerHTML = accountsPageHTML();
  });
}

function accountsPageHTML() {
  var list = state.accounts;
  var me = account() || {};
  var content;
  if (list.length) {
    content = '<div class="table-wrap"><table class="table accounts-table">' +
      '<thead><tr><th>Логин</th><th>Роль</th><th>Статус</th><th>Клиенты</th><th>Трафик</th><th>Потолок скорости</th><th class="th-actions">Действия</th></tr></thead>' +
      '<tbody>' + list.map(function (a) { return accountRowHTML(a, me); }).join('') + '</tbody>' +
    '</table></div>';
  } else {
    content = '<div class="card">' + emptyState('accounts', 'Аккаунтов пока нет', 'Создайте аккаунт администратора или реселлера.',
      '<button type="button" class="btn btn-primary" data-action="account-create">' + icon('plus') + 'Создать аккаунт</button>') + '</div>';
  }
  return '<div class="page-head">' +
      '<div><div class="page-title-lg">Аккаунты</div><div class="page-desc">Администраторы панели и реселлеры с лимитами на клиентов, трафик и скорость.</div></div>' +
      '<button type="button" class="btn btn-primary" data-action="account-create">' + icon('plus') + 'Создать аккаунт</button>' +
    '</div>' +
    '<div class="hint">' + icon('info') + '<div>Потолок скорости реселлера ограничивает итоговую скорость всех его клиентов (даже если у клиента или группы указано больше). Квота трафика реселлера помечает его клиентов как «Исчерпан», когда суммарный трафик достигает лимита. Значение 0 — без ограничений.</div></div>' +
    content;
}

function accountTrafficCellHTML(a) {
  var used = Number(a.used_bytes) || 0;
  var limit = Number(a.max_traffic_bytes) || 0;
  if (limit > 0) {
    var raw = (used / limit) * 100;
    var pct = Math.min(100, raw);
    var danger = raw >= 90;
    return '<div class="traffic-cell">' +
      '<div class="traffic-text"><span>' + fmtBytes(used) + ' <span class="muted">/ ' + fmtBytes(limit) + '</span></span>' +
      '<span class="traffic-pct' + (danger ? ' danger' : '') + '">' + (raw >= 999 ? '999%+' : Math.round(raw) + '%') + '</span></div>' +
      '<div class="progress"><div class="progress-bar' + (danger ? ' danger' : '') + '" style="width:' + pct.toFixed(1) + '%"></div></div>' +
    '</div>';
  }
  return '<div class="traffic-cell"><div class="traffic-text"><span>' + fmtBytes(used) + ' <span class="muted">/ ∞</span></span><span class="traffic-pct">без лимита</span></div></div>';
}

function accountRowHTML(a, me) {
  var isSelf = Number(a.id) === Number(me.id);
  var admin = a.role === 'admin';
  var id = esc(a.id);
  var clients = Number(a.clients) || 0;
  var maxClients = Number(a.max_clients) || 0;
  var maxSpeed = Number(a.max_speed_mbps) || 0;
  return '<tr>' +
    '<td><div class="cell-main">' + esc(a.username) + (isSelf ? ' <span class="badge badge-accent" title="Это ваш аккаунт">это вы</span>' : '') + '</div>' +
      '<div class="cell-sub">Создан ' + esc(fmtDateUTC(a.created_at)) + '</div></td>' +
    '<td><span class="badge badge-' + (admin ? 'accent' : 'blue') + '">' + (admin ? 'Администратор' : 'Реселлер') + '</span></td>' +
    '<td>' + (a.enabled ? '<span class="badge badge-green"><i class="dot"></i>Активен</span>' : '<span class="badge badge-grey"><i class="dot"></i>Отключён</span>') + '</td>' +
    '<td class="nowrap"><span class="mono">' + fmtInt(clients) + '</span><span class="muted"> / ' + (maxClients > 0 ? fmtInt(maxClients) : '∞') + '</span></td>' +
    '<td>' + accountTrafficCellHTML(a) + '</td>' +
    '<td class="nowrap">' + (maxSpeed > 0 ? 'до ' + esc(fmtInt(maxSpeed)) + ' Мбит/с' : '<span class="muted">∞</span>') + '</td>' +
    '<td class="td-actions">' +
      '<button type="button" class="btn-icon" data-action="account-edit" data-id="' + id + '" title="Редактировать" aria-label="Редактировать аккаунт">' + icon('edit') + '</button>' +
      (isSelf ? '' : '<button type="button" class="btn-icon danger" data-action="account-delete" data-id="' + id + '" title="Удалить" aria-label="Удалить аккаунт">' + icon('trash') + '</button>') +
    '</td>' +
  '</tr>';
}

function openAccountForm(acc) {
  var editing = !!acc;
  var a = acc || { username: '', role: 'reseller', enabled: true, max_clients: 0, max_traffic_bytes: 0, max_speed_mbps: 0 };
  var me = account() || {};
  var isSelf = editing && Number(a.id) === Number(me.id);
  var roleOpts = [{ value: 'reseller', label: 'Реселлер' }, { value: 'admin', label: 'Администратор' }];
  var initTraffic = (Number(a.max_traffic_bytes) || 0) > 0 ? String(bytesToGb(a.max_traffic_bytes)) : '0';
  var body = '<form id="account-form" novalidate>' +
    '<div class="form-error" id="account-form-error" role="alert" hidden></div>' +
    '<div class="form-grid">' +
      '<div class="field"><label for="af-username">Логин</label>' +
        '<input class="input" id="af-username" name="username" maxlength="64" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="Например, reseller1" value="' + esc(a.username || '') + '"></div>' +
      '<div class="field"><label for="af-role">Роль</label>' +
        (editing
          ? '<input class="input" id="af-role" value="' + (a.role === 'admin' ? 'Администратор' : 'Реселлер') + '" disabled><div class="field-help">Роль нельзя изменить после создания аккаунта.</div>'
          : '<select class="select" id="af-role" name="role">' + optionsHTML(roleOpts, a.role) + '</select>') +
      '</div>' +
      '<div class="field span-2"><label for="af-password">' + (editing ? 'Новый пароль' : 'Пароль') + '</label>' +
        '<input class="input" id="af-password" name="password" type="password" autocomplete="new-password" placeholder="' + (editing ? 'Оставьте пустым, чтобы не менять' : 'Не менее 8 символов') + '">' +
        '<div class="field-help">' + (editing ? 'Минимум 8 символов. При смене пароля все сессии этого аккаунта будут завершены.' : 'Минимум 8 символов. Сообщите пароль сотруднику безопасным способом.') + '</div></div>' +
      '<div class="field field-switch"><div class="field-label">Доступ</div>' +
        '<label class="switch"><input type="checkbox" id="af-enabled" name="enabled"' + (a.enabled ? ' checked' : '') + (isSelf ? ' disabled' : '') + '><span class="track"></span><span>Аккаунт активен</span></label>' +
        (isSelf ? '<div class="field-help">Нельзя отключить собственный аккаунт.</div>' : '') + '</div>' +
      '<div class="field"><label for="af-max-clients">Лимит клиентов</label>' +
        '<input class="input" id="af-max-clients" name="max_clients" type="number" min="0" step="1" inputmode="numeric" value="' + esc(Number(a.max_clients) || 0) + '">' +
        '<div class="field-help">0 — без ограничений.</div></div>' +
      '<div class="field"><label for="af-max-traffic">Квота трафика, ГБ</label>' +
        '<input class="input" id="af-max-traffic" name="max_traffic_gb" type="number" min="0" step="any" inputmode="decimal" value="' + esc(initTraffic) + '">' +
        '<div class="field-help">0 — без ограничений. При достижении квоты клиенты реселлера помечаются как «Исчерпан».</div></div>' +
      '<div class="field"><label for="af-max-speed">Потолок скорости, Мбит/с</label>' +
        '<input class="input" id="af-max-speed" name="max_speed_mbps" type="number" min="0" max="1000000" step="1" inputmode="numeric" value="' + esc(Number(a.max_speed_mbps) || 0) + '">' +
        '<div class="field-help">0 — без ограничений. Ограничивает итоговую скорость всех клиентов реселлера.</div></div>' +
    '</div>' +
    '<div class="hint hint-sm">' + icon('info') + '<div>Для администраторов лимиты не применяются. ' +
      (isSelf ? 'Вы редактируете собственный аккаунт: после смены пароля текущая сессия завершится и потребуется войти заново.' : 'Реселлер видит только своих клиентов, группы (только просмотр) и собственные записи аудита.') + '</div></div>' +
  '</form>';
  var foot = '<button type="button" class="btn btn-ghost" data-modal-close>Отмена</button>' +
    '<button type="submit" form="account-form" class="btn btn-primary" id="account-form-submit">' + (editing ? 'Сохранить' : 'Создать аккаунт') + '</button>';

  openModal({
    title: editing ? 'Редактирование аккаунта' : 'Новый аккаунт',
    sub: editing ? esc(a.username) : 'Администратор или реселлер',
    size: 'wide', body: body, foot: foot, focus: false,
    onMount: function (m) {
      try { m.querySelector('#af-username').focus(); } catch (e) { /* ignore */ }
      var form = m.querySelector('#account-form');
      var errEl = m.querySelector('#account-form-error');
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        showFormError(errEl, '');
        var username = form.elements.username.value.trim();
        var password = form.elements.password.value;
        var enabled = form.elements.enabled.checked;
        var maxClientsRaw = form.elements.max_clients.value.trim();
        var maxTrafficRaw = form.elements.max_traffic_gb.value.trim();
        var maxSpeedRaw = form.elements.max_speed_mbps.value.trim();
        var maxClients = maxClientsRaw === '' ? 0 : Number(maxClientsRaw);
        var maxTrafficGb = maxTrafficRaw === '' ? 0 : Number(maxTrafficRaw);
        var maxSpeed = maxSpeedRaw === '' ? 0 : Number(maxSpeedRaw);

        if (!username) { showFormError(errEl, 'Укажите логин аккаунта.'); form.elements.username.focus(); return; }
        if (username.length > 64) { showFormError(errEl, 'Логин не должен превышать 64 символа.'); form.elements.username.focus(); return; }
        if (!editing && password.length < 8) { showFormError(errEl, 'Пароль должен содержать не менее 8 символов.'); form.elements.password.focus(); return; }
        if (editing && password !== '' && password.length < 8) { showFormError(errEl, 'Новый пароль должен содержать не менее 8 символов.'); form.elements.password.focus(); return; }
        if (!isFinite(maxClients) || maxClients < 0 || Math.floor(maxClients) !== maxClients) { showFormError(errEl, 'Лимит клиентов должен быть целым числом не меньше 0.'); form.elements.max_clients.focus(); return; }
        if (!isFinite(maxTrafficGb) || maxTrafficGb < 0) { showFormError(errEl, 'Квота трафика должна быть числом не меньше 0.'); form.elements.max_traffic_gb.focus(); return; }
        if (!isFinite(maxSpeed) || maxSpeed < 0 || maxSpeed > 1000000 || Math.floor(maxSpeed) !== maxSpeed) { showFormError(errEl, 'Потолок скорости должен быть целым числом от 0 до 1 000 000.'); form.elements.max_speed_mbps.focus(); return; }

        var payload = {
          username: username,
          enabled: enabled,
          max_clients: maxClients,
          max_traffic_bytes: gbToBytes(maxTrafficGb),
          max_speed_mbps: maxSpeed
        };
        if (!editing) {
          payload.password = password;
          payload.role = form.elements.role.value === 'admin' ? 'admin' : 'reseller';
        } else if (password !== '') {
          payload.password = password;
        }

        var btn = m.querySelector('#account-form-submit');
        setBusy(btn, true, editing ? 'Сохранение…' : 'Создание…');
        var req = editing ? api('/accounts/' + encodeURIComponent(a.id), { method: 'PATCH', body: payload }) : api('/accounts', { method: 'POST', body: payload });
        req.then(function () {
          closeModal(true);
          toast(editing ? 'Аккаунт сохранён' : 'Аккаунт создан', 'success');
          if (isSelf) return refreshMe().catch(function () { /* session may be gone */ });
        }).then(function () {
          if (!state.me) return;
          render();
        }).catch(function (err) {
          setBusy(btn, false);
          if (err.handled) return;
          showFormError(errEl, err.message || 'Не удалось сохранить аккаунт.');
          toastError(err);
        });
      });
    }
  });
}

function actionAccountDelete(el) {
  var a = findById(state.accounts, el.getAttribute('data-id'));
  if (!a) return;
  var me = account() || {};
  if (Number(a.id) === Number(me.id)) { toast('Нельзя удалить собственный аккаунт', 'error'); return; }
  var clients = Number(a.clients) || 0;
  confirmDialog({
    title: 'Удалить аккаунт?',
    message: 'Аккаунт «' + a.username + '» будет удалён, все его сессии завершатся.' + (clients > 0 ? ' У него осталось клиентов: ' + clients + ' — они станут клиентами без реселлера (доступны только администраторам).' : ''),
    confirmText: 'Удалить аккаунт'
  }).then(function (ok) {
    if (!ok) return;
    return api('/accounts/' + encodeURIComponent(a.id), { method: 'DELETE' }).then(function () {
      toast('Аккаунт удалён', 'success');
      render();
    }).catch(function (err) { toastError(err); });
  });
}

/* ---------- 6.8 Settings ---------- */

function renderSettings(main, seq) {
  main.innerHTML = loaderHTML('Загружаем настройки…');
  return Promise.all([api('/settings'), api('/groups')]).then(function (res) {
    if (isStale(seq)) return;
    var data = res[0] || {};
    state.settings = {
      values: data.settings || {},
      panel_base_url: data.panel_base_url || '',
      sub_base_url: data.sub_base_url || '',
      version: data.version || (state.me && state.me.version) || '',
      groups: (res[1] && res[1].groups) || []
    };
    main.innerHTML = settingsPageHTML(state.settings);
    bindSettingsForm();
  });
}

function checkboxHTML(id, name, checked, label) {
  return '<label class="switch"><input type="checkbox" id="' + id + '" name="' + name + '"' + (checked ? ' checked' : '') + '>' +
    '<span class="track"></span><span>' + esc(label) + '</span></label>';
}

function settingsPageHTML(s) {
  var v = s.values || {};
  function val(key, fallback) {
    var x = v[key];
    return x === null || x === undefined ? (fallback || '') : String(x);
  }
  function on(key) { return val(key) === '1'; }

  var groupOpts = [{ value: '0', label: 'Без группы' }];
  (s.groups || []).forEach(function (g) { groupOpts.push({ value: String(g.id), label: g.name }); });
  var groupId = Number(val('default_group_id', '0')) || 0;

  function aboutItem(label, value, copyMsg) {
    if (!value) value = '—';
    return '<div class="about-item"><dt>' + esc(label) + '</dt><dd>' +
      '<span class="ro-value"><code class="ro-code">' + esc(value) + '</code>' +
      (copyMsg && value !== '—' ? '<button type="button" class="btn-icon btn-icon-sm" data-copy="' + esc(value) + '" data-copy-msg="' + esc(copyMsg) + '" title="Копировать" aria-label="Копировать">' + icon('copy') + '</button>' : '') +
      '</span></dd></div>';
  }

  return '<form id="settings-form" novalidate autocomplete="off">' +
    '<div class="page-head"><div><div class="page-title-lg">Настройки</div>' +
      '<div class="page-desc">Основные параметры панели, адреса, ACME, значения по умолчанию для новых клиентов и дополнительные возможности.</div></div></div>' +
    '<div class="form-error" id="settings-error" role="alert" hidden></div>' +

    '<section class="card settings-section">' +
      '<div class="card-head"><div><div class="card-title">Общие</div><div class="card-sub">Название и отображение панели и страницы подписки</div></div></div>' +
      '<div class="settings-grid">' +
        '<div class="field"><label for="st-panel-name">Название панели</label>' +
          '<input class="input" id="st-panel-name" name="panel_name" maxlength="40" autocomplete="off" placeholder="Flame" value="' + esc(val('panel_name', 'Flame')) + '">' +
          '<div class="field-help">От 1 до 40 символов. Показывается в меню, на экране входа и в заголовке вкладки.</div></div>' +
        '<div class="field"><label for="st-sub-title">Заголовок страницы подписки</label>' +
          '<input class="input" id="st-sub-title" name="sub_title" maxlength="120" autocomplete="off" placeholder="Flame VPN" value="' + esc(val('sub_title')) + '">' +
          '<div class="field-help">Заголовок, который видят клиенты на странице своей подписки.</div></div>' +
        '<div class="field span-2"><div class="field-label">Статистика в подписке</div>' +
          checkboxHTML('st-sub-show-stats', 'sub_show_stats', on('sub_show_stats'), 'Показывать статистику трафика на странице подписки') +
          '<div class="field-help" style="padding-left:50px">Клиент видит израсходованный трафик и остаток лимита на странице подписки.</div></div>' +
      '</div>' +
    '</section>' +

    '<section class="card settings-section">' +
      '<div class="card-head"><div><div class="card-title">Адреса</div><div class="card-sub">Внешние адреса панели и сервера</div></div></div>' +
      '<div class="settings-grid">' +
        '<div class="field"><label for="st-panel-url">Базовый адрес панели</label>' +
          '<input class="input mono" id="st-panel-url" name="panel_base_url" type="url" maxlength="255" autocomplete="off" spellcheck="false" placeholder="https://panel.example.com" value="' + esc(val('panel_base_url')) + '">' +
          '<div class="field-help">Используется в ссылках на панель. Пусто — определяется по основному домену панели. Пример: <code>https://panel.example.com</code>.</div></div>' +
        '<div class="field"><label for="st-sub-url">Базовый адрес подписок</label>' +
          '<input class="input mono" id="st-sub-url" name="sub_base_url" type="url" maxlength="255" autocomplete="off" spellcheck="false" placeholder="https://sub.example.com" value="' + esc(val('sub_base_url')) + '">' +
          '<div class="field-help">Основа ссылок подписки. Пусто — определяется по основному домену подписок. Пример: <code>https://sub.example.com</code>.</div></div>' +
        '<div class="field span-2"><label for="st-public-ip">Публичный IP-адрес сервера</label>' +
          '<input class="input mono" id="st-public-ip" name="server_public_ip" maxlength="64" autocomplete="off" spellcheck="false" placeholder="203.0.113.10" value="' + esc(val('server_public_ip')) + '">' +
          '<div class="field-help">Необязательно. Используется в конфигурациях, где нужен IP-адрес, а не домен. Пусто — определяется автоматически.</div></div>' +
      '</div>' +
    '</section>' +

    '<section class="card settings-section">' +
      '<div class="card-head"><div><div class="card-title">ACME</div><div class="card-sub">Автоматические TLS-сертификаты Let\'s Encrypt</div></div></div>' +
      '<div class="settings-grid">' +
        '<div class="field"><label for="st-acme-email">Email для ACME</label>' +
          '<input class="input" id="st-acme-email" name="acme_email" type="email" maxlength="254" autocomplete="off" spellcheck="false" placeholder="admin@example.com" value="' + esc(val('acme_email')) + '">' +
          '<div class="field-help">Контактный адрес для Let\'s Encrypt: на него приходят уведомления об истечении сертификатов. Сертификаты выпускаются по HTTP-01 через порт 80 — он должен быть свободен для ACME, как и порт 443 для HTTPS.</div></div>' +
      '</div>' +
    '</section>' +

    '<section class="card settings-section">' +
      '<div class="card-head"><div><div class="card-title">Клиенты по умолчанию</div><div class="card-sub">Значения, которые подставляются новым клиентам</div></div></div>' +
      '<div class="settings-grid">' +
        '<div class="field"><label for="st-def-down">Скорость скачивания, Мбит/с</label>' +
          '<input class="input" id="st-def-down" name="default_speed_down_mbps" type="number" min="0" max="1000000" step="1" inputmode="numeric" value="' + esc(val('default_speed_down_mbps', '0')) + '">' +
          '<div class="field-help">0 — без ограничений (или лимит группы клиента).</div></div>' +
        '<div class="field"><label for="st-def-up">Скорость отдачи, Мбит/с</label>' +
          '<input class="input" id="st-def-up" name="default_speed_up_mbps" type="number" min="0" max="1000000" step="1" inputmode="numeric" value="' + esc(val('default_speed_up_mbps', '0')) + '">' +
          '<div class="field-help">0 — без ограничений (или лимит группы клиента).</div></div>' +
        '<div class="field"><label for="st-def-traffic">Лимит трафика, ГБ</label>' +
          '<input class="input" id="st-def-traffic" name="default_traffic_limit_gb" type="number" min="0" step="1" inputmode="numeric" value="' + esc(val('default_traffic_limit_gb', '0')) + '">' +
          '<div class="field-help">0 — без лимита. Указывается в гигабайтах (1 ГБ = 1024 МБ).</div></div>' +
        '<div class="field"><label for="st-def-expiry">Срок действия, дней</label>' +
          '<input class="input" id="st-def-expiry" name="default_expiry_days" type="number" min="0" step="1" inputmode="numeric" value="' + esc(val('default_expiry_days', '0')) + '">' +
          '<div class="field-help">0 — бессрочно. Отсчитывается от даты создания клиента.</div></div>' +
        '<div class="field span-2"><label for="st-def-group">Группа по умолчанию</label>' +
          '<select class="select" id="st-def-group" name="default_group_id">' + optionsHTML(groupOpts, groupId) + '</select>' +
          '<div class="field-help">Клиент, созданный без явного выбора группы, попадает в эту группу и наследует её лимиты скорости.</div></div>' +
      '</div>' +
    '</section>' +

    '<section class="card settings-section">' +
      '<div class="card-head"><div><div class="card-title">Дополнительно</div><div class="card-sub">Доступ к панели и поддержка SSTP</div></div></div>' +
      '<div class="settings-grid">' +
        '<div class="field span-2"><div class="field-label">Доступ по IP</div>' +
          checkboxHTML('st-allow-ip', 'allow_ip_admin', on('allow_ip_admin'), 'Разрешить вход в панель по IP-адресу') +
          '<div class="field-help" style="padding-left:50px">Если выключено, панель рассчитана на открытие только по доменам из раздела «Домены».</div></div>' +
        '<div class="field span-2"><div class="field-label">SSTP</div>' +
          checkboxHTML('st-sstp', 'sstp_backend_enabled', on('sstp_backend_enabled'), 'Включить бэкенд SSTP') +
          '<div class="field-help" style="padding-left:50px">Разрешает создавать SSTP-инбаунды (порт 8444/tcp, TLS). На ноде должен быть установлен <code>sstpd</code>. Трафик SSTP не шейпится и не учитывается в статистике.</div></div>' +
      '</div>' +
    '</section>' +

    '<div class="save-bar"><span class="muted">Изменения вступают в силу сразу после сохранения.</span>' +
      '<button type="submit" class="btn btn-primary" id="settings-save">' + icon('check') + 'Сохранить настройки</button></div>' +
  '</form>' +

  '<section class="card settings-section" style="margin-top:16px;margin-bottom:0">' +
    '<div class="card-head"><div><div class="card-title">О панели</div><div class="card-sub">Только для просмотра — эти значения вычисляются панелью</div></div></div>' +
    '<div class="about-list">' +
      aboutItem('Версия', s.version || '—', 'Версия скопирована') +
      aboutItem('Адрес панели', s.panel_base_url, 'Адрес панели скопирован') +
      aboutItem('Адрес подписок', s.sub_base_url, 'Адрес подписок скопирован') +
    '</div>' +
  '</section>';
}

function bindSettingsForm() {
  var form = document.getElementById('settings-form');
  if (!form) return;
  var errEl = document.getElementById('settings-error');
  function fail(message, fieldName) {
    showFormError(errEl, message);
    try { errEl.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); } catch (e) { /* ignore */ }
    if (fieldName && form.elements[fieldName]) form.elements[fieldName].focus();
  }

  form.addEventListener('submit', function (ev) {
    ev.preventDefault();
    showFormError(errEl, '');
    var el = form.elements;
    var panelName = el.panel_name.value.trim();
    var subTitle = el.sub_title.value.trim();
    var panelUrl = el.panel_base_url.value.trim();
    var subUrl = el.sub_base_url.value.trim();
    var publicIp = el.server_public_ip.value.trim();
    var acmeEmail = el.acme_email.value.trim();

    if (!panelName) { fail('Укажите название панели.', 'panel_name'); return; }
    if (panelName.length > 40) { fail('Название панели не должно превышать 40 символов.', 'panel_name'); return; }
    var urlRe = /^https?:\/\/[^\s\/?#]+[^\s]*$/i;
    if (panelUrl && !urlRe.test(panelUrl)) { fail('Базовый адрес панели должен быть корректным URL, например https://panel.example.com.', 'panel_base_url'); return; }
    if (subUrl && !urlRe.test(subUrl)) { fail('Базовый адрес подписок должен быть корректным URL, например https://sub.example.com.', 'sub_base_url'); return; }
    if (acmeEmail && !/^[^\s@]+@[^\s@]+$/.test(acmeEmail)) { fail('Укажите корректный email для ACME.', 'acme_email'); return; }
    if (publicIp && !/^[0-9a-fA-F:.]{3,45}$/.test(publicIp)) { fail('Публичный IP-адрес указан некорректно.', 'server_public_ip'); return; }

    var intFields = [
      ['default_speed_down_mbps', 'Скорость скачивания по умолчанию', 0, 1000000],
      ['default_speed_up_mbps', 'Скорость отдачи по умолчанию', 0, 1000000],
      ['default_traffic_limit_gb', 'Лимит трафика по умолчанию', 0, 1e9],
      ['default_expiry_days', 'Срок действия по умолчанию', 0, 36500]
    ];
    var numbers = {};
    for (var i = 0; i < intFields.length; i++) {
      var f = intFields[i];
      var raw = String(el[f[0]].value).trim();
      var n = raw === '' ? 0 : Number(raw);
      if (!isFinite(n) || Math.floor(n) !== n || n < f[2] || n > f[3]) {
        fail(f[1] + ': целое число от ' + fmtInt(f[2]) + ' до ' + fmtInt(f[3]) + '.', f[0]);
        return;
      }
      numbers[f[0]] = n;
    }
    var groupId = Number(el.default_group_id.value) || 0;
    if (groupId < 0 || Math.floor(groupId) !== groupId) { fail('Некорректная группа по умолчанию.', 'default_group_id'); return; }

    var payload = {
      panel_name: panelName,
      sub_title: subTitle,
      panel_base_url: panelUrl,
      sub_base_url: subUrl,
      server_public_ip: publicIp,
      acme_email: acmeEmail,
      sub_show_stats: el.sub_show_stats.checked ? 1 : 0,
      allow_ip_admin: el.allow_ip_admin.checked ? 1 : 0,
      sstp_backend_enabled: el.sstp_backend_enabled.checked ? 1 : 0,
      default_speed_down_mbps: numbers.default_speed_down_mbps,
      default_speed_up_mbps: numbers.default_speed_up_mbps,
      default_traffic_limit_gb: numbers.default_traffic_limit_gb,
      default_expiry_days: numbers.default_expiry_days,
      default_group_id: groupId
    };

    var btn = document.getElementById('settings-save');
    setBusy(btn, true, 'Сохранение…');
    api('/settings', { method: 'PUT', body: payload }).then(function () {
      toast('Настройки сохранены', 'success');
      return refreshMe().catch(function () { /* keep previous session info */ });
    }).then(function () {
      if (!state.me) return;
      if (state.page === 'settings') render();
    }).catch(function (err) {
      setBusy(btn, false);
      if (err.handled) return;
      showFormError(errEl, err.message || 'Не удалось сохранить настройки.');
      toastError(err);
    });
  });
}

/* ---------- 6.9 Audit ---------- */

function renderAudit(main, seq) {
  main.innerHTML = loaderHTML('Загружаем журнал действий…');
  return api('/audit?limit=200').then(function (res) {
    if (isStale(seq)) return;
    state.audit = (res && res.entries) || [];
    main.innerHTML = auditPageHTML();
  });
}

function auditActionHTML(action) {
  var code = String(action || '');
  var label = AUDIT_ACTIONS[code];
  if (label) return '<span class="audit-action">' + esc(label) + '</span><code class="audit-code">' + esc(code) + '</code>';
  if (code.indexOf('agent.') === 0) return '<span class="audit-action">Агент ноды</span><code class="audit-code">' + esc(code) + '</code>';
  return '<span class="audit-action mono" style="font-weight:500">' + esc(code || '—') + '</span>';
}

function auditDetailsHTML(details) {
  var text = details === null || details === undefined ? '' : String(details);
  if (!text) return '<span class="muted">—</span>';
  var shown = text;
  if (text.charAt(0) === '{' || text.charAt(0) === '[') {
    try { shown = JSON.stringify(JSON.parse(text)); } catch (e) { shown = text; }
  }
  return '<span class="details-code">' + esc(shown) + '</span>';
}

function auditPageHTML() {
  var admin = isAdmin();
  var list = state.audit || [];
  var content;
  if (list.length) {
    content = '<div class="table-wrap"><table class="table audit-table">' +
      '<thead><tr><th>Время</th><th>Пользователь</th><th>Действие</th><th>Детали</th></tr></thead>' +
      '<tbody>' + list.map(function (e) {
        return '<tr>' +
          '<td class="td-time" title="' + esc(e.created_at ? fmtDateTime(e.created_at) : '') + '">' + esc(e.created_at ? fmtDateTime(e.created_at) : '—') + '</td>' +
          '<td><span class="cell-main">' + esc(e.actor || '—') + '</span></td>' +
          '<td>' + auditActionHTML(e.action) + '</td>' +
          '<td>' + auditDetailsHTML(e.details) + '</td>' +
        '</tr>';
      }).join('') + '</tbody>' +
    '</table></div>' +
    '<div class="table-foot">Показано записей: ' + fmtInt(list.length) + ' (не более 200 последних)</div>';
  } else {
    content = '<div class="card">' + emptyState('audit', 'Журнал пуст', admin ? 'Здесь появятся действия пользователей и агентов панели.' : 'Здесь появятся ваши действия в панели.') + '</div>';
  }
  return '<div class="page-head">' +
      '<div><div class="page-title-lg">Аудит</div><div class="page-desc">' + (admin ? 'Журнал последних действий пользователей и агентов панели.' : 'Журнал ваших последних действий в панели.') + '</div></div>' +
      '<button type="button" class="btn btn-ghost" data-action="audit-refresh">' + icon('refresh') + 'Обновить</button>' +
    '</div>' + content;
}

/* ============================================================
 * 7. Global event delegation & boot
 * ============================================================ */

var ACTIONS = {
  'reload-page': function () { render(); },
  'logout': function () { actionLogout(); },
  'open-password': function () { openPasswordModal(); },

  /* dashboard */
  'goto-client': function (el, ev) {
    if (ev) ev.preventDefault();
    var email = el.getAttribute('data-email') || '';
    state.clients.search = email;
    state.clients.status = '';
    state.clients.groupId = null;
    navigate('clients', email ? { search: email } : null);
  },

  /* clients */
  'client-create': function () { openClientForm(null); },
  'client-edit': function (el) {
    var c = findClient(el.getAttribute('data-id'));
    if (c) openClientForm(c);
  },
  'client-links': function (el) {
    var c = findClient(el.getAttribute('data-id'));
    if (c) openLinksModal(c);
  },
  'client-reset': actionClientReset,
  'client-rotate': actionClientRotate,
  'client-delete': actionClientDelete,
  'clients-refresh': function () {
    if (state.page !== 'clients') return;
    var w = document.getElementById('clients-table-wrap');
    if (w) w.classList.add('is-loading');
    loadClientsList(false);
  },
  'clients-clear-group': function () { applyClientsGroup(null); },
  'clients-reset-filters': function () {
    var f = state.clients;
    f.search = '';
    f.status = '';
    f.groupId = null;
    state.query = {};
    try { history.replaceState(null, '', buildHash('clients', {})); } catch (e) { /* ignore */ }
    var se = document.getElementById('clients-search'); if (se) se.value = '';
    var st = document.getElementById('clients-status'); if (st) st.value = '';
    var gs = document.getElementById('clients-group'); if (gs) gs.value = '';
    var ch = document.getElementById('clients-chips'); if (ch) ch.innerHTML = '';
    var w = document.getElementById('clients-table-wrap');
    if (w) w.classList.add('is-loading');
    loadClientsList(false);
  },

  /* groups */
  'group-create': function () { openGroupForm(null); },
  'group-edit': function (el) {
    var g = findById(state.groups, el.getAttribute('data-id'));
    if (g) openGroupForm(g);
  },
  'group-delete': actionGroupDelete,
  'group-clients': function (el) {
    var id = el.getAttribute('data-id');
    if (!id) return;
    state.clients.search = '';
    state.clients.status = '';
    navigate('clients', { group_id: String(id) });
  },
  'group-clients-clear': function () {
    state.clients.groupId = null;
    state.clients.search = '';
    state.clients.status = '';
    navigate('clients');
  },

  /* nodes */
  'node-create': function () { openNodeForm(null); },
  'node-edit': function (el) {
    var n = findById(state.nodes, el.getAttribute('data-id'));
    if (n) openNodeForm(n);
  },
  'node-delete': actionNodeDelete,
  'node-rotate': actionNodeRotate,
  'node-inbounds': function (el) {
    var id = el.getAttribute('data-id');
    if (id) navigate('inbounds', { node_id: String(id) });
  },
  'nodes-refresh': function () { if (state.page === 'nodes') render(); },
  'go-nodes': function () { navigate('nodes'); },

  /* inbounds */
  'inbound-create': function () { openInboundForm(null); },
  'inbound-edit': function (el) {
    var inb = findById(state.inbounds.list, el.getAttribute('data-id'));
    if (inb) openInboundForm(inb);
  },
  'inbound-delete': actionInboundDelete,
  'inbounds-refresh': function () { if (state.page === 'inbounds') render(); },

  /* domains */
  'domain-create': function () { openDomainForm(null); },
  'domain-edit': function (el) {
    var d = findById(state.domains.list, el.getAttribute('data-id'));
    if (d) openDomainForm(d);
  },
  'domain-delete': actionDomainDelete,

  /* accounts */
  'account-create': function () { openAccountForm(null); },
  'account-edit': function (el) {
    var a = findById(state.accounts, el.getAttribute('data-id'));
    if (a) openAccountForm(a);
  },
  'account-delete': actionAccountDelete,

  /* audit */
  'audit-refresh': function () { if (state.page === 'audit') render(); }
};

function setDashRangeButtons(days) {
  var btns = document.querySelectorAll('.seg-btn[data-days]');
  Array.prototype.forEach.call(btns, function (b) {
    var on = Number(b.getAttribute('data-days')) === days;
    b.classList.toggle('active', on);
    b.setAttribute('aria-pressed', on ? 'true' : 'false');
  });
}

/* Re-fetches the traffic series for the chosen range and repaints the chart card. */
function actionDashRange(el) {
  var days = Number(el.getAttribute('data-days')) || 14;
  if (days === state.dash.days || !state.dash.data) return;
  state.dash.days = days;
  var seq = state.seq;
  setDashRangeButtons(days);
  var card = document.querySelector('.chart-card');
  if (card) card.classList.add('is-loading');
  var request;
  if (days === 14) request = Promise.resolve({ series: state.dash.data.series || [] });
  else request = api('/traffic?days=' + days);
  request.then(function (res) {
    if (isStale(seq)) return;
    var cur = document.querySelector('.chart-card');
    if (!cur) return;
    cur.outerHTML = chartCardHTML((res && res.series) || [], days);
  }).catch(function (err) {
    if (isStale(seq) || err.handled) return;
    state.dash.days = 14;
    setDashRangeButtons(14);
    var cur = document.querySelector('.chart-card');
    if (cur) cur.classList.remove('is-loading');
    toastError(err);
  });
}

/* ---------- delegated listeners ---------- */

function onDocumentClick(ev) {
  var t = ev.target;
  if (!t || !t.closest) return;
  if (t.closest('#modal-root')) return; // modal root has its own handler
  var copyEl = t.closest('[data-copy]');
  if (copyEl) {
    copyText(copyEl.getAttribute('data-copy'), copyEl.getAttribute('data-copy-msg'));
    return;
  }
  var el = t.closest('[data-action]');
  if (!el) return;
  var action = el.getAttribute('data-action');
  if (action === 'dash-range') { actionDashRange(el); return; }
  var fn = ACTIONS[action];
  if (typeof fn === 'function') fn(el, ev);
}

function onDocumentChange(ev) {
  var t = ev.target;
  if (!t || !t.getAttribute) return;
  if (t.closest && t.closest('#modal-root')) return; // modal forms handle their own events
  var action = t.getAttribute('data-action');
  if (action === 'inbound-toggle') {
    if (state.page === 'inbounds' && t.type === 'checkbox') actionInboundToggle(t);
    return;
  }
  var id = t.id || '';
  if (id === 'clients-status') {
    if (state.page !== 'clients') return;
    state.clients.status = t.value;
    var w1 = document.getElementById('clients-table-wrap');
    if (w1) w1.classList.add('is-loading');
    loadClientsList(false);
    return;
  }
  if (id === 'clients-group') {
    if (state.page !== 'clients') return;
    applyClientsGroup(t.value ? Number(t.value) : null);
    return;
  }
  if (id === 'inbounds-node-filter') {
    if (state.page !== 'inbounds') return;
    var nodeId = Number(t.value) || 0;
    navigate('inbounds', nodeId ? { node_id: String(nodeId) } : null);
    return;
  }
}

/* Debounced client search: reloads only the table body. */
var clientsSearchDebounced = debounce(function (value) {
  if (state.page !== 'clients') return;
  state.clients.search = String(value || '').trim();
  var w = document.getElementById('clients-table-wrap');
  if (w) w.classList.add('is-loading');
  loadClientsList(false);
}, 300);

function onDocumentInput(ev) {
  var t = ev.target;
  if (!t || !t.id) return;
  if (t.id === 'clients-search') clientsSearchDebounced(t.value);
}

function onDocumentKeydown(ev) {
  if (ev.key === 'Escape' || ev.keyCode === 27) {
    if (modalState) {
      ev.preventDefault();
      closeModal();
    }
  }
}

function bootHTML() {
  return '<div class="boot-screen"><span class="brand-mark brand-mark-lg">' + flameSvg() + '</span><span class="spinner"></span></div>';
}

function boot() {
  initModalRoot();
  document.addEventListener('click', onDocumentClick);
  document.addEventListener('change', onDocumentChange);
  document.addEventListener('input', onDocumentInput);
  document.addEventListener('keydown', onDocumentKeydown);
  window.addEventListener('hashchange', onHashChange);
  var app = document.getElementById('app');
  if (app) app.innerHTML = bootHTML();
  api('/auth/me', { noAuthRedirect: true }).then(function (data) {
    state.me = data;
    render();
  }).catch(function (err) {
    state.me = null;
    render();
    if (err && err.status && err.status !== 401) toastError(err);
  });
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', boot);
} else {
  boot();
}
