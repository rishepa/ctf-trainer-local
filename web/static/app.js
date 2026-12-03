'use strict';

/* ------------------------------------------------------------------ utils */
const $ = (sel, el = document) => el.querySelector(sel);
const $$ = (sel, el = document) => Array.from(el.querySelectorAll(sel));

const esc = (s) =>
  String(s ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));

const norm = (s) => String(s || '').replace(/\s+/g, '');

async function api(path, opts = {}) {
  if (opts.body && typeof opts.body !== 'string') {
    opts.body = JSON.stringify(opts.body);
    opts.headers = { ...(opts.headers || {}), 'Content-Type': 'application/json' };
  }
  const res = await fetch(path, opts);
  let data = null;
  try { data = await res.json(); } catch (_) { /* ignore */ }
  if (!res.ok) {
    const msg = (data && data.error) || `HTTP ${res.status}`;
    throw new Error(msg);
  }
  return data;
}

function toast(message, kind = '') {
  const root = $('#toasts');
  const el = document.createElement('div');
  el.className = 'toast ' + kind;
  el.textContent = message;
  root.appendChild(el);
  setTimeout(() => {
    el.style.transition = 'opacity .25s, transform .25s';
    el.style.opacity = '0';
    el.style.transform = 'translateY(6px)';
    setTimeout(() => el.remove(), 260);
  }, 3200);
}

function draftKey(id) { return 'ctftrainer:draft:' + id; }

/* ------------------------------------------------------------------ state */
const S = {
  catalog: [],
  excluded: [],
  filters: { q: '', event: 'all', category: 'all', status: 'all' },
  selected: null,
  detail: null,
  tab: 'task',
  revealed: {},     // id -> {guide_html, flag, solves}
  guideMode: {},    // id -> 'full' | 'flag'
  verify: {},       // id -> {code, output, seconds, running}
  loading: false,
};

/* ------------------------------------------------------------------ init */
document.addEventListener('DOMContentLoaded', init);

async function init() {
  bindChrome();
  try {
    const st = await api('/api/state');
    S.catalog = st.challenges || [];
    S.excluded = st.excluded || [];
    $('#brand-sub').textContent = `локально · офлайн · ${st.generated || ''}`.trim();
  } catch (err) {
    $('#content').innerHTML =
      `<div class="content-inner"><div class="card"><div class="card-body">
       <h2>Не удалось загрузить каталог</h2><p>${esc(err.message)}</p>
       <p>Проверь, что сервер запущен и <code>challenges.json</code> на месте.</p>
       </div></div></div>`;
    return;
  }
  buildFilters();
  renderSidebar();
  renderProgress();
  window.addEventListener('hashchange', route);
  route();
}

function bindChrome() {
  $('#search').addEventListener('input', (e) => {
    S.filters.q = e.target.value.trim().toLowerCase();
    renderSidebar();
  });
  $('#category-filter').addEventListener('change', (e) => {
    S.filters.category = e.target.value;
    renderSidebar();
  });
  $('#status-filter').addEventListener('change', (e) => {
    S.filters.status = e.target.value;
    renderSidebar();
  });
  $('#menu-btn').addEventListener('click', () => document.body.classList.toggle('sidebar-open'));
  $('#overlay').addEventListener('click', () => document.body.classList.remove('sidebar-open'));
  $('#about-btn').addEventListener('click', () => { location.hash = '#/about'; });
  $('#reset-btn').addEventListener('click', resetProgress);

  document.addEventListener('click', (e) => {
    const btn = e.target.closest('.copy-btn');
    if (!btn) return;
    const code = btn.closest('.code-block')?.querySelector('code');
    if (!code) return;
    navigator.clipboard.writeText(code.textContent).then(
      () => toast('Скопировано', 'ok'),
      () => toast('Не удалось скопировать', 'err'),
    );
  });

  document.addEventListener('keydown', (e) => {
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName || '');
    if (e.key === 'Escape') {
      $('#modal-root').innerHTML = '';
      document.body.classList.remove('sidebar-open');
      if (typing) document.activeElement.blur();
      return;
    }
    if (typing) return;
    if (e.key === '/') {
      e.preventDefault();
      $('#search').focus();
    } else if (e.key === 'j' || e.key === 'k') {
      e.preventDefault();
      moveSelection(e.key === 'j' ? 1 : -1);
    }
  });
}

function visibleChallenges() {
  const f = S.filters;
  return S.catalog.filter((c) => {
    if (f.event !== 'all' && c.event !== f.event) return false;
    if (f.category !== 'all' && c.category !== f.category) return false;
    if (f.status === 'solved' && !c.solved) return false;
    if (f.status === 'open' && c.solved) return false;
    if (f.q) {
      const hay = `${c.title} ${c.id} ${c.event} ${c.category} ${c.flag_format}`.toLowerCase();
      if (!hay.includes(f.q)) return false;
    }
    return true;
  });
}

function moveSelection(delta) {
  const list = visibleChallenges();
  if (!list.length) return;
  const idx = list.findIndex((c) => c.id === S.selected);
  const next = list[Math.min(list.length - 1, Math.max(0, (idx < 0 ? 0 : idx + delta)))];
  if (next) location.hash = '#/c/' + encodeURIComponent(next.id);
}

/* ------------------------------------------------------------------ filters */
function buildFilters() {
  const events = [];
  for (const c of S.catalog) if (!events.includes(c.event)) events.push(c.event);

  const chips = $('#event-chips');
  chips.innerHTML = [`<button class="chip active" data-event="all">Все</button>`]
    .concat(events.map((ev) =>
      `<button class="chip" data-event="${esc(ev)}">${esc(ev)}</button>`))
    .join('');
  chips.addEventListener('click', (e) => {
    const b = e.target.closest('.chip');
    if (!b) return;
    S.filters.event = b.dataset.event;
    $$('.chip', chips).forEach((x) => x.classList.toggle('active', x === b));
    renderSidebar();
  });

  const cats = [...new Set(S.catalog.map((c) => c.category))].sort();
  $('#category-filter').innerHTML =
    `<option value="all">Все категории</option>` +
    cats.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
}

/* ------------------------------------------------------------------ sidebar */
function renderSidebar() {
  const list = $('#list');
  const items = visibleChallenges();
  if (!items.length) {
    list.innerHTML = `<div class="empty-hint">Ничего не нашлось.<br>Попробуй изменить фильтры.</div>`;
    return;
  }

  const order = [];
  for (const c of S.catalog) if (!order.includes(c.event)) order.push(c.event);

  const groups = order
    .map((ev) => [ev, items.filter((c) => c.event === ev)])
    .filter(([, arr]) => arr.length);

  list.innerHTML = groups.map(([ev, arr]) => {
    const solved = arr.filter((c) => c.solved).length;
    const rows = arr.map((c) => `
      <div class="item ${c.solved ? 'solved' : ''} ${c.id === S.selected ? 'active' : ''}"
           data-id="${esc(c.id)}" role="button" tabindex="0">
        <span class="dot"></span>
        <span>
          <span class="item-title">${esc(c.title)}</span>
          <span class="item-sub">${esc(c.category)}</span>
        </span>
        <span class="item-side">
          ${c.solved ? '<span class="solved-check" title="Решено">✓</span>' : ''}
          <span class="pts">${c.points != null ? c.points : ''}</span>
        </span>
      </div>`).join('');
    return `<div class="group-head"><span>${esc(ev || 'Без события')}</span>
            <span class="count">${solved}/${arr.length}</span></div>${rows}`;
  }).join('');

  $$('.item', list).forEach((el) => {
    const go = () => { location.hash = '#/c/' + encodeURIComponent(el.dataset.id); };
    el.addEventListener('click', go);
    el.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); }
    });
  });
}

function computeStats() {
  const total = S.catalog.length;
  const solved = S.catalog.filter((c) => c.solved).length;
  const events = {};
  for (const c of S.catalog) {
    const ev = c.event || 'Без события';
    events[ev] = events[ev] || { total: 0, solved: 0 };
    events[ev].total++;
    if (c.solved) events[ev].solved++;
  }
  return { total, solved, events };
}

function renderProgress() {
  const { total, solved, events } = computeStats();
  $('#progress-text').textContent = `${solved} / ${total}`;
  $('#progress-fill').style.width = total ? (100 * solved / total).toFixed(1) + '%' : '0%';
  $('#progress-events').innerHTML = Object.entries(events)
    .map(([ev, st]) => `<span>${esc(shortEvent(ev))} ${st.solved}/${st.total}</span>`)
    .join('');
}

function shortEvent(ev) {
  return (ev || '').replace(' (OlympPSUTI)', '').replace(' 2026', '');
}

/* ------------------------------------------------------------------ routing */
async function route() {
  const h = location.hash;
  const m = h.match(/^#\/c\/(.+)$/);
  if (m) {
    const id = decodeURIComponent(m[1]);
    await openChallenge(id);
  } else if (h === '#/about') {
    await showAbout();
  } else {
    const first = S.catalog.find((c) => !c.solved) || S.catalog[0];
    if (first) location.replace('#/c/' + encodeURIComponent(first.id));
    else $('#content').innerHTML = `<div class="content-inner"><div class="welcome"><div>
      <h2>Каталог пуст</h2><p>Добавь задания в challenges.json.</p></div></div></div>`;
  }
}

/* ------------------------------------------------------------------ challenge */
async function openChallenge(id) {
  S.selected = id;
  S.tab = 'task';
  S.detail = null;
  document.body.classList.remove('sidebar-open');
  renderSidebar();
  $('#crumbs').innerHTML = `Загрузка…`;
  $('#content').innerHTML = `<div class="welcome"><div><div class="spinner"></div><p>Открываю задание…</p></div></div>`;

  try {
    const detail = await api('/api/challenge/' + encodeURIComponent(id));
    if (S.selected !== id) return;  // пользователь уже переключился
    S.detail = detail;
  } catch (err) {
    if (S.selected !== id) return;
    S.detail = null;
    $('#content').innerHTML = `<div class="content-inner"><div class="card"><div class="card-body">
      <h2>Задание не найдено</h2><p>${esc(err.message)}</p></div></div></div>`;
    return;
  }
  renderDetail();
}

function activesolved() {
  return !!(S.detail && S.detail.solved);
}

function renderDetail() {
  const d = S.detail;
  if (!d || d.id !== S.selected) return;

  $('#crumbs').innerHTML = `<b>${esc(d.event)}</b> &nbsp;/&nbsp; ${esc(d.title)}`;

  const revealed = S.revealed[d.id];
  const guideLabel = revealed
    ? 'Райтап'
    : (d.solved ? 'Райтап' : 'Райтап <span class="lock">🔒</span>');

  const content = $('#content');
  content.innerHTML = `<div class="content-inner">
    <div class="ch-head">
      <div class="ch-title-row">
        <div style="min-width:0">
          <h1 class="ch-title">${esc(d.title)}</h1>
          <div class="badges">
            <span class="badge event">${esc(d.event)}</span>
            <span class="badge">${esc(d.category)}</span>
            ${d.points != null ? `<span class="badge pts">${d.points} баллов</span>` : ''}
            <span class="badge">${esc(d.flag_format)}</span>
            ${d.local ? '<span class="badge ok">локально / офлайн</span>' : ''}
            ${d.solved ? `<span class="badge ok">✓ решено${d.solved_at ? ' · ' + esc(shortDate(d.solved_at)) : ''}</span>` : ''}
            ${d.has_guide ? '' : '<span class="badge warn">райтап отсутствует</span>'}
          </div>
        </div>
      </div>
    </div>

    <form class="answer-bar" id="answer-form" autocomplete="off">
      <span class="flag-icon">🏴</span>
      <input id="flag-input" type="text" spellcheck="false"
             placeholder="${d.solved ? 'Задание решено — можно проверить другой ответ' : 'Вставьте флаг, например ' + esc(d.flag_format)}">
      <button class="btn primary" type="submit" id="check-btn">Проверить</button>
      <span class="answer-status ${d.solved ? 'ok' : ''}" id="answer-status">${d.solved ? '✅ Решено' : ''}</span>
    </form>

    ${revealed ? flagReward(d.id, revealed) : ''}

    <div class="tabs" id="tabs">
      <button class="tab ${S.tab === 'task' ? 'active' : ''}" data-tab="task">Условие</button>
      <button class="tab ${S.tab === 'guide' ? 'active' : ''}" data-tab="guide">${guideLabel}</button>
      <button class="tab ${S.tab === 'verify' ? 'active' : ''}" data-tab="verify">Проверка</button>
    </div>
    <div id="tab-body"></div>
  </div>`;

  const input = $('#flag-input');
  input.value = localStorage.getItem(draftKey(d.id)) || '';
  input.addEventListener('input', () => {
    localStorage.setItem(draftKey(d.id), input.value);
  });
  $('#answer-form').addEventListener('submit', (e) => {
    e.preventDefault();
    submitFlag();
  });
  $$('#tabs .tab').forEach((b) => {
    b.addEventListener('click', () => {
      S.tab = b.dataset.tab;
      $$('#tabs .tab').forEach((x) => x.classList.toggle('active', x === b));
      renderTab();
    });
  });

  renderTab();
}

function shortDate(iso) {
  if (!iso) return '';
  try {
    const d = new Date(iso);
    return d.toLocaleDateString('ru-RU', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
  } catch (_) { return iso; }
}

function flagReward(id, revealed) {
  return `<div class="flag-reward" data-flag="${esc(revealed.flag)}">
    <div>
      <div class="label">Флаг задания</div>
      <code id="reward-code">${esc(revealed.flag || '—')}</code>
    </div>
    <button class="btn small ghost" id="copy-flag" type="button">Скопировать</button>
  </div>`;
}

function renderTab() {
  const body = $('#tab-body');
  if (!body || !S.detail) return;
  const d = S.detail;
  if (S.tab === 'task') body.innerHTML = taskTab(d);
  else if (S.tab === 'guide') body.innerHTML = guideTab(d);
  else body.innerHTML = verifyTab(d);
  bindTab(d);
}

function taskTab(d) {
  const files = d.files || [];
  const rows = files.map((f) => `
    <div class="file-row">
      <div class="file-icon">${esc((f.ext || 'file').slice(0, 4))}</div>
      <div class="file-main">
        <div class="file-name">${esc(f.path)}</div>
        <div class="file-size">${esc(f.size_human)}</div>
      </div>
      <div class="file-actions">
        ${f.previewable ? `<a class="btn small ghost" href="${f.preview_url}" target="_blank" rel="noopener">Открыть</a>` : ''}
        <a class="btn small" href="${f.url}" download>Скачать</a>
      </div>
    </div>`).join('');

  return `
    <div class="md">${d.task_html}</div>

    ${files.length ? `<div class="card">
      <div class="card-head"><span>Файлы задания</span><span>${esc(d.files_total || '')}</span></div>
      <div class="card-body">${rows}</div>
    </div>` : ''}
  `;
}

function guideTab(d) {
  const revealed = S.revealed[d.id];
  if (!revealed) {
    return `<div class="spoiler-gate">
      <div class="big">${d.solved ? '🔓' : '🔒'}</div>
      <h3>Райтап и флаг скрыты</h3>
      <p>Здесь полный разбор решения и сам флаг. Открывай только если уже сдался
         или хочешь сверить свой путь после решения.</p>
      ${d.solved ? '<div class="can-solve">Задание уже решено — можно смело смотреть.</div>' : ''}
      <button class="btn danger" data-reveal="full" type="button">
        ${d.solved ? 'Открыть райтап' : 'Показать райтап (спойлер)'}
      </button>
      <button class="btn ghost" data-reveal="flag" type="button" style="margin-left:8px">
        Показать только флаг
      </button>
    </div>`;
  }

  const solves = (revealed.solves || []).length
    ? `<div class="card">
        <div class="card-head"><span>Готовые решатели</span><span>спойлер к подходу</span></div>
        <div class="card-body">${revealed.solves.map((f) => `
          <div class="file-row">
            <div class="file-icon">${esc(f.name.split('.').pop().slice(0, 4))}</div>
            <div class="file-main"><div class="file-name">${esc(f.name)}</div>
            <div class="file-size">${esc(f.size_human)}</div></div>
            <div class="file-actions"><a class="btn small ghost" href="${f.url}" target="_blank" rel="noopener">Открыть</a>
            <a class="btn small" href="${f.url}" download>Скачать</a></div>
          </div>`).join('')}</div>
      </div>`
    : '';

  if (S.guideMode[d.id] === 'flag') {
    return `<div class="card"><div class="card-body">
      <p style="color:var(--muted);margin:6px 0 14px">Показан только флаг. Полный разбор:
      <button class="btn small danger" data-reveal="full" type="button">Показать райтап</button></p>
      <div class="flag-reward" style="margin:0">
        <div><div class="label">Флаг</div><code>${esc(revealed.flag)}</code></div>
        <button class="btn small ghost" id="copy-flag" type="button">Скопировать</button>
      </div></div></div>`;
  }

  if (!revealed.guide_html) {
    return `<div class="card"><div class="card-body"><p>Райтап для этого задания не написан.</p>
      <div class="flag-reward" style="margin:0"><div><div class="label">Флаг</div>
      <code>${esc(revealed.flag)}</code></div></div></div></div>`;
  }

  return `${solves}<div class="md">${revealed.guide_html}</div>`;
}

function verifyTab(d) {
  const st = S.verify[d.id];
  const output = st
    ? (st.running
      ? '<div class="spinner" style="margin:8px 0 0"></div><span>Проверяю… иногда это занимает до минуты (докер).</span>'
      : `${esc(st.output || '')}\n\n— код ${st.code} · ${st.seconds} с`)
    : 'Проверка ещё не запускалась.';
  const cls = st && !st.running ? (st.code === 0 ? 'pass' : 'fail') : '';
  return `<div class="card">
    <div class="card-head"><span>Локальная проверка</span><span>verify.sh</span></div>
    <div class="card-body">
      <p style="color:var(--muted);font-size:13.5px;margin:8px 0 12px">
        Запускает <code>./verify.sh ${esc(d.id)}</code> — пересчитывает флаг из файлов задания.
        Зелёный результат означает, что флаг воспроизводится, а не только записан в <code>flag.txt</code>.
      </p>
      <button class="btn primary" id="run-verify" type="button" ${st && st.running ? 'disabled' : ''}>
        ${st && st.running ? 'Идёт проверка…' : 'Запустить verify.sh'}
      </button>
      <div class="verify-output ${cls}" id="verify-output">${output}</div>
    </div>
  </div>`;
}

function bindTab(d) {
  $$('[data-reveal]').forEach((b) => {
    b.addEventListener('click', () => reveal(d.id, b.dataset.reveal));
  });
  const copy = $('#copy-flag');
  if (copy) {
    copy.addEventListener('click', () => {
      const txt = $('#reward-code')?.textContent
        || $('.flag-reward code')?.textContent
        || S.revealed[d.id]?.flag || '';
      navigator.clipboard.writeText(txt).then(() => toast('Флаг скопирован', 'ok'));
    });
  }
  const run = $('#run-verify');
  if (run) run.addEventListener('click', () => runVerify(d.id));
}

/* ------------------------------------------------------------------ actions */
async function submitFlag() {
  const d = S.detail;
  if (!d) return;
  const input = $('#flag-input');
  const status = $('#answer-status');
  const btn = $('#check-btn');
  const value = input.value;
  if (!norm(value)) {
    status.className = 'answer-status err';
    status.textContent = 'Введите флаг';
    return;
  }
  btn.disabled = true;
  status.className = 'answer-status';
  status.textContent = 'Проверяю…';
  try {
    const r = await api('/api/check', { method: 'POST', body: { id: d.id, flag: value } });
    if (r.ok) {
      status.className = 'answer-status ok';
      status.textContent = r.first ? '✅ Верно! Задание отмечено решённым' : '✅ Верно';
      localStorage.removeItem(draftKey(d.id));
      markSolved(d.id);
      try {
        const rv = await api('/api/reveal', { method: 'POST', body: { id: d.id, confirm: true } });
        S.revealed[d.id] = rv;
        S.guideMode[d.id] = 'full';
      } catch (_) { /* не критично */ }
      renderDetail();
      renderProgress();
      toast(r.first ? 'Новое задание решено 🎉' : 'Флаг верный', 'ok');
    } else {
      status.className = 'answer-status err';
      status.textContent = '❌ Неверно' + (r.hint ? ' · ' + r.hint : '');
    }
  } catch (err) {
    status.className = 'answer-status err';
    status.textContent = 'Ошибка: ' + err.message;
  } finally {
    btn.disabled = false;
  }
}

function markSolved(id) {
  const c = S.catalog.find((x) => x.id === id);
  if (c && !c.solved) {
    c.solved = true;
    c.solved_at = new Date().toISOString();
  }
  if (S.detail && S.detail.id === id) {
    S.detail.solved = true;
    S.detail.solved_at = new Date().toISOString();
  }
  renderSidebar();
}

async function reveal(id, mode) {
  const ok = await confirmModal({
    title: mode === 'full' ? 'Показать райтап?' : 'Показать флаг?',
    text: mode === 'full'
      ? 'Райтап содержит полное решение и флаг. Это спойлер — открывай только если правда хочешь.'
      : 'Флаг — это ответ задания. Показывать его стоит только после того, как сдался.',
    confirm: 'Да, показать',
    danger: true,
  });
  if (!ok) return;
  try {
    const rv = await api('/api/reveal', { method: 'POST', body: { id, confirm: true } });
    S.revealed[id] = rv;
    S.guideMode[id] = mode;
    S.tab = 'guide';
    renderDetail();
  } catch (err) {
    toast('Не удалось открыть: ' + err.message, 'err');
  }
}

async function runVerify(id) {
  S.verify[id] = { running: true };
  S.tab = 'verify';
  renderDetail();
  try {
    const r = await api('/api/verify', { method: 'POST', body: { id } });
    S.verify[id] = { ...r, running: false };
    toast(r.code === 0 ? 'Проверка пройдена' : 'Проверка не прошла', r.code === 0 ? 'ok' : 'err');
  } catch (err) {
    S.verify[id] = { running: false, code: -1, output: 'Ошибка: ' + err.message, seconds: 0 };
    toast('Ошибка проверки', 'err');
  }
  if (S.detail && S.detail.id === id) {
    S.tab = 'verify';
    renderDetail();
  }
}

async function resetProgress() {
  const ok = await confirmModal({
    title: 'Сбросить прогресс?',
    text: 'Все отметки «решено» будут удалены. Файлы и райтапы останутся на месте.',
    confirm: 'Сбросить',
    danger: true,
  });
  if (!ok) return;
  try {
    await api('/api/reset', { method: 'POST', body: {} });
    S.catalog.forEach((c) => { c.solved = false; c.solved_at = null; });
    if (S.detail) { S.detail.solved = false; S.detail.solved_at = null; }
    S.revealed = {};
    renderSidebar();
    renderProgress();
    renderDetail();
    toast('Прогресс сброшен');
  } catch (err) {
    toast('Не удалось сбросить: ' + err.message, 'err');
  }
}

function confirmModal({ title, text, confirm = 'Подтвердить', danger = false }) {
  return new Promise((resolve) => {
    const root = $('#modal-root');
    root.innerHTML = `<div class="modal-backdrop">
      <div class="modal" role="dialog" aria-modal="true">
        <div class="warn-icon">${danger ? '⚠️' : 'ℹ️'}</div>
        <h3>${esc(title)}</h3>
        <p>${esc(text)}</p>
        <div class="actions">
          <button class="btn ghost" data-modal="cancel" type="button">Отмена</button>
          <button class="btn ${danger ? 'danger' : 'primary'}" data-modal="ok" type="button">${esc(confirm)}</button>
        </div>
      </div>
    </div>`;
    const close = (value) => { root.innerHTML = ''; resolve(value); };
    $$('[data-modal]', root).forEach((b) =>
      b.addEventListener('click', () => close(b.dataset.modal === 'ok')));
    root.querySelector('.modal-backdrop').addEventListener('click', (e) => {
      if (e.target.classList.contains('modal-backdrop')) close(false);
    });
    root.querySelector('[data-modal="ok"]').focus();
  });
}

/* ------------------------------------------------------------------ about */
async function showAbout() {
  S.selected = null;
  S.detail = null;
  renderSidebar();
  $('#crumbs').innerHTML = `<b>О тренажёре</b>`;
  $('#content').innerHTML = `<div class="welcome"><div><div class="spinner"></div><p>Загружаю…</p></div></div>`;
  let about = { html: '' };
  try { about = await api('/api/about'); } catch (_) { /* ignore */ }
  const { total, solved, events } = computeStats();
  const excluded = (S.excluded || []).map((e) => `
    <div class="card" style="margin:10px 0">
      <div class="card-body" style="padding:12px 16px">
        <div style="color:var(--text);font-size:13.5px;font-weight:550">${esc(e.id)}</div>
        <div style="color:var(--muted);font-size:12.5px;margin-top:3px">${esc(e.reason || '')}</div>
        ${e.flags_seen ? `<div style="color:#5f6a85;font-size:11.5px;margin-top:3px;font-family:var(--mono)">${esc(e.flags_seen)}</div>` : ''}
      </div>
    </div>`).join('');

  $('#content').innerHTML = `<div class="content-inner">
    <div class="ch-head">
      <h1 class="ch-title" style="margin-bottom:14px">О тренажёре</h1>
      <div class="about-grid">
        <div class="stat-card"><div class="n">${total}</div><div class="t">заданий в каталоге</div></div>
        <div class="stat-card"><div class="n">${solved}</div><div class="t">решено</div></div>
        <div class="stat-card"><div class="n">${Object.keys(events).length}</div><div class="t">событий / CTF</div></div>
        <div class="stat-card"><div class="n">${(S.excluded || []).length}</div><div class="t">исключено (с причинами)</div></div>
      </div>
      <div class="badges" style="margin:8px 0 4px">
        ${Object.entries(events).map(([ev, st]) =>
          `<span class="badge">${esc(shortEvent(ev))} · ${st.solved}/${st.total}</span>`).join('')}
      </div>
    </div>
    <div class="md">${about.html}</div>
    ${excluded ? `<h2 style="margin-top:30px">Что не вошло и почему</h2>${excluded}` : ''}
  </div>`;
}
