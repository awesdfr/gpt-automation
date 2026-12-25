/* paycore 控制台 —— 视图分区常驻 + 局部更新 + SSE 日志。
   设计目标：切页零等待（DOM 不重建）、请求去重合并、只改变化的那一块。 */
(() => {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const money = (minor, cur) => {
    if (minor === null || minor === undefined || minor === '') return '—';
    const zero = ['CLP', 'JPY', 'KRW', 'VND'].includes((cur || '').toUpperCase());
    const n = Number(minor);
    return zero ? `${n.toLocaleString()} ${cur}` : `${(n / 100).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })} ${cur}`;
  };
  const bytes = (n) => {
    n = Number(n || 0);
    if (!n) return '0 B';
    const u = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return `${n.toFixed(n >= 10 || i === 0 ? 0 : 1)} ${u[i]}`;
  };
  const ts = (v) => (v ? new Date(v * 1000).toLocaleString('zh-CN', { hour12: false }) : '—');
  const ago = (v) => {
    if (!v) return '从未';
    const d = Math.max(0, Date.now() / 1000 - v);
    if (d < 60) return `${d | 0}s 前`;
    if (d < 3600) return `${(d / 60) | 0}m 前`;
    if (d < 86400) return `${(d / 3600) | 0}h 前`;
    return `${(d / 86400) | 0}d 前`;
  };
  const secs = (v) => (v ? `${(v / 1000).toFixed(v < 10000 ? 1 : 0)}s` : '—');

  /* ---------------------------------------------------------- 反馈层 */
  const bar = $('#bar');
  let barTimer = null;
  function progress(on) {
    if (on) {
      clearTimeout(barTimer);
      bar.style.opacity = '1';
      bar.style.width = '65%';
    } else {
      bar.style.width = '100%';
      barTimer = setTimeout(() => { bar.style.opacity = '0'; bar.style.width = '0'; }, 220);
    }
  }
  function toast(msg, kind = 'ok', ms = 4200) {
    const el = document.createElement('div');
    el.className = kind;
    el.textContent = msg;
    $('#toast').appendChild(el);
    setTimeout(() => el.remove(), ms);
  }

  /* ---------------------------------------------------------- 请求层 */
  const inflightGet = new Map();
  async function request(method, url, body, { silent = false, retry = true } = {}) {
    const opts = { method, headers: {}, credentials: 'same-origin' };
    if (body !== undefined) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
    if (!silent) progress(true);
    try {
      let resp;
      try {
        resp = await fetch(url, opts);
      } catch (err) {
        // 幂等读取遇到网络抖动时自动重试一次
        if (!retry || method !== 'GET') throw err;
        await new Promise((r) => setTimeout(r, 400));
        resp = await fetch(url, opts);
      }
      if (resp.status === 401) { showLogin(); throw new Error('未登录'); }
      const text = await resp.text();
      let data = null;
      try { data = text ? JSON.parse(text) : null; } catch { data = { detail: text }; }
      if (!resp.ok) throw new Error((data && (data.detail || data.message)) || `HTTP ${resp.status}`);
      return data;
    } finally {
      if (!silent) progress(false);
    }
  }
  const api = {
    get(url, opts) {
      // 同一 URL 的并发 GET 合并成一次请求
      if (inflightGet.has(url)) return inflightGet.get(url);
      const p = request('GET', url, undefined, opts).finally(() => inflightGet.delete(url));
      inflightGet.set(url, p);
      return p;
    },
    post: (u, b, o) => request('POST', u, b ?? {}, o),
    put: (u, b, o) => request('PUT', u, b ?? {}, o),
    del: (u, o) => request('DELETE', u, undefined, o),
  };

  async function withBusy(btn, fn) {
    if (!btn || btn.disabled) return;
    btn.disabled = true;
    btn.classList.add('busy');
    try { return await fn(); }
    catch (e) { toast(e.message, 'bad', 7000); }
    finally { btn.disabled = false; btn.classList.remove('busy'); }
  }

  /* ---------------------------------------------------------- 状态 */
  const state = {
    view: 'overview',
    domains: [], countries: [],
    tasks: { rows: [], sig: '', filter: { status: '', search: '' }, limit: 60 },
    taskRefs: null,
    drawer: { taskId: null, es: null, buffer: [], flush: null, offset: 0 },
    summaryTimer: null,
  };

  const VIEWS = {};
  const viewState = {};
  const inflightLoad = {};

  function ensureView(key) {
    if (viewState[key]) return viewState[key];
    const sec = document.createElement('section');
    sec.className = 'view';
    sec.dataset.v = key;
    $('#views').appendChild(sec);
    const refs = VIEWS[key].build(sec);
    viewState[key] = { el: sec, refs, at: 0 };
    return viewState[key];
  }

  async function refresh(key, { force = false } = {}) {
    const def = VIEWS[key];
    if (!def) return;
    const st = viewState[key];
    if (!st) return;
    if (inflightLoad[key]) return inflightLoad[key];
    if (!force && st.at && Date.now() - st.at < def.ttl) return;
    inflightLoad[key] = (async () => {
      try {
        await def.load(st);
        st.at = Date.now();
      } catch (e) {
        if (def.onError !== false) toast(`${def.title}加载失败：${e.message}`, 'bad', 6000);
      } finally {
        delete inflightLoad[key];
      }
    })();
    return inflightLoad[key];
  }

  async function show(key, { force = true } = {}) {
    state.view = key;
    $$('#nav button').forEach((b) => b.classList.toggle('on', b.dataset.view === key));
    const def = VIEWS[key];
    $('#viewTitle').textContent = def.title;
    $('#viewSub').textContent = def.sub || '';
    $('#viewTools').innerHTML = '';
    const st = ensureView(key);
    $$('#views .view').forEach((s) => s.classList.toggle('on', s.dataset.v === key));
    def.tools?.(st);
    // 有缓存先显示（DOM 已常驻），再后台刷新
    refresh(key, { force: force || !st.at });
  }

  /* ---------------------------------------------------------- 侧栏 */
  async function refreshSummary() {
    try {
      const d = await api.get('/api/summary', { silent: true });
      $('#sf-active').textContent = String(d.active);
      $('#sf-proxy').textContent = `${d.proxies.healthy}/${d.proxies.total}`;
      $('#sf-tasks').textContent = String(d.stats.total ?? 0);
    } catch { /* 静默 */ }
  }

  /* ---------------------------------------------------------- 登录 */
  function showLogin() { $('#login').style.display = 'grid'; $('#app').classList.remove('on'); }
  function showApp() { $('#login').style.display = 'none'; $('#app').classList.add('on'); }

  $('#loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('#loginErr').textContent = '';
    const btn = e.target.querySelector('button');
    btn.disabled = true;
    btn.classList.add('busy');
    try {
      await api.post('/api/login', { password: $('#loginPwd').value });
      $('#loginPwd').value = '';
      showApp();
      boot();
    } catch (err) {
      $('#loginErr').textContent = err.message;
    } finally {
      btn.disabled = false;
      btn.classList.remove('busy');
    }
  });

  $('#btnLogout').addEventListener('click', async () => {
    try { await api.post('/api/logout'); } catch { /* ignore */ }
    location.reload();
  });

  $$('#nav button').forEach((b) => b.addEventListener('click', () => show(b.dataset.view)));

  /* ================================================================ 总览 */
  VIEWS.overview = {
    title: '总览',
    sub: 'paycore 协议库 · ProxyGateway 动态出口 · 卡台',
    ttl: 5000,
    tools(st) {
      const box = $('#viewTools');
      box.innerHTML = '<button class="btn sm" id="ov-refresh">刷新</button>';
      $('#ov-refresh').onclick = (e) => withBusy(e.target, () => refresh('overview', { force: true }));
    },
    build(sec) {
      sec.innerHTML = `
        <div class="grid g4" id="ov-kpi"></div>
        <div class="card" style="margin-top:14px"><h3>运行就绪度 <span class="tag" id="ov-ready-tag">检查中</span></h3>
          <div id="ov-ready"><div class="empty">检查中…</div></div></div>
        <div id="ov-warn"></div>
        <div class="grid g2" style="margin-top:14px">
          <div class="card"><h3>运行中</h3><div id="ov-running"><div class="empty">加载中…</div></div></div>
          <div class="card"><h3>最近动态</h3><div id="ov-events" style="max-height:340px;overflow:auto"><div class="empty">加载中…</div></div></div>
        </div>
        <div class="card" style="margin-top:14px"><h3>链路状态</h3><div class="kv" id="ov-chain"></div></div>`;
      return {
        kpi: $('#ov-kpi', sec), warn: $('#ov-warn', sec), running: $('#ov-running', sec),
        events: $('#ov-events', sec), chain: $('#ov-chain', sec),
        ready: $('#ov-ready', sec), readyTag: $('#ov-ready-tag', sec),
      };
    },
    async load(st) {
      const [d, ready] = await Promise.all([
        api.get('/api/overview', { silent: true }),
        api.get('/api/readiness', { silent: true }).catch(() => null),
      ]);
      const s = d.stats || {};
      st.refs.kpi.innerHTML = [
        kpi('任务总数', s.total || 0, `成功 ${s.completed || 0} · 失败 ${s.failed || 0}`),
        kpi('待人工验证', s.manual_review || 0, '3DS / hCaptcha', 'var(--amber)'),
        kpi('出口健康', `${d.proxies.healthy}/${d.proxies.total}`, `已测活 ${d.proxies.checked} 条`),
        kpi('执行中', d.queues.active, `并发上限 ${d.queues.concurrency}`),
      ].join('');

      const missing = (d.modules && d.modules.missing) || [];
      st.refs.warn.innerHTML = [
        d.initial_password ? `<div class="card" style="border-color:rgba(245,165,36,.35)">
          <h3>首次登录口令 <span class="tag">请尽快修改</span></h3>
          <div class="mono" style="font-size:16px;color:var(--amber)">${esc(d.initial_password)}</div></div>` : '',
        missing.length ? `<div class="card" style="border-color:rgba(255,95,109,.35)"><h3>模块缺失</h3>
          ${missing.map((m) => `<div class="mono dim">${esc(m.domain)} → ${esc(m.path)}</div>`).join('')}</div>` : '',
      ].join('');

      st.refs.running.innerHTML = (d.running || []).length
        ? d.running.map((r) => `<div class="row" style="justify-content:space-between;padding:7px 0;border-bottom:1px solid var(--line-soft)">
            <span class="mono">${esc(r.task_id)}</span>
            <span class="tiny dim">${esc(r.domain)} · 已运行 ${((Date.now() / 1000 - r.started_at) | 0)}s</span></div>`).join('')
        : '<div class="empty">当前没有执行中的任务</div>';

      st.refs.events.innerHTML = (d.events || []).map((e) => `<div class="row" style="justify-content:space-between;gap:10px;padding:6px 0;border-bottom:1px solid var(--line-soft)">
          <span class="tiny" style="flex:3">${esc(e.message)}</span>
          <span class="tiny dim" style="flex:1;text-align:right">${esc(e.task_id || '系统')} · ${ago(e.created_at)}</span></div>`).join('')
        || '<div class="empty">暂无记录</div>';

      st.refs.chain.innerHTML = `
        <span>模块根目录</span><b>${esc(d.modules.root)}</b>
        <span>代理池模板</span><b>${esc(d.modules.proxy_config || '未生成')}</b>
        <span>控制台版本</span><b>${esc(d.version)}</b>`;

      if (ready) renderReadiness(st.refs, ready);
    },
  };

  function renderReadiness(refs, ready) {
    const tone = { ok: 'var(--jade)', warn: 'var(--amber)', fail: 'var(--rose)' };
    const label = { ok: '就绪', warn: '待补', fail: '缺' };
    const dot = (lv) => `<span style="display:inline-block;width:7px;height:7px;border-radius:50%;background:${tone[lv]};box-shadow:0 0 8px ${tone[lv]}"></span>`;
    refs.readyTag.textContent = ready.ok ? '可运行' : `阻塞 ${ready.blocking.length} 项`;
    refs.readyTag.style.color = ready.ok ? 'var(--jade)' : 'var(--rose)';
    refs.ready.innerHTML = `<div style="display:grid;gap:8px">${ready.items.map((it) => `
      <div style="display:flex;gap:10px;align-items:flex-start;padding:8px 10px;border:1px solid var(--line-soft);border-radius:9px;background:${it.level === 'fail' ? 'rgba(255,95,109,.06)' : 'transparent'}">
        <span style="margin-top:6px">${dot(it.level)}</span>
        <div style="flex:1;min-width:0">
          <div style="display:flex;gap:8px;align-items:baseline;flex-wrap:wrap">
            <b style="font-weight:600">${esc(it.title)}</b>
            <span class="tiny" style="color:${tone[it.level]}">${label[it.level]}</span>
            <span class="tiny dim">${esc(it.detail)}</span>
          </div>
          ${it.fix ? `<div class="tiny" style="margin-top:4px;color:var(--text-dim)">→ ${esc(it.fix)}</div>` : ''}
          ${(it.problems || []).map((p) => `<div class="tiny" style="margin-top:3px;color:var(--amber)">· ${esc(p)}</div>`).join('')}
        </div>
      </div>`).join('')}</div>
      <div class="tiny dim" style="margin-top:10px">检查时间 ${new Date(ready.checked_at * 1000).toLocaleTimeString('zh-CN', { hour12: false })}（缓存 60 秒，刷新即可重查）</div>`;
  }

  function kpi(k, v, m, color = 'var(--text)') {
    return `<div class="kpi"><div class="k">${esc(k)}</div>
      <div class="v" style="color:${color}">${esc(v)}</div><div class="m">${esc(m)}</div></div>`;
  }

  /* ================================================================ 新建任务 */
  VIEWS.new = {
    title: '新建任务',
    sub: '创建即绑定出口；未选卡时按汇率即时开卡（成功即销卡）',
    ttl: 20000,
    onError: false,
    build(sec) {
      sec.innerHTML = `
        <div class="grid g2">
          <div class="card">
            <h3>任务参数 <span class="tag">stdin JSON</span></h3>
            <label class="f"><span>业务域</span><select id="f-domain"></select><span class="hint" id="h-domain"></span></label>
            <div id="f-fields"></div>
            <div id="f-pay-blocks">
            <label class="f"><span>账号 session</span><select id="f-account"></select></label>
            <label class="f hide" id="wrap-session"><span>手动粘贴 session JSON</span>
              <textarea id="f-session" placeholder='{"accessToken":"...","sessionToken":"...","user":{"email":"..."},"account":{"id":"..."}}'></textarea></label>
            <label class="f"><span>支付卡</span><select id="f-card"></select></label>
            <label class="f" style="display:flex;gap:9px;align-items:flex-start">
              <input type="checkbox" id="f-auto-card" checked style="width:auto;margin-top:3px">
              <span>未选卡时自动开卡（卡台）<span class="hint">
                <span id="f-card-rule">按授权金额换算开卡额度（换算规则见「设置 → 开卡与销卡策略」）；</span>
                支付成功后自动销卡。
              </span></span>
            </label>
            <div id="wrap-manual-card" class="hide">
              <div class="row">
                <label class="f"><span>卡号</span><input type="text" id="f-number" placeholder="4111 1111 1111 1111"></label>
                <label class="f" style="flex:0 0 84px"><span>月</span><input type="number" id="f-month" min="1" max="12"></label>
                <label class="f" style="flex:0 0 104px"><span>年</span><input type="number" id="f-year" min="2024" max="2099"></label>
                <label class="f" style="flex:0 0 92px"><span>CVV</span><input type="text" id="f-cvv"></label>
              </div>
            </div>
            <label class="f"><span>出口代理</span><select id="f-proxy"></select>
              <span class="hint">留空则创建时自动匹配一条可用出口并绑定</span></label>
            </div>
            <div id="f-register-note" class="hide tiny dim"
                 style="border:1px solid var(--line);border-radius:8px;padding:10px 12px;margin-bottom:12px">
              注册任务由注册子系统自行处理邮箱与出口，<b>不需要</b>账号 session、支付卡和出口绑定。
            </div>
            <div class="row" style="margin-top:4px">
              <button class="btn primary" id="btnSubmit" style="flex:2">下发任务</button>
              <button class="btn" id="btnPreview" style="flex:1">校验金额</button>
            </div>
            <div id="guardOut" class="tiny" style="margin-top:10px;min-height:18px"></div>
          </div>
          <div class="card">
            <h3>投递预览 <span class="tag">脱敏</span></h3>
            <div class="log" id="previewBox" style="max-height:520px">选好后点「校验金额」查看授权额与开卡额度算式。</div>
          </div>
        </div>`;
      const refs = {
        domain: $('#f-domain', sec), fields: $('#f-fields', sec), hint: $('#h-domain', sec),
        account: $('#f-account', sec), card: $('#f-card', sec), proxy: $('#f-proxy', sec),
        wrapSession: $('#wrap-session', sec), wrapCard: $('#wrap-manual-card', sec),
        guard: $('#guardOut', sec), preview: $('#previewBox', sec),
      };
      refs.domain.addEventListener('change', () => renderFields(refs));
      refs.account.addEventListener('change', () => refs.wrapSession.classList.toggle('hide', !!refs.account.value));
      refs.card.addEventListener('change', () => refs.wrapCard.classList.toggle('hide', !!refs.card.value));
      // 委托绑定一次：字段区每次重渲染都不需要重新挂监听
      refs.fields.addEventListener('input', () => { refs.guard.textContent = ''; });
      refs.fields.addEventListener('change', () => { refs.guard.textContent = ''; });
      $('#btnPreview', sec).onclick = (e) => withBusy(e.target, () => runPreview(refs));
      $('#btnSubmit', sec).onclick = (e) => withBusy(e.target, () => runSubmit(refs));
      return refs;
    },
    async load(st) {
      const [meta, accounts, cards, proxies] = await Promise.all([
        api.get('/api/domains'),
        api.get('/api/accounts'),
        api.get('/api/cards'),
        api.get('/api/proxies'),
      ]);
      const refs = st.refs;
      state.domains = meta.domains;
      state.countries = meta.countries;
      const keepDomain = refs.domain.value;
      refs.domain.innerHTML = meta.domains.map((d) => `<option value="${esc(d.key)}">${esc(d.title)} · ${esc(d.queue)}</option>`).join('');
      if (keepDomain) refs.domain.value = keepDomain;
      refs.account.innerHTML = '<option value="">（不选择，改用手动粘贴）</option>'
        + accounts.accounts.map((a) => `<option value="${a.id}">#${a.id} ${esc(a.name || a.email || a.session_email || '')}</option>`).join('');
      refs.card.innerHTML = '<option value="">（不选择：按设置自动开卡或手动输入）</option>'
        + cards.cards.map((c) => `<option value="${c.id}">#${c.id} ${esc(c.label || c.masked)} ${esc(c.masked)}</option>`).join('');
      // 出口分三档：自动 / 动态（按国家从池里取，可轮换）/ 静态（专线，用完不复用）
      refs.proxy.innerHTML =
        '<option value="">自动匹配（创建时绑定一条可用出口）</option>'
        + '<option value="__dynamic__">动态 IP（按账单国家从出口池取，可轮换）</option>'
        + '<option value="__static__">静态 IP（专线，分配后不再复用）</option>'
        + '<optgroup label="指定某条出口（手动钉死）">'
        + proxies.proxies.map((p) => `<option value="${p.id}">#${p.id} ${esc(p.label)} ${esc(p.exit_ip || '')} ${esc(p.kind === 'static' ? '[静态]' : '')}</option>`).join('')
        + '</optgroup>';
      renderFields(refs);
    },
  };

  function currentDomain(refs) { return state.domains.find((d) => d.key === refs.domain.value); }

  function renderFields(refs) {
    const d = currentDomain(refs);
    if (!d) return;
    refs.hint.textContent = d.description;
    const isRegister = d.queue === 'register';

    // 注册域不涉及支付：隐藏 session / 卡 / 出口整块，并给出说明
    const pay = $('#f-pay-blocks');
    if (pay) pay.classList.toggle('hide', isRegister);
    const note = $('#f-register-note');
    if (note) note.classList.toggle('hide', !isRegister);
    if (isRegister) {
      // 顺带清掉可能残留的选择，避免误认为会绑定
      refs.account.value = '';
      refs.card.value = '';
      refs.proxy.value = '';
    }

    refs.fields.innerHTML = d.fields.filter((f) => f.type !== 'account' && f.type !== 'card').map((f) => {
      if (f.type === 'select') {
        return `<label class="f"><span>${esc(f.label)}</span><select data-f="${esc(f.name)}">
          ${f.options.map((o) => `<option value="${esc(o.value)}"${o.value === f.default ? ' selected' : ''}>${esc(o.label)}</option>`).join('')}
        </select>${f.hint ? `<span class="hint">${esc(f.hint)}</span>` : ''}</label>`;
      }
      if (f.type === 'text') {
        return `<label class="f"><span>${esc(f.label)}</span><input type="text" data-f="${esc(f.name)}" value="${esc(f.default || '')}">
          ${f.hint ? `<span class="hint">${esc(f.hint)}</span>` : ''}</label>`;
      }
      return `<label class="f"><span>${esc(f.label)}</span><input type="number" data-f="${esc(f.name)}" value="${esc(f.default)}"
        ${f.min !== undefined ? `min="${f.min}"` : ''} ${f.max ? `max="${f.max}"` : ''} step="${f.step || 1}">
        ${f.hint ? `<span class="hint">${esc(f.hint)}</span>` : ''}</label>`;
    }).join('');
  }

  function collectParams(refs) {
    const params = {};
    $$('[data-f]', refs.fields).forEach((el) => {
      params[el.dataset.f] = el.type === 'number' ? Number(el.value) : el.value;
    });
    // 注册域不带支付相关参数（后端也是独立分支，这里保持前后端一致）
    const d = currentDomain(refs);
    if (d && d.queue === 'register') return params;

    if (refs.account.value) params.account_id = Number(refs.account.value);
    const session = $('#f-session').value.trim();
    if (session) params.session_json = session;
    if (refs.card.value) params.card_id = Number(refs.card.value);
    else if ($('#f-auto-card').checked) params.auto_open_card = true;
    else {
      params.card_number = $('#f-number').value;
      params.exp_month = Number($('#f-month').value);
      params.exp_year = Number($('#f-year').value);
      params.cvv = $('#f-cvv').value;
    }
    const pv = refs.proxy.value;
    if (pv === '__dynamic__') params.outlet_mode = 'dynamic';
    else if (pv === '__static__') params.outlet_mode = 'static';
    else if (pv) params.proxy_id = Number(pv);
    return params;
  }

  async function runPreview(refs) {
    const out = await api.post('/api/authorize', { domain: refs.domain.value, params: collectParams(refs) });
    if (!out.ok) {
      refs.guard.innerHTML = `<span style="color:var(--rose)">护栏杆拦截：${esc(out.error)}</span>`;
      return;
    }
    const est = out.card_estimate || {};
    const pending = Boolean(out.pending);        // 账单国家=自动：币种与金额要等出口分配
    const pays = pending || Number(out.minor) > 0;   // 注册域 minor=0，不涉及支付
    const lines = [
      `业务域      ${refs.domain.value}`,
      pending ? '授权金额    待定（提交后按出口所在国家计算）'
              : `授权金额    ${out.display}  (minor=${out.minor})`,
      `币种/国家   ${out.currency || '待定'} / ${out.country}`,
      `套餐 API    ${out.plan_api}`,
    ];
    if (pending) {
      lines.push('', '账单国家为「自动」：提交时先分配 PH / EG / CL 的出口，',
                     '再按出口所在国家确定币种与授权金额，所以这里给不出精确报价。');
    } else if (!pays) {
      lines.push('', '该业务域不涉及支付，无需开卡与出口绑定。');
    } else if (est.ok) {
      lines.push('', `按汇率开卡  ${est.amount} ${est.currency}`, `            ${est.note}`);
    } else if (est.error) {
      lines.push('', `开卡额度估算不可用：${est.error}`);
    }
    refs.guard.innerHTML = `<span style="color:var(--jade)">护栏杆通过</span> · ${esc(out.display)}`
      + (pays && est.ok ? ` · 开卡 ${esc(est.amount)} ${esc(est.currency)}` : '');
    refs.preview.textContent = lines.join('\n');
  }

  async function runSubmit(refs) {
    const out = await api.post('/api/tasks', { domain: refs.domain.value, params: collectParams(refs), auto_start: true });
    const bits = [out.task_id];
    if (out.proxy && out.proxy.proxy_id) bits.push(`出口 #${out.proxy.proxy_id} ${out.proxy.proxy_exit_ip || ''}`);
    if (out.card && out.card.card_masked) bits.push(`卡 ${out.card.card_masked}`);
    if (out.card_calc && out.card_calc.ok) bits.push(`开卡 ${out.card_calc.amount} ${out.card_calc.currency}`);
    toast('任务已下发：' + bits.join(' · '), 'ok', 9000);
    // 任务库变了：让列表与侧栏过期，切过去即是最新
    state.tasks.sig = '';
    viewState.tasks && (viewState.tasks.at = 0);
    refreshSummary();
    openDrawer(out.task_id);
  }

  /* ---------------------------------------------------------- 账号健康判据
     两个页面（账号 session / 账号池）共用同一套判据，数字才会一致。

     唯一权威是套餐检测的 plan_state —— 那是直连 ChatGPT 查到的结论。
     pool_state 只是池维护自己的旧快照，判据是"有 sessionToken 就算可用"，
     而实测 80 个账号里 75 个已被 OpenAI 停用、ST 却仍然齐全（4120 字符）。
     ST 存在 ≠ 账号能用。                                              */
  const HEALTH_LABEL = {
    ok: ['可用', 'ok'],
    deactivated: ['已停用', 'bad'],
    token_invalid: ['AT失效', 'unk'],
    network_failed: ['待复检', 'unk'],
    no_credential: ['无凭据', 'bad'],
  };

  function healthOf(x) {
    const hit = HEALTH_LABEL[(x && x.plan_state) || ''];
    if (hit) return hit;
    return (x && x.has_st) ? ['未检测', 'unk'] : ['无凭据', 'bad'];
  }

  function planPill(x) {
    if (!x || !x.plan_type) return '<span class="dim">—</span>';
    const cls = x.plan_type === 'free' ? 'unk' : 'ok';
    const state = x.plan_state || '';
    const badge = !x.plan_checked_at ? ['未检测', 'unk']
      : (state === 'ok' ? ['实时', 'ok'] : ['检测失败', 'bad']);
    const tip = [
      x.plan_checked_at ? `检测于 ${x.plan_checked_at}` : '从未检测，当前值是注册快照',
      (x.plan_snapshot && x.plan_snapshot !== x.plan_type) ? `注册快照 ${x.plan_snapshot}` : '',
      (state && state !== 'ok') ? `状态 ${state}` : '',
      x.plan_error || '',
    ].filter(Boolean).join(' · ');
    return `<span class="pill ${cls}" title="${esc(tip)}">${esc(x.plan_type)}</span>`
      + ` <span class="pill ${badge[1]}" title="${esc(tip)}">${badge[0]}</span>`;
  }

  /* ---------------------------------------------------------- 池维护（并入账号页）
     池维护原本是独立页面，但它的账号明细与「账号」页完全重复、判据也已统一，
     所以并成账号页里的一块：库存条 + 维护按钮 + 折叠的池配置 + 维护进度。 */
  let poolJobTimer = null;

  function poolStockLine(d) {
    const mailWarn = d.email_available < d.min_email;
    const gapTxt = d.needs_refill ? `缺 ${d.gap} 个` : '库存充足';
    return `<span class="pill ${d.needs_refill ? 'bad' : 'ok'}">可用 ${d.usable} / ${d.target}</span> `
      + `<span class="tiny" ${d.needs_refill ? 'style="color:var(--amber)"' : 'class="dim"'}>${gapTxt}</span>`
      + ` <span class="dim">·</span> `
      + `<span class="pill ${mailWarn ? 'bad' : 'unk'}" title="补号用的邮箱素材，保留下限 ${d.min_email}">邮箱素材 ${d.email_available}</span>`
      + ` <span class="dim">·</span> `
      + `<span class="tiny dim">探测批次 ${d.probe_batch} · `
      + `自动维护${d.auto_maintain ? `每 ${d.interval_minutes} 分钟` : '已关闭'}</span>`;
  }

  function renderPoolJob(refs, job) {
    if (!refs || !refs.poolJob) return;
    if (!job || (!job.running && !job.stage)) {
      refs.poolTag.textContent = '空闲';
      refs.poolJob.textContent = '没有正在运行的维护任务';
      return;
    }
    const label = { starting: '启动中', probing: '探测中', refilling: '补号中',
                    done: '已完成', failed: '失败' }[job.stage] || job.stage;
    refs.poolTag.textContent = label;
    const secs = job.started_at ? Math.round(Date.now() / 1000 - job.started_at) : 0;
    refs.poolJob.innerHTML = `<div>探测 ${job.probed || 0} 个 · 确认失效 ${job.cleaned || 0} 个`
      + ` · 已补号 ${job.refilled || 0} 个${secs ? ` · 已运行 ${secs}s` : ''}</div>`
      + (job.error ? `<div style="color:var(--rose);margin-top:6px">${esc(job.error)}</div>` : '');
  }

  function pollPoolJob() {
    if (poolJobTimer) return;
    const tick = async () => {
      try {
        const d = await api.get('/api/pool/status', { silent: true });
        const st = viewState.accounts;
        if (st && st.refs && st.refs.stock) st.refs.stock.innerHTML = poolStockLine(d);
        renderPoolJob(st && st.refs, d.job);
        if (!(d.job && d.job.running)) {
          clearInterval(poolJobTimer);
          poolJobTimer = null;
          toast(`维护完成：探测 ${d.job.probed || 0}，失效 ${d.job.cleaned || 0}，补号 ${d.job.refilled || 0}`);
          refresh('accounts', { force: true });
        }
      } catch { /* 静默继续 */ }
    };
    tick();
    poolJobTimer = setInterval(tick, 6000);
  }

  /* ================================================================ 批量支付 */
  VIEWS.batchpay = {
    title: '批量支付',
    sub: '选套餐 → 选账号 → 自动补 session → 自动提交支付',
    ttl: 30000,
    onError: false,
    tools(st) {
      $('#viewTools').innerHTML = `
        <button class="btn sm" id="bp-preview">预览可用账号</button>
        <button class="btn sm primary" id="bp-start">开始批量支付</button>
        <button class="btn sm warn hide" id="bp-stop">停止</button>`;
      $('#bp-preview').onclick = (e) => withBusy(e.target, () => bpPreview(st.refs));
      $('#bp-start').onclick = (e) => withBusy(e.target, () => bpStart(st.refs));
      $('#bp-stop').onclick = (e) => withBusy(e.target, async () => {
        await api.post('/api/batch-pay/stop', {});
        toast('已请求停止，当前账号完成后停止');
      });
    },
    build(sec) {
      sec.innerHTML = `
        <div class="card">
          <h3>套餐设置</h3>
          <div class="grid g2">
            <label class="f"><span>业务域（套餐类型）</span><select id="bp-domain"></select>
              <span class="hint" id="bp-hint"></span></label>
            <div id="bp-params"></div>
          </div>
          <label class="f" style="display:flex;gap:9px;align-items:flex-start">
            <input type="checkbox" id="bp-autocard" checked style="width:auto;margin-top:3px">
            <span>未选卡时自动开卡<span class="hint">
              按授权金额换算开卡额度（换算规则见「设置 → 开卡与销卡策略」）；支付成功后自动销卡</span></span></label>
        </div>

        <div class="card">
          <h3>选择账号</h3>
          <div class="row" style="margin-bottom:10px">
            <label class="f" style="flex:0 0 auto">
              <span>模式</span>
              <select id="bp-mode" style="width:190px">
                <option value="count">按数量自动选号</option>
                <option value="pick">手动勾选账号</option>
              </select>
            </label>
            <label class="f" style="flex:0 0 140px" id="bp-count-wrap">
              <span>支付数量</span><input type="number" id="bp-count" value="1" min="1" max="100">
            </label>
            <label class="f" style="flex:0 0 140px">
              <span>支付并发</span><input type="number" id="bp-conc" value="2" min="1" max="6">
            </label>
            <label class="f" style="flex:1;display:flex;gap:9px;align-items:flex-end">
              <span style="display:flex;gap:7px;align-items:center;padding-bottom:8px">
                <input type="checkbox" id="bp-refresh" checked style="width:auto">
                缺 session 时自动补取</span></label>
          </div>
          <div id="bp-pick-wrap" class="hide">
            <div class="tiny dim" style="margin-bottom:6px">
              只勾选带 sessionToken 的账号（缺 ST 的号无法直接支付）
              <a href="#" id="bp-pick-ready">自动勾选可用账号</a>
              <span id="bp-pick-note" style="margin-left:8px"></span></div>
            <div id="bp-list" style="overflow:auto;max-height:300px"></div>
          </div>
        </div>

        <div class="card">
          <h3>执行进度 <span class="tag" id="bp-stage">空闲</span></h3>
          <div id="bp-job" class="tiny dim">还没有执行过批量支付</div>
        </div>`;
      const refs = {
        domain: $('#bp-domain', sec), hint: $('#bp-hint', sec), params: $('#bp-params', sec),
        mode: $('#bp-mode', sec), countWrap: $('#bp-count-wrap', sec), count: $('#bp-count', sec),
        conc: $('#bp-conc', sec), refresh: $('#bp-refresh', sec), autocard: $('#bp-autocard', sec),
        pickWrap: $('#bp-pick-wrap', sec), list: $('#bp-list', sec),
        stage: $('#bp-stage', sec), job: $('#bp-job', sec), sec,
      };
      refs.domain.addEventListener('change', () => bpRenderParams(refs));
      refs.mode.addEventListener('change', () => {
        const pick = refs.mode.value === 'pick';
        refs.pickWrap.classList.toggle('hide', !pick);
        refs.countWrap.classList.toggle('hide', pick);
        if (pick) bpLoadAccountList(refs);
      });
      $('#bp-pick-ready', sec).onclick = (e) => {
        e.preventDefault();
        $$('#bp-list input[data-pick]').forEach((cb) => { cb.checked = cb.dataset.hasSt === '1'; });
        bpUpdatePickNote(refs);
      };
      refs.list.addEventListener('change', () => bpUpdatePickNote(refs));
      return refs;
    },
    async load(st) {
      const refs = st.refs;
      const meta = await api.get('/api/domains', { silent: true });
      state.domains = meta.domains;
      const keep = refs.domain.value;
      refs.domain.innerHTML = meta.domains
        .filter((d) => d.queue !== 'register')
        .map((d) => `<option value="${esc(d.key)}">${esc(d.title)}</option>`).join('');
      if (keep) refs.domain.value = keep;
      else refs.domain.value = 'subscribe';
      bpRenderParams(refs);
      const j = await api.get('/api/batch-pay/status', { silent: true }).catch(() => null);
      if (j && j.job) {
        bpRenderJob(refs, j.job);
        if (j.job.running) bpPollJob();
      }
    },
  };

  function bpRenderParams(refs) {
    const d = (state.domains || []).find((x) => x.key === refs.domain.value);
    if (!d) return;
    refs.hint.textContent = d.description || '';
    const fields = (d.fields || []).filter((f) => f.type !== 'account' && f.type !== 'card');
    refs.params.innerHTML = fields.map((f) => {
      if (f.type === 'select') {
        return `<label class="f"><span>${esc(f.label)}</span><select data-bp="${esc(f.name)}">
          ${f.options.map((o) => `<option value="${esc(o.value)}"${o.value === f.default ? ' selected' : ''}>${esc(o.label)}</option>`).join('')}
        </select>${f.hint ? `<span class="hint">${esc(f.hint)}</span>` : ''}</label>`;
      }
      return `<label class="f"><span>${esc(f.label)}</span><input type="number" data-bp="${esc(f.name)}"
        value="${esc(f.default)}" min="${f.min ?? 0}">${f.hint ? `<span class="hint">${esc(f.hint)}</span>` : ''}</label>`;
    }).join('');
  }

  async function bpLoadAccountList(refs) {
    refs.list.innerHTML = '<div class="empty">加载中…</div>';
    try {
      const s = await api.get('/api/accounts/sessions', { silent: true });
      const items = s.items || [];
      refs.list.innerHTML = items.length ? `<table>
        <thead><tr><th style="width:30px"></th><th>#</th><th>邮箱</th><th>凭证</th><th>套餐</th></tr></thead>
        <tbody>${items.map((x) => `<tr>
          <td><input type="checkbox" data-pick="${x.id}" data-has-st="${x.has_st ? 1 : 0}"></td>
          <td class="mono">${x.id}</td>
          <td class="tiny">${esc(x.email)}</td>
          <td>${x.has_st ? `<span class="pill ok">ST ${x.st_len}</span>` : '<span class="pill bad">ST 缺</span>'}</td>
          <td class="tiny">${esc(x.plan_type || '')}</td></tr>`).join('')}</tbody></table>`
        : '<div class="empty">暂无账号</div>';
      refs.list.addEventListener('change', () => bpUpdatePickNote(refs));
    } catch (e) {
      refs.list.innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`;
    }
  }

  function bpUpdatePickNote(refs) {
    const picked = $$('#bp-list input[data-pick]').filter((cb) => cb.checked);
    const noSt = picked.filter((cb) => cb.dataset.hasSt === '0').length;
    const el = $('#bp-pick-note');
    if (el) el.textContent = picked.length ? `已选 ${picked.length} 个${noSt ? `（其中 ${noSt} 个缺 ST，将被跳过）` : ''}` : '';
  }

  function bpCollect(refs) {
    const params = {};
    $$('[data-bp]', refs.params).forEach((el) => {
      params[el.dataset.bp] = el.type === 'number' ? Number(el.value) : el.value;
    });
    if (refs.autocard.checked) params.auto_open_card = true;
    const body = {
      domain: refs.domain.value,
      params,
      refresh_missing: refs.refresh.checked,
      concurrency: Number(refs.conc.value) || 2,
    };
    if (refs.mode.value === 'pick') {
      body.account_ids = $$('#bp-list input[data-pick]').filter((cb) => cb.checked)
        .map((cb) => Number(cb.dataset.pick));
    } else {
      body.count = Number(refs.count.value) || 1;
    }
    return body;
  }

  async function bpPreview(refs) {
    const d = await api.get(`/api/batch-pay/preview?domain=${encodeURIComponent(refs.domain.value)}&count=10`, { silent: true });
    const ready = d.ready_ids || [];
    toast(`当前有 ${d.ready} 个账号可直接支付${ready.length ? '：#' + ready.join(' #') : ''}`, 'ok', 9000);
    refs.job.innerHTML = `<div>可直接支付（带 ST）: <b>${d.ready}</b> 个`
      + `${ready.length ? ' → #' + ready.join(', #') : ''}</div>`
      + `<div class="dim" style="margin-top:4px">其余账号缺 sessionToken，需先在「账号 session」页补取</div>`;
  }

  async function bpStart(refs) {
    const body = bpCollect(refs);
    const n = body.account_ids ? body.account_ids.length : body.count;
    if (!n) { toast('没选账号或数量为 0', 'bad'); return; }
    const d = (state.domains || []).find((x) => x.key === body.domain) || {};
    if (!confirm(`批量支付确认\n\n套餐：${d.title || body.domain}\n`
      + `账号：${n} 个${body.account_ids ? '（手动勾选）' : '（自动选号）'}\n`
      + `并发：${body.concurrency}\n`
      + `${body.refresh_missing ? '缺 session 时自动补取\n' : ''}`
      + `\n每个账号会各自开卡并提交支付，确认执行？`)) return;
    const r = await api.post('/api/batch-pay', body);
    if (r.warning) toast(r.warning, 'warn', 12000);
    toast(`已开始：${r.total} 个账号 → ${d.title || r.domain}`);
    bpPollJob();
  }

  let bpTimer = null;

  function bpRenderJob(refs, job) {
    if (!refs || !refs.job) return;
    if (!job || (!job.running && !job.total)) {
      refs.stage.textContent = '空闲';
      return;
    }
    const done = job.done || 0, total = job.total || 0;
    refs.stage.textContent = job.running ? `进行中 ${done}/${total}` : `已结束 ${done}/${total}`;
    const pct = total ? Math.round(done * 100 / total) : 0;
    const rows = (job.results || []).slice(-12).map((r) => {
      // queued / note / replaced 这类是提示，不是失败 —— 原先一律落进 ✗
      // 分支，看起来像整批都在报错。只有 failed 才是 ✗。
      const MARKS = { submitted: '✓', failed: '✗', replaced: '~',
                      skipped: '~', queued: '·', note: '·', stopped: '·' };
      const mark = MARKS[r.status] || '·';
      return `<div class="${r.status === 'submitted' ? '' : 'dim'}">${mark} #${r.id} ${esc(r.email || '')} `
        + `${esc(r.status || '')}${r.task_id ? ' → ' + esc(r.task_id) : ''}`
        + `${r.card ? ' 卡 ' + esc(r.card) : ''}`
        + `${r.elapsed ? ' (' + r.elapsed + 's)' : ''}`
        + `${r.detail ? ' — ' + esc(r.detail) : ''}</div>`;
    }).join('');
    const warn = job.warning
      ? `<div class="dim" style="color:#ffb84d;margin-bottom:4px">⚠ ${esc(job.warning)}</div>` : '';
    refs.job.innerHTML = warn
      + `<div>已提交 ${job.ok || 0} 单 · 失败 ${job.failed || 0} · 跳过 ${job.skipped || 0} · ${pct}%`
      + `<span class="dim">（"已提交"= 任务已创建，是否扣款成功请看任务列表）</span>`
      + `${job.current ? ` · 当前：${esc(job.current)}` : ''}</div>`
      + `<div style="height:4px;background:#0a0f16;border-radius:3px;margin:8px 0;overflow:hidden">`
      + `<div style="height:100%;width:${pct}%;background:linear-gradient(90deg,#2ee6a8,#7c8cff)"></div></div>`
      + (rows || '<div class="dim">等待首个结果…</div>');
    const stopBtn = $('#bp-stop');
    if (stopBtn) stopBtn.classList.toggle('hide', !job.running);
  }

  function bpPollJob() {
    if (bpTimer) return;
    const tick = async () => {
      try {
        const r = await api.get('/api/batch-pay/status', { silent: true });
        const job = r.job || {};
        const st = viewState.batchpay;
        bpRenderJob(st && st.refs, job);
        if (!job.running) {
          clearInterval(bpTimer);
          bpTimer = null;
          toast(`批量支付结束：已提交 ${job.ok || 0} 单、失败 ${job.failed || 0}、跳过 ${job.skipped || 0}`
            + `（扣款结果请看任务列表）`);
          refresh('batchpay', { force: true });
          return;
        }
        // 跑着的时候顺便刷新任务列表，方便随时看支付结果
        viewState.tasks && (viewState.tasks.at = 0);
      } catch { /* 静默继续 */ }
    };
    tick();
    bpTimer = setInterval(tick, 6000);
  }

  /* ================================================================ 任务列表 */
  VIEWS.tasks = {
    title: '任务列表',
    sub: '状态变化就地更新；点详情看实时日志、结果、断点 journal',
    ttl: 8000,
    onError: false,
    tools(st) {
      const box = $('#viewTools');
      box.innerHTML = `<input type="text" id="t-search" placeholder="搜索 task_id / 摘要" style="width:220px">
        <select id="t-status" style="width:140px">
          <option value="">全部状态</option>
          ${['queued', 'running', 'completed', 'failed', 'manual_review', 'canceled'].map((s) => `<option value="${s}">${s}</option>`).join('')}
        </select>
        <button class="btn sm" id="t-refresh">刷新</button>`;
      const search = $('#t-search'), status = $('#t-status');
      search.value = state.tasks.filter.search;
      status.value = state.tasks.filter.status;
      let debounce = null;
      search.oninput = () => {
        state.tasks.filter.search = search.value;
        clearTimeout(debounce);
        debounce = setTimeout(() => refresh('tasks', { force: true }), 320);
      };
      status.onchange = () => { state.tasks.filter.status = status.value; refresh('tasks', { force: true }); };
      $('#t-refresh').onclick = (e) => withBusy(e.target, () => refresh('tasks', { force: true }));
    },
    build(sec) {
      sec.innerHTML = `<div class="card"><h3>任务 <span class="tag" id="t-count">—</span></h3>
        <div style="overflow:auto"><table>
          <thead><tr><th>任务号</th><th>业务</th><th>状态</th><th>金额</th><th>出口 IP</th><th>卡</th><th>耗时</th><th>创建</th><th></th></tr></thead>
          <tbody id="t-body"><tr><td colspan="9"><div class="empty">加载中…</div></td></tr></tbody>
        </table></div></div>`;
      const refs = { body: $('#t-body', sec), count: $('#t-count', sec) };
      // 事件委托：一次绑定，之后重建行也不需要重新挂 handler
      refs.body.addEventListener('click', (e) => {
        const btn = e.target.closest('button[data-act]');
        if (!btn) return;
        const { act, id } = btn.dataset;
        if (act === 'open') openDrawer(id);
        else if (act === 'again') withBusy(btn, async () => {
          await api.post(`/api/tasks/${id}/start`);
          toast('已重新入队');
          patchRow(id, { status: 'queued', status_label: '排队中', error_code: '', duration_ms: 0 });
          state.tasks.sig = '';
          setTimeout(() => refresh('tasks', { force: true }), 900);
          refreshSummary();
        });
        else if (act === 'cancel') withBusy(btn, async () => {
          await api.post(`/api/tasks/${id}/cancel`);
          toast('已取消');
          patchRow(id, { status: 'canceled', status_label: '已取消' });
          refresh('tasks', { force: true });
        });
        else if (act === 'del') {
          if (!confirm(`删除任务 ${id}？`)) return;
          withBusy(btn, async () => {
            await api.del(`/api/tasks/${id}`);
            btn.closest('tr')?.remove();
            state.tasks.sig = '';
            refreshSummary();
          });
        }
      });
      return refs;
    },
    async load(st) {
      const q = new URLSearchParams({ limit: String(state.tasks.limit) });
      if (state.tasks.filter.status) q.set('status', state.tasks.filter.status);
      if (state.tasks.filter.search) q.set('search', state.tasks.filter.search);
      const data = await api.get('/api/tasks?' + q, { silent: true });
      st.refs.count.textContent = `共 ${data.total}`;
      const sig = data.tasks.map((t) => `${t.task_id}:${t.status}:${t.duration_ms}`).join('|');
      if (sig === state.tasks.sig) return;   // 没变化就不动 DOM
      state.tasks.sig = sig;
      state.tasks.rows = data.tasks;
      st.refs.body.innerHTML = data.tasks.map(taskRow).join('')
        || '<tr><td colspan="9"><div class="empty">没有匹配的任务</div></td></tr>';
    },
  };

  function taskRow(t) {
    const done = ['completed', 'failed', 'manual_review', 'canceled'].includes(t.status);
    return `<tr data-id="${esc(t.task_id)}">
      <td class="mono">${esc(t.task_id)}</td>
      <td>${esc(t.summary)}<div class="tiny dim">${esc(t.domain)} · ${esc(t.queue)}</div></td>
      <td><span class="pill s-${esc(t.status)}">${esc(t.status_label)}</span>
        ${t.error_code ? `<div class="tiny" style="color:var(--rose);margin-top:4px">${esc(t.error_code)}</div>` : ''}</td>
      <td class="mono tiny">${esc((t.summary || '').split(' · ').pop() || '')}</td>
      <td class="tiny dim">${esc(t.proxy_exit_ip || t.proxy_label || '未绑定')}</td>
      <td class="tiny dim mono">${esc(t.card_masked || '—')}</td>
      <td class="tiny dim">${secs(t.duration_ms)}</td>
      <td class="tiny dim">${ts(t.created_at)}</td>
      <td style="white-space:nowrap">
        <button class="btn sm" data-act="open" data-id="${esc(t.task_id)}">详情</button>
        ${done ? `<button class="btn sm" data-act="again" data-id="${esc(t.task_id)}">重跑</button>
                  <button class="btn sm danger" data-act="del" data-id="${esc(t.task_id)}">删除</button>`
               : `<button class="btn sm warn" data-act="cancel" data-id="${esc(t.task_id)}">取消</button>`}
      </td></tr>`;
  }

  function patchRow(taskId, patch) {
    const tr = $(`#t-body tr[data-id="${CSS.escape(taskId)}"]`);
    if (!tr) return;
    const t = state.tasks.rows.find((r) => r.task_id === taskId) || {};
    Object.assign(t, patch);
    tr.outerHTML = taskRow(t);
  }

  /* ================================================================ 详情抽屉 */
  function openDrawer(taskId) {
    const host = $('#drawerHost');
    closeDrawer();
    state.drawer.taskId = taskId;
    host.innerHTML = `<div class="drawer">
      <div class="head">
        <div><div class="mono" style="font-size:15px">${esc(taskId)}</div><div class="tiny dim" id="d-sub">加载中…</div></div>
        <div class="row" style="flex:0 0 auto"><button class="btn sm" id="d-close">关闭</button></div>
      </div>
      <div class="card" id="d-result"><div class="empty">加载中…</div></div>
      <div class="card"><h3>实时日志 <span class="tag" id="d-livetag">连接中</span></h3>
        <div class="log" id="d-log"></div></div>
      <div id="d-extra"></div>
    </div>`;
    $('#d-close').onclick = closeDrawer;
    loadDrawer(taskId);
    streamLog(taskId);
  }

  function closeDrawer() {
    const d = state.drawer;
    if (d.es) { d.es.close(); d.es = null; }
    if (d.flush) { clearTimeout(d.flush); d.flush = null; }
    d.buffer = [];
    d.taskId = null;
    $('#drawerHost').innerHTML = '';
  }

  async function loadDrawer(taskId) {
    const t = await api.get(`/api/tasks/${taskId}`, { silent: true });
    if (state.drawer.taskId !== taskId) return;
    const sub = $('#d-sub');
    if (sub) sub.innerHTML = `<span class="pill s-${esc(t.status)}">${esc(t.status_label)}</span> ${esc(t.domain)} · ${esc(t.queue)} · ${esc(t.summary)}`;
    const result = t.result || {};
    $('#d-result').innerHTML = `${(t.error_code || result.status) ? `<div class="kv">
        <span>状态</span><b>${esc(result.status || t.status)}</b>
        <span>错误码</span><b style="color:${t.error_code && t.error_code !== 'OK_PAID' ? 'var(--rose)' : 'var(--jade)'}">${esc(t.error_code || '—')}</b>
        <span>阶段</span><b>${esc(t.outcome_step || '—')}</b>
        <span>结算</span><b>${esc(result.settlement || '—')}</b>
        <span>实付</span><b>${result.payment_amount ? esc(result.payment_amount + ' ' + (result.payment_currency || '')) : '—'}</b>
        <span>说明</span><b>${esc(result.failure_reason || '—')}</b>
        <span>出口 IP</span><b>${esc(t.proxy_exit_ip || '—')} ${t.proxy_label ? esc('(' + t.proxy_label + ')') : ''}</b>
        <span>支付卡</span><b>${esc(t.card_masked || '—')}</b>
        <span>卡台订单</span><b>${esc(t.card_order_no || '—')}</b>
        <span>成功销卡</span><b>${t.status === 'completed' ? '已按策略处理' : '—'}</b>
        <span>耗时</span><b>${secs(t.duration_ms)}</b>
      </div>` : '<div class="empty">暂无结果</div>'}
      ${result.verification_context ? `<div class="sep"></div><h3>人工验证 <span class="tag">requires_action</span></h3>
        <div class="kv">
          <span>类型</span><b>${esc(result.verification_context.action_type || '')}</b>
          <span>PaymentIntent</span><b>${esc(result.verification_context.payment_intent_id || '')}</b>
          <span>client_secret</span><b>${esc(result.verification_context.client_secret || '')}</b>
        </div>
        <div class="tiny" style="margin-top:8px">完成后点「重跑」继续同一笔（journal 断点恢复，不会重复绑卡）。</div>` : ''}`;

    $('#d-extra').innerHTML = `
      <div class="card"><h3>投递内容（脱敏）</h3><div class="log">${esc(JSON.stringify(t.payload || {}, null, 2))}</div></div>
      ${t.journal && Object.keys(t.journal).length ? `<div class="card"><h3>断点 journal</h3><div class="log">${esc(JSON.stringify(t.journal, null, 2))}</div></div>` : ''}
      ${t.outcome_detail ? `<div class="card"><h3>outcome_detail</h3><div class="log">${esc(t.outcome_detail)}</div></div>` : ''}
      <div class="card"><h3>事件</h3>${(t.events || []).map((e) => `<div class="tiny" style="padding:3px 0">${esc(new Date(e.created_at * 1000).toLocaleTimeString('zh-CN', { hour12: false }))} · ${esc(e.message)}</div>`).join('') || '<div class="empty">无</div>'}</div>`;
  }

  function appendLog(lines) {
    const box = $('#d-log');
    if (!box || !lines.length) return;
    const stick = box.scrollTop + box.clientHeight >= box.scrollHeight - 40;
    box.appendChild(document.createTextNode(lines.join('\n') + '\n'));
    if (box.childNodes.length > 4000) box.removeChild(box.firstChild);
    if (stick) box.scrollTop = box.scrollHeight;
  }

  function flushLog() {
    const d = state.drawer;
    d.flush = null;
    if (!d.buffer.length) return;
    const lines = d.buffer.splice(0, d.buffer.length);
    appendLog(lines);
  }

  function streamLog(taskId) {
    const d = state.drawer;
    const tag = () => $('#d-livetag');
    // 先把已有内容补齐，再从 SSE 增量接上
    api.get(`/api/tasks/${taskId}/log?offset=0`, { silent: true }).then((out) => {
      if (state.drawer.taskId !== taskId) return;
      d.offset = out.offset || 0;
      const box = $('#d-log');
      if (box) { box.textContent = out.content || ''; box.scrollTop = box.scrollHeight; }
    });
    if (!window.EventSource) return pollLog(taskId);
    let es;
    try { es = new EventSource(`/api/tasks/${taskId}/stream`); } catch { return pollLog(taskId); }
    d.es = es;
    if (tag()) tag().textContent = '实时推送';
    es.addEventListener('log', (ev) => {
      let payload;
      try { payload = JSON.parse(ev.data); } catch { return; }
      d.buffer.push(payload.line);
      if (!d.flush) d.flush = setTimeout(flushLog, 120);
    });
    es.addEventListener('status', (ev) => {
      try { d.offset = JSON.parse(ev.data).offset || d.offset; } catch { /* ignore */ }
    });
    es.addEventListener('done', () => {
      es.close(); d.es = null;
      flushLog();
      if (tag()) tag().textContent = '已结束';
      if (state.drawer.taskId === taskId) setTimeout(() => loadDrawer(taskId), 400);
      state.tasks.sig = '';
      setTimeout(() => refresh('tasks', { force: true }), 600);
      refreshSummary();
    });
    es.onerror = () => {
      es.close(); d.es = null;
      if (tag()) tag().textContent = '推送中断，改用轮询';
      pollLog(taskId);
    };
  }

  function pollLog(taskId) {
    const tick = async () => {
      if (state.drawer.taskId !== taskId) return;
      try {
        const out = await api.get(`/api/tasks/${taskId}/log?offset=${state.drawer.offset}`, { silent: true });
        if (out.content) {
          state.drawer.offset = out.offset;
          state.drawer.buffer.push(...out.content.replace(/\n$/, '').split('\n'));
          if (!state.drawer.flush) state.drawer.flush = setTimeout(flushLog, 120);
        }
        if (!out.finished) setTimeout(tick, 1500);
        else if ($('#d-livetag')) $('#d-livetag').textContent = '已结束';
      } catch { setTimeout(tick, 3000); }
    };
    setTimeout(tick, 1200);
  }

  /* ================================================================ 出口代理 */
  VIEWS.proxies = {
    title: '出口代理',
    sub: 'ProxyGateway 动态住宅：账密网关生成、池自愈、测活、白名单',
    ttl: 15000,
    onError: false,
    tools(st) {
      const box = $('#viewTools');
      box.innerHTML = `<button class="btn sm" id="p-gen">生成出口</button>
        <button class="btn sm" id="p-supply">池补给</button>
        <button class="btn sm" id="p-check">全部测活</button>
        <button class="btn sm" id="p-self">网关自检</button>
        <button class="btn sm" id="p-usage">用量</button>
        <button class="btn sm" id="p-extract">提取出口</button>`;
      $('#p-gen').onclick = (e) => withBusy(e.target, async () => {
        const country = prompt('国家代码（PH / US / GB …）', 'PH');
        if (country === null) return;
        const sticky = prompt('粘性分钟数（0 = 每次请求轮换）', '5');
        if (sticky === null) return;
        const rotate = Number(sticky) === 0;
        const out = await api.post('/api/proxies/generate', { country, sticky_minutes: Number(sticky) || 5, rotate, sync_config: true });
        toast(`已生成出口 #${out.id}`); refresh('proxies', { force: true });
      });
      $('#p-supply').onclick = (e) => withBusy(e.target, async () => {
        const out = await api.post('/api/proxies/supply');
        toast(out.action === 'skip' ? `健康 ${out.healthy} 条，已达阈值 ${out.minimum}` : `已补给，健康 ${out.healthy}/${out.minimum}`,
              out.ok ? 'ok' : 'bad', 6000);
        refresh('proxies', { force: true });
      });
      $('#p-check').onclick = (e) => withBusy(e.target, async () => {
        const out = await api.post('/api/proxies/check-all');
        toast(`测活完成：${out.results.filter((r) => r.ok).length}/${out.results.length} 可用`);
        refresh('proxies', { force: true });
        refreshSummary();
      });
      $('#p-self').onclick = (e) => withBusy(e.target, async () => {
        const out = await api.post('/api/pgw/selfcheck');
        const lines = [
          `本机出口      ${out.direct.ip || '失败'} ${out.direct.country || ''} ${out.direct.org || ''}`,
          out.sample ? `网关样例出口  ${out.sample.ip || '失败'} ${out.sample.country || ''} ${out.sample.city || ''} ${out.sample.latency_ms}ms ${out.sample.error || ''}` : '网关样例出口  未配置账号',
          `套餐余量      ${bytes(out.usage.remaining_bytes)} ${out.usage.ok ? '' : '（' + (out.usage.message || '').slice(0, 60) + '）'}`,
        ];
        toast(lines.join(' ｜ '), 'ok', 12000);
      });
      $('#p-usage').onclick = (e) => withBusy(e.target, async () => {
        const u = await api.get('/api/pgw/usage');
        toast(`余量 ${bytes(u.remaining_bytes)} · 已用 ${bytes(u.usage_bytes)}` + (u.ok ? '' : ` · ${(u.message || '').slice(0, 60)}`),
              u.ok ? 'ok' : 'bad', 8000);
      });
      $('#p-extract').onclick = (e) => withBusy(e.target, async () => {
        const count = Number(prompt('提取条数（白名单模式 1-20）', '2') || 0);
        if (!count) return;
        const out = await api.get(`/api/pgw/extract?count=${count}`);
        const items = out.items || [];
        toast(items.length ? `提取到 ${items.length} 条：${items.slice(0, 3).join(' , ')}`
                           : `未提取到：${(out.raw || '').slice(0, 90)}`, items.length ? 'ok' : 'bad', 9000);
      });
    },
    build(sec) {
      sec.innerHTML = `
        <div class="grid g3" id="px-kpi"></div>
        <div class="card" style="margin-top:14px"><h3>出口列表 <span class="tag" id="px-count">—</span></h3>
          <div style="overflow:auto"><table>
            <thead><tr><th>#</th><th>标签</th><th>出口 IP</th><th>地区</th><th>延迟</th><th>状态</th><th>测活</th><th></th></tr></thead>
            <tbody id="px-body"><tr><td colspan="8"><div class="empty">加载中…</div></td></tr></tbody>
          </table></div></div>
        <div class="card" style="margin-top:14px"><h3>添加静态代理</h3>
          <div class="tiny dim" style="margin-bottom:8px">支持 <code>socks5://user:pass@host:port</code>、<code>socks5h://…</code>、<code>host:port:user:pass</code>、<code>host:port</code>。
            添加后立即测活；只有测活通过的记录会被注册的静态专线使用。</div>
          <label class="f"><span>代理串</span><input type="text" id="px-add-url" placeholder="socks5h://user:pass@1.2.3.4:1080"></label>
          <div class="grid g2">
            <label class="f"><span>标签（可选）</span><input type="text" id="px-add-label" placeholder="留空自动命名"></label>
            <label class="f"><span>地区（可选）</span><input type="text" id="px-add-country" placeholder="PH / US …"></label>
          </div>
          <button class="btn primary sm" id="px-add">添加并测活</button>
        </div>
        <div class="grid g2" style="margin-top:14px">
          <div class="card"><h3>供应商白名单 IP</h3><div id="wlBox" class="tiny dim">加载中…</div>
            <div class="row" style="margin-top:10px"><button class="btn sm" id="wl-add">把本机出口加入白名单</button></div></div>
          <div class="card"><h3>供应商账密</h3><div id="upBox" class="tiny dim">加载中…</div>
            <div class="row" style="margin-top:10px"><button class="btn sm" id="up-add">自动新增一条账密</button></div></div>
        </div>`;
      const refs = { kpi: $('#px-kpi', sec), body: $('#px-body', sec), count: $('#px-count', sec),
                     wl: $('#wlBox', sec), up: $('#upBox', sec) };
      $('#px-add', sec).onclick = (e) => withBusy(e.target, async () => {
        const url = $('#px-add-url', sec).value.trim();
        if (!url) { toast('先填代理串', 'bad'); return; }
        let out;
        try {
          out = await api.post('/api/proxies', {
            url,
            label: $('#px-add-label', sec).value.trim(),
            country: $('#px-add-country', sec).value.trim(),
          });
        } catch (err) { toast(err.message || '添加失败', 'bad', 9000); return; }
        if (out.status === 'healthy') {
          toast(`已添加 #${out.proxy_id} ${out.masked}，出口 ${(out.probe && out.probe.ip) || ''}`, 'ok', 9000);
        } else {
          toast(`已添加 #${out.proxy_id}，但测活没通过：${((out.probe && out.probe.error) || '').slice(0, 90)}`,
                'bad', 12000);
        }
        $('#px-add-url', sec).value = '';
        refresh('proxies', { force: true });
      });
      refs.body.addEventListener('click', (e) => {
        const btn = e.target.closest('button[data-act]');
        if (!btn) return;
        const { act, id } = btn.dataset;
        if (act === 'check') withBusy(btn, async () => {
          const out = await api.post(`/api/proxies/${id}/check`);
          toast(out.ok ? `可用：${out.result.ip} ${out.result.country} ${out.result.latency_ms}ms`
                       : `不可用：${(out.result.error || '').slice(0, 70)}`, out.ok ? 'ok' : 'bad', 6000);
          refresh('proxies', { force: true });
          refreshSummary();
        });
        else if (act === 'rot') withBusy(btn, async () => {
          await api.post(`/api/proxies/${id}/rotate`);
          toast('已换新出口');
          refresh('proxies', { force: true });
        });
        else if (act === 'del') withBusy(btn, async () => {
          await api.del(`/api/proxies/${id}`);
          refresh('proxies', { force: true });
          refreshSummary();
        });
      });
      $('#wl-add', sec).onclick = (e) => withBusy(e.target, async () => {
        const out = await api.post('/api/pgw/whitelist', {});
        toast(out.code === 0 ? '已加入白名单' : `失败：${(out.message || out.error || '').slice(0, 70)}`, out.code === 0 ? 'ok' : 'bad', 7000);
        loadWhitelist(refs);
      });
      $('#up-add', sec).onclick = (e) => withBusy(e.target, async () => {
        const out = await api.post('/api/pgw/userpass/autoadd');
        toast(out.code === 0 ? '已新增账密' : `失败：${(out.message || out.error || '').slice(0, 70)}`, out.code === 0 ? 'ok' : 'bad', 7000);
        loadUserpass(refs);
      });
      return refs;
    },
    async load(st) {
      const data = await api.get('/api/proxies', { silent: true });
      const gw = data.gateway;
      st.refs.count.textContent = `${data.proxies.length} 条`;
      st.refs.kpi.innerHTML = [
        kpi('网关', `${gw.host}:${gw.port}`, gw.username ? `账号 ${gw.username}` : '未配置账号'),
        kpi('凭据', gw.password_set ? '已配置' : '缺失', gw.token_set ? 'Dev Token 已配置' : 'Dev Token 缺失'),
        kpi('池模板', data.config_file ? '已同步' : '未生成'),
      ].join('');
      st.refs.body.innerHTML = data.proxies.map(proxyRow).join('')
        || '<tr><td colspan="8"><div class="empty">还没有出口，点右上角「生成出口」</div></td></tr>';
      loadWhitelist(st.refs);
      loadUserpass(st.refs);
    },
  };

  function proxyRow(p) {
    return `<tr>
      <td class="mono">${p.id}</td>
      <td>${esc(p.label)}<div class="tiny dim mono">${esc(p.username)}</div></td>
      <td class="mono tiny">${esc(p.exit_ip || '—')}</td>
      <td class="tiny">${esc(p.exit_country || p.country)} ${esc(p.city || '')}<div class="tiny dim">${esc((p.exit_org || '').slice(0, 26))}</div></td>
      <td class="tiny mono">${p.latency_ms ? p.latency_ms + 'ms' : '—'}</td>
      <td><span class="pill ${p.status === 'healthy' ? 'ok' : p.status === 'dead' ? 'bad' : 'unk'}">${esc(p.status)}</span>
        ${p.last_error ? `<div class="tiny" style="color:var(--rose)">${esc(p.last_error.slice(0, 48))}</div>` : ''}</td>
      <td class="tiny dim">${ago(p.checked_at)}</td>
      <td style="white-space:nowrap">
        <button class="btn sm" data-act="check" data-id="${p.id}">测活</button>
        <button class="btn sm" data-act="rot" data-id="${p.id}">换 IP</button>
        <button class="btn sm danger" data-act="del" data-id="${p.id}">删除</button>
      </td></tr>`;
  }

  async function loadWhitelist(refs) {
    if (!refs.wl) return;
    try {
      const out = await api.get('/api/pgw/whitelist', { silent: true });
      const rows = out.data || [];
      refs.wl.innerHTML = out.code === 0
        ? (rows.map((r) => `<div class="row" style="justify-content:space-between;padding:4px 0;gap:8px">
            <span class="mono">${esc(r.ip)}</span><span class="tiny dim" style="flex:1">${esc(r.remark || '')}</span>
            <button class="btn sm danger" data-wl="${r.id}">删除</button></div>`).join('') || '空')
        : `读取失败：${esc((out.message || out.error || '').slice(0, 80))}`;
      $$('[data-wl]', refs.wl).forEach((b) => b.onclick = (e) => withBusy(e.target, async () => {
        await api.del(`/api/pgw/whitelist/${b.dataset.wl}`);
        toast('已删除'); loadWhitelist(refs);
      }));
    } catch (e) { refs.wl.textContent = '读取失败：' + e.message; }
  }

  async function loadUserpass(refs) {
    if (!refs.up) return;
    try {
      const out = await api.get('/api/pgw/userpass', { silent: true });
      const rows = out.data || [];
      refs.up.innerHTML = out.code === 0
        ? (rows.map((r) => `<div class="row" style="justify-content:space-between;padding:4px 0">
            <span class="mono">${esc(r.user)}</span><span class="tiny dim">${esc(r.plan_name)} · ${r.status ? '启用' : '禁用'}</span></div>`).join('') || '空')
        : `读取失败：${esc((out.message || out.error || '').slice(0, 80))}`;
    } catch (e) { refs.up.textContent = '读取失败：' + e.message; }
  }

  /* ================================================================ 卡台 / 卡库 */
  VIEWS.cards = {
    title: '卡台 / 卡库',
    sub: '卡台外币虚拟卡：开卡 / 导入 / 余额 / 交易；本地卡库供任务直接引用',
    ttl: 15000,
    onError: false,
    tools(st) {
      const box = $('#viewTools');
      box.innerHTML = `<button class="btn sm" id="c-balance">卡台余额</button>
        <button class="btn sm" id="c-list">同步卡列表</button>
        <button class="btn sm" id="c-trades">交易明细</button>
        <button class="btn sm" id="c-import">导入卡库</button>
        <button class="btn sm" id="c-open">开卡</button>`;
      $('#c-balance').onclick = (e) => withBusy(e.target, () => loadBalance(st.refs));
      $('#c-list').onclick = (e) => withBusy(e.target, () => loadCardCards(st.refs));
      $('#c-trades').onclick = (e) => withBusy(e.target, () => loadCardTrades(st.refs));
      $('#c-import').onclick = (e) => withBusy(e.target, async () => {
        const pages = Number(prompt('从卡台扫描导入本地卡库：页数（每页 50 张）', '2') || 0);
        if (!pages) return;
        const out = await api.post('/api/card/import', { scan: { pages, size: 50 } });
        toast(`扫描 ${out.scanned} 张 → 新增 ${out.imported}，跳过 ${out.skipped}`, 'ok', 8000);
        refresh('cards', { force: true });
      });
      $('#c-open').onclick = () => openCardDialog();
    },
    build(sec) {
      sec.innerHTML = `
        <div class="grid g3" id="cd-kpi"></div>
        <div class="card" style="margin-top:14px"><h3>本地卡库 <span class="tag" id="cd-count">—</span></h3>
          <div id="cd-vault" style="overflow:auto"><div class="empty">加载中…</div></div>
          <div class="sep"></div>
          <h3>手动加卡</h3>
          <div class="row">
            <label class="f" style="flex:2"><span>标签</span><input type="text" id="nc-label" placeholder="card-php-01"></label>
            <label class="f" style="flex:3"><span>卡号</span><input type="text" id="nc-number"></label>
            <label class="f" style="flex:0 0 78px"><span>月</span><input type="number" id="nc-month" min="1" max="12"></label>
            <label class="f" style="flex:0 0 98px"><span>年</span><input type="number" id="nc-year" min="2024" max="2099"></label>
            <label class="f" style="flex:0 0 88px"><span>CVV</span><input type="text" id="nc-cvv"></label>
            <label class="f" style="flex:2"><span>持卡人</span><input type="text" id="nc-holder" placeholder="留空随机生成"></label>
          </div>
          <button class="btn primary" id="nc-add">加入卡库</button>
        </div>
        <div class="card" style="margin-top:14px"><h3>卡台 <span class="tag">/api/v3/card</span></h3>
          <div id="cd-balance" class="tiny dim" style="margin-bottom:10px">点右上角「卡台余额」查询。</div>
          <div id="cd-card"></div>
          <div id="cd-raw" class="log hide" style="max-height:300px"></div>
        </div>`;
      const refs = {
        kpi: $('#cd-kpi', sec), vault: $('#cd-vault', sec), count: $('#cd-count', sec),
        balance: $('#cd-balance', sec), card: $('#cd-card', sec), raw: $('#cd-raw', sec),
      };
      refs.vault.addEventListener('click', (e) => {
        const btn = e.target.closest('button[data-cdel]');
        if (!btn) return;
        withBusy(btn, async () => {
          await api.del(`/api/cards/${btn.dataset.cdel}`);
          refresh('cards', { force: true });
        });
      });
      refs.card.addEventListener('click', (e) => {
        const btn = e.target.closest('button[data-act]');
        if (!btn) return;
        const { act, order, id } = btn.dataset;
        if (act === 'query') withBusy(btn, async () => showRaw(refs, await api.post('/api/card/query', { order_no: order })));
        else if (act === 'bal') withBusy(btn, async () => {
          const out = await api.post('/api/card/card-balance', { order_no: order });
          toast(`卡余额：${(out.data || {}).balance ?? '—'}`, out.ok ? 'ok' : 'bad');
          showRaw(refs, out);
        });
        else if (act === 'inc') withBusy(btn, async () => {
          const amount = prompt('增加额度（结算币种）', '100');
          if (!amount) return;
          showRaw(refs, await api.post('/api/card/increase', { order_no: order, amount }));
          toast('已提交提额');
        });
        else if (act === 'imp') withBusy(btn, async () => {
          const out = await api.post('/api/card/import', { order_nos: [order] });
          toast(out.imported ? '已入库 1 张' : '未导入（可能已在库或缺卡号）', out.imported ? 'ok' : 'bad');
        });
        else if (act === 'cancel') {
          if (!confirm(`确认销卡 ${order}？不可恢复。`)) return;
          withBusy(btn, async () => {
            showRaw(refs, await api.post('/api/card/cancel', { order_no: order }));
            toast('销卡请求已提交');
          });
        }
      });
      $('#nc-add', sec).onclick = (e) => withBusy(e.target, async () => {
        const out = await api.post('/api/cards', {
          label: $('#nc-label').value, number: $('#nc-number').value,
          exp_month: Number($('#nc-month').value), exp_year: Number($('#nc-year').value),
          cvv: $('#nc-cvv').value, holder: $('#nc-holder').value,
        });
        toast(`已加卡 #${out.id} ${out.masked}`);
        refresh('cards', { force: true });
      });
      return refs;
    },
    async load(st) {
      const [card, cards] = await Promise.all([
        api.get('/api/card/config').catch(() => null),
        api.get('/api/cards', { silent: true }),
      ]);
      const cfg = (card && card.config) || {};
      st.refs.kpi.innerHTML = [
        kpi('卡台商户', cfg.app_key || '未配置', cfg.base_url || ''),
        kpi('开卡规格', `${cfg.currency || '—'} · ${cfg.card_type || '—'}`,
            `${cfg.active_days || '—'} 天有效期 · ${cfg.mcc_group || '—'}`),
        kpi('本地卡库', cards.cards.length, '供任务直接引用'),
      ].join('');
      st.refs.count.textContent = `${cards.cards.length} 张`;
      st.refs.vault.innerHTML = cards.cards.length ? `<table>
        <thead><tr><th>#</th><th>标签</th><th>卡号</th><th>有效期</th><th>持卡人</th><th>备注</th><th></th></tr></thead>
        <tbody>${cards.cards.map((c) => `<tr>
          <td class="mono">${c.id}</td><td>${esc(c.label)}</td>
          <td class="mono">${esc(c.masked)}</td>
          <td class="mono">${String(c.exp_month).padStart(2, '0')}/${c.exp_year}</td>
          <td>${esc(c.holder)}</td><td class="tiny dim">${esc((c.note || '').slice(0, 72))}</td>
          <td><button class="btn sm danger" data-cdel="${c.id}">删除</button></td></tr>`).join('')}
        </tbody></table>` : '<div class="empty">卡库为空，用「导入卡库」或「开卡」接入</div>';
    },
  };

  function showRaw(refs, payload) {
    refs.raw.classList.remove('hide');
    refs.raw.textContent = JSON.stringify(payload, null, 2);
  }

  async function loadBalance(refs) {
    refs.balance.textContent = '查询中…';
    try {
      const out = await api.get('/api/card/balance');
      const list = (out.data && out.data.abroadList) || [];
      refs.balance.innerHTML = out.code === '000000'
        ? list.map((r) => `<span class="pill ok" style="margin-right:8px">${esc(r.currencyName || r.currency)} ${esc(r.balance)}</span>`).join('') || '无可用外币账户'
        : `<span style="color:var(--rose)">${esc(out.code)} ${esc(out.msg)}</span>`;
    } catch (e) { refs.balance.textContent = '查询失败：' + e.message; }
  }

  async function loadCardCards(refs) {
    refs.card.innerHTML = '<div class="empty">同步中…</div>';
    try {
      const out = await api.get('/api/card/cards?page=1&size=50');
      const rows = out.cards || [];
      refs.card.innerHTML = out.code === '000000' ? `<div style="overflow:auto"><table>
        <thead><tr><th>卡号</th><th>订单号</th><th>有效期</th><th>CVV</th><th>额度</th><th>结算</th><th>状态</th><th></th></tr></thead>
        <tbody>${rows.map((c) => `<tr>
          <td class="mono">${esc(c.card_no)}</td><td class="mono tiny">${esc(c.order_no)}</td>
          <td class="mono">${esc(c.validity)}</td><td class="mono">${esc(c.cvv)}</td>
          <td class="mono tiny">${esc(c.card_amount)} ${esc(c.card_currency)}</td>
          <td class="mono tiny">${esc(c.bill_amount)} ${esc(c.bill_currency)}</td>
          <td><span class="pill ${['1', '4'].includes(String(c.status)) ? 'ok' : 'unk'}">${esc(c.status_text || c.status)}</span></td>
          <td style="white-space:nowrap">
            <button class="btn sm" data-act="query" data-order="${esc(c.order_no)}">查卡</button>
            <button class="btn sm" data-act="bal" data-order="${esc(c.order_no)}">余额</button>
            <button class="btn sm" data-act="inc" data-order="${esc(c.order_no)}">提额</button>
            <button class="btn sm" data-act="imp" data-order="${esc(c.order_no)}">入库</button>
            <button class="btn sm danger" data-act="cancel" data-order="${esc(c.order_no)}">销卡</button>
          </td></tr>`).join('') || '<tr><td colspan="8"><div class="empty">卡台没有卡</div></td></tr>'}
        </tbody></table></div>` : `<div class="empty">${esc(out.code)} ${esc(out.msg)}</div>`;
    } catch (e) { refs.card.innerHTML = `<div class="empty">同步失败：${esc(e.message)}</div>`; }
  }

  async function loadCardTrades(refs) {
    const out = await api.get('/api/card/trades?page=1&size=30');
    const rows = out.trades || [];
    showRaw(refs, out);
    refs.card.innerHTML = `<div style="overflow:auto"><table>
      <thead><tr><th>时间</th><th>卡号</th><th>类型</th><th>交易额</th><th>结算额</th><th>收款方</th><th>状态</th></tr></thead>
      <tbody>${rows.map((t) => `<tr>
        <td class="tiny mono">${esc(t.tradeTime || t.createdAt)}</td>
        <td class="mono tiny">${esc(t.masked || t.cardNo)}</td>
        <td class="tiny">${esc(t.trade_type_text || t.tradeType)}</td>
        <td class="mono tiny">${esc(t.tradeAmount)} ${esc(t.tradeCurrency)}</td>
        <td class="mono tiny">${esc(t.billAmount)} ${esc(t.billCurrency)}</td>
        <td class="tiny dim">${esc(t.collectionName)}</td>
        <td class="tiny">${String(t.tradeStatus) === '2' ? '已入账' : '待入账'}</td></tr>`).join('') || '<tr><td colspan="7"><div class="empty">近 30 天无交易</div></td></tr>'}
      </tbody></table></div>`;
  }

  function openCardDialog() {
    const host = $('#drawerHost');
    host.innerHTML = `<div class="drawer" style="width:min(620px,95vw)">
      <div class="head"><div><div class="mono" style="font-size:15px">卡台开卡</div>
        <div class="tiny dim">POST /api/v3/card · method=card.open.info</div></div>
        <button class="btn sm" id="oc-close">关闭</button></div>
      <div class="card">
        <label class="f"><span>数量</span><input type="number" id="oc-count" value="1" min="1" max="50"></label>
        <div class="row">
          <label class="f"><span>卡种</span><input type="text" id="oc-product" placeholder="VISA_C1"></label>
          <label class="f"><span>刷卡币种</span><input type="text" id="oc-currency" value="USD"></label>
        </div>
        <div class="row">
          <label class="f"><span>单卡额度</span><input type="number" id="oc-limit" value="60"></label>
          <label class="f"><span>备注</span><input type="text" id="oc-remark" placeholder="manual-batch"></label>
        </div>
        <label class="f"><span>持卡人姓名</span><input type="text" id="oc-name" placeholder="留空随机生成"></label>
        <button class="btn primary" id="oc-submit">提交开卡</button>
        <div class="tiny dim" style="margin-top:10px">开卡成功后自动写入本地卡库（含 CVV），可直接在「新建任务」选中。</div>
      </div>
      <div class="card"><h3>返回</h3><div class="log" id="oc-out">—</div></div>
    </div>`;
    $('#oc-close').onclick = () => { host.innerHTML = ''; };
    $('#oc-submit').onclick = (e) => withBusy(e.target, async () => {
      const out = await api.post('/api/card/create', {
        count: Number($('#oc-count').value || 1),
        product: $('#oc-product').value,
        currency: $('#oc-currency').value,
        limit: Number($('#oc-limit').value || 0),
        remark: $('#oc-remark').value,
        holder: $('#oc-name').value,
        import_to_vault: true,
      });
      $('#oc-out').textContent = JSON.stringify(out, null, 2);
      toast(out.imported ? `已开卡 ${out.imported} 张并入库` : '开卡未成功，见返回内容', out.imported ? 'ok' : 'bad', 7000);
      if (out.imported) refresh('cards', { force: true });
    });
  }

  /* ================================================================ 账号 */
  VIEWS.accounts = {
    title: '账号',
    sub: '账号库真身（turb）· 套餐/凭据/健康 · 池维护与补号',
    ttl: 20000,
    onError: false,
    tools(st) {
      $('#viewTools').innerHTML = `
        <label class="tiny dim" style="display:flex;align-items:center;gap:5px;margin-right:2px">并发
          <select id="ac-conc" style="width:62px">
            ${[1, 2, 3, 4, 6, 8, 12].map((n) => `<option value="${n}"${n === 3 ? ' selected' : ''}>${n}</option>`).join('')}
          </select>
        </label>
        <button class="btn sm" id="ac-pick-missing">选中缺 session 的</button>
        <button class="btn sm" id="ac-pick-all">全选</button>
        <button class="btn sm" id="ac-clear">清空选择</button>
        <button class="btn sm primary" id="ac-batch">并行获取 session</button>
        <button class="btn sm warn hide" id="ac-stopjob">停止</button>
        <span class="sepv"></span>
        <label class="tiny dim" style="display:flex;align-items:center;gap:5px;margin-right:2px">检测并发
          <select id="ac-pconc" style="width:62px">
            ${[2, 3, 4, 6, 8, 12].map((n) => `<option value="${n}"${n === 6 ? ' selected' : ''}>${n}</option>`).join('')}
          </select>
        </label>
        <button class="btn sm" id="ac-plan">检测套餐</button>
        <button class="btn sm" id="ac-plan-deep">深度检测</button>
        <button class="btn sm warn hide" id="ac-plan-stop">停止检测</button>`;
      $('#ac-pick-missing').onclick = () => {
        $$('#ac-body input[data-pick]').forEach((cb) => { cb.checked = cb.dataset.hasSt === '0'; });
        updatePickCount();
      };
      $('#ac-pick-all').onclick = () => {
        $$('#ac-body input[data-pick]').forEach((cb) => { cb.checked = true; });
        updatePickCount();
      };
      $('#ac-clear').onclick = () => {
        $$('#ac-body input[data-pick]').forEach((cb) => { cb.checked = false; });
        updatePickCount();
      };
      $('#ac-batch').onclick = (e) => withBusy(e.target, async () => {
        const ids = $$('#ac-body input[data-pick]').filter((cb) => cb.checked)
          .map((cb) => Number(cb.dataset.pick));
        if (!ids.length) { toast('先勾选要处理的账号', 'bad'); return; }
        const conc = Number($('#ac-conc').value) || 3;
        const eta = Math.ceil(ids.length / conc * 1.2);
        if (!confirm(`并行处理 ${ids.length} 个账号（并发 ${conc}）？\n\n`
          + `预计约 ${eta} 分钟（单账号 1~2 分钟）。\n`
          + `每个账号走各自的邮箱取信，互不影响；\n`
          + `但出口 IP 若共用，并发越高越容易触发目标站风控。`)) return;
        const r = await api.post('/api/accounts/refresh-session',
          { ids, concurrency: conc });
        toast(`已开始：${r.total} 个账号，并发 ${r.concurrency}`);
        pollSessionJob();
      });
      $('#ac-stopjob').onclick = (e) => withBusy(e.target, async () => {
        await api.post('/api/accounts/refresh-session/stop', {});
        toast('已请求停止，正在跑的账号完成后停止');
      });
      $('#ac-plan').onclick = (e) => withBusy(e.target, () => startPlanCheck(st, 'fast'));
      $('#ac-plan-deep').onclick = (e) => withBusy(e.target, () => startPlanCheck(st, 'deep'));
      $('#ac-plan-stop').onclick = (e) => withBusy(e.target, async () => {
        await api.post('/api/accounts/plan-check/stop', {});
        toast('已请求停止检测，正在跑的账号完成后停止');
      });

      // 池维护：原来在独立的「账号池」页，现已并入本页。
      // 注意 tools() 里只有 st、没有 sec，选择器必须用全局的。
      $('#ac-poolsave').onclick = (e) => withBusy(e.target, async () => {
        await api.post('/api/pool/config', {
          pool_target_accounts: $('#ac-target').value,
          pool_min_email_material: $('#ac-minmail').value,
          pool_probe_batch: $('#ac-batch').value,
          pool_maintain_interval_minutes: $('#ac-interval').value,
          pool_auto_maintain: $('#ac-auto').checked ? '1' : '0',
        });
        toast('池配置已保存');
        refresh('accounts', { force: true });
      });
      $('#ac-probe').onclick = (e) => withBusy(e.target, async () => {
        const r = await api.post('/api/pool/maintain', { refill: false, driver: 'cloak' });
        toast(`开始探测 ${r.probe_limit} 个账号`);
        pollPoolJob();
      });
      $('#ac-maintain').onclick = (e) => withBusy(e.target, async () => {
        const s = await api.get('/api/pool/status', { silent: true });
        if (!confirm(`维护账号池？\n\n`
          + `当前可用 ${s.usable} / 目标 ${s.target}，缺口 ${s.gap}\n`
          + `将探测 ${s.probe_batch} 个账号，缺口>0 时自动下发注册任务补号\n\n`
          + `注意：探测 = 对账号做一次完整重登（新设备指纹 + 新出口 + 邮箱 OTP）。\n`
          + `对刚注册的账号频繁重登是风险动作，建议只在确有必要时跑。`)) return;
        await api.post('/api/pool/maintain', { refill: true, driver: 'cloak' });
        toast('已开始池维护');
        pollPoolJob();
      });
      $('#ac-poolstop').onclick = (e) => withBusy(e.target, async () => {
        await api.post('/api/pool/maintain/stop', {});
        toast('已请求停止维护');
      });
    },
    build(sec) {
      sec.innerHTML = `<div class="grid g4" id="ac-kpi"></div>
        <div class="card" style="margin-top:14px"><h3>批量进度 <span class="tag" id="ac-jobtag">空闲</span></h3>
          <div id="ac-job" class="tiny dim">没有正在运行的任务</div></div>
        <div class="card" style="margin-top:14px"><h3>套餐检测 <span class="tag" id="ac-planjobtag">空闲</span></h3>
          <div id="ac-planjob" class="tiny dim">还没有跑过检测。列表里的套餐是注册时的快照，点上方「检测套餐」拿实时值。</div></div>
        <div class="card" style="margin-top:14px"><h3>池维护 <span class="tag" id="ac-pooltag">空闲</span></h3>
          <div id="ac-stock" class="tiny" style="margin-bottom:8px">—</div>
          <div class="row" style="margin-bottom:8px">
            <button class="btn sm" id="ac-probe">只探测</button>
            <button class="btn sm primary" id="ac-maintain">维护并补号</button>
            <button class="btn sm warn hide" id="ac-poolstop">停止维护</button>
          </div>
          <div id="ac-pooljob" class="tiny dim">没有正在运行的维护任务</div>
          <details style="margin-top:10px">
            <summary class="tiny dim" style="cursor:pointer">池配置与自动补号</summary>
            <div class="grid g3" style="margin-top:10px">
              <label class="f"><span>可用账号目标数</span><input type="number" id="ac-target" min="1" max="500"></label>
              <label class="f"><span>邮箱素材最低保有</span><input type="number" id="ac-minmail" min="0" max="1000"></label>
              <label class="f"><span>单轮探测数量</span><input type="number" id="ac-batch" min="1" max="50"></label>
              <label class="f"><span>自动维护间隔（分钟）</span><input type="number" id="ac-interval" min="5" max="1440"></label>
              <label class="f" style="display:flex;gap:9px;align-items:flex-start">
                <input type="checkbox" id="ac-auto" style="width:auto;margin-top:3px">
                <span>启用自动维护<span class="hint">服务器定时任务每 N 分钟探测 + 缺口补号</span></span></label>
              <label class="f" style="display:flex;gap:9px;align-items:flex-start">
                <input type="checkbox" id="ac-maintain-on" style="width:auto;margin-top:3px">
                <span>本次维护同时补号<span class="hint">关闭则只探测，不动注册任务</span></span></label>
            </div>
            <button class="btn sm primary" id="ac-poolsave">保存配置</button>
          </details></div>
        <div class="card"><h3>账号列表 <span class="tag" id="ac-count">—</span>
          <span class="tiny dim" id="ac-picked"></span></h3>
        <div id="ac-body" style="overflow:auto"><div class="empty">加载中…</div></div>
        <div class="sep"></div>
        <div class="grid g2">
          <div>
            <label class="f"><span>名称 / 备注名</span><input type="text" id="na-name"></label>
            <label class="f"><span>邮箱（可留空）</span><input type="text" id="na-email"></label>
            <label class="f"><span>套餐（可留空）</span><input type="text" id="na-plan" placeholder="plus / pro / team"></label>
            <label class="f"><span>备注</span><input type="text" id="na-note"></label>
          </div>
          <div>
            <label class="f"><span>session JSON（/api/auth/session 全文）</span>
              <textarea id="na-session" style="min-height:190px" placeholder='{"accessToken":"eyJ...","sessionToken":"...","user":{"email":"a@b.c"},"account":{"id":"..."}}'></textarea></label>
            <button class="btn primary" id="na-add">保存账号</button>
          </div>
        </div></div>`;
      const refs = {
        body: $('#ac-body', sec), count: $('#ac-count', sec), picked: $('#ac-picked', sec),
        kpi: $('#ac-kpi', sec), job: $('#ac-job', sec), jobTag: $('#ac-jobtag', sec),
        planJob: $('#ac-planjob', sec), planJobTag: $('#ac-planjobtag', sec),
        stock: $('#ac-stock', sec), poolJob: $('#ac-pooljob', sec), poolTag: $('#ac-pooltag', sec),
      };
      refs.body.addEventListener('change', (e) => {
        if (e.target.matches('input[data-pick]')) updatePickCount();
      });
      refs.body.addEventListener('click', (e) => {
        const btn = e.target.closest('button[data-act]');
        if (!btn || btn.disabled) return;
        const { act, id } = btn.dataset;
        if (act === 'del') {
          // 删除删的是控制台库里的记录（账号真身在 turb 库，不在这里删）
          const consoleId = btn.dataset.console;
          if (!consoleId) return;
          if (!confirm(`从控制台库删除账号 #${consoleId}？\n\n`
            + `只删控制台库里的引用记录，turb 账号库里的真身不动。`)) return;
          withBusy(btn, async () => {
            await api.del(`/api/accounts/${consoleId}`);
            refresh('accounts', { force: true });
          });
        } else if (act === 'edit') openAccountEditor(Number(id));
        else if (act === 'detail') openAccountDetail(Number(id));
        else if (act === 'plan') {
          withBusy(btn, async () => {
            await api.post('/api/accounts/plan-check', { ids: [Number(id)], mode: 'fast' });
            toast(`已开始检测 #${id} 的套餐`);
            pollPlanJob();
          });
        } else if (act === 'one') {
          withBusy(btn, async () => {
            await api.post('/api/accounts/refresh-session', { ids: [Number(id)] });
            toast(`已开始处理 #${id}`);
            pollSessionJob();
          });
        }
      });
      $('#na-add', sec).onclick = (e) => withBusy(e.target, async () => {
        await api.post('/api/accounts', {
          name: $('#na-name').value, email: $('#na-email').value, plan_type: $('#na-plan').value,
          note: $('#na-note').value, session_json: $('#na-session').value,
        });
        toast('账号已保存');
        ['#na-name', '#na-email', '#na-plan', '#na-note', '#na-session'].forEach((s) => { $(s).value = ''; });
        refresh('accounts', { force: true });
      });
      return refs;
    },
    async load(st) {
      // 列表以 turb 库为准：那是账号真身（80 条），控制台库只是它的子集（48 条）。
      // 之前列表读控制台库、KPI 读 turb 库，同一个页面里数字就自相矛盾。
      let sess = { total: 0, with_st: 0, without_st: 0, items: [], job: null };
      try {
        sess = await api.get('/api/accounts/sessions', { silent: true });
      } catch { /* 忽略 */ }
      const list = sess.items || [];
      st.refs.count.textContent = `${list.length} 个`;

      const kpi = (label, value, note, color) => `<div class="kpi">
        <div class="k">${label}</div><div class="v" ${color ? `style="color:${color}"` : ''}>${value}</div>
        <div class="m">${note || ''}</div></div>`;
      const usable = list.filter((x) => x.plan_state === 'ok').length;
      const stopped = list.filter((x) => x.plan_state === 'deactivated').length;
      st.refs.kpi.innerHTML =
        kpi('账号总数', sess.total ?? list.length, 'turb 账号库', '')
        + kpi('实时可用', usable, '套餐检测确认可用', usable ? '#8ff0cd' : '')
        + kpi('已停用', stopped, 'OpenAI 确认停用', stopped ? '#ff9aa2' : '')
        + kpi('含 session', sess.with_st ?? 0, 'ST 齐全', '#8ff0cd');

      // 健康状态判据来自模块级 healthOf（与「账号池」页共用同一套）

      // 到期天数：更直观，<0 表示已过期
      const expireCell = (s) => {
        if (!s) return '<span class="dim">—</span>';
        const t = Date.parse(s);
        if (Number.isNaN(t)) return '<span class="dim">—</span>';
        const days = Math.round((t - Date.now()) / 86400000);
        const color = days < 0 ? 'var(--rose)' : (days < 14 ? 'var(--amber)' : '');
        return `<span class="tiny ${days < 0 ? '' : 'dim'}" ${color ? `style="color:${color}"` : ''}>`
          + `${s.slice(0, 10)}<br>${days < 0 ? '已过期' : '剩 ' + days + ' 天'}</span>`;
      };
      const credCell = (s) => {
        if (!s) return '<span class="dim">—</span>';
        const at = s.has_at
          ? `<span class="pill ok" title="accessToken 长度">AT ${s.at_len}</span>`
          : '<span class="pill bad">AT 无</span>';
        const st = s.has_st
          ? `<span class="pill ok" title="sessionToken 长度">ST ${s.st_len}</span>`
          : '<span class="pill bad" title="缺少 sessionToken，无法用于兑换">ST 缺</span>';
        return at + ' ' + st;
      };
      // 套餐格：模块级 planPill（含实时/未检测/检测失败标记）+ 账号侧的标记
      const planCell = (s) => planPill(s)
        + (s && s.mfa ? ' <span class="pill unk" title="已开启二次验证">MFA</span>' : '')
        + (s && s.totp ? ' <span class="pill unk" title="已绑定 TOTP">TOTP</span>' : '');

      st.refs.body.innerHTML = list.length ? `<table>
        <thead><tr>
          <th style="width:34px"><input type="checkbox" id="ac-head"></th>
          <th>#</th><th>邮箱</th><th>昵称</th><th>套餐</th><th>健康</th><th>凭证</th>
          <th>注册时间</th><th>到期</th><th>出口</th><th></th>
        </tr></thead>
        <tbody>${list.map((x) => {
          const h = healthOf(x);
          return `<tr>
          <td><input type="checkbox" data-pick="${x.id}" data-has-st="${x.has_st ? 1 : 0}"></td>
          <td class="mono">${x.id}</td>
          <td class="tiny">${esc(x.email)}${x.console_id ? ''
            : ' <span class="pill unk" title="控制台库里没有这个账号，任务要引用它需先入库">未入库</span>'}</td>
          <td>${esc(x.user_name) || '<span class="dim">—</span>'}</td>
          <td>${planCell(x)}</td>
          <td><span class="pill ${h[1]}">${h[0]}</span></td>
          <td>${credCell(x)}</td>
          <td class="tiny dim">${esc((x.created_at || '').slice(0, 16))}</td>
          <td>${expireCell(x.expires)}</td>
          <td class="tiny dim mono">${esc((x.proxy_used || '').slice(0, 30))}</td>
          <td style="white-space:nowrap">
            <button class="btn sm" data-act="detail" data-id="${x.id}">详情</button>
            <button class="btn sm" data-act="one" data-id="${x.id}">取 session</button>
            <button class="btn sm" data-act="plan" data-id="${x.id}">检测</button>
            <button class="btn sm danger" data-act="del" data-id="${x.id}"
              data-console="${x.console_id || ''}"${x.console_id ? ''
              : ' disabled title="该账号不在控制台库里，无需删除"'}>删除</button></td></tr>`;
        }).join('')}</tbody></table>` : '<div class="empty">还没有账号</div>';

      const head = $('#ac-head', st.refs.body);
      if (head) {
        head.onchange = () => {
          $$('#ac-body input[data-pick]').forEach((cb) => { cb.checked = head.checked; });
          updatePickCount();
        };
      }
      updatePickCount();
      renderSessionJob(st.refs, sess.job);
      if (sess.job && sess.job.running) pollSessionJob();

      // 套餐检测：拿上次/进行中的检测进度，页面切回来时不会丢状态
      let planJob = null;
      let planSummary = null;
      try {
        planJob = (await api.get('/api/accounts/plan-check/status', { silent: true })).job;
        planSummary = await api.get('/api/accounts/plans', { silent: true });
      } catch { /* 接口未挂载时静默 */ }
      renderPlanJob(st.refs, planJob, planSummary);
      if (planJob && planJob.running) pollPlanJob();

      // 池维护：库存条 + 维护进度（原来在独立的「账号池」页，现已并入本页）
      try {
        const pool = await api.get('/api/pool/status', { silent: true });
        const c = await api.get('/api/pool/config', { silent: true })
          .catch(() => ({ config: {} }));
        const cfg = c.config || {};
        if (st.refs.stock) st.refs.stock.innerHTML = poolStockLine(pool);
        const put = (sel, val) => { const el = $(sel); if (el) el.value = val; };
        put('#ac-target', cfg.pool_target_accounts || pool.target);
        put('#ac-minmail', cfg.pool_min_email_material || pool.min_email);
        put('#ac-batch', cfg.pool_probe_batch || pool.probe_batch);
        put('#ac-interval', cfg.pool_maintain_interval_minutes || pool.interval_minutes);
        const autoEl = $('#ac-auto');
        if (autoEl) {
          autoEl.checked = (cfg.pool_auto_maintain ?? (pool.auto_maintain ? '1' : '0')) === '1';
        }
        const monEl = $('#ac-maintain-on');
        if (monEl) monEl.checked = true;
        renderPoolJob(st.refs, pool.job);
        if (pool.job && pool.job.running) pollPoolJob();
      } catch { /* 池接口未挂载时静默 */ }
    },
  };

  /* ---------------------------------------------------------- 邮箱库 */
  VIEWS.mailbox = {
    title: '邮箱库',
    sub: '注册用的邮箱素材：导入批次、抽查凭证、补货与归档',
    ttl: 15000,
    onError: false,
    tools(st) {
      $('#viewTools').innerHTML = `
        <select id="mb-status" style="width:118px">
          <option value="">全部状态</option>
          <option value="available">可用</option>
          <option value="used">已用</option>
          <option value="failed">失败</option>
        </select>
        <input type="text" id="mb-q" placeholder="搜索邮箱…" style="width:170px">
        <button class="btn sm" id="mb-reload">查询</button>
        <button class="btn sm" id="mb-import">从素材文件导入</button>
        <button class="btn sm" id="mb-paste">粘贴导入</button>
        <button class="btn sm" id="mb-probe">抽查凭证</button>
        <button class="btn sm" id="mb-reset">失败转可用</button>
        <button class="btn sm danger" id="mb-purge">清理归档</button>`;
      $('#mb-reload', $('#viewTools')).onclick = () => refresh('mailbox', { force: true });
      $('#mb-status', $('#viewTools')).onchange = () => refresh('mailbox', { force: true });
      $('#mb-q', $('#viewTools')).addEventListener('keydown', (e) => {
        if (e.key === 'Enter') refresh('mailbox', { force: true });
      });
      $('#mb-import', $('#viewTools')).onclick = (e) => withBusy(e.target, async () => {
        const r = await api.post('/api/mailbox/import', {});
        toast(`导入完成：新增 ${r.inserted}，跳过重复 ${r.skipped}`);
        refresh('mailbox', { force: true });
      });
      $('#mb-paste', $('#viewTools')).onclick = () => openMailboxPaster();
      $('#mb-probe', $('#viewTools')).onclick = (e) => withBusy(e.target, async () => {
        const r = await api.get('/api/mailbox/probe?limit=3');
        const bad = (r.results || []).filter((x) => !x.ok);
        toast(`抽查 ${r.checked} 个，有效 ${r.passed} 个`
          + (bad.length ? `；异常：${bad.map((x) => x.email + '(' + x.reason + ')').join(', ')}` : ''),
          bad.length ? 'bad' : 'ok', 9000);
      });
      $('#mb-reset', $('#viewTools')).onclick = (e) => withBusy(e.target, async () => {
        if (!confirm('把所有 failed 状态的邮箱放回可用池？')) return;
        const r = await api.post('/api/mailbox/bulk', { action: 'reset_failed' });
        toast(`已恢复 ${r.affected} 条`);
        refresh('mailbox', { force: true });
      });
      $('#mb-purge', $('#viewTools')).onclick = (e) => withBusy(e.target, async () => {
        if (!confirm('永久删除所有已归档的邮箱记录？此操作不可撤销。')) return;
        const r = await api.post('/api/mailbox/bulk', { action: 'purge_archived' });
        toast(`已清理 ${r.affected} 条`);
        refresh('mailbox', { force: true });
      });
    },
    build(sec) {
      sec.innerHTML = `
        <div class="grid g4" id="mb-kpi"></div>
        <div class="card" style="margin-top:14px"><h3>素材文件 <span class="tag" id="mb-files-tag">—</span></h3>
          <div id="mb-files" class="tiny dim">加载中…</div></div>
        <div class="card"><h3>邮箱列表 <span class="tag" id="mb-count">—</span>
          <span class="tiny dim" id="mb-page"></span></h3>
          <div id="mb-body" style="overflow:auto"><div class="empty">加载中…</div></div></div>`;
      const refs = {
        kpi: $('#mb-kpi', sec), files: $('#mb-files', sec), filesTag: $('#mb-files-tag', sec),
        body: $('#mb-body', sec), count: $('#mb-count', sec), page: $('#mb-page', sec),
      };
      refs.body.addEventListener('click', (e) => {
        const btn = e.target.closest('button[data-act]');
        if (!btn) return;
        const { act, id } = btn.dataset;
        if (act === 'del') {
          if (!confirm(`删除邮箱记录 #${id}？`)) return;
          withBusy(btn, async () => {
            await api.del(`/api/mailbox/${id}`);
            toast('已删除'); refresh('mailbox', { force: true });
          });
        } else if (act === 'avail' || act === 'used' || act === 'failed') {
          withBusy(btn, async () => {
            await api.post(`/api/mailbox/${id}/status`, { status: act });
            toast(`已改为 ${act}`); refresh('mailbox', { force: true });
          });
        } else if (act === 'arch' || act === 'unarch') {
          withBusy(btn, async () => {
            await api.post(`/api/mailbox/${id}/archive`, { archived: act === 'arch' });
            toast(act === 'arch' ? '已归档' : '已取消归档');
            refresh('mailbox', { force: true });
          });
        }
      });
      return refs;
    },
    async load(st) {
      const status = $('#mb-status', $('#viewTools'))?.value || '';
      const q = $('#mb-q', $('#viewTools'))?.value.trim() || '';
      const data = await api.get(
        `/api/mailbox?status=${encodeURIComponent(status)}&q=${encodeURIComponent(q)}&size=100`,
        { silent: true });

      const s = data.stats || {};
      const kpi = (label, value, note, cls) => `<div class="kpi">
        <div class="k">${label}</div>
        <div class="v" ${cls ? `style="color:${cls}"` : ''}>${value}</div>
        <div class="m">${note || ''}</div></div>`;
      st.refs.kpi.innerHTML =
        kpi('可用邮箱', s.available ?? 0, '可被注册领取', '#8ff0cd')
        + kpi('已用', s.used ?? 0, '已被任务占用')
        + kpi('失败', s.failed ?? 0, '尝试后回收', (s.failed ? '#ffadb3' : ''))
        + kpi('总数', s.total ?? 0, `本次筛选 ${data.total} 条`);

      const files = data.files || [];
      st.refs.filesTag.textContent = files.filter((f) => !f.missing).length + ' 个文件';
      st.refs.files.innerHTML = files.map((f) => f.missing
        ? `<div>✗ <code>${esc(f.name)}</code> — 不存在</div>`
        : `<div>✓ <code>${esc(f.name)}</code> — ${f.lines} 条有效行 · ${(f.size / 1024).toFixed(1)}KB · ${esc(f.mtime)}</div>`
      ).join('') || '<div>没有素材文件</div>';

      st.refs.count.textContent = `${data.items.length} / ${data.total}`;
      st.refs.page.textContent = data.total > data.items.length
        ? `（仅显示前 ${data.items.length} 条，可用搜索缩小范围）` : '';

      if (!data.items.length) {
        st.refs.body.innerHTML = '<div class="empty">没有匹配的邮箱。点上方「从素材文件导入」或「粘贴导入」补充。</div>';
        return;
      }
      const pill = (s2) => {
        const map = { available: 'ok', used: 'unk', failed: 'bad' };
        return `<span class="pill ${map[s2] || 'unk'}">${esc(s2)}</span>`;
      };
      st.refs.body.innerHTML = `<table>
        <thead><tr><th>#</th><th>邮箱</th><th>状态</th><th>素材完整性</th><th>来源</th><th>更新时间</th><th>操作</th></tr></thead>
        <tbody>${data.items.map((m) => {
          const mat = m.material || {};
          const matOk = mat.has_refresh_token && mat.has_client_id;
          return `<tr${m.archived ? ' style="opacity:.55"' : ''}>
            <td class="mono">${m.id}</td>
            <td class="tiny" title="${esc(m.email)}">${esc(m.email_masked)}</td>
            <td>${pill(m.status)}${m.archived ? ' <span class="pill unk">已归档</span>' : ''}</td>
            <td class="tiny">${matOk
              ? `<span class="pill ok">完整</span> <span class="dim">rt=${mat.rt_length}</span>`
              : '<span class="pill bad">缺凭证</span>'}</td>
            <td class="tiny dim">${esc(m.source || '—')}</td>
            <td class="tiny dim">${esc(m.updated_at || m.created_at)}</td>
            <td style="white-space:nowrap">
              ${m.status !== 'available' ? `<button class="btn sm" data-act="avail" data-id="${m.id}">转可用</button>` : ''}
              ${m.status !== 'used' ? `<button class="btn sm" data-act="used" data-id="${m.id}">标记已用</button>` : ''}
              ${m.status !== 'failed' ? `<button class="btn sm warn" data-act="failed" data-id="${m.id}">标失败</button>` : ''}
              <button class="btn sm" data-act="${m.archived ? 'unarch' : 'arch'}" data-id="${m.id}">${m.archived ? '取消归档' : '归档'}</button>
              <button class="btn sm danger" data-act="del" data-id="${m.id}">删除</button>
            </td></tr>`;
        }).join('')}</tbody></table>`;
    },
  };

  function openMailboxPaster() {
    const host = $('#drawerHost');
    host.innerHTML = `<div class="drawer" style="width:min(720px,95vw)">
      <div class="head"><div><div class="mono" style="font-size:15px">粘贴导入邮箱</div>
        <div class="tiny dim">每行一条，格式：<code>邮箱----密码----clientId----refreshToken</code></div></div>
        <button class="btn sm" id="mp-close">关闭</button></div>
      <div class="card">
        <label class="f"><span>邮箱行（支持一次粘贴多行）</span>
          <textarea id="mp-text" style="min-height:260px" placeholder="user@outlook.com----password----9e5f94bc-....----M.C510_BAY..."></textarea></label>
        <div class="row"><button class="btn primary" id="mp-go">导入</button>
          <span class="tiny dim" id="mp-hint"></span></div>
      </div></div>`;
    $('#mp-close').onclick = () => { host.innerHTML = ''; };
    const ta = $('#mp-text');
    ta.addEventListener('input', () => {
      const n = ta.value.split('\n').filter((l) => l.trim() && l.includes('----')).length;
      $('#mp-hint').textContent = n ? `识别到 ${n} 条有效行` : '';
    });
    $('#mp-go').onclick = (e) => withBusy(e.target, async () => {
      const text = ta.value;
      if (!text.trim()) { toast('内容为空', 'bad'); return; }
      const r = await api.post('/api/mailbox/paste', { text });
      toast(`导入完成：解析 ${r.parsed} 条，新增 ${r.inserted}，跳过重复 ${r.skipped}`);
      host.innerHTML = '';
      refresh('mailbox', { force: true });
    });
  }

  /* --------------------------------------------- 批量取 session 的辅助逻辑 */
  let sessionJobTimer = null;

  function updatePickCount() {
    const picked = $$('#ac-body input[data-pick]').filter((cb) => cb.checked);
    const el = $('#ac-picked');
    if (!el) return;
    if (!picked.length) { el.textContent = ''; return; }
    const missing = picked.filter((cb) => cb.dataset.hasSt === '0').length;
    el.textContent = `已选 ${picked.length} 个`
      + (missing ? `（其中 ${missing} 个缺 session）` : '');
  }

  function renderSessionJob(refs, job) {
    if (!refs || !refs.job) return;
    if (!job || (!job.running && !job.total && !(job.results || []).length)) {
      refs.jobTag.textContent = '空闲';
      refs.job.textContent = '没有正在运行的任务';
      return;
    }
    const done = job.done || 0, total = job.total || 0;
    const pct = total ? Math.round(done * 100 / total) : 0;
    const conc = job.concurrency || 1;
    const inflight = Math.max(0, Math.min(conc, total - done));
    refs.jobTag.textContent = job.running
      ? `进行中 ${done}/${total}${conc > 1 ? ` · 并发 ${conc}` : ''}`
      : `已结束 ${done}/${total}${conc > 1 ? ` · 并发 ${conc}` : ''}`;
    const rows = (job.results || []).slice(-10).map((r) => {
      const mark = r.st_len ? '✓' : (r.status === 'live' ? '~' : '✗');
      return `<div class="${r.st_len ? '' : 'dim'}">${mark} #${r.id} ${esc(r.email || '')} `
        + `${esc(r.status || '')}${r.st_len ? ' ST=' + r.st_len : ''}`
        + `${r.elapsed ? ' (' + r.elapsed + 's)' : ''}`
        + `${r.detail ? ' — ' + esc(r.detail) : ''}</div>`;
    }).join('');
    refs.job.innerHTML =
      `<div>成功 ${job.ok || 0} · 失败 ${job.failed || 0} · ${pct}%`
      + (job.running && inflight > 1 ? ` · ${inflight} 个正在跑` : '')
      + (job.running && inflight === 1 && job.current ? ` · 当前：${esc(job.current)}` : '')
      + `</div>`
      + `<div style="height:4px;background:#0a0f16;border-radius:3px;margin:8px 0;overflow:hidden">`
      + `<div style="height:100%;width:${pct}%;background:linear-gradient(90deg,#2ee6a8,#7c8cff)"></div></div>`
      + (rows || '<div class="dim">等待首个结果…</div>');
    const stopBtn = $('#ac-stopjob');
    if (stopBtn) stopBtn.classList.toggle('hide', !job.running);
  }

  function pollSessionJob() {
    if (sessionJobTimer) return;
    const tick = async () => {
      try {
        const r = await api.get('/api/accounts/refresh-session/status', { silent: true });
        const job = r.job || {};
        const st = viewState.accounts;
        renderSessionJob(st && st.refs, job);
        if (!job.running) {
          clearInterval(sessionJobTimer);
          sessionJobTimer = null;
          toast(`批量完成：成功 ${job.ok || 0}，失败 ${job.failed || 0}`);
          refresh('accounts', { force: true });
        }
      } catch { /* 静默继续轮询 */ }
    };
    tick();
    sessionJobTimer = setInterval(tick, 5000);
  }

  /* ------------------------------------------------- 套餐检测 */
  let planJobTimer = null;

  async function startPlanCheck(st, mode) {
    const picked = $$('#ac-body input[data-pick]').filter((cb) => cb.checked)
      .map((cb) => Number(cb.dataset.pick));
    const conc = Number($('#ac-pconc').value) || (mode === 'deep' ? 2 : 6);
    const deep = mode === 'deep';
    const scopeTxt = picked.length ? `勾选的 ${picked.length} 个账号` : '全部账号';
    const eta = deep
      ? 'AT 失效的账号要重新登录一次（每个 1~3 分钟），整体可能很久'
      : '每个账号 2~6 秒';
    if (!confirm(`检测套餐（${deep ? '深度' : '快速'}）\n\n`
      + `范围：${scopeTxt}\n并发：${conc}\n耗时：${eta}\n\n`
      + (deep
        ? '深度检测会对 AT 失效的账号走重登链路（过邮箱 OTP）换一份全新会话。'
        : '快速检测只验证现有 AT；AT 被撤销的账号会被标出来，值保持注册快照。'))) return;
    const body = picked.length
      ? { ids: picked, mode, concurrency: conc }
      : { scope: 'all', mode, concurrency: conc };
    const r = await api.post('/api/accounts/plan-check', body);
    toast(`已开始检测 ${r.total} 个账号（${deep ? '深度' : '快速'}，并发 ${r.concurrency}）`);
    pollPlanJob();
  }

  function renderPlanJob(refs, job, summary) {
    if (!refs || !refs.planJob) return;
    if (!job || (!job.running && !job.total)) {
      // 重启后 _JOB 是空的，但结果已经落库 —— 用库里的汇总补齐，别让页面
      // 看起来像"从没检测过"。
      refs.planJobTag.textContent = '空闲';
      const checked = (summary && summary.checked) || 0;
      const total = (summary && summary.total) || 0;
      const groups = (summary && summary.groups) || {};
      const gt = Object.keys(groups).map((k) => `${k} ${groups[k]}`).join(' · ');
      refs.planJob.innerHTML = checked
        ? `<div>库内已有 <b>${checked}/${total}</b> 个检测结果${gt ? ` · 套餐：${esc(gt)}` : ''}</div>`
          + `<div class="dim" style="margin-top:6px">点「检测套餐」重拉一次实时值；`
          + `「深度检测」会对 AT 失效的账号走重登链路换新会话。</div>`
        : '还没有跑过检测。列表里的套餐是注册时的快照，点上方「检测套餐」拿实时值。';
      const btn = $('#ac-plan-stop');
      if (btn) btn.classList.add('hide');
      return;
    }
    const done = job.done || 0;
    const total = job.total || 0;
    const pct = total ? Math.round(done * 100 / total) : 0;
    const plans = job.plans || {};
    const planTxt = Object.keys(plans).map((k) => `${k} ${plans[k]}`).join(' · ');
    refs.planJobTag.textContent = `${job.mode === 'deep' ? '深度' : '快速'} `
      + (job.running ? `进行中 ${done}/${total}` : `已结束 ${done}/${total}`);
    const rows = (job.results || []).slice(-8).map((r) => {
      const mark = r.state === 'ok' ? '✓' : (r.state === 'token_invalid' ? '·' : '✗');
      return `<div class="${r.state === 'ok' ? '' : 'dim'}">${mark} #${r.id} ${esc(r.email || '')} `
        + `${esc(r.plan_type || '')}${r.via ? ' · ' + esc(r.via) : ''}`
        + `${r.ms ? ' · ' + Math.round(r.ms / 1000) + 's' : ''}`
        + `${r.error ? ' — ' + esc(r.error) : ''}</div>`;
    }).join('');
    refs.planJob.innerHTML =
      `<div>成功 ${job.ok || 0} · 失败 ${job.failed || 0} · ${pct}%`
      + (planTxt ? ` · 套餐：${esc(planTxt)}` : '')
      + (job.running && job.current ? ` · 当前：${esc(job.current)}` : '')
      + (job.elapsed && !job.running ? ` · 耗时 ${job.elapsed}s` : '')
      + `</div>`
      + `<div style="height:4px;background:#0a0f16;border-radius:3px;margin:8px 0;overflow:hidden">`
      + `<div style="height:100%;width:${pct}%;background:linear-gradient(90deg,#2ee6a8,#7c8cff)"></div></div>`
      + (rows || '<div class="dim">等待首个结果…</div>');
    const stopBtn = $('#ac-plan-stop');
    if (stopBtn) stopBtn.classList.toggle('hide', !job.running);
  }

  function pollPlanJob() {
    if (planJobTimer) return;
    const tick = async () => {
      try {
        const r = await api.get('/api/accounts/plan-check/status', { silent: true });
        const job = r.job || {};
        const st = viewState.accounts;
        if (job.running) {
          renderPlanJob(st && st.refs, job);
          return;
        }
        // 结束时补一次库内汇总，让进度卡在空闲态也说得清结果
        clearInterval(planJobTimer);
        planJobTimer = null;
        let sum = null;
        try { sum = await api.get('/api/accounts/plans', { silent: true }); } catch { /* 忽略 */ }
        renderPlanJob(st && st.refs, job, sum);
        const plans = Object.keys(job.plans || {}).map((k) => `${k} ${job.plans[k]}`).join('，');
        toast(`套餐检测完成：成功 ${job.ok || 0}，失败 ${job.failed || 0}`
          + (plans ? `（${plans}）` : ''), 'ok', 8000);
        refresh('accounts', { force: true });
      } catch { /* 静默继续轮询 */ }
    };
    tick();
    planJobTimer = setInterval(tick, 5000);
  }

  /* ------------------------------------------------- 账号详情（全字段） */
  async function openAccountDetail(accountId) {
    const host = $('#drawerHost');
    host.innerHTML = `<div class="drawer" style="width:min(760px,96vw)">
      <div class="head"><div><div class="mono" style="font-size:15px">账号详情 #${accountId}</div>
        <div class="tiny dim">加载中…</div></div>
        <button class="btn sm" id="ad-close">关闭</button></div>
      <div class="card"><div class="empty">加载中…</div></div></div>`;
    $('#ad-close').onclick = () => { host.innerHTML = ''; };

    let d;
    try {
      d = await api.get(`/api/accounts/${accountId}/session`, { silent: true });
    } catch (e) {
      host.querySelector('.card').innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`;
      return;
    }

    const row = (k, v, mono) => `<div style="display:flex;gap:12px;padding:7px 0;border-bottom:1px solid var(--line-soft)">
      <div class="tiny dim" style="flex:0 0 110px">${esc(k)}</div>
      <div class="${mono ? 'mono' : ''}" style="flex:1;word-break:break-all;font-size:13px">${v || '<span class="dim">—</span>'}</div>
    </div>`;

    const planCls = d.plan_type === 'free' ? 'unk' : 'ok';
    const stPill = d.has_st
      ? `<span class="pill ok">有（${d.st_len} 字符）</span>`
      : '<span class="pill bad">缺（无法用于兑换）</span>';
    const expTxt = d.expires || '';

    const group = (title, rows) => `<div style="margin-bottom:18px">
      <div class="tiny dim" style="margin-bottom:6px;letter-spacing:.06em">${esc(title)}</div>
      ${rows.join('')}</div>`;

    host.innerHTML = `<div class="drawer" style="width:min(760px,96vw)">
      <div class="head"><div>
        <div class="mono" style="font-size:15px">账号详情 #${d.id}</div>
        <div class="tiny dim">${esc(d.email || '')}</div></div>
        <button class="btn sm" id="ad-close">关闭</button></div>
      <div class="card">

        ${group('账号身份', [
          row('邮箱', esc(d.email || '')),
          row('昵称', esc(d.user_name || '')),
          row('user_id', esc(d.user_id || ''), true),
          row('account_id', esc(d.account_id || ''), true),
        ])}

        ${group('套餐与安全', [
          row('套餐', `<span class="pill ${planCls}">${esc(d.plan_type || '未知')}</span>`
            + (d.plan_display ? ' ' + esc(d.plan_display) : '')),
          row('检测状态', d.plan_checked_at
            ? `<span class="pill ${d.plan_state === 'ok' ? 'ok' : 'bad'}">${esc(d.plan_state || '—')}</span> `
              + `<span class="tiny dim">${esc(d.plan_checked_at)}</span>`
              + (d.plan_error ? ` <span class="tiny dim">${esc(d.plan_error)}</span>` : '')
            : '<span class="pill unk">未检测</span> <span class="tiny dim">当前值是注册时的快照</span>'),
          row('注册快照', esc(d.plan_snapshot || '—')),
          row('订阅明细', d.plan_detail && d.plan_detail.subscription_plan
            ? esc(`${d.plan_detail.subscription_plan}`
              + (d.plan_detail.has_active_subscription ? ' · 有效订阅' : ' · 无有效订阅')
              + (d.plan_detail.expires_at ? ` · 到期 ${String(d.plan_detail.expires_at).slice(0, 10)}` : '')
              + (d.plan_detail.plus_trial_eligible ? ' · 可享 Plus 试用' : ''))
            : '<span class="dim">—</span>'),
          row('二次验证', d.mfa ? '已开启 MFA' : '未开启'),
          row('TOTP 密钥', d.totp ? '已绑定' : '未绑定'),
        ])}

        ${group('登录凭证', [
          row('accessToken', d.at_len ? `<span class="pill ok">${d.at_len} 字符</span>` : '<span class="pill bad">缺失</span>'),
          row('sessionToken', stPill),
          row('可用性', d.at_len && d.has_st
            ? '<span class="pill ok">完整，可直接用于兑换</span>'
            : '<span class="pill bad">不完整</span>'),
        ])}

        ${group('时间', [
          row('注册时间', esc(d.created_at || '')),
          row('凭证到期', esc(expTxt)),
        ])}

        ${group('来源与出口', [
          row('邮箱来源', esc(d.email_source || '')),
          row('使用出口', esc(d.proxy_used || ''), true),
          row('device_id', esc(d.device_id || ''), true),
          row('Codex 状态', esc(d.codex_status || '')),
        ])}

        <div class="tiny dim" style="margin-bottom:6px;letter-spacing:.06em">可复制的 session JSON</div>
        <textarea id="ad-json" readonly style="width:100%;min-height:150px;font-family:var(--mono);font-size:12px"
          >${esc(d.session_json || '（无凭据，无法生成）')}</textarea>
        <div class="row" style="margin-top:8px">
          <button class="btn primary" id="ad-copy">复制 session JSON</button>
          <button class="btn sm" id="ad-refetch">重新获取 session</button>
          <button class="btn sm" id="ad-plan">检测套餐</button>
          <button class="btn sm" id="ad-plan-deep">深度检测</button>
        </div>
      </div></div>`;

    $('#ad-close').onclick = () => { host.innerHTML = ''; };
    $('#ad-copy').onclick = (e) => withBusy(e.target, async () => {
      const ta = $('#ad-json');
      try {
        await navigator.clipboard.writeText(ta.value);
        toast('session JSON 已复制到剪贴板');
      } catch {
        ta.select();
        document.execCommand('copy');
        toast('已复制（兼容模式）');
      }
    });
    $('#ad-refetch').onclick = (e) => withBusy(e.target, async () => {
      await api.post('/api/accounts/refresh-session', { ids: [d.id] });
      toast('已开始重新获取，完成后刷新本页查看');
      pollSessionJob();
    });
    $('#ad-plan').onclick = (e) => withBusy(e.target, async () => {
      await api.post('/api/accounts/plan-check', { ids: [d.id], mode: 'fast' });
      toast('已开始检测套餐，完成后列表会刷新');
      pollPlanJob();
    });
    $('#ad-plan-deep').onclick = (e) => withBusy(e.target, async () => {
      await api.post('/api/accounts/plan-check', { ids: [d.id], mode: 'deep', concurrency: 1 });
      toast('已开始深度检测（AT 失效时要重登，约 1~3 分钟）');
      pollPlanJob();
    });
  }

  function openAccountEditor(accountId) {
    const host = $('#drawerHost');
    host.innerHTML = `<div class="drawer" style="width:min(620px,95vw)">
      <div class="head"><div><div class="mono" style="font-size:15px">编辑账号 #${accountId}</div>
        <div class="tiny dim">留空字段不修改；填 session 会整体覆盖</div></div>
        <button class="btn sm" id="ae-close">关闭</button></div>
      <div class="card">
        <label class="f"><span>名称</span><input type="text" id="ae-name"></label>
        <label class="f"><span>邮箱</span><input type="text" id="ae-email"></label>
        <label class="f"><span>套餐</span><input type="text" id="ae-plan"></label>
        <label class="f"><span>备注</span><input type="text" id="ae-note"></label>
        <label class="f"><span>新的 session JSON（可留空）</span><textarea id="ae-session" style="min-height:150px"></textarea></label>
        <button class="btn primary" id="ae-save">保存</button>
      </div></div>`;
    $('#ae-close').onclick = () => { host.innerHTML = ''; };
    $('#ae-save').onclick = (e) => withBusy(e.target, async () => {
      const body = {};
      for (const [key, sel] of [['name', '#ae-name'], ['email', '#ae-email'], ['plan_type', '#ae-plan'], ['note', '#ae-note']]) {
        const v = $(sel).value.trim();
        if (v) body[key] = v;
      }
      const s = $('#ae-session').value.trim();
      if (s) body.session_json = s;
      if (!Object.keys(body).length) { toast('没有要修改的内容', 'bad'); return; }
      await api.put(`/api/accounts/${accountId}`, body);
      toast('账号已更新');
      host.innerHTML = '';
      refresh('accounts', { force: true });
    });
  }

  /* ================================================================ 设置 */
  const SETTING_GROUPS = [
    { title: '调度', keys: ['concurrency', 'task_timeout', 'auto_proxy', 'default_country', 'default_sticky_minutes', 'auto_rotate_on_fail'] },
    { title: 'ProxyGateway 动态住宅', keys: ['pgw_gateway_host', 'pgw_gateway_port', 'pgw_username', 'pgw_password', 'pgw_dev_token', 'pgw_plan', 'pgw_protocol', 'proxy_timeout'] },
    { title: '出口池自愈', keys: ['proxy_autosupply', 'proxy_pool_min_healthy', 'proxy_supply_interval'] },
    { title: '开卡与销卡策略', keys: ['auto_open_card', 'open_card_dry_run', 'auto_open_card_buffer', 'open_card_extra_usd', 'fx_rate_mode', 'fx_manual_php', 'fx_manual_egp', 'fx_manual_clp', 'auto_cancel_card_on_success'] },
    { title: '卡台外币虚拟卡（卡台）', keys: ['card_base_url', 'card_app_key', 'card_app_secret', 'card_type', 'card_currency', 'card_bill_currency', 'card_use_time', 'card_mcc_group', 'card_active_days', 'card_company_rate'] },
    { title: '卡台双签（2026-10-20 起）', keys: ['card_sign_mode', 'card_private_key_path', 'card_merchant_private_key'] },
    { title: '卡台异步回调', keys: ['card_notify_enabled', 'card_notify_token', 'card_notify_allow_ips'] },
    { title: '静态 socks5 专用通道（注册用）', keys: ['static_ip_enabled', 'static_ip_scheme', 'static_ip_file', 'static_ip_pool'] },
    { title: '判据与预算', keys: ['captcha_api_key', 'captcha_api_base', 'processor_budget_seconds', 'upgrade_time_budget_seconds', 'settle_poll_seconds', 'captcha_config_path'] },
  ];
  const SETTING_LABEL = {
    concurrency: '并发任务数（业务为单 slot 设计，建议 1）', task_timeout: '单任务超时（秒）',
    auto_proxy: '自动挑选出口（1/0）', default_country: '默认出口国家', default_sticky_minutes: '默认粘性分钟数',
    auto_rotate_on_fail: '失败后自动换出口（1/0）',
    pgw_gateway_host: '网关主机', pgw_gateway_port: '网关端口', pgw_username: '基础用户名',
    pgw_password: '密码（留空不变）', pgw_dev_token: 'Dev Token', pgw_plan: '套餐 plan_name',
    pgw_protocol: '协议（处理器只支持 http）', proxy_timeout: '提取/探测超时（秒）',
    proxy_autosupply: '后台自动补给（1/0）', proxy_pool_min_healthy: '池内最少健康出口数',
    proxy_supply_interval: '补给检查间隔（秒）',
    auto_open_card: '任务未选卡时自动开卡（1/0，真实扣费）', open_card_dry_run: '开卡演练（1 = 只算钱不开卡）',
    auto_open_card_buffer: '额度缓冲系数（1 = 不加成）', open_card_extra_usd: '额外加多少 U（默认 10）',
    fx_rate_mode: '汇率来源 auto / manual', fx_manual_php: '手动汇率 1 USD = ? PHP',
    fx_manual_egp: '手动汇率 1 USD = ? EGP', fx_manual_clp: '手动汇率 1 USD = ? CLP',
    auto_cancel_card_on_success: '支付成功即销卡（1/0）',
    card_base_url: '卡台接口基址', card_app_key: '卡台 appKey', card_app_secret: '卡台 app_secret（留空不变）',
    card_type: '开卡卡种', card_currency: '刷卡/开卡币种', card_bill_currency: '结算币种',
    card_use_time: '卡类型 0 单次 / 1 多次', card_mcc_group: 'MCC 组 flight/hotel/ecom/trv',
    card_active_days: '有效期（今天 + N 天）', card_company_rate: '汇率加成 0.01 = 1%',
    card_sign_mode: '双签开关 off / on / auto（auto = 配了私钥就签）',
    card_private_key_path: '私钥文件路径（优先于下面的输入框）',
    card_merchant_private_key: '商户私钥 PKCS#8（PEM 或单行 Base64，留空不变）',
    card_notify_enabled: '接收卡台回调（1/0）',
    card_notify_token: '回调校验 token（拼在回调地址 ?token=，留空不校验）',
    card_notify_allow_ips: '回调来源 IP 白名单（逗号分隔，支持 CIDR，留空不限）',
    static_ip_enabled: '注册走静态 socks5（1/0）',
    static_ip_scheme: '协议 socks5h（推荐，DNS 走代理）或 socks5',
    static_ip_file: '池文件路径（每行一条，优先于下面的输入框）',
    static_ip_pool: '池内容（分号分隔，格式 socks5://u:p@host:port 或 host:port:user:pass）',
    captcha_api_key: '2captcha key（写入 config.json；留空则遇挑战转人工）',
    captcha_api_base: '打码服务商端点（留空=官方 2captcha；兼容 YesCaptcha/CapSolver 等）', processor_budget_seconds: '处理器预算（秒）',
    upgrade_time_budget_seconds: '升级链预算（秒）', settle_poll_seconds: '结算轮询（秒）',
    captcha_config_path: '打码配置路径',
  };

  VIEWS.settings = {
    title: '设置',
    sub: '改完点保存：会同步重写 modules/config/config.json（代理池 + 打码 key）',
    ttl: 60000,
    onError: false,
    tools(st) {
      $('#viewTools').innerHTML = '<button class="btn primary sm" id="s-save">保存全部设置</button>';
      $('#s-save').onclick = (e) => withBusy(e.target, async () => {
        const payload = {};
        $$('#views [data-set]').forEach((el) => { payload[el.dataset.set] = el.value; });
        await api.put('/api/settings', payload);
        toast('设置已保存');
        refresh('settings', { force: true });
      });
    },
    build(sec) {
      sec.innerHTML = `${SETTING_GROUPS.map((g) => `<div class="card"><h3>${esc(g.title)}</h3>
        ${g.keys.map((k) => `<label class="f"><span>${esc(SETTING_LABEL[k] || k)} <code>${esc(k)}</code></span>
          <input type="text" data-set="${esc(k)}"></label>`).join('')}
      </div>`).join('')}
      <div class="grid g2" style="margin-top:14px">
        <div class="card"><h3>修改控制台口令</h3>
          <label class="f"><span>新口令（≥8 位）</span><input type="password" id="pw-new"></label>
          <button class="btn" id="pw-save">更新口令</button></div>
        <div class="card"><h3>动作</h3>
          <div class="row"><button class="btn" id="s-sync">重写代理配置</button>
          <button class="btn" id="s-fx">查看当前汇率</button></div>
          <div class="tiny dim" style="margin-top:10px" id="s-fxout"></div></div>
      </div>`;
      const refs = { inputs: $$('[data-set]', sec) };
      $('#pw-save', sec).onclick = (e) => withBusy(e.target, async () => {
        await api.post('/api/password', { new_password: $('#pw-new').value });
        toast('口令已更新');
      });
      $('#s-sync', sec).onclick = (e) => withBusy(e.target, async () => {
        const payload = {};
        $$('#views [data-set]').forEach((el) => { payload[el.dataset.set] = el.value; });
        await api.put('/api/settings', payload);
        toast('已按当前设置重写代理配置');
      });
      $('#s-fx', sec).onclick = (e) => withBusy(e.target, async () => {
        const out = await api.get('/api/fx');
        $('#s-fxout').textContent = Object.entries(out.rates)
          .map(([k, v]) => `1 USD = ${Number(v.usd_rate).toFixed(2)} ${k}（${v.source}）`).join(' · ')
          + `　开卡币种 ${out.card_currency} · 额外加 ${out.extra_usd}U · 缓冲 ${out.buffer}`;
      });
      return refs;
    },
    async load(st) {
      const data = await api.get('/api/settings', { silent: true });
      const s = data.settings || {};
      st.refs.inputs.forEach((el) => {
        const key = el.dataset.set;
        if (document.activeElement === el) return;   // 不打断正在输入
        el.value = s[key] ?? '';
      });
    },
  };

  /* ================================================================ 启动 */
  async function boot() {
    showApp();
    await show(state.view);
    refreshSummary();
    clearInterval(state.summaryTimer);
    state.summaryTimer = setInterval(() => {
      if (document.visibilityState === 'visible') refreshSummary();
    }, 20000);
  }

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') {
      refreshSummary();
      if (state.view && viewState[state.view] && Date.now() - viewState[state.view].at > 30000) {
        refresh(state.view, { force: true });
      }
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closeDrawer();
    if (e.key === 'F5' || (e.ctrlKey && e.key === 'r')) return;
  });

  (async () => {
    try {
      const s = await api.get('/api/session', { silent: true });
      if (s.authenticated) boot(); else showLogin();
    } catch { showLogin(); }
  })();
})();
