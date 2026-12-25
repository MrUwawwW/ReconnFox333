'use strict';

(function () {
  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.prototype.slice.call((root || document).querySelectorAll(sel));

  const STAGES = [
    { key: 'subfinder', label: 'Subdomains', desc: 'in-scope subfinder + assetfinder' },
    { key: 'httpx', label: 'HTTP Probe', desc: 'status code + redirect' },
    { key: 'katana', label: 'URL Harvest', desc: 'katana + gau + waybackurls' },
    { key: 'dorking', label: 'Dorking', desc: 'sensitive files, redirect, XSS, SQLi, CSRF' },
    { key: 'dirsearch', label: 'Content Discovery', desc: 'dirsearch' },
    { key: 'grep_sensitive', label: 'Sensitive Grep', desc: 'true/FP/FN candidates per vuln with URL + status' },
    { key: 'export_txt', label: 'TXT Export', desc: 'status-aware exports' },
  ];

  const state = {
    currentId: null,
    current: null,
    eventSource: null,
    consoleCount: 0,
    polls: {},
    healthTimer: null,
    wasOffline: false,
  };

  function esc(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    }[c]));
  }
  function fmt(n) {
    return Number(n || 0).toLocaleString();
  }
  function fmtDate(v) {
    if (!v) return '-';
    const d = new Date(v);
    if (Number.isNaN(d.getTime())) return '-';
    return d.toLocaleString();
  }
  function toast(msg, isError) {
    const t = $('#toast');
    t.textContent = msg;
    t.classList.toggle('error', Boolean(isError));
    t.classList.add('show');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => t.classList.remove('show'), 2600);
  }
  async function api(path, options) {
    const res = await fetch(path, Object.assign({ headers: { 'Content-Type': 'application/json' } }, options || {}));
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `Request failed (${res.status})`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  /* ---------- stage grid ---------- */
  function renderStageGrid() {
    const grid = $('#stageGrid');
    grid.innerHTML = STAGES.map((s) => (
      `<label class="stage-item checked" data-stage="${esc(s.key)}" title="${esc(s.desc)}">` +
      `<input type="checkbox" checked value="${esc(s.key)}">` +
      `<span>${esc(s.label)}</span></label>`
    )).join('');
    grid.addEventListener('change', (e) => {
      if (e.target.matches('input[type=checkbox]')) {
        e.target.closest('.stage-item').classList.toggle('checked', e.target.checked);
        syncStageToggle();
      }
    });
    syncStageToggle();
  }
  function selectedStages() {
    return $$('#stageGrid input[type=checkbox]:checked').map((c) => c.value);
  }
  function syncStageToggle() {
    const total = STAGES.length;
    const checked = selectedStages().length;
    $('#toggleStages').textContent = checked === total ? 'clear all' : 'select all';
  }
  function toggleStages() {
    const total = STAGES.length;
    const checked = selectedStages().length;
    const target = checked === total ? false : true;
    $$('#stageGrid input[type=checkbox]').forEach((c) => {
      c.checked = target;
      c.closest('.stage-item').classList.toggle('checked', target);
    });
    syncStageToggle();
  }

  /* ---------- server health + tools ---------- */
  async function checkHealth() {
    try {
      const h = await api('/api/health');
      const card = $('#serverCard');
      card.classList.add('online');
      card.classList.remove('offline');
      $('#serverBadge').textContent = 'ONLINE';
      $('#serverAddr').textContent = `${h.host || '127.0.0.1'}:${h.port || location.port || 3333}`;
      $('#appVersion').textContent = 'v' + h.version;
      $('#footUptime').textContent = `${h.activeScans || 0} active scan(s) · up ${h.uptimeSeconds || 0}s`;
      $('#serverAddr').title = `server online · node ${h.node}`;
      if (state.wasOffline) {
        state.wasOffline = false;
        toast('Localhost server is back online');
      }
    } catch (err) {
      const card = $('#serverCard');
      card.classList.add('offline');
      card.classList.remove('online');
      $('#serverBadge').textContent = 'OFFLINE';
      if (!state.wasOffline) {
        state.wasOffline = true;
        toast('Localhost server is offline', true);
      }
    }
  }

  async function loadTools(refresh) {
    try {
      const data = await api('/api/tools' + (refresh ? '?refresh=1' : ''));
      const list = $('#toolList');
      list.innerHTML = data.tools.map((t) => (
        `<div class="tool-item ${t.available ? 'ok' : 'no'}" title="${esc(t.path || t.install || '')}">` +
        `<span class="tdot"></span><span class="t-name">${esc(t.name)}</span>` +
        `<span class="t-state">${t.available ? 'ready' : 'missing'}</span></div>`
      )).join('');
      const missing = data.tools.filter((t) => !t.available);
      if (missing.length) {
        $('#formMsg').className = 'form-msg error';
        $('#formMsg').textContent = `Missing tools: ${missing.map((t) => t.name).join(', ')}. Run install.ps1, then refresh tool status. Stages without tools will be skipped.`;
      } else if (!$('#formMsg').textContent) {
        $('#formMsg').className = 'form-msg';
      }
    } catch (err) {
      $('#toolList').innerHTML = '<div class="tool-item no"><span class="tdot"></span><span class="t-name">server offline</span></div>';
    }
  }

  /* ---------- console ---------- */
  function clearConsole() {
    const el = $('#console');
    el.innerHTML = '';
    state.consoleCount = 0;
  }
  function classify(line) {
    if (/\[server\]/i.test(line)) return 'ln-server';
    if (/(FAIL|error|failed|fatal)/i.test(line)) return 'ln-fail';
    if (/(WARN|timed out|missing)/i.test(line)) return 'ln-warn';
    if (/\sOK\s|completed|finished/i.test(line)) return 'ln-ok';
    if (/\[(subfinder|httpx|katana|dorking|dirsearch|grep_sensitive|export_txt)\]|>>>/.test(line)) return 'ln-stage';
    return 'ln-dim';
  }
  function appendLog(line) {
    if (line == null) return;
    const el = $('#console');
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 70;
    const span = document.createElement('span');
    span.className = classify(line);
    span.textContent = line + '\n';
    el.appendChild(span);
    state.consoleCount += 1;
    while (state.consoleCount > 2500) {
      const first = el.firstChild;
      if (!first) break;
      el.removeChild(first);
      state.consoleCount -= 1;
    }
    if (nearBottom) el.scrollTop = el.scrollHeight;
  }
  function appendBacklog(lines) {
    clearConsole();
    (lines || []).forEach(appendLog);
  }

  /* ---------- render scan ---------- */
  function statusLabel(status) {
    if (status === 'running') return 'RUNNING';
    if (status === 'completed') return 'COMPLETED';
    if (status === 'failed') return 'FAILED';
    if (status === 'stopped') return 'STOPPED';
    return 'IDLE';
  }

  function renderActiveTarget(scan) {
    const box = $('#activeTarget');
    if (!scan) {
      box.innerHTML = '<div class="empty-state"><div class="empty-fox">/\\_/\\</div>' +
        '<p>No scan selected. Enter a target and start a new assessment, or pick one from history.</p></div>';
      return;
    }
    const opts = scan.options || {};
    const scope = opts.urlScope === 'subs' ? 'subdomains' : 'root';
    box.innerHTML =
      `<div class="at-domain">${esc(scan.domain)}</div>` +
      `<div class="at-meta">id ${esc(scan.id)}<br>` +
      `started ${esc(fmtDate(scan.createdAt))} · scope ${esc(scope)}` +
      (scan.finishedAt ? `<br>finished ${esc(fmtDate(scan.finishedAt))}` : '') +
      (scan.error ? `<br><span style="color:#ff8b96">${esc(scan.error)}</span>` : '') +
      `</div>`;
  }

  function renderTimeline(scan) {
    const box = $('#timeline');
    if (!scan) {
      box.innerHTML = '';
      return;
    }
    const stages = scan.stages || {};
    box.innerHTML = STAGES.map((def) => {
      const s = stages[def.key];
      let status = s ? s.status : 'pending';
      if (!s && scan.status === 'running' && scan.currentStage === def.key) status = 'running';
      if (status === 'pending') {
        return `<div class="tl-row"><span class="tl-dot"></span>` +
          `<div><div class="tl-name">${esc(def.label)}</div>` +
          `<div class="tl-detail">${esc(def.desc)}</div></div>` +
          `<div class="tl-status">pending</div></div>`;
      }
      const detail = s && (s.detail || s.error) ? (s.detail || s.error) : def.desc;
      return `<div class="tl-row ${esc(status)}"><span class="tl-dot"></span>` +
        `<div><div class="tl-name">${esc(def.label)}</div>` +
        `<div class="tl-detail">${esc(detail)}</div></div>` +
        `<div class="tl-status">${esc(status)}</div></div>`;
    }).join('');
  }

  function renderStats(scan) {
    const box = $('#liveStats');
    const s = (scan && scan.stats) || {};
    const items = [
      ['subdomains', 'Subdomains'], ['probed', 'Probed'], ['crawled', 'Crawled'],
      ['sensitive', 'Sensitive'], ['vulnCandidates', 'Candidates'], ['dirs', 'Paths'],
      ['dorkUrls', 'Dork'], ['exports', 'Exports'],
    ];
    box.innerHTML = items.map(([k, label]) => (
      `<div class="stat-box"><div class="sv">${fmt(s[k])}</div><div class="sl">${esc(label)}</div></div>`
    )).join('');
  }

  function updateControls(scan) {
    const running = scan && scan.status === 'running';
    $('#stopBtn').classList.toggle('hidden', !running);
    $('#startBtn').disabled = Boolean(running);
    const st = $('#activeState');
    const status = scan ? scan.status : 'idle';
    st.className = 'scan-state ' + status;
    st.textContent = statusLabel(status);
    const cs = $('#consoleState');
    cs.textContent = !scan ? 'idle' : running ? 'streaming' : status;
  }

  function showResults(id) {
    const frame = $('#reportFrame');
    const url = `/api/scans/${encodeURIComponent(id)}/report`;
    frame.dataset.id = id;
    frame.src = url + '?t=' + Date.now();
    $('#openReport').href = url;
    $('#reportMeta').textContent = 'scan ' + id;
    $('#resultsPanel').classList.remove('hidden');
  }
  function hideResults() {
    $('#resultsPanel').classList.add('hidden');
    $('#reportFrame').removeAttribute('src');
    $('#reportFrame').dataset.id = '';
  }

  function renderScan(scan) {
    state.current = scan;
    renderActiveTarget(scan);
    renderTimeline(scan);
    renderStats(scan);
    updateControls(scan);
    if (scan) {
      if (scan.reportReady && scan.status !== 'running') showResults(scan.id);
      if (scan.status === 'running') hideResults();
    }
  }

  /* ---------- scan stream ---------- */
  function closeStream() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
  }

  function connectStream(id) {
    closeStream();
    state.currentId = id;
    const es = new EventSource(`/api/scans/${encodeURIComponent(id)}/stream`);
    state.eventSource = es;
    es.onmessage = (e) => {
      let evt;
      try { evt = JSON.parse(e.data); } catch (_) { return; }
      if (evt.type === 'backlog') {
        appendBacklog(evt.lines);
      } else if (evt.type === 'log') {
        appendLog(evt.line);
      } else if (evt.type === 'status') {
        renderScan(evt.scan);
      } else if (evt.type === 'state') {
        const merged = Object.assign({}, state.current || {}, evt.scan);
        renderScan(merged);
      } else if (evt.type === 'done') {
        renderScan(evt.scan);
        finishScan(evt.scan);
      } else if (evt.type === 'error') {
        toast(evt.error || 'Stream error', true);
      }
    };
    es.onerror = () => {
      if (state.currentId === id && state.current && state.current.status === 'running') {
        $('#consoleState').textContent = 'reconnecting';
      }
    };
  }

  function finishScan(scan) {
    closeStream();
    state.current = scan;
    if (scan.reportReady) {
      if ($('#reportFrame').dataset.id !== scan.id) showResults(scan.id);
      toast('Scan completed - report ready');
    } else if (scan.status === 'failed') {
      toast('Scan failed: ' + (scan.error || 'unknown error'), true);
    } else if (scan.status === 'stopped') {
      toast('Scan stopped');
    } else {
      toast('Scan ' + scan.status);
    }
    updateControls(scan);
    loadHistory();
  }

  async function selectScan(id, fromHistory) {
    if (!id) return;
    closeStream();
    state.currentId = id;
    hideResults();
    clearConsole();
    $('#activeState').textContent = 'LOADING';
    $('#activeState').className = 'scan-state';
    $('#consoleState').textContent = 'loading';
    try {
      const data = await api('/api/scans/' + encodeURIComponent(id));
      const scan = data.scan;
      location.hash = 'scan=' + encodeURIComponent(id);
      if (scan.status === 'running') {
        renderScan(scan);
        connectStream(id);
      } else {
        renderScan(scan);
        (scan.logs || []).forEach(appendLog);
        if (scan.reportReady) showResults(id);
        if (!fromHistory) loadHistory();
      }
    } catch (err) {
      toast(err.message, true);
    }
  }

  /* ---------- scan start/stop ---------- */
  async function startScan(e) {
    if (e) e.preventDefault();
    const domain = $('#domainInput').value.trim();
    const stages = selectedStages();
    if (!domain) {
      setFormMsg('Enter a target domain first.', true);
      $('#domainInput').focus();
      return;
    }
    if (!/^[a-z0-9.*_-]+\.[a-z]{2,}$/i.test(domain.replace(/^https?:\/\//i, '').split('/')[0])) {
      setFormMsg('That does not look like a valid domain (e.g. example.com).', true);
      return;
    }
    if (stages.length === 0) {
      setFormMsg('Select at least one stage.', true);
      return;
    }
    $('#startBtn').disabled = true;
    setFormMsg('Starting reconnaissance...', false);
    try {
      const payload = {
        domain,
        stages,
        threads: Number($('#threadsInput').value) || 40,
        httpTimeout: Number($('#httpTimeoutInput').value) || 10,
        delay: Number($('#delayInput').value) || 0,
        withCurl: $('#withCurlInput').checked,
        urlScope: $('#urlScopeInput').value,
        dirsLimit: Number($('#dirsLimitInput').value) || 3,
        dirsThreads: Number($('#dirsThreadsInput').value) || 20,
        maxUrls: Number($('#maxUrlsInput').value) || 20000,
        dirsHosts: $('#dirsHostsInput').value.split(',').map((s) => s.trim()).filter(Boolean),
        exclude: $('#excludeInput').value.trim(),
      };
      const res = await api('/api/scans', { method: 'POST', body: JSON.stringify(payload) });
      localStorage.setItem('reconfox.lastTarget', domain);
      $('#formMsg').className = 'form-msg ok';
      $('#formMsg').textContent = `Scan started: ${res.id}`;
      hideResults();
      clearConsole();
      state.currentId = res.id;
      location.hash = 'scan=' + encodeURIComponent(res.id);
      $('#activeState').textContent = 'RUNNING';
      $('#activeState').className = 'scan-state running';
      renderActiveTarget({ id: res.id, domain, status: 'running', createdAt: new Date().toISOString(), options: payload });
      renderTimeline({ id: res.id, status: 'running', stages: {}, currentStage: 'subfinder' });
      renderStats({ stats: {} });
      updateControls({ status: 'running' });
      connectStream(res.id);
      loadHistory();
    } catch (err) {
      if (err.status === 409 && err.data && err.data.id) {
        toast('That target is already scanning - opening it', true);
        selectScan(err.data.id);
      } else {
        setFormMsg(err.message, true);
        toast(err.message, true);
      }
      $('#startBtn').disabled = false;
    }
  }

  async function stopScan() {
    if (!state.currentId) return;
    $('#stopBtn').disabled = true;
    try {
      await api('/api/scans/' + encodeURIComponent(state.currentId) + '/stop', { method: 'POST' });
      toast('Stop requested - terminating processes');
    } catch (err) {
      toast(err.message, true);
    } finally {
      $('#stopBtn').disabled = false;
    }
  }

  function setFormMsg(msg, isError) {
    const el = $('#formMsg');
    el.textContent = msg;
    el.className = 'form-msg' + (isError ? ' error' : msg ? ' ok' : '');
  }

  /* ---------- history ---------- */
  async function loadHistory() {
    try {
      const data = await api('/api/scans');
      const list = data.scans || [];
      const box = $('#history');
      if (!list.length) {
        box.innerHTML = '<div class="empty-state small"><p>No scans yet. Start your first assessment above.</p></div>';
        return;
      }
      box.innerHTML = list.slice(0, 60).map((s) => {
        const st = s.stats || {};
        const status = s.status || 'unknown';
        return `<div class="hist-card" data-id="${esc(s.id)}">` +
          `<div class="hc-top"><div><div class="hc-domain">${esc(s.domain)}</div>` +
          `<div class="hc-time">${esc(fmtDate(s.createdAt))}</div></div>` +
          `<span class="hist-badge ${esc(status)}">${esc(status)}</span></div>` +
          `<div class="hc-stats">` +
          `<span class="hc-stat">subs <b>${fmt(st.subdomains)}</b></span>` +
          `<span class="hc-stat">probed <b>${fmt(st.probed || st.live)}</b></span>` +
          `<span class="hc-stat">crawl <b>${fmt(st.crawled)}</b></span>` +
          `<span class="hc-stat">sens <b>${fmt(st.sensitive)}</b></span>` +
          `<span class="hc-stat">cand <b>${fmt(st.vulnCandidates)}</b></span>` +
          `<span class="hc-stat">dirs <b>${fmt(st.dirs)}</b></span>` +
          `</div>` +
          `<div class="hc-actions">` +
          `<button class="btn" type="button" data-act="view">View</button>` +
          (s.reportReady ? `<a class="btn" href="/api/scans/${encodeURIComponent(s.id)}/report" target="_blank" rel="noopener" data-act="report">Report</a>` : '') +
          `</div></div>`;
      }).join('');
      box.onclick = (e) => {
        const card = e.target.closest('.hist-card');
        if (!card) return;
        const id = card.getAttribute('data-id');
        const act = e.target.getAttribute('data-act');
        if (act === 'report') return;
        e.preventDefault();
        selectScan(id, true);
      };
    } catch (err) {
      $('#history').innerHTML = `<div class="empty-state small"><p>Could not load history: ${esc(err.message)}</p></div>`;
    }
  }

  /* ---------- boot ---------- */
  function bind() {
    renderStageGrid();
    $('#toggleStages').addEventListener('click', toggleStages);
    $('#scanForm').addEventListener('submit', startScan);
    $('#stopBtn').addEventListener('click', stopScan);
    $('#clearConsole').addEventListener('click', clearConsole);
    $('#refreshHistory').addEventListener('click', loadHistory);
    $('#refreshTools').addEventListener('click', () => { loadTools(true); toast('Tool status refreshed'); });
    $('#domainInput').addEventListener('input', () => {
      if ($('#formMsg').classList.contains('error')) setFormMsg('', false);
    });

    const lastTarget = localStorage.getItem('reconfox.lastTarget');
    if (lastTarget) $('#domainInput').value = lastTarget;

    // keep current stage checkboxes visually in sync if user toggles labels
    $('#stageGrid').addEventListener('click', (e) => {
      const item = e.target.closest('.stage-item');
      if (item && e.target.tagName !== 'INPUT') {
        // let label default toggle the checkbox
      }
    });

    checkHealth();
    loadTools(false);
    loadHistory();

    state.healthTimer = setInterval(checkHealth, 15000);
  }

  function bootFromLocation() {
    const hash = location.hash || '';
    const m = hash.match(/scan=([^&]+)/);
    if (m) {
      selectScan(decodeURIComponent(m[1]), true);
      return;
    }
    api('/api/scans').then((data) => {
      const running = (data.scans || []).find((s) => s.status === 'running');
      if (running) selectScan(running.id, true);
    }).catch(() => {});
  }

  bind();
  bootFromLocation();
})();
