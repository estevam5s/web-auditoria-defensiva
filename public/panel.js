// Painel autenticado: navegação por abas, visão geral, histórico, ferramentas, conta e administração.
(function () {
  'use strict';

  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmtDate = (d) => d ? new Date(d).toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', year: '2-digit', hour: '2-digit', minute: '2-digit' }) : '—';
  const ago = (d) => {
    if (!d) return 'nunca';
    const s = Math.round((Date.now() - new Date(d)) / 1000);
    if (s < 60) return 'agora';
    if (s < 3600) return `há ${Math.round(s / 60)} min`;
    if (s < 86400) return `há ${Math.round(s / 3600)} h`;
    return `há ${Math.round(s / 86400)} d`;
  };
  const browserOf = (ua) => {
    ua = ua || '';
    const b = /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox' : /Safari\//.test(ua) ? 'Safari' : (ua.split(' ')[0] || 'Desconhecido');
    const o = /Mac OS X|Macintosh/.test(ua) ? 'macOS' : /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Linux/.test(ua) ? 'Linux' : '';
    return o ? `${b} · ${o}` : b;
  };
  const gradeClass = (g) => !g ? 'g-x' : g[0] === 'A' ? 'g-a' : g[0] === 'B' ? 'g-b' : g[0] === 'C' ? 'g-c' : g[0] === 'D' ? 'g-d' : 'g-f';

  let ME = null;
  let STATS = null;

  function toast(msg, kind = 'ok') {
    let box = $('#pnToast');
    if (!box) { box = document.createElement('div'); box.id = 'pnToast'; box.setAttribute('role', 'status'); document.body.appendChild(box); }
    box.textContent = msg;
    box.className = 'pn-toast pn-toast-' + kind + ' show';
    clearTimeout(box._t);
    box._t = setTimeout(() => box.classList.remove('show'), 3200);
  }

  const seg = window.Camadas.ligar({ aoPerder: () => { location.href = '/login?next=' + encodeURIComponent(location.pathname + location.hash); } });

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      credentials: 'same-origin',
      ...opts,
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      body: opts.body && typeof opts.body !== 'string' ? JSON.stringify(opts.body) : opts.body,
    });
    if (res.status === 401) { location.href = '/login?next=' + encodeURIComponent(location.pathname + location.hash); throw new Error('Sessão expirada'); }
    const data = await res.json().catch(() => ({}));
    // o servidor pediu para confirmar quem é: abre a janela e repete o pedido uma vez
    if (res.status === 409 && data.confirmar && !opts.repetido && await seg.confirmar()) return api(url, { ...opts, repetido: true });
    if (!res.ok) throw new Error(data.error || `Erro ${res.status}`);
    return data;
  }

  // ─── Abas ─────────────────────────────────────────────────────
  const TAB_META = {
    auditoria: ['Operação', 'Nova auditoria'], visao: ['Operação', 'Visão geral'], alvos: ['Operação', 'Alvos e escopo'],
    achados: ['Operação', 'Achados'], agenda: ['Operação', 'Agendamentos'], historico: ['Relatórios', 'Histórico'],
    comparar: ['Relatórios', 'Comparar'], codigo: ['Relatórios', 'Código e dependências'], ferramentas: ['Relatórios', 'Ferramentas'],
    conta: ['Conta', 'Minha conta'], camadas: ['Conta', 'Camadas de segurança'], admin: ['Conta', 'Administração'],
  };
  const TABS = Object.keys(TAB_META);
  let CURRENT = null;
  function showTab(name) {
    if (!TABS.includes(name) || (name === 'admin' && ME?.role !== 'admin')) name = 'auditoria';
    CURRENT = name;
    $$('.pn-tab').forEach((t) => { t.hidden = t.dataset.tab !== name; });
    $$('.pn-nav-btn').forEach((b) => { const on = b.dataset.goto === name; b.classList.toggle('active', on); if (on) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current'); });
    $('#pnCrumbGroup').textContent = TAB_META[name][0];
    $('#pnCrumbTitle').textContent = TAB_META[name][1];
    document.title = TAB_META[name][1] + ' · Supabase Guard';
    document.body.classList.toggle('pn-off-audit', name !== 'auditoria');
    if (location.hash !== '#' + name) history.replaceState(null, '', '#' + name);
    if (name === 'visao') { loadStats(); loadInsights(); }
    if (name === 'historico' || name === 'ferramentas' || name === 'comparar') loadStats();
    if (name === 'alvos') loadTargets();
    if (name === 'achados') loadFindings();
    if (name === 'agenda') loadSchedules();
    if (name === 'conta') loadAccount();
    if (name === 'codigo') loadRepoAudits();
    if (name === 'camadas') seg.pagina($('#pnCamadas'));
    if (name === 'admin') { loadAdmin(); loadCamadas(); }
    closeSide();
    $('#pnContent')?.scrollTo?.({ top: 0 });
    window.scrollTo({ top: 0 });
  }
  function openSide() { document.body.classList.add('pn-side-open'); $('#pnScrim').hidden = false; }
  function closeSide() { document.body.classList.remove('pn-side-open'); const sc = $('#pnScrim'); if (sc) sc.hidden = true; }
  document.addEventListener('click', (e) => {
    const g = e.target.closest('[data-goto]');
    if (!g) return;
    e.preventDefault();
    closeMenu();
    showTab(g.dataset.goto);
  });
  window.addEventListener('hashchange', () => showTab(location.hash.slice(1)));

  // ─── Menu do usuário ─────────────────────────────────────────
  function closeMenu() { const m = $('#pnUserMenu'); if (m) { m.hidden = true; $('#pnUserBtn')?.setAttribute('aria-expanded', 'false'); } }
  document.addEventListener('click', (e) => {
    if (e.target.closest('#pnUserBtn')) {
      const m = $('#pnUserMenu'); m.hidden = !m.hidden;
      $('#pnUserBtn').setAttribute('aria-expanded', String(!m.hidden));
    } else if (!e.target.closest('#pnUserMenu')) closeMenu();
  });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeMenu(); });

  async function logout() {
    try { await api('/api/auth/logout', { method: 'POST' }); } catch (_) {}
    location.href = '/login';
  }

  // ─── Visão geral / histórico / ferramentas ───────────────────
  async function loadStats() {
    try {
      const all = $('#pnScopeAll')?.checked ? '?scope=all' : '';
      STATS = await api('/api/panel/stats' + all);
      renderOverview(); renderHistory(); renderToolSelect(); if (CURRENT === 'comparar' && !$('#cmpA').options.length) fillCompareSelects();
    } catch (e) { toast(e.message, 'err'); }
  }

  function renderOverview() {
    const s = STATS;
    $('#kTotal').textContent = s.total;
    $('#kLast30').textContent = `${s.last30} nos últimos 30 dias`;
    $('#kAvg').textContent = s.total ? s.avg_score : '—';
    $('#kTargets').textContent = s.targets;
    $('#pnScopeLabel').textContent = $('#pnScopeAll')?.checked ? 'Auditorias de todas as contas.' : 'Suas auditorias registradas no banco da VPS.';
    const order = ['A+', 'A', 'A-', 'B+', 'B', 'B-', 'C+', 'C', 'C-', 'D+', 'D', 'D-', 'F'];
    const grades = [...s.grades].sort((x, y) => order.indexOf(x.grade) - order.indexOf(y.grade));
    const max = Math.max(1, ...grades.map((g) => g.n));
    $('#pnGrades').innerHTML = grades.length ? grades.map((g) => `
      <div class="pn-bar"><span class="pn-bar-k ${gradeClass(g.grade)}">${esc(g.grade)}</span>
        <span class="pn-bar-track"><span class="pn-bar-fill ${gradeClass(g.grade)}" style="width:${(g.n / max) * 100}%"></span></span>
        <span class="pn-bar-v">${g.n}</span></div>`).join('')
      : emptyState('Nenhuma auditoria ainda.', 'Rode a primeira em Nova auditoria.');
    $('#pnRecent').innerHTML = s.recent.slice(0, 5).map((a) => `
      <li><span class="pn-grade ${gradeClass(a.grade)}">${esc(a.grade || '?')}</span>
        <span class="pn-li-main"><a href="/validacao/${encodeURIComponent(a.audit_id)}" target="_blank" rel="noopener">${esc(shortUrl(a.project_url))}</a>
        <small>${fmtDate(a.created_at)} · score ${a.score} · ${a.failed} falhas</small></span></li>`).join('')
      || '<li class="pn-empty">Sem registros.</li>';
  }

  const shortUrl = (u) => String(u || '').replace(/^https?:\/\//, '').replace(/\/$/, '');
  const emptyState = (t, sub) => `<div class="pn-empty-state"><strong>${esc(t)}</strong>${sub ? `<span>${esc(sub)}</span>` : ''}</div>`;
  const SEV = { critical: 'crítica', high: 'alta', medium: 'média', low: 'baixa', info: 'info' };
  const cleanCheck = (c) => String(c || '').replace(/^[^\p{L}\p{N}]+/u, '');
  const VERDICT = { confirmed: ['Confirmado', 'bad'], needs_validation: ['A validar', 'warn'], hardening: ['Hardening', 'info'] };

  // Gráfico de linha em SVG puro (sem dependências).
  function lineChart(points) {
    if (points.length < 2) return emptyState('Poucos dados para o gráfico.', 'A evolução aparece a partir de duas auditorias.');
    const W = 640, H = 200, P = { l: 34, r: 12, t: 12, b: 26 };
    const x = (i) => P.l + (i * (W - P.l - P.r)) / (points.length - 1);
    const y = (v) => P.t + (1 - v / 100) * (H - P.t - P.b);
    const d = points.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(p.score).toFixed(1)}`).join('');
    const area = `${d}L${x(points.length - 1).toFixed(1)},${y(0)}L${x(0).toFixed(1)},${y(0)}Z`;
    const grid = [0, 25, 50, 75, 100].map((v) => `<line x1="${P.l}" x2="${W - P.r}" y1="${y(v)}" y2="${y(v)}" class="pn-ch-grid"/><text x="${P.l - 8}" y="${y(v) + 4}" class="pn-ch-ax" text-anchor="end">${v}</text>`).join('');
    const step = Math.max(1, Math.ceil(points.length / 6));
    const labels = points.map((p, i) => (i % step === 0 || i === points.length - 1) ? `<text x="${x(i)}" y="${H - 6}" class="pn-ch-ax" text-anchor="middle">${new Date(p.created_at).toLocaleDateString('pt-BR', { day: '2-digit', month: '2-digit' })}</text>` : '').join('');
    const dots = points.map((p, i) => `<circle cx="${x(i)}" cy="${y(p.score)}" r="3" class="pn-ch-dot"><title>${esc(shortUrl(p.project_url))} · ${p.score} (${esc(p.grade || '?')}) · ${fmtDate(p.created_at)}</title></circle>`).join('');
    return `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" class="pn-ch">${grid}<path d="${area}" class="pn-ch-area"/><path d="${d}" class="pn-ch-line"/>${dots}${labels}</svg>`;
  }
  function spark(series) {
    if (!series || series.length < 2) return '<span class="pn-dim">—</span>';
    const W = 90, H = 24, x = (i) => (i * W) / (series.length - 1), y = (v) => H - 2 - (v / 100) * (H - 4);
    const d = series.map((v, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join('');
    const delta = series[series.length - 1] - series[0];
    return `<span class="pn-spark"><svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}"><path d="${d}"/></svg><small class="${delta > 0 ? 'pn-good' : delta < 0 ? 'pn-bad' : 'pn-dim'}">${delta > 0 ? '+' : ''}${delta}</small></span>`;
  }

  async function loadInsights() {
    try {
      const d = await api('/api/panel/insights');
      $('#pnTrend').innerHTML = lineChart(d.trend);
      const last = d.trend.slice(-2);
      if (last.length === 2) {
        const diff = last[1].score - last[0].score;
        $('#kAvgDelta').innerHTML = `última: <b class="${diff >= 0 ? 'pn-good' : 'pn-bad'}">${last[1].score} (${diff >= 0 ? '+' : ''}${diff})</b>`;
      }
      $('#kConfirmed').textContent = d.verdicts.confirmed;
      $('#kConfirmed').classList.toggle('pn-bad', d.verdicts.confirmed > 0);
      $('#kNeeds').textContent = `${d.verdicts.needs_validation} a validar · ${d.resolved} resolvidos`;
      $('#kScoped').textContent = `${d.scopedTargets ?? 0} no escopo`;
      $('#kSched').textContent = d.schedules?.active || 0;
      $('#kSchedNext').textContent = d.schedules?.next ? 'próxima ' + fmtDate(d.schedules.next) : 'nenhum ativo';
      const tot = d.verdicts.confirmed + d.verdicts.needs_validation + d.verdicts.hardening;
      $('#pnVerdicts').innerHTML = tot ? `<div class="pn-stack">${Object.entries(VERDICT).map(([k, [l, c]]) => d.verdicts[k] ? `<span class="pn-stack-${c}" style="flex:${d.verdicts[k]}" title="${l}: ${d.verdicts[k]}"></span>` : '').join('')}</div>
        <ul class="pn-legend">${Object.entries(VERDICT).map(([k, [l, c]]) => `<li><span class="pn-dot ${c}"></span>${l}<b>${d.verdicts[k]}</b></li>`).join('')}</ul>`
        : emptyState('Nenhum achado aberto.', 'Ótimo sinal, ou ainda não há auditoria com reverificação.');
      const maxC = Math.max(1, ...d.classes.map((c) => c.n));
      $('#pnClasses').innerHTML = d.classes.slice(0, 6).map((c) => `<div class="pn-bar"><span class="pn-bar-k pn-bar-wide">${esc(c.k)}</span>
        <span class="pn-bar-track"><span class="pn-bar-fill" style="width:${(c.n / maxC) * 100}%"></span></span><span class="pn-bar-v">${c.n}</span></div>`).join('') || '<p class="pn-dim">Sem dados.</p>';
      $('#pnRiskTargets').innerHTML = d.targets.map((t) => `<tr><td class="pn-url"><a href="/validacao/${encodeURIComponent(t.audit_id)}" target="_blank" rel="noopener">${esc(shortUrl(t.project_url))}</a></td>
        <td class="pn-num"><span class="pn-grade ${gradeClass(t.grade)}">${esc(t.grade || '?')}</span> ${t.score}</td>
        <td class="pn-num ${t.confirmed ? 'pn-bad' : ''}">${t.confirmed}</td><td class="pn-num">${t.needs}</td><td class="pn-nowrap pn-dim">${ago(t.created_at)}</td></tr>`).join('')
        || `<tr><td colspan="5">${emptyState('Nenhum alvo auditado.')}</td></tr>`;
      $('#pnAlerts').innerHTML = d.alerts.map((a) => {
        const k = a.action === 'schedule.regression' ? ['bad', `${(a.detail.novos || []).length} achado(s) novo(s)`] : a.action === 'schedule.failed' ? ['warn', 'Falhou: ' + (a.detail.reason || '')] : ['ok', `Concluída, score ${a.detail.score ?? '—'}`];
        return `<li><span class="pn-dot ${k[0]}"></span><span class="pn-li-main">${esc(shortUrl(a.detail.url))} <small>${esc(k[1])} · ${fmtDate(a.created_at)}</small></span>
          ${a.detail.auditId ? `<a class="pn-btn pn-btn-sm" href="/validacao/${encodeURIComponent(a.detail.auditId)}" target="_blank" rel="noopener">Abrir</a>` : ''}</li>`;
      }).join('') || '<li class="pn-empty">Nenhuma execução agendada ainda.</li>';
    } catch (e) { toast(e.message, 'err'); }
  }

  const SELECTED = new Set();
  function histRows() {
    const q = ($('#pnHistSearch')?.value || '').toLowerCase();
    const g = $('#pnHistGrade')?.value || '';
    return STATS.recent.filter((a) => (!q || a.project_url.toLowerCase().includes(q)) && (!g || (a.grade || '').startsWith(g)));
  }
  function renderHistory() {
    const rows = histRows();
    const showUser = $('#pnScopeAll')?.checked;
    $$('.pn-col-user').forEach((c) => { c.hidden = !showUser; });
    $('#pnHistBody').innerHTML = rows.map((a) => `
      <tr class="${SELECTED.has(a.audit_id) ? 'pn-row-sel' : ''}">
        <td class="pn-cb"><input type="checkbox" data-sel="${esc(a.audit_id)}" ${SELECTED.has(a.audit_id) ? 'checked' : ''} aria-label="Selecionar para comparar"></td>
        <td class="pn-nowrap">${fmtDate(a.created_at)}</td>
        <td class="pn-url" title="${esc(a.project_url)}">${esc(shortUrl(a.project_url))}</td>
        <td><span class="pn-grade ${gradeClass(a.grade)}">${esc(a.grade || '?')}</span> <span class="pn-dim">${a.score}</span></td>
        <td class="pn-num">${a.passed}/${a.total_checks}</td>
        <td class="pn-num ${a.failed ? 'pn-bad' : ''}">${a.failed}</td>
        ${showUser ? `<td class="pn-dim">${esc(a.user_email || '—')}</td>` : ''}
        <td class="pn-actions">
          <a class="pn-btn pn-btn-sm" href="/validacao/${encodeURIComponent(a.audit_id)}" target="_blank" rel="noopener">Validação</a>
          <a class="pn-btn pn-btn-sm" href="/audit/${encodeURIComponent(a.audit_id)}" target="_blank" rel="noopener">Abrir</a>
          <button class="pn-btn pn-btn-sm" data-pdf="${esc(a.audit_id)}">PDF</button>
          <button class="pn-btn pn-btn-sm" data-reaudit="${esc(a.project_url)}">Reauditar</button>
          <button class="pn-btn pn-btn-sm pn-btn-ghost-bad" data-del="${esc(a.audit_id)}" aria-label="Excluir auditoria">Excluir</button>
        </td>
      </tr>`).join('') || `<tr><td colspan="8">${emptyState(STATS.recent.length ? 'Nada encontrado para esse filtro.' : 'Nenhuma auditoria salva ainda.')}</td></tr>`;
    $('#pnHistCompare').disabled = SELECTED.size !== 2;
    $('#pnHistCompare').textContent = SELECTED.size === 2 ? 'Comparar selecionadas' : `Comparar (${SELECTED.size}/2)`;
  }
  function csv(name, head, rows) {
    const cell = (v) => { const t = String(v ?? ''); return /[",;\n]/.test(t) || /^[=+\-@]/.test(t) ? '"' + (/^[=+\-@]/.test(t) ? "'" : '') + t.replace(/"/g, '""') + '"' : t; };
    const body = [head, ...rows].map((r) => r.map(cell).join(';')).join('\r\n');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob(['\ufeff' + body], { type: 'text/csv;charset=utf-8' }));
    a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 4000);
  }

  function renderToolSelect() {
    const sel = $('#pnToolAudit');
    const cur = sel.value;
    sel.innerHTML = STATS.recent.length
      ? STATS.recent.map((a) => `<option value="${esc(a.audit_id)}">${esc(fmtDate(a.created_at))} · ${esc(a.project_url)} (${esc(a.grade || '?')})</option>`).join('')
      : '<option value="">Nenhuma auditoria ainda</option>';
    if (cur && STATS.recent.some((a) => a.audit_id === cur)) sel.value = cur;
    syncTools();
  }
  function syncTools() {
    const id = $('#pnToolAudit').value;
    $$('#pnTools .pn-tool[data-path]').forEach((t) => {
      if (id) { t.href = t.dataset.path + encodeURIComponent(id); t.target = '_blank'; t.rel = 'noopener'; t.classList.remove('disabled'); t.removeAttribute('aria-disabled'); }
      else { t.removeAttribute('href'); t.classList.add('disabled'); t.setAttribute('aria-disabled', 'true'); }
    });
  }

  async function downloadPdf(auditId, btn) {
    btn.disabled = true; const old = btn.textContent; btn.textContent = 'Gerando';
    try {
      const res = await fetch('/api/report/pdf', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ auditId }) });
      if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || 'Falha ao gerar PDF');
      const blob = await res.blob();
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob); a.download = `auditoria-${auditId.slice(0, 8)}.pdf`; a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    } catch (e) { toast(e.message, 'err'); }
    btn.disabled = false; btn.textContent = old;
  }

  document.addEventListener('click', async (e) => {
    const pdf = e.target.closest('[data-pdf]');
    if (pdf) return downloadPdf(pdf.dataset.pdf, pdf);
    const del = e.target.closest('[data-del]');
    if (del) {
      if (!confirm('Excluir esta auditoria do histórico? Essa ação não pode ser desfeita.')) return;
      try { await api('/api/panel/audits/' + encodeURIComponent(del.dataset.del), { method: 'DELETE' }); toast('Auditoria excluída.'); loadStats(); }
      catch (ex) { toast(ex.message, 'err'); }
    }
  });

  // ─── Conta ───────────────────────────────────────────────────
  async function loadAccount() {
    $('#pnAccEmail').textContent = ME.email + (ME.role === 'admin' ? ' · administrador' : '');
    $('#pnName').value = ME.name || '';
    try {
      const [{ sessions }, { events }] = await Promise.all([api('/api/account/sessions'), api('/api/account/logins')]);
      $('#pnSessions').innerHTML = sessions.map((s) => `
        <li><span class="pn-li-main"><strong>${esc(browserOf(s.user_agent))}</strong>${s.current ? ' <span class="pn-tag">esta sessão</span>' : ''}
          <small>IP ${esc(s.ip)} · início ${fmtDate(s.created_at)} · ativa ${ago(s.last_seen_at)}</small></span></li>`).join('') || '<li class="pn-empty">Nenhuma.</li>';
      $('#pnLogins').innerHTML = events.map((ev) => `
        <li><span class="pn-dot ${ev.success ? 'ok' : 'bad'}"></span><span class="pn-li-main">${ev.success ? 'Login bem-sucedido' : 'Falha: ' + esc(reasonLabel(ev.reason))}
          <small>${fmtDate(ev.created_at)} · IP ${esc(ev.ip)} · ${esc(browserOf(ev.user_agent))}</small></span></li>`).join('') || '<li class="pn-empty">Nenhum registro.</li>';
    } catch (e) { toast(e.message, 'err'); }
  }
  const reasonLabel = (r) => ({ bad_password: 'senha incorreta', locked: 'conta bloqueada', inactive: 'conta desativada', unknown_email: 'e-mail não cadastrado', rate_limit_ip: 'excesso de tentativas (IP)', rate_limit_email: 'excesso de tentativas (conta)', invalid_input: 'dados inválidos', ok: 'ok' }[r] || r || '—');

  $('#pnProfileForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    try { const name = $('#pnName').value.trim(); await api('/api/account/profile', { method: 'PATCH', body: { name } }); ME.name = name; paintUser(); toast('Nome atualizado.'); }
    catch (ex) { toast(ex.message, 'err'); }
  });
  $('#pnPwForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const cur = $('#pnPwCur').value, n1 = $('#pnPwNew').value, n2 = $('#pnPwNew2').value;
    if (n1 !== n2) return toast('As novas senhas não conferem.', 'err');
    try { await api('/api/account/password', { method: 'POST', body: { current: cur, next: n1 } }); e.target.reset(); toast('Senha atualizada. Outras sessões encerradas.'); loadAccount(); }
    catch (ex) { toast(ex.message, 'err'); }
  });
  $('#pnRevokeOthers')?.addEventListener('click', async () => {
    try { const r = await api('/api/account/sessions/revoke-others', { method: 'POST' }); toast(`${r.revoked} sessão(ões) encerrada(s).`); loadAccount(); }
    catch (ex) { toast(ex.message, 'err'); }
  });

  async function loadCamadas() {
    const r = await seg.chamar('ver');
    if (!r.ok) { $('#pnCamResumo').textContent = r.error || 'Sem resposta do servidor.'; return; }
    const e = r.estado, n = [e.yubikeys, e.biometrias, e.totp, e.codigos].filter(Boolean).length;
    $('#pnCamResumo').textContent = n ? `${n} de 4 ligadas. Mexer em contas pede uma confirmação.` : 'Nenhuma ligada: hoje a senha sozinha abre a administração.';
  }

  // ─── Administração ───────────────────────────────────────────
  async function loadAdmin() {
    if (ME?.role !== 'admin') return;
    try {
      const [{ users }, { sessions }, { events: logins }, { events: acts }] = await Promise.all([
        api('/api/admin/users'), api('/api/admin/sessions'), api('/api/admin/logins'), api('/api/admin/activity'),
      ]);
      $('#pnUsers').innerHTML = users.map((u) => {
        const self = u.id === ME.id;
        const locked = u.locked_until && new Date(u.locked_until) > new Date();
        return `<tr data-uid="${esc(u.id)}">
          <td><strong>${esc(u.name || u.email.split('@')[0])}</strong><br><span class="pn-dim">${esc(u.email)}</span>${self ? ' <span class="pn-tag">você</span>' : ''}</td>
          <td>${u.role === 'admin' ? 'Admin' : 'Usuário'}</td>
          <td>${!u.active ? '<span class="pn-pill bad">Desativado</span>' : locked ? '<span class="pn-pill warn">Bloqueado</span>' : '<span class="pn-pill ok">Ativo</span>'}</td>
          <td class="pn-nowrap">${u.last_login_at ? ago(u.last_login_at) : 'nunca'}<br><span class="pn-dim">${esc(u.last_login_ip || '')}</span></td>
          <td class="pn-nowrap">${u.camadas ? u.camadas + ' de 4' : 'nenhuma'}</td>
          <td>${u.audits}</td>
          <td class="pn-actions">
            ${locked ? '<button class="pn-btn pn-btn-sm" data-act="unlock">Desbloquear</button>' : ''}
            <button class="pn-btn pn-btn-sm" data-act="pw">Nova senha</button>
            ${self ? '' : `<button class="pn-btn pn-btn-sm" data-act="role">${u.role === 'admin' ? 'Tornar usuário' : 'Tornar admin'}</button>
            <button class="pn-btn pn-btn-sm" data-act="toggle">${u.active ? 'Desativar' : 'Ativar'}</button>
            <button class="pn-btn pn-btn-sm pn-btn-ghost-bad" data-act="delete">Excluir</button>`}
          </td></tr>
          <tr class="pn-pw-row" data-pwfor="${esc(u.id)}" hidden><td colspan="7">
            <form class="pn-inline" data-pwform="${esc(u.id)}">
              <input class="pn-input" type="password" minlength="10" placeholder="Nova senha para ${esc(u.email)}" autocomplete="new-password" required>
              <button class="pn-btn pn-btn-primary pn-btn-sm" type="submit">Salvar</button>
              <button class="pn-btn pn-btn-sm" type="button" data-act="pwcancel">Cancelar</button>
            </form></td></tr>`;
      }).join('');
      $('#pnAdmSessions').innerHTML = sessions.map((s) => `<tr>
          <td>${esc(s.email)}${s.current ? ' <span class="pn-tag">esta</span>' : ''}</td><td>${esc(s.ip)}</td><td>${esc(browserOf(s.user_agent))}</td>
          <td>${ago(s.last_seen_at)}</td>
          <td class="pn-actions">${s.current ? '' : `<button class="pn-btn pn-btn-sm pn-btn-ghost-bad" data-kill="${esc(s.id)}">Encerrar</button>`}</td></tr>`).join('')
        || '<tr><td colspan="5" class="pn-empty">Nenhuma sessão.</td></tr>';
      $('#pnAdmLogins').innerHTML = logins.slice(0, 60).map((l) => `<tr>
          <td class="pn-nowrap">${fmtDate(l.created_at)}</td><td>${esc(l.email || '—')}</td><td>${esc(l.ip)}</td>
          <td><span class="pn-dot ${l.success ? 'ok' : 'bad'}"></span>${l.success ? 'ok' : esc(reasonLabel(l.reason))}</td></tr>`).join('')
        || '<tr><td colspan="4" class="pn-empty">Sem tentativas.</td></tr>';
      $('#pnAdmActivity').innerHTML = acts.slice(0, 60).map((a) => `<tr>
          <td class="pn-nowrap">${fmtDate(a.created_at)}</td><td>${esc(a.email || '—')}</td>
          <td>${esc(actionLabel(a.action))}${a.detail?.url ? ` <span class="pn-dim">${esc(a.detail.url)}</span>` : a.detail?.email ? ` <span class="pn-dim">${esc(a.detail.email)}</span>` : ''}</td></tr>`).join('')
        || '<tr><td colspan="3" class="pn-empty">Sem atividade.</td></tr>';
    } catch (e) { toast(e.message, 'err'); }
  }
  const actionLabel = (a) => ({
    'audit.completed': 'Auditoria concluída', 'audit.deleted': 'Auditoria excluída', 'auth.logout': 'Saiu',
    'account.password_changed': 'Trocou a senha', 'account.sessions_revoked': 'Encerrou sessões', 'account.locked': 'Conta bloqueada',
    'camadas.identidade_confirmada': 'Confirmou que é a própria pessoa', 'camadas.confirmacao_errada': 'Errou a confirmação', 'camadas.segunda_etapa_certa': 'Passou pela segunda etapa', 'camadas.segunda_etapa_errada': 'Errou a segunda etapa',
    'camadas.yubikey_cadastrada': 'Cadastrou uma YubiKey', 'camadas.yubikey_removida': 'Removeu uma YubiKey', 'camadas.biometria_cadastrada': 'Cadastrou biometria', 'camadas.biometria_removida': 'Removeu biometria',
    'camadas.autenticador_ligado': 'Ligou o autenticador', 'camadas.autenticador_removido': 'Removeu o autenticador', 'camadas.codigos_gerados': 'Gerou códigos de recuperação', 'camadas.chave_recusada': 'Chave recusada',
    'camadas.so_yubikey_ligado': 'Passou a exigir a YubiKey', 'camadas.so_yubikey_desligado': 'Deixou de exigir a YubiKey', 'camadas.inatividade_alterada': 'Mudou o tempo de inatividade', 'camadas.outras_sessoes_encerradas': 'Encerrou outras sessões', 'camadas.removidas_no_servidor': 'Camadas removidas no servidor',
    'admin.user_created': 'Criou usuário', 'admin.user_updated': 'Alterou usuário', 'admin.user_deleted': 'Excluiu usuário', 'admin.session_revoked': 'Encerrou sessão',
  }[a] || a);

  $('#pnNewUser')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/admin/users', { method: 'POST', body: { name: $('#nuName').value, email: $('#nuEmail').value, password: $('#nuPw').value, role: $('#nuRole').value } });
      e.target.reset(); toast('Usuário criado.'); loadAdmin();
    } catch (ex) { toast(ex.message, 'err'); }
  });

  document.addEventListener('click', async (e) => {
    const kill = e.target.closest('[data-kill]');
    if (kill) {
      try { await api('/api/admin/sessions/' + kill.dataset.kill, { method: 'DELETE' }); toast('Sessão encerrada.'); loadAdmin(); } catch (ex) { toast(ex.message, 'err'); }
      return;
    }
    const btn = e.target.closest('[data-act]');
    if (!btn) return;
    const row = btn.closest('tr');
    const uid = row?.dataset.uid || row?.dataset.pwfor;
    const act = btn.dataset.act;
    try {
      if (act === 'pw') { const r = $(`tr[data-pwfor="${CSS.escape(uid)}"]`); r.hidden = false; r.querySelector('input').focus(); return; }
      if (act === 'pwcancel') { row.hidden = true; return; }
      if (act === 'unlock') await api('/api/admin/users/' + uid, { method: 'PATCH', body: { unlock: true } });
      if (act === 'role') await api('/api/admin/users/' + uid, { method: 'PATCH', body: { role: btn.textContent.includes('admin') ? 'admin' : 'user' } });
      if (act === 'toggle') await api('/api/admin/users/' + uid, { method: 'PATCH', body: { active: btn.textContent.trim() === 'Ativar' } });
      if (act === 'delete') { if (!confirm('Excluir este usuário? As auditorias dele ficam no histórico sem dono.')) return; await api('/api/admin/users/' + uid, { method: 'DELETE' }); }
      toast('Feito.'); loadAdmin();
    } catch (ex) { toast(ex.message, 'err'); }
  });
  document.addEventListener('submit', async (e) => {
    const f = e.target.closest('[data-pwform]');
    if (!f) return;
    e.preventDefault();
    try { await api('/api/admin/users/' + f.dataset.pwform, { method: 'PATCH', body: { password: f.querySelector('input').value } }); toast('Senha redefinida. Sessões do usuário encerradas.'); loadAdmin(); }
    catch (ex) { toast(ex.message, 'err'); }
  });

  // ─── Código e dependências ───────────────────────────────────
  const SEVN = { 4: ['Crítica', 'critical'], 3: ['Alta', 'high'], 2: ['Média', 'medium'], 1: ['Baixa', 'low'] };
  function renderRepoResult(r) {
    const s = r.summary;
    const pk = s.vulnerablePackages.map((p) => {
      const [label, cls] = SEVN[p.worst] || SEVN[1];
      const fixes = [...new Set(p.advisories.flatMap((a) => a.fixed || []))];
      return `<tr><td><span class="pn-sev pn-sev-${cls}">${label}</span></td>
        <td><b>${esc(p.package)}</b>@${esc(p.version)} <span class="pn-dim">${esc(p.ecosystem)}${p.dev ? ' · dev' : ''}${p.direct ? ' · direta' : ''}</span></td>
        <td>${p.advisories.slice(0, 4).map((a) => `<a href="${esc(a.url)}" target="_blank" rel="noopener">${esc(a.cve || a.id)}</a>`).join(', ')}${p.advisories.length > 4 ? ` +${p.advisories.length - 4}` : ''}</td>
        <td>${fixes.length ? esc(fixes.slice(0, 3).join(', ')) : '<span class="pn-dim">sem correção publicada</span>'}</td></tr>`;
    }).join('');
    const sec = r.secrets.findings.map((f) => `<li><span class="pn-sev pn-sev-${esc(f.severity)}">${esc(f.type)}</span> <code>${esc(f.file)}${f.line ? ':' + f.line : ''}</code> <span class="pn-dim">${esc(f.preview)}</span></li>`).join('');
    $('#pnRepoResult').innerHTML = `
      <div class="pn-card pn-repo-res">
        <h3>${esc(r.source)} ${r.commit ? `<span class="pn-dim">@${esc(r.commit)}</span>` : ''}</h3>
        <p class="pn-dim">${s.lockfiles.length} lockfile(s), ${s.totalPackages} pacotes (${s.publicPackages} públicos consultados), ${r.files} arquivos, ${r.secrets.scanned} lidos na busca de segredos.</p>
        ${!s.lockfiles.length ? '<p class="pn-bad">Nenhum lockfile versionado: sem ele as versões instaladas não são conhecidas e as dependências não puderam ser checadas. Gere e versione o lockfile (npm install gera o package-lock.json) ou envie-o pelo formulário ao lado.</p>' : ''}
        ${s.errors.length ? `<p class="pn-bad">Resultado incompleto: ${esc(s.errors.join('; '))}</p>` : ''}
        <div class="pn-kpis pn-kpis-sm">
          <div class="pn-kpi"><span class="pn-kpi-label">Pacotes vulneráveis</span><strong class="${s.vulnerablePackages.length ? 'pn-bad' : ''}">${s.vulnerablePackages.length}</strong><small>${s.production} em produção</small></div>
          <div class="pn-kpi"><span class="pn-kpi-label">Advisories</span><strong>${s.advisoriesCount}</strong><small>base OSV</small></div>
          <div class="pn-kpi"><span class="pn-kpi-label">Segredos</span><strong class="${r.secrets.findings.length ? 'pn-bad' : ''}">${r.secrets.findings.length}</strong><small>formato de provedor</small></div>
        </div>
        ${pk ? `<table class="pn-table"><thead><tr><th>Pior</th><th>Pacote</th><th>Advisories</th><th>Corrigido em</th></tr></thead><tbody>${pk}</tbody></table>
          <p class="pn-dim">Versão afetada não é vulnerabilidade confirmada: confira se o código chama a parte afetada (resumo de cada advisory). Dependências de dev não chegam a produção.</p>` : '<p>Nenhuma advisory conhecida para as versões travadas.</p>'}
        ${sec ? `<h3>Segredos no código</h3><ul class="pn-list">${sec}</ul><p class="pn-bad">Rotacione cada credencial encontrada: apagar do repositório não basta, ela continua no histórico.</p>` : ''}
      </div>`;
  }
  async function loadRepoAudits() {
    try {
      const { audits } = await api('/api/repo-audits');
      $('#pnRepoBody').innerHTML = audits.map((a) => `<tr><td class="pn-nowrap">${fmtDate(a.created_at)}</td><td class="pn-url">${esc(a.source)}</td>
        <td class="${a.packages ? 'pn-bad' : ''}">${a.packages}</td><td>${a.advisories}</td><td class="${a.secrets ? 'pn-bad' : ''}">${a.secrets}</td>
        <td><button class="pn-btn pn-btn-sm" data-repo="${esc(a.id)}">Ver</button></td></tr>`).join('') || '<tr><td colspan="6" class="pn-empty">Nenhuma análise ainda.</td></tr>';
    } catch (e) { toast(e.message, 'err'); }
  }
  async function runRepo(body, btn) {
    btn.disabled = true; const old = btn.textContent; btn.textContent = 'Analisando, pode levar 1 a 2 min';
    $('#pnRepoResult').innerHTML = '';
    try { renderRepoResult(await api('/api/repo-audit', { method: 'POST', body })); loadRepoAudits(); }
    catch (e) { toast(e.message, 'err'); }
    finally { btn.disabled = false; btn.textContent = old; }
  }
  document.addEventListener('submit', async (e) => {
    if (e.target.id === 'pnRepoForm') { e.preventDefault(); const token = e.target.token.value.trim(); e.target.token.value = ''; runRepo({ repoUrl: e.target.repoUrl.value.trim(), token: token || undefined }, e.target.querySelector('button')); }
    if (e.target.id === 'pnLockForm') {
      e.preventDefault();
      const f = e.target.lockfile.files[0];
      if (!f) return;
      if (f.size > 15 * 1024 * 1024) return toast('Arquivo maior que 15 MB.', 'err');
      runRepo({ lockfile: { name: f.name, content: await f.text() } }, e.target.querySelector('button'));
    }
  });
  document.addEventListener('click', async (e) => {
    const b = e.target.closest('[data-repo]');
    if (!b) return;
    try { const r = await api('/api/repo-audit/' + encodeURIComponent(b.dataset.repo)); renderRepoResult(r); $('#pnRepoResult').scrollIntoView({ behavior: 'smooth' }); }
    catch (ex) { toast(ex.message, 'err'); }
  });

  // ─── Alvos e escopo ─────────────────────────────────────────
  let TARGETS = [];
  async function loadTargets() {
    try {
      const [{ targets }, { scopes }] = await Promise.all([api('/api/panel/targets'), api('/api/panel/scope')]);
      TARGETS = targets;
      $('#pnScopeBody').innerHTML = scopes.map((s) => {
        const expired = s.valid_until && new Date(s.valid_until + 'T23:59:59') < new Date();
        return `<tr><td><strong>${esc(s.host)}</strong>${s.include_subdomains ? ' <span class="pn-dim">e subdomínios</span>' : ''}${s.note ? `<br><span class="pn-dim">${esc(s.note)}</span>` : ''}</td>
          <td>${esc(s.owner || '—')}</td>
          <td>${s.valid_until ? `<span class="pn-pill ${expired ? 'bad' : 'ok'}">${expired ? 'Vencido' : 'Até'} ${new Date(s.valid_until + 'T12:00:00').toLocaleDateString('pt-BR')}</span>` : '<span class="pn-dim">Sem prazo</span>'}</td>
          <td class="pn-actions"><button class="pn-btn pn-btn-sm pn-btn-ghost-bad" data-unscope="${esc(s.id)}">Remover</button></td></tr>`;
      }).join('') || `<tr><td colspan="4">${emptyState('Nenhum domínio no escopo.', 'Cadastre os domínios que você tem autorização para testar.')}</td></tr>`;
      renderTargets();
      setCount('alvos', targets.length);
    } catch (e) { toast(e.message, 'err'); }
  }
  function renderTargets() {
    const q = ($('#pnTargetSearch')?.value || '').toLowerCase();
    const rows = TARGETS.filter((t) => !q || t.project_url.toLowerCase().includes(q));
    $('#pnTargetsBody').innerHTML = rows.map((t) => `<tr>
        <td class="pn-url"><strong>${esc(shortUrl(t.project_url))}</strong></td>
        <td><span class="pn-grade ${gradeClass(t.grade)}">${esc(t.grade || '?')}</span> <span class="pn-dim">${t.series[t.series.length - 1] ?? ''}</span></td>
        <td>${spark(t.series)}</td>
        <td class="pn-num">${t.audits}</td>
        <td class="pn-nowrap pn-dim">${ago(t.last_at)}</td>
        <td>${t.in_scope ? '<span class="pn-pill ok">No escopo</span>' : `<button class="pn-btn pn-btn-sm" data-addscope="${esc(t.host)}">Adicionar</button>`}
          ${t.schedule ? `<br><span class="pn-dim">${esc(FREQ[t.schedule.frequency])}${t.schedule.active ? '' : ' (pausado)'}</span>` : ''}</td>
        <td class="pn-actions">
          <a class="pn-btn pn-btn-sm" href="/validacao/${encodeURIComponent(t.last_audit_id)}" target="_blank" rel="noopener">Último relatório</a>
          <button class="pn-btn pn-btn-sm" data-cmp-target="${esc(t.project_url)}" ${t.audits < 2 ? 'disabled' : ''}>Comparar</button>
          <button class="pn-btn pn-btn-sm pn-btn-primary" data-reaudit="${esc(t.project_url)}">Reauditar</button>
        </td></tr>`).join('') || `<tr><td colspan="7">${emptyState(TARGETS.length ? 'Nenhum alvo com esse filtro.' : 'Nenhum alvo auditado ainda.')}</td></tr>`;
  }
  const FREQ = { daily: 'Diária', weekly: 'Semanal', monthly: 'Mensal' };

  // ─── Achados ─────────────────────────────────────────────────
  let FINDINGS = [];
  const STATUS = { aberto: 'Aberto', em_correcao: 'Em correção', corrigido: 'Corrigido', risco_aceito: 'Risco aceito', falso_positivo: 'Falso positivo' };
  async function loadFindings() {
    try {
      ({ findings: FINDINGS } = await api('/api/panel/findings'));
      const sel = $('#fTarget'); const cur = sel.value;
      const hosts = [...new Set(FINDINGS.map((f) => f.host))].sort();
      sel.innerHTML = '<option value="">Todos os alvos</option>' + hosts.map((h) => `<option>${esc(h)}</option>`).join('');
      if (hosts.includes(cur)) sel.value = cur;
      renderFindings();
    } catch (e) { toast(e.message, 'err'); }
  }
  function filteredFindings() {
    const v = $('#fVerdict').value, st = $('#fStatus').value, t = $('#fTarget').value, q = $('#fText').value.toLowerCase();
    const rank = { confirmed: 0, needs_validation: 1, hardening: 2 };
    return FINDINGS.filter((f) => (!v || f.verdict === v)
      && (st === 'ativos' ? (f.status === 'aberto' || f.status === 'em_correcao') : (!st || f.status === st))
      && (!t || f.host === t)
      && (!q || [f.check, f.title, f.attackClass, f.cwe].join(' ').toLowerCase().includes(q)))
      .sort((a, b) => rank[a.verdict] - rank[b.verdict] || a.host.localeCompare(b.host));
  }
  function renderFindings() {
    const rows = filteredFindings();
    setCount('achados', FINDINGS.filter((f) => f.verdict !== 'hardening' && (f.status === 'aberto' || f.status === 'em_correcao')).length);
    $('#pnFindBody').innerHTML = rows.map((f) => {
      const [vl, vc] = VERDICT[f.verdict];
      return `<tr data-fp="${esc(f.fingerprint)}" data-host="${esc(f.host)}">
        <td><span class="pn-pill ${vc}">${vl}</span>${f.severity ? `<br><span class="pn-dim">sev. ${esc(SEV[f.severity] || f.severity)}</span>` : ''}</td>
        <td class="pn-find"><strong>${esc(cleanCheck(f.check))}</strong><span>${esc(f.title || '')}</span>
          ${f.recommendation ? `<details><summary>Como corrigir</summary><p>${esc(f.recommendation)}</p></details>` : ''}
          ${f.ownerCheck ? `<details><summary>Como validar</summary><p>${esc(f.ownerCheck)}</p></details>` : ''}</td>
        <td class="pn-url"><a href="/validacao/${encodeURIComponent(f.audit_id)}" target="_blank" rel="noopener">${esc(f.host)}</a></td>
        <td>${esc(f.attackClass || 'Outros')}${f.cwe ? `<br><a class="pn-dim" href="https://cwe.mitre.org/data/definitions/${esc(String(f.cwe).replace(/\D/g, ''))}.html" target="_blank" rel="noopener">${esc(f.cwe)}</a>` : ''}</td>
        <td class="pn-nowrap pn-dim">${new Date(f.first_seen).toLocaleDateString('pt-BR')}</td>
        <td><select class="pn-input pn-input-sm" data-fstatus aria-label="Status do achado">${Object.entries(STATUS).map(([k, l]) => `<option value="${k}" ${f.status === k ? 'selected' : ''}>${l}</option>`).join('')}</select>
          ${f.note ? `<br><span class="pn-dim" title="${esc(f.note)}">nota salva</span>` : ''}</td></tr>`;
    }).join('') || `<tr><td colspan="6">${emptyState(FINDINGS.length ? 'Nenhum achado com esses filtros.' : 'Nenhum achado registrado.', FINDINGS.length ? '' : 'Os achados aparecem aqui depois de uma auditoria com reverificação.')}</td></tr>`;
  }

  // ─── Agendamentos ────────────────────────────────────────────
  async function loadSchedules() {
    try {
      const [{ schedules }, { targets }] = await Promise.all([api('/api/panel/schedules'), api('/api/panel/targets')]);
      $('#pnTargetList').innerHTML = targets.map((t) => `<option value="${esc(t.project_url)}">`).join('');
      $('#pnSchedBody').innerHTML = schedules.map((s) => `<tr>
        <td class="pn-url"><strong>${esc(shortUrl(s.project_url))}</strong>${s.active ? '' : ' <span class="pn-pill warn">Pausado</span>'}</td>
        <td>${FREQ[s.frequency]} às ${String((s.hour_utc + 21) % 24).padStart(2, '0')}h</td>
        <td class="pn-nowrap">${s.active ? fmtDate(s.next_run_at) : '—'}</td>
        <td>${s.last_run_at ? `${fmtDate(s.last_run_at)}<br><span class="pn-dim">${esc(s.last_status || '')}${s.last_score != null ? ` · score ${s.last_score}` : ''}</span>` : '<span class="pn-dim">ainda não rodou</span>'}</td>
        <td class="pn-actions">
          ${s.last_audit_id ? `<a class="pn-btn pn-btn-sm" href="/validacao/${encodeURIComponent(s.last_audit_id)}" target="_blank" rel="noopener">Relatório</a>` : ''}
          <button class="pn-btn pn-btn-sm" data-sched="${esc(s.id)}" data-op="run">Rodar agora</button>
          <button class="pn-btn pn-btn-sm" data-sched="${esc(s.id)}" data-op="${s.active ? 'pause' : 'resume'}">${s.active ? 'Pausar' : 'Retomar'}</button>
          <button class="pn-btn pn-btn-sm pn-btn-ghost-bad" data-sched="${esc(s.id)}" data-op="del">Excluir</button>
        </td></tr>`).join('') || `<tr><td colspan="5">${emptyState('Nenhum agendamento.', 'O alvo precisa estar no escopo autorizado.')}</td></tr>`;
    } catch (e) { toast(e.message, 'err'); }
  }

  // ─── Comparar ────────────────────────────────────────────────
  function fillCompareSelects(prefA, prefB) {
    if (!STATS) return;
    const opts = STATS.recent.map((a) => `<option value="${esc(a.audit_id)}">${esc(fmtDate(a.created_at))} · ${esc(shortUrl(a.project_url))} (${esc(a.grade || '?')} ${a.score})</option>`).join('');
    $('#cmpA').innerHTML = opts; $('#cmpB').innerHTML = opts;
    if (prefA) $('#cmpA').value = prefA;
    else if (STATS.recent[1]) $('#cmpA').value = STATS.recent[1].audit_id;
    if (prefB) $('#cmpB').value = prefB;
  }
  async function runCompare(a, b) {
    const box = $('#pnCmpResult');
    box.innerHTML = '<p class="pn-empty">Comparando</p>';
    try {
      const r = await api(`/api/panel/compare?a=${encodeURIComponent(a)}&b=${encodeURIComponent(b)}`);
      const delta = r.newer.score - r.older.score;
      const list = (arr, cls, empty) => arr.length ? `<ul class="pn-list">${arr.map((f) => `<li><span class="pn-pill ${VERDICT[f.verdict][1]}">${VERDICT[f.verdict][0]}</span><span class="pn-li-main">${esc(cleanCheck(f.check))}<small>${esc(f.title || '')}</small></span></li>`).join('')}</ul>` : `<p class="pn-dim">${empty}</p>`;
      const ST = { PASS: 'ok', FAIL: 'bad', WARN: 'warn', INFO: 'info', ERROR: 'warn' };
      box.innerHTML = `
        ${r.older.validated && r.newer.validated ? '' : '<p class="pn-callout warn">Uma das auditorias é anterior à reverificação de achados, então a lista de novos e corrigidos fica incompleta. Compare duas auditorias recentes para um reteste confiável.</p>'}
        ${r.sameTarget ? '' : '<p class="pn-callout warn">As auditorias são de alvos diferentes. A comparação só faz sentido para o mesmo alvo.</p>'}
        <div class="pn-strip pn-strip-4">
          <div class="pn-strip-main"><span class="pn-kpi-label">Score</span><strong>${r.older.score} → ${r.newer.score}</strong><small class="${delta > 0 ? 'pn-good' : delta < 0 ? 'pn-bad' : ''}">${delta > 0 ? '+' : ''}${delta} pontos</small></div>
          <div><span class="pn-kpi-label">Novos</span><strong class="${r.introduced.length ? 'pn-bad' : ''}">${r.introduced.length}</strong><small>apareceram depois</small></div>
          <div><span class="pn-kpi-label">Corrigidos</span><strong class="${r.fixed.length ? 'pn-good' : ''}">${r.fixed.length}</strong><small>sumiram no reteste</small></div>
          <div><span class="pn-kpi-label">Persistentes</span><strong>${r.persistent.length}</strong><small>nas duas</small></div>
        </div>
        <p class="pn-dim">${esc(shortUrl(r.older.project_url))}: ${fmtDate(r.older.created_at)} → ${fmtDate(r.newer.created_at)}</p>
        <div class="pn-grid-3">
          <div class="pn-card"><h3>Novos</h3>${list(r.introduced, 'bad', 'Nenhum achado novo.')}</div>
          <div class="pn-card"><h3>Corrigidos</h3>${list(r.fixed, 'ok', 'Nenhum achado corrigido.')}</div>
          <div class="pn-card"><h3>Persistentes</h3>${list(r.persistent, '', 'Nada em comum.')}</div>
        </div>
        <div class="pn-card pn-table-wrap"><h3>Checks que mudaram de resultado (${r.changedChecks.length})</h3>
          ${r.changedChecks.length ? `<table class="pn-table pn-table-sm"><thead><tr><th>Check</th><th>Antes</th><th>Depois</th></tr></thead><tbody>${r.changedChecks.map((c) => `<tr><td>${esc(cleanCheck(c.check))}</td><td><span class="pn-pill ${ST[c.from] || ''}">${esc(c.from)}</span></td><td><span class="pn-pill ${ST[c.to] || ''}">${esc(c.to)}</span></td></tr>`).join('')}</tbody></table>` : '<p class="pn-dim">Nenhum check mudou.</p>'}
        </div>`;
    } catch (e) { box.innerHTML = ''; toast(e.message, 'err'); }
  }

  // ─── Nova auditoria: perfil e escopo ─────────────────────────
  const INTRUSIVE = ['chkDDoS', 'chkBruteForce', 'chkHydra', 'chkDosAdvanced', 'chkPortScan', 'chkSubdomains', 'chkHTTPSmuggling'];
  function applyProfile(p) {
    if (p === 'custom') { const d = $('.advanced-section'); if (d) d.open = true; return; }
    INTRUSIVE.forEach((id) => { const el = document.getElementById(id); if (el) el.checked = p === 'completo'; });
  }
  let scopeTimer = null;
  async function checkScope() {
    const url = $('#projectUrl')?.value.trim();
    const box = $('#pnScopeHint');
    if (!url) { box.hidden = true; return; }
    try {
      const r = await api('/api/panel/scope/check?url=' + encodeURIComponent(url));
      if (!r.host) { box.hidden = true; return; }
      box.hidden = false;
      box.className = 'pn-scope-hint ' + (r.inScope ? 'ok' : 'warn');
      box.innerHTML = r.inScope ? `<b>${esc(r.host)}</b> está no seu escopo autorizado.`
        : `<b>${esc(r.host)}</b> não está no escopo autorizado. Confirme que você tem permissão para testar. <button type="button" class="pn-link" data-addscope="${esc(r.host)}">Adicionar ao escopo</button>`;
    } catch (_) { box.hidden = true; }
  }
  function reaudit(url) {
    showTab('auditoria');
    const i = $('#projectUrl'); i.value = url; i.focus();
    checkScope();
    toast('Endereço preenchido. Revise o perfil e clique em Iniciar auditoria.');
  }

  // ─── Paleta de comandos (Ctrl K) ─────────────────────────────
  let cmdItems = [], cmdIdx = 0;
  function openCmd() {
    $('#pnCmd').hidden = false; $('#pnCmdInput').value = ''; renderCmd(); $('#pnCmdInput').focus();
    if (!STATS) loadStats().then(renderCmd);
  }
  function closeCmd() { $('#pnCmd').hidden = true; }
  function renderCmd() {
    const q = $('#pnCmdInput').value.toLowerCase().trim();
    const tabs = TABS.filter((t) => t !== 'admin' || ME?.role === 'admin').map((t) => ({ label: TAB_META[t][1], hint: TAB_META[t][0], run: () => showTab(t) }));
    const audits = (STATS?.recent || []).slice(0, 40).map((a) => ({ label: shortUrl(a.project_url), hint: `${fmtDate(a.created_at)} · ${a.grade || '?'} ${a.score}`, run: () => window.open('/validacao/' + encodeURIComponent(a.audit_id), '_blank', 'noopener') }));
    const acts = [{ label: 'Reauditar um alvo', hint: 'Ação', run: () => showTab('alvos') }, { label: 'Exportar histórico em CSV', hint: 'Ação', run: () => { showTab('historico'); setTimeout(exportHist, 300); } }];
    cmdItems = [...tabs, ...acts, ...audits].filter((i) => !q || (i.label + ' ' + i.hint).toLowerCase().includes(q)).slice(0, 12);
    cmdIdx = Math.min(cmdIdx, Math.max(0, cmdItems.length - 1));
    $('#pnCmdList').innerHTML = cmdItems.map((i, n) => `<li role="option" data-cmd="${n}" class="${n === cmdIdx ? 'on' : ''}" aria-selected="${n === cmdIdx}"><span>${esc(i.label)}</span><small>${esc(i.hint)}</small></li>`).join('') || '<li class="pn-empty">Nada encontrado.</li>';
  }
  function exportHist() {
    if (!STATS) return;
    csv('historico-auditorias.csv', ['Data', 'Alvo', 'Nota', 'Score', 'Checks', 'Aprovados', 'Falhas', 'Alertas', 'ID'],
      histRows().map((a) => [new Date(a.created_at).toISOString(), a.project_url, a.grade, a.score, a.total_checks, a.passed, a.failed, a.warnings, a.audit_id]));
  }

  function setCount(tab, n) { const el = $(`[data-count="${tab}"]`); if (el) el.textContent = n ? String(n) : ''; }

  // ─── Eventos das telas novas ─────────────────────────────────
  document.addEventListener('click', async (e) => {
    const t = e.target;
    const re = t.closest('[data-reaudit]'); if (re) return reaudit(re.dataset.reaudit);
    const add = t.closest('[data-addscope]');
    if (add) {
      showTab('alvos');
      const f = $('#pnScopeForm'); f.host.value = add.dataset.addscope; f.owner.focus();
      return;
    }
    const un = t.closest('[data-unscope]');
    if (un) {
      if (!confirm('Remover este domínio do escopo? Os agendamentos dele deixam de rodar.')) return;
      try { await api('/api/panel/scope/' + encodeURIComponent(un.dataset.unscope), { method: 'DELETE' }); toast('Domínio removido do escopo.'); loadTargets(); } catch (ex) { toast(ex.message, 'err'); }
      return;
    }
    const ct = t.closest('[data-cmp-target]');
    if (ct) {
      if (!STATS) await loadStats();
      const list = STATS.recent.filter((a) => a.project_url === ct.dataset.cmpTarget);
      showTab('comparar'); fillCompareSelects(list[1]?.audit_id, list[0]?.audit_id);
      if (list.length >= 2) runCompare(list[1].audit_id, list[0].audit_id);
      return;
    }
    const sc = t.closest('[data-sched]');
    if (sc) {
      const id = encodeURIComponent(sc.dataset.sched), op = sc.dataset.op;
      try {
        if (op === 'del') { if (!confirm('Excluir este agendamento?')) return; await api('/api/panel/schedules/' + id, { method: 'DELETE' }); }
        else await api('/api/panel/schedules/' + id, { method: 'PATCH', body: op === 'run' ? { runNow: true } : { active: op === 'resume' } });
        toast(op === 'run' ? 'Execução enfileirada. O resultado aparece em alguns minutos.' : 'Agendamento atualizado.');
        loadSchedules();
      } catch (ex) { toast(ex.message, 'err'); }
      return;
    }
    const ci = t.closest('[data-cmd]'); if (ci) { closeCmd(); cmdItems[+ci.dataset.cmd]?.run(); return; }
    if (t.closest('#pnCmdBtn')) return openCmd();
    if (t.id === 'pnCmd') return closeCmd();
    if (t.closest('#pnMenuBtn')) return openSide();
    if (t.closest('#pnScrim')) return closeSide();
    if (t.closest('#pnHistCsv')) return exportHist();
    if (t.closest('#pnHistCompare')) {
      const [x, y] = [...SELECTED];
      showTab('comparar'); fillCompareSelects(x, y); runCompare(x, y);
      return;
    }
    if (t.closest('#pnFindCsv')) {
      csv('achados.csv', ['Alvo', 'Veredito', 'Check', 'Descrição', 'Classe', 'CWE', 'Severidade', 'Status', 'Visto desde', 'Auditoria'],
        filteredFindings().map((f) => [f.host, VERDICT[f.verdict][0], f.check, f.title, f.attackClass, f.cwe, f.severity, STATUS[f.status], new Date(f.first_seen).toISOString(), f.audit_id]));
    }
  });
  document.addEventListener('change', async (e) => {
    const t = e.target;
    if (t.matches('[data-sel]')) {
      if (t.checked) { if (SELECTED.size >= 2) { t.checked = false; return toast('Selecione só duas auditorias.', 'err'); } SELECTED.add(t.dataset.sel); }
      else SELECTED.delete(t.dataset.sel);
      return renderHistory();
    }
    if (t.matches('[data-fstatus]')) {
      const tr = t.closest('tr');
      let note = '';
      if (t.value === 'risco_aceito' || t.value === 'falso_positivo') {
        note = prompt(t.value === 'risco_aceito' ? 'Justificativa para aceitar o risco (fica registrada):' : 'Por que é falso positivo? (fica registrado)') || '';
        if (!note.trim()) { toast('Informe a justificativa.', 'err'); renderFindings(); return; }
      }
      try {
        await api('/api/panel/findings/status', { method: 'PUT', body: { host: tr.dataset.host, fingerprint: tr.dataset.fp, status: t.value, note } });
        const f = FINDINGS.find((x) => x.fingerprint === tr.dataset.fp && x.host === tr.dataset.host);
        if (f) { f.status = t.value; f.note = note; }
        toast('Status atualizado.'); renderFindings();
      } catch (ex) { toast(ex.message, 'err'); }
      return;
    }
    if (t.matches('#fVerdict, #fStatus, #fTarget')) return renderFindings();
    if (t.matches('#pnHistGrade')) return renderHistory();
    if (t.name === 'pnProfile') return applyProfile(t.value);
    if (INTRUSIVE.includes(t.id)) { const c = document.querySelector('input[name="pnProfile"][value="custom"]'); if (c) c.checked = true; }
  });
  document.addEventListener('input', (e) => {
    if (e.target.id === 'fText') renderFindings();
    if (e.target.id === 'pnTargetSearch') renderTargets();
    if (e.target.id === 'pnCmdInput') { cmdIdx = 0; renderCmd(); }
    if (e.target.id === 'projectUrl') { clearTimeout(scopeTimer); scopeTimer = setTimeout(checkScope, 500); }
  });
  document.addEventListener('submit', async (e) => {
    const f = e.target;
    if (f.id === 'pnScopeForm') {
      e.preventDefault();
      try {
        await api('/api/panel/scope', { method: 'POST', body: { host: f.host.value, owner: f.owner.value, note: f.note.value, validUntil: f.validUntil.value || null, includeSubdomains: f.includeSubdomains.checked, confirm: f.confirm.checked } });
        f.reset(); f.includeSubdomains.checked = true; toast('Domínio adicionado ao escopo.'); loadTargets(); checkScope();
      } catch (ex) { toast(ex.message, 'err'); }
    }
    if (f.id === 'pnSchedForm') {
      e.preventDefault();
      try {
        await api('/api/panel/schedules', { method: 'POST', body: { url: f.url.value, frequency: f.frequency.value, hourUtc: (Number(f.hour.value) + 3) % 24 } });
        f.url.value = ''; toast('Agendamento criado.'); loadSchedules();
      } catch (ex) { toast(ex.message, 'err'); }
    }
    if (f.id === 'pnCmpForm') {
      e.preventDefault();
      if ($('#cmpA').value === $('#cmpB').value) return toast('Escolha duas auditorias diferentes.', 'err');
      runCompare($('#cmpA').value, $('#cmpB').value);
    }
  });
  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); $('#pnCmd').hidden ? openCmd() : closeCmd(); return; }
    if ($('#pnCmd') && !$('#pnCmd').hidden) {
      if (e.key === 'Escape') closeCmd();
      else if (e.key === 'ArrowDown') { e.preventDefault(); cmdIdx = Math.min(cmdIdx + 1, cmdItems.length - 1); renderCmd(); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); cmdIdx = Math.max(cmdIdx - 1, 0); renderCmd(); }
      else if (e.key === 'Enter') { e.preventDefault(); const it = cmdItems[cmdIdx]; closeCmd(); it?.run(); }
      return;
    }
    if (e.key === 'Escape') closeSide();
  });

  // Indicador de auditoria em andamento na barra superior.
  function watchRun() {
    const dot = $('#statusIndicator .status-dot');
    if (!dot) return;
    let was = false;
    new MutationObserver(() => {
      const running = dot.classList.contains('scanning');
      $('#pnRunChip').hidden = !running;
      if (was && !running) { loadStats(); api('/api/panel/targets').then((r) => setCount('alvos', r.targets.length)).catch(() => {}); }
      was = running;
    }).observe(dot, { attributes: true, attributeFilter: ['class'] });
  }

  // ─── Boot ────────────────────────────────────────────────────
  function paintUser() {
    const display = ME.name || ME.email.split('@')[0];
    $('#pnUserName').textContent = display;
    $('#pnUserRole').textContent = ME.role === 'admin' ? 'Administrador' : 'Usuário';
    $('#pnAvatar').textContent = display.split(/\s+/).map((p) => p[0]).join('').slice(0, 2).toUpperCase();
  }

  document.addEventListener('DOMContentLoaded', async () => {
    try {
      const { user } = await api('/api/auth/me');
      ME = user;
    } catch (_) { return; }
    paintUser();
    if (ME.role === 'admin') $$('.pn-admin-only').forEach((el) => { if (el.tagName !== 'SECTION') el.hidden = false; });
    $('#pnLogout').addEventListener('click', logout);
    $('#pnHistSearch')?.addEventListener('input', () => STATS && renderHistory());
    const hs = $('#pnSchedHour');
    if (hs) hs.innerHTML = Array.from({ length: 24 }, (_, h) => `<option value="${h}" ${h === 3 ? 'selected' : ''}>${String(h).padStart(2, '0')}h</option>`).join('');
    applyProfile('seguro');
    watchRun();
    // Contadores da navegação sem bloquear a abertura.
    api('/api/panel/findings').then((r) => { FINDINGS = r.findings; setCount('achados', FINDINGS.filter((f) => f.verdict !== 'hardening' && (f.status === 'aberto' || f.status === 'em_correcao')).length); }).catch(() => {});
    api('/api/panel/targets').then((r) => setCount('alvos', r.targets.length)).catch(() => {});
    $('#pnScopeAll')?.addEventListener('change', loadStats);
    $('#pnToolAudit')?.addEventListener('change', syncTools);
    showTab(location.hash.slice(1) || 'auditoria');
  });
})();
