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

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      credentials: 'same-origin',
      ...opts,
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      body: opts.body && typeof opts.body !== 'string' ? JSON.stringify(opts.body) : opts.body,
    });
    if (res.status === 401) { location.href = '/login?next=' + encodeURIComponent(location.pathname + location.hash); throw new Error('Sessão expirada'); }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Erro ${res.status}`);
    return data;
  }

  // ─── Abas ─────────────────────────────────────────────────────
  const TABS = ['auditoria', 'visao', 'historico', 'codigo', 'ferramentas', 'conta', 'admin'];
  function showTab(name) {
    if (!TABS.includes(name) || (name === 'admin' && ME?.role !== 'admin')) name = 'auditoria';
    $$('.pn-tab').forEach((t) => { t.hidden = t.dataset.tab !== name; });
    $$('.pn-nav-btn').forEach((b) => b.classList.toggle('active', b.dataset.goto === name));
    // A barra lateral de relatórios do console só faz sentido na aba de auditoria.
    document.body.classList.toggle('pn-off-audit', name !== 'auditoria');
    if (location.hash !== '#' + name) history.replaceState(null, '', '#' + name);
    if (name === 'visao' || name === 'historico' || name === 'ferramentas') loadStats();
    if (name === 'conta') loadAccount();
    if (name === 'codigo') loadRepoAudits();
    if (name === 'admin') loadAdmin();
    window.scrollTo({ top: 0 });
  }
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
      renderOverview(); renderHistory(); renderToolSelect();
    } catch (e) { toast(e.message, 'err'); }
  }

  function renderOverview() {
    const s = STATS;
    $('#kTotal').textContent = s.total;
    $('#kLast30').textContent = `${s.last30} nos últimos 30 dias`;
    $('#kAvg').textContent = s.total ? s.avg_score : '—';
    $('#kTargets').textContent = s.targets;
    $('#kFailed').textContent = s.failed;
    $('#kWarn').textContent = `${s.warnings} alertas`;
    $('#pnScopeLabel').textContent = $('#pnScopeAll')?.checked ? 'Auditorias de todas as contas.' : 'Suas auditorias registradas no banco da VPS.';

    const max = Math.max(1, ...s.grades.map((g) => g.n));
    $('#pnGrades').innerHTML = s.grades.length ? s.grades.map((g) => `
      <div class="pn-bar"><span class="pn-bar-k ${gradeClass(g.grade)}">${esc(g.grade)}</span>
        <span class="pn-bar-track"><span class="pn-bar-fill ${gradeClass(g.grade)}" style="width:${(g.n / max) * 100}%"></span></span>
        <span class="pn-bar-v">${g.n}</span></div>`).join('')
      : '<p class="pn-empty">Nenhuma auditoria ainda. Rode a primeira na aba Nova auditoria.</p>';

    $('#pnRecent').innerHTML = s.recent.slice(0, 6).map((a) => `
      <li><span class="pn-grade ${gradeClass(a.grade)}">${esc(a.grade || '?')}</span>
        <span class="pn-li-main"><a href="/audit/${encodeURIComponent(a.audit_id)}" target="_blank" rel="noopener">${esc(a.project_url)}</a>
        <small>${fmtDate(a.created_at)} · score ${a.score} · ${a.failed} falhas</small></span></li>`).join('')
      || '<li class="pn-empty">Sem registros.</li>';
  }

  function renderHistory() {
    const q = ($('#pnHistSearch')?.value || '').toLowerCase();
    const rows = STATS.recent.filter((a) => !q || a.project_url.toLowerCase().includes(q));
    const showUser = $('#pnScopeAll')?.checked;
    $$('.pn-col-user').forEach((c) => { c.hidden = !showUser; });
    $('#pnHistBody').innerHTML = rows.map((a) => `
      <tr>
        <td class="pn-nowrap">${fmtDate(a.created_at)}</td>
        <td class="pn-url" title="${esc(a.project_url)}">${esc(a.project_url)}</td>
        <td><span class="pn-grade ${gradeClass(a.grade)}">${esc(a.grade || '?')}</span> <span class="pn-dim">${a.score}</span></td>
        <td>${a.passed}/${a.total_checks}</td>
        <td class="${a.failed ? 'pn-bad' : ''}">${a.failed}</td>
        ${showUser ? `<td class="pn-dim">${esc(a.user_email || '—')}</td>` : ''}
        <td class="pn-actions">
          <a class="pn-btn pn-btn-sm" href="/validacao/${encodeURIComponent(a.audit_id)}" target="_blank" rel="noopener">Validação</a>
          <a class="pn-btn pn-btn-sm" href="/audit/${encodeURIComponent(a.audit_id)}" target="_blank" rel="noopener">Abrir</a>
          <button class="pn-btn pn-btn-sm" data-pdf="${esc(a.audit_id)}">PDF</button>
          <button class="pn-btn pn-btn-sm pn-btn-ghost-bad" data-del="${esc(a.audit_id)}" aria-label="Excluir auditoria">Excluir</button>
        </td>
      </tr>`).join('') || `<tr><td colspan="7" class="pn-empty">${q ? 'Nada encontrado para esse filtro.' : 'Nenhuma auditoria salva ainda.'}</td></tr>`;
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
          <td>${u.audits}</td>
          <td class="pn-actions">
            ${locked ? '<button class="pn-btn pn-btn-sm" data-act="unlock">Desbloquear</button>' : ''}
            <button class="pn-btn pn-btn-sm" data-act="pw">Nova senha</button>
            ${self ? '' : `<button class="pn-btn pn-btn-sm" data-act="role">${u.role === 'admin' ? 'Tornar usuário' : 'Tornar admin'}</button>
            <button class="pn-btn pn-btn-sm" data-act="toggle">${u.active ? 'Desativar' : 'Ativar'}</button>
            <button class="pn-btn pn-btn-sm pn-btn-ghost-bad" data-act="delete">Excluir</button>`}
          </td></tr>
          <tr class="pn-pw-row" data-pwfor="${esc(u.id)}" hidden><td colspan="6">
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
    $('#pnScopeAll')?.addEventListener('change', loadStats);
    $('#pnToolAudit')?.addEventListener('change', syncTools);
    showTab(location.hash.slice(1) || 'auditoria');
  });
})();
