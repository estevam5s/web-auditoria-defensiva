(function () {
  'use strict';
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const id = location.pathname.split('/').pop();
  const root = document.getElementById('root');
  document.getElementById('lnkDash').href = '/audit/' + encodeURIComponent(id);
  const SEV = { critical: 'Crítica', high: 'Alta', medium: 'Média', low: 'Baixa', info: 'Info' };
  const sevTag = (s) => s ? `<span class="sev sev-${esc(s)}">${SEV[s] || esc(s)}</span>` : '';
  const clean = (s) => String(s || '').replace(/^[^\p{L}\d[]+/u, '');

  function section(title, count, body, note) {
    return `<section class="vr-sec"><h2>${esc(title)} <span class="vr-count">${count}</span></h2>${note ? `<p class="vr-note">${note}</p>` : ''}${body}</section>`;
  }

  function render(a) {
    const v = a.validation;
    const when = new Date(a.evidence?.timestamp || Date.now()).toLocaleString('pt-BR');
    if (!v) {
      root.innerHTML = `<h1>Relatório de validação</h1><p class="vr-note">Esta auditoria foi feita antes da segunda checagem existir. Rode uma nova auditoria do mesmo alvo para obter o relatório validado.</p>`;
      return;
    }
    const s = v.summary;
    const conf = v.confirmed.map((f, i) => `
      <article class="vr-finding">
        <header><span class="vr-n">C${i + 1}</span>${sevTag(f.severity)}<h3>${esc(clean(f.check))}</h3></header>
        <dl>
          <dt>Observado</dt><dd>${esc(f.title)}</dd>
          <dt>Evidência da reverificação</dt><dd>${esc(f.evidence)}</dd>
          <dt>Classe de ataque</dt><dd>${esc(f.attackClass)}${f.cwe ? ` · <a href="https://cwe.mitre.org/data/definitions/${esc(f.cwe.replace('CWE-', ''))}.html" target="_blank" rel="noopener">${esc(f.cwe)}</a>` : ''}</dd>
          ${f.recommendation ? `<dt>Correção</dt><dd>${esc(f.recommendation)}</dd>` : ''}
          ${f.ownerCheck ? `<dt>Para o dono</dt><dd>${esc(f.ownerCheck)}</dd>` : ''}
          ${f.originalSeverity && f.originalSeverity !== f.severity ? `<dt>Severidade</dt><dd>ajustada de ${esc(SEV[f.originalSeverity])} para ${esc(SEV[f.severity])} (impacto demonstrado)</dd>` : ''}
        </dl>
      </article>`).join('') || '<p class="vr-empty">Nenhuma vulnerabilidade confirmada por reverificação.</p>';

    const groups = {};
    v.needs_validation.forEach((f) => { (groups[f.ownerCheck || 'Validar com o dono do sistema'] = groups[f.ownerCheck || 'Validar com o dono do sistema'] || []).push(f); });
    const needs = Object.entries(groups).map(([check, list]) => `
      <div class="vr-group"><p class="vr-check"><b>Checagem:</b> ${esc(check)}</p>
        <ul>${list.map((f) => `<li><b>${esc(clean(f.check))}</b> <span class="vr-dim">${esc(f.attackClass)}${f.cwe ? ' · ' + esc(f.cwe) : ''}</span><br>${esc(f.evidence || f.title)}</li>`).join('')}</ul></div>`).join('')
      || '<p class="vr-empty">Nada pendente.</p>';

    const hard = v.hardening.slice(0, 30).map((f) => `<li>${sevTag(f.severity)} <b>${esc(clean(f.check))}</b>: ${esc(f.title)}${f.recommendation ? ` <span class="vr-dim">→ ${esc(f.recommendation)}</span>` : ''}</li>`).join('')
      || '<li class="vr-empty">Nenhuma.</li>';

    const rej = v.rejected.map((f) => `<li><b>${esc(clean(f.check))}</b>: ${esc(f.title)}<br><span class="vr-dim">Motivo: ${esc(f.reason)}</span></li>`).join('') || '<li class="vr-empty">Nenhum.</li>';
    const inc = v.inconclusive.map((f) => `<li><b>${esc(clean(f.check))}</b>: ${esc(f.message)}</li>`).join('');

    root.innerHTML = `
      <h1>Relatório de validação</h1>
      <p class="vr-target">${esc(a.projectUrl)}</p>
      <div class="vr-meta">
        <span>${esc(when)}</span><span>Duração ${esc(a.duration)}</span><span>${a.totalChecks} verificações</span>
        <span>Evidência SHA-256 ${esc((a.evidence?.sha256 || '').slice(0, 16))}…</span>
      </div>

      <section class="vr-posture">
        <div><span class="vr-label">Postura</span><strong>${esc(v.posture)}</strong></div>
        <div class="vr-kpis">
          <div><b class="c-bad">${s.confirmed}</b><span>confirmadas</span></div>
          <div><b class="c-warn">${s.needs_validation}</b><span>a validar</span></div>
          <div><b>${s.hardening}</b><span>hardening</span></div>
          <div><b class="c-ok">${s.rejected}</b><span>falsos positivos descartados</span></div>
          <div><b>${s.passed}</b><span>verificações aprovadas</span></div>
        </div>
      </section>

      <section class="vr-sec vr-method">
        <h2>Escopo e método</h2>
        <p>Varredura externa (caixa-preta) do alvo acima, seguida de <b>segunda checagem independente</b> segundo a metodologia da skill
        <a href="https://github.com/cloudflare/security-audit-skill" target="_blank" rel="noopener">security-audit da Cloudflare</a>:
        só entra como <b>confirmada</b> a exposição reproduzida por outro caminho de código; o que depende de um fato que o scanner não enxerga fica
        <b>a validar</b>, com a checagem que o dono deve fazer; ausência de camada extra (headers, HSTS) é <b>hardening</b>, não vulnerabilidade;
        a severidade nunca passa do impacto demonstrado. Reverificações são passivas (GET/HEAD), sem carga e sem uso de credenciais encontradas.</p>
        <p class="vr-dim">Limites: sem acesso ao código-fonte nem a contas de teste, falhas de autorização entre usuários e lógica de negócio não são confirmáveis daqui. Use a aba "Código e dependências" do painel para o lado do código.</p>
      </section>

      ${section('Vulnerabilidades confirmadas', s.confirmed, conf)}
      ${section('A validar pelo dono', s.needs_validation, needs, 'Pistas com evidência, sem severidade atribuída: um fato fora do alcance do scanner decide. Agrupadas pela checagem que resolve cada grupo.')}
      ${section('Hardening (defesa em profundidade)', s.hardening, `<ul class="vr-list">${hard}</ul>`, 'Melhorias que reduzem risco, mas cuja ausência sozinha não é uma vulnerabilidade explorável.')}
      ${section('Descartados na reverificação', s.rejected, `<ul class="vr-list">${rej}</ul>`, 'Achados do scanner que a segunda checagem refutou. Ficam listados para você conferir o verificador.')}
      ${inc ? section('Inconclusivos', s.inconclusive, `<ul class="vr-list">${inc}</ul>`, 'Verificações sem resposta utilizável (bloqueio, timeout ou alvo indisponível): não contam como falha.') : ''}
    `;
    document.title = `Validação — ${a.projectUrl}`;
  }

  fetch('/api/audit/' + encodeURIComponent(id), { credentials: 'same-origin' })
    .then((r) => { if (r.status === 401) { location.href = '/login?next=' + encodeURIComponent(location.pathname); throw new Error(''); } if (!r.ok) throw new Error('Auditoria não encontrada.'); return r.json(); })
    .then(render)
    .catch((e) => { if (e.message) root.innerHTML = `<p class="vr-empty">${esc(e.message)}</p>`; });
})();
