(function () {
  const form = document.getElementById('loginForm');
  const err = document.getElementById('loginError');
  const btn = document.getElementById('submitBtn');
  const label = document.getElementById('submitLabel');
  const pw = document.getElementById('password');

  // Já logado? vai direto ao painel.
  fetch('/api/auth/me', { credentials: 'same-origin' }).then(r => { if (r.ok) location.replace(nextUrl()); }).catch(() => {});

  function nextUrl() {
    const n = new URLSearchParams(location.search).get('next') || '/painel';
    // Só caminhos internos (evita open redirect).
    return /^\/(?!\/)/.test(n) ? n : '/painel';
  }

  const entrar = () => location.replace(nextUrl());
  const seg = window.Camadas.ligar();
  seg.semSenha(document.getElementById('semSenha'), entrar);

  document.getElementById('togglePw').addEventListener('click', (e) => {
    const show = pw.type === 'password';
    pw.type = show ? 'text' : 'password';
    e.currentTarget.setAttribute('aria-label', show ? 'Ocultar senha' : 'Mostrar senha');
  });

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    err.textContent = '';
    const email = document.getElementById('email').value.trim();
    if (!email || !pw.value) { err.textContent = 'Preencha e-mail e senha.'; return; }
    btn.disabled = true; label.textContent = 'Verificando';
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password: pw.value }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || 'Não foi possível entrar.');
      if (data.etapa) {
        pw.value = '';
        const caixa = document.createElement('div');
        caixa.className = 'lg-form';
        form.replaceWith(caixa);
        seg.segundaEtapa(caixa, data.formas, { feito: entrar, voltar: () => location.reload() });
        return;
      }
      label.textContent = 'Acesso liberado';
      location.replace(nextUrl());
    } catch (ex) {
      err.textContent = ex.message;
      pw.value = ''; pw.focus();
      btn.disabled = false; label.textContent = 'Entrar no painel';
    }
  });
})();
