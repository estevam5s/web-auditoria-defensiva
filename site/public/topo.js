/* Botão de voltar ao topo dos sites. Fonte: portal-sistemas/chat/topo.js.
   O Portal entrega junto com /chat/<canal>.js e /m.js; os sites que não carregam nenhum dos dois têm uma cópia em public/topo.js.
   Fica no centro, embaixo. O anel enche conforme a página rola; no fim, o disco inteiro pega a cor do anel.
   Site novo: uma linha em CORES, com a cor do disco e a do anel. */
(() => {
  "use strict";
  const CORES = {
    "linkium.me": "#12130d #c4ee18", "seo.sysresearch.com.br": "#1f2537 #ff792e", "projetos.sysresearch.com.br": "#151518 #effb53", "projetos-estevam.vercel.app": "#151518 #effb53",
    "fog.sysresearch.com.br": "#0c2a3e #00b4f0", "painel-provisionamento-pmf.vercel.app": "#0c2a3e #00b4f0", "redes.sysresearch.com.br": "#0b0a08 #ffce2e", "helpdti.com.br": "#c8102e #ffffff",
    "galeria-estevam.vercel.app": "#151518 #effb53", "aft-lang.com.br": "#0a0a0a #7db0ff", "leonardodaniel.vercel.app": "#1c1c22 #00ff99", "medicamentos.ltdestacio.com.br": "#00584a #ffc82c",
    "seo.ltdestacio.com.br": "#241a52 #ff9a5c", "idoso.ltdestacio.com.br": "#000000 #e1ff2d", "naf.ltdestacio.com.br": "#08402f #14cf93", "matematica.ltdestacio.com.br": "#29594b #ffdb1e",
    "ltdestacio.com.br": "#0a0a0b #c9e265", "seguranca.ltdestacio.com.br": "#0f2453 #7fb0ff", "bizanalyticsai.com.br": "#141414 #ff6a5e", "seguranca.estevamsouza.com.br": "#12132c #c6f432",
    "ram.estevamsouza.com.br": "#0f1115 #2dd4bf", "dominios.estevamsouza.com.br": "#1d1d21 #aeec46", "vps-dashboard.estevamsouza.com.br": "#004540 #fbe184", "mac.estevamsouza.com.br": "#1b1b1f #8fb8ff",
    "dash.estevamsouza.com.br": "#00020f #00ff97", "zentrya.sysresearch.com.br": "#1a1c1e #f28a1e", "zapfunnel.sysresearch.com.br": "#0c0e14 #22d07f", "vibecloner-rho.vercel.app": "#0b1630 #c4ee2c",
    "create.sysresearch.com.br": "#003b49 #fbe122", "pytrack.com.br": "#17171b #a78bfa", "perfil.sysresearch.com.br": "#072025 #f07f5f", "task.estevamsouza.com.br": "#15172a #d4f53c",
    "kindel.sysresearch.com.br": "#1f1f22 #f0a878", "jurisia.sysresearch.com.br": "#151d33 #ff7a5c", "gitanalytica.sysresearch.com.br": "#0e1116 #3dd6a3", "freela.sysresearch.com.br": "#1c141b #ffcd61",
    "analytics.sysresearch.com.br": "#0c2f25 #c7dc49", "financial.sysresearch.com.br": "#0a2d4d #e8a33d", "investimentos.sysresearch.com.br": "#0f2a22 #d6a84c", "concurso.sysresearch.com.br": "#19352d #cfff45",
    "commit.sysresearch.com.br": "#111111 #ee6a43", "cliste.sysresearch.com.br": "#17120e #f2762e", "extrator.sysresearch.com.br": "#101010 #ff6a26", "manager.sysresearch.com.br": "#0b3b2e #2ee0ae",
    "trilho.sysresearch.com.br": "#0d1033 #9483ff", "quitanda.77-216-203-35.sslip.io": "#0a0a0a #e6f04a", "plantao.77-216-203-35.sslip.io": "#160703 #ff7a5c", "oficio.77-216-203-35.sslip.io": "#0a0c00 #e3ff04",
    "nimbo.sysresearch.com.br": "#151414 #ffb02e", "desk.sysresearch.com.br": "#10233d #5ee0a0", "lg-tv-control.vercel.app": "#0a0a0a #c9f22c", "lojaextensoes.sysresearch.com.br": "#101114 #7cc4ff",
    "apice.sysresearch.com.br": "#000000 #ffffff",
  };
  const w = window, d = document, cor = CORES[location.hostname.replace(/^www\./, "")] || (/^(localhost|127\.)/.test(location.hostname) && "#12130d #c4ee18") || w.TOPO_CORES;
  if (!cor || w.topoSistema || w.top !== w) return;
  w.topoSistema = true;
  const [disco, anel] = cor.split(" "), VOLTA = 2 * Math.PI * 30, calmo = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const PRIVADO = /^(\/[a-z]{2}(-[a-z]{2})?)?\/(painel|dashboard|admin|app|login|entrar|register|cadastro|onboarding|2fa|auth|coordenador|coordinator[a-z-]*|monitor|naf-management|comandante)(\/|$)/i;

  const iniciar = () => {
    // o botão antigo do site sai de cena, para não ficarem dois
    const antigo = d.createElement("style");
    antigo.textContent = 'button[aria-label="Voltar ao topo"],a.st-sobe,.topo-fx{display:none!important}@media print{#topo-sistema{display:none!important}}';
    d.head.append(antigo);
    const casa = d.createElement("div"); casa.id = "topo-sistema"; casa.style.cssText = "all:initial";
    const s = casa.attachShadow({ mode: "open" });
    s.innerHTML = `<style>
.t{all:unset;box-sizing:border-box;position:fixed;left:50%;bottom:calc(22px + env(safe-area-inset-bottom));z-index:2147481000;width:66px;height:66px;margin-left:-33px;border-radius:50%;cursor:pointer;-webkit-tap-highlight-color:transparent;touch-action:manipulation;visibility:hidden;opacity:0;transform:translateY(calc(var(--sobe,0px) + 34px)) scale(.5);transition:transform .5s cubic-bezier(.3,1.5,.5,1),opacity .25s,visibility 0s .3s}
.t.ve{visibility:visible;opacity:1;transform:translateY(var(--sobe,0px));transition:transform .6s cubic-bezier(.3,1.5,.5,1),opacity .25s}
.t:focus-visible{outline:3px solid ${anel};outline-offset:4px}
.c{position:absolute;inset:0;border-radius:50%;overflow:hidden;background:${disco};box-shadow:0 0 0 1.5px color-mix(in srgb,${anel} 26%,transparent),0 10px 28px rgba(0,0,0,.32);transition:transform .35s cubic-bezier(.3,1.5,.5,1)}
.c::after{content:"";position:absolute;inset:-2px;border-radius:50%;background:${anel};transform:scale(0);transition:transform .55s cubic-bezier(.2,.8,.2,1)}
.fim .c::after{transform:scale(1)}
.anel{position:absolute;inset:0;width:100%;height:100%;overflow:visible;transform:rotate(-90deg)}
.anel circle{fill:none;stroke-width:4.5}.anel .trilha{stroke:${anel};opacity:.2}.anel .cheio{stroke:${anel};stroke-linecap:round;stroke-dasharray:${VOLTA};stroke-dashoffset:${VOLTA}}
.anel .ponta{fill:${anel};stroke:none;filter:drop-shadow(0 0 5px ${anel})}.fim .ponta,.fim .trilha{opacity:0!important}
.seta{position:absolute;left:50%;top:50%;width:26px;height:26px;margin:-13px 0 0 -13px;overflow:hidden;color:${anel};transition:color .3s}.fim .seta{color:${disco}}
.seta svg{display:block;width:26px;height:26px;fill:none;stroke:currentColor;stroke-width:2.4;stroke-linecap:round;stroke-linejoin:round}
.onda{position:absolute;inset:0;border-radius:50%;border:2px solid ${anel};opacity:0;pointer-events:none}
@media (hover:hover){.t:hover .c{transform:scale(1.08)}.t:hover .seta svg{animation:voa .7s cubic-bezier(.6,0,.2,1)}}
.t:active .c{transform:scale(.94)}
.foi .seta svg{animation:voa .7s cubic-bezier(.6,0,.2,1)}.foi .onda,.chegou .onda{animation:onda .9s ease-out}
@keyframes voa{0%{transform:none}45%{transform:translateY(-28px)}46%{transform:translateY(28px)}100%{transform:none}}
@keyframes onda{0%{opacity:.8;transform:none}100%{opacity:0;transform:scale(1.75)}}
@media (max-width:480px){.t{width:60px;height:60px;margin-left:-30px;bottom:calc(16px + env(safe-area-inset-bottom))}}
@media (prefers-reduced-motion:reduce){.t,.t.ve,.c,.c::after,.seta{transition:none}.t *{animation:none!important}}
@media print{.t{display:none}}
</style><button class="t" type="button" aria-label="Voltar ao topo" tabindex="-1"><span class="onda"></span><span class="c"></span><svg class="anel" viewBox="0 0 66 66" aria-hidden="true"><circle class="trilha" cx="33" cy="33" r="30"/><circle class="cheio" cx="33" cy="33" r="30"/><circle class="ponta" cx="63" cy="33" r="4"/></svg><span class="seta"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 20V4.5M5 11.5l7-7 7 7"/></svg></span></button>`;
    d.body.append(casa);
    const b = s.querySelector(".t"), cheio = s.querySelector(".cheio"), ponta = s.querySelector(".ponta"), raiz = d.documentElement;
    let mostra = 0, quadro = 0, visto = false, sobe = 0;
    const marca = (n) => { b.classList.remove(n); void b.offsetWidth; b.classList.add(n); setTimeout(() => b.classList.remove(n), 950); };
    const pinta = () => {
      quadro = 0;
      const alto = innerHeight, resta = raiz.scrollHeight - alto, y = Math.max(0, w.scrollY), alvo = resta > 0 ? Math.min(1, y / resta) : 0;
      const ve = y > alto * 0.45 && resta > alto * 0.5 && !PRIVADO.test(location.pathname) && getComputedStyle(d.body).overflowY !== "hidden";
      if (ve !== visto) { visto = ve; b.classList.toggle("ve", ve); b.tabIndex = ve ? 0 : -1; if (ve) desvia(); }
      mostra = calmo || Math.abs(alvo - mostra) < 0.0008 ? alvo : mostra + (alvo - mostra) * 0.18;
      cheio.style.strokeDashoffset = VOLTA * (1 - mostra); ponta.setAttribute("transform", `rotate(${360 * mostra} 33 33)`);
      const fim = mostra > 0.985; if (fim !== b.classList.contains("fim")) { b.classList.toggle("fim", fim); if (fim && ve) marca("chegou"); }
      if (mostra !== alvo) pede();
    };
    const pede = () => { if (!quadro) quadro = requestAnimationFrame(pinta); };
    // aviso de cookies ou barra fixa no caminho: o botão sobe para cima dele
    const desvia = () => {
      if (!visto) return;
      const alto = innerHeight, meio = innerWidth / 2; let novo = 0;
      for (const x of [meio - 34, meio, meio + 34]) for (const y of [alto - 14, alto - 50, alto - 86]) for (let e of d.elementsFromPoint(x, y)) {
        if (e === casa) continue;
        while (e && e !== d.body && getComputedStyle(e).position !== "fixed") e = e.parentElement;
        if (!e || e === d.body || e === raiz) continue;
        const r = e.getBoundingClientRect(); if (r.height < alto * 0.6 && r.bottom > alto - 90) novo = Math.max(novo, alto - r.top - 8);
      }
      if (Math.abs(novo - sobe) > 1) { sobe = novo; b.style.setProperty("--sobe", `${-Math.round(sobe)}px`); }
    };
    b.addEventListener("click", () => { marca("foi"); if (w.lenis?.scrollTo) w.lenis.scrollTo(0); else w.scrollTo({ top: 0, behavior: calmo ? "auto" : "smooth" }); });
    addEventListener("scroll", pede, { passive: true }); addEventListener("resize", () => { pede(); desvia(); }); setInterval(() => { desvia(); if (visto) pede(); }, 700);
    pinta();
  };
  if (d.body && d.readyState !== "loading") iniciar(); else addEventListener("DOMContentLoaded", iniciar);
})();
