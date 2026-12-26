"use client";
import Lenis from "lenis";
import { usePathname } from "next/navigation";
import { useEffect, useRef } from "react";

/** Rolagem suave, revelação ao rolar, contadores e a barra "Voltar ao topo". */
export function Efeitos() {
  const rota = usePathname();
  const barra = useRef<HTMLSpanElement>(null), caixa = useRef<HTMLDivElement>(null), lenis = useRef<Lenis | null>(null);
  useEffect(() => {
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const l = new Lenis({ duration: 1.05 }); lenis.current = l;
    let id = 0; const passo = (t: number) => { l.raf(t); id = requestAnimationFrame(passo); }; id = requestAnimationFrame(passo);
    return () => { cancelAnimationFrame(id); l.destroy(); lenis.current = null; };
  }, []);
  useEffect(() => {
    lenis.current?.scrollTo(0, { immediate: true });
    const calmo = matchMedia("(prefers-reduced-motion: reduce)").matches;
    const conta = (e: HTMLElement) => {
      const fim = Number(e.dataset.conta), i = performance.now();
      const anda = (t: number) => { const k = Math.min(1, (t - i) / 1500); e.textContent = String(Math.round(fim * (1 - Math.pow(1 - k, 3)))); if (k < 1) requestAnimationFrame(anda); };
      requestAnimationFrame(anda);
    };
    const o = new IntersectionObserver((es) => es.forEach((x) => { if (!x.isIntersecting) return; o.unobserve(x.target); const e = x.target as HTMLElement; e.classList.add("vi"); if (e.dataset.conta && !calmo) conta(e); }), { rootMargin: "0px 0px -7% 0px" });
    document.querySelectorAll("[data-r],[data-conta]").forEach((e) => o.observe(e));
    const rolar = () => {
      const y = scrollY, h = document.documentElement.scrollHeight - innerHeight;
      if (barra.current) barra.current.style.height = `${h > 0 ? Math.min(100, (y / h) * 100) : 0}%`;
      if (!caixa.current) return;
      caixa.current.classList.toggle("ve", y > 500);
      const c = document.elementsFromPoint(38, innerHeight / 2).find((e) => e.closest("[data-escuro],.cabeca,.faixa,.heroi,footer"));
      caixa.current.classList.toggle("claro", !!c);
    };
    rolar(); addEventListener("scroll", rolar, { passive: true });
    return () => { o.disconnect(); removeEventListener("scroll", rolar); };
  }, [rota]);
  return (
    <div className="topo-fx" ref={caixa}>
      <button type="button" onClick={() => (lenis.current ? lenis.current.scrollTo(0) : scrollTo(0, 0))}>Voltar ao topo</button>
      <i><span ref={barra} /></i>
    </div>
  );
}
