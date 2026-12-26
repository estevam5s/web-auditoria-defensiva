"use client";
import { useEffect, useRef, useState } from "react";
import { ACHADOS } from "@/lib/site";
import { Simbolo } from "./Logo";

export function Achados() {
  const trilho = useRef<HTMLDivElement>(null), pausa = useRef(false); const [n, setN] = useState(0);
  const ir = (i: number) => { const t = trilho.current; if (!t) return; const c = t.children[i] as HTMLElement; t.scrollTo({ left: c.offsetLeft - (t.clientWidth - c.clientWidth) / 2, behavior: "smooth" }); };
  useEffect(() => {
    const t = trilho.current; if (!t) return;
    const f = () => { const m = t.scrollLeft + t.clientWidth / 2; let k = 0, d = 1e9; [...t.children].forEach((c, i) => { const e = c as HTMLElement, z = Math.abs(e.offsetLeft + e.clientWidth / 2 - m); if (z < d) { d = z; k = i; } }); setN(k); };
    const c = t.children[2] as HTMLElement; t.scrollLeft = innerWidth > 800 ? c.offsetLeft - (t.clientWidth - c.clientWidth) / 2 : 0; f();
    t.addEventListener("scroll", f, { passive: true }); return () => t.removeEventListener("scroll", f);
  }, []);
  useEffect(() => { if (matchMedia("(prefers-reduced-motion: reduce)").matches) return; const id = setInterval(() => { if (!pausa.current && !document.hidden) ir((n + 1) % ACHADOS.length); }, 5000); return () => clearInterval(id); }, [n]);
  return (
    <div className="achados" onMouseEnter={() => (pausa.current = true)} onMouseLeave={() => (pausa.current = false)} onTouchStart={() => (pausa.current = true)}>
      <div className="trilho" ref={trilho} tabIndex={0} aria-label="Achados mais comuns">
        {ACHADOS.map((a) => <article key={a.t}><header><div><b>{a.t}</b><small>{a.g}</small></div><Simbolo /></header><p>{a.d}</p><p className="cor"><b>Correção</b>{a.c}</p></article>)}
      </div>
      <div className="pontos">{ACHADOS.map((a, i) => <button key={a.t} type="button" aria-label={`Ver: ${a.t}`} aria-current={i === n} onClick={() => ir(i)} />)}</div>
    </div>
  );
}
