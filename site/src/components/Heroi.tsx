"use client";
import { ChevronLeft, ChevronRight, Cloud, FileCheck2, KeyRound, Lock, Radar, ScrollText } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { PEDIR } from "@/lib/site";
import { Botao } from "./Pecas";

const LAMINAS = [
  { img: "/site/cadeado.webp", sobre: "Auditoria de segurança", t: "Descubra o que o seu site mostra a quem não devia ver", d: "O Guard olha de fora, como um invasor olharia, e prova cada achado", b: ["Pedir auditoria", PEDIR],
    c: [[Lock, "Banco e permissões", "Encontra tabelas, funções e arquivos do Supabase que respondem sem login."], [KeyRound, "Chaves e segredos", "Procura credenciais no JavaScript, no .env e no histórico do Git."], [Cloud, "Site e API", "Confere HTTPS, cabeçalhos, CORS e rotas esquecidas em produção."]] },
  { img: "/site/corredor.webp", sobre: "Sem alarme falso", t: "Cada falha é testada duas vezes antes de chegar a você", d: "O que não se repete por outro caminho não entra como vulnerabilidade", b: ["Ver um relatório", "/relatorio"],
    c: [[Radar, "Resultado ao vivo", "Cada verificação aparece no console assim que termina, sem esperar o fim."], [ScrollText, "Prova de cada achado", "Pedido, resposta e uma impressão digital SHA-256 do resultado."], [FileCheck2, "Ligado às normas", "Os 93 controles da ISO 27001 com o que foi medido e o que é manual."]] },
] as const;

export function Heroi() {
  const [n, setN] = useState(0); const pausa = useRef(false), x0 = useRef(0);
  const vai = useCallback((k: number) => setN((v) => (v + k + LAMINAS.length) % LAMINAS.length), []);
  useEffect(() => {
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const id = setInterval(() => { if (!pausa.current && !document.hidden) vai(1); }, 7500); return () => clearInterval(id);
  }, [vai, n]);
  return (
    <section className="heroi" aria-roledescription="carrossel" aria-label="Destaques" onMouseEnter={() => (pausa.current = true)} onMouseLeave={() => (pausa.current = false)} onFocus={() => (pausa.current = true)} onBlur={() => (pausa.current = false)}
      onTouchStart={(e) => (x0.current = e.touches[0].clientX)} onTouchEnd={(e) => { const d = e.changedTouches[0].clientX - x0.current; if (Math.abs(d) > 50) vai(d < 0 ? 1 : -1); }}>
      {LAMINAS.map((l, i) => {
        const T = i === 0 ? "h1" : "h2";
        return (
          <div key={l.img} className={`lamina ${i === n ? "ativa" : ""}`} aria-hidden={i !== n} inert={i !== n}>
            <div className="fundo" style={{ backgroundImage: `url(${l.img})` }} />
            <div className="wrap">
              <div className="meio"><p className="sobre">{l.sobre}</p><T>{l.t}</T><p className="chama">{l.d}</p><Botao href={l.b[1]}>{l.b[0]}</Botao></div>
              <div className="tres">{l.c.map(([I, t, d]) => <div key={t}><I strokeWidth={1.3} /><div><h4>{t}</h4><p>{d}</p></div></div>)}</div>
            </div>
          </div>
        );
      })}
      <button className="seta e" type="button" aria-label="Anterior" onClick={() => vai(-1)}><ChevronLeft strokeWidth={1.4} /></button>
      <button className="seta d" type="button" aria-label="Próximo" onClick={() => vai(1)}><ChevronRight strokeWidth={1.4} /></button>
    </section>
  );
}
