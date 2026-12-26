import Link from "@/components/Elo";
import type { ReactNode } from "react";
import { Simbolo } from "./Logo";

/** Botão com o texto que desce e volta, como no modelo. */
export function Botao({ href, children, tipo = "" }: { href: string; children: string; tipo?: "" | "linha" | "escuro" }) {
  const dentro = <span data-t={children}>{children}</span>;
  const c = `btn ${tipo}`;
  return /^(mailto|\/login|\/learn|\/painel)/.test(href) ? <a className={c} href={href}>{dentro}</a> : <Link className={c} href={href}>{dentro}</Link>;
}
export function Titulo({ sobre, t, children, esquerda }: { sobre: string; t: string; children?: ReactNode; esquerda?: boolean }) {
  return (
    <div className={esquerda ? "tit esq" : "tit"}>
      <p className="sobre" data-r="cima">{sobre}</p>
      <h2 data-r="cima" data-d="1">{t}</h2>
      {children && <p className="lead" data-r="cima" data-d="2">{children}</p>}
    </div>
  );
}
export function Faixa({ t, href, botao, cor }: { t: string; href: string; botao: string; cor?: boolean }) {
  return (
    <section className={cor ? "faixa cor" : "faixa"}>
      <Simbolo className="faixa-s" cor="#fff" />
      <div className="wrap faixa-l"><h3 data-r="esq">{t}</h3><div data-r="dir"><Botao href={href} tipo="linha">{botao}</Botao></div></div>
    </section>
  );
}
export function Cabeca({ sobre, t, children, img }: { sobre: string; t: string; children?: ReactNode; img: string }) {
  return (
    <section className="cabeca" style={{ backgroundImage: `linear-gradient(0deg,rgba(18,19,44,.86),rgba(18,19,44,.72)),url(${img})` }}>
      <div className="wrap"><p className="sobre" data-r="cima">{sobre}</p><h1 data-r="cima" data-d="1">{t}</h1>{children && <p className="lead" data-r="cima" data-d="2">{children}</p>}</div>
      <i className="borda-b" />
    </section>
  );
}
