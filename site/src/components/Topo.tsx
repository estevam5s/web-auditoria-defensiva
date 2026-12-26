"use client";
import { ChevronDown, Mail, MapPin, Menu, ShieldCheck, X } from "lucide-react";
import Link from "@/components/Elo";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { EMAIL, PEDIR, RECURSOS } from "@/lib/site";
import { Logo } from "./Logo";
import { Botao } from "./Pecas";

const MENU: { t: string; href: string; sub?: [string, string][] }[] = [
  { t: "Início", href: "/" },
  { t: "Verificações", href: "/recursos", sub: RECURSOS.map((r) => [r.titulo, `/recursos/${r.slug}`]) },
  { t: "Como funciona", href: "/como-funciona", sub: [["Passo a passo", "/como-funciona"], ["Exemplo de relatório", "/relatorio"], ["Como o Guard se protege", "/protecao"], ["Perguntas", "/perguntas"]] },
  { t: "Aprender", href: "/artigos", sub: [["Artigos", "/artigos"], ["Academia de segurança", "/learn"], ["Uso responsável", "/uso-responsavel"]] },
  { t: "Contato", href: "/contato" },
];
export function Topo() {
  const rota = usePathname();
  const [st, setSt] = useState(""), [aberto, setAberto] = useState(false);
  useEffect(() => {
    let antes = scrollY;
    const f = () => { const y = scrollY; setSt(y < 90 ? "" : y > antes + 3 ? "fixo some" : y < antes - 3 ? "fixo" : (v) => v); antes = y; };
    f(); addEventListener("scroll", f, { passive: true }); return () => removeEventListener("scroll", f);
  }, []);
  useEffect(() => setAberto(false), [rota]);
  useEffect(() => { document.documentElement.classList.toggle("travado", aberto); return () => document.documentElement.classList.remove("travado"); }, [aberto]);
  return (
    <header className={`topo ${st} ${aberto ? "aberto" : ""}`}>
      <div className="barra"><div className="wrap">
        <span><MapPin size={15} />Florianópolis, SC</span>
        <a href={`mailto:${EMAIL}`}><Mail size={15} />{EMAIL}</a>
        <span className="fim"><ShieldCheck size={15} />Só para sistemas seus ou com autorização por escrito</span>
      </div></div>
      <div className="wrap linha">
        <Link href="/" aria-label="Supabase Guard, início"><Logo /></Link>
        <nav id="menu" aria-label="Principal"><ul>
          {MENU.map((m) => (
            <li key={m.t} className={m.sub ? "tem" : ""}>
              <Link href={m.href} aria-current={(m.href === "/" ? rota === "/" : rota.startsWith(m.href)) ? "page" : undefined}>{m.t}{m.sub && <ChevronDown size={14} />}</Link>
              {m.sub && <ul>{m.sub.map(([t, h]) => <li key={h}>{h === "/learn" ? <a href={h}>{t}</a> : <Link href={h}>{t}</Link>}</li>)}</ul>}
            </li>
          ))}
        </ul></nav>
        <div className="acoes"><Botao href="/login" tipo="linha">Entrar</Botao><Botao href={PEDIR}>Pedir auditoria</Botao></div>
        <button className="abre" type="button" aria-label={aberto ? "Fechar menu" : "Abrir menu"} aria-expanded={aberto} aria-controls="menu" onClick={() => setAberto(!aberto)}>{aberto ? <X /> : <Menu />}</button>
      </div>
    </header>
  );
}
