import Link from '@/components/Elo';
import { Fragment, type ReactNode } from 'react';
import { LEGAL, LEGAL_DATA, LEGAL_ISO, LEGAL_URL, type DocLegal } from '@/lib/legal';
import { VoltarOuRecarregar } from './nao-encontrada';
import { QuadroSla } from './quadro-sla';
import './documentos.css';

/** Texto com links no formato [nome](endereço). */
function Texto({ children }: { children: string }) {
  return <>{children.split(/(\[[^\]]+\]\([^)]+\))/g).map((t, i): ReactNode => {
    const l = t.match(/^\[([^\]]+)\]\(([^)]+)\)$/);
    if (l) return l[2].startsWith('/') ? <Link key={i} href={l[2]}>{l[1]}</Link> : <a key={i} href={l[2]} target="_blank" rel="noopener noreferrer">{l[1]}</a>;
    return <Fragment key={i}>{t}</Fragment>;
  })}</>;
}

/** Título simples, para os sites que não têm um próprio nas páginas internas. */
export function AberturaLegal({ titulo, texto }: { titulo: string; texto: string }) {
  return <div className="lg lg-abre"><h1>{titulo}</h1><p>{texto}</p></div>;
}
export function ListaLegal() {
  return <div className="lg"><ul className="lg-lista">{LEGAL.map((d) => <li key={d.slug}><Link href={`/legal/${d.slug}`}><strong>{d.titulo}</strong><span>{d.resumo}</span></Link></li>)}</ul></div>;
}
export function DocumentoLegal({ d }: { d: DocLegal }) {
  return (
    <div className="lg"><div className="lg-doc">
      <div className="lg-texto">
        <p className="lg-data">Atualizado em <time dateTime={LEGAL_ISO}>{LEGAL_DATA}</time></p>
        {d.slug === 'sla' && <QuadroSla endereco={LEGAL_URL} />}
        {d.secoes.map((s) => <section key={s.h}><h2>{s.h}</h2>{s.p?.map((p) => <p key={p}><Texto>{p}</Texto></p>)}{s.l && <ul>{s.l.map((x) => <li key={x}><Texto>{x}</Texto></li>)}</ul>}</section>)}
      </div>
      <nav className="lg-outros" aria-label="Outros documentos"><h2>Outros documentos</h2>{LEGAL.filter((x) => x.slug !== d.slug).map((x) => <Link key={x.slug} href={`/legal/${x.slug}`}>{x.titulo}</Link>)}</nav>
    </div></div>
  );
}

/** Miolo da página 404: diz o que houve, mostra as páginas principais e os documentos. */
export function PaginaNaoEncontrada({ paginas, contato = '/contato' }: { paginas: [string, string, string][]; contato?: string }) {
  return (
    <div className="lg lg-404">
      <div className="lg-404-topo">
        <p className="lg-cod" aria-hidden="true">404</p>
        <div><h1>Página não encontrada</h1>
          <p>O endereço pode ter mudado, ter sido digitado com erro ou a página saiu do ar.</p>
          <VoltarOuRecarregar /></div>
      </div>
      <div className="lg-404-grade">
        <section><h2>Talvez você procure</h2><ul className="lg-lista">{paginas.map(([h, n, t]) => <li key={h}><Link href={h}><strong>{n}</strong><span>{t}</span></Link></li>)}</ul></section>
        <nav className="lg-outros" aria-label="Documentos"><h2>Documentos</h2>{LEGAL.map((x) => <Link key={x.slug} href={`/legal/${x.slug}`}>{x.titulo}</Link>)}</nav>
      </div>
      <p className="lg-data">Chegou aqui por um link deste site? <a href={contato}>Avise para a gente corrigir</a>.</p>
    </div>
  );
}
