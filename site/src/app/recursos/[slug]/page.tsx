import type { Metadata } from "next";
import { Check } from "lucide-react";
import Link from "@/components/Elo";
import { notFound } from "next/navigation";
import { Botao, Cabeca, Titulo } from "@/components/Pecas";
import { PEDIR, RECURSOS } from "@/lib/site";
type P = { params: Promise<{ slug: string }> };
export const dynamicParams = false;
export const generateStaticParams = () => RECURSOS.map((r) => ({ slug: r.slug }));
export async function generateMetadata({ params }: P): Promise<Metadata> { const { slug } = await params; const r = RECURSOS.find((x) => x.slug === slug); return { title: r?.titulo, description: r?.abre }; }
export default async function Pagina({ params }: P) {
  const { slug } = await params; const r = RECURSOS.find((x) => x.slug === slug); if (!r) notFound();
  return (<>
    <Cabeca sobre="Verificações" t={r.titulo} img="/site/corredor.webp">{r.curto}</Cabeca>
    <section className="sec"><div className="wrap lateral">
      <aside><nav aria-label="Frentes">{RECURSOS.map((x) => { const I = x.icone; return <Link key={x.slug} href={`/recursos/${x.slug}`} aria-current={x.slug === slug ? "page" : undefined}><I size={20} strokeWidth={1.5} />{x.titulo}</Link>; })}</nav><div className="ajuda"><h4>Quer ver isso no seu sistema?</h4><p>Conte qual é o endereço e quem responde por ele.</p><Botao href={PEDIR}>Pedir auditoria</Botao></div></aside>
      <article>
        <img className="capa" src={r.img} alt="" data-r="cima" />
        <h2 className="intro">{r.abre}</h2>{r.paragrafos.map((p) => <p key={p}>{p}</p>)}
        <h3>O que é conferido</h3><dl className="itens">{r.confere.map(([t, d]) => <div key={t}><dt>{t}</dt><dd>{d}</dd></div>)}</dl>
        <h3>O que você recebe</h3><ul className="checks um">{r.saida.map((x) => <li key={x}><Check size={18} />{x}</li>)}</ul>
      </article>
    </div></section>
  </>);
}
