import type { Metadata } from "next";
import Link from "@/components/Elo";
import { notFound } from "next/navigation";
import { Botao, Cabeca } from "@/components/Pecas";
import { ARTIGOS, PEDIR } from "@/lib/site";
type P = { params: Promise<{ slug: string }> };
export const dynamicParams = false;
export const generateStaticParams = () => ARTIGOS.map((a) => ({ slug: a.slug }));
export async function generateMetadata({ params }: P): Promise<Metadata> { const { slug } = await params; const a = ARTIGOS.find((x) => x.slug === slug); return { title: a?.titulo, description: a?.resumo }; }
export default async function Pagina({ params }: P) {
  const { slug } = await params; const a = ARTIGOS.find((x) => x.slug === slug); if (!a) notFound();
  return (<><Cabeca sobre={a.tag} t={a.titulo} img="/site/corredor.webp">{`${a.min} min de leitura`}</Cabeca>
    <section className="sec"><div className="wrap lateral">
      <aside><div className="outros"><h4>Leia também</h4>{ARTIGOS.filter((x) => x.slug !== slug).map((x) => <Link key={x.slug} href={`/artigos/${x.slug}`}><img src={x.img} alt="" /><span>{x.titulo}</span></Link>)}</div><div className="ajuda"><h4>Quer conferir no seu sistema?</h4><p>O Guard testa tudo isto de uma vez e entrega a lista pronta.</p><Botao href={PEDIR}>Pedir auditoria</Botao></div></aside>
      <article className="texto"><img className="capa" src={a.img} alt="" /><p className="resumo">{a.resumo}</p>{a.corpo.map((b, i) => "h" in b ? <h3 key={i}>{b.h}</h3> : "p" in b ? <p key={i}>{b.p}</p> : "l" in b ? <ul key={i}>{b.l.map((x) => <li key={x}>{x}</li>)}</ul> : <pre key={i} tabIndex={0}><code>{b.c}</code></pre>)}</article>
    </div></section></>);
}
