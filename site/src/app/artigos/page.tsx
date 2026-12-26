import type { Metadata } from "next";
import Link from "@/components/Elo";
import { Cabeca } from "@/components/Pecas";
import { ARTIGOS } from "@/lib/site";
export const metadata: Metadata = { title: "Artigos", description: "Guias curtos de segurança para quem cria e mantém sites e projetos Supabase." };
export default function P() {
  return (<><Cabeca sobre="Artigos" t="Guias curtos para fechar brechas" img="/site/corredor.webp">Escritos para quem vai abrir o editor e corrigir agora.</Cabeca>
    <section className="sec"><div className="wrap"><div className="duplas blog">{ARTIGOS.map((a, k) => <Link href={`/artigos/${a.slug}`} key={a.slug} data-r="cima" data-d={k % 2}><div className="im"><img src={a.img} alt="" /><em>{a.tag}</em></div><h3>{a.titulo}</h3><p>{a.resumo}</p><small>{a.min} min de leitura</small></Link>)}</div></div></section>
    <section className="faixa cor"><div className="wrap faixa-l"><h3>Prefere aprender fazendo? A academia tem desafios e simulador</h3><a className="btn linha" href="/learn"><span data-t="Abrir a academia">Abrir a academia</span></a></div></section></>);
}
