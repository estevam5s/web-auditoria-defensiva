import type { Metadata } from "next";
import Link from "@/components/Elo";
import { Cabeca, Faixa, Titulo } from "@/components/Pecas";
import { PEDIR, RECURSOS } from "@/lib/site";
export const metadata: Metadata = { title: "Verificações", description: "Tudo o que o Supabase Guard confere: banco, credenciais, site e API, código, resistência e normas." };
export default function P() {
  const total = RECURSOS.flatMap((r) => r.confere.map((c) => [r.titulo, ...c, r.slug]));
  return (<>
    <Cabeca sobre="Verificações" t="O que o Guard confere no seu sistema" img="/site/corredor.webp">Seis frentes de trabalho. Abra uma para ver as verificações e o que sai no relatório.</Cabeca>
    <section className="sec"><div className="wrap"><div className="cartoes">{RECURSOS.map((r, i) => { const I = r.icone; return <Link href={`/recursos/${r.slug}`} key={r.slug} className="cartao" data-r="cima" data-d={(i % 3) + 1}><I className="gig" strokeWidth={0.8} /><span className="ic"><I strokeWidth={1.4} /></span><div><h4>{r.titulo}</h4><p>{r.curto}</p></div></Link>; })}</div></div></section>
    <section className="sec clara"><div className="wrap"><Titulo sobre="Lista completa" t="Todas as frentes em uma tabela" /><div className="tabela"><table><thead><tr><th>Verificação</th><th>O que procura</th><th>Frente</th></tr></thead><tbody>{total.map(([f, t, d, s]) => <tr key={f + t}><td><b>{t}</b></td><td>{d}</td><td><Link href={`/recursos/${s}`}>{f}</Link></td></tr>)}</tbody></table></div></div></section>
    <Faixa cor t="Não sabe por onde começar? A gente olha junto" href={PEDIR} botao="Pedir auditoria" />
  </>);
}
