import type { Metadata } from "next";
import { Plus } from "lucide-react";
import { Botao, Cabeca } from "@/components/Pecas";
import { PERGUNTAS, PEDIR } from "@/lib/site";
export const metadata: Metadata = { title: "Perguntas", description: "Dúvidas comuns sobre autorização, risco, dados e contas no Supabase Guard." };
export default function P() {
  const ld = { "@context": "https://schema.org", "@type": "FAQPage", mainEntity: PERGUNTAS.map(([q, a]) => ({ "@type": "Question", name: q, acceptedAnswer: { "@type": "Answer", text: a } })) };
  return (<><Cabeca sobre="Perguntas" t="O que costumam perguntar antes de começar" img="/site/cadeado.webp" /><section className="sec"><div className="wrap estreita">{PERGUNTAS.map(([q, a], i) => <details key={q} name="faq" open={i === 0}><summary>{q}<Plus size={20} /></summary><p>{a}</p></details>)}<div className="centro"><p>Ficou outra dúvida?</p><Botao href={PEDIR}>Escrever para a gente</Botao></div></div></section><script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(ld) }} /></>);
}
