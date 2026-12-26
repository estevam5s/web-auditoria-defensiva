import type { Metadata } from "next";
import { Botao, Cabeca, Faixa, Titulo } from "@/components/Pecas";
import { PASSOS, PEDIR, VEREDITOS } from "@/lib/site";
export const metadata: Metadata = { title: "Como funciona", description: "Da autorização ao reteste: os cinco passos de uma auditoria no Supabase Guard." };
const T = ["tela-alvos", "tela-ferramentas", "tela-auditoria", "tela-validacao", "tela-historico"];
const PERFIS: [string, string, string, string][] = [["Leitura de páginas, cabeçalhos e tabelas", "Sim", "Sim", "Sim"], ["Comparar visitante com usuário logado", "Sim", "Sim", "Sim"], ["Lista maior de rotas e tabelas", "Não", "Sim", "Sim"], ["Teste de limite do login", "Não", "Com janela", "Sim"], ["Teste de carga", "Não", "Com janela", "Sim"], ["Roda no agendamento", "Sim", "Não", "Não"]];
export default function P() {
  return (<>
    <Cabeca sobre="Como funciona" t="Da autorização ao reteste, em cinco passos" img="/site/cadeado.webp">Nada roda sem dono identificado, e nada vira falha sem ser testado duas vezes.</Cabeca>
    <section className="sec"><div className="wrap passos">{PASSOS.map((p, i) => <div key={p.t}><div data-r={i % 2 ? "dir" : "esq"}><small>Passo {i + 1}</small><h3>{p.t}</h3><p>{p.d}</p></div><img src={`/site/${T[i]}.webp`} alt={`Tela do painel: ${p.t}`} loading="lazy" data-r={i % 2 ? "esq" : "dir"} /></div>)}</div></section>
    <section className="sec clara"><div className="wrap"><Titulo sobre="Vereditos" t="Quatro respostas possíveis para cada verificação">O relatório não mistura porta aberta com detalhe de acabamento.</Titulo><div className="quatro larga">{VEREDITOS.map((v, i) => <div key={v.t} data-r="cima" data-d={i} style={{ borderTop: `4px solid ${v.c}` }}><h4>{v.t}</h4><p>{v.d}</p></div>)}</div></div></section>
    <section className="sec"><div className="wrap"><Titulo sobre="Perfis" t="Você escolhe até onde o teste vai" /><div className="tabela esc"><table><thead><tr><th>O que faz</th><th>Seguro para produção</th><th>Completo</th><th>Laboratório</th></tr></thead><tbody>{PERFIS.map((l) => <tr key={l[0]}>{l.map((c, i) => <td key={i}>{i ? c : <b>{c}</b>}</td>)}</tr>)}</tbody></table></div><div className="centro"><Botao href="/relatorio">Ver um relatório</Botao></div></div></section>
    <Faixa cor t="Pronto para olhar o seu sistema de fora?" href={PEDIR} botao="Pedir auditoria" />
  </>);
}
