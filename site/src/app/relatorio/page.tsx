import type { Metadata } from "next";
import { Cabeca, Faixa, Titulo } from "@/components/Pecas";
import { PEDIR } from "@/lib/site";
export const metadata: Metadata = { title: "Exemplo de relatório", description: "Veja um relatório do Supabase Guard com dados de exemplo: postura, achados, evidência e correção." };
const L: [string, string, string, string][] = [["Confirmada", "Tabela pedidos responde sem login", "GET /rest/v1/pedidos devolveu 200 com registros para a chave pública", "Ligar o RLS e filtrar por user_id"], ["A validar", "Cadastro aberto na API de login", "A configuração do Auth informa que aceita contas novas", "O dono confirma se o sistema é interno; se for, desligar"], ["Reforço", "Sem HSTS", "O cabeçalho não veio na resposta da página inicial", "Publicar com prazo curto e aumentar"], ["Descartado", "Chave no JavaScript", "É a chave anônima, pública por projeto", "Nenhuma ação"]];
export default function P() {
  return (<>
    <Cabeca sobre="Exemplo de relatório" t="O que chega na sua mão no fim da auditoria" img="/site/sala.webp">As telas usam um domínio fictício, lojaexemplo.com.br. Nenhum dado de cliente aparece aqui.</Cabeca>
    <section className="sec"><div className="wrap"><Titulo sobre="Postura" t="Uma frase primeiro, os detalhes depois">Quem tem dois minutos lê a primeira caixa. Quem vai corrigir encontra o pedido, a resposta e o caminho.</Titulo><img className="telao" src="/site/tela-validacao.webp" alt="Relatório de validação com postura, contagem por veredito e método" data-r="cima" /></div></section>
    <section className="sec clara"><div className="wrap"><Titulo sobre="Achados" t="Como cada item aparece" /><div className="tabela"><table><thead><tr><th>Veredito</th><th>Achado</th><th>Evidência</th><th>O que fazer</th></tr></thead><tbody>{L.map((l) => <tr key={l[1]}><td><b>{l[0]}</b></td><td>{l[1]}</td><td>{l[2]}</td><td>{l[3]}</td></tr>)}</tbody></table></div><p className="nota">Exemplo ilustrativo, montado para mostrar o formato.</p></div></section>
    <section className="sec"><div className="wrap duplas">{[["iso", "Checklist da ISO", "Os 93 controles, com o que o teste comprovou e o que precisa de conferência manual."], ["visao", "Evolução da nota", "Cada auditoria entra na linha do tempo do alvo, para ver se a correção funcionou."]].map(([i, t, d], k) => <div key={i} data-r="cima" data-d={k}><img src={`/site/tela-${i}.webp`} alt={`Tela: ${t}`} loading="lazy" /><h3>{t}</h3><p>{d}</p></div>)}</div></section>
    <Faixa cor t="Quer um destes com o nome do seu sistema?" href={PEDIR} botao="Pedir auditoria" />
  </>);
}
