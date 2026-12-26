import { Check, ChevronRight, Plus } from "lucide-react";
import Link from "@/components/Elo";
import { Achados } from "@/components/Achados";
import { Heroi } from "@/components/Heroi";
import { Botao, Faixa, Titulo } from "@/components/Pecas";
import { Video } from "@/components/Video";
import { ARTIGOS, PEDIR, RECURSOS } from "@/lib/site";

const LETREIRO = ["Banco", "Permissões", "Chaves", "Cabeçalhos", "Dependências", "Rotas", "Arquivos"];
export default function Inicio() {
  return (
    <>
      <Heroi />
      <Faixa t="Quer saber o que está aberto hoje no seu sistema?" href={PEDIR} botao="Pedir auditoria" />
      <section className="sec" id="sobre"><div className="wrap duas">
        <div className="fotos"><img className="f1" src="/site/onda.webp" alt="" data-r="cima" /><img className="f2" src="/site/escudo.webp" alt="" data-r="cima" data-d="2" /><div className="numero" data-r="zoom" data-d="3"><b data-conta="42">42</b><span>Verificações por auditoria</span></div></div>
        <div>
          <Titulo esquerda sobre="O que é o Guard" t="Uma segunda opinião antes que alguém mal-intencionado dê a primeira">Você publica um sistema e ele parece pronto. O Guard abre o mesmo endereço, sem senha e sem privilégio, e anota tudo o que conseguiu ver.</Titulo>
          <ul className="checks" data-r="cima" data-d="3">{["Olha de fora, como um visitante", "Prova cada achado com evidência", "Separa falha de simples reforço", "Diz o que corrigir e em que ordem", "Repete sozinho e avisa o que mudou", "Só roda com autorização registrada"].map((x) => <li key={x}><Check size={18} />{x}</li>)}</ul>
          <div data-r="cima" data-d="4"><Botao href="/como-funciona">Como funciona</Botao></div>
        </div>
      </div></section>
      <section className="letreiro" aria-hidden="true"><div>{[0, 1].map((k) => <span key={k}>{LETREIRO.map((x) => <b key={x}>{x}<Plus strokeWidth={1.5} /></b>)}</span>)}</div></section>
      <section className="sec rede-f" id="verificacoes"><div className="wrap">
        <Titulo sobre="O que ele confere" t="Seis frentes, do banco de dados ao relatório">Cada frente reúne verificações que respondem a uma pergunta simples: alguém de fora consegue ver, copiar ou derrubar isso?</Titulo>
        <div className="cartoes">{RECURSOS.map((r, i) => { const I = r.icone; return (
          <Link href={`/recursos/${r.slug}`} key={r.slug} className="cartao" data-r="cima" data-d={(i % 3) + 1}><I className="gig" strokeWidth={0.8} /><span className="ic"><I strokeWidth={1.4} /></span><div><h4>{r.titulo}</h4><p>{r.curto}</p></div></Link>); })}</div>
        <div className="nums">{[["01", "corredorv", "Para quem criou o sistema", "Descubra o que sobrou aberto antes de entregar ao cliente, com a correção escrita.", "/recursos/supabase"], ["02", "vidro", "Para quem responde por ele", "Um relatório que a direção entende, ligado à ISO 27001 e com prova guardada.", "/recursos/conformidade"]].map(([n, im, t, d, h], i) => (
          <article key={n} data-r={i ? "dir" : "esq"}><div><small>{n}</small><h4>{t}</h4><p>{d}</p><Link href={h}>Ver detalhes<ChevronRight size={16} /></Link></div><img src={`/site/${im}.webp`} alt="" loading="lazy" /></article>))}</div>
      </div></section>
      <section className="sec conta"><div className="wrap">{[[93, "Controles da ISO 27001 no checklist"], [44, "Módulos de verificação no motor"], [9, "Formatos de dependências lidos"], [12, "Ferramentas prontas por auditoria"]].map(([n, t], i) => <div key={t} data-r="cima" data-d={i}><b data-conta={n}>{n}</b><span>{t}</span></div>)}</div></section>
      <section className="sec clara porque"><div className="wrap duas">
        <div><Titulo esquerda sobre="Por que confiar no resultado" t="Relatório curto, com o que importa primeiro">Ferramenta que aponta cem problemas não ajuda ninguém. O Guard descarta o alarme falso e deixa escrito o que não conseguiu conferir.</Titulo>
          <div className="quatro">{[["Duas checagens", "O achado precisa se repetir por outro caminho para virar vulnerabilidade."], ["Limite declarado", "O que depende do código ou de uma conta de teste aparece como não medido."], ["Evidência lacrada", "A impressão SHA-256 mostra se o resultado foi alterado depois."], ["Leitura, não ataque", "No perfil seguro não há carga, senha nem varredura de portas."]].map(([t, d], i) => <div key={t} data-r="cima" data-d={i}><h4>{t}</h4><p>{d}</p></div>)}</div></div>
        <img className="note" src="/site/notebook.webp" alt="Painel do Supabase Guard aberto num notebook, com nota, achados e evolução" data-r="dir" />
      </div></section>
      <section className="sec telas" data-escuro><div className="wrap">
        <Titulo sobre="Por dentro" t="Telas do sistema, com dados de exemplo">Do primeiro teste ao acompanhamento da correção, tudo fica no mesmo painel.</Titulo>
        <div className="tresf">{[["auditoria", "Auditoria ao vivo", "Console com cada verificação"], ["achados", "Acompanhamento", "Situação e responsável por achado"], ["validacao", "Relatório de validação", "Confirmado, a validar e reforço"]].map(([i, t, d], k) => <Link href="/relatorio" key={i} data-r="cima" data-d={k}><img src={`/site/tela-${i}.webp`} alt={`Tela: ${t}`} loading="lazy" /><span className="mais"><Plus /></span><div><h4>{t}</h4><p>{d}</p></div></Link>)}</div>
      </div></section>
      <section className="sec ach"><div className="wrap"><Titulo sobre="O que costuma aparecer" t="Os descuidos mais comuns e como fechar cada um" /></div><Achados /></section>
      <Video />
      <section className="sec"><div className="wrap">
        <Titulo sobre="Artigos" t="Para resolver hoje, sem esperar a auditoria" />
        <div className="tresf blog">{ARTIGOS.slice(0, 3).map((a, k) => <Link href={`/artigos/${a.slug}`} key={a.slug} data-r="cima" data-d={k}><div className="im"><img src={a.img} alt="" loading="lazy" /><em>{a.tag}</em></div><h4>{a.titulo}</h4><p>{a.resumo}</p><small>{a.min} min de leitura</small></Link>)}</div>
      </div></section>
      <Faixa cor t="Comece pelo domínio que mais preocupa você" href={PEDIR} botao="Falar com a gente" />
    </>
  );
}
