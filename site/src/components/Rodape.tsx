import { Github, Mail, MapPin, ShieldCheck } from "lucide-react";
import Link from "@/components/Elo";
import { LEGAL_LINKS } from "@/lib/legal-links";
import { EMAIL, RECURSOS } from "@/lib/site";
import { Logo } from "./Logo";

export function Rodape() {
  return (
    <footer className="rodape">
      <div className="wrap colunas">
        <div>
          <Logo />
          <p>Auditoria de segurança para sites e projetos Supabase. Mostra o que está aberto, prova com evidência e diz como fechar.</p>
          <div className="redes"><a href="https://github.com/estevam5s" aria-label="GitHub"><Github size={18} /></a><a href="https://www.estevamsouza.com.br" aria-label="Site do autor"><b>es</b></a><a href={`mailto:${EMAIL}`} aria-label="E-mail"><Mail size={18} /></a></div>
        </div>
        <div><h5>Guard</h5><ul><li><Link href="/">Início</Link></li><li><Link href="/como-funciona">Como funciona</Link></li><li><Link href="/relatorio">Exemplo de relatório</Link></li><li><Link href="/protecao">Proteção</Link></li><li><Link href="/artigos">Artigos</Link></li><li><Link href="/perguntas">Perguntas</Link></li></ul></div>
        <div><h5>Verificações</h5><ul>{RECURSOS.map((r) => <li key={r.slug}><Link href={`/recursos/${r.slug}`}>{r.titulo}</Link></li>)}</ul></div>
        <div className="ct"><h5>Contato</h5>
          <p><b><MapPin size={16} />Onde estamos</b>Florianópolis, Santa Catarina</p>
          <p><b><Mail size={16} />E-mail</b><a href={`mailto:${EMAIL}`}>{EMAIL}</a></p>
          <p><b><ShieldCheck size={16} />Achou uma falha aqui?</b><Link href="/protecao#avisar">Veja como avisar</Link></p>
        </div>
      </div>
      <nav className="wrap docs" aria-label="Documentos">{LEGAL_LINKS.map(([h, n]) => <Link key={h} href={h}>{n}</Link>)}</nav>
      <div className="base"><div className="wrap"><span>© 2026 Supabase Guard. Projeto independente, sem vínculo com a Supabase Inc.</span><span><Link href="/uso-responsavel">Uso responsável</Link></span></div></div>
    </footer>
  );
}
