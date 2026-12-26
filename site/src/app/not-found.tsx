import type { Metadata } from 'next';
import { PaginaNaoEncontrada } from '@/components/legal/documentos';

export const metadata: Metadata = { title: 'Página não encontrada', robots: { index: false, follow: true } };
const PAGINAS: [string, string, string][] = [
  ['/', 'Início', 'O que o Guard confere'],
  ['/recursos', 'Verificações', 'Banco, credenciais, site e código'],
  ['/relatorio', 'Exemplo de relatório', 'O que você recebe'],
  ['/perguntas', 'Perguntas', 'Dúvidas comuns'],
  ['/login', 'Entrar', 'Acesso ao painel'],
];

export default function NaoEncontrada() {
  return <><div className="claro404" /><PaginaNaoEncontrada paginas={PAGINAS} /></>;
}
