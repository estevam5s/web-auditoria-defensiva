import type { Metadata } from 'next';
import { ListaLegal } from '@/components/legal/documentos';
import { Cabeca } from "@/components/Pecas";

const TITULO = 'Documentos legais', TEXTO = 'Termos, privacidade, cookies, segurança e SLA do Supabase Guard, em linguagem direta.';
export const metadata: Metadata = { title: TITULO, description: TEXTO, alternates: { canonical: '/legal' }, openGraph: { title: TITULO, description: TEXTO, url: '/legal', type: 'website', images: ['/site/og.jpg'] } };

export default function Pagina() {
  return <><Cabeca sobre="Documentos" t={TITULO} img="/site/corredor.webp">{TEXTO}</Cabeca><ListaLegal /></>;
}
