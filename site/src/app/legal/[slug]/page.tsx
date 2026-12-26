import type { Metadata } from 'next';
import { notFound } from 'next/navigation';
import { DocumentoLegal } from '@/components/legal/documentos';
import { LEGAL, docLegal } from '@/lib/legal';
import { Cabeca } from "@/components/Pecas";

type P = { params: Promise<{ slug: string }> };
export const dynamicParams = false;
export const generateStaticParams = () => LEGAL.map((d) => ({ slug: d.slug }));
export async function generateMetadata({ params }: P): Promise<Metadata> {
  const d = docLegal((await params).slug);
  return d ? { title: d.titulo, description: d.resumo, alternates: { canonical: `/legal/${d.slug}` }, openGraph: { title: d.titulo, description: d.resumo, url: `/legal/${d.slug}`, type: 'article', images: ['/site/og.jpg'] } } : { title: 'Página não encontrada', robots: { index: false } };
}

export default async function Pagina({ params }: P) {
  const d = docLegal((await params).slug);
  if (!d) notFound();
  return <><Cabeca sobre="Documentos" t={d.titulo} img="/site/corredor.webp">{d.resumo}</Cabeca><DocumentoLegal d={d} /></>;
}
