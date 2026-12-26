'use client';
import { useEffect, useState } from 'react';

type Sla = { meta: number; disponibilidade: number | null; periodo_dias: number; desde: string; verificacoes: number; quedas: number; resposta_media_ms: number | null; medido_em: string };
const PORTAL = 'https://sistemas.estevamsouza.com.br/mcp/sla';

/** Lê os números no Portal de Sistemas por MCP. Se ele não responder, a página abre sem o quadro cheio. */
async function lerSla(endereco: string): Promise<Sla | null> {
  try {
    const r = await fetch(PORTAL, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'sla_do_sistema', arguments: { endereco } } }), signal: AbortSignal.timeout(5000) });
    const d = (await r.json())?.result?.structuredContent;
    return r.ok && typeof d?.disponibilidade === 'number' ? d : null;
  } catch { return null; }
}
const num = (n: number) => n.toLocaleString('pt-BR', { maximumFractionDigits: 2 });
const dia = (d: string) => new Date(d).toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo', dateStyle: 'short', timeStyle: 'short' });

export function QuadroSla({ endereco }: { endereco: string }) {
  const [s, setS] = useState<Sla | null | undefined>();
  useEffect(() => { lerSla(endereco).then(setS); }, [endereco]);
  return (
    <section className="lg-sla" aria-label="Números medidos" aria-live="polite">
      <h2>Medido agora pelo Portal de Sistemas</h2>
      {s ? <><dl>
        <div><dt>No ar</dt><dd>{num(s.disponibilidade!)}%</dd></div><div><dt>Meta</dt><dd>{num(s.meta)}%</dd></div>
        <div><dt>Quedas</dt><dd>{num(s.quedas)}</dd></div><div><dt>Resposta média</dt><dd>{s.resposta_media_ms == null ? 'sem dado' : `${num(Math.round(s.resposta_media_ms))} ms`}</dd></div>
      </dl><p>{num(s.verificacoes)} checagens desde {dia(s.desde)}, dentro dos últimos {s.periodo_dias} dias. Lido em {dia(s.medido_em)}.</p></>
        : <p>{s === undefined ? 'Lendo os números.' : 'Os números não responderam agora. Tente de novo em alguns minutos.'}</p>}
    </section>
  );
}

