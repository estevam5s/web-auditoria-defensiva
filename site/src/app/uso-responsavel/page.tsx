import type { Metadata } from "next";
import { Cabeca } from "@/components/Pecas";
export const metadata: Metadata = { title: "Uso responsável", description: "Regras para usar o Supabase Guard: autorização, limites e o que é proibido." };
export default function P() {
  return (<><Cabeca sobre="Uso responsável" t="Só teste o que é seu ou o que autorizaram" img="/site/corredor.webp">Atualizado em 23 de dezembro de 2026</Cabeca><section className="sec"><div className="wrap estreita texto">
    <h3>A regra principal</h3><p>Ao usar o Guard, você afirma que é dono do sistema testado ou que tem autorização por escrito de quem é. A autorização precisa dizer quais endereços, por quanto tempo e o que está fora do combinado.</p>
    <h3>O que não pode</h3><ul><li>Testar sistemas de outras pessoas ou empresas sem permissão.</li><li>Usar uma credencial encontrada para entrar em qualquer serviço.</li><li>Baixar dados pessoais além do mínimo para provar a falha.</li><li>Rodar teste de carga ou de senha fora de laboratório ou de janela combinada.</li><li>Usar o relatório para pressionar, ameaçar ou cobrar de terceiros.</li></ul>
    <h3>O que o resultado garante</h3><p>O relatório descreve o que foi possível ver de fora, naquele momento. Ele não garante que o sistema esteja livre de falhas, e não substitui revisão de código, teste com contas reais ou avaliação jurídica.</p>
    <h3>Quando uma conta é encerrada</h3><p>Uso contra sistemas sem autorização leva ao bloqueio da conta. Se houver ordem da Justiça, os registros de auditoria podem ser entregues.</p>
  </div></section></>);
}
