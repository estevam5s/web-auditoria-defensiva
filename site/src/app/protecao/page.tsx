import type { Metadata } from "next";
import { Fingerprint, History, KeyRound, Lock, ServerCog, UserCheck } from "lucide-react";
import { Cabeca, Titulo } from "@/components/Pecas";
import { EMAIL } from "@/lib/site";
export const metadata: Metadata = { title: "Como o Guard se protege", description: "Camadas de login, sessões, bloqueio e o que é guardado das auditorias." };
const C = [[Fingerprint, "Chave física e biometria", "YubiKey, digital ou rosto do aparelho e aplicativo autenticador, com códigos de recuperação."], [KeyRound, "Senha que não dá para ler", "Guardada com scrypt e sal próprio. Nem o administrador consegue ver a sua."], [Lock, "Bloqueio por tentativa", "Cinco senhas erradas travam o login por 15 minutos."], [History, "Sessão que expira", "Doze horas no máximo, ou duas horas sem uso. Dá para encerrar as outras de uma vez."], [UserCheck, "Conta só por convite", "Não existe cadastro público. Cada pessoa vê apenas as próprias auditorias."], [ServerCog, "Teste só no que é seu", "O escopo autorizado tem dono, prazo e fica registrado. O que vence para de rodar."]] as const;
export default function P() {
  return (<>
    <Cabeca sobre="Proteção" t="Quem audita também precisa se proteger" img="/site/cadeado.webp">Um relatório de segurança é um mapa das falhas. Por isso ele fica atrás de mais de uma porta.</Cabeca>
    <section className="sec"><div className="wrap"><div className="cartoes">{C.map(([I, t, d], i) => <div className="cartao" key={t} data-r="cima" data-d={(i % 3) + 1}><I className="gig" strokeWidth={0.8} /><span className="ic"><I strokeWidth={1.4} /></span><div><h4>{t}</h4><p>{d}</p></div></div>)}</div></div></section>
    <section className="sec clara" id="avisar"><div className="wrap duas"><Titulo esquerda sobre="Avisar uma falha" t="Encontrou um problema no próprio Guard?">Agradecemos o aviso. Escreva antes de divulgar e dê um tempo razoável para a correção.</Titulo><div className="texto"><ol><li>Mande o caminho para reproduzir para <a href={`mailto:${EMAIL}?subject=Falha%20no%20Supabase%20Guard`}>{EMAIL}</a>.</li><li>Não acesse, copie nem apague dados de outras pessoas.</li><li>Não faça teste de carga nem engenharia social.</li><li>Conte se quer ter o nome citado quando a falha for corrigida.</li></ol></div></div></section>
  </>);
}
