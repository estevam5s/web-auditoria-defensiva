import type { Metadata } from "next";
import { Github, LogIn, Mail } from "lucide-react";
import { Pedido } from "@/components/Pedido";
import { Cabeca, Titulo } from "@/components/Pecas";
import { EMAIL } from "@/lib/site";
export const metadata: Metadata = { title: "Contato", description: "Peça uma auditoria ou tire uma dúvida sobre o Supabase Guard." };
export default function P() {
  return (<><Cabeca sobre="Contato" t="Conte qual sistema você quer olhar de fora" img="/site/cadeado.webp">Basta o endereço, quem responde por ele e o que mais preocupa.</Cabeca>
    <section className="sec"><div className="wrap duas contato"><div><Titulo esquerda sobre="Fale com a gente" t="Resposta por e-mail, de quem fez o sistema">Não mande senhas nem chaves. Se for preciso acesso de teste, combinamos um jeito seguro depois.</Titulo>
      <ul className="meios"><li><Mail /><div><b>E-mail</b><a href={`mailto:${EMAIL}`}>{EMAIL}</a></div></li><li><LogIn /><div><b>Já tem conta?</b><a href="/login">Entrar no painel</a></div></li><li><Github /><div><b>GitHub</b><a href="https://github.com/estevam5s">github.com/estevam5s</a></div></li></ul></div><Pedido /></div></section></>);
}
