"use client";
import { useState, type FormEvent } from "react";
import { EMAIL } from "@/lib/site";
/** Monta o e-mail no aplicativo da pessoa: nada passa pelo servidor. */
export function Pedido() {
  const [ok, setOk] = useState(false);
  const enviar = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault(); const f = new FormData(e.currentTarget), v = (k: string) => String(f.get(k) || "").trim();
    location.href = `mailto:${EMAIL}?subject=${encodeURIComponent(`Auditoria: ${v("site")}`)}&body=${encodeURIComponent(`Nome: ${v("nome")}\nSistema: ${v("site")}\nRelação com o sistema: ${v("dono")}\n\n${v("msg")}`)}`; setOk(true);
  };
  return (<form className="pedido" onSubmit={enviar}>
    <label>Seu nome<input name="nome" required autoComplete="name" /></label>
    <label>Endereço do sistema<input name="site" required placeholder="www.lojaexemplo.com.br" inputMode="url" /></label>
    <label>Sua relação com ele<select name="dono"><option>Sou o dono</option><option>Desenvolvi para um cliente</option><option>Trabalho na empresa</option><option>Ainda vou pedir autorização</option></select></label>
    <label>O que preocupa você<textarea name="msg" rows={5} required /></label>
    <p>Nada passa pelo nosso servidor: o pedido segue pelo seu e-mail e serve só para responder. Veja a <a href="/legal/privacidade">política de privacidade</a>.</p>
    <button className="btn" type="submit"><span data-t="Abrir no meu e-mail">Abrir no meu e-mail</span></button>
    <p role="status">{ok ? `Se o e-mail não abriu, escreva para ${EMAIL}.` : "O botão abre o seu programa de e-mail com a mensagem pronta."}</p>
  </form>);
}
