import "@fontsource-variable/dm-sans";
import "@fontsource-variable/urbanist";
import "./globals.css";
import type { Metadata, Viewport } from "next";
import type { ReactNode } from "react";
import { Efeitos } from "@/components/Efeitos";
import { Rodape } from "@/components/Rodape";
import { Topo } from "@/components/Topo";
import { EMAIL, SITE } from "@/lib/site";
import Abertura from "@/components/Abertura";
import ChatSistema from "@/components/chat-sistema";

const D = "Auditoria de segurança para sites e projetos Supabase: tabelas abertas, chaves expostas, cabeçalhos e dependências, com prova de cada achado e a correção.";
export const metadata: Metadata = {
  metadataBase: new URL(SITE), title: { default: "Supabase Guard | Auditoria de segurança para sites e Supabase", template: "%s | Supabase Guard" }, description: D,
  icons: { icon: "/logo-simbolo.svg" },
  openGraph: { type: "website", locale: "pt_BR", siteName: "Supabase Guard", title: "Descubra o que o seu site mostra a quem não devia ver", description: D, images: ["/site/og.jpg"] }, twitter: { card: "summary_large_image" },
};
export const viewport: Viewport = { themeColor: "#12132c" };
export default function Layout({ children }: { children: ReactNode }) {
  const ld = { "@context": "https://schema.org", "@type": "SoftwareApplication", name: "Supabase Guard", applicationCategory: "SecurityApplication", operatingSystem: "Web", url: SITE, inLanguage: "pt-BR", description: D, author: { "@type": "Person", name: "Estevam Souza", email: EMAIL } };
  return (
    <html lang="pt-BR"><body>
      <Abertura />
      <script src="/topo.js" defer />
      <a className="pula" href="#conteudo">Ir para o conteúdo</a>
      <Topo /><main id="conteudo">{children}</main><Rodape /><Efeitos /><ChatSistema />
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(ld) }} />
    </body></html>
  );
}
