import type { MetadataRoute } from "next";
import { LEGAL_LINKS } from "@/lib/legal-links";
import { ARTIGOS, RECURSOS, SITE } from "@/lib/site";
export const dynamic = "force-static";
export default function sitemap(): MetadataRoute.Sitemap { return ["", "/recursos", "/como-funciona", "/relatorio", "/protecao", "/artigos", "/perguntas", "/contato", "/uso-responsavel", "/legal", ...LEGAL_LINKS.map(([h]) => h), ...RECURSOS.map((r) => `/recursos/${r.slug}`), ...ARTIGOS.map((a) => `/artigos/${a.slug}`)].map((p) => ({ url: SITE + (p || "/"), lastModified: "2026-12-23" })); }
