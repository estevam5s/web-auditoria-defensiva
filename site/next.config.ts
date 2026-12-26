import type { NextConfig } from "next";

// O site vira arquivos estáticos e quem os entrega é o servidor do Guard (server.js): nada a mais rodando na VPS.
const config: NextConfig = { output: "export", images: { unoptimized: true }, poweredByHeader: false, reactStrictMode: true };
export default config;
