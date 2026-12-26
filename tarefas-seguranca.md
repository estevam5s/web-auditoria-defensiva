CHECKLIST RESUMIDO DE SEGURANÇA PARA SAAS

• Rate Limiting em APIs (por IP, usuário e API Key).
• Proteção contra DDoS, bots, brute force e Hydra.
• CAPTCHA em login, cadastro e recuperação de senha.
• Bloqueio temporário/progressivo após múltiplas tentativas falhas.
• MFA/2FA para administradores e opcional para usuários.
• Senhas com Argon2id ou bcrypt.
• Verificação de e-mail e bloqueio de e-mails temporários.
• Logout deve invalidar refresh tokens e sessões.
• Expiração automática de sessões por inatividade.
• Controle de acesso (RBAC) e proteção de rotas administrativas.
• Configuração segura de CORS.
• Proteção contra CSRF, XSS, SQL Injection, NoSQL Injection e SSRF.
• Cookies Secure, HttpOnly e SameSite.
• Criptografia de dados sensíveis em trânsito e em repouso.
• Backups automáticos e criptografados.
• Logs de auditoria para ações críticas.
• Monitoramento de atividades suspeitas e alertas de segurança.
• Proteção contra criação massiva de contas usando IP, fingerprint, dispositivo, VPN, proxy e TOR.
• Limitação de contas gratuitas por critérios antifraude.
• Uploads protegidos com validação, antivírus e limites de tamanho.
• Testes de carga, estresse, segurança e pentest periódicos.
• Integração segura com Stripe e validação de webhooks.
• Conformidade com LGPD (consentimento, exclusão e exportação de dados).
• Gestão segura de segredos, chaves e variáveis de ambiente.
• Atualizações constantes de dependências e correções de vulnerabilidades.
• Alinhamento com OWASP Top 10, NIST e boas práticas de segurança.

Objetivo: minimizar riscos de vazamento de dados, invasões, fraudes,
abuso da plataforma e acessos não autorizados.