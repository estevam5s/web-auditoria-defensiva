export type Secao = { h: string; p?: string[]; l?: string[] };
export type DocLegal = { slug: string; titulo: string; resumo: string; secoes: Secao[] };

/** Mudou o texto? Atualize as duas datas. */
export const LEGAL_DATA = '29 de dezembro de 2026';
export const LEGAL_ISO = '2026-12-29';
/** Endereço medido pelo Portal de Sistemas para o quadro do SLA. */
export const LEGAL_URL = 'https://seguranca.estevamsouza.com.br';

/** Os textos descrevem o que o código faz hoje. Mudou cookie, login ou fornecedor, mude aqui também. */
export const LEGAL: DocLegal[] = [
  {
    slug: "termos",
    titulo: "Termos de Uso",
    resumo: "O que você pode e não pode fazer, e o que esperar do sistema.",
    secoes: [
      {
        h: "1. O que é",
        p: [
          "O Supabase Guard audita a segurança de sites e projetos Supabase: tabelas abertas, chaves expostas, cabeçalhos e dependências, com a prova de cada achado e a correção.",
          "É um projeto independente, sem ligação com a Supabase Inc."
        ]
      },
      {
        h: "2. Quem pode usar",
        p: [
          "As páginas públicas são abertas. As contas do painel são criadas pelo administrador: não há cadastro pelo site.",
          "Quem tem acesso responde pela própria senha e avisa se desconfiar de uso por outra pessoa."
        ]
      },
      {
        h: "3. O que não pode",
        p: [
          "Tentar entrar sem autorização, testar senhas, derrubar o serviço ou procurar falhas sem combinar antes. Se achou uma falha, avise pelo formulário de contato.",
          "Testar sistema que não é seu sem autorização por escrito de quem é dono. As regras completas estão em [Uso responsável](/uso-responsavel).",
          "Copiar telas, textos ou marca para se passar pelo sistema."
        ]
      },
      {
        h: "4. Limites",
        p: [
          "O relatório descreve o que deu para ver de fora, naquele momento. Ele não garante que o sistema esteja livre de falhas.",
          "O sistema é oferecido como está. O responsável responde por danos causados por dolo ou culpa e nos casos em que a lei não permite afastar a responsabilidade, inclusive o Código de Defesa do Consumidor quando ele se aplicar."
        ]
      },
      {
        h: "5. Preço",
        p: [
          "Não há assinatura nem cobrança pelo site."
        ]
      },
      {
        h: "6. Mudanças, lei e foro",
        p: [
          "Se estes termos mudarem, a data no topo da página muda junto.",
          "Vale a lei brasileira. O foro é o da comarca de Florianópolis, Santa Catarina, sem tirar do consumidor o direito de usar o foro da própria cidade."
        ]
      },
      {
        h: "7. Cobrança, renovação e reembolso",
        p: [
          "Não há cobrança, renovação automática nem taxa escondida. Se um dia houver plano pago, o preço total aparece antes da compra, a renovação é avisada, dá para cancelar pelo próprio sistema e quem comprar pode desistir em 7 dias e receber tudo de volta (Código de Defesa do Consumidor, art. 49)."
        ]
      }
    ]
  },
  {
    slug: "privacidade",
    titulo: "Política de Privacidade",
    resumo: "Quais dados são tratados, para quê e com quem.",
    secoes: [
      {
        h: "1. Quem é responsável",
        p: [
          "O sistema é feito e mantido por Estevam Souza, desenvolvedor, pessoa física, no Brasil. Fale por aqui: [formulário de contato](https://www.estevamsouza.com.br/contact). Ele é o controlador dos dados de visita, de contato e de conta.",
          "Para os dados que cada pessoa com conta guarda sobre outras pessoas (o que aparecer nas respostas dos sistemas auditados), quem decide é o dono do sistema auditado (controlador), e Estevam Souza só trata os dados em nome dele (operador)."
        ]
      },
      {
        h: "2. Dados de quem visita o site",
        p: [
          "Base legal: legítimo interesse em manter o site seguro e responder quem escreve (LGPD, art. 7º, IX)."
        ],
        l: [
          "Contato: feito por e-mail, com o que você escrever.",
          "Conversa do chat: o que você escrever, os arquivos que mandar e o e-mail, se você deixar. Serve para responder e retomar o assunto, e fica no servidor de atendimento do responsável (Chatwoot, na Contabo). Não mande senha nem documento.",
          "Registro técnico do servidor: IP, horário e endereço pedido, para segurança e para resolver defeitos."
        ]
      },
      {
        h: "3. Dados de quem entra no sistema",
        l: [
          "Conta: nome, e-mail e senha (só o resumo, que não pode ser lido).",
          "Entradas e tentativas de login, com IP e navegador.",
          "Auditorias: o alvo, quem autorizou, os resultados e as evidências."
        ]
      },
      {
        h: "4. Inteligência artificial",
        p: [
          "O assistente do painel é opcional e envia o texto que você escreve a um provedor externo. Não coloque ali segredos nem dados de clientes. Os dados não são usados por este sistema para treinar inteligência artificial."
        ]
      },
      {
        h: "5. Com quem os dados passam",
        p: [
          "Nada é vendido nem usado para anúncio de terceiros. Pode haver entrega por ordem judicial."
        ],
        l: [
          "Contabo, empresa da Alemanha: servidor contratado pelo responsável, onde o sistema roda e guarda os dados.",
          "NVIDIA, Estados Unidos: modelos de inteligência artificial, só quando você usa um recurso de IA.",
          "OSV, base pública de falhas: recebe só nomes e versões de pacotes públicos.",
          "Google Fonts: letras da Academia, só nas páginas dela."
        ]
      },
      {
        h: "6. Fora do Brasil",
        p: [
          "Parte desses fornecedores fica fora do Brasil, e a transferência segue os contratos de tratamento de dados que cada um oferece (LGPD, arts. 33 a 36)."
        ]
      },
      {
        h: "7. Por quanto tempo",
        p: [
          "Os prazos estão na [Política de Retenção e Descarte](/legal/retencao)."
        ]
      },
      {
        h: "8. Seus direitos",
        p: [
          "Você pode pedir confirmação, acesso, correção, cópia ou eliminação dos seus dados, e se opor ao tratamento, pelo [formulário de contato](https://www.estevamsouza.com.br/contact). A resposta sai em até 15 dias. Se não ficar satisfeito, procure a [ANPD](https://www.gov.br/anpd)."
        ]
      },
      {
        h: "9. Crianças e adolescentes",
        p: [
          "O sistema é para adultos com acesso dado pela administração. Não pedimos nem guardamos dados de crianças e adolescentes de propósito. Se achar algum, avise pelo [formulário de contato](https://www.estevamsouza.com.br/contact) e ele é apagado."
        ]
      },
      {
        h: "10. Treino de inteligência artificial",
        p: [
          "Não treinamos inteligência artificial com os seus dados. O que você escreve em um recurso de IA vai ao fornecedor citado nesta página só para gerar a resposta."
        ]
      },
      {
        h: "11. Mensagens de divulgação",
        p: [
          "Não enviamos propaganda. Só avisos do próprio serviço, quando necessários."
        ]
      },
      {
        h: "12. Mudanças nesta política",
        p: [
          "Se o texto mudar, a data no topo muda junto. Mudança que amplie o uso dos dados só vale depois de avisada."
        ]
      }
    ]
  },
  {
    slug: "cookies",
    titulo: "Política de Cookies",
    resumo: "O que fica guardado no seu navegador.",
    secoes: [
      {
        h: "1. Visitando o site",
        p: [
          "Visitar as páginas públicas não grava cookie nenhum.",
          "Chat: se você mandar mensagem, o navegador guarda o código da conversa, para você continuar de onde parou. Sem mensagem, nada é guardado pelo chat."
        ]
      },
      {
        h: "2. Entrando no sistema",
        p: [
          "São dados necessários ou de preferência sua. Nenhum serve para publicidade."
        ],
        l: [
          "Sessão do login, em cookie que o código da página não consegue ler, por até 12 horas.",
          "Etapa do login com chave de segurança, por poucos minutos."
        ]
      },
      {
        h: "3. Como apagar",
        p: [
          "Limpe os dados do site nas configurações do navegador. Quem estiver conectado precisará entrar de novo."
        ]
      }
    ]
  },
  {
    slug: "lgpd",
    titulo: "LGPD: como cumprimos",
    resumo: "Como a Lei Geral de Proteção de Dados é seguida na prática.",
    secoes: [
      {
        h: "1. Papéis",
        p: [
          "O sistema é feito e mantido por Estevam Souza, desenvolvedor, pessoa física, no Brasil. Fale por aqui: [formulário de contato](https://www.estevamsouza.com.br/contact). Ele é o controlador dos dados de visita, de contato e de conta.",
          "Para os dados que cada pessoa com conta guarda sobre outras pessoas (o que aparecer nas respostas dos sistemas auditados), quem decide é o dono do sistema auditado (controlador), e Estevam Souza só trata os dados em nome dele (operador)."
        ]
      },
      {
        h: "2. Princípios na prática",
        l: [
          "Necessidade: a evidência guarda só o mínimo para provar a falha.",
          "Prevenção: a credencial encontrada nunca é usada para entrar em um serviço.",
          "Transparência: estas páginas dizem o que é tratado e onde fica.",
          "Segurança: medidas descritas na [Política de Segurança da Informação](/legal/seguranca-informacao)."
        ]
      },
      {
        h: "3. Bases legais usadas",
        l: [
          "Execução do serviço: manter conectado quem tem acesso e guardar o que a pessoa lança.",
          "Legítimo interesse: segurança, combate a abuso e resposta a quem escreve.",
          "Dados nas evidências: a base legal é definida pelo dono do sistema auditado."
        ]
      },
      {
        h: "4. Fornecedores que tratam dados",
        l: [
          "Contabo, empresa da Alemanha: servidor contratado pelo responsável, onde o sistema roda e guarda os dados.",
          "NVIDIA, Estados Unidos: modelos de inteligência artificial, só quando você usa um recurso de IA.",
          "OSV, base pública de falhas: recebe só nomes e versões de pacotes públicos.",
          "Google Fonts: letras da Academia, só nas páginas dela."
        ]
      },
      {
        h: "5. Pedidos sobre dados pessoais",
        p: [
          "Estevam Souza recebe os pedidos pelo [formulário de contato](https://www.estevamsouza.com.br/contact). Diga qual sistema e qual pedido; não mande senha nem documento na primeira mensagem.",
          "A resposta sai em até 15 dias."
        ]
      },
      {
        h: "6. Incidente",
        p: [
          "Se um incidente puder causar risco ou dano relevante, a ANPD e as pessoas afetadas são avisadas em até 3 dias úteis, como pede a Resolução CD/ANPD nº 15/2024."
        ]
      }
    ]
  },
  {
    slug: "licenca",
    titulo: "Licença de Uso do Software",
    resumo: "O que a licença permite.",
    secoes: [
      {
        h: "1. De quem é",
        p: [
          "O código, as telas e a marca do Supabase Guard são de Estevam Souza, com todos os direitos reservados (Leis 9.609/1998 e 9.610/1998). O código não é aberto.",
          "Supabase é marca da Supabase Inc."
        ]
      },
      {
        h: "2. O que quem tem acesso pode fazer",
        p: [
          "Usar o sistema para a finalidade dele, enquanto o acesso estiver liberado. A licença é pessoal, sem exclusividade e não pode ser repassada.",
          "Os dados lançados continuam sendo de quem os lançou."
        ]
      },
      {
        h: "3. O que não pode",
        p: [
          "Copiar, vender, alugar, publicar o código ou criar um produto derivado sem autorização por escrito. A engenharia reversa só é permitida nos casos previstos em lei."
        ]
      },
      {
        h: "4. Partes de terceiros",
        p: [
          "Bibliotecas de código aberto usadas no sistema continuam com as licenças delas."
        ]
      },
      {
        h: "5. Fim da licença",
        p: [
          "O acesso termina quando você encerra a conta ou quando estas regras são descumpridas."
        ]
      }
    ]
  },
  {
    slug: "dados",
    titulo: "Acordo de Tratamento de Dados (operador)",
    resumo: "Regras para tratar dados em nome de quem usa o Supabase Guard.",
    secoes: [
      {
        h: "1. Quando vale",
        p: [
          "Vale para os dados de outras pessoas que cada pessoa com conta guarda no sistema: o que aparecer nas respostas dos sistemas auditados."
        ]
      },
      {
        h: "2. Papéis",
        p: [
          "O dono do sistema auditado é o controlador: decide quais dados entram e por quê. Estevam Souza é o operador: trata os dados só para prestar o serviço e seguindo as instruções recebidas (LGPD, art. 39)."
        ]
      },
      {
        h: "3. Obrigações do operador",
        l: [
          "Usar os dados só para a finalidade combinada.",
          "Manter sigilo e dar acesso só a quem precisa.",
          "Aplicar as medidas da [Política de Segurança da Informação](/legal/seguranca-informacao).",
          "Avisar o controlador em até 48 horas depois de confirmar um incidente com os dados dele.",
          "Ajudar o controlador a responder pedidos de titulares e da ANPD."
        ]
      },
      {
        h: "4. Suboperadores",
        p: [
          "Um fornecedor novo é informado nesta página antes de começar a tratar os dados."
        ],
        l: [
          "Contabo, empresa da Alemanha: servidor contratado pelo responsável, onde o sistema roda e guarda os dados.",
          "NVIDIA, Estados Unidos: modelos de inteligência artificial, só quando você usa um recurso de IA.",
          "OSV, base pública de falhas: recebe só nomes e versões de pacotes públicos.",
          "Google Fonts: letras da Academia, só nas páginas dela."
        ]
      },
      {
        h: "5. Obrigações do controlador",
        p: [
          "Ter base legal para os dados, informar as pessoas, manter a lista de acessos em dia e não lançar dado sensível que o sistema não peça."
        ]
      },
      {
        h: "6. Fim do serviço",
        p: [
          "Os dados são devolvidos ou apagados em até 30 dias depois do pedido, salvo o que a lei mandar guardar."
        ]
      },
      {
        h: "7. Instruções do controlador",
        p: [
          "O operador segue as instruções escritas do controlador, dadas pelo sistema ou pelo [formulário de contato](https://www.estevamsouza.com.br/contact). Se uma instrução contrariar a lei, o operador avisa antes de fazer.",
          "Quando uma pessoa pede algo direto ao operador, o pedido é repassado ao controlador, que decide."
        ]
      },
      {
        h: "8. Medidas técnicas",
        l: [
          "Todo acesso por HTTPS.",
          "Senhas guardadas só como resumo, nunca em texto.",
          "Telas e rotas internas fechadas para quem não entrou, conferidas no servidor.",
          "Limite de tentativas de acesso.",
          "Falhas conhecidas das bibliotecas conferidas e corrigidas nas atualizações do sistema."
        ]
      },
      {
        h: "9. Auditoria",
        p: [
          "Uma vez por ano, ou depois de um incidente, o controlador pode pedir as evidências destas medidas. O pedido é feito com 30 dias de antecedência e não dá acesso a dados de outras pessoas."
        ]
      },
      {
        h: "10. Troca de fornecedor",
        p: [
          "Os fornecedores que tratam dados seguem o contrato de tratamento de dados de cada um. Se o controlador não concordar com um fornecedor novo, pode encerrar o uso sem custo e levar os dados."
        ]
      },
      {
        h: "11. Uso proibido",
        p: [
          "O operador não vende os dados, não usa para propaganda e não treina inteligência artificial com eles."
        ]
      }
    ]
  },
  {
    slug: "retencao",
    titulo: "Política de Retenção e Descarte de Dados",
    resumo: "Por quanto tempo cada dado fica e como é apagado.",
    secoes: [
      {
        h: "1. Prazos",
        l: [
          "Sessões encerradas: 7 dias.",
          "Entradas e tentativas de login: 180 dias.",
          "Auditorias: até você apagar no painel ou encerrar a conta."
        ]
      },
      {
        h: "2. Como é apagado",
        p: [
          "O que tem prazo automático some sozinho. O resto é apagado do banco por você, pelo painel, ou pelo responsável, a seu pedido."
        ]
      },
      {
        h: "3. Cópias de segurança",
        p: [
          "Um dado apagado pode continuar em uma cópia de segurança até ela ser substituída. Se a cópia for restaurada, a exclusão é refeita."
        ]
      },
      {
        h: "4. Quando não apagamos na hora",
        p: [
          "Quando a lei manda guardar, como nos documentos fiscais, ou quando o dado é prova em uma disputa."
        ]
      },
      {
        h: "5. Como pedir",
        p: [
          "Pelo [formulário de contato](https://www.estevamsouza.com.br/contact), com resposta em até 15 dias."
        ]
      },
      {
        h: "6. Por que guardamos",
        l: [
          "Para prestar o serviço pedido (LGPD, art. 7º, V).",
          "Para cumprir a lei (art. 7º, II).",
          "Para proteger as contas e se defender em um processo (art. 7º, VI e IX).",
          "Com o seu consentimento, quando ele for pedido (art. 7º, I). Dá para retirar a qualquer momento."
        ]
      },
      {
        h: "7. Registros de acesso",
        p: [
          "Quando a lei exige guardar registros de acesso (Marco Civil da Internet, art. 15), eles ficam 6 meses, em sigilo, e só saem com ordem judicial."
        ]
      },
      {
        h: "8. Como descartamos",
        l: [
          "Registro: apagado do banco de dados.",
          "Arquivo: apagado do armazenamento.",
          "Cópia de segurança: substituída pela mais nova, no ciclo dela.",
          "Senha e chave de acesso: canceladas quando a conta termina."
        ]
      },
      {
        h: "9. Quando o descarte para",
        p: [
          "Uma ordem judicial, uma investigação de incidente ou uma disputa em andamento suspende o descarte só dos dados envolvidos, até o caso terminar."
        ]
      }
    ]
  },
  {
    slug: "sla",
    titulo: "Acordo de Nível de Serviço (SLA)",
    resumo: "A meta de disponibilidade, os números medidos e o atendimento.",
    secoes: [
      {
        h: "1. O que este acordo cobre",
        p: [
          "O endereço público do Supabase Guard e as telas que ele abre."
        ]
      },
      {
        h: "2. Meta e medição",
        p: [
          "A meta é ficar no ar 99,5% do tempo. Uma checagem externa abre o endereço a cada 5 minutos; se falhar, tenta até três vezes antes de contar como queda. O resultado dos últimos 30 dias aparece no quadro desta página.",
          "É uma meta, não uma garantia: não há crédito nem multa por parada."
        ]
      },
      {
        h: "3. Atendimento",
        p: [
          "Canal: [formulário de contato](https://www.estevamsouza.com.br/contact)."
        ],
        l: [
          "Falha de segurança ou suspeita de vazamento: tratada antes de tudo.",
          "Sistema fora do ar: correção no mesmo dia, sempre que possível.",
          "Defeito que não impede o uso e sugestão: sem prazo fixo."
        ]
      },
      {
        h: "4. Manutenção",
        p: [
          "Uma atualização troca a versão no ar sem parar o sistema na maior parte das vezes. Pode haver alguns segundos de falha, sem aviso."
        ]
      },
      {
        h: "5. Fora deste acordo",
        p: [
          "Internet de quem acessa e parada de fornecedores: Contabo, NVIDIA."
        ]
      },
      {
        h: "6. Prazos contratados",
        p: [
          "Quem precisar de prazo garantido precisa de um contrato próprio, por escrito."
        ]
      }
    ]
  },
  {
    slug: "seguranca-informacao",
    titulo: "Política de Segurança da Informação",
    resumo: "Como o sistema e os dados são protegidos.",
    secoes: [
      {
        h: "1. Objetivo",
        p: [
          "Proteger a confidencialidade, a integridade e a disponibilidade das informações, com medidas proporcionais ao risco de cada dado."
        ]
      },
      {
        h: "2. Medidas em vigor",
        l: [
          "Senhas guardadas só como resumo (scrypt).",
          "Senhas erradas seguidas bloqueiam a conta por 15 minutos.",
          "Segunda etapa por chave de segurança, biometria ou autenticador.",
          "Limite de pedidos por minuto nas rotas de auditoria e de IA.",
          "HTTPS em todos os endereços, com HSTS, e política de conteúdo (CSP) que recusa origens desconhecidas."
        ]
      },
      {
        h: "3. Acesso",
        p: [
          "Cada pessoa tem só o acesso de que precisa.",
          "Chaves que dão acesso total ao banco ficam só no servidor, nunca no navegador."
        ]
      },
      {
        h: "4. Mudanças no sistema",
        p: [
          "O código fica em repositório com histórico, o que permite republicar a versão anterior se uma atualização falhar."
        ]
      },
      {
        h: "5. Incidentes",
        l: [
          "Conter: tirar o acesso e trocar as chaves afetadas.",
          "Investigar pelos registros disponíveis.",
          "Corrigir e registrar a causa.",
          "Avisar a ANPD e as pessoas afetadas quando houver risco ou dano relevante."
        ]
      },
      {
        h: "6. Achou uma falha?",
        p: [
          "Avise pelo [formulário de contato](https://www.estevamsouza.com.br/contact), sem publicar antes. Não acesse dados de outras pessoas nem derrube o serviço para provar."
        ]
      },
      {
        h: "7. Revisão",
        p: [
          "Esta política é revista uma vez por ano e depois de qualquer incidente relevante."
        ]
      }
    ]
  }
];

export const docLegal = (slug: string) => LEGAL.find((d) => d.slug === slug);
