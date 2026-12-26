import { Bug, Cloud, Code2, Database, FileCheck2, Fingerprint, type LucideIcon } from "lucide-react";

export const SITE = "https://seguranca.estevamsouza.com.br";
export const EMAIL = "contato@estevamsouza.com.br";
export const PEDIR = `mailto:${EMAIL}?subject=${encodeURIComponent("Quero uma auditoria com o Supabase Guard")}`;

export type Recurso = { slug: string; titulo: string; curto: string; icone: LucideIcon; img: string; abre: string; paragrafos: string[]; confere: [string, string][]; saida: string[] };

export const RECURSOS: Recurso[] = [
  {
    slug: "supabase", titulo: "Supabase e banco", icone: Database, img: "/site/escudo.webp",
    curto: "Regras de acesso, tabelas abertas, funções e arquivos do seu projeto Supabase.",
    abre: "A chave anônima do Supabase é pública por projeto. Quem protege os dados são as regras de cada tabela, e é nelas que quase tudo dá errado.",
    paragrafos: [
      "O Guard entra como um visitante qualquer entraria: com a chave que já está no seu site. A partir dela, descobre quais tabelas respondem, quais funções podem ser chamadas e quais pastas de arquivos estão abertas.",
      "Se você informar também o acesso de um usuário comum, ele repete tudo dos dois pontos de vista e mostra o que cada um enxerga. É assim que aparece a tabela que devia mostrar só os pedidos do dono e mostra os de todo mundo.",
    ],
    confere: [
      ["Regras por linha (RLS)", "Tabelas que devolvem registros sem login ou para o usuário errado."],
      ["Funções do banco (RPC)", "Funções que rodam sem que ninguém tenha entrado."],
      ["Arquivos (Storage)", "Pastas públicas, listagem aberta e envio sem regra."],
      ["Edge Functions", "Funções que não conferem o papel de quem chama."],
      ["Cadastro e login", "Cadastro aberto sem querer e configuração do Auth."],
      ["Tabelas ligadas", "Dados que vazam pela relação entre uma tabela protegida e outra aberta."],
      ["GraphQL e Realtime", "Esquema exposto e canais que qualquer um escuta."],
    ],
    saida: ["Lista das tabelas abertas, com a consulta que provou", "O que muda entre visitante e usuário logado", "A regra que falta, em SQL, para você revisar e aplicar"],
  },
  {
    slug: "credenciais", titulo: "Credenciais expostas", icone: Fingerprint, img: "/site/corredorv.webp",
    curto: "Chaves no JavaScript do site, arquivos .env e pasta .git acessíveis.",
    abre: "Uma chave de serviço esquecida no JavaScript passa por cima de todas as regras do banco. É o achado mais grave e um dos mais fáceis de evitar.",
    paragrafos: [
      "O Guard baixa o que o navegador baixa: a página, os scripts e os mapas de código. Procura chaves de serviço, tokens e senhas, e separa o que é público de propósito do que nunca devia estar ali.",
      "Quando encontra uma credencial, ele mostra onde ela está e o que ela abre em teoria. Ele não usa a chave encontrada para entrar em lugar nenhum.",
    ],
    confere: [
      ["Scripts do site", "Chaves de serviço, tokens de pagamento e de serviços de nuvem."],
      ["Arquivos de ambiente", "O .env e as cópias que sobram depois de um deploy."],
      ["Pasta .git", "Histórico do código baixável por quem souber pedir."],
      ["Mapas de código", "Arquivos .map que entregam o código original."],
      ["Mensagens de erro", "Pilhas de erro com caminho, versão e consulta."],
      ["Dados pessoais", "CPF, e-mail, telefone e chave Pix em respostas abertas."],
    ],
    saida: ["Arquivo e trecho em que a chave aparece, com o valor mascarado", "Quem precisa trocar a chave e em qual painel", "Ordem de correção: trocar, tirar do código, publicar"],
  },
  {
    slug: "site-e-api", titulo: "Site e API", icone: Cloud, img: "/site/rede.webp",
    curto: "Cabeçalhos, HTTPS, CORS, redirecionamentos e rotas que ninguém devia achar.",
    abre: "Nem toda falha está no banco. Um cabeçalho que falta ou uma rota de teste esquecida abrem caminho para o resto.",
    paragrafos: [
      "O Guard lê a resposta do seu site do jeito que ela sai do servidor e compara com o que um navegador precisa para se defender. Depois percorre os endereços conhecidos e os que aparecem no código em busca de páginas internas.",
      "Falta de cabeçalho não vira manchete no relatório. Ela entra como reforço, separada das vulnerabilidades de verdade, para você saber o que corrigir primeiro.",
    ],
    confere: [
      ["Cabeçalhos de segurança", "CSP, HSTS, proteção contra moldura e tipo de conteúdo."],
      ["HTTPS e certificado", "Validade, protocolo antigo e conteúdo misto."],
      ["CORS", "Origens liberadas demais, inclusive com credencial."],
      ["Redirecionamento aberto", "Links do seu domínio que levam a qualquer lugar."],
      ["Rotas escondidas", "Painéis, versões antigas e endereços de teste."],
      ["Documentação da API", "OpenAPI e introspecção abertas em produção."],
    ],
    saida: ["Cabeçalhos prontos para copiar", "Rotas encontradas, com a resposta de cada uma", "O que é falha e o que é reforço"],
  },
  {
    slug: "codigo", titulo: "Código e dependências", icone: Code2, img: "/site/vidro.webp",
    curto: "Pacotes com falha conhecida e segredos guardados no repositório.",
    abre: "O lado de fora mostra os sintomas. O repositório mostra a causa: uma biblioteca antiga ou uma senha que entrou num commit.",
    paragrafos: [
      "Informe o endereço de um repositório do GitHub, GitLab ou Codeberg, ou envie só o arquivo de travas. O Guard compara cada pacote com a base pública OSV e procura segredos nos arquivos.",
      "O código não é executado. A cópia é rasa, sem ganchos, e apagada ao terminar. Para a base OSV vão apenas nomes e versões de pacotes públicos.",
    ],
    confere: [
      ["Nove formatos de travas", "npm, pnpm, Yarn, pip, Poetry, Go, Cargo, Composer e Bundler."],
      ["Avisos publicados", "Falhas conhecidas da versão exata que você usa."],
      ["Segredos no repositório", "Chaves, tokens e arquivos .env commitados."],
      ["Repositório privado", "Com um token só de leitura, que não fica guardado."],
    ],
    saida: ["Pacotes vulneráveis e a versão que corrige", "Arquivo e linha de cada segredo", "Histórico das análises anteriores"],
  },
  {
    slug: "resistencia", titulo: "Resistência a abuso", icone: Bug, img: "/site/onda.webp",
    curto: "Bloqueio por tentativas, limite de pedidos e comportamento sob carga.",
    abre: "O login aceita mil senhas seguidas? A busca derruba o servidor? Essas perguntas só se respondem testando, e só com hora marcada.",
    paragrafos: [
      "Os módulos de carga e de senha ficam desligados no perfil padrão. Eles existem para laboratório ou para uma janela combinada com o dono do sistema, e nunca entram nas auditorias agendadas.",
      "O objetivo é medir a defesa: em qual tentativa o bloqueio aparece, se o limite é por conta ou por endereço e quanto tempo o serviço leva para voltar ao normal.",
    ],
    confere: [
      ["Limite de pedidos", "Se existe, onde está e em que ponto age."],
      ["Bloqueio do login", "Se a conta trava depois de várias senhas erradas."],
      ["Resposta sob carga", "Tempo de resposta em um teste controlado."],
      ["Expressões lentas", "Entradas que fazem o servidor pensar demais."],
    ],
    saida: ["Ponto em que o bloqueio age", "Curva do tempo de resposta", "Recomendação de limite para cada rota"],
  },
  {
    slug: "conformidade", titulo: "Normas e relatórios", icone: FileCheck2, img: "/site/corredor.webp",
    curto: "Resultado ligado à ISO 27001 e 27002, com PDF, HTML e checklist.",
    abre: "Quem decide o orçamento não lê log. O mesmo resultado sai em três formatos: técnico, para o time; checklist, para corrigir; e executivo, para decidir.",
    paragrafos: [
      "Cada verificação é ligada aos controles da ISO 27001:2022 que ela ajuda a comprovar. O que um scanner não consegue medir, como treinamento e política interna, aparece marcado como manual, e não como aprovado.",
      "O relatório leva uma impressão digital SHA-256 do resultado. Se alguém mudar uma linha depois, a impressão não bate.",
    ],
    confere: [
      ["ISO 27001 e 27002", "Os 93 controles, com situação e responsável."],
      ["ISO 27005", "Achados lidos como risco, com impacto e probabilidade."],
      ["Governança de TI", "Visão para a direção, com base na ISO 38500."],
      ["Checklist do cliente", "Lista de correção que dá para riscar item por item."],
    ],
    saida: ["PDF e HTML com a sua evidência", "Checklist que pode ser exportado", "Comparação entre duas auditorias do mesmo alvo"],
  },
];

export const PASSOS = [
  { t: "Diga o que pode ser testado", d: "Você registra o domínio, quem autorizou e até quando vale. Sem isso, a auditoria agendada não roda." },
  { t: "Escolha o perfil", d: "O perfil seguro para produção só lê: nada de carga, senha ou varredura de portas. Os outros pedem janela combinada." },
  { t: "Acompanhe ao vivo", d: "Cada verificação aparece no console assim que termina. Uma auditoria comum leva de segundos a poucos minutos." },
  { t: "Segunda checagem", d: "O que parece falha é testado de novo por outro caminho. Só o que se repete vira vulnerabilidade confirmada." },
  { t: "Corrija e compare", d: "Marque o andamento de cada achado e rode de novo. A comparação mostra o que sumiu, o que ficou e o que é novo." },
];

export const VEREDITOS = [
  { t: "Confirmada", c: "#e5484d", d: "A exposição foi reproduzida por dois caminhos diferentes. Corrija agora." },
  { t: "A validar", c: "#e0a02a", d: "Há uma pista com evidência, mas falta um fato que só o dono conhece. O relatório diz o que conferir." },
  { t: "Reforço", c: "#4a81d3", d: "Falta uma camada extra de proteção. Não é uma porta aberta, é uma tranca a mais." },
  { t: "Descartado", c: "#3f9d6d", d: "Parecia problema e não era. Fica registrado para ninguém perder tempo com isso de novo." },
];

export const ACHADOS = [
  { t: "Tabela sem regra de acesso", g: "Grave", d: "A tabela responde à chave pública. Qualquer visitante lê os registros pelo endereço da API.", c: "Ligar o RLS e criar a regra que filtra pelo dono." },
  { t: "Chave de serviço no JavaScript", g: "Grave", d: "A chave que ignora todas as regras foi parar no pacote do site e pode ser copiada pelo navegador.", c: "Trocar a chave, tirar do código e usar só no servidor." },
  { t: "Arquivo .env acessível", g: "Grave", d: "O servidor entrega o arquivo de ambiente a quem pedir pelo nome, com senhas do banco e dos serviços.", c: "Bloquear a rota e trocar tudo o que estava ali." },
  { t: "Cadastro aberto sem querer", g: "Médio", d: "O sistema é interno, mas a API de login aceita contas novas. Quem se cadastra entra como usuário válido.", c: "Desligar o cadastro nas configurações do Auth." },
  { t: "CORS para qualquer origem", g: "Médio", d: "Outro site consegue chamar a sua API no navegador do seu cliente e ler a resposta.", c: "Listar as origens que de fato usam a API." },
  { t: "Pacote com falha publicada", g: "Varia", d: "A versão instalada tem um aviso de segurança e já existe correção. Muitas vezes é só atualizar.", c: "Subir para a versão indicada e testar." },
  { t: "Falta de HSTS e CSP", g: "Reforço", d: "O navegador não recebe as instruções que barram conteúdo injetado e conexão sem criptografia.", c: "Publicar os cabeçalhos sugeridos no relatório." },
];

export const PERGUNTAS: [string, string][] = [
  ["Posso auditar qualquer site?", "Não. Só o que é seu ou o que você tem autorização por escrito para testar. O painel guarda quem autorizou e até quando vale. Testar sistema dos outros sem permissão é crime no Brasil."],
  ["A auditoria pode derrubar o meu site?", "No perfil seguro para produção, não há teste de carga nem de senha. São leituras comuns, com pausa entre elas. Os módulos que geram carga ficam desligados e pedem uma janela combinada."],
  ["Preciso instalar alguma coisa?", "Não. O Guard olha de fora, como um visitante. Para a análise de código, basta o endereço do repositório ou o arquivo de travas."],
  ["Funciona em site que não usa Supabase?", "Sim. As verificações de credenciais, cabeçalhos, HTTPS, CORS, rotas e dependências valem para qualquer site. As de Supabase só entram quando ele é encontrado."],
  ["O que acontece com uma chave encontrada?", "Ela aparece no relatório com parte do valor escondido. O Guard não usa a chave para entrar em nada: aponta onde está e o que você precisa trocar."],
  ["Nota alta quer dizer que estou seguro?", "Quer dizer que o que dá para ver de fora está em ordem. Falhas de lógica, como um usuário aprovando o próprio pedido, precisam de alguém lendo o código. O relatório deixa esse limite escrito."],
  ["Como consigo uma conta?", "Não há cadastro aberto. As contas são criadas pelo administrador. Escreva para a gente, conte qual sistema quer auditar e respondemos por e-mail."],
  ["Dá para repetir a auditoria sozinho?", "Dá. Você agenda por dia, semana ou mês. Se surgir algo que não existia na rodada anterior, o aviso aparece na visão geral."],
];

export type Artigo = { slug: string; tag: string; titulo: string; resumo: string; img: string; min: number; corpo: ({ h: string } | { p: string } | { l: string[] } | { c: string })[] };
export const ARTIGOS: Artigo[] = [
  {
    slug: "chave-anonima-nao-e-o-problema", tag: "Supabase", img: "/site/escudo.webp", min: 5,
    titulo: "A chave anônima do Supabase não é o problema. A tabela aberta é",
    resumo: "Por que esconder a chave pública não resolve e o que conferir em cada tabela.",
    corpo: [
      { p: "Quem abre o código de um site feito com Supabase encontra uma chave longa que começa com eyJ. O susto é comum, e a primeira reação é tentar escondê-la. Não adianta: ela foi feita para ficar no navegador." },
      { h: "O que a chave anônima faz" },
      { p: "Ela diz ao banco que o pedido vem de um visitante. A partir daí, quem decide o que pode ser lido é a regra de cada tabela, o Row Level Security. Se a regra existe, a chave sozinha não mostra nada. Se não existe, a tabela responde inteira." },
      { h: "Como conferir em um minuto" },
      { p: "Abra o editor de SQL do seu projeto e rode a consulta abaixo. Ela lista as tabelas públicas que ainda estão sem proteção." },
      { c: "select relname as tabela\nfrom pg_class\nwhere relnamespace = 'public'::regnamespace\n  and relkind = 'r'\n  and not relrowsecurity;" },
      { h: "Ligar não basta" },
      { p: "Ligar o RLS sem criar regra fecha a tabela para todo mundo, inclusive para o seu site. O passo seguinte é dizer quem pode o quê. Para uma tabela de pedidos em que cada pessoa só vê os seus:" },
      { c: "alter table pedidos enable row level security;\n\ncreate policy \"cada um vê os seus\"\non pedidos for select\nto authenticated\nusing (auth.uid() = user_id);" },
      { h: "Os três enganos mais comuns" },
      { l: ["Regra com using (true): está ligada, mas libera tudo.", "Regra só para leitura: alguém ainda consegue gravar ou apagar.", "Função com security definer: roda com poder de dono e passa por cima da regra."] },
      { p: "Já a chave de serviço, a service_role, é outra história. Ela ignora todas as regras e nunca pode aparecer no navegador. Se apareceu, troque antes de qualquer outra coisa." },
    ],
  },
  {
    slug: "vazou-uma-chave", tag: "Credenciais", img: "/site/corredorv.webp", min: 4,
    titulo: "Vazou uma chave: o que fazer na primeira hora",
    resumo: "A ordem certa evita trocar a chave duas vezes ou deixar uma cópia para trás.",
    corpo: [
      { p: "Apagar o arquivo e fazer um commit novo é a reação natural, e não resolve. O histórico do Git guarda a versão antiga, e robôs que varrem repositórios costumam chegar em minutos." },
      { h: "1. Crie a chave nova antes de matar a velha" },
      { p: "Se você revogar primeiro, o sistema para. Crie a nova, coloque no servidor, publique e confira que está funcionando. Só então revogue a antiga." },
      { h: "2. Procure as cópias" },
      { p: "A mesma chave costuma estar em mais de um lugar: outro projeto, o arquivo de exemplo, uma anotação, a automação que roda de madrugada." },
      { c: "git log --all --oneline -S 'trecho-da-chave'" },
      { h: "3. Veja se alguém usou" },
      { p: "Quase todo serviço mostra o uso por chave. Procure pedidos de um país estranho, um horário em que ninguém trabalha ou um pico de consumo." },
      { h: "4. Feche a porta por onde ela saiu" },
      { l: ["Coloque o arquivo no .gitignore.", "Ligue a proteção contra segredos do seu provedor de Git.", "Troque chaves amplas por chaves com permissão mínima.", "Anote o que aconteceu: ajuda na próxima vez e pode ser exigido pela LGPD se houver dado pessoal no meio."] },
      { p: "Limpar o histórico do Git é o último passo, não o primeiro. Depois que a chave morre, a cópia antiga não abre mais nada." },
    ],
  },
  {
    slug: "cabecalhos-que-valem-a-pena", tag: "Site", img: "/site/vidro.webp", min: 6,
    titulo: "Cinco cabeçalhos que valem a pena em qualquer site",
    resumo: "O que cada um evita, um valor para começar e o cuidado antes de publicar.",
    corpo: [
      { p: "Cabeçalho de segurança é uma instrução que o servidor manda ao navegador. Não conserta uma falha no código, mas impede que uma falha pequena vire um desastre." },
      { h: "Strict-Transport-Security" },
      { p: "Obriga o navegador a usar HTTPS nas próximas visitas. Comece com um prazo curto e aumente quando tiver certeza de que nenhum subdomínio depende de HTTP." },
      { c: "Strict-Transport-Security: max-age=86400" },
      { h: "Content-Security-Policy" },
      { p: "Diz de onde a página pode carregar scripts, imagens e conexões. É o que mais protege e o que mais quebra. Publique primeiro no modo que só avisa, leia os avisos por alguns dias e então ative." },
      { c: "Content-Security-Policy-Report-Only: default-src 'self'; img-src 'self' data:" },
      { h: "X-Content-Type-Options" },
      { p: "Com o valor nosniff, o navegador para de adivinhar o tipo do arquivo. Evita que uma imagem enviada por um usuário seja lida como script." },
      { h: "Referrer-Policy" },
      { p: "Controla quanto do endereço da sua página vai junto quando alguém clica num link para fora. Importa quando o endereço leva um código ou um identificador." },
      { c: "Referrer-Policy: strict-origin-when-cross-origin" },
      { h: "frame-ancestors" },
      { p: "Faz parte da CSP e impede que outro site coloque o seu dentro de uma moldura invisível para roubar cliques. Se ninguém precisa incorporar suas páginas, use 'none'." },
      { h: "Antes de publicar" },
      { p: "Teste login, pagamento, mapas, vídeos e formulários. São os pontos em que uma política apertada costuma aparecer como um botão que parou de funcionar." },
    ],
  },
  {
    slug: "autorizacao-antes-do-teste", tag: "Boas práticas", img: "/site/rede.webp", min: 4,
    titulo: "Autorização vem antes do teste, até no sistema do amigo",
    resumo: "O que colocar por escrito antes de auditar um site que não é seu.",
    corpo: [
      { p: "A lei brasileira trata como crime invadir dispositivo alheio, e a boa intenção não muda isso. Uma auditoria combinada começa com um texto curto, assinado por quem responde pelo sistema." },
      { h: "O mínimo que precisa estar escrito" },
      { l: ["Quais endereços podem ser testados, um por um.", "O período, com início e fim.", "O que está proibido: carga, tentativa de senha, acesso a dado de cliente.", "Quem deve ser avisado se algo sair do previsto.", "O que acontece com os dados e com o relatório no final."] },
      { h: "Cuidado com o que é de terceiros" },
      { p: "O dono do site pode autorizar o teste do site. Não pode autorizar o teste do provedor de hospedagem ou do meio de pagamento. Cada um tem a própria política, e várias pedem aviso antes." },
      { h: "Achou dado pessoal?" },
      { p: "Pare no primeiro registro. Uma linha já prova a falha; baixar a tabela inteira cria um problema novo. Registre o caminho, avise o responsável e siga para o próximo item." },
      { p: "O Guard guarda essa autorização junto com o domínio e a data de validade. Quando ela vence, as auditorias agendadas daquele alvo param sozinhas." },
    ],
  },
];
