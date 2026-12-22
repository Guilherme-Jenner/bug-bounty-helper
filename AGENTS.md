# AGENTS.md

## Projeto

ScopeGuard: ferramenta local de auditoria web e API para Bug Bounty autorizado. Um pesquisador analisa centenas de
rotas, JSONs e códigos-fonte por horas. Interface e documentação em português do Brasil.

## Regras que não podem quebrar

- Todo tráfego para o alvo passa pelo `RateLimitedHttpClient`, que aplica o Scope Gate e o rate limit. O scanner e os
  investigadores recebem só `IRateLimitedHttpClient` (leitura); `IManualHttpClient` é exclusivo do Repetidor.
- Redirecionamentos são seguidos à mão (até 5), validando cada salto. Credenciais não vão para outra origem. O handler
  (`ReadOnlyHandler`) não segue redirecionamentos nem guarda cookies; não troque isso.
- O scanner usa só `GET`, `HEAD` e `OPTIONS`. Não envie payloads de ataque nem chame métodos que alteram estado.
  Exceção única: o Repetidor, em que o usuário envia uma requisição por clique. Método de escrita ou URL com segredo de
  uso único exige `confirmed: true`, conferido no backend. Sem lote, laço ou agendamento.
- O Repetidor não segue redirecionamentos, aplica a sessão só na origem dela e grava a requisição mascarada. O envio usa
  o rascunho da tela; o que volta do banco vem mascarado e valor mascarado não é enviado.
- O Preview do Repetidor é um `iframe` com `sandbox=""`; `previewDocument` remove links e tudo que falaria com o alvo
  por fora do Scope Gate. Não afrouxe nenhum dos dois.
- A denylist vence a allowlist. Sem allowlist, nada é permitido.
- Regras de escopo (`ScopePattern`): `[http(s)://][*.]host[:porta][/caminho]`. `*.alvo.com` não inclui `alvo.com`.
  Sem porta, a allowlist só libera 80/443. Caminho sozinho (`/admin`) só vale para bloquear. Curinga sobre sufixo
  público ou hospedagem compartilhada (`*.com`, `*.com.br`, `*.github.io`) é recusado.
- A denylist fixa (`UrlSafety`) decodifica até três camadas de `%XX` e olha também a query (`action=delete`,
  `_method=DELETE`). URLs com segredo de uso único (`token`, `code`, `reset`...) não são repetidas pelos investigadores.
- O rate limit vale para o projeto inteiro, somando todos os hosts.
- Credenciais de sessão ficam guardadas por origem (`SessionProfile.Origin`) e só voltam para ela.
- Toda captura passa por `CaptureSanitizer` antes de ir ao banco (feito em `AddEndpointsAsync`).
- Investigadores não fazem GET em rota capturada com outro método e tratam `ScopeBlockedException` nas sondas.
- O backend decide o escopo. O frontend consulta `/api/scope/{id}/check` e não reimplementa a regra.
- Credenciais e dados pessoais não saem da API em claro: use `EvidenceSanitizer` e as máscaras de `UiEndpoints`.
- Investigadores são determinísticos (sem LLM).
- Em testes manuais, use hosts `.test` e um banco temporário (`ConnectionStrings__ScopeGuardDb`).

## Mapa

```
backend/src/
  ScopeGuard.Domain/          entidades, enums, EvidenceSanitizer
  ScopeGuard.Application/     contratos, InvestigationPipeline
  ScopeGuard.Infrastructure/  ScopeValidator, cliente HTTP, HarParser, diff JSON, EF Core, Investigators/
  ScopeGuard.Api/             Program.cs (rotas base), Endpoints/UiEndpoints.cs (rotas da interface)
backend/tests/ScopeGuard.UnitTests/
frontend/src/app/
  app.ts, app.html            shell: sidebar, Scope Gate, novo projeto
  core/                       tipos, ProjectStore, ScanService, funções puras e core.spec.ts
  shared/                     badges, navegação, command palette
  pages/                      uma tela por arquivo
design-system/                tokens.css e theme.tailwind.css (fonte única)
design-system.md              regras visuais; leia antes de mexer na interface
artifact/                     protótipo estático com dados fictícios
```

Os arquivos `Class1.cs` e `UnitTest1.cs` são sobras do template.

Investigadores registrados em `Program.cs`: diff de autorização (API1), JWT e sessão (API2), exposição excessiva
(API3), transporte e headers (A02), superfície de input (A03), superfície exposta (A05), componentes e WordPress (A06)
e código do cliente (A08). Um novo investigador implementa `IVulnerabilityInvestigator` e é registrado ali.

O API1 repete (só `GET`) cada rota capturada com autenticação: com a outra conta, A→B e B→A, e sem credencial. Só há
achado quando um valor sensível se repete fora de `id`, `name`, `role`, `roles` e `permissions`; a evidência leva o
caminho dos campos, nunca o valor. O GET sem credencial sai uma vez por URL e é comparado com a
captura de cada conta. No Repetidor, o backend compara a resposta com as capturas do mesmo método e caminho e devolve só
os caminhos iguais e diferentes, porque na tela os valores chegam mascarados.

## Comandos

```
dotnet test backend/ScopeGuard.slnx
dotnet run --project backend/src/ScopeGuard.Api --launch-profile http    # :5037
npm --prefix frontend start                                              # :4200
npm --prefix frontend test -- --watch=false
npm --prefix frontend run build
python artifact/build.py
```

Pare a API antes de compilar o backend: no Windows o processo trava as DLLs.
O banco é criado com `EnsureCreated`, sem migrations. Mudou o modelo, o `scopeguard.db` antigo não se atualiza sozinho:
coluna nova entra na lista de `ALTER TABLE` do `Program.cs`, tabela nova segue o `SchemaUpgrade`.

## Frontend

- Angular 22, componentes standalone, signals, `httpResource`, control flow nativo (`@for`, `@if`). Sem NgModules.
- Use `ProjectStore` para dados do projeto e `store.reload()` depois de mutações que afetem rotas ou achados.
- SSE: os eventos têm o nome da fase (`Starting`, `Investigating`, `Completed`). Feche o `EventSource` no fim e no
  erro, senão a reconexão automática dispara outra análise.
- Cores só pelos tokens (`bg-canvas`, `text-ink-2`, `bg-crit-bg`). Não use hex nos componentes.
- Estilo Notion/Linear: bordas de 1px, sombra só no que flutua, sem visual "hacker neon".
- `JetBrains Mono` para URLs, JSON, headers e versões. Fontes vêm de `@fontsource`, sem CDN.
- Severidade usa cor. Confiança usa forma (círculo cheio, meio, vazio).
- Mantenha WCAG AA nos dois temas e foco visível.

## API usada pela interface

| Método e rota | Uso |
| --- | --- |
| `GET`, `POST /api/projects` | listar e criar |
| `PUT /api/projects/{id}/rate` | limite de 1 a 30 req/s |
| `GET /api/projects/{id}/endpoints` | rotas capturadas, URL mascarada |
| `GET /api/endpoints/{id}/comparison` | respostas, headers e payload por sessão (mascarados) e campos diferentes |
| `POST /api/scope`, `DELETE /api/scope/{id}/rules/{ruleId}` | regras |
| `GET /api/scope/defaults`, `GET /api/scope/{id}/check?url=` | denylist fixa e veredito |
| `POST /api/import/har` | importação |
| `GET /api/scan/stream?projectId=` | análise por SSE |
| `GET /api/findings?projectId=`, `GET /api/findings/{id}/export` | achados e Markdown |
| `GET /api/capture/token` | token da extensão, só para a interface (`Sec-Fetch-Site: same-origin`) |
| `GET`, `POST /api/projects/{id}/repeater` | abas do Repetidor; `POST` cria a partir de `endpointId` |
| `PUT`, `DELETE /api/repeater/{tabId}` | salvar edição e fechar aba (apaga o histórico) |
| `POST /api/repeater/{tabId}/send` | enviar uma vez, só pela interface (`Sec-Fetch-Site: same-origin`) |
| `GET /api/repeater/{tabId}/history` | até 20 envios por aba |

`POST /api/capture/extension` recebe as capturas da extensão em `extension/`. Ela precisa enviar
`X-ScopeGuard-Token` igual a `ScopeGuard:CaptureToken` (16 caracteres ou mais; vazio desativa a captura) e
ter a origem `chrome-extension://<id>` em `ScopeGuard:AllowedOrigins`. Vários `Set-Cookie` vão no mesmo valor, um
por linha.

A API só aceita os hosts `localhost`, `127.0.0.1` e `[::1]` e recusa pedidos de outro site (`Sec-Fetch-Site`) cuja
origem não esteja em `ScopeGuard:AllowedOrigins`. Há no máximo uma análise por projeto; a segunda recebe 409.

## Pendências conhecidas

Em ordem de risco:

1. O corpo das respostas capturadas e das respostas do Repetidor fica em claro no SQLite (a comparação entre sessões
   depende dele). Credenciais da requisição, senhas do corpo e valores de `Set-Cookie` já são mascarados.
2. Alerta GHSA-2m69-gcr7-jv3q em `SQLitePCLRaw.lib.e_sqlite3` 2.1.11.
3. O Repetidor reenvia uma rota com a sessão escolhida, mas não compara Sessão A e Sessão B lado a lado.
4. `CaptureToken` e `AllowedOrigins` da extensão ficam em `appsettings.json`; prefira `appsettings.Development.json` ou
   variáveis de ambiente antes de versionar o projeto.

A pasta não é um repositório git e não há `.gitignore` na raiz. Antes de um `git init`, ignore `bin/`, `obj/`,
`node_modules/`, `dist/` e `*.db`.
