# Repetidor: plano

Spec: `docs/superpowers/specs/2026-12-21-repetidor-design.md`. Execução direta na sessão, TDD, sem commits (a pasta
não é um repositório git).

1. `IRateLimitedHttpClient.SendManualAsync`: métodos `GET HEAD OPTIONS POST PUT PATCH DELETE`, sem redirecionamento.
2. `RepeaterTab` e `RepeaterExchange`, com `SchemaUpgrade` para bancos existentes (DDL gerado pelo próprio EF).
3. `Api/Endpoints/RepeaterEndpoints.cs`: rotas da spec. `PUT` e `send` recebem o rascunho; o banco guarda a versão
   mascarada e o envio usa a digitada.
4. Frontend: `core/repeater.ts`, `pages/repeater.page.ts`, botão no Inspector, item de navegação.
5. Validação no navegador com host `.test` e banco temporário; `AGENTS.md`.

Pontos que a spec não cobre e o código precisa tratar:

- Link ou `<link>` no Preview navegaria para o alvo fora do Scope Gate: são removidos antes de renderizar.
- `Accept-Encoding` não é repassado (o handler não descomprime).
- Header com quebra de linha é recusado.
- Marcas de máscara que bloqueiam o envio: `[REDACTED`, `•••`, `***@`.
