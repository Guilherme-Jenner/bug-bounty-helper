# Repetidor: desenho

Status: aguardando aprovação. Data: 2026-12-21.

## Intenção

Repetir uma requisição capturada sem sair do ScopeGuard, editar o que for preciso, ler a resposta e guardar o
resultado como prova. É a primeira entrega do pacote; testes prontos por achado e extensão vêm depois, sobre esta base.

## Objetivos

- Botão "Enviar ao Repetidor" no detalhe da rota (Inspector), que cria uma aba e abre a tela `/repetidor`.
- Uma aba por requisição, com método, URL, headers, corpo e sessão (A, B ou sem auth) editáveis.
- Resposta em Raw (JSON formatado) e, se for HTML, em Preview.
- Abas e histórico persistidos no SQLite.

## Fora do escopo

- Envio em lote, em laço ou agendado: cada clique em Enviar faz uma requisição.
- Mudança no scanner: ele continua só com `GET`, `HEAD` e `OPTIONS`.
- Contornar o escopo ou a denylist fixa.

## Abordagens

- **Banco local (escolhida):** abas e histórico sobrevivem ao recarregamento e servem de prova. Custo: tabelas novas e
  mais corpos de resposta em claro no SQLite.
- **Só na memória:** mais simples e nada gravado, mas perde tudo ao recarregar.

## Decidido com o usuário

- Métodos que alteram estado podem ser enviados, com confirmação a cada envio.
- Abas dentro do módulo, botão no detalhe da rota, Raw e Preview.
- Persistência no banco local.

## Backend

Entidades: `RepeaterTab` (projeto, nome, método, URL, headers, corpo, sessão, datas) e `RepeaterExchange` (aba, retrato
da requisição, status, headers e corpo da resposta, duração, data). Apagar a aba apaga o histórico; apagar o projeto
apaga as abas. `EnsureCreated` não altera um banco existente, então as tabelas entram com `CREATE TABLE IF NOT EXISTS`.

| Rota | Uso |
| --- | --- |
| `GET /api/projects/{id}/repeater` | listar abas |
| `POST /api/projects/{id}/repeater` | criar aba a partir de `endpointId` |
| `PUT /api/repeater/{tabId}` | salvar edição |
| `DELETE /api/repeater/{tabId}` | fechar aba |
| `POST /api/repeater/{tabId}/send` | enviar uma vez |
| `GET /api/repeater/{tabId}/history` | histórico |

Envio:

- Novo método `SendManualAsync` no cliente HTTP, usado só pelo Repetidor. Reaproveita Scope Gate, limitador do projeto
  e teto de 5 MB. `SendReadOnlyAsync` não muda.
- Métodos aceitos: `GET`, `HEAD`, `OPTIONS`, `POST`, `PUT`, `PATCH`, `DELETE`.
- Método fora de leitura, ou URL com segredo de uso único, exige `confirmed: true`. Sem isso o backend recusa com 409 e
  o motivo. A regra fica no backend, não só na tela.
- Redirecionamentos não são seguidos: o 3xx aparece como resposta.
- Continuam proibidos `Host`, `Content-Length`, `Transfer-Encoding`, `Connection` e os headers de troca de método.
  `Content-Type` passa a valer, aplicado ao corpo.

## Credenciais e dados pessoais

- A sessão escolhida é aplicada no backend e só se `SessionProfile.Origin` for a origem da URL. Sem sessão para a
  origem, o envio é recusado com uma mensagem clara.
- Headers de credencial não são editáveis na aba; vêm da sessão.
- A requisição salva passa pelas regras do `CaptureSanitizer`. Um segredo digitado no corpo é usado no envio, mas fica
  mascarado no banco e precisa ser digitado de novo depois de recarregar.
- Corpo ou URL com `[REDACTED]` ou `••••` não é enviado: a tela pede para preencher o valor.
- A resposta exibida usa as máscaras de `UiEndpoints`, tanto em Raw quanto em Preview. "Raw" é o corpo completo,
  com dados sensíveis mascarados.

## Interface

- Item "Repetidor" na navegação. Abas no topo, com fechar; requisição à esquerda, resposta à direita, empilhadas em tela
  estreita. O histórico da aba permite reabrir um envio anterior.
- Aviso de escopo pela consulta a `/api/scope/{id}/check`, como no resto do sistema.
- Confirmação mostra método, URL e sessão antes de enviar.
- Preview em `iframe` com `sandbox=""` e `srcdoc`, com CSP `default-src 'none'; style-src 'unsafe-inline'; img-src data:`:
  sem scripts, formulários ou recursos externos.
- Tokens do design system, WCAG AA, foco visível e navegação das abas por teclado.

## Escolhas minhas, sujeitas a correção

- Histórico limitado aos 20 envios mais recentes por aba.
- Corpo gravado até 1 milhão de caracteres, o mesmo teto das capturas.
- Envio manual não cria nem altera rota capturada.

## Testes

- Fora do escopo e na denylist: recusado sem tráfego.
- Método de escrita sem `confirmed`: 409 sem tráfego; com `confirmed`: exatamente um envio.
- Credencial de uma origem não vai para outra.
- Valor mascarado bloqueia o envio.
- Respostas da API saem mascaradas; segredo do corpo não chega ao banco.
- Banco antigo ganha as tabelas sem perder dados.
- `SendReadOnlyAsync` continua recusando métodos de escrita.
- Frontend: abas, confirmação e isolamento do Preview. Validação manual com host `.test` e banco temporário.

## Documentação

Atualizar o `AGENTS.md`: a regra de só leitura passa a valer para o scanner, com o Repetidor como exceção manual e
confirmada; incluir as rotas novas e revisar a pendência 3.
