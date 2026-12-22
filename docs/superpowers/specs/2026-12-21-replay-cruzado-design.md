# Replay cruzado automático (A↔B e autenticado vs sem auth): desenho

Status: aguardando aprovação. Data: 2026-12-21.

## Intenção

Hoje o `AuthDiffInvestigator` já reenvia, só-leitura, a rota da Sessão A usando a credencial da Sessão B e compara.
Mas a verificação é de mão única (só A → B) e não há replay sem credencial nenhuma. Esta melhoria torna o teste de
autorização automático nas duas direções e acrescenta a checagem autenticado vs anônimo, usando o replay que já existe.

## Objetivos

- Para toda rota `GET` capturada sob uma sessão autenticada, reenviar automaticamente:
  - com a credencial da outra conta (A → B **e** B → A);
  - sem credencial nenhuma (autenticado vs sem auth).
- Comparar as respostas pela mesma lógica de diff já usada e abrir achado quando dados sensíveis coincidirem.

## Fora do escopo

- Qualquer método que não seja `GET`: continua tudo só-leitura, via `SendReadOnlyAsync`.
- Mudança no Scope Gate, na denylist ou no limitador de requisições.
- Replay de rotas com segredo de uso único (o guard `replayable` já barra).

## Como é hoje

No `AuthDiffInvestigator.InvestigateAsync`, o bloco 2 ("Read-only replay") só dispara quando
`ep.SourceSession == AccountA` e existe uma `SessionProfile` de `AccountB` para a origem. Reenvia com os headers de B e,
se `diff.HasAuthOverlap`, abre "Cross-Account Data Access via Read-Only Replay". Não há o caminho B → A nem o anônimo.

## Abordagem

Generalizar o bloco 2 para um laço sobre "perfis de replay" aplicáveis à rota, mantendo todas as travas atuais
(`replayable`, só `GET`, credencial só para a mesma origem, rate limit, escopo).

Para uma rota capturada sob a conta "dona" (A ou B):

1. **Conta oposta.** Se houver `SessionProfile` da outra conta para a origem, reenvia com a credencial dela.
   Achado: "Acesso entre contas via replay só-leitura (dona vs oposta)", severidade **High**, confiança por quão
   sensível é a coincidência — como hoje, agora nas duas direções.
2. **Sem credencial.** Reenvia sem nenhum header de sessão. Se a resposta anônima trouxer os mesmos valores sensíveis,
   a rota dispensa autenticação por completo. Achado: "Dados autenticados acessíveis sem credencial",
   severidade **Critical**, confiança **High** (o anônimo não depende de outra conta ter sido capturada).

O veredito de "vulnerável" continua sendo o do `IJsonAuthDiffService` (coincidência de valores sensíveis não-triviais),
que é o que evita falso positivo em recurso realmente público ou em schema igual com dados diferentes.

Cada perfil de replay faz no máximo uma requisição por rota elegível; o replay anônimo roda uma vez por rota
(deduplicado), independentemente de quantas sessões existam.

### Alternativa descartada

Um investigador novo só para o caminho anônimo: repetiria a montagem de contexto, a resolução de origem e as travas de
replay que já vivem aqui. Fica tudo no `AuthDiffInvestigator`, que é dono desse teste.

## Decidido com o usuário

- Replay nas duas direções (A → B e B → A) e replay sem credencial, de forma automática na análise.

## Escolhas minhas, sujeitas a correção

- Replay anônimo só em rota cuja captura veio de sessão autenticada (A ou B): é o que permite comparar "com auth" vs
  "sem auth". Rota capturada já sem auth não gera esse replay.
- Severidades acima; o replay anônimo é Critical por remover a autenticação inteira, acima do cruzado (High).
- A deduplicação de achados por `(investigador, URL, título)` do pipeline se mantém; os títulos já diferenciam os casos.

## Testes (xUnit, com cliente HTTP falso, sem rede)

- Rota da Sessão B, reenviada com credencial de A, devolvendo dados de B → abre o achado cruzado (direção nova).
- Rota autenticada, reenviada sem credencial, devolvendo os mesmos valores sensíveis → achado Critical de sem-auth.
- Resposta anônima sem coincidência sensível (recurso público) → nenhum achado.
- Credencial de uma origem nunca é enviada para outra (trava mantida).
- Rota com token de uso único → nenhum replay.
- Sessão da conta oposta ausente → caminho cruzado é pulado, anônimo ainda roda.

## Documentação

Atualizar o `AGENTS.md`: o investigador API1 passa a reenviar automaticamente A↔B e sem credencial, sempre só-leitura.
