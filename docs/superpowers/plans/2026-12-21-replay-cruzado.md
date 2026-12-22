# Replay cruzado Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans. Steps use checkbox syntax.

**Goal:** reenviar automaticamente, só-leitura, cada rota `GET` autenticada com a outra conta e sem credencial.

**Spec:** `docs/superpowers/specs/2026-12-21-replay-cruzado-design.md`

## Global Constraints

- Só `GET` via `SendReadOnlyAsync`; URL com segredo de uso único não é repetida.
- Credencial de sessão só vai para a `SessionProfile.Origin` dela.
- A evidência dos replays traz só o caminho dos campos, nunca o valor.
- Não editar arquivos do Repetidor (outra sessão).

## Review Focus

- `/me`: a outra conta recebe os próprios dados com o mesmo schema → nenhum achado.
- Catálogo público que repete só `id`/`name`/`role` → nenhum achado.
- Mesma URL capturada em A e em B → um único replay anônimo.
- Exportar o achado anônimo → cURL sem `Authorization`.
- Rota `POST` autenticada → nenhum replay.

### Task 1: replay no AuthDiffInvestigator

**Files:** Modify `AuthDiffInvestigator.cs`, `EvidenceSanitizer.cs` (cURL), `AGENTS.md`; Test `ReplayCruzadoTests.cs`.

**Produces:** títulos `Cross-Account Data Access via Read-Only Replay (Account X vs Account Y)` (High) e
`Authenticated Data Returned Without Credentials via Read-Only Replay` (Critical), confiança High.
Veredito: ao menos um valor sensível igual em campo que não seja `id`, `name`, `role`, `roles` ou `permissions`.

- [ ] Escrever `ReplayCruzadoTests` (spec + Review Focus) e ver falhar
- [ ] Implementar
- [ ] `dotnet test backend/ScopeGuard.slnx` verde
- [ ] Atualizar `AGENTS.md`
