# ScopeGuard

Aplicativo local de auditoria de segurança para web e APIs, de apoio a programas de Bug Bounty autorizado.
Você define o escopo, captura tráfego via extensão DevTools ou importa arquivos `.har`, roda investigadores
determinísticos (sem LLM) e exporta relatórios em Markdown sanitizado.

> Use somente em alvos para os quais você tem autorização explícita.

## Requisitos

- .NET SDK 10
- Node.js 24 e npm
- Python 3 (opcional, apenas para o protótipo estático em `artifact/`)

## Como rodar

Em um terminal, a API (`http://localhost:5037`):

```powershell
dotnet run --project backend/src/ScopeGuard.Api --launch-profile http
```

Em outro, a interface (`http://localhost:4200`, com proxy de `/api` para a API):

```powershell
npm --prefix frontend install
npm --prefix frontend start
```

### Extensão do Chrome (captura passiva)

Para habilitar `POST /api/capture/extension`, configure no `backend/src/ScopeGuard.Api/appsettings.Development.json` (ou variáveis de ambiente):

```json
{
  "ScopeGuard": {
    "AllowedOrigins": [
      "http://localhost:4200",
      "http://127.0.0.1:4200",
      "chrome-extension://<ID_DA_EXTENSAO>"
    ],
    "CaptureToken": "<TOKEN_COM_16_OU_MAIS_CARACTERES>"
  }
}
```

A extensão captura passivamente todos os métodos HTTP em escopo (incluindo `DELETE` e rotas como `/delete`), enquanto o scanner automático permanece restrito a `GET`, `HEAD` e `OPTIONS`.

## Fluxo de uso

1. Crie um projeto.
2. Em **Escopo**, adicione os hosts autorizados (`api.alvo.com`, `*.alvo.com`, `api.alvo.com:8443` ou `api.alvo.com/v2`) e o limite global de requisições (1 a 30 req/s).
3. Em **Sessões & Import**, importe `.har` ou capture pela extensão DevTools por sessão (`Conta A`, `Conta B`, `Sem auth`).
4. Em **Recon & Rotas**, filtre e ordene por **Nome** ou **Tempo** (crescente/decrescente) e rode a análise.
5. Abra uma rota no **Inspector** para comparar respostas entre sessões ou envie para o **Repetidor** (com formatação JSON e anexo binário em `multipart/form-data`).
6. Em **Findings**, revise a evidência e exporte o Markdown (com máscaras aplicadas na geração de relatórios).

## Investigadores incluídos

Todos são determinísticos e implementam `IVulnerabilityInvestigator` (registrados em `backend/src/ScopeGuard.Api/Program.cs`):

- `API1-AuthDiff` — replay cruzado de autorização (A→B, B→A e unauth)
- `API2-JwtAndSession` — JWT e atributos de cookies/sessão
- `API3-ExcessiveDataExposure` — exposição excessiva em respostas JSON
- `A02-TransportAndHeaders` — HTTPS/HSTS e headers de transporte
- `A02-CspAndFraming` — CSP e proteção contra clickjacking
- `A03-InputSurface` — superfície de entrada/parâmetros
- `A05-ExposedSurface` — rotas/arquivos e configurações expostas
- `A05-CacheControl` — headers de cache em respostas sensíveis
- `A06-ClientAndWordPress` — componentes e superfície WordPress
- `A06-Fingerprinting` — versões e mensagens de erro verbosas
- `A08-ClientSource` — análise estática do código-fonte do cliente

## Testes e build

```powershell
dotnet test backend/ScopeGuard.slnx
npm --prefix frontend test -- --watch=false
npm --prefix frontend run build
```

## Estrutura

| Caminho | Conteúdo |
| --- | --- |
| `backend/` | API .NET 10 em camadas (`Api`, `Application`, `Domain`, `Infrastructure`), SQLite e testes xUnit |
| `frontend/` | Aplicativo Angular 22 com Tailwind CSS v4 |
| `extension/` | Extensão Chrome/Edge DevTools para captura passiva e inspeção read-only do DOM |
| `design-system/` | `tokens.css` e `theme.tailwind.css` |
| `artifact/` | Protótipo estático com dados fictícios (`python artifact/build.py`) |
| `design-system.md` | Diretrizes visuais |
| `AGENTS.md` | Contexto e regras do repositório |

## Segurança e limitações

- **Banco local:** `scopeguard.db` guarda capturas e requisições do Repetidor sem máscara para não quebrar o fluxo de auditoria. As máscaras são aplicadas nos achados e na exportação de relatórios Markdown. Nunca compartilhe o `.db`.
- **Autenticação local:** a API aceita apenas `localhost`, `127.0.0.1` e `[::1]`. Não exponha na rede.
- **Serviço externo:** o investigador de componentes consulta `api.osv.dev` com nomes e versões de bibliotecas.
- **Dependência:** `SQLitePCLRaw.lib.e_sqlite3` 2.1.11 gera alerta `NU1903` ([GHSA-2m69-gcr7-jv3q](https://github.com/advisories/GHSA-2m69-gcr7-jv3q)).

## Licença

Distribuído sob a licença **Apache License 2.0**. Veja [LICENSE](LICENSE).
