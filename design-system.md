# Design system do ScopeGuard

Interface silenciosa para quem passa horas lendo rotas, JSON e código. Referências: Notion (organização, bordas
finas, respiro) e Linear (densidade e atalhos). Sem visual "hacker neon".

## Princípios

- **Cor carrega informação.** Azul indica ação e seleção; tons suaves indicam risco. O resto é neutro.
- **Camadas por superfície e borda.** Divisões de 1px. Sombra só no que flutua.
- **Severidade e confiança são eixos separados.** Um achado pode ser alto e apenas provável.
- **Texto técnico em monoespaçada.** URLs, JSON, headers, parâmetros e códigos de status.

## Arquivos

| Arquivo | Papel |
| --- | --- |
| [design-system/tokens.css](design-system/tokens.css) | Variáveis CSS dos dois temas. Fonte única dos valores |
| [design-system/theme.tailwind.css](design-system/theme.tailwind.css) | Mapeia os tokens para utilitários do Tailwind v4 |
| [frontend/src/styles.css](frontend/src/styles.css) | Classes compartilhadas (`.btn`, `.chip`, `.field`, `.tag`) |
| [frontend/src/app/shared/badges.ts](frontend/src/app/shared/badges.ts) | Severidade, confiança e método HTTP |

Para mudar um valor, edite `tokens.css`. Para o protótipo acompanhar, rode `python artifact/build.py`.

## Cores

### Neutros e acento

| Token | Utilitário | Claro | Escuro | Uso |
| --- | --- | --- | --- | --- |
| `--bg` | `bg-bg` | `#fafafa` | `#111113` | fundo geral, blocos de código |
| `--canvas` | `bg-canvas` | `#ffffff` | `#141416` | área de trabalho |
| `--sidebar` | `bg-sidebar` | `#f4f4f5` | `#18181b` | barra lateral |
| `--raised` | `bg-raised` | `#ffffff` | `#1c1c20` | painel de detalhe, modal |
| `--hover` | `bg-hover` | `#ededf0` | `#232328` | hover e item ativo |
| `--line` | `border-line` | `#e4e4e7` | `#27272a` | divisórias |
| `--line-strong` | `border-line-strong` | `#cfcfd5` | `#3b3b41` | títulos de seção, botões, campos |
| `--text` | `text-ink` | `#18181b` | `#ececee` | texto principal |
| `--text-2` | `text-ink-2` | `#4a4a52` | `#bcbcc3` | texto secundário |
| `--text-3` | `text-ink-3` | `#66666e` | `#94949d` | metadados |
| `--accent` | `text-accent` | `#1f57d6` | `#7ba6f7` | links, filtro ativo, progresso |
| `--accent-solid` | `bg-accent-solid` | `#2563eb` | `#2563eb` | botão primário |
| `--accent-soft` | `bg-accent-soft` | `#edf2fd` | `#172238` | seleção |

### Semânticas

Sempre em par: fundo suave e texto.

| Par | Claro (fundo / texto) | Escuro (fundo / texto) | Uso |
| --- | --- | --- | --- |
| `crit` | `#fbeaea` / `#962f2f` | `#2e1b1c` / `#eca3a3` | crítico, bloqueado, campo repetido entre contas |
| `high` | `#fbeddf` / `#8a430d` | `#2d2116` / `#e6ae77` | alto, parâmetro de risco |
| `med` | `#f7f0d5` / `#6e5506` | `#2a2512` / `#d8c477` | médio, campo diferente, avisos |
| `low` | `#eceff3` / `#475569` | `#20242b` / `#aab6c8` | baixo, informativo, neutro |
| `ok` | `#e6f1eb` / `#2d6449` | `#172620` / `#90c5a9` | em escopo |

### Temas

O padrão segue o sistema (`prefers-color-scheme`). O botão **Tema** define `data-theme="light"` ou `"dark"` na raiz.
A escolha é salva no `localStorage`, na chave `sg.theme`.
Só `light` e `dark` são aceitos; outro valor é apagado e vale o tema do sistema.

## Tipografia

- Interface: **Geist** (`font-sans`).
- Dados técnicos: **JetBrains Mono** (`font-mono`), com números tabulares e sem ligaduras.
- As duas vêm de `@fontsource`, sem CDN.

| Utilitário | Tamanho | Uso |
| --- | --- | --- |
| `text-2xl` | 26px | reservado para relatórios |
| `text-xl` | 20px | título de tela |
| `text-lg` | 15px | título de seção e de detalhe |
| `text-base` | 13px | base da interface |
| `text-sm` | 12px | metadados, código |
| `text-xs` | 11px | tags, atalhos |

Pesos: 400 para texto, 500 para item ativo e tags, 600 para títulos.

## Espaçamento e forma

- Grade de 4px, com a escala padrão do Tailwind.
- Linhas de lista e árvore com no mínimo 32px (`min-h-8`).
- Raios: 4px em tags, 6px em botões, campos e itens, 10px em modais.
- Sombra: apenas `shadow-pop`.

## Componentes

### Classes compartilhadas

| Classe | Uso |
| --- | --- |
| `.btn` | ação secundária |
| `.btn .btn-primary` | ação principal; uma por área |
| `.chip` | filtro que liga e desliga, com `aria-pressed` |
| `.field` | campo e seletor |
| `.tag` | rótulo curto; combine com um par semântico, como `bg-ok-bg text-ok` |
| `.page` | coluna de leitura centralizada |
| `.section-title` | título com divisória |

```html
<button type="button" class="btn btn-primary">Criar projeto</button>
<button type="button" class="chip" [attr.aria-pressed]="riskOnly()">Parâmetro de risco</button>
<span class="tag bg-crit-bg text-crit">bloquear</span>
```

### Severidade

`<sg-severity [level]="finding.severity" />`

| API | Rótulo | Par |
| --- | --- | --- |
| `Critical` | Crítico | `crit` |
| `High` | Alto | `high` |
| `Medium` | Médio | `med` |
| `Low` | Baixo | `low` |
| `Info` | Info | `low` |

### Confiança

`<sg-confidence [value]="finding.confidence" />`. Usa forma, para não competir com a severidade.

| API | Rótulo | Círculo |
| --- | --- | --- |
| `Confirmed` | Confirmado | cheio |
| `High`, `Medium` | Provável | meio |
| `Low` | Informativo | vazio |

### Método HTTP

`<sg-method [method]="route.method" />`. Só o texto é colorido, em largura fixa para alinhar colunas.
`GET` acento, `POST` ok, `PUT` e `PATCH` med, `DELETE` crit.

## Layout

```
+-----------+---------------------------------------+
| Projeto   |                                       |
| Buscar    |                                       |
| Navegação |            área da tela               |
|           |                                       |
| Scope Gate|                                       |
+-----------+---------------------------------------+
  240px (recolhida: 56px)
```

| Tela | Estrutura |
| --- | --- |
| Recon & Rotas | cabeçalho fixo com progresso e filtros; árvore por host |
| Auth Diff | uma coluna de JSON por sessão; painel de achados à direita |
| Findings | lista por categoria OWASP; detalhe à direita |
| Escopo | coluna única com regras, limite e teste de URL |
| Sessões, Overview, Baseline | coluna única |

Os painéis laterais passam para baixo em telas menores que 1024px. A barra lateral não recolhe sozinha.

O **Scope Gate** fica sempre visível na barra lateral, com os hosts liberados e o limite de requisições. O ponto
fica vermelho quando nada está liberado.

## Teclado

| Tecla | Ação |
| --- | --- |
| `Ctrl K` / `⌘ K` | busca de telas |
| `↑` `↓` `Enter` | escolher na busca |
| `[` | recolher a barra lateral |
| `Esc` | fechar a busca ou o detalhe do achado |

## Acessibilidade

- Os pares de texto e fundo foram medidos nos dois temas e passam em WCAG AA (mínimo de 4,87:1 no claro e
  5,20:1 no escuro). O contraste das bordas não foi medido.
- Foco visível com contorno de 2px na cor de acento.
- Estado não depende só de cor: severidade tem rótulo, confiança tem forma e rótulo.
- Filtros usam `aria-pressed`, grupos usam `aria-expanded` e a busca usa `<dialog>` nativo.

## Escrita

- Português do Brasil, frases curtas, sem caixa alta em rótulos.
- O botão diz o que faz: "Rodar análise", "Copiar Markdown".
- Tela vazia indica o próximo passo. Erro diz o que houve e como resolver.
