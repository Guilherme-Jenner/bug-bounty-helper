'use strict';
const $ = (s, r = document) => r.querySelector(s);
const esc = v => String(v).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const ico = d => `<svg class="ico" viewBox="0 0 16 16" aria-hidden="true"><path d="${d}"/></svg>`;

/* ---------- dados de exemplo ---------- */
const NAV = [
  ['overview', 'Overview', 'M2 2h5v5H2zM9 2h5v5H9zM2 9h5v5H2zM9 9h5v5H9z'],
  ['recon', 'Recon & Rotas', 'M4 3v10M4 5h4M4 10h4M10 3.500h4v3h-4zM10 8.500h4v3h-4z'],
  ['sessoes', 'Sessões & Import (.har)', 'M8 2v8M5 7l3 3 3-3M2 11v3h12v-3'],
  ['findings', 'Findings', 'M4 14V2M4 3h8l-2 3 2 3H4'],
  ['baseline', 'Baseline (Diff)', 'M5 2v12M11 2v12M2 5h6M8 11h6'],
  ['escopo', 'Configurações de Escopo', 'M8 2l5 2v4c0 3-2 5-5 6-3-1-5-3-5-6V4z']
];
const R = (id, host, method, path, status, stack, params = [], plugins = []) => ({id, host, method, path, status, stack, params, plugins});
const ROUTES = [
  R('r1','api.alvo.com','GET','/v1/users/{id}',200,'REST',[['id',1],['expand',0]]),
  R('r2','api.alvo.com','PATCH','/v1/users/{id}',200,'REST',[['role',1]]),
  R('r3','api.alvo.com','DELETE','/v1/sessions/{sid}',204,'REST',[['sid',0]]),
  R('r4','api.alvo.com','POST','/graphql',200,'GraphQL',[['query',0]]),
  R('r5','blog.alvo.com','GET','/wp-json/wp/v2/users',200,'WordPress',[['per_page',0]],[['exemplo-forms','4.2.1','aviso EX-001'],['exemplo-cache','1.9.0','']]),
  R('r6','blog.alvo.com','POST','/wp-admin/admin-ajax.php',200,'WordPress',[['action',0],['file',1]]),
  R('r7','app.alvo.com','GET','/redirect',302,'REST',[['next',1]]),
  R('r8','app.alvo.com','GET','/assets/main.js',200,'REST')
];
const F = (id, cat, sev, conf, title, method, url, evidence, impact, steps) => ({id, cat, sev, conf, title, method, url, evidence, impact, steps});
const FINDINGS = [
  F('f1','API1:2023 Broken Object Level Authorization','critical','confirmed','Sessão B lê o perfil completo do usuário da Sessão A','GET','https://api.alvo.com/v1/users/1042',
    'GET /v1/users/1042\nAuthorization: Bearer ••••••••[sessão B]\n\nHTTP/1.1 200 OK\n{ "id": 1042, "email": "a***@exemplo.test" }',
    'Qualquer usuário autenticado lê dados pessoais de outra conta.',['Autenticar com duas contas de teste próprias, A e B.','Com o token de B, pedir o perfil de A.','Comparar com a resposta obtida por A.']),
  F('f2','A05:2021 Security Misconfiguration','medium','likely','CORS reflete a origem enviada e permite credenciais','GET','https://api.alvo.com/v1/users/1042',
    'Origin: https://origem-teste.example\n\nAccess-Control-Allow-Origin: https://origem-teste.example\nAccess-Control-Allow-Credentials: true',
    'Se a sessão usar cookie, outra origem pode ler a resposta. Falta confirmar o tipo de sessão.',['Enviar a requisição com um cabeçalho Origin arbitrário.','Verificar os cabeçalhos Access-Control na resposta.']),
  F('f3','A06:2021 Vulnerable and Outdated Components (WordPress)','high','likely','Plugin exemplo-forms 4.2.1 consta em aviso de segurança','GET','https://blog.alvo.com/wp-content/plugins/exemplo-forms/readme.txt',
    'Stable tag: 4.2.1\nAviso correlacionado: EX-001 (exemplo), corrigido em 4.2.3',
    'A versão indica exposição, mas a falha não foi reproduzida.',['Ler a versão publicada no readme do plugin.','Conferir o aviso e a versão corrigida.']),
  F('f4','A06:2021 Vulnerable and Outdated Components (WordPress)','low','info','Listagem pública de autores via REST','GET','https://blog.alvo.com/wp-json/wp/v2/users',
    '[{ "id": 1, "slug": "editor" }]','Revela nomes de usuário. Muitos programas consideram informativo.',['Acessar a rota sem autenticação.'])
];
const SEV = {critical:'Crítico', high:'Alto', medium:'Médio', low:'Baixo'};
const CONF = {confirmed:'Confirmado', likely:'Provável', info:'Informativo'};
const sevB = s => `<span class="badge ${s}">${SEV[s]}</span>`;
const confB = c => `<span class="conf ${c}"><i aria-hidden="true"></i>${CONF[c]}</span>`;

/* ---------- estado ---------- */
const S = {mode:'app', screen:'recon', methods:new Set(), stacks:new Set(), risk:false, closed:new Set(), done:214, running:true,
  route:'r1', showVol:false, tab:'client', finding:'f1', retest:{}, notice:'', imported:'',
  allow:['*.alvo.com'], deny:['/logout','/checkout'], rates:[['blog.alvo.com',2]], rate:5, probe:'https://api.alvo.com/v1/users', err:'', tick:3};

function evaluate(raw){
  let u; try{u = new URL(raw)}catch{return {ok:false, why:'URL inválida'}}
  if(!/^https?:$/.test(u.protocol)) return {ok:false, why:'só http e https'};
  const host = u.hostname.toLowerCase().replace(/\.$/,'');
  const hit = S.allow.find(p => p.startsWith('*.') ? host.endsWith(p.slice(1)) : host === p);
  if(!hit) return {ok:false, why:'host fora da allowlist'};
  let path; try{path = decodeURIComponent(u.pathname)}catch{return {ok:false, why:'caminho mal codificado'}}
  path = path.toLowerCase().replace(/\/{2,}/g,'/');
  const block = S.deny.find(d => {const r = d.replace(/\/+$/,''); return r && (path === r || path.startsWith(r + '/'))});
  if(block) return {ok:false, why:'rota protegida por ' + block};
  const own = S.rates.find(r => r[0] === host);
  return {ok:true, why:`permitida por ${hit}, até ${own ? own[1] : S.rate} req/s`};
}

/* ---------- shell ---------- */
function renderNav(){
  const cur = S.screen === 'inspecao' ? 'recon' : S.screen;
  $('#nav').innerHTML = NAV.map(([id,label,d]) => `<button id="nav-${id}" data-go="${id}" title="${esc(label)}" ${id===cur?'aria-current="page"':''}>${ico(d)}<span class="txt trunc">${esc(label)}</span></button>`).join('');
}
function renderGate(){
  const on = S.allow.length > 0, n = Math.min(S.rate, 10);
  const used = S.running && on ? Math.min(S.tick, n) : 0;
  $('#gate').innerHTML = `<span class="dot ${on?'':'off'}"></span><span class="txt"><b>Scope Gate</b><small class="mono trunc">${esc(S.allow.join(', ') || 'nada liberado')}</small><small class="mono">${used} de ${S.rate} req/s</small><span class="meter">${Array.from({length:n},(_,i)=>`<i class="${i<used?'on':''}"></i>`).join('')}</span></span>`;
  $('#gate').setAttribute('aria-label', 'Scope Gate, abrir configurações de escopo');
}

/* ---------- telas ---------- */
const chip = (kind, v, on, label = v) => `<button class="chip" id="chip-${kind}-${v}" data-chip="${kind}:${v}" aria-pressed="${on}">${label}</button>`;
const SCREENS = {
recon(){
  const rows = ROUTES.filter(r => (!S.methods.size || S.methods.has(r.method)) && (!S.stacks.size || S.stacks.has(r.stack)) && (!S.risk || r.params.some(p => p[1])));
  const hosts = [...new Set(rows.map(r => r.host))];
  const tree = hosts.map(h => {
    const list = rows.filter(r => r.host === h), shut = S.closed.has(h);
    return `<button class="tree-row host" id="host-${h}" data-host="${h}" aria-expanded="${!shut}"><span class="tw">${shut?'▸':'▾'}</span><span class="mono grow">${h}</span><span class="badge okb">em escopo</span><span class="muted">${list.length} rotas</span></button>` +
      (shut ? '' : list.map(r => `<button class="tree-row route" id="route-${r.id}" data-route="${r.id}"><span class="m ${r.method}">${r.method}</span><span class="path grow trunc">${esc(r.path)}</span><span class="params">${r.params.map(([n,risk]) => `<code class="badge ${risk?'high':'low'}" title="${risk?'parâmetro de risco':'parâmetro'}">${n}</code>`).join(' ')}</span><span class="stack">${r.stack}</span><span class="st">${r.status}</span></button>` +
        r.plugins.map(([slug,v,adv]) => `<div class="tree-row leaf"><span class="mono grow">${slug} ${v}</span>${adv?`<span class="badge medium">${adv}</span>`:''}</div>`).join('')).join(''));
  }).join('');
  return `<div class="head"><div class="row"><h1 class="grow">Recon &amp; Rotas</h1><span class="muted mono" id="progress">${S.done} / 320</span><button class="btn" id="run">${S.running?'Pausar':S.done>=320?'Rodar de novo':'Continuar recon'}</button></div>
    <div class="bar"><i id="pbar" style="width:${S.done/3.2}%"></i></div>
    <div class="row">${['GET','POST','PATCH','DELETE'].map(m=>chip('method',m,S.methods.has(m))).join('')}<span class="sep"></span>${['WordPress','REST','GraphQL'].map(m=>chip('stack',m,S.stacks.has(m))).join('')}<span class="sep"></span>${chip('risk','1',S.risk,'Parâmetro de risco')}</div></div>
    ${tree || '<p class="empty">Nenhuma rota com esses filtros. Desmarque um filtro para ver mais.</p>'}`;
},
inspecao(){
  const r = ROUTES.find(x => x.id === S.route);
  const head = `<div class="head"><div class="row"><button class="btn" data-go="recon">Voltar</button><span class="m ${r.method}">${r.method}</span><h1 class="mono grow trunc">${esc(r.host + r.path)}</h1></div></div>`;
  if(r.id !== 'r1') return head + `<p class="empty">O protótipo só tem comparação de sessões para <button class="btn" data-route="r1">GET /v1/users/{id}</button></p>`;
  const col = (name, status, lines) => `<div class="col"><h3>${name}<span class="mono muted">${status}</span></h3><pre tabindex="0">${lines.map(([t,c]) => c==='vol' && !S.showVol ? '' : `<span class="${c||''}">${esc(t)}</span>`).join('')}</pre></div>`;
  const body = (who, leak) => [['{'],['  "id": 1042,'],['  "name": "Conta de teste A",'],['  "email": "a***@exemplo.test",',leak],['  "phone": "+55 11 ••••-0142",',leak],[`  "viewer": "${who}",`,'chg'],[`  "requestId": "req_${who}91",`,'vol'],[`  "serverTime": "14:02:1${who.length}",`,'vol'],['  "etag": "W/•••",','vol'],['  "plan": "pro"'],['}']];
  const tabs = {client:[['localStorage','auth.token é lido em main.js, linha 214. Um XSS teria acesso ao token.'],['Chave no código','mapsApiKey: "AIza••••••••" (mascarada). Conferir restrição por domínio.'],['Source map','main.js.map está publicado.']],
    wp:[['exemplo-forms 4.2.1','Aviso EX-001 (exemplo), corrigido em 4.2.3. Detectado em blog.alvo.com.'],['exemplo-cache 1.9.0','Nenhum aviso correlacionado.'],['Core','Versão não exposta.']]};
  return `<div class="split"><div class="grow">${head}<div class="pad row"><span class="badge critical">2 campos vazaram</span><span class="badge medium">1 campo diferente</span><button class="badge low" id="vol" aria-expanded="${S.showVol}">3 campos voláteis ignorados (${S.showVol?'ocultar':'mostrar'})</button></div>
    <div class="cols">${col('Sessão A (dona)',200,body('a',''))}${col('Sessão B',200,body('bb','leak'))}${col('Sem auth',401,[['{'],['  "error": "unauthorized"'],['}']])}</div>
    <p class="pad soft">Vermelho marca dado da conta A entregue à Sessão B. Ocre marca diferença sem vazamento. <button class="btn" data-finding="f1">Abrir o achado</button></p></div>
    <aside class="aside"><div class="seg" role="group" aria-label="Painel lateral">${[['client','Client Source'],['wp','WordPress']].map(([k,l])=>`<button id="tab-${k}" data-tab="${k}" aria-pressed="${S.tab===k}">${l}</button>`).join('')}</div>${tabs[S.tab].map(([t,d])=>`<section><h3 class="mono">${t}</h3><p>${d}</p></section>`).join('')}</aside></div>`;
},
findings(){
  const groups = [...new Set(FINDINGS.map(f => f.cat))].sort();
  const f = FINDINGS.find(x => x.id === S.finding);
  return `<div class="split"><div class="grow screen"><div class="pad"><h1>Findings</h1><p class="soft">Agrupados por categoria OWASP. A cor indica severidade e o círculo indica confiança.</p>
    ${groups.map(g => `<div class="group"><h3>${g}</h3><span class="muted">${FINDINGS.filter(x=>x.cat===g).length}</span></div>` + FINDINGS.filter(x=>x.cat===g).map(x => `<button class="frow" id="find-${x.id}" data-finding="${x.id}" aria-current="${x.id===S.finding}"><span class="sev">${sevB(x.sev)}</span><span class="grow">${esc(x.title)}</span><span class="c">${confB(x.conf)}</span></button>`).join('')).join('')}</div></div>
    ${f ? `<aside class="drawer" aria-label="Detalhe do achado"><div class="row">${sevB(f.sev)}${confB(f.conf)}<span class="grow"></span><button class="btn" id="close-drawer">Fechar</button></div><h2>${esc(f.title)}</h2><code class="soft" style="overflow-wrap:anywhere">${f.method} ${esc(f.url)}</code>
    <pre class="code" tabindex="0">${esc(f.evidence)}</pre><p>${esc(f.impact)}</p>
    <div class="row"><button class="btn" id="retest" ${S.retest[f.id]==='run'?'disabled':''}>${S.retest[f.id]==='run'?'Re-testando…':'Re-testar investigador'}</button><button class="btn primary" id="copy-md">Copiar Markdown (HackerOne/Bugcrowd)</button></div>
    <p class="muted" role="status">${S.retest[f.id]==='ok'?'Re-teste simulado concluído: mesmo resultado.':''} ${esc(S.notice)}</p>${S.md?`<pre class="code" tabindex="0">${esc(S.md)}</pre>`:''}</aside>` : ''}</div>`;
},
escopo(){
  const list = (key, hint) => S[key].map((v,i) => `<div class="rule"><span class="badge ${key==='allow'?'okb':'critical'}">${key==='allow'?'permitir':'bloquear'}</span><code>${esc(v)}</code><button class="x" data-del="${key}:${i}" aria-label="Remover ${esc(v)}">Remover</button></div>`).join('') + `<input class="add" id="add-${key}" data-add="${key}" placeholder="+ ${hint} e Enter" aria-label="Nova regra: ${hint}" autocomplete="off">`;
  const v = evaluate(S.probe);
  return `<div class="doc"><h1>Escopo do projeto</h1><p class="sub">A denylist vence a allowlist. Fora da allowlist, nada é enviado.</p>
    <p class="verdict critical" role="alert" ${S.err?'':'hidden'}>${esc(S.err)}</p>
    <h2>Allowlist</h2>${list('allow','*.alvo.com')}
    <h2>Denylist (rotas protegidas)</h2>${list('deny','/logout')}
    <h2>Rate limit por host</h2><div class="rule"><span class="grow">Padrão</span><input class="field" type="number" id="rate" min="1" max="50" value="${S.rate}" aria-label="Requisições por segundo, padrão"><span class="muted">req/s</span></div>
    ${S.rates.map(([h,n],i)=>`<div class="rule"><code>${esc(h)}</code><span class="mono">${n} req/s</span><button class="x" data-del="rates:${i}" aria-label="Remover limite de ${esc(h)}">Remover</button></div>`).join('')}
    <input class="add" id="add-rates" data-add="rates" placeholder="+ host.alvo.com 2 e Enter" aria-label="Novo limite: host e req/s" autocomplete="off">
    <h2>Testar uma URL</h2><p class="sub">Confira a decisão do Scope Gate antes de rodar o recon.</p>
    <input class="field" id="probe" value="${esc(S.probe)}" aria-label="URL para testar" autocomplete="off" style="margin-top:8px">
    <p class="verdict ${v.ok?'okb':'critical'}" id="verdict" role="status">${v.ok?'Em escopo':'Bloqueada'}: ${esc(v.why)}</p></div>`;
},
overview(){
  return `<div class="doc"><h1>Overview</h1><p class="sub">Programa Alvo (exemplo). Esta tela está fora das cinco pedidas e serve de ponto de partida.</p>
  <h2>Precisa de você</h2>${FINDINGS.slice(0,3).map(f=>`<button class="frow" data-finding="${f.id}"><span class="sev">${sevB(f.sev)}</span><span class="grow">${esc(f.title)}</span><span class="c">${confB(f.conf)}</span></button>`).join('')}
  <h2>Cobertura</h2><div class="rule"><span class="grow">Requisições do recon</span><span class="mono">${S.done} / 320</span></div><div class="rule"><span class="grow">Rotas mapeadas</span><span class="mono">${ROUTES.length}</span></div><div class="rule"><span class="grow">Sessões de teste</span><span class="mono">2</span></div></div>`;
},
sessoes(){
  return `<div class="doc"><h1>Sessões &amp; Import</h1><p class="sub">Use somente contas de teste suas.</p>
  <h2>Sessões</h2><div class="rule"><code>Sessão A</code><span class="muted">Bearer ••••••••</span></div><div class="rule"><code>Sessão B</code><span class="muted">Bearer ••••••••</span></div>
  <h2>Importar .har</h2><p class="sub">No protótipo, o arquivo não é lido nem enviado. No app, tokens devem ser mascarados antes de gravar.</p><p style="margin-top:8px"><input type="file" id="har" accept=".har" aria-label="Arquivo .har"></p><p class="muted" role="status">${esc(S.imported)}</p></div>`;
},
baseline(){
  return `<div class="doc"><h1>Baseline (Diff)</h1><p class="sub">Mudanças desde a execução anterior (exemplo).</p>
  <h2>Rotas</h2><div class="rule"><span class="badge okb">nova</span><code>POST api.alvo.com/graphql</code></div><div class="rule"><span class="badge medium">mudou</span><code>GET blog.alvo.com/wp-json/wp/v2/users, 401 para 200</code></div><div class="rule"><span class="badge low">removida</span><code>GET app.alvo.com/debug</code></div></div>`;
}};

function render(){
  const focus = document.activeElement?.id, scroller = $('#screen'), top = scroller.scrollTop;
  scroller.innerHTML = SCREENS[S.screen]();
  scroller.scrollTop = top;
  renderNav(); renderGate();
  if(focus) document.getElementById(focus)?.focus({preventScroll:true});
}
function go(screen){
  if(!SCREENS[screen]) return;
  S.screen = screen; S.notice = ''; S.md = ''; S.err = '';
  setMode('app'); render(); $('#screen').scrollTop = 0;
  try{history.replaceState(null,'','#'+screen)}catch{}
}
function setMode(m){
  S.mode = m;
  for(const k of ['app','ds','code']){ $('#v-'+k).hidden = k !== m; $('#t-'+k).setAttribute('aria-pressed', k === m); }
}

/* ---------- design system ---------- */
const TOKENS = ['bg','canvas','sidebar','raised','hover','line','text','text-2','text-3','accent','accent-solid','accent-soft','crit','crit-bg','high','high-bg','med','med-bg','low','low-bg','ok','ok-bg'];
function renderDS(){
  const cs = getComputedStyle(document.documentElement);
  const tbl = (head, rows) => `<div class="scroll-x"><table><thead><tr>${head.map(h=>`<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.map(r=>`<tr>${r.map(c=>`<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
  $('#ds').innerHTML = `<div class="doc"><h1>Design system</h1><p class="sub">Interface silenciosa para horas de leitura. Cor só aparece quando carrega informação: azul para ação e controle, tons suaves para risco.</p>
  <h2>Cores do tema atual</h2><p class="sub">Use "Alternar tema" para ver o outro. Os pares de texto e fundo passam em WCAG AA nos dois temas.</p>
  ${tbl(['Token','Valor'], TOKENS.map(t=>[`<span class="sw" style="background:var(--${t})"></span><code>--${t}</code>`, `<code>${cs.getPropertyValue('--'+t).trim()}</code>`]))}
  <h2>Tipografia</h2><p class="sub">Geist na interface. JetBrains Mono em URLs, headers, JSON e versões.</p>
  ${tbl(['Token','Tamanho','Uso','Amostra'], [['--fs-2xl','26','título de relatório','26px'],['--fs-xl','20','título de tela','20px'],['--fs-lg','15','título de seção','15px'],['--fs-md','13','base da interface','13px'],['--fs-sm','12','metadados, código','12px'],['--fs-xs','11','badges','11px']].map(([a,b,c,d])=>[`<code>${a}</code>`,b+' px',c,`<span style="font-size:${d}">api.alvo.com</span>`]))}
  <h2>Espaçamento e forma</h2>
  ${tbl(['Token','Valor','Uso'], [['--sp-1 a --sp-8','4, 8, 12, 16, 24, 32','grade de 4px'],['--row','32px','altura de linha em tabelas e árvores'],['--radius-sm','4px','badges'],['--radius','6px','botões, inputs, itens'],['--radius-lg','10px','modal'],['borda','1px --line','divisão; sombra só no que flutua']].map(r=>[`<code>${r[0]}</code>`,r[1],r[2]]))}
  <h2>Severidade e confiança</h2><p class="sub">São dois eixos. Um achado pode ser alto e apenas provável, por isso confiança usa forma e não cor.</p>
  <div class="rule">${Object.keys(SEV).map(sevB).join(' ')} <span class="badge okb">Em escopo</span></div><div class="rule" style="gap:24px">${Object.keys(CONF).map(confB).join('')}</div>
  <h2>Métodos HTTP</h2><div class="rule">${['GET','POST','PUT','PATCH','DELETE'].map(m=>`<span class="m ${m}">${m}</span>`).join('')}</div>
  <h2>Botões e filtros</h2><div class="rule" style="padding:8px 0;flex-wrap:wrap"><button class="btn primary">Ação primária</button><button class="btn">Secundária</button><button class="btn" disabled>Indisponível</button><button class="chip" aria-pressed="false">Filtro</button><button class="chip" aria-pressed="true">Filtro ativo</button></div>
  <h2>Tabela densa</h2>${tbl(['Método','Endpoint','Status','Stack'], ROUTES.slice(0,5).map(r=>[`<span class="m ${r.method}">${r.method}</span>`,`<code>${r.host}${r.path}</code>`,`<code>${r.status}</code>`,r.stack]))}
  <h2>Atalhos</h2>${tbl(['Tecla','Ação'], [['<kbd>Ctrl K</kbd> / <kbd>⌘ K</kbd>','Command palette'],['<kbd>[</kbd>','Recolher sidebar'],['<kbd>Esc</kbd>','Fechar palette ou drawer']])}
  <h2>Layout das telas</h2>
  <pre class="code" tabindex="0">${esc(`Shell
+-----------+------------------------------------+
| Projeto v |                                    |
| Buscar ⌘K |                                    |
| Overview  |           área da tela             |
| Recon     |                                    |
| ...       |                                    |
| [Scope Gate ▮▮▮▯▯]                             |
+-----------+------------------------------------+

Recon & Rotas                     Inspeção & Auth Diff
+------------------------------+  +-----------------------------+--------+
| título    214/320   [Pausar] |  | GET /v1/users/{id}          | Client |
| ▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬─────────── |  | [vazou] [voláteis]          | WordPr.|
| GET POST | WordPress | risco |  +---------+---------+---------+        |
| ▾ host                       |  | Sessão A| Sessão B| Sem auth|        |
|    GET /rota  params  200    |  |  JSON   |  JSON   |  JSON   |        |
|        plugin 4.2.1          |  +---------+---------+---------+--------+
+------------------------------+

Findings                          Escopo (coluna única, 760px)
+----------------------+--------+  +----------------------------+
| categoria OWASP      | badge  |  | Allowlist                  |
|  sev  título    conf | título |  |  permitir *.alvo.com       |
|  sev  título    conf | evid.  |  | Denylist                   |
| categoria OWASP      | [Re-   |  |  bloquear /logout          |
|  sev  título    conf |  test] |  | Rate limit por host        |
|                      | [Copiar|  | Testar uma URL -> decisão  |
+----------------------+--------+  +----------------------------+`)}</pre></div>`;
}

/* ---------- código ---------- */
let file = 0;
function renderCode(){
  const files = window.CODE || [];
  $('#files').innerHTML = files.map(([n],i)=>`<button id="file-${i}" data-file="${i}" aria-current="${i===file}">${n}</button>`).join('');
  if(files[file]){ $('#fname').textContent = files[file][0]; $('#src').textContent = files[file][1]; }
  $('#copied').textContent = '';
}

/* ---------- command palette ---------- */
const dlg = $('#palette'), kin = $('#k-input');
const COMMANDS = [...NAV.map(([id,l]) => ['Ir para ' + l, () => go(id)]),
  ['Abrir Auth Diff de /v1/users/{id}', () => {S.route='r1'; go('inspecao')}],
  ['Ver design system', () => setMode('ds')], ['Ver código Angular', () => setMode('code')], ['Alternar tema', () => toggleTheme()]];
let hits = [], sel = 0;
function renderK(){
  const q = kin.value.trim().toLowerCase();
  hits = COMMANDS.filter(c => c[0].toLowerCase().includes(q));
  $('#k-list').innerHTML = hits.length ? hits.map((c,i)=>`<li><button data-cmd="${i}" aria-selected="${i===sel}">${esc(c[0])}</button></li>`).join('') : '<li class="empty">Nenhum comando. Tente "escopo".</li>';
  $('#k-list [aria-selected=true]')?.scrollIntoView({block:'nearest'});
}
function openK(){ if(dlg.open) return dlg.close(); kin.value=''; sel=0; renderK(); dlg.showModal(); kin.focus(); }
function runK(i){ const c = hits[i]; if(!c) return; dlg.close(); c[1](); }
kin.addEventListener('input', () => {sel=0; renderK()});
kin.addEventListener('keydown', e => {
  const n = hits.length;
  if((e.key==='ArrowDown'||e.key==='ArrowUp') && n){e.preventDefault(); sel=(sel+(e.key==='ArrowDown'?1:n-1))%n; renderK()}
  if(e.key==='Enter'){e.preventDefault(); runK(sel)}
});

/* ---------- eventos ---------- */
function toggleTheme(){
  const root = document.documentElement;
  const dark = root.dataset.theme ? root.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  root.dataset.theme = dark ? 'light' : 'dark';
  renderDS();
}
const flip = (set, v) => set.has(v) ? set.delete(v) : set.add(v);
const markdown = f => [`## ${f.title}`,'',`**Categoria:** ${f.cat}  `,`**Severidade sugerida:** ${SEV[f.sev]}  `,`**Endpoint:** \`${f.method} ${f.url}\``,'','### Passos para reproduzir',...f.steps.map((s,i)=>`${i+1}. ${s}`),'','### Evidência (sanitizada)','```',f.evidence,'```','','### Impacto',f.impact].join('\n');

document.addEventListener('click', async e => {
  if(e.target === dlg) return dlg.close();
  const t = e.target.closest('button'); if(!t) return;
  const d = t.dataset;
  if(d.mode) return setMode(d.mode);
  if(d.cmd !== undefined) return runK(+d.cmd);
  if(d.go) return go(d.go);
  if(d.route){ S.route = d.route; return go('inspecao'); }
  if(d.finding){ S.finding = d.finding; return S.screen === 'findings' ? (S.notice='', S.md='', render()) : go('findings'); }
  if(d.file !== undefined){ file = +d.file; return renderCode(); }
  if(t.id === 'theme') return toggleTheme();
  if(t.id === 'open-k') return openK();
  if(t.id === 'fold') return void $('#side').classList.toggle('collapsed');
  if(t.id === 'gate') return go('escopo');
  if(t.id === 'copy-code'){
    try{ await navigator.clipboard.writeText(window.CODE[file][1]); $('#copied').textContent = 'Copiado.'; }
    catch{ $('#copied').textContent = 'Cópia bloqueada. Selecione o texto e use Ctrl C.'; }
    return;
  }
  if(d.chip){ const [k,v] = d.chip.split(':'); k==='method' ? flip(S.methods,v) : k==='stack' ? flip(S.stacks,v) : S.risk = !S.risk; }
  else if(d.host) flip(S.closed, d.host);
  else if(t.id === 'run'){ if(S.done >= 320) S.done = 0; S.running = !S.running; }
  else if(t.id === 'vol') S.showVol = !S.showVol;
  else if(d.tab) S.tab = d.tab;
  else if(t.id === 'close-drawer') S.finding = null;
  else if(t.id === 'retest'){ const id = S.finding; S.retest[id]='run'; setTimeout(()=>{S.retest[id]='ok'; if(S.screen==='findings') render()}, 1200); }
  else if(t.id === 'copy-md'){
    const md = markdown(FINDINGS.find(f=>f.id===S.finding));
    try{ await navigator.clipboard.writeText(md); S.notice='Markdown copiado.'; S.md=''; }
    catch{ S.notice='Cópia bloqueada. Selecione o texto abaixo.'; S.md=md; }
  }
  else if(d.del){ const [k,i] = d.del.split(':'); S[k].splice(+i,1); S.err=''; }
  else return;
  render();
});

document.addEventListener('keydown', e => {
  if((e.ctrlKey||e.metaKey) && e.key.toLowerCase()==='k'){ e.preventDefault(); return openK(); }
  const add = e.target.dataset?.add;
  if(add && e.key === 'Enter'){
    const raw = e.target.value.trim().toLowerCase(); if(!raw) return;
    const hostRe = /^(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}$/;
    S.err = '';
    if(add==='allow'){ if(!hostRe.test(raw)) S.err = 'Use um host como api.alvo.com ou *.alvo.com.'; else if(!S.allow.includes(raw)) S.allow.push(raw); }
    else if(add==='deny'){ if(!/^\/[^\s?#]+$/.test(raw)) S.err = 'A rota precisa começar com / e não ter espaços, ? ou #.'; else if(!S.deny.includes(raw)) S.deny.push(raw); }
    else { const [h,n] = raw.split(/\s+/); if(!hostRe.test(h) || h.startsWith('*') || !(+n>=1 && +n<=50)) S.err = 'Digite o host e um número de 1 a 50, como blog.alvo.com 2.'; else { S.rates = S.rates.filter(r=>r[0]!==h); S.rates.push([h, Math.round(+n)]); } }
    return render();
  }
  if(dlg.open || e.target.closest?.('input,select,textarea')) return;
  if(e.key==='[') $('#side').classList.toggle('collapsed');
  if(e.key==='Escape' && S.screen==='findings' && S.finding){ S.finding = null; render(); }
});

document.addEventListener('input', e => {
  if(e.target.id === 'probe'){
    S.probe = e.target.value; const v = evaluate(S.probe), el = $('#verdict');
    el.className = 'verdict ' + (v.ok?'okb':'critical'); el.textContent = `${v.ok?'Em escopo':'Bloqueada'}: ${v.why}`;
  }
});
document.addEventListener('change', e => {
  if(e.target.id === 'rate'){ const n = +e.target.value; if(n) S.rate = Math.min(50, Math.max(1, Math.round(n))); render(); }
  if(e.target.id === 'har' && e.target.files[0]){ S.imported = `Arquivo "${e.target.files[0].name}" selecionado (não lido).`; render(); }
});

/* progresso simulado no lugar do SSE */
setInterval(() => {
  if(!S.running) return;
  S.done = Math.min(320, S.done + 1); S.tick = 2 + Math.floor(Math.random() * 4);
  if(S.done === 320){ S.running = false; if(S.screen==='recon') render(); }
  renderGate();
  const p = $('#progress'); if(p){ p.textContent = `${S.done} / 320`; $('#pbar').style.width = S.done/3.2 + '%'; }
}, 1000);

/* mantém as regras editadas entre versões da página */
window.claude?.hot?.snapshot(() => ({allow:S.allow, deny:S.deny, rates:S.rates, rate:S.rate}));
function start(data){
  Object.assign(S, data || {});
  const h = location.hash.slice(1);
  renderDS(); renderCode();
  setMode('app');
  if(h === 'design') setMode('ds');
  if(h === 'codigo') setMode('code');
  S.screen = SCREENS[h] ? h : 'recon';
  render();
}
window.claude?.hot?.ready ? window.claude.hot.ready(start) : start(window.claude?.hot?.data);
addEventListener('hashchange', () => { const h = location.hash.slice(1); if(SCREENS[h]) go(h); else if(h==='design') setMode('ds'); else if(h==='codigo') setMode('code'); });
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', renderDS);
