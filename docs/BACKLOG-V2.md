# Backlog Corporativo V2 — Histórias de Usuário (BDD)

Histórias priorizadas por **MoSCoW** e **Risco x Esforço** para orientar a evolução após a Fundação (Etapa 1/3) e a interface interativa (Etapas 2 e 3).

| ID | Título | MoSCoW | Risco | Esforço |
| --- | --- | --- | --- | --- |
| US-01 | Relatório executivo imprimível da decisão LGPD | Must | Baixo | Baixo |
| US-02 | Execução guiada de cenários Tabletop com 3 pistas GRC | Must | Baixo | Médio |
| US-03 | Verificação de integridade SHA-256 sob demanda na UI | Should | Baixo | Baixo |
| US-04 | Exportação de pacote de evidência (JSON/Markdown) | Should | Médio | Médio |
| US-05 | Ingestão automatizada via PR com validação de esquema e glossário | Could | Médio | Médio |
| US-06 | Assinatura externa KMS/RFC 3161 para trilha de auditoria corporativa | Won't (MVP) | Alto | Alto |

---

### US-01 — Relatório executivo imprimível da decisão LGPD (`Must`)
- **Dado** que o DPO concluiu o preenchimento dos 4 critérios objetivos no Simulador de Crise e selecionou o porte do agente (Geral ou EPP),
- **Quando** acionar a impressão (`@media print`),
- **Então** o sistema deve gerar um parecer limpo contendo ramo (5A ou 5B), critério decisivo, prazo aplicável (3 ou 6 dias úteis), data-base `Dezembro/2026` e nota obrigatória de registro interno de 5 anos (Art. 10), ocultando controles de navegação.

### US-02 — Execução guiada de cenários Tabletop com 3 pistas GRC (`Must`)
- **Dado** que o analista iniciou um cenário de mesa na aba *Desafio Tabletop* e posicionou ao menos um distrator ou trocou a ordem de etapas,
- **Quando** solicitar pistas pedagógicas,
- **Então** o sistema deve exibir até 3 pistas contextualizadas pelos referenciais MITRE/NIST/COBIT/LGPD sem reproduzir o texto literal de nenhum card do cenário, recalculando a pontuação (0–100) e a faixa qualitativa.

### US-03 — Verificação de integridade SHA-256 sob demanda na UI (`Should`)
- **Dado** que a aba *Acervo & Correlação* carregou `casos.json` e `audit_log.json`,
- **Quando** o auditor clicar em verificar integridade,
- **Então** o sistema deve recalcular todos os hashes via Web Crypto API no navegador, exibir o total de blocos válidos e apontar explicitamente o índice e `caso_id` de qualquer divergência encontrada.

### US-04 — Exportação de pacote de evidência (`Should`)
- **Dado** que um exercício Tabletop ou análise no Simulador foi finalizado,
- **Quando** o usuário optar por exportar evidências para o Comitê de Crise,
- **Então** o navegador deve gerar localmente (sem envio a servidor externo) um arquivo JSON ou Markdown contendo timestamp, respostas, pontuação, fundamentação LGPD e referências de framework.

### US-05 — Ingestão automatizada via PR com validação de esquema e glossário (`Could`)
- **Dado** que um novo caso de CTI foi submetido em Pull Request para `site/data/casos.json`,
- **Quando** o workflow de CI executar,
- **Então** o pipeline deve falhar se houver códigos MITRE/NIST/COBIT ausentes do glossário, falta de correlação mínima ou divergência entre `casos.json` e `audit_log.json`.

### US-06 — Assinatura externa KMS/RFC 3161 (`Won't` no MVP estático)
- **Dado** que uma organização regulada exige valor probatório forte com carimbo de tempo independente,
- **Quando** o acervo for publicado em ambiente corporativo dedicado,
- **Então** o hash raiz (último bloco de `audit_log.json`) deve ser assinado por serviço externo de KMS/HSM e carimbado via autoridade TSA (RFC 3161) com retenção WORM.

---

## Entregas Realizadas — Release v2.1 (`Dezembro/2026`)

| Item | Entrega | Status |
| --- | --- | --- |
| Hub da Aba 2 | Seletor segmentado acessível alternando entre **Cenário Tabletop**, **Quiz Situacional** e **Pareamento de Frameworks**, mantendo o cabeçalho principal em 3 abas | Concluído |
| `games-engine.js` | Motor puro dinâmico (com PRNG opcional) reutilizando `lgpd-engine.js` e `correlation.js` para gerar Quiz (A–D) e baralho de Pareamento (6, 8 ou 10 pares) nos escopos `caso` e `geral` | Concluído |
| `games.js` | Interface acessível (tema claro e "SOC Calmo"), barra de Escopo de Treinamento sincronizada ao caso ativo em `state.js`, feedback `aria-live="polite"` e recordes locais via `storage.js` | Concluído |
| Allowlist de rotas | Validação estrita de `modo` (`tabletop\|quiz\|pareamento`) e `escopo` (`caso\|geral`) em `site/src/core/state.js` | Concluído |
| Governança normativa | Nota de vigência atualizada no drawer **Metodologia GRC** (NIST CSF 2.0, LGPD/Res. 15/2024, MITRE v20.2, COBIT 2019 até 31/12/2027 e transição para COBIT 7) | Concluído |
| Testes automatizados | `tests/games-engine.test.js` cobrindo geração dinâmica de Quiz, Pareamento e allowlist de `state.js` | Concluído |

---

## Entregas Realizadas — Release v2.2 (`Dezembro/2026`)

| Item | Entrega | Status |
| --- | --- | --- |
| `integration-payload.js` | Motor puro compartilhado (browser Dry-Run + Cloudflare Function) com trava de maturidade (`etapaAtual === 5`), recálculo obrigatório via `lgpd-engine.js`, validação contra glossário de `correlation.js`, assinatura determinística SHA-256 (`ata-<12hex>`), payload Jira Cloud REST v3 (ADF v1 + `duedate` em dias úteis) e plano Miro REST v2 (Frame + DAG + Termômetro + Connectors) | Concluído |
| `functions/api/export-ata.js` | Cloudflare Pages Function na mesma origem (`POST /api/export-ata`, preservando `connect-src 'self'` em `site/_headers`) com anti-CSRF (`Origin`), auth em tempo constante (`X-Operator-Token` SHA-256), limite 32 KB, proteção JQL Injection/SSRF e idempotência Jira/Miro | Concluído |
| `export-sync.js` & `warroom.js` | Botão `Sincronizar (Jira / Miro)` com trava acessível antes da Etapa 5 (atalho direto para Etapa 5) e modal acessível com resumo travado, pré-visualização Dry-Run offline (`Copiar JSON`), envio autenticado com token efêmero apenas em memória e retorno sanitizado em `aria-live="polite"` | Concluído |
| Documentação & Testes | Guia `docs/INTEGRACAO-JIRA-MIRO.md` (7 secrets, escopos mínimos e 5 portões de integridade) e suíte `tests/integration-payload.test.js` | Concluído |

---

## Entregas Realizadas — Release v2.3 (`Dezembro/2026`)

| Item | Entrega | Status |
| --- | --- | --- |
| Roteamento `#inicio` | `'inicio'` incluído em `VALID_TABS` e definido como `DEFAULT_TAB` na raiz `/` em `site/src/core/state.js`; links diretos (`#simulador?...`, `#tabletop`, `#acervo`) preservados e logo no header atua como link acessível para `#inicio` | Concluído |
| Tela Inicial (`home.js`) | Landing page executiva enxuta de dobra única com Hero, 2 CTAs (`Simular um Incidente` / `Testar Conhecimentos`), 3 cards horizontais clicáveis ("Por onde começar") e faixa de credibilidade + link para drawer `Metodologia GRC & Vigência` | Concluído |
| Badges sem truncamento | `nomeCurto` em português adicionado a todos os códigos (MITRE, NIST, COBIT e LGPD) em `correlation.js`; `warroom.js` exibe `${codigo} — ${nomeCurto}` sem corte por reticências, com nome oficial completo em `title` e `aria-label` | Concluído |
| Hierarquia na Aba 1 | Botão `Próxima Etapa →` destacado como ação primária (`btn-primary`) enquanto houver etapas seguintes | Concluído |
| Testes automatizados | `tests/home-route.test.js` (allowlist e fallback de `#inicio`) e validação de integridade de `nomeCurto` em `tests/correlation.test.js` | Concluído |
