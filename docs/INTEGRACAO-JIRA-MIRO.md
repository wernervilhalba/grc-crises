# Integração Direta Jira Cloud & Miro — Cloudflare Pages Functions (v2.2)

Guia objetivo para configurar a sincronização autenticada da **Ata Executiva** do Simulador de Crise com o **Jira Cloud (REST API v3)** e o **Miro (REST API v2)** através da Cloudflare Pages Function na mesma origem (`/api/export-ata`), preservando `site/_headers` (`connect-src 'self'`) e zero dependências de runtime.

---

## 1. Os 7 Secrets Obrigatórios na Cloudflare Pages

Configure os secrets no painel da Cloudflare (**Workers & Pages → seu projeto → Settings → Variables and Secrets**, tipo **Secret / Encrypted**) ou via CLI (`wrangler pages secret put <NOME>`):

| Secret | Obrigatório para | Formato / Validação | Descrição |
| --- | --- | --- | --- |
| `OPERATOR_TOKEN` | Sempre | String aleatória forte (mín. 32 bytes hex/base64) | Segredo compartilhado comparado em tempo constante (SHA-256) contra o header `X-Operator-Token`. Nunca é salvo no navegador. |
| `JIRA_BASE_URL` | Jira | `https://<sua-org>.atlassian.net` | URL HTTPS pública da instância Jira Cloud (sem barra final, sem query/credenciais e bloqueada para hosts privados/localhost). |
| `JIRA_EMAIL` | Jira | E-mail da conta de serviço | Identificador usado no cabeçalho `Authorization: Basic` da Jira REST API v3. |
| `JIRA_API_TOKEN` | Jira | API Token Atlassian | Token de API da conta de serviço dedicada (sem permissão de administrador global). |
| `JIRA_PROJECT_KEY` | Jira | `/^[A-Z0-9_]{2,20}$/` (ex.: `GRC`) | Chave do projeto destino no Jira. Validada por allowlist estrita contra JQL Injection. |
| `MIRO_ACCESS_TOKEN` | Miro | OAuth Access Token Miro | Token Bearer de aplicativo Miro instalado apenas no board/time de simulação. |
| `MIRO_BOARD_ID` | Miro | `/^[a-zA-Z0-9_=+-]{6,64}$/` | Identificador do board alvo no Miro (extraído da URL do board). |

> **Dica operacional:** É possível configurar apenas os secrets de **Jira** ou apenas os de **Miro** (além de `OPERATOR_TOKEN`). A Function valida somente os secrets correspondentes aos destinos marcados no envio. Sem secrets configurados, `/api/export-ata` retorna `HTTP 503` sanitizado e o modo **Dry-Run** continua 100% operacional offline.

---

## 2. Princípio do Menor Privilégio (Escopos Mínimos)

### Jira Cloud (REST API v3)
- Crie uma **conta de serviço dedicada** (ex.: `grc-simulador-bot@sua-org.com`) vinculada exclusivamente ao projeto de simulações (`JIRA_PROJECT_KEY`).
- Conceda apenas as permissões de projeto necessárias:
  - **Browse Projects** (necessário para busca JQL de idempotência em `POST /rest/api/3/search/jql`);
  - **Create Issues** (necessário para `POST /rest/api/3/issue` com `labels`, `priority`, `duedate` e descrição ADF v1).
- Caso utilize **Atlassian Scoped API Tokens**, restrinja aos escopos `read:jira-work` e `write:jira-work` no site alvo.
- Não conceda permissões administrativas, exclusão de issues ou acesso a projetos produtivos de incidentes reais. Todos os cards criados carregam o prefixo obrigatório `[SIMULAÇÃO GRC]` e a label `simulacao-grc`.

### Miro (REST API v2)
- Crie um aplicativo no **Miro Developer Portal** e instale-o apenas no time/board dedicado às simulações GRC.
- Solicite estritamente os dois escopos mínimos:
  - `boards:read` — leitura dos frames existentes (`GET /v2/boards/{boardId}/items?type=frame&limit=50`) para evitar duplicatas;
  - `boards:write` — criação do Frame isolado, Shapes filhos do DAG e Connectors (`POST /frames`, `/shapes`, `/connectors`).
- Não habilite `team:write`, `organizations:*` ou `identity:*`.

---

## 3. Os 5 Portões de Integridade

1. **Portão 1 — Trava de Maturidade (`etapaAtual === 5`):**
   - Exigida tanto na UI (com aviso acessível e atalho direto para a Etapa 5) quanto no servidor (`validarRequisicaoExportacao`). Impede exportar atas parciais antes de consolidar a **5. Decisão ANPD**.
2. **Portão 2 — Validação Zero Trust & Recálculo Server-Side:**
   - A Function nunca confia em rótulos prontos (`5A`/`5B`) enviados pelo cliente: recalcula obrigatoriamente o enquadramento via `site/src/domain/lgpd-engine.js`, valida severidade por allowlist e confirma todos os códigos MITRE/NIST/COBIT no glossário de `site/src/domain/correlation.js`.
3. **Portão 3 — Anti-CSRF (Origin) + Autenticação em Tempo Constante:**
   - Valida que o header `Origin` coincide exatamente com `new URL(request.url).origin` (`403` caso contrário) e compara o digest SHA-256 de `X-Operator-Token` contra `env.OPERATOR_TOKEN` em tempo constante (`401` se inválido; `503` se não configurado). O frontend mantém o token apenas em memória efêmera e limpa o campo imediatamente após o envio.
4. **Portão 4 — Blindagem contra JQL Injection, SSRF e Payload Abuse:**
   - Rejeita métodos diferentes de `POST` (`405`), corpos maiores que 32 KB (`413`) e JSON malformado (`400`). Valida `JIRA_BASE_URL` (apenas `https://` em host público), `JIRA_PROJECT_KEY`, `MIRO_BOARD_ID` e `assinatura` por regex estritas antes de qualquer chamada externa. Todas as respostas retornam `Cache-Control: no-store` e `X-Content-Type-Options: nosniff`, sem expor tokens ou stack traces.
5. **Portão 5 — Idempotência Determinística SHA-256 (`ata-<12hex>`) + Modo Dry-Run:**
   - A assinatura `ata-<12hex>` é derivada via Web Crypto (`crypto.subtle`) de `{ casoId, criteriosLgpd, porte, dataDia }`.
   - No **Jira**, busca antes `project = "<key>" AND labels = "<assinatura>"` via `POST /rest/api/3/search/jql`; se existir, retorna `{ status: "duplicado", key, url }` sem duplicar.
   - No **Miro**, lista os frames (`type=frame`) procurando a assinatura no título; se existir, retorna `{ status: "duplicado", frameId, url }` sem criar novo Frame.
   - Antes de qualquer envio real, o operador pode inspecionar e copiar o JSON completo (ADF v1 + Plano Miro) no modo **Pré-visualizar Payloads (Dry-Run)** sem tráfego de rede.

---

## 4. Estrutura no Repositório (Cloudflare Pages)

```text
/
├── functions/
│   └── api/
│       └── export-ata.js              # Cloudflare Pages Function (POST /api/export-ata)
└── site/                              # Diretório publicado (Build output directory: site)
    ├── _headers                       # CSP connect-src 'self' intacta
    └── src/
        ├── domain/
        │   └── integration-payload.js # Validação compartilhada + Jira ADF v1 + Plano Miro
        └── ui/
            └── export-sync.js         # Modal acessível com Dry-Run e envio autenticado
```
