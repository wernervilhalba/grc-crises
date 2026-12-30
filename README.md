# Observatório CTI & GRC v2 - Criado 100 % com Antigravity

Plataforma estática modular de apoio à **Decisão em Crises Cibernéticas**, enquadramento **LGPD/ANPD** (Resolução CD/ANPD nº 15/2024) e treinamento **Tabletop**, construída em **ES Modules nativos** com zero dependências de runtime, zero etapa de build e headers HTTP reais no Cloudflare Pages.

> **Evolução de produto:** a **v1** nasceu como um painel exploratório de inteligência de ameaças. A **v2** reorganiza a arquitetura em módulos puros testáveis, consolida a base normativa em **Dezembro/2026** e concentra a experiência nas três frentes de maior valor executivo e regulatório: Simulador de Crise, Desafio Tabletop e Acervo & Correlação.
 
Site publicado: https://grc-crises.pages.dev/#simulador

## Estrutura do Repositório

```text
.
├── package.json                  # Scripts nativos (zero dependências)
├── .github/workflows/ci.yml      # Validação automática com node --test
├── docs/
│   ├── PRD.md                    # Visão de produto, personas, métricas e Non-Goals
│   ├── ADRS.md                   # Decisões arquiteturais (ADR-01 a ADR-03)
│   ├── METODOLOGIA-GRC.md        # Árvore Res. 15/2024, criticidade e cadeia SHA-256
│   └── BACKLOG-V2.md             # 6 histórias BDD priorizadas (MoSCoW / Risco x Esforço)
├── tests/
│   ├── lgpd-engine.test.js       # Regras 5A vs 5B, criptografia eficaz e prazos 3/6 dias úteis
│   ├── tabletop-score.test.js    # Pontuação 0–100, faixas e geração de 3 pistas sem spoiler
│   ├── crypto.test.js            # Cadeia SHA-256 e validação real de audit_log.json
│   ├── correlation.test.js       # Cobertura do glossário MITRE/NIST/COBIT/LGPD
│   └── security-static.test.js   # Verificação estática anti-XSS, CSP e integridade de dados
└── site/                         # Build output directory do Cloudflare Pages
    ├── _headers                  # CSP estrita, HSTS, X-Frame-Options e Permissions-Policy
    ├── index.html                # Shell limpo com 3 abas e zero scripts inline
    ├── favicon.svg
    ├── styles.css                # Tokens claro Slate + escuro "SOC Calmo" + @media print
    ├── data/
    │   ├── casos.json            # 68 casos auditados com MITRE, NIST e COBIT
    │   ├── audit_log.json        # Cadeia SHA-256 verificável de casos.json
    │   ├── warroom_cenarios.json # 3 cenários Tabletop (Dezembro/2026)
    │   └── mapa_paises.json      # Geometria de países preservada intacta
    └── src/
        ├── main.js               # Bootstrap, tema em localStorage e roteamento por hash
        ├── core/
        │   ├── state.js          # Estado central + sincronização hash/query
        │   ├── storage.js        # Wrapper seguro de localStorage com try/catch
        │   └── crypto.js         # Web Crypto API (SHA-256) compatível com browser e Node
        └── domain/
            ├── lgpd-engine.js    # Motor puro Res. CD/ANPD nº 15/2024
            ├── tabletop-score.js # Pontuação 0–100 e pistas pedagógicas
            └── correlation.js    # Correlação MITRE/NIST/COBIT/LGPD + glossário
```

## Como Executar os Testes

Requer apenas Node.js moderno (sem `npm install`):

```bash
npm test
# ou diretamente:
node --test
```

## Publicação (Cloudflare Pages)

- **Build command:** *(vazio — sem build)*
- **Build output directory:** `site`
- Os headers de segurança (`Content-Security-Policy`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`) são aplicados diretamente na borda via `site/_headers`.

## Documentação de Produto e Governança

- [PRD — Produto e Escopo v2](docs/PRD.md)
- [ADRs — Decisões Arquiteturais](docs/ADRS.md)
- [Metodologia GRC e Cadeia SHA-256](docs/METODOLOGIA-GRC.md)
- [Backlog Corporativo V2 (BDD + MoSCoW)](docs/BACKLOG-V2.md)
