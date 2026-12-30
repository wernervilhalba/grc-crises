# ADRs — Decisões Arquiteturais (v2)

## ADR-01 — Arquitetura estática modular sem backend

- **Status:** Aceito (Dezembro/2026)
- **Contexto:** O observatório precisa ser simples de auditar, barato de hospedar, seguro por padrão e utilizável tanto por equipes técnicas quanto por gestores de GRC sem exigir instalação de dependências (`npm install`) nem manutenção de servidores.
- **Decisão:** Adotar **HTML + CSS + ES Modules nativos** em `site/`, com regras de negócio puras em `site/src/domain/` e utilitários de estado/armazenamento/criptografia em `site/src/core/`. Nenhum bundler, framework ou dependência de runtime é utilizado. Os testes rodam diretamente com `node --test` usando os mesmos módulos ESM servidos ao navegador.
- **Consequências:**
  - *Positivas:* superfície mínima de ataque (supply chain zero), build instantâneo, portabilidade total entre browser e Node.js.
  - *Limitações:* sem persistência multiusuário centralizada; recursos colaborativos ficam para evolução futura (ver `docs/BACKLOG-V2.md`).

## ADR-02 — Granularidade Técnica: MITRE + Categoria NIST + Objetivo COBIT + LGPD

- **Status:** Aceito (Dezembro/2026)
- **Contexto:** Mapeamentos genéricos (apenas "NIST" ou "alto nível") não geram ação prática para o analista de resposta nem sustentam decisões de diretoria ou DPO. Por outro lado, descer ao nível de subcontroles extensos inviabiliza a leitura executiva durante uma crise.
- **Decisão:** Padronizar cada caso do acervo com quatro camadas objetivas:
  1. **Técnica MITRE ATT&CK** (ex.: `T1486`, `T1190`, `T1566`) — *como* o ataque ocorre.
  2. **Categoria NIST CSF 2.0** (ex.: `DE.CM`, `RS.MI`, `RC.RP`) — *que função defensiva* atua.
  3. **Objetivo COBIT 2019** (ex.: `DSS04`, `BAI06`, `EDM03`, `MEA03`) — *quem governa e qual processo* responde.
  4. **Referência LGPD / Res. CD/ANPD nº 15/2024** (ex.: `ART48`, `RES15_ART5`, `RES15_ART10`) — *qual obrigação regulatória* é acionada.
- **Consequências:**
  - *Positivas:* tradução direta entre SOC, TI, Jurídico e Diretoria; glossário único verificável por teste automatizado (`tests/correlation.test.js`).
  - *Limitações:* exige curadoria mínima de novos casos para garantir que os códigos referenciados existam no glossário.

## ADR-03 — Cloudflare Pages para headers HTTP reais

- **Status:** Aceito (Dezembro/2026)
- **Contexto:** Em hospedagens puramente estáticas que ignoram cabeçalhos HTTP customizados, políticas como `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options` e `Permissions-Policy` não podem ser aplicadas de forma real na resposta HTTP (e meta tags não cobrem diretivas como `frame-ancestors`).
- **Decisão:** Definir `site/` como diretório de saída do **Cloudflare Pages** e versionar `site/_headers` com CSP estrita (`default-src 'self'`, `script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`, `form-action 'self'`), HSTS, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` e `Permissions-Policy` restritiva. O GitHub Actions (`.github/workflows/ci.yml`) fica responsável exclusivamente por executar `node --test`.
- **Consequências:**
  - *Positivas:* enforcement real de segurança na borda sem exigir proxy próprio; deploy desacoplado da validação de CI.
  - *Limitações:* proíbe scripts/estilos inline e CDNs externos — regra reforçada automaticamente por `tests/security-static.test.js`.
