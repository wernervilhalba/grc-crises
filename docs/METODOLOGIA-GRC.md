# Metodologia GRC & Integridade de Auditoria

**Data-base normativa:** Dezembro/2026  
**Referência principal:** Lei nº 13.709/2018 (LGPD, Arts. 46 e 48) e Resolução CD/ANPD nº 15/2024.

## 1. Árvore de Decisão — Res. CD/ANPD nº 15/2024

Implementada de forma pura e testável em `site/src/domain/lgpd-engine.js`:

```text
Incidente detectado
  │
  ├─ Envolve dados pessoais?
  │    └─ NÃO ──► Ramo 5A (Sem comunicação externa; Registro Interno por 5 anos — Art. 10)
  │
  ├─ Criptografia protetiva eficaz (do controlador) E sem indisponibilidade grave?
  │    └─ SIM ──► Ramo 5A (Risco mitigado; Registro Interno por 5 anos — Art. 10)
  │               Nota: criptografia maliciosa de ransomware NÃO mitiga risco.
  │
  ├─ Pode afetar significativamente interesses e direitos fundamentais dos titulares?
  │    └─ NÃO ──► Ramo 5A (Registro Interno por 5 anos — Art. 10)
  │
  └─ Ao menos 1 dos 4 critérios objetivos do Art. 5º foi atingido?
       ├─ 1. Dados sensíveis ou de crianças/adolescentes/idosos
       ├─ 2. Dados financeiros ou protegidos por sigilo legal/judicial/profissional
       ├─ 3. Dados de autenticação (credenciais, senhas, tokens, chaves)
       └─ 4. Tratamento em larga escala / volume expressivo
            │
            ├─ NÃO ──► Ramo 5A (Registro Interno obrigatório por 5 anos — Art. 10)
            └─ SIM ──► Ramo 5B (Comunicar ANPD e titulares)
                         • Regra geral: até 3 dias úteis
                         • EPP (pequeno porte): até 6 dias úteis (prazo em dobro)
                         • Complementação: até 20 dias úteis
                         • Registro Interno obrigatório por 5 anos (Art. 10)
```

> **Regra universal:** o **registro interno documentado por no mínimo 5 anos** (Art. 10 da Res. CD/ANPD nº 15/2024) é obrigatório em **ambos os ramos** (5A e 5B).

## 2. Critérios de Auditoria e Criticidade do Acervo

Durante a auditoria da v2 (`site/data/casos.json`), foram mantidos **68 casos** auditáveis (removidos 7 registros ruidosos: 1 placeholder `[AI generated]`, 1 artigo conceitual não-incidente e 5 avisos genéricos de catálogo CISA sem alvo específico).

Critérios obrigatórios de cada registro:

- Identificador único (`id`), data (`data`), título, resumo factual e URL de referência.
- Correlação mínima obrigatória: `>= 1` técnica **MITRE ATT&CK**, `>= 1` categoria **NIST CSF 2.0** e `>= 1` objetivo **COBIT 2019**.
- Classificação booleana `lgpd_relevante` e nível de criticidade (`critica`, `alta`, `media`, `baixa`).
- Todos os códigos referenciados precisam existir no glossário local (`site/src/domain/correlation.js`).

## 3. Cadeia SHA-256 (`audit_log.json`) — Garantias e Limites Técnicos

Cada caso de `site/data/casos.json` possui um bloco correspondente em `site/data/audit_log.json` encadeado via SHA-256 (Web Crypto API):

```text
caso_hash = SHA-256(canonicalizarJson(caso))
bloco.hash = SHA-256(JSON.stringify({ indice, timestamp, acao, caso_id, caso_hash, hash_anterior }))
```

### O que a cadeia garante

- Detecção imediata de adulteração de 1 caractere em qualquer campo de `casos.json` ou `audit_log.json`.
- Verificação independente no navegador (aba *Acervo & Correlação*) e no CI (`tests/crypto.test.js`).
- Reprodutibilidade determinística via canonicalização alfabética das chaves JSON.

### Limites técnicos conhecidos (Git estático)

- **Não substitui ledger imutável externo nem assinatura digital qualificada (ICP-Brasil):** quem tem permissão de escrita no repositório pode regenerar simultaneamente `casos.json` e `audit_log.json` em um novo commit.
- **Não fornece carimbo de tempo legal (RFC 3161):** o campo `timestamp` registra a marca de geração lógica do lote, não um atestado de autoridade certificadora.
- Para uso regulatório corporativo com valor probatório robusto, recomenda-se evoluir com assinatura em HSM/KMS, âncora externa ou repositório WORM (ver `docs/BACKLOG-V2.md`).
