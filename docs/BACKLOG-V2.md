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
