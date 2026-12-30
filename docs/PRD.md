# PRD — Observatório CTI & GRC v2

**Data-base normativa:** Dezembro/2026  
**Status:** Etapa 1/3 (Fundação concluída)

## 1. Personas Priorizadas

1. **Encarregado (DPO) / Analista de GRC** *(primária)*
   - Precisa fundamentar rapidamente se um incidente aciona o Art. 48 da LGPD e a Resolução CD/ANPD nº 15/2024 (Ramo 5A vs 5B), registrando evidências objetivas e prazos (3 dias úteis ou 6 dias úteis para EPP).
2. **Analista de Resposta a Incidentes (SOC / CSIRT)** *(secundária)*
   - Precisa correlacionar rapidamente vetores técnicos (MITRE ATT&CK) com controles de resposta e governança (NIST CSF 2.0 e COBIT 2019) e treinar decisões sob pressão via exercícios Tabletop.

## 2. Problema

Em crises cibernéticas, equipes técnicas e jurídicas frequentemente operam com linguagens desconectadas: o SOC analisa CVEs e técnicas ATT&CK enquanto o Jurídico/DPO precisa avaliar critérios objetivos da ANPD em prazos curtos (3 dias úteis na regra geral). Planilhas soltas, notícias não auditadas e ferramentas dependentes de backend aumentam o atrito, dificultam simulações e expõem superfícies de risco desnecessárias.

## 3. Proposta de Valor

Oferecer um observatório **zero-dependência, auditável e executável no navegador**, que une em uma única interface modular:

1. **Simulador de Crise LGPD/ANPD** com motor de regras puro e determinístico.
2. **Desafio Tabletop** com pontuação objetiva (0–100) e pistas GRC sem entregar a resposta literal.
3. **Acervo & Correlação** ligando incidentes reais auditados (`casos.json`) a MITRE ATT&CK, NIST CSF 2.0, COBIT 2019 e LGPD, com verificação de integridade SHA-256 client-side.

## 4. Métricas de Produto Propostas

| Dimensão | Métrica | Meta Inicial (MVP) |
| --- | --- | --- |
| Confiabilidade | Cobertura de testes do motor GRC e validação estática | 100% de aprovação no CI (`node --test`) |
| Integridade | Casos com correlação mínima (MITRE + NIST + COBIT) | 100% dos registros publicados (`68/68`) |
| Segurança | Violações de CSP/XSS estático (`innerHTML`, `eval`, inline, CDNs) | `0` ocorrências |
| Valor Educacional | Taxa de conclusão de cenários Tabletop com nota >= 80 após 1 tentativa de revisão | >= 75% em sessões piloto |
| Eficiência | Tempo médio para enquadramento preliminar 5A vs 5B no Simulador | < 3 minutos |

## 5. Fora de Escopo (Non-Goals) no MVP v2

Explicitamente **fora do escopo** desta fase:

- **Backend, banco de dados ou API própria:** todo processamento ocorre client-side em ES Modules nativos.
- **Autenticação, perfis multi-tenant ou RBAC:** não há gestão de usuários, login ou armazenamento remoto de dados pessoais.
- **Protocolo real ou integração com o SEI/ANPD:** o simulador apoia a decisão e a documentação, mas não substitui assessoria jurídica nem protocola comunicações oficiais.
- **Ingestão em tempo real de feeds externos no navegador:** para preservar CSP estrita (`connect-src 'self'`), não há requisições diretas do cliente a APIs de terceiros.
- **Assinatura digital qualificada (ICP-Brasil) ou timestamp RFC 3161:** a cadeia SHA-256 em Git verifica integridade local contra adulteração acidental/não sincronizada, não constituindo prova jurídica autônoma.
