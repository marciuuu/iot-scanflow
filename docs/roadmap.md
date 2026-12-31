# Roadmap Técnico (v2) — IoT ScanFlow

Este documento detalha as quatro frentes planejadas para evoluir o MVP (`vuln2glpi.py`) para uma esteira de ciclo completo. Os esqueletos de código ficam isolados em `extensions/` para não introduzir novas dependências nem alterar o comportamento já validado do MVP.

---

## 1. Coleta automática via GMP (`extensions/gmp_client.py`)

**Problema atual:** o operador precisa entrar na interface web do Greenbone (GSA), aplicar o filtro e baixar o arquivo XML manualmente antes de rodar `python vuln2glpi.py`.

**Solução planejada:**
- Usar `python-gvm` conectando via **UnixSocketConnection** (quando rodando no mesmo host do container `gvmd`) ou **TLSConnection** (acesso remoto autenticado na porta `9390`).
- Autenticar com conta técnica dedicada no `gvmd`, localizar a task por nome ou UUID, opcionalmente disparar a execução (`start_task`), aguardar conclusão com *polling* e *timeout* configurável, e baixar o último relatório concluído em formato XML (`get_report` com `filter_string="apply_overrides=1 levels=chm min_qod=70"`).
- Salvar o XML em diretório temporário (ou passar o conteúdo em memória) para o parser do `vuln2glpi.py`.

**Dependência opcional futura:** `python-gvm` (não incluída no `requirements.txt` do MVP).

---

## 2. Fechamento automático de chamados (`extensions/lifecycle.py`)

**Problema atual:** o MVP abre e deduplica chamados, mas quando uma vulnerabilidade é corrigida e deixa de aparecer no próximo scan, o ticket continua aberto no GLPI até fechamento manual.

**Solução planejada:**
- Agrupar os achados atuais do XML por `host` e extrair o conjunto de chaves `OPENVAS_<host>_<oid>` presentes no novo scan.
- Para cada `host` efetivamente coberto no relatório atual (evitando fechar chamados de hosts que ficaram offline ou fora do escopo daquele scan), inspecionar os tickets ativos no GLPI associados àquele host.
- Quando uma chave `OPENVAS_<host>_<oid>` ativa não constar mais nos achados do novo scan:
  1. Registrar um acompanhamento (`POST /Ticket/{id}/ITILFollowup`) com a mensagem `"Remediação verificada no scan"` e metadados do relatório.
  2. Atualizar o chamado (`PUT /Ticket/{id}`) definindo `status = 5` (`Solucionado`).

**Cuidado de segurança operacional:** nunca encerrar chamados de um host que não apareceu na seção de hosts escaneados do relatório (diferenciar "vulnerabilidade corrigida" de "host inacessível durante o scan").

---

## 3. Enriquecimento com CISA KEV e EPSS (`extensions/enrichment.py`)

**Problema atual:** priorizar apenas por CVSS trata da mesma forma uma falha teórica (nunca explorada) e uma vulnerabilidade com exploração ativa em campo.

**Solução planejada:**
- Para cada CVE extraído do XML, consultar:
  - **CISA KEV (Known Exploited Vulnerabilities):** catálogo JSON oficial da CISA (com cache local em memória/arquivo para evitar downloads repetidos).
  - **FIRST EPSS (Exploit Prediction Scoring System):** API pública (`https://api.first.org/data/v1/epss?cve=...`) retornando probabilidade de exploração nos próximos 30 dias (`epss`) e percentil (`percentile`).
- Regras de ajuste de prioridade:
  - Se o CVE estiver no **CISA KEV**, adicionar tag `[KEV]` e elevar `impact`/`urgency` para `5` (`Critical`), mesmo que o CVSS base seja `High` ou `Medium`.
  - Se `EPSS >= 0.70`, adicionar destaque no corpo do chamado e elevar a urgência em 1 nível (até o teto `5`).

---

## 4. Notificações de críticos e SOAR (`extensions/notifications.py`)

**Problema atual:** achados `Critical` (`CVSS >= 9.0`) ficam aguardando verificação na fila do GLPI sem alerta imediato ao SOC/Blue Team.

**Solução planejada:**
- Disparar notificação imediata via Webhook (Slack, Microsoft Teams, Discord ou Mattermost) sempre que um novo ticket `Critical` (ou marcado como `KEV`) for aberto, evitando spam em itens deduplicados (`[SKIP]`).
- Expor um formato de payload JSON padronizado para acionar workflows no **Shuffle SOAR**, permitindo encadear a saída do `iot-scanflow` com alertas do **Wazuh**, enriquecimento de ativos e aprovações manuais antes de ações de contenção.
