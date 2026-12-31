# Visão Geral do Projeto e Critérios de Scan Seguro

Este documento consolida a visão arquitetural, o escopo do MVP e a pilha de ferramentas adotada no **IoT ScanFlow**, servindo como referência para a transição entre o laboratório local e ambientes corporativos/industriais (IT/OT).

---

## Objetivo

Estruturar uma esteira reproduzível de avaliação e tratamento de vulnerabilidades para ativos IoT e servidores de borda industrial (Nível 3 do Modelo de Purdue), conectando:

1. **Varredura controlada** (Greenbone/OpenVAS com perfil endurecido).
2. **Triagem, normalização e deduplicação** (Python no MVP; portável para SOAR como Shuffle ou Cortex XSOAR).
3. **Gestão do ciclo de correção** (GLPI no laboratório; compatível com o modelo de tickets de ITSMs corporativos como ServiceNow).

O foco principal é reduzir etapas manuais de triagem, eliminar duplicidade de chamados e garantir rastreabilidade **sem causar impacto operacional** em equipamentos sensíveis.

---

## Escopo do MVP vs. Fora de Escopo

| Dentro do Escopo (MVP) | Fora do Escopo |
| --- | --- |
| Definição de perfil de scan seguro no Greenbone/OpenVAS (sem testes agressivos) | Varrer redes inteiras ou plantas industriais sem inventário prévio |
| Validação de governança de escopo (`Exclude Hosts` e controle de concorrência) | Testes destrutivos, exploração ativa, DoS ou ações disruptivas |
| Parsing, filtro por QoD/CVSS, normalização e deduplicação por chave única | Correção automática de firmware, configuração ou vulnerabilidades |
| Abertura automática de chamados priorizados no ITSM com evidência e remediação | Quarentena automática ou bloqueio de tráfego em rede OT |
| Evidências técnicas, prova de impacto zero e documentação operacional | Cobertura integral em equipamentos proprietários sem suporte a scan seguro |

---

## Critérios de sucesso validados no laboratório

- Perfil de scan seguro documentado (`Safe-OT-Industrial`) com `safe_checks = yes` e tendência estática em famílias agressivas.
- Exclusão comprovada de ativos críticos via `Exclude Hosts`, auditada em log de aplicação e captura `.pcap`.
- Normalização consistente dos achados (`host`, `porta`, `CVE`, `CVSS`, `QoD`, `OID`, evidência técnica e recomendação).
- Abertura automática de tickets no GLPI com prioridade coerente e controle de duplicidade por chave de correlação (`OPENVAS_<host>_<oid>`).

---

## Stack de referência (Laboratório vs. Ambiente Enterprise)

| Camada | Laboratório (`iot-scanflow`) | Equivalente Enterprise | Papel na esteira |
| --- | --- | --- | --- |
| **Scanner** | Greenbone Community Containers (Docker) | Greenbone / OpenVAS Enterprise | Descoberta e avaliação de vulnerabilidades (LSC e rede) |
| **Orquestração / Triagem** | Python (`vuln2glpi.py` + `extensions/`) | Shuffle SOAR / Cortex XSOAR | Parsing, filtro por QoD/CVSS, enriquecimento e deduplicação |
| **ITSM / Tickets** | GLPI (Docker + MariaDB) | GLPI / ServiceNow | Fila acionável de remediação, SLA e trilha de auditoria |
| **Alvos de teste** | Containers isolados (Mosquitto MQTT, DVWA, Apache legado, simulador Modbus TCP) | Ativos IoT/Edge autorizados em janela controlada | Validação segura de detecção, hardening e impacto zero |
| **Visibilidade passiva (OT Níveis 1–2)** | Capturas `.pcap` (`tcpdump`) para análise no Malcolm/Zeek | Monitoramento passivo (SPAN/TAP) | Inventário e detecção sem injeção de pacotes em CLPs/IHMs |

---

## Fases de construção do laboratório

1. **Iniciação e definição de escopo:** levantamento dos gargalos do fluxo manual (envio de PDFs brutos, falta de priorização e risco de varredura sem filtro).
2. **Infraestrutura isolada (`01-lab-in-home.md`):** montagem das VMs `IoT-Scanner` e `IoT-Targets`, sincronização dos feeds do Greenbone e resolução de falhas de detecção.
3. **Ciclo de remediação (`02-ciclo-remediacao-openvas.md`):** hardening prático de serviço IoT (MQTT), validação por varredura autenticada (LSC) e governança de exceções (*Overrides*).
4. **Varredura cirúrgica em TA (`03-varredura-cirurgica-ta.md`):** proteção de CLP simulado (Modbus TCP `502/tcp`) com prova de impacto zero na camada de rede e aplicação.
5. **Esteira automatizada (`04-esteira-vuln2glpi.md`):** integração OpenVAS -> Python -> GLPI com idempotência comprovada.
6. **Evolução v2 (`roadmap.md`):** automação da coleta via GMP, fechamento automático de tickets remediados, enriquecimento KEV/EPSS e alertas ChatOps/SOAR.
