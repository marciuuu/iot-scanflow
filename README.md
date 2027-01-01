# IoT ScanFlow

# IoT ScanFlow

Laboratório prático e esteira de gestão de vulnerabilidades para ambientes de **TI**, **IoT** e redes industriais de borda (**OT/TA**), integrando Greenbone/OpenVAS, Python e GLPI.

Embora o projeto tenha sido validado inicialmente com foco em ativos IoT e borda OT/TA (onde varreduras ativas exigem controle rígido de escopo), a esteira `vuln2glpi.py` se aplica diretamente a **ambientes de TI corporativos** (servidores Linux/Windows, serviços web, bancos de dados e infraestrutura em geral).


O projeto nasceu de um problema operacional comum: scanners de vulnerabilidade geram relatórios extensos (dezenas ou centenas de páginas) que raramente viram ação prática para os times de infraestrutura e automação, além do risco real de derrubar ativos industriais sensíveis quando varreduras ativas são disparadas sem controle de escopo.

O repositório reúne:
- **MVP funcional (`vuln2glpi.py`)**: lê relatórios XML do OpenVAS, aplica triagem técnica (`QoD` e `CVSS`), deduplica contra chamados ativos e abre tickets priorizados no GLPI via API REST.
- **Documentação de laboratório (`docs/`)**: todo o histórico técnico das 4 fases — montagem das VMs isoladas, ciclo de remediação com varredura autenticada (LSC) e *Overrides*, varredura cirúrgica em redes TA (impacto zero em CLP Modbus) e integração com ITSM.
- **Esqueleto modular da v2 (`extensions/`)**: interfaces e fluxos planejados para automação completa (GMP, fechamento automático, CISA KEV/EPSS e notificações), isolados do MVP para não introduzir dependências extras no script principal.

---

## Arquitetura da esteira (MVP)

```text
[OpenVAS / Greenbone]
        │  Exportação XML (filtro: apply_overrides=1 levels=chm min_qod=70)
        ▼
[vuln2glpi.py]
  ├── 1. Parser XML (host, porta, CVSS, QoD, CVE, NVT OID, evidência, solução)
  ├── 2. Triagem (QoD >= 70% e CVSS >= 4.0)
  ├── 3. Autenticação na API REST do GLPI (initSession -> Session-Token)
  ├── 4. Deduplicação contra tickets ativos via chave OPENVAS_<host>_<oid>
  ├── 5. Abertura de chamado priorizado (POST /Ticket)
  └── 6. Encerramento de sessão (killSession)
        │
        ▼
[GLPI (Docker)] -> Fila de Chamados (Assistência -> Chamados)
```

---

## Por que estas decisões técnicas foram tomadas

- **Filtro `QoD >= 70%` e `CVSS >= 4.0`:** em varreduras não autenticadas, o OpenVAS atribui `QoD = 30%` a alertas baseados apenas em *banner* remoto (versão anunciada pelo serviço). Distribuições corporativas como Ubuntu aplicam *backports* de segurança mantendo o número da versão base; abrir chamado para `QoD < 70%` gera dezenas de falsos positivos e desgasta o time de operação. Da mesma forma, cortar abaixo de `CVSS 4.0` evita lotar o ITSM com achados `Log` e `Low`.
- **Idempotência com `OPENVAS_<host>_<oid>`:** a esteira precisa rodar de forma recorrente (semanal/mensal) sem duplicar chamados. Cada ticket inclui `[ID: OPENVAS_<host>_<oid>]` no corpo. Antes de abrir um novo chamado, o script consulta os tickets ativos (`status` diferente de `5` Solucionado e `6` Fechado) e pula qualquer ocorrência cuja chave já esteja aberta.
- **Separação entre varredura ativa e monitoramento passivo:** no modelo de Purdue, varreduras ativas controladas (`Safe-OT-Industrial`, `safe_checks = yes`, `Exclude Hosts`, concorrência de 1 host / 2 NVTs) funcionam bem na borda (Nível 3 / DMZ). Nos Níveis 1 e 2 (CLPs, RTUs e IHMs), a estratégia segura continua sendo captura e análise passiva de tráfego (`.pcap` / Zeek / Malcolm), sem injetar pacotes nos controladores.
- **MVP isolado das extensões (`extensions/`):** o `vuln2glpi.py` depende apenas de `requests` e `python-dotenv` e já foi validado ponta a ponta. As evoluções da v2 ficam separadas em `extensions/` para permitir evolução incremental sem quebrar o fluxo estável.

---

## Estrutura do repositório

```text
iot-scanflow/
├── README.md
├── vuln2glpi.py                 # MVP da integração OpenVAS (XML) -> GLPI (REST API)
├── docker-compose.yml           # Stack local de laboratório (GLPI + MariaDB)
├── requirements.txt             # Dependências do MVP (requests, python-dotenv)
├── .env.example                 # Modelo de variáveis de ambiente (apenas placeholders)
├── .gitignore                   # Bloqueio de .env, *.xml, *.pcap, logs e artefatos locais
├── docs/
│   ├── lab-overview.md          # Visão geral do projeto, stack e critérios de scan seguro
│   ├── 01-lab-in-home.md        # Fase 1: VMs isoladas, sync de feeds e relatório inicial
│   ├── 02-ciclo-remediacao-openvas.md  # Fase 2: hardening MQTT, LSC via SSH e Overrides
│   ├── 03-varredura-cirurgica-ta.md    # Fase 3: OT-SafeScan e prova de impacto zero em CLP
│   ├── 04-esteira-vuln2glpi.md  # Fase 4: setup do GLPI, regras de triagem e idempotência
│   ├── roadmap.md               # Especificação técnica das evoluções v2
│   └── images/                  # Evidências sanitizadas do OpenVAS e do GLPI
└── extensions/                  # Esqueleto modular da v2 (independente do MVP)
    ├── __init__.py
    ├── gmp_client.py            # Coleta automática via GMP (python-gvm)
    ├── lifecycle.py             # Fechamento automático de chamados remediados
    ├── enrichment.py            # Enriquecimento com CISA KEV e EPSS
    └── notifications.py         # Alertas ChatOps (Critical) e gancho Shuffle SOAR
```

---

## Pré-requisitos

- Python 3.10+
- Docker e Docker Compose (para subir o GLPI de laboratório localmente)
- Relatório XML exportado do Greenbone/OpenVAS (mantido localmente; arquivos `*.xml` são ignorados no Git)

---

## Como rodar o MVP

### 1. Subir o GLPI de laboratório (opcional se já tiver uma instância)

```bash
docker compose up -d
```

Acesse `http://localhost:8080`, conclua o assistente de instalação e habilite a API REST em **Configurar -> Geral -> API**. Gere o `App-Token` para o cliente da API e o `User-Token` em uma conta de serviço dedicada (ex.: `svc_openvas`). O passo a passo completo está em [docs/04-esteira-vuln2glpi.md](docs/04-esteira-vuln2glpi.md).

### 2. Configurar ambiente Python e variáveis

```bash
python -m venv .venv
# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# Linux/macOS:
# source .venv/bin/activate

pip install -r requirements.txt
```

Copie o `.env.example` para `.env` e preencha com os dados do seu ambiente local:

```bash
cp .env.example .env
```

Campos esperados no `.env`:

```ini
GLPI_URL=http://localhost:8080/api.php/v1
GLPI_APP_TOKEN=seu_app_token_aqui
GLPI_USER_TOKEN=seu_user_token_aqui
XML_FILE=ot_safescan_vuln.xml
```

> Nota: dependendo da versão da imagem do GLPI em uso, o endpoint REST pode ser `/apirest.php` (GLPI 10) ou `/api.php/v1`. Ajuste `GLPI_URL` conforme a resposta de `/initSession`.

### 3. Executar e validar a idempotência

```bash
python vuln2glpi.py
```

- **1a execução:** cria os chamados filtrados (`[CREATED] Ticket #...`) com severidade, impacto/urgência mapeados (`Critical` = 5/5, `High` = 4/4, `Medium` = 3/3), evidência técnica, passo de remediação e chave `[ID: OPENVAS_<host>_<oid>]`.
- **2a execução (mesmo XML):** detecta os tickets ativos e retorna `[SKIP] Já existe chamado ativo`, sem criar duplicatas.

---

## Evidências do laboratório

Fila de chamados gerada automaticamente no GLPI com priorização por CVSS:

![Fila de chamados no GLPI](docs/images/vuln2glpi-glpi-fila-chamados.png)

Detalhe de chamado `Critical` (CVSS 9.8) com CVE, evidência técnica, recomendação e chave de correlação:

![Detalhe de chamado Critical no GLPI](docs/images/vuln2glpi-glpi-ticket-critical-apache.png)

Detalhe de chamado `High` (CVSS 7.5) para serviço Modbus TCP exposto sem autenticação:

![Detalhe de chamado High no GLPI](docs/images/vuln2glpi-glpi-ticket-high-modbus.png)

---

## Documentação das fases

1. [Visão geral do projeto e critérios de scan seguro](docs/lab-overview.md)
2. [Fase 1 — Laboratório isolado (VMs, feeds e relatório inicial)](docs/01-lab-in-home.md)
3. [Fase 2 — Ciclo de remediação no OpenVAS (hardening, LSC e Overrides)](docs/02-ciclo-remediacao-openvas.md)
4. [Fase 3 — Varredura cirúrgica em ambientes TA críticos (impacto zero)](docs/03-varredura-cirurgica-ta.md)
5. [Fase 4 — Esteira automatizada OpenVAS -> Python -> GLPI](docs/04-esteira-vuln2glpi.md)

---

## Próximas integrações (Roadmap v2)

As quatro evoluções planejadas já possuem estrutura inicial em `extensions/` e especificação detalhada em [docs/roadmap.md](docs/roadmap.md), mantidas fora do fluxo principal para preservar o MVP:

1. **Coleta automática via GMP (`extensions/gmp_client.py`):** substituir o download manual do XML na interface web do Greenbone usando `python-gvm` sobre socket Unix ou TLS para autenticar, consultar status de tasks e baixar o XML diretamente.
2. **Fechamento automático de chamados (`extensions/lifecycle.py`):** comparar os achados do novo scan de um host com os tickets ativos (`OPENVAS_<host>_<oid>`) daquele mesmo host no GLPI; quando a vulnerabilidade deixar de aparecer, registrar um acompanhamento (`ITILFollowup`) com `"Remediação verificada no scan"` e atualizar o chamado para `Solucionado` (`status = 5`).
3. **Enriquecimento com CISA KEV e EPSS (`extensions/enrichment.py`):** cruzar os CVEs extraídos do XML com o catálogo CISA KEV (exploração ativa confirmada) e a API EPSS da FIRST (probabilidade de exploração em 30 dias) para elevar prioridade ou adicionar tags além do CVSS puro.
4. **Notificações de críticos e SOAR (`extensions/notifications.py`):** disparar alertas imediatos via webhook (ChatOps) para achados `Critical` (`CVSS >= 9.0`) e expor payload estruturado para encapsular a esteira em workflows do Shuffle junto ao ecossistema Wazuh.

---

## Sanitização e boas práticas de segurança

- Nenhum arquivo `.env`, relatório `.xml`, captura `.pcap` ou log de execução é versionado (`.gitignore` configurado).
- Todos os endereços IP documentados (`192.168.50.x`, `192.168.56.x`, `192.168.59.x`, `192.168.100.x`) pertencem exclusivamente às redes isoladas (`VMnet` / `Host-Only`) do laboratório local em VMware e containers Docker.
- Credenciais de exemplo em documentação usam placeholders e não devem ser reutilizadas em ambientes reais.
