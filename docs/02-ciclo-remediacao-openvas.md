# Fase 2: Ciclo de Remediação no OpenVAS (Hardening, LSC e Overrides)

Esta fase cobre o ciclo completo de tratamento de vulnerabilidades sobre o laboratório da Fase 1: **remediação técnica -> validação com varredura autenticada (LSC via SSH) -> governança de exceções (*Overrides*)**.

---

## 1. Cenário do Laboratório

| Componente | VM / Host | Endereço IP (Lab) | Stack / Serviços |
| --- | --- | --- | --- |
| **Scanner** | `IoT-Scanner` | `192.168.59.131` (gerência) | Greenbone Community Containers (Docker Compose) |
| **Alvos (IP Aliasing)** | `IoT-Targets` (Ubuntu 24.04) | `192.168.56.10` | DVWA (`80/tcp`) + SSH (`22/tcp`) |
|  |  | `192.168.56.20` | OWASP Juice Shop (`80/tcp`) + SSH (`22/tcp`) |
|  |  | `192.168.56.30` | Eclipse Mosquitto MQTT (`1883/tcp`) + SSH (`22/tcp`) |
|  |  | `192.168.56.40` | Apache Legado 2.4.49 (`80/tcp`) + SSH (`22/tcp`) |

- **Port List:** `Lab-IoT-Ports` (`T:22,80,443,1883`)
- **Scan Config:** `Full and fast Clone 1` (com `Nmap (NASL wrapper)` ativado)
- **Task:** `Scan-IoT-Lab-Fase2-Auth` (`Alterable Task: Yes`)

---

## 2. Execução Técnica

### Etapa 1: Remediação e Hardening do Mosquitto MQTT (`192.168.56.30`)

Objetivo: eliminar o achado *MQTT Broker Does Not Require Authentication* (`CVSS 6.4`, `QoD 99%`) e proteger o arquivo de senhas no disco com menor privilégio.

1. **Ajuste do `mosquitto.conf` (`~/iot-lab/mosquitto/config/mosquitto.conf`):**

```text
listener 1883
allow_anonymous false
password_file /mosquitto/config/passwd
```

2. **Criação do usuário e ajuste de permissões no volume:**

```bash
sed -i 's|./mosquitto.conf:/mosquitto/config/mosquitto.conf:ro|./mosquitto/config:/mosquitto/config|' ~/iot-lab/docker-compose.yml

docker compose run --rm --entrypoint sh iot-mqtt-broker -c \
  "mosquitto_passwd -c -b /mosquitto/config/passwd iot_user '<SENHA_MQTT_FORTE>' \
  && chown 1883:1883 /mosquitto/config/passwd \
  && chmod 0700 /mosquitto/config/passwd"

docker compose up -d iot-mqtt-broker
```

3. **Validação (teste negativo + teste positivo):**

```bash
# Deve falhar (Connection Refused: not authorised)
docker exec target-mosquitto mosquitto_pub -h 127.0.0.1 -t "lab/teste" -m "sem-senha"

# Deve concluir sem erro (exit code 0)
docker exec target-mosquitto mosquitto_pub -h 127.0.0.1 -u iot_user -P '<SENHA_MQTT_FORTE>' -t "lab/teste" -m "com-senha"
```

---

### Etapa 2: Preparação do *Authenticated Scan* (LSC via SSH)

Para que o OpenVAS leia o banco real de pacotes instalados (`dpkg -l`) e pare de gerar falsos positivos por *banner*, foi criada uma conta de serviço sem privilégio de `root`/`sudo` na `IoT-Targets`:

```bash
sudo adduser --disabled-password --gecos "OpenVAS Scanner" openvas-scan
echo "openvas-scan:<SENHA_LSC_LAB>" | sudo chpasswd
id openvas-scan
```

Validação de leitura de pacotes a partir da `IoT-Scanner`:

```bash
ssh openvas-scan@192.168.56.10 "dpkg -l openssh-server"
# Saída esperada: ii  openssh-server  1:9.6p1-3ubuntu13.20  amd64
```

No painel do OpenVAS:
- **Credential (`Configuration -> Credentials`):** `SSH-IoT-Targets-Lab` (`Username + Password`, usuário `openvas-scan`).
- **Target (`Configuration -> Targets`):** `Lab-IoT-Targets-Auth` apontando para os 4 IPs com credencial SSH na porta `22`.
- Monitoramento em tempo real do motor: `docker compose logs --tail=20 -f ospd-openvas`.

---

### Etapa 3: Governança de Exceções (*Override*)

Reclassificação do alerta **`TCP Timestamps Information Disclosure`** (`CVSS 2.6 Low`, `OID 1.3.6.1.4.1.25623.1.0.80091`).

- **Justificativa técnica:** o `Detection Result` mostrou `Packet 1: 1645577820` e `Packet 2: 1377620474` (1s de intervalo). O valor menor no segundo pacote comprova randomização de *offset* por conexão no kernel Linux moderno, neutralizando o cálculo de *uptime* do host.
- **Regra criada (`New Override`):**
  - `Active`: `yes, always`
  - `Hosts / Result`: `Any` (aplicado aos 4 IPs do lab)
  - `New Severity`: `False Positive` (ou `Log`)
  - **Filtro de produção:** `apply_overrides=1 levels=hml rows=100 min_qod=70 first=1 sort-reverse=severity`

---

## 3. Comparativo Antes vs. Depois

| Cenário / Filtro | Total de Achados | Severidade Máxima | Evidência Principal |
| --- | --- | --- | --- |
| **Fase 1 (Não Autenticado, `min_qod=30`)** | **115** | **6.4 (Medium) / 9.8 banner** | MQTT anônimo exposto no `.30`; alto volume de ruído por banner (`OpenSSH 9.6p1`). |
| **Fase 2 (Autenticado, `min_qod=30`)** | **193** | **8.8 (High)** | Demonstrou que baixar `QoD` para `30%` em scan autenticado reintroduz falsos positivos de versão base (`Sudo`, `OpenSSH regreSSHion`) que ignoram *backports* do Ubuntu. |
| **Fase 2 (Autenticado, `min_qod=70`, sem Override)** | **19** | **5.8 (Medium)** | **MQTT 6.4 eliminado.** Novo achado interno de kernel (*RFDS / INTEL-SA-00898*, CVSS 4.6) confirmou que o LSC via SSH auditou o sistema operacional. |
| **Fase 2 (Autenticado, `min_qod=70`, com Override)** | **15** | **5.8 (Medium)** | Os 4 alertas de `TCP Timestamps` saíram da fila ativa com justificativa registrada em **Scans -> Overrides**. |

---

## 4. Por que isso importa na esteira automatizada

- **Remediação de rede vs. hardening local:** desativar `allow_anonymous` elimina a brecha visível pela rede; restringir o `passwd` (`chmod 0700`, dono `1883:1883`) impede que usuários locais do host leiam os hashes das credenciais dos sensores.
- **Por que `min_qod=70%` é obrigatório no `vuln2glpi.py`:** em integrações com ITSM/SOAR, enviar `QoD < 70%` abre dezenas de chamados falsos baseados em *banner*. O `min_qod=30%` serve apenas para triagem manual pontual quando não há autenticação disponível.
- **Overrides como trilha de auditoria:** silenciar exceções mitigadas via *Override* mantém histórico (autor, data e evidência) sem poluir a fila de tickets.
