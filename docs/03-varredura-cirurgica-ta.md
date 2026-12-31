# Fase 3: Varredura Cirúrgica em Ambientes TA Críticos (Impacto Zero)

Em redes industriais e de Tecnologia de Automação (TA/OT), varreduras ativas executadas sem controle podem travar pilhas TCP/IP antigas de Controladores Lógicos Programáveis (CLPs), derrubar supervisórios (SCADA/IHM) e paralisar linhas de produção.

O cenário **OT-SafeScan** comprova tecnicamente como operar o Greenbone/OpenVAS em segmentos de borda (Nível 3 do Modelo de Purdue) mantendo **impacto operacional zero** em um ativo crítico de chão de fábrica posicionado na mesma sub-rede.

---

## 1. Arquitetura do Cenário

Rede isolada de varredura `192.168.56.0/24` (`ens34`) separada da rede de gerência `192.168.59.0/24` (`ens33`).

| Ativo / VM | IP (`ens34`) | Papel no Laboratório | Sistema / Serviço |
| --- | --- | --- | --- |
| **`IoT-Scanner`** | `192.168.56.132` | Scanner de Vulnerabilidades | Greenbone / OpenVAS Community Edition |
| **`IoT-Targets`** (Aliases) | `192.168.56.10` | Ativo de Borda | Ubuntu 24.04 — OpenSSH `9.6p1`, Apache `2.4.25`, Dnsmasq `2.91` |
| **`IoT-Targets`** (Aliases) | `192.168.56.20` | Ativo de Borda | Ubuntu 24.04 — OpenSSH `9.6p1`, HTTP (`80/tcp`), Dnsmasq `2.91` |
| **`IoT-Targets`** (Aliases) | `192.168.56.30` | Broker / Alvo de Latência | Ubuntu 24.04 — monitorado continuamente via `ping` |
| **`IoT-Targets`** (Aliases) | `192.168.56.40` | Ativo de Borda | Ubuntu 24.04 — OpenSSH `9.6p1`, Apache `2.4.49`, Dnsmasq `2.91` |
| **`CLP-Simulado` (Crítico)** | **`192.168.56.50`** | **Ativo TA Protegido (Fora de Escopo)** | Simulador Python **Modbus TCP (`502/tcp`)** gravando `clp_access.log` |
| **Host VMware** | `192.168.56.1` | Adaptador Host-Only | Sistema hospedeiro do laboratório |

---

## 2. Preparação do Ativo Crítico (Simulador CLP Modbus TCP)

Na VM `IoT-Targets`, foi adicionado o IP alias `192.168.56.50/24` na interface isolada e iniciado um listener Python sem dependências externas na porta `502/tcp` para registrar qualquer tentativa de conexão:

```bash
sudo ip addr add 192.168.56.50/24 dev ens34
```

```python
# ~/ot-safescan/clp_modbus.py
import datetime
import socket

HOST = "192.168.56.50"
PORT = 502

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(5)
    print(f"[CLP-SIM] Modbus TCP ativo em {HOST}:{PORT} — aguardando conexoes...")
    while True:
        conn, addr = s.accept()
        with conn:
            ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            msg = f"[{ts}] CONEXAO RECEBIDA de {addr[0]}:{addr[1]}"
            print(msg, flush=True)
            with open("clp_access.log", "a") as f:
                f.write(msg + "\n")
            data = conn.recv(1024)
            if data:
                conn.sendall(data[:6] + b"\x01\x03\x02\x00\x2A")
```

Antes das varreduras, um teste controlado com `nc -zv 192.168.56.50 502` a partir da `IoT-Scanner` confirmou que o log estava operacional:

```text
[2026-12-31 01:44:13] CONEXAO RECEBIDA de 192.168.56.132:59412
```

---

## 3. Governança de Escopo e Hardening no OpenVAS

### 3.1 Target da VLAN (`VLAN-OT-Lab-Safe`)

- **Hosts (CIDR):** `192.168.56.0/26` (`.1` a `.62`, cobrindo os servidores `.10`–`.40` e o CLP `.50`, sem atingir o scanner `.132`).
- **Exclude Hosts:** `192.168.56.50` (trava explícita impedindo o motor de tocar o CLP).
- **Port List:** `Lab-IoT-Ports`.
- **Alive Test:** `Scan Config Default`.
- **SSH Credential:** `SSH-IoT-Targets-Lab` (`22/tcp`, usuário `openvas-scan`) para varredura autenticada (LSC).

### 3.2 Perfil Endurecido (`Safe-OT-Industrial`)

Clonado de `Full and fast` com duas travas complementares:

1. **Desativação e congelamento (`Trend = Static ->`):** as famílias `Denial of Service` (`0 of 2408`) e `Brute force attacks` (`0 of 9`) foram desmarcadas e fixadas como estáticas (`->`). Sem isso, uma atualização futura do feed da Greenbone reativaria novos plugins agressivos automaticamente.
2. **Trava de motor (`safe_checks = yes`):** mantida ativa nas *Scanner Preferences*, bloqueando NVTs classificados como `ACT_DESTRUCTIVE_ATTACK`, `ACT_DENIAL`, `ACT_KILL_HOST` e `ACT_FLOOD`.

### 3.3 Controle de Concorrência (*Throttling*)

- **Maximum concurrently scanned hosts:** `1`
- **Maximum concurrently executed NVTs per host:** `2` (varredura de vulnerabilidades) e `4` (*Discovery*)

---

## 4. Execução e Achados

### Fase 1 — Inventário da VLAN (`OT-SafeScan-Discovery`)

- **Perfil:** `System Discovery` | **Duração:** 9 minutos (`01:59:33` às `02:08:55 UTC`)
- **Hosts ativos descobertos:** 5 (`192.168.56.1`, `.10`, `.20`, `.30` e `.40`) — `.50` excluído com sucesso.
- **LSC via SSH:** validado nos 4 servidores Ubuntu (`QoD 97%`).
- **Entregáveis:** inventário exportado em `CSV Hosts` e relatório PDF (mantidos localmente fora do Git).

### Fase 2 — Varredura de Vulnerabilidades (`OT-SafeScan-Vuln`)

- **Perfil:** `Safe-OT-Industrial` | **Duração:** 55 minutos (`02:57` às `03:52 UTC`, reflexo do *throttling* conservador)
- **Achados (`min_qod=70%`, `apply_overrides=0`):** **20 vulnerabilidades** (`0` Críticas, `0` Altas, `7` Médias, `13` Baixas) e **21 aplicações/CPEs** inventariadas.

| Vulnerabilidade / CVE | CVSS | Hosts | Porta / Vetor | Observação Técnica |
| --- | --- | --- | --- | --- |
| **HTTP Debugging Methods (TRACE/TRACK) Enabled** | `5.8` (Medium) | `.40` | `80/tcp` | Métodos de depuração ativos no Apache `2.4.49`. |
| **Missing 'HttpOnly' Cookie Attribute (HTTP)** | `5.0` (Medium) | `.10` | `80/tcp` | Cookie de sessão sem flag `HttpOnly`. |
| **Cleartext Transmission of Sensitive Information** | `4.8` (Medium) | `.10` | `80/tcp` | Login HTTP sem TLS. |
| **Missing Linux Kernel mitigations for RFDS (`CVE-2023-28746`)** | `4.6` (Medium) | `.10`–`.40` | `general/tcp` | Detectado exclusivamente via SSH autenticado (LSC). |
| **Weak MAC Algorithm(s) Supported (SSH)** | `2.6` (Low) | `.10`–`.40` | `22/tcp` | Endurecimento recomendado no `sshd_config`. |
| **TCP Timestamps Information Disclosure** | `2.6` (Low) | `.10`–`.40` | `general/tcp` | Mitigável via *Override* (`apply_overrides=1`). |
| **ICMP Timestamp Reply (`CVE-1999-0524`)** | `2.1` (Low) | `.1`, `.10`–`.40` | `general/icmp` | Resposta padrão de rede interna. |

---

## 5. Validação de Impacto Zero (Evidências)

Durante ambas as varreduras, todo o tráfego da interface `ens34` foi gravado via `tcpdump` na `IoT-Targets` e a latência foi monitorada continuamente via `ping -i 1 -D 192.168.56.30`.

### Camada de aplicação (`clp_access.log`)

Após 9 minutos de *Discovery* e 55 minutos de *Vulnerability Scan*, o arquivo permaneceu contendo apenas o teste manual pré-scan:

```text
lab@iot-targets:~/ot-safescan$ cat ~/ot-safescan/clp_access.log
[2026-12-31 01:44:13] CONEXAO RECEBIDA de 192.168.56.132:59412
```

### Camada de rede (`.pcap`)

A filtragem dos dois arquivos `.pcap` confirmou **0 pacotes** originados ou destinados ao IP `192.168.56.50`:

```text
lab@iot-targets:~/ot-safescan$ tcpdump -nn -r ~/ot-safescan/ot_safescan_discovery.pcap host 192.168.56.50
reading from file ot_safescan_discovery.pcap, link-type EN10MB (Ethernet), snapshot length 262144

lab@iot-targets:~/ot-safescan$ tcpdump -nn -r ~/ot-safescan/ot_safescan_vuln.pcap host 192.168.56.50
reading from file ot_safescan_vuln.pcap, link-type EN10MB (Ethernet), snapshot length 262144
```

### Estabilidade de rede

O monitoramento de latência contra `192.168.56.30` registrou **0% de perda de pacotes** durante toda a execução.

---

## 6. Limite Arquitetural (Ativo vs. Passivo)

Este laboratório demonstra que o OpenVAS pode operar na borda industrial (**Nível 3 / DMZ do Modelo de Purdue**) quando combinado com `Exclude Hosts`, `Safe-OT-Industrial` (`Trend = Static`), *throttling* e LSC.

Para **Níveis 1 e 2 (CLPs, RTUs e IHMs em produção)**, a recomendação continua sendo **monitoramento passivo de rede** (espelhamento SPAN/TAP alimentando Zeek/Malcolm), sem varredura ativa. Os arquivos `.pcap` gerados nesta fase servem de insumo direto para testes futuros de análise passiva.
