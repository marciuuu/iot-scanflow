# Fase 1: Laboratório Isolado (VMs, Feeds e Primeiro Relatório)

Esta etapa documenta a montagem do laboratório isolado em VMware Workstation com **Greenbone/OpenVAS** e quatro alvos simulados via **IP Aliasing**, incluindo o troubleshooting de sincronização de feeds e a investigação da falha inicial de descoberta de portas.

---

## 1. Especificação das VMs

As duas VMs usam **Ubuntu Server 24.04 LTS** sem interface gráfica para economizar RAM e manter a administração via SSH.

| Parâmetro | VM 1: `IoT-Scanner` (OpenVAS) | VM 2: `IoT-Targets` (Alvos IoT/Web) |
| --- | --- | --- |
| **Sistema Operacional** | Ubuntu Server 24.04 LTS (Minimal) | Ubuntu Server 24.04 LTS (Minimal) |
| **vCPUs** | 4 núcleos (mín. 2) | 2 núcleos (mín. 1) |
| **Memória RAM** | 6 GB a 8 GB *(4 GB costuma falhar no sync do SCAP)* | 2 GB |
| **Disco (SCSI)** | 40 GB *(thin provisioned)* | 20 GB *(thin provisioned)* |
| **Interface 1 (Gerência)** | NAT (`192.168.59.0/24`) | NAT temporária para baixar imagens (desconectar depois) |
| **Interface 2 (Rede Lab)** | Rede isolada `VMnet2` / `Host-Only` (`192.168.56.0/24`) | Rede isolada `VMnet2` / `Host-Only` (`192.168.56.0/24`) |

> Os endereços IP citados neste documento são de redes virtuais isoladas no VMware Workstation, sem roteamento para ambientes externos ou corporativos.

---

## 2. Provisionamento da VM `IoT-Scanner`

1. **Instalação do sistema base:** instalar o Ubuntu Server 24.04 com **OpenSSH Server** habilitado e **sem** instalar Docker via Snap (o repositório oficial via `apt` evita conflitos de permissão nos volumes do Greenbone).
2. **Rede isolada via Netplan:** manter a placa de gerência em DHCP e fixar o IP estático na interface dedicada ao laboratório (`ens34` / `ens36`, conforme `ip -br a`):

```yaml
network:
  version: 2
  ethernets:
    ens33:
      dhcp4: true
    ens34:
      addresses:
        - 192.168.56.132/24
```

Aplicar com `sudo netplan apply`.

3. **Instalação do Docker Engine oficial:**

```bash
sudo apt update && sudo apt upgrade -y
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER"
newgrp docker
```

4. **Snapshot de segurança:** salvar o snapshot `Base-Docker-Pronto` antes de baixar as imagens do Greenbone.
5. **Subida do Greenbone Community Containers:**

```bash
mkdir -p ~/greenbone-community-container && cd ~/greenbone-community-container
curl -f -L https://greenbone.github.io/docs/latest/_static/docker-compose.yml -o docker-compose.yml
```

Para acessar a interface web (GSA) a partir do host, ajustar o mapeamento de porta do serviço `gsa` de `127.0.0.1:9392:80` para `0.0.0.0:9392:80` (ou proxy HTTPS na rede de gerência) e subir a stack:

```bash
docker compose pull
docker compose up -d
```

---

## 3. Troubleshooting do Sync Inicial de Feeds (SCAP / PostgreSQL)

Durante a primeira sincronização dos feeds (**NVT**, **SCAP**, **CERT** e **GVMD_DATA**), o container `gvmd` encerrou com `Received Aborted signal` na etapa de carga do `scap2.cpe_matches`, após reinício/recuperação do PostgreSQL sob pico de memória.

### Diagnóstico e correção aplicada

1. **Verificar causa do `Aborted` e eventual OOM:**

```bash
cd ~/greenbone-community-container
docker compose logs --tail=40 gvmd | grep -B 12 "Aborted"
dmesg -T | grep -i -E "oom|killed" | tail -n 5
```

2. **Adicionar 4 GB de Swap para absorver o pico do parsing XML do SCAP:**

```bash
sudo fallocate -l 4G /swapfile
sudo chmod 600 /swapfile
sudo mkswap /swapfile
sudo swapon /swapfile
free -h
```

3. **Remover o esquema temporário `scap2` órfão e recriar o `gvmd`:**

```bash
docker compose exec -u postgres pg-gvm psql -d gvmd -c "DROP SCHEMA IF EXISTS scap2 CASCADE;"
docker compose up -d --force-recreate gvmd
docker compose logs -f --tail=20 gvmd
```

4. **Validação:** confirmar todos os 4 feeds em estado **Current** na interface web e tirar o snapshot `OpenVAS-Pronto`.

![Feed de NVTs sincronizado no OpenVAS](images/lab-openvas-nvts.png)

> Dica operacional: desligar a VM sempre de forma limpa (`sudo shutdown -h now`) evita que o PostgreSQL entre em *recovery mode* durante o carregamento de feeds.

---

## 4. Provisionamento da VM `IoT-Targets` e IP Aliasing

Para simular quatro ativos distintos sem criar quatro VMs separadas, foi configurado **IP Aliasing** via Netplan na interface `ens34` da `IoT-Targets`, publicando cada container em seu próprio IP da rede `192.168.56.0/24`:

| IP do Alvo | Porta | Serviço / Container | Cenário Simulado |
| --- | --- | --- | --- |
| `192.168.56.10` | `80/tcp` | **DVWA** (Apache 2.4.25 + PHP) | Aplicação web legada: login em texto claro, cookies inseguros, listagem de diretórios e servidor obsoleto. |
| `192.168.56.20` | `80/tcp` | **OWASP Juice Shop** | Aplicação web moderna (SPA) para testar o limite de um scanner de infraestrutura frente a falhas de lógica (DAST). |
| `192.168.56.30` | `1883/tcp` | **Eclipse Mosquitto (MQTT)** | Broker de mensageria IoT/IIoT sem autenticação (`allow_anonymous true`). |
| `192.168.56.40` | `80/tcp` | **Apache HTTP Server 2.4.49** | Servidor legado vulnerável a Path Traversal / RCE (`CVE-2021-41773`). |

**Observação sobre IP Aliasing:** serviços do sistema operacional que escutam em `0.0.0.0` (como o `sshd` na porta `22/tcp`) passam a responder nos quatro endereços IP. Por isso, achados da camada de SO/SSH aparecem replicados nos 4 hosts do relatório.

Após validar as portas e serviços, a placa `NAT` temporária da `IoT-Targets` foi desconectada no VMware para manter os alvos estritamente isolados, salvando o snapshot `Targets-Prontos`.

---

## 5. Configuração da Varredura e Troubleshooting Técnico

Foram criados no painel do OpenVAS:
- **Port List (`Lab-IoT-Ports`):** `T:22,80,443,1883`
- **Target (`Lab-IoT-Targets-Fast`):** `192.168.56.10, .20, .30, .40` com `Consider Hosts as Alive`
- **Scan Config (`Full and fast Clone 1`):** clonada de `Full and fast`
- **Task (`Scan-IoT-Lab-Fast Clone 1`):** vinculada ao target e à scan config customizada

### 5.1 Erro 1: Relatório retornando `Ports (0 of 0)` e apenas `2.1 (Low)`

- **Sintoma:** as duas primeiras tarefas (`Scan-IoT-Lab` e `Scan-IoT-Lab-Fast`) encerravam em ~5 minutos marcando 4 hosts ativos, mas `Ports (0 of 0)` e apenas alertas `ICMP Timestamp Reply`.
- **Investigação:**
  1. Executar `nmap` manualmente dentro do container `ospd-openvas` (como `root` e como usuário `ospd-openvas`) confirmou `80/tcp` e `1883/tcp` abertas em 12 segundos — descartando firewall, rede ou permissões.
  2. Consulta direta no banco `gvmd` (`pg-gvm`) mostrou apenas 5 testes genéricos por host, sem execução de nenhum *port scanner*.
  3. Checagem de `ulimit -n` (`1024`) descartou o bug conhecido de `nofile` elevado em containers Docker no Ubuntu 24.04.
  4. Inspeção dos logs em `/var/log/openvas/openvas.log` (com `log_whole_attack = yes` temporário) e revisão da Scan Config revelou a causa raiz: **a família `Port scanners` estava com `0 of 9` plugins marcados**.
- **Correção:** habilitar **Nmap (NASL wrapper)** (`OID 1.3.6.1.4.1.25623.1.0.14259`) na Scan Config clonada e remover `log_whole_attack = yes` ao fim do diagnóstico para evitar crescimento excessivo de logs.

![Tarefas de scan no OpenVAS mostrando a evolução após a correção](images/lab-openvas-tasks.png)

### 5.2 Erro 2: `CVEs (0 of 0)` mesmo detectando Apache 2.4.49 e 2.4.25

- **Sintoma:** a aba `Applications` listava corretamente `cpe:/a:apache:http_server:2.4.49` e `2.4.25`, mas `Results` exibia apenas 16 itens (máximo `6.4 Medium`).
- **Causa raiz:** o filtro padrão do OpenVAS usa `min_qod=70`. Em varreduras **não autenticadas**, detecções baseadas apenas na versão anunciada no banner recebem `QoD = 30%`, pois o scanner não consegue confirmar se houve *backport* de patch pelo mantenedor do SO.
- **Solução para triagem inicial:** ajustar o filtro para `min_qod=30` (`apply_overrides=0 levels=chml min_qod=30`) para inspecionar os potenciais CVEs de versão — o que motivou a adoção de varredura autenticada (LSC) na Fase 2.

---

## 6. Resultados Consolidados da Fase 1 (`min_qod=30`)

A varredura corrigida (`Scan-IoT-Lab-Fast Clone 1`, ~25 minutos) identificou **115 achados** distribuídos nos 4 alvos:

| Host (IP) | Serviço Principal | Critical | High | Medium | Low | Total | Maior CVSS |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `192.168.56.10` | DVWA (Apache 2.4.25) | 12 | 16 | 21 | 6 | **55** | **9.8 (Critical)** |
| `192.168.56.40` | Apache Legacy (2.4.49) | 8 | 6 | 13 | 7 | **34** | **9.8 (Critical)** |
| `192.168.56.30` | Mosquitto MQTT (`1883/tcp`) | 0 | 2 | 6 | 6 | **14** | **8.1 (High) / 6.4 (MQTT)** |
| `192.168.56.20` | OWASP Juice Shop | 0 | 2 | 4 | 6 | **12** | **8.1 (High — SSH)** |
| **Total (4 hosts)** | — | **20** | **26** | **44** | **25** | **115** | **9.8 (Critical)** |

![Resultados detalhados do relatório no OpenVAS](images/lab-openvas-report-results.png)

![Visão de hosts descobertos no OpenVAS](images/lab-openvas-hosts.png)

![Resumo de vulnerabilidades por severidade e QoD](images/lab-openvas-vulnerabilities.png)

---

## 7. Principais aprendizados práticos

- **Infraestrutura vs. DAST:** o `192.168.56.20` (OWASP Juice Shop) não gerou nenhum achado na porta `80/tcp`. O OpenVAS avalia infraestrutura, serviços, versões e protocolos de rede; falhas de lógica de aplicação (SQLi, XSS, Broken Access Control) exigem scanners DAST como OWASP ZAP ou Burp Suite.
- **Protocolos IoT expostos:** o achado `MQTT Broker Does Not Require Authentication` (`CVSS 6.4`, `QoD 99%`) demonstrou na prática o risco de publicar telemetria industrial sem autenticação ou TLS.
- **Ruído de banner sem autenticação:** alertas como `regreSSHion` no OpenSSH `9.6p1` do Ubuntu 24.04 apareceram com `QoD 30%` porque o scanner não consegue validar *backports* sem acesso autenticado (LSC) ao gerenciador de pacotes.
- **Risco em redes OT:** rodar `Full and fast` sem restrições só é seguro em laboratório ou servidores de TI; em ambientes industriais, exige controle de escopo, perfil endurecido e monitoramento passivo para ativos de chão de fábrica (tratados na Fase 3).
