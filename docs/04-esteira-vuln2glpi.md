# Fase 4: Esteira Automatizada de Vulnerabilidades (OpenVAS -> Python -> GLPI)

Esta fase fecha a ponta operacional do **IoT ScanFlow**: transforma o XML exportado do OpenVAS em **chamados priorizados, padronizados e sem duplicidade** direto na fila do **GLPI**, eliminando a entrega manual de relatórios PDF extensos.

---

## 1. Fluxo da Esteira

```text
[OpenVAS: OT-SafeScan-Vuln]
        │  Exportação XML (apply_overrides=1 levels=chm min_qod=70)
        ▼
[vuln2glpi.py]
  ├── 1. Parser XML (Host, Porta, CVSS, QoD, CVE, OID, Evidência, Solução)
  ├── 2. Triagem (QoD >= 70% e CVSS >= 4.0)
  ├── 3. Autenticação REST (GET /initSession -> Session-Token)
  ├── 4. Deduplicação (GET /Ticket ativos -> busca OPENVAS_<host>_<oid>)
  ├── 5. Criação do chamado (POST /Ticket)
  └── 6. Encerramento limpo (GET /killSession)
        │
        ▼
[GLPI (Docker)] -> Assistência -> Chamados
```

---

## 2. Provisionamento do GLPI e Ativação da API REST

1. **Subir a stack de laboratório (`docker-compose.yml`):**

```bash
docker compose up -d
```

2. **Concluir o assistente web em `http://localhost:8080`:** selecionar o idioma, conectar no host `mariadb` com a base `glpidb` e concluir a instalação inicial.
3. **Habilitar a API REST:**
   - Acessar **Configurar -> Geral -> API**.
   - Ativar **Habilitar API REST = Sim** e **Habilitar login com token externo = Sim**.
   - Em **Clientes da API**, adicionar o cliente `Vuln2GLPI`, marcar **Usar token de aplicativo (`app_token`)** e copiar o **`App-Token`** gerado.
4. **Criar conta de serviço dedicada (menor privilégio):**
   - Em **Administração -> Usuários -> Adicionar**, criar `svc_openvas` com perfil técnico apropriado.
   - Em **Configurações -> Chaves de acesso remoto**, gerar o **Token da API** (`User-Token`).
5. **Validar a autenticação via `curl`:**

```bash
curl -X GET "http://localhost:8080/apirest.php/initSession" \
  -H "Content-Type: application/json" \
  -H "App-Token: <SEU_APP_TOKEN>" \
  -H "Authorization: user_token <SEU_USER_TOKEN>"
```

O retorno esperado é HTTP `200 OK` com `{"session_token": "..."}`.

> Dependendo da versão da imagem do GLPI utilizada, o prefixo da API REST pode ser `/apirest.php` ou `/api.php/v1`. Configure `GLPI_URL` no `.env` conforme o endpoint validado no passo acima.

---

## 3. Exportação do XML no OpenVAS

1. Abrir o relatório da tarefa (`OT-SafeScan-Vuln` ou equivalente).
2. Aplicar o filtro operacional na barra superior:
   `apply_overrides=1 levels=chm min_qod=70`
3. Exportar no formato **`XML`** e salvar localmente como `ot_safescan_vuln.xml` (ignorado automaticamente pelo `.gitignore`).

---

## 4. Regras de Negócio do MVP (`vuln2glpi.py`)

| Regra | Comportamento Implementado |
| --- | --- |
| **Triagem (Filtro)** | Descarta qualquer item com `QoD < 70%` ou `CVSS < 4.0`, evitando ruído de *banner* (`QoD 30%`) e chamados `Log`/`Low`. |
| **Prioridade no GLPI (escala 1–5)** | `CVSS >= 9.0` (`Critical`): `impact=5`, `urgency=5`<br>`CVSS 7.0–8.9` (`High`): `impact=4`, `urgency=4`<br>`CVSS 4.0–6.9` (`Medium`): `impact=3`, `urgency=3` |
| **Deduplicação (Idempotência)** | Insere `[ID: OPENVAS_<host>_<oid>]` no corpo do chamado. Antes de criar um ticket, consulta todos os chamados ativos (`status` diferente de `5` Solucionado e `6` Fechado) e pula qualquer chave já presente. |
| **Formato do Ticket (`POST /Ticket`)** | `type = 1` (Incidente), título `[Vuln - <Severidade>] <host> - <nome> (CVSS <nota>)` e corpo HTML limpo contendo host, porta, CVSS, QoD, CVE, NVT OID, evidência técnica, passo de remediação e chave de correlação. |
| **Higiene de Sessão** | Executa `GET /killSession` no bloco `finally`, garantindo revogação do `Session-Token` mesmo em caso de falha intermediária. |

---

## 5. Validação de Idempotência e Evidências

1. **Execução 1 (`python vuln2glpi.py`):** abre os chamados filtrados na fila do GLPI (`[CREATED] Ticket #1`, `#2`, ...).
2. **Execução 2 (mesmo XML):** identifica que as chaves `OPENVAS_<host>_<oid>` já existem em tickets ativos e imprime `[SKIP] Já existe chamado ativo`, encerrando com **0 duplicatas**.

### Evidências capturadas no GLPI

Fila de chamados criada automaticamente pela conta `svc_openvas`:

![Fila de chamados no GLPI](images/vuln2glpi-glpi-fila-chamados.png)

Chamado `Critical` (`CVSS 9.8`) com CVE, evidência técnica, remediação e chave `OPENVAS_<host>_<oid>`:

![Detalhe de chamado Critical no GLPI](images/vuln2glpi-glpi-ticket-critical-apache.png)

Chamado `High` (`CVSS 7.5`) para serviço Modbus TCP exposto sem autenticação:

![Detalhe de chamado High no GLPI](images/vuln2glpi-glpi-ticket-high-modbus.png)
