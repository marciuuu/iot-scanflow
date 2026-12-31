import os
import sys
import xml.etree.ElementTree as ET
import requests
from dotenv import load_dotenv

load_dotenv()

GLPI_URL = os.getenv("GLPI_URL", "").rstrip("/")
APP_TOKEN = os.getenv("GLPI_APP_TOKEN", "")
USER_TOKEN = os.getenv("GLPI_USER_TOKEN", "")
XML_FILE = os.getenv("XML_FILE", "ot_safescan_vuln.xml")

MIN_QOD = 70.0
MIN_CVSS = 4.0


def init_session() -> str:
    headers = {
        "Content-Type": "application/json",
        "App-Token": APP_TOKEN,
        "Authorization": f"user_token {USER_TOKEN}",
    }
    resp = requests.get(f"{GLPI_URL}/initSession", headers=headers, timeout=15)
    resp.raise_for_status()
    return resp.json()["session_token"]


def kill_session(session_token: str) -> None:
    headers = {
        "App-Token": APP_TOKEN,
        "Session-Token": session_token,
    }
    try:
        requests.get(f"{GLPI_URL}/killSession", headers=headers, timeout=10)
    except requests.RequestException:
        pass


def get_active_tickets(session_token: str) -> list[dict]:
    """Retorna todos os chamados ativos (status != 5 Solucionado e != 6 Fechado)."""
    headers = {
        "App-Token": APP_TOKEN,
        "Session-Token": session_token,
    }
    resp = requests.get(
        f"{GLPI_URL}/Ticket",
        headers=headers,
        params={"range": "0-1000"},
        timeout=15,
    )
    if resp.status_code in (200, 206):
        tickets = resp.json()
        if isinstance(tickets, list):
            return [t for t in tickets if t.get("status") not in (5, 6)]
    return []


def map_priority(cvss: float) -> tuple[str, int, int]:
    """Mapeia CVSS para (Label, impact, urgency) na escala 1-5 do GLPI."""
    if cvss >= 9.0:
        return "Critical", 5, 5
    if cvss >= 7.0:
        return "High", 4, 4
    return "Medium", 3, 3


def parse_openvas_xml(xml_path: str) -> list[dict]:
    if not os.path.exists(xml_path):
        print(f"[ERRO] Arquivo XML não encontrado: {xml_path}")
        sys.exit(1)

    tree = ET.parse(xml_path)
    root = tree.getroot()

    findings = []
    seen_in_xml = set()

    for res in root.findall(".//results/result"):
        qod_text = res.findtext("qod/value", default="0").strip()
        try:
            qod = float(qod_text)
        except ValueError:
            qod = 0.0

        sev_text = res.findtext("severity", default="0").strip()
        try:
            cvss = float(sev_text)
        except ValueError:
            cvss = 0.0

        if qod < MIN_QOD or cvss < MIN_CVSS:
            continue

        host = (res.findtext("host") or "N/A").strip()
        port = (res.findtext("port") or "general/tcp").strip()

        nvt = res.find("nvt")
        oid = nvt.get("oid", "unknown") if nvt is not None else "unknown"
        name = (nvt.findtext("name") if nvt is not None else None) or res.findtext("name") or "Vulnerabilidade sem título"
        name = name.strip()

        cves = []
        if nvt is not None:
            for ref in nvt.findall(".//refs/ref"):
                if ref.get("type") == "cve" and ref.get("id"):
                    cves.append(ref.get("id"))
        cve_str = ", ".join(sorted(set(cves))) if cves else "N/A"

        description = (res.findtext("description") or "Sem detalhes técnicos.").strip()
        solution = (
            (nvt.findtext("solution") if nvt is not None else None)
            or "Consultar documentação do fabricante para remediação."
        ).strip()

        corr_id = f"OPENVAS_{host}_{oid}"
        if corr_id in seen_in_xml:
            continue
        seen_in_xml.add(corr_id)

        findings.append(
            {
                "corr_id": corr_id,
                "host": host,
                "port": port,
                "cvss": cvss,
                "qod": qod,
                "oid": oid,
                "name": name,
                "cve": cve_str,
                "description": description,
                "solution": solution,
            }
        )

    return findings


def create_ticket(session_token: str, item: dict) -> int:
    headers = {
        "Content-Type": "application/json",
        "App-Token": APP_TOKEN,
        "Session-Token": session_token,
    }
    sev_label, impact, urgency = map_priority(item["cvss"])

    title = f"[Vuln - {sev_label}] {item['host']} - {item['name']} (CVSS {item['cvss']:.1f})"
    content = (
        f"<h3>Resumo da Vulnerabilidade</h3>"
        f"<ul>"
        f"<li><b>Host:</b> {item['host']}</li>"
        f"<li><b>Porta:</b> {item['port']}</li>"
        f"<li><b>CVSS:</b> {item['cvss']:.1f} ({sev_label})</li>"
        f"<li><b>QoD:</b> {item['qod']:.0f}%</li>"
        f"<li><b>CVE:</b> {item['cve']}</li>"
        f"<li><b>NVT OID:</b> {item['oid']}</li>"
        f"</ul>"
        f"<h3>Evidência Técnica</h3>"
        f"<pre>{item['description']}</pre>"
        f"<h3>Passo de Remediação</h3>"
        f"<p>{item['solution']}</p>"
        f"<hr>"
        f"<p><b>[ID: {item['corr_id']}]</b></p>"
    )

    payload = {
        "input": {
            "name": title,
            "content": content,
            "type": 1,
            "impact": impact,
            "urgency": urgency,
        }
    }

    resp = requests.post(f"{GLPI_URL}/Ticket", headers=headers, json=payload, timeout=15)
    resp.raise_for_status()
    return resp.json()["id"]


def main():
    if not all([GLPI_URL, APP_TOKEN, USER_TOKEN]):
        print("[ERRO] Preencha GLPI_URL, GLPI_APP_TOKEN e GLPI_USER_TOKEN no arquivo .env.")
        sys.exit(1)

    findings = parse_openvas_xml(XML_FILE)
    print(f"[INFO] Vulnerabilidades filtradas (QoD >= {MIN_QOD:.0f}%, CVSS >= {MIN_CVSS:.1f}): {len(findings)}")

    if not findings:
        print("[INFO] Nenhum achado acionável encontrado no XML.")
        return

    session_token = init_session()
    created_count = 0
    skipped_count = 0

    try:
        active_tickets = get_active_tickets(session_token)

        for item in findings:
            existing_id = None
            for t in active_tickets:
                if item["corr_id"] in str(t.get("content", "")):
                    existing_id = t.get("id")
                    break

            if existing_id:
                print(f"[SKIP] Já existe chamado ativo (Ticket #{existing_id}) -> {item['corr_id']}")
                skipped_count += 1
            else:
                ticket_id = create_ticket(session_token, item)
                print(f"[CREATED] Ticket #{ticket_id} -> {item['host']} | {item['name']} (CVSS {item['cvss']:.1f})")
                created_count += 1

        print(f"\n[RESUMO] Criados: {created_count} | Ignorados (deduplicados): {skipped_count}")
    finally:
        kill_session(session_token)


if __name__ == "__main__":
    main()
