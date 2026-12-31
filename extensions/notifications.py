"""Notificações imediatas (ChatOps) e gancho para workflows no Shuffle SOAR.

Envia alertas apenas para achados críticos recém-criados (CVSS >= 9.0 ou
marcados como CISA KEV), evitando ruído em execuções deduplicadas.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class NotificationConfig:
    """Endpoints opcionais de alerta imediato e orquestração SOAR."""

    chatops_webhook_url: str = ""
    shuffle_webhook_url: str = ""
    critical_cvss_threshold: float = 9.0
    timeout_seconds: int = 10


def should_alert(finding: dict[str, Any], threshold: float = 9.0, is_kev: bool = False) -> bool:
    """Define se um achado recém-criado deve disparar alerta imediato."""
    cvss = float(finding.get("cvss", 0.0))
    return is_kev or cvss >= threshold


def build_shuffle_payload(ticket_id: int, finding: dict[str, Any]) -> dict[str, Any]:
    """Monta payload JSON padronizado para consumo por workflows do Shuffle SOAR."""
    return {
        "source": "iot-scanflow",
        "event_type": "critical_vulnerability_ticket_created",
        "glpi_ticket_id": ticket_id,
        "corr_id": finding.get("corr_id"),
        "host": finding.get("host"),
        "port": finding.get("port"),
        "cvss": finding.get("cvss"),
        "qod": finding.get("qod"),
        "cve": finding.get("cve"),
        "oid": finding.get("oid"),
        "name": finding.get("name"),
    }


def notify_chatops(config: NotificationConfig, ticket_id: int, finding: dict[str, Any]) -> None:
    """Envia resumo enxuto do achado crítico para webhook ChatOps (Slack/Teams/Discord)."""
    # TODO(v2): Validar `config.chatops_webhook_url` e disparar `requests.post`
    # com payload formatado (host, CVE, CVSS, link do ticket no GLPI).
    _ = (config, ticket_id, finding)
    raise NotImplementedError("Notificação ChatOps ainda não implementada (Roadmap v2).")


def trigger_shuffle_workflow(
    config: NotificationConfig,
    ticket_id: int,
    finding: dict[str, Any],
) -> None:
    """Aciona webhook do Shuffle SOAR para correlação com Wazuh e resposta."""
    # TODO(v2): Enviar `build_shuffle_payload(ticket_id, finding)` via POST para
    # `config.shuffle_webhook_url` com autenticação via header se configurado.
    _ = (config, ticket_id, finding)
    raise NotImplementedError("Integração com webhook do Shuffle ainda não implementada.")
