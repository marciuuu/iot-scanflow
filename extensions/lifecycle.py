"""Gestão de ciclo de vida completo de chamados no GLPI.

Detecta vulnerabilidades que deixaram de aparecer em um novo scan do mesmo
host, registra um acompanhamento de remediação verificada e move o ticket
para `Solucionado` (`status = 5`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

CORR_ID_PATTERN = re.compile(r"\[ID:\s*(OPENVAS_([^\s_\]]+)_([^\]]+))\]")
GLPI_STATUS_SOLVED = 5


@dataclass(frozen=True)
class TicketClosureResult:
    """Resumo do processamento de fechamento automático."""

    ticket_id: int
    corr_id: str
    host: str
    closed: bool
    reason: str


def extract_corr_info(ticket_content: str) -> tuple[str, str] | None:
    """Extrai `(corr_id, host)` do corpo de um ticket criado pelo `vuln2glpi.py`."""
    match = CORR_ID_PATTERN.search(ticket_content or "")
    if not match:
        return None
    return match.group(1), match.group(2)


def find_remediated_tickets(
    active_tickets: Iterable[dict],
    current_corr_ids: set[str],
    scanned_hosts: set[str],
) -> list[tuple[int, str, str]]:
    """Identifica tickets ativos cuja vulnerabilidade sumiu no novo scan.

    Só considera candidatos os tickets pertencentes a hosts efetivamente
    presentes em `scanned_hosts`, evitando fechar chamados caso um host
    tenha ficado offline ou fora do escopo da varredura.
    """
    candidates: list[tuple[int, str, str]] = []
    for ticket in active_tickets:
        info = extract_corr_info(str(ticket.get("content", "")))
        if not info:
            continue
        corr_id, host = info
        if host not in scanned_hosts:
            continue
        if corr_id not in current_corr_ids:
            ticket_id = int(ticket["id"])
            candidates.append((ticket_id, corr_id, host))
    return candidates


def close_remediated_ticket(
    glpi_url: str,
    app_token: str,
    session_token: str,
    ticket_id: int,
    comment: str = "Remediação verificada no scan",
) -> None:
    """Registra acompanhamento no GLPI e move o chamado para Solucionado (status = 5)."""
    # TODO(v2):
    # 1. Enviar POST `{glpi_url}/Ticket/{ticket_id}/ITILFollowup` com
    #    `{"input": {"items_id": ticket_id, "itemtype": "Ticket", "content": comment}}`.
    # 2. Enviar PUT `{glpi_url}/Ticket/{ticket_id}` com
    #    `{"input": {"status": GLPI_STATUS_SOLVED}}`.
    # 3. Tratar respostas HTTP e registrar log estruturado para auditoria.
    _ = (glpi_url, app_token, session_token, ticket_id, comment, GLPI_STATUS_SOLVED)
    raise NotImplementedError("Fechamento automático no GLPI ainda não implementado (Roadmap v2).")


def reconcile_lifecycle(
    glpi_url: str,
    app_token: str,
    session_token: str,
    active_tickets: Iterable[dict],
    current_findings: Iterable[dict],
    scanned_hosts: set[str],
    dry_run: bool = True,
) -> list[TicketClosureResult]:
    """Orquestra a conciliação entre tickets ativos e achados do scan mais recente."""
    current_corr_ids = {str(item["corr_id"]) for item in current_findings if "corr_id" in item}
    candidates = find_remediated_tickets(active_tickets, current_corr_ids, scanned_hosts)

    results: list[TicketClosureResult] = []
    for ticket_id, corr_id, host in candidates:
        if dry_run:
            results.append(
                TicketClosureResult(
                    ticket_id=ticket_id,
                    corr_id=corr_id,
                    host=host,
                    closed=False,
                    reason="dry-run: marcado para fechamento (status = 5)",
                )
            )
            continue

        # TODO(v2): Chamar `close_remediated_ticket(...)` e capturar exceções
        # por ticket para não interromper o lote inteiro.
        close_remediated_ticket(glpi_url, app_token, session_token, ticket_id)
        results.append(
            TicketClosureResult(
                ticket_id=ticket_id,
                corr_id=corr_id,
                host=host,
                closed=True,
                reason="Remediação verificada no scan",
            )
        )

    return results
