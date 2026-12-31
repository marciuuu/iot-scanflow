"""Enriquecimento de CVEs com CISA KEV e FIRST EPSS.

Complementa a nota CVSS do OpenVAS com sinais de exploração ativa (CISA KEV)
e probabilidade de exploração em 30 dias (EPSS), permitindo elevar a urgência
no GLPI quando um CVE de CVSS médio ou alto está sendo ativamente explorado.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

CISA_KEV_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
FIRST_EPSS_API_URL = "https://api.first.org/data/v1/epss"


@dataclass(frozen=True)
class ThreatIntelContext:
    """Metadados de inteligência de ameaças agregados para um conjunto de CVEs."""

    in_cisa_kev: bool = False
    kev_cves: list[str] = field(default_factory=list)
    max_epss: float = 0.0
    max_epss_percentile: float = 0.0
    tags: list[str] = field(default_factory=list)


def load_cisa_kev_catalog(cache_ttl_hours: int = 24) -> set[str]:
    """Carrega o conjunto de CVEs presentes no catálogo CISA KEV."""
    # TODO(v2): Baixar `CISA_KEV_FEED_URL` via `requests.get`, armazenar cache
    # local (JSON) respeitando `cache_ttl_hours` e retornar o set de `cveID`.
    _ = cache_ttl_hours
    raise NotImplementedError("Consulta ao catálogo CISA KEV ainda não implementada.")


def fetch_epss_scores(cves: Iterable[str]) -> dict[str, tuple[float, float]]:
    """Consulta a API EPSS da FIRST e retorna `{cve: (epss, percentile)}`."""
    # TODO(v2): Enviar GET para `FIRST_EPSS_API_URL` com parâmetro `cve` em lotes
    # (ex.: até 50 CVEs por chamada), respeitando timeout e tratamento de falha
    # silenciosa (fallback para CVSS puro se a API estiver indisponível).
    _ = list(cves)
    raise NotImplementedError("Consulta à API FIRST EPSS ainda não implementada.")


def adjust_priority_with_intel(
    base_label: str,
    base_impact: int,
    base_urgency: int,
    intel: ThreatIntelContext,
    epss_boost_threshold: float = 0.70,
) -> tuple[str, int, int, list[str]]:
    """Recalcula severidade/prioridade GLPI combinando CVSS com KEV e EPSS."""
    tags = list(intel.tags)
    impact = base_impact
    urgency = base_urgency
    label = base_label

    if intel.in_cisa_kev:
        if "CISA-KEV" not in tags:
            tags.append("CISA-KEV")
        return "Critical", 5, 5, tags

    if intel.max_epss >= epss_boost_threshold:
        if "HIGH-EPSS" not in tags:
            tags.append("HIGH-EPSS")
        urgency = min(5, urgency + 1)

    return label, impact, urgency, tags
