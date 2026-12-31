"""Cliente GMP (Greenbone Management Protocol) para coleta automática de relatórios.

Substitui o download manual do XML na interface web (GSA) por consultas
diretas ao daemon `gvmd` utilizando a biblioteca opcional `python-gvm`.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass(frozen=True)
class GMPConfig:
    """Parâmetros de conexão com o Greenbone/OpenVAS via GMP."""

    username: str
    password: str
    socket_path: Optional[str] = "/run/gvmd/gvmd.sock"
    hostname: Optional[str] = None
    port: int = 9390
    cafile: Optional[str] = None
    default_filter: str = "apply_overrides=1 levels=chm min_qod=70"


class GMPClient:
    """Esqueleto de cliente GMP para disparo, polling e download de XML.

    Nota: `python-gvm` é uma dependência opcional da v2 e só deve ser
    importada quando este módulo for efetivamente ativado.
    """

    def __init__(self, config: GMPConfig) -> None:
        self.config = config

    def _build_connection(self) -> object:
        """Cria conexão UnixSocket ou TLS conforme a configuração."""
        # TODO(v2): Importar `UnixSocketConnection` e `TLSConnection` de
        # `gvm.connections` de forma lazy, levantando erro claro se `python-gvm`
        # não estiver instalado.
        raise NotImplementedError("Conexão GMP ainda não implementada (Roadmap v2).")

    def trigger_scan(self, task_id: str) -> str:
        """Dispara uma task existente no OpenVAS e retorna o `report_id` gerado."""
        # TODO(v2): Autenticar com `Gmp(connection=...)`, chamar
        # `gmp.start_task(task_id)` e extrair `report_id` do XML de resposta.
        raise NotImplementedError("Disparo de task via GMP ainda não implementado.")

    def wait_for_completion(
        self,
        task_id: str,
        poll_interval_seconds: int = 30,
        timeout_seconds: int = 7200,
    ) -> str:
        """Aguarda a task atingir o estado `Done` e retorna o último `report_id`."""
        # TODO(v2): Consultar `gmp.get_task(task_id)` em loop respeitando
        # `poll_interval_seconds` e `timeout_seconds`, tratando estados
        # `Stopped`, `Interrupted` e erros transitórios de rede.
        raise NotImplementedError("Polling de status via GMP ainda não implementado.")

    def download_report_xml(
        self,
        report_id: str,
        output_path: Path,
        filter_string: Optional[str] = None,
    ) -> Path:
        """Baixa o relatório no formato XML aplicando o filtro operacional."""
        # TODO(v2): Obter o UUID do formato XML via `get_report_formats()`,
        # chamar `gmp.get_report(report_id=..., report_format_id=..., filter_string=...)`
        # e gravar o XML filtrado em `output_path`.
        _ = (report_id, output_path, filter_string or self.config.default_filter)
        raise NotImplementedError("Download de relatório XML via GMP ainda não implementado.")
