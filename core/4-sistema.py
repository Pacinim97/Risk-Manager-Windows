"""Sistema target: Windows (Home/Pro). Usato da cve/verifica.py e cve/spiegazione.py.

A differenza della versione Linux qui le informazioni reali arrivano dal collector
(sezione "sistema" del JSON). Questo modulo tiene solo i valori di default e
costruisce l'etichetta del sistema dai dati raccolti.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

log = logging.getLogger("risk_assessment")


@dataclass(frozen=True)
class InfoSistema:
    nome: str = "Windows"
    version_id: str = ""
    package_manager: str = "windows-update"

    @property
    def descrizione(self) -> str:
        return f"{self.nome} {self.version_id}".strip()


SISTEMA = InfoSistema()


def da_dati(dati: dict) -> InfoSistema:
    """Costruisce InfoSistema dalla sezione 'sistema' del collector."""
    sez = (dati or {}).get("sistema", {})
    s = sez.get("dati") if isinstance(sez, dict) else None
    if not s:
        return SISTEMA
    caption = s.get("caption") or "Windows"
    dv = s.get("display_version") or ""
    build = s.get("build") or ""
    etichetta = " ".join(x for x in (dv, f"build {build}" if build else "") if x)
    return InfoSistema(nome=str(caption).strip(), version_id=etichetta.strip())
