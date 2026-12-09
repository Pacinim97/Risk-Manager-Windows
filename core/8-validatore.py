"""Validatore finale: controlla e normalizza i finding prima del report."""
from __future__ import annotations

import re
from typing import Iterable

from .modelli import Finding, StatoVerifica

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_SEVERITA = {"critical", "high", "medium", "low", "info", ""}


def _problemi(f: Finding) -> list[str]:
    motivi: list[str] = []
    if not f.titolo.strip():
        motivi.append("titolo mancante")
    if not f.fonti:
        motivi.append("nessuna fonte")
    for cve in f.cve_ids:
        if not _CVE_RE.match(cve):
            motivi.append(f"CVE non valida: {cve}")
    if f.severita.lower() not in _SEVERITA:
        motivi.append(f"severita sconosciuta: {f.severita}")
    for info in f.cve_info:
        if info.cvss is not None and not 0.0 <= info.cvss <= 10.0:
            motivi.append(f"CVSS fuori scala per {info.cve_id}")
        if info.epss is not None and not 0.0 <= info.epss <= 1.0:
            motivi.append(f"EPSS fuori scala per {info.cve_id}")
    return motivi


def valida(finding: Iterable[Finding]) -> tuple[list[Finding], list[tuple[Finding, list[str]]]]:
    """Restituisce (validi, scartati). Gli scartati portano con se' i motivi.

    Normalizza CVE in maiuscolo, severita in minuscolo. I finding con stato
    NON_CONFERMATA restano validi (il report puo' mostrarli come esclusi).
    """
    validi: list[Finding] = []
    scartati: list[tuple[Finding, list[str]]] = []
    for f in finding:
        f.cve_ids = [c.strip().upper() for c in f.cve_ids]
        f.severita = f.severita.strip().lower()
        motivi = _problemi(f)
        if motivi:
            scartati.append((f, motivi))
        else:
            if f.stato == StatoVerifica.NON_VERIFICATA and f.cve_ids:
                f.stato = StatoVerifica.DA_VERIFICARE
            validi.append(f)
    return validi, scartati
