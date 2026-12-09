"""Arricchimento con CISA KEV (sfruttata attivamente) ed EPSS (probabilita di sfruttamento).

Se una delle due fonti non risponde, i campi restano vuoti e il finding viene marcato con
extra["kev_epss_disponibili"] = False: la griglia di priorita' ne terra' conto.
"""
from __future__ import annotations

import logging
from typing import Iterable

import config
from core.modelli import Finding

from .nvd_client import http_json

log = logging.getLogger("risk_assessment")
_BATCH_EPSS = 50


def carica_kev() -> set[str] | None:
    """Insieme degli ID CVE nel catalogo KEV, o None se non scaricabile."""
    try:
        dati = http_json(config.KEV_URL, timeout=60)
        return {v["cveID"].upper() for v in dati.get("vulnerabilities", [])}
    except Exception as exc:  # rete, JSON, struttura inattesa
        log.warning("CISA KEV non disponibile: %s", exc)
        return None


def carica_epss(cve_ids: list[str]) -> dict[str, float] | None:
    """Mappa CVE -> punteggio EPSS (0-1), o None se l'API non risponde."""
    punteggi: dict[str, float] = {}
    try:
        for i in range(0, len(cve_ids), _BATCH_EPSS):
            lotto = cve_ids[i : i + _BATCH_EPSS]
            dati = http_json(f"{config.EPSS_URL}?cve={','.join(lotto)}")
            for riga in dati.get("data", []):
                punteggi[riga["cve"].upper()] = float(riga["epss"])
    except Exception as exc:
        log.warning("EPSS non disponibile: %s", exc)
        return None
    return punteggi


def arricchisci(finding: Iterable[Finding]) -> list[Finding]:
    """Compila in_kev ed epss su ogni CVEInfo dei finding."""
    finding = list(finding)
    ids = sorted({info.cve_id for f in finding for info in f.cve_info})
    if not ids:
        return finding

    kev = carica_kev()
    epss = carica_epss(ids)
    for f in finding:
        for info in f.cve_info:
            if kev is not None:
                info.in_kev = info.cve_id in kev
            if epss is not None:
                info.epss = epss.get(info.cve_id)
        if kev is None or epss is None:
            f.extra["kev_epss_disponibili"] = False
    return finding
