"""Priorita' di intervento: assegna P1-P4 a ogni finding e costruisce la griglia per il report.

Regole per ogni CVE (si prende la peggiore del finding); soglie in config.py:
  P1  in CISA KEV, oppure EPSS molto alto, oppure CVSS critico + EPSS alto
  P2  CVSS alto oppure EPSS alto
  P3  CVSS medio (o nessun punteggio disponibile: meglio non sottostimare)
  P4  il resto

Correzioni sul finding:
  NON_CONFERMATA  -> P4 (CVE esclusa dalla verifica)
  DA_VERIFICARE   -> livello invariato, con nota nel motivo
  senza CVE       -> si usa la severita' assegnata (critical=P1, high=P2, medium=P3, low=P4)
"""
from __future__ import annotations

from typing import Iterable

import config
from core.modelli import CVEInfo, Finding, Livello, Priorita, StatoVerifica

_ORDINE = {Livello.P1: 1, Livello.P2: 2, Livello.P3: 3, Livello.P4: 4}


def _livello_cve(info: CVEInfo) -> tuple[Livello, str]:
    cvss, epss = info.cvss or 0.0, info.epss or 0.0
    if info.in_kev:
        return Livello.P1, f"{info.cve_id}: presente in CISA KEV (sfruttata attivamente)"
    if info.msrc_exploited:
        return Livello.P1, f"{info.cve_id}: segnalata come sfruttata da Microsoft (MSRC)"
    if epss >= config.EPSS_MOLTO_ALTO:
        return Livello.P1, f"{info.cve_id}: EPSS {epss:.0%}"
    if cvss >= config.CVSS_CRITICO and epss >= config.EPSS_ALTO:
        return Livello.P1, f"{info.cve_id}: CVSS {cvss} critico con EPSS {epss:.0%}"
    if cvss >= config.CVSS_ALTO or epss >= config.EPSS_ALTO:
        return Livello.P2, f"{info.cve_id}: CVSS {cvss}, EPSS {epss:.0%}"
    if info.cvss is None and info.epss is None:
        return Livello.P3, f"{info.cve_id}: punteggi non disponibili, da valutare"
    if cvss >= config.CVSS_MEDIO:
        return Livello.P3, f"{info.cve_id}: CVSS {cvss}"
    return Livello.P4, f"{info.cve_id}: CVSS {cvss}, rischio contenuto"


def calcola(f: Finding) -> Priorita:
    if f.stato == StatoVerifica.NON_CONFERMATA:
        return Priorita(Livello.P4, "CVE esclusa dalla verifica (patch gia' applicata dalla distro)")

    if f.cve_info:
        livello, motivo = min((_livello_cve(i) for i in f.cve_info), key=lambda x: _ORDINE[x[0]])
    else:
        # finding senza CVE (esposizione di rete, hardening, privesc): la severita' assegnata
        # dagli scanner e' deliberata, quindi mappa diretta critical->P1 ... low->P4.
        mappa = {"critical": Livello.P1, "high": Livello.P2, "medium": Livello.P3, "low": Livello.P4}
        livello = mappa.get(f.severita.lower(), Livello.P4)
        motivo = f"senza CVE: priorita' dalla severita' ({f.severita or 'n/d'})"

    if f.stato == StatoVerifica.DA_VERIFICARE:
        motivo += " (da verificare)"
    if f.extra.get("kev_epss_disponibili") is False:
        motivo += " [dati KEV/EPSS non disponibili]"
    return Priorita(livello, motivo)


def assegna(finding: Iterable[Finding]) -> list[Finding]:
    """Assegna la priorita' a ogni finding e li ordina dal piu' urgente."""
    finding = list(finding)
    for f in finding:
        f.priorita = calcola(f)
    return sorted(
        finding,
        key=lambda f: (_ORDINE[f.priorita.livello], -max((i.cvss or 0 for i in f.cve_info), default=0)),
    )


def griglia(finding: Iterable[Finding]) -> list[dict]:
    """Righe della griglia di priorita' (una per finding) pronte per il report."""
    righe: list[dict] = []
    for f in assegna(finding):
        righe.append({
            "priorita": f.priorita.livello.value,
            "componente": f.componente or f.titolo,
            "versione": f.versione,
            "cve": ", ".join(f.cve_ids) or "-",
            "cvss": max((i.cvss for i in f.cve_info if i.cvss is not None), default=None),
            "epss": max((i.epss for i in f.cve_info if i.epss is not None), default=None),
            "kev": any(i.in_kev or i.msrc_exploited for i in f.cve_info),
            "stato": f.stato.value,
            "fonti": ", ".join(sorted(f.fonti)),
            "motivo": f.priorita.motivo,
            "azione": f.extra.get("azione") or "verificare manualmente",
        })
    return righe
