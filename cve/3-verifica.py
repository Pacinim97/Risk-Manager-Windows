"""Verifica: seconda conferma indipendente della presenza di una CVE (versione Windows).

Su Linux la verifica usava dpkg e il changelog. Su Windows le fonti indipendenti sono:
  - i tool che hanno segnalato il finding (finding.fonti);
  - l'agent di Windows Update: se l'update che corregge il CVE risulta MANCANTE, la
    presenza della vulnerabilita' e' di fatto confermata dal sistema stesso;
  - l'elenco degli hotfix installati (Get-HotFix): se la KB citata risulta GIA' installata,
    il CVE e' con ogni probabilita' gia' corretto -> NON_CONFERMATA;
  - l'inventario del software: conferma che il componente e la versione sono presenti.

Esito:
  CONFERMATA      >= 2 fonti concordano (es. Windows Update + versione installata)
  DA_VERIFICARE   una sola fonte
  NON_CONFERMATA  la KB risulta gia' installata negli hotfix
"""
from __future__ import annotations

import logging
from typing import Iterable

from core.controllore import Controllore, esegui_parallelo
from core.modelli import Finding, StatoVerifica

log = logging.getLogger("risk_assessment")


def _kb_installate(dati: dict) -> set:
    sez = (dati or {}).get("hotfix")
    righe = sez.get("dati") if isinstance(sez, dict) and sez.get("ok") else []
    out = set()
    for r in righe or []:
        hid = str(r.get("HotFixID") or "").upper().strip()
        if hid:
            out.add(hid)
    return out


def _software_presente(dati: dict, componente: str, versione: str) -> bool:
    sez = (dati or {}).get("software")
    righe = sez.get("dati") if isinstance(sez, dict) and sez.get("ok") else []
    comp = (componente or "").strip().lower()
    if not comp:
        return False
    for s in righe or []:
        nome = (s.get("nome") or "").strip().lower()
        if comp and comp in nome:
            if not versione or (s.get("versione") or "").strip() == versione.strip():
                return True
    return False


def verifica_finding(f: Finding, dati: dict) -> Finding:
    if not f.cve_ids:
        return f  # niente CVE da confermare (hardening, privesc, software senza CVE)

    note: list[str] = []
    fonti = len(f.fonti)

    # KB gia' installata -> la correzione risulta applicata
    kb_citate = {k.strip().upper() for k in str(f.extra.get("kb", "")).replace(";", ",").split(",") if k.strip()}
    installate = _kb_installate(dati)
    gia_patchate = kb_citate & installate
    if gia_patchate:
        note.append(f"KB gia' installata secondo Get-HotFix: {', '.join(sorted(gia_patchate))}")
        f.extra["kb_installate"] = sorted(gia_patchate)
        f.stato = StatoVerifica.NON_CONFERMATA
        f.extra["verifica"] = note
        return f

    # l'update mancante e' esso stesso una conferma dell'assenza della patch
    if f.fonte == "sistema":
        fonti += 1
        note.append("Windows Update segnala l'aggiornamento come mancante (conferma del sistema)")

    # il componente risulta installato?
    if _software_presente(dati, f.componente, f.versione):
        fonti += 1
        note.append(f"componente presente nell'inventario ({f.componente} {f.versione})".strip())

    f.stato = StatoVerifica.CONFERMATA if fonti >= 2 else StatoVerifica.DA_VERIFICARE
    note.append(f"fonti concordanti: {fonti}")
    f.extra["verifica"] = note
    return f


def verifica_tutti(
    finding: Iterable[Finding],
    dati: dict,
    controllore: Controllore | None = None,
) -> list[Finding]:
    """Verifica tutti i finding in parallelo, usando i dati del collector."""
    finding = list(finding)
    risultati = esegui_parallelo(lambda f: verifica_finding(f, dati), finding, controllore)
    out: list[Finding] = []
    for originale, risultato in zip(finding, risultati):
        if risultato is None:
            originale.stato = StatoVerifica.DA_VERIFICARE
            originale.extra.setdefault("verifica", []).append("verifica non completata")
            out.append(originale)
        else:
            out.append(risultato)
    return out
