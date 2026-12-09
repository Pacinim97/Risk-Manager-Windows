"""Aggregatore: unifica i risultati dei vari scanner eliminando i duplicati.

Due finding sono "lo stesso" se riguardano lo stesso componente/versione/host/porta
e le stesse CVE (oppure lo stesso titolo se non hanno CVE). Le fonti si sommano:
piu' tool che segnalano la stessa cosa e' un indizio utile per la verifica.
"""
from __future__ import annotations

from typing import Iterable

from .modelli import Finding

_ORDINE_SEVERITA = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _chiave(f: Finding) -> tuple:
    identita = tuple(sorted(c.upper() for c in f.cve_ids)) or (f.titolo.strip().lower(),)
    if f.host and f.cve_ids:  # scansione esterna: stesso host + stessa CVE = stesso finding, chiunque lo riporti
        return ("host", f.host, identita)
    return (f.componente.lower(), f.versione, f.host, f.porta, identita)


def _peso(severita: str) -> int:
    return _ORDINE_SEVERITA.get(severita.lower(), 0)


def aggrega(liste_finding: Iterable[Iterable[Finding]]) -> list[Finding]:
    """Riceve una lista di liste (una per scanner) e restituisce i finding unificati."""
    unici: dict[tuple, Finding] = {}
    for lista in liste_finding:
        for f in lista:
            k = _chiave(f)
            if k not in unici:
                unici[k] = f
                continue
            esistente = unici[k]
            esistente.fonti |= f.fonti
            esistente.componente = esistente.componente or f.componente
            esistente.versione = esistente.versione or f.versione
            esistente.porta = esistente.porta or f.porta
            if _peso(f.severita) > _peso(esistente.severita):
                esistente.severita = f.severita
            esistente.extra.update({kk: v for kk, v in f.extra.items() if kk not in esistente.extra})
    return sorted(unici.values(), key=lambda x: (-_peso(x.severita), x.componente))
