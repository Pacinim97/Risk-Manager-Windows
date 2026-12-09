"""Match: associa i finding a CVE ufficiali (NVD).

1. raccoglie gli ID CVE gia' presenti nel finding (o citati nel titolo/testo);
2. li normalizza e li confronta con NVD;
3. allega a ogni finding la CVEInfo ufficiale; gli ID che NVD non conosce vengono
   tolti e annotati in extra["cve_non_riconosciute"].

Se NVD non e' raggiungibile i finding restano com'erano e vengono marcati con
extra["nvd_disponibile"] = False (nessuna CVE viene scartata per un errore di rete).
"""
from __future__ import annotations

import logging
import re
from typing import Iterable

from core.modelli import Finding

from . import nvd_client

log = logging.getLogger("risk_assessment")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def estrai_cve(testo: str) -> list[str]:
    """Tutti gli ID CVE citati in un testo, normalizzati in maiuscolo."""
    return sorted({m.upper() for m in _CVE_RE.findall(testo or "")})


def abbina(finding: Iterable[Finding]) -> list[Finding]:
    """Arricchisce ogni finding con le CVE ufficiali. Restituisce la stessa lista."""
    finding = list(finding)
    nvd_ok = True
    for f in finding:
        candidati = {c.strip().upper() for c in f.cve_ids}
        candidati |= set(estrai_cve(f.titolo))
        candidati |= set(estrai_cve(str(f.extra.get("testo", ""))))
        f.cve_ids = sorted(candidati)
        f.cve_info = []
        non_riconosciute: list[str] = []

        for cve_id in f.cve_ids:
            if not nvd_ok:
                break
            try:
                info = nvd_client.get_cve(cve_id)
            except nvd_client.NvdNonDisponibile as exc:
                log.warning("NVD non disponibile (%s): salto l'abbinamento ufficiale", exc)
                nvd_ok = False
                break
            if info:
                f.cve_info.append(info)
            else:
                non_riconosciute.append(cve_id)

        if non_riconosciute:
            f.extra["cve_non_riconosciute"] = non_riconosciute
            f.cve_ids = [c for c in f.cve_ids if c not in non_riconosciute]
        if not nvd_ok:
            f.extra["nvd_disponibile"] = False
    return finding
