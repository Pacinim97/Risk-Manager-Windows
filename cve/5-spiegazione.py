"""Spiegazione: testo leggibile per ogni CVE di un finding (gravita', vettore, rimedio).

La descrizione ufficiale di NVD resta in inglese (non viene tradotta); il resto del
testo e' generato qui in italiano a partire dai dati strutturati.
"""
from __future__ import annotations

from typing import Iterable

import config
from core.modelli import CVEInfo, Finding, StatoVerifica

_AV = {"N": "da remoto via rete", "A": "dalla rete adiacente", "L": "in locale", "P": "con accesso fisico"}
_AC = {"L": "bassa", "M": "media", "H": "alta"}
_PR = {"N": "nessuno", "L": "basso", "H": "alto"}
_UI = {"N": "nessuna", "R": "richiesta", "P": "passiva", "A": "attiva"}
_MAX_DESCRIZIONE = 600


def livello_cvss(cvss: float | None) -> str:
    if cvss is None:
        return "non disponibile"
    if cvss >= config.CVSS_CRITICO:
        return "critica"
    if cvss >= config.CVSS_ALTO:
        return "alta"
    if cvss >= config.CVSS_MEDIO:
        return "media"
    return "bassa"


def decodifica_vettore(vettore: str) -> list[str]:
    """Traduce le metriche principali di un vettore CVSS (v2, v3.x, v4)."""
    parti = dict(p.split(":", 1) for p in vettore.split("/") if ":" in p)
    righe: list[str] = []
    if parti.get("AV") in _AV:
        righe.append(f"sfruttabile {_AV[parti['AV']]}")
    if parti.get("AC") in _AC:
        righe.append(f"complessita' d'attacco {_AC[parti['AC']]}")
    if parti.get("PR") in _PR:
        righe.append(f"privilegi richiesti: {_PR[parti['PR']]}")
    if parti.get("UI") in _UI:
        righe.append(f"interazione utente: {_UI[parti['UI']]}")
    return righe


def comando_aggiornamento(pacchetto: str) -> str:
    """Comando per aggiornare il pacchetto su Ubuntu (vuoto se manca il nome)."""
    if not pacchetto:
        return ""
    if pacchetto.lower() in ("windows update", "sistema operativo", "configurazione"):
        return "Eseguire Windows Update e installare gli aggiornamenti in sospeso"
    return f'Aggiornare "{pacchetto}" dal fornitore, oppure: winget upgrade --name "{pacchetto}"'


def _spiega_cve(info: CVEInfo, f: Finding, azione: str) -> str:
    righe = [f"{info.cve_id} - gravita' {livello_cvss(info.cvss)}"
             + (f" (CVSS {info.cvss})" if info.cvss is not None else "")]
    descrizione = (info.descrizione or "descrizione non disponibile").strip()
    if len(descrizione) > _MAX_DESCRIZIONE:
        descrizione = descrizione[:_MAX_DESCRIZIONE].rstrip() + "..."
    righe.append(f"Cos'e': {descrizione}")

    sfruttamento = decodifica_vettore(info.vettore)
    if sfruttamento:
        righe.append("Come si sfrutta: " + "; ".join(sfruttamento))

    if info.in_kev:
        righe.append("Sfruttamento reale: presente nel catalogo CISA KEV (sfruttata attivamente)")
    elif info.msrc_exploited:
        righe.append("Sfruttamento reale: segnalata come sfruttata da Microsoft (MSRC)")
    elif info.epss is not None:
        righe.append(f"Probabilita' di sfruttamento (EPSS): {info.epss:.1%}")
    if info.cvss is not None and info.fonte_cvss:
        righe[0] += f" [CVSS da {info.fonte_cvss}]"

    rimedio = azione or "verificare il rimedio sul sito del vendor"
    righe.append(f"Rimedio: {rimedio}")
    if info.fix:
        righe.append(f"Riferimenti patch/advisory: {info.fix}")
    return "\n".join(righe)


def spiega(f: Finding) -> Finding:
    """Compila extra['spiegazione'] ed extra['azione'] del finding."""
    azione = f.extra.get("soluzione") or comando_aggiornamento(f.componente)
    f.extra["azione"] = azione

    blocchi = [_spiega_cve(info, f, azione) for info in f.cve_info]
    if f.stato == StatoVerifica.NON_CONFERMATA:
        escluse = f.extra.get("cve_patchate_distro", [])
        blocchi.append(
            "Esito verifica: CVE esclusa, risulta gia' corretta dalla distro"
            + (f" ({', '.join(escluse)})" if escluse else "")
        )
    if not blocchi:
        blocchi.append(f"{f.titolo}: segnalazione senza CVE associata (fonte: {', '.join(sorted(f.fonti))}).")
    if f.stato == StatoVerifica.DA_VERIFICARE:
        blocchi.append("Nota: presenza non confermata da una seconda fonte, da verificare a mano.")

    f.extra["spiegazione"] = "\n\n".join(blocchi)
    for info in f.cve_info:
        if not info.fix and azione:
            info.fix = azione
    return f


def spiega_tutti(finding: Iterable[Finding]) -> list[Finding]:
    return [spiega(f) for f in finding]
