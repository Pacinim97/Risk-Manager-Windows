"""Modelli dati condivisi tra scanner, pipeline CVE e report."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class StatoVerifica(str, Enum):
    NON_VERIFICATA = "non_verificata"
    CONFERMATA = "confermata"        # almeno due fonti indipendenti concordano
    DA_VERIFICARE = "da_verificare"  # una sola fonte, o fonti discordanti
    NON_CONFERMATA = "non_confermata"  # la verifica esclude la CVE (es. patch backportata)


class Livello(str, Enum):
    P1 = "P1 - Immediata"
    P2 = "P2 - Alta"
    P3 = "P3 - Media"
    P4 = "P4 - Bassa"


@dataclass
class CVEInfo:
    cve_id: str
    descrizione: str = ""
    cvss: float | None = None
    vettore: str = ""
    in_kev: bool = False             # presente nel catalogo CISA KEV
    epss: float | None = None        # probabilita di sfruttamento (0-1)
    fix: str = ""
    riferimenti: list[str] = field(default_factory=list)
    msrc_exploited: bool = False     # Microsoft (MSRC) segnala sfruttamento in corso
    fonte_cvss: str = ""             # da dove viene il CVSS: "NVD" o "MSRC"


@dataclass
class Priorita:
    livello: Livello
    motivo: str = ""


@dataclass
class Finding:
    fonte: str                       # nome del tool che l'ha prodotto (es. "trivy")
    titolo: str
    componente: str = ""             # pacchetto, servizio o applicazione coinvolta
    versione: str = ""
    host: str = ""
    porta: int | None = None
    severita: str = ""               # come riportata dal tool
    cve_ids: list[str] = field(default_factory=list)
    fonti: set[str] = field(default_factory=set)   # tutti i tool che l'hanno segnalato
    stato: StatoVerifica = StatoVerifica.NON_VERIFICATA
    cve_info: list[CVEInfo] = field(default_factory=list)
    priorita: Priorita | None = None
    extra: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.fonti.add(self.fonte)


@dataclass
class RisultatoScan:
    """Esito di uno scanner: finding + metadati, oppure 'saltato' con la nota del motivo."""
    tool: str
    finding: list[Finding] = field(default_factory=list)
    meta: dict = field(default_factory=dict)
    saltato: bool = False
    nota: str = ""


@dataclass
class ContestoFase:
    """Stato condiviso tra i blocchi di una fase (serializzabile per riprendere da un blocco)."""
    fase: str                                   # "A" o "B"
    sistema: str = ""
    target: str = ""                            # Fase A: host o IP scansionato
    avviata_il: str = ""
    risultati_scan: list[RisultatoScan] = field(default_factory=list)
    finding: list[Finding] = field(default_factory=list)
    scartati: list[tuple[Finding, list[str]]] = field(default_factory=list)
    checkbox: list = field(default_factory=list)   # elementi CheckBox (core/checkbox.py)
    ultimo_blocco: int = 0
    report: str = ""
    dati: dict = field(default_factory=dict)        # JSON del collector (Fase B Windows)
