"""Check-box: raggruppa i finding in gruppi da massimo 3 e li invia al report."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Iterator

import config

from .modelli import Finding


@dataclass
class CheckBox:
    numero: int
    finding: list[Finding] = field(default_factory=list)
    inviato: bool = False


def a_gruppi(finding: Iterable[Finding], dimensione: int | None = None) -> Iterator[CheckBox]:
    """Spezza i finding in check-box di al massimo `dimensione` elementi (default 3)."""
    dimensione = dimensione or config.CHECKBOX_MAX_ELEMENTI
    corrente: list[Finding] = []
    numero = 1
    for f in finding:
        corrente.append(f)
        if len(corrente) == dimensione:
            yield CheckBox(numero, corrente)
            corrente, numero = [], numero + 1
    if corrente:
        yield CheckBox(numero, corrente)


class CodaReport:
    """Raccoglie le check-box inviate; il generatore di report le legge da qui."""

    def __init__(self) -> None:
        self.checkbox: list[CheckBox] = []

    def invia(self, box: CheckBox) -> None:
        box.inviato = True
        self.checkbox.append(box)

    def tutti_i_finding(self) -> list[Finding]:
        return [f for box in self.checkbox for f in box.finding]
