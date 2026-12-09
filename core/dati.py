"""Caricamento e accesso al JSON prodotto dal collector (fase_b_interna/raccolta.ps1).

Il collector avvolge ogni sezione in {ok, errore, dati}. Qui si legge il file una volta
e si offrono accessori che restituiscono i 'dati' della sezione, o un default se la
sezione e' assente o fallita (es. per mancanza di permessi di amministratore).
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

log = logging.getLogger("risk_assessment")


def carica(percorso: str | Path) -> dict:
    """Carica il JSON del collector. Solleva FileNotFoundError/ValueError se illeggibile."""
    testo = Path(percorso).read_text(encoding="utf-8", errors="replace")
    dati = json.loads(testo)
    if not isinstance(dati, dict):
        raise ValueError("JSON del collector inatteso: il livello principale non e' un oggetto")
    return dati


def sezione(dati: dict, nome: str):
    """Restituisce i 'dati' di una sezione ({ok,errore,dati}), oppure None se assente/fallita."""
    sez = (dati or {}).get(nome)
    if not isinstance(sez, dict):
        return None
    if not sez.get("ok"):
        if sez.get("errore"):
            log.info("Sezione '%s' non disponibile: %s", nome, sez.get("errore"))
        return None
    return sez.get("dati")


def sezione_fallita(dati: dict, nome: str) -> bool:
    sez = (dati or {}).get(nome)
    return isinstance(sez, dict) and not sez.get("ok")


def elenco(dati: dict, nome: str) -> list:
    """Come sezione() ma garantisce una lista (le sezioni 'elenco' del collector)."""
    d = sezione(dati, nome)
    if d is None:
        return []
    return d if isinstance(d, list) else [d]
