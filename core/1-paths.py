"""Rilevamento del path di lavoro (pwd) e gestione della cartella report."""
from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path

import config


def rileva_pwd() -> Path:
    """Restituisce la directory di lavoro corrente (pwd)."""
    return Path(os.getcwd()).resolve()                          # Anche Path.cwd().resolve()


def cartella_report() -> Path:
    """Rileva la pwd e restituisce <pwd>/report, creandola se manca.
    Va chiamata PRIMA di salvare qualsiasi report.
    """
    cartella = rileva_pwd() / config.CARTELLA_REPORT
    cartella.mkdir(parents=True, exist_ok=True)
    return cartella


def percorso_report(fase: str, estensione: str = "pdf") -> Path:
    """Percorso completo del report di una fase, con timestamp.
    Esempio: <pwd>/report/report_fase_A_14-10-2026_15-30-00.pdf
    """
    marca = datetime.now().strftime("%d-%m-%Y_%H-%M-%S")
    return cartella_report() / f"report_fase_{fase.upper()}_{marca}.{estensione}"
