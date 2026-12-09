"""Pacchetto core: componenti condivisi.

I file dei pacchetti sono numerati per seguire l'ordine dello schema ad albero (1-paths.py,
2-runner.py, ...). Python non puo' importare nomi che contengono un trattino o iniziano con una
cifra, quindi qui si registra un "cercatore" che collega il nome logico usato nel codice
(core.paths) al file numerato (core/1-paths.py). Il codice continua a scrivere
`from core import paths` e `from core.modelli import Finding`.

registra_numerati() e' usata anche da cve/ e fase_b_interna/scanner/.
"""
from __future__ import annotations

import importlib.abc
import importlib.machinery
import importlib.util
import re
import sys
from pathlib import Path


class _CercaNumerati(importlib.abc.MetaPathFinder):
    """Trova <pacchetto>.<nome> nel file <cartella>/<numero>-<nome>.py."""

    def __init__(self, pacchetto: str, cartella: Path) -> None:
        self.pacchetto = pacchetto
        self.cartella = cartella

    def find_spec(self, nome, path=None, target=None) -> importlib.machinery.ModuleSpec | None:
        prefisso = self.pacchetto + "."
        if not nome.startswith(prefisso):
            return None
        breve = nome[len(prefisso):]
        if "." in breve or not breve.isidentifier():
            return None
        if (self.cartella / f"{breve}.py").exists():   # file con il nome normale: lo trova Python
            return None
        modello = re.compile(rf"\d+-{re.escape(breve)}\.py")
        candidati = sorted(p for p in self.cartella.iterdir() if modello.fullmatch(p.name))
        if not candidati:
            return None
        if len(candidati) > 1:
            raise ImportError(f"{nome}: piu' file numerati con lo stesso nome: {[p.name for p in candidati]}")
        return importlib.util.spec_from_file_location(nome, candidati[0])


def registra_numerati(pacchetto: str, cartella: str | Path) -> None:
    """Rende importabili i file numerati del pacchetto indicato (una sola registrazione per pacchetto)."""
    if not any(isinstance(c, _CercaNumerati) and c.pacchetto == pacchetto for c in sys.meta_path):
        sys.meta_path.insert(0, _CercaNumerati(pacchetto, Path(cartella)))


registra_numerati(__name__, Path(__file__).parent)
