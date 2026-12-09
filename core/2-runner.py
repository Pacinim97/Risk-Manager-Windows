"""Esecuzione sicura di tool esterni (sottoprocessi, timeout, log) - versione Windows."""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
from dataclasses import dataclass

import config

log = logging.getLogger("risk_assessment")


@dataclass
class Esito:
    comando: list[str]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    scaduto: bool = False            # True se interrotto per timeout
    non_trovato: bool = False        # True se il binario non esiste

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.scaduto and not self.non_trovato


def tool_disponibile(nome: str) -> bool:
    """True se il binario e' nel PATH."""
    return shutil.which(nome) is not None


def e_amministratore() -> bool:
    """True se il processo gira come amministratore su Windows (False altrove o in dubbio)."""
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        # fallback per sistemi non Windows (es. test su Linux): usa geteuid se c'e'
        geteuid = getattr(os, "geteuid", None)
        return geteuid is not None and geteuid() == 0


def avvisa_senza_admin() -> None:
    """La Fase B funziona anche senza admin, ma con dati parziali: solo un avviso."""
    if not e_amministratore():
        log.warning("Non amministratore: audit policy, alcune difese e permessi potrebbero mancare. "
                    "Per un assessment completo apri il terminale 'come amministratore'.")


def _testo(dati: bytes | str | None) -> str:
    if dati is None:
        return ""
    return dati.decode("utf-8", errors="replace") if isinstance(dati, bytes) else dati


def esegui(comando: list[str], timeout: int | None = None) -> Esito:
    """Esegue un comando SENZA shell e restituisce un Esito (non solleva eccezioni)."""
    timeout = timeout or config.TIMEOUT_DEFAULT_S
    log.info("Esecuzione: %s", " ".join(comando))
    try:
        p = subprocess.run(comando, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout, check=False)
        return Esito(comando, p.returncode, p.stdout, p.stderr)
    except FileNotFoundError:
        log.warning("Tool non trovato: %s", comando[0])
        return Esito(comando, 127, non_trovato=True)
    except subprocess.TimeoutExpired as exc:
        log.warning("Timeout dopo %ss: %s", timeout, comando[0])
        return Esito(comando, -1, stdout=_testo(exc.stdout), stderr=_testo(exc.stderr), scaduto=True)


def _powershell_exe() -> str | None:
    """Preferisce PowerShell 7 (pwsh), poi Windows PowerShell 5.1 (powershell)."""
    for nome in ("pwsh", "powershell"):
        if shutil.which(nome):
            return nome
    return None


def esegui_powershell(script: str, argomenti: list[str], timeout: int | None = None) -> Esito:
    """Lancia uno script .ps1 con ExecutionPolicy Bypass. Restituisce un Esito."""
    exe = _powershell_exe()
    if not exe:
        return Esito(["powershell"], 127, non_trovato=True,
                     stderr="PowerShell non trovato (ne' pwsh ne' powershell nel PATH)")
    cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script, *argomenti]
    return esegui(cmd, timeout=timeout)
