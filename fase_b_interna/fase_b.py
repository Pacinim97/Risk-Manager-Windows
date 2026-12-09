"""Fase B (interna) per Windows: orchestratore a blocchi numerati e ripetibili.

Blocchi:
  1 raccolta (esegue fase_b_interna/raccolta.ps1 in sola lettura) + scanner che leggono il JSON:
      sistema, software, rete (porte + esposizione), hardening, privesc
  2 aggregazione dei risultati
  3 match con le CVE ufficiali (NVD)
  4 verifica indipendente (Windows Update / hotfix / inventario)
  5 arricchimento KEV + EPSS
  6 spiegazione e priorita'
  7 validazione, check-box da 3 e report

Dopo ogni blocco lo stato viene salvato in <pwd>/report/stato_fase_B.pkl: si puo' riprendere
da un blocco qualsiasi con --da N. Il JSON del collector viene salvato accanto, cosi' il
blocco 1 puo' riusarlo (--json) senza rieseguire la raccolta.
"""
from __future__ import annotations

import argparse
import logging
import pickle
from datetime import datetime
from pathlib import Path
from typing import Callable

import config
from core import dati as D
from core import paths, sistema as sistema_mod
from core.aggregatore import aggrega
from core.checkbox import CodaReport, a_gruppi
from core.controllore import esegui_parallelo
from core.modelli import ContestoFase, RisultatoScan
from core.runner import avvisa_senza_admin, esegui_powershell
from core.validatore import valida
from cve import match, matrice, msrc, priorita, spiegazione, verifica

from . import report_b
from .scanner import hardening_scan, privesc_scan, rete_scan, sistema_scan, software_scan

log = logging.getLogger("risk_assessment")
FASE = "B"
SCANNER = (sistema_scan, software_scan, rete_scan, hardening_scan, privesc_scan)


def _file_stato() -> Path:
    return paths.cartella_report() / f"stato_fase_{FASE}.pkl"


def _file_json() -> Path:
    return paths.cartella_report() / config.FILE_STATO_JSON


def esegui_collector() -> Path:
    """Esegue lo script PowerShell di raccolta (sola lettura). Restituisce il percorso del JSON."""
    out = _file_json()
    script = Path(config.SCRIPT_RACCOLTA)
    if not script.is_file():
        # cercato anche accanto a questo pacchetto (robustezza se cambia la pwd)
        alt = Path(__file__).resolve().parent / "raccolta.ps1"
        script = alt if alt.is_file() else script
    log.info("Raccolta dati (sola lettura): %s", script)
    esito = esegui_powershell(str(script), ["-Output", str(out)], timeout=config.TIMEOUT_RACCOLTA_S)
    if esito.non_trovato:
        raise FileNotFoundError(esito.stderr or "PowerShell non disponibile")
    if not out.is_file():
        motivo = "timeout" if esito.scaduto else (esito.stderr.strip()[-300:] or "nessun output")
        raise RuntimeError(f"Collector senza output ({motivo})")
    return out


def blocco_1_raccolta(ctx: ContestoFase) -> None:
    if not ctx.dati:
        ctx.dati = D.carica(_file_json())
    dati = ctx.dati
    ctx.sistema = sistema_mod.da_dati(dati).descrizione or "Windows"
    risultati = esegui_parallelo(lambda modulo: modulo.scansiona(dati), SCANNER)
    ctx.risultati_scan = [
        r if r is not None else RisultatoScan(m.TOOL, saltato=True, nota="non eseguito (controllore o errore)")
        for m, r in zip(SCANNER, risultati)
    ]
    for r in ctx.risultati_scan:
        log.info("%s: %s", r.tool, f"saltato - {r.nota}" if r.saltato else f"{len(r.finding)} finding")


def blocco_2_aggregazione(ctx: ContestoFase) -> None:
    ctx.finding = aggrega([r.finding for r in ctx.risultati_scan if not r.saltato])


def blocco_3_match_cve(ctx: ContestoFase) -> None:
    ctx.finding = match.abbina(ctx.finding)
    # MSRC: mappa le KB mancanti a CVE/CVSS/sfruttato (riempie le CVE dell'OS)
    ctx.finding = msrc.arricchisci(ctx.finding, ctx.dati)


def blocco_4_verifica(ctx: ContestoFase) -> None:
    ctx.finding = verifica.verifica_tutti(ctx.finding, ctx.dati)


def blocco_5_kev_epss(ctx: ContestoFase) -> None:
    ctx.finding = matrice.arricchisci(ctx.finding)


def blocco_6_spiegazione_priorita(ctx: ContestoFase) -> None:
    ctx.finding = priorita.assegna(spiegazione.spiega_tutti(ctx.finding))


def blocco_7_report(ctx: ContestoFase) -> None:
    ctx.finding, ctx.scartati = valida(ctx.finding)
    coda = CodaReport()
    for box in a_gruppi(ctx.finding):
        coda.invia(box)
    ctx.checkbox = coda.checkbox
    ctx.report = str(report_b.genera(ctx))
    log.info("Report salvato in %s", ctx.report)


BLOCCHI: list[tuple[int, str, Callable[[ContestoFase], None]]] = [
    (1, "Raccolta e scansione", blocco_1_raccolta),
    (2, "Aggregazione", blocco_2_aggregazione),
    (3, "Match CVE (NVD)", blocco_3_match_cve),
    (4, "Verifica indipendente", blocco_4_verifica),
    (5, "KEV + EPSS", blocco_5_kev_epss),
    (6, "Spiegazione e priorita'", blocco_6_spiegazione_priorita),
    (7, "Validazione, check-box e report", blocco_7_report),
]


def esegui(da: int = 1, a: int = len(BLOCCHI), json_esistente: str | None = None) -> ContestoFase:
    """Esegue i blocchi da..a (inclusi). Con da > 1 riprende lo stato salvato.
    json_esistente: percorso di un JSON gia' raccolto (salta l'esecuzione del collector).
    """
    avvisa_senza_admin()
    if da == 1:
        if json_esistente:
            percorso = Path(json_esistente)
            # copia accanto al report per le riprese successive
            _file_json().write_text(Path(percorso).read_text(encoding="utf-8", errors="replace"),
                                    encoding="utf-8")
        else:
            esegui_collector()
        ctx = ContestoFase(fase=FASE, avviata_il=datetime.now().isoformat(timespec="seconds"))
        ctx.dati = D.carica(_file_json())
    else:
        stato = _file_stato()
        if not stato.is_file():
            raise FileNotFoundError(f"Nessuno stato salvato ({stato}): parti dal blocco 1")
        with open(stato, "rb") as f:
            ctx = pickle.load(f)  # file scritto da questo stesso programma

    for numero, nome, funzione in BLOCCHI:
        if not da <= numero <= a:
            continue
        log.info("Blocco %d/%d: %s", numero, len(BLOCCHI), nome)
        funzione(ctx)
        ctx.ultimo_blocco = numero
        with open(_file_stato(), "wb") as f:
            pickle.dump(ctx, f)
    return ctx


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Fase B - risk assessment interno Windows")
    parser.add_argument("--da", type=int, default=1, choices=range(1, len(BLOCCHI) + 1))
    parser.add_argument("--a", type=int, default=len(BLOCCHI), choices=range(1, len(BLOCCHI) + 1))
    parser.add_argument("--json", default=None, help="usa un JSON gia' raccolto invece di eseguire il collector")
    argomenti = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    risultato = esegui(argomenti.da, argomenti.a, argomenti.json)
    if risultato.report:
        print(f"Report: {risultato.report}")
