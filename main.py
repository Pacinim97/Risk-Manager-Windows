"""Risk-Manager-Windows - Fase B (interna) per una macchina Windows (Home/Pro).

Esegue in automatico il risk assessment interno di questa macchina Windows:
raccolta in sola lettura (PowerShell), incrocio delle vulnerabilita' con NVD/KEV/EPSS,
analisi dell'esposizione di rete (porte in ascolto e accessi dalla rete) e report PDF+TXT.

Esempi (dalla cartella principale del progetto, meglio da un terminale amministratore):
  python main.py --fase B
  python main.py --fase B --da 4              # riprende dal blocco 4 (usa lo stato salvato)
  python main.py --fase B --da 7              # rigenera solo il report
  python main.py --fase B --json stato.json   # usa un JSON gia' raccolto (niente collector)
  python main.py --controlla                  # verifica i prerequisiti, non scansiona

I report finiscono in <pwd>/report/ in PDF e TXT. Scansiona solo sistemi di cui hai
l'autorizzazione.
"""
from __future__ import annotations

import argparse
import logging
import platform
import sys
import textwrap
from pathlib import Path

N_BLOCCHI = 7
LARGHEZZA_TXT = 110
log = logging.getLogger("risk_assessment")


def _e_windows() -> bool:
    return platform.system() == "Windows"


def leggi_argomenti(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="main.py",
        description="Risk assessment Fase B (interna) per Windows, con report PDF.")
    p.add_argument("--fase", type=str.upper, choices=["B"], help="B = interna (questa macchina)")
    p.add_argument("--da", type=int, default=1, choices=range(1, N_BLOCCHI + 1), metavar="N",
                   help=f"blocco da cui partire (1-{N_BLOCCHI})")
    p.add_argument("--a", type=int, default=N_BLOCCHI, choices=range(1, N_BLOCCHI + 1), metavar="N",
                   help=f"ultimo blocco da eseguire (1-{N_BLOCCHI})")
    p.add_argument("--json", default=None,
                   help="usa un JSON gia' raccolto invece di eseguire il collector PowerShell")
    p.add_argument("--controlla", action="store_true",
                   help="verifica i prerequisiti (Python, reportlab, PowerShell, admin) senza scansionare")
    arg = p.parse_args(argv)
    if not arg.controlla and not arg.fase:
        p.error("serve --fase B (oppure --controlla)")
    if arg.da > arg.a:
        p.error(f"--da ({arg.da}) non puo' essere maggiore di --a ({arg.a})")
    return arg


def controlla() -> int:
    from core.runner import e_amministratore, _powershell_exe
    righe: list[tuple[str, str, str]] = []
    bloccanti = 0

    def aggiungi(voce, ok, nota="", obbligatorio=True):
        nonlocal bloccanti
        if ok:
            esito = "OK"
        elif obbligatorio:
            esito = "MANCA"; bloccanti += 1
        else:
            esito = "avviso"
        righe.append((voce, esito, nota))

    aggiungi("Windows", _e_windows(),
             "" if _e_windows() else f"rilevato {platform.system()}: il collector gira su Windows",
             obbligatorio=False)
    aggiungi("Python >= 3.10", sys.version_info >= (3, 10), sys.version.split()[0])
    try:
        import reportlab  # noqa: F401
        aggiungi("reportlab (PDF)", True, "")
    except Exception:
        aggiungi("reportlab (PDF)", False, "pip install reportlab")
    exe = _powershell_exe()
    aggiungi("PowerShell", bool(exe), exe or "ne' pwsh ne' powershell nel PATH")
    aggiungi("amministratore", e_amministratore(),
             "consigliato: senza, alcune sezioni sono parziali", obbligatorio=False)
    for voce, mod in (("core", "core.modelli"), ("cve", "cve.priorita"),
                      ("fase_b_interna", "fase_b_interna.fase_b")):
        try:
            __import__(mod); aggiungi(f"modulo {voce}", True)
        except Exception as exc:
            aggiungi(f"modulo {voce}", False, f"{type(exc).__name__}: {exc}"[:80])

    larg = max(len(r[0]) for r in righe)
    print()
    for voce, esito, nota in righe:
        print(f"  {voce:<{larg}}  {esito:<6}  {nota}")
    print()
    print("Esito: prerequisiti obbligatori presenti." if not bloccanti
          else f"Mancano {bloccanti} prerequisiti obbligatori.")
    return 1 if bloccanti else 0


# ------------------------------------------------------------------ report TXT
def _celle_a_capo(riga, larghezze):
    colonne = [textwrap.wrap(str(c), w) or [""] for c, w in zip(riga, larghezze)]
    altezza = max(len(c) for c in colonne)
    return [" | ".join((col[i] if i < len(col) else "").ljust(w) for col, w in zip(colonne, larghezze)).rstrip()
            for i in range(altezza)]


def _tabella_txt(intestazioni, righe):
    if not righe:
        return ["  Nessun dato."]
    n = len(intestazioni)
    naturali = [max([len(str(intestazioni[i]))] + [len(str(r[i])) for r in righe if i < len(r)]) for i in range(n)]
    disponibile = LARGHEZZA_TXT - 3 * (n - 1)
    larghezze = [min(w, max(len(str(intestazioni[i])), disponibile // n)) for i, w in enumerate(naturali)]
    avanzo = disponibile - sum(larghezze)
    while avanzo > 0:
        strette = [i for i in range(n) if larghezze[i] < naturali[i]]
        if not strette:
            break
        for i in strette:
            if avanzo == 0:
                break
            larghezze[i] += 1; avanzo -= 1
    linee = _celle_a_capo([str(h) for h in intestazioni], larghezze)
    linee.append("-+-".join("-" * w for w in larghezze))
    for r in righe:
        linee += _celle_a_capo([str(c) for c in r] + [""] * (n - len(r)), larghezze)
    return linee


def scrivi_report_txt(ctx):
    if not ctx.report:
        return None
    from fase_b_interna import report_b
    righe = ["=" * LARGHEZZA_TXT, f"Risk assessment - Fase B (interna) - {ctx.sistema}",
             f"Avvio: {ctx.avviata_il}", "=" * LARGHEZZA_TXT]
    for sezione in report_b.costruisci_sezioni(ctx):
        righe += ["", "", sezione["titolo"].upper(), "-" * len(sezione["titolo"])]
        for blocco in sezione["blocchi"]:
            tipo = blocco.get("tipo")
            if tipo == "paragrafo":
                for par in str(blocco.get("testo", "")).split("\n"):
                    righe += textwrap.wrap(par, LARGHEZZA_TXT) or [""]
                righe.append("")
            elif tipo == "elenco":
                for voce in blocco.get("voci", []):
                    righe += textwrap.wrap(str(voce), LARGHEZZA_TXT, initial_indent="  - ", subsequent_indent="    ")
                righe.append("")
            elif tipo == "tabella":
                righe += _tabella_txt(blocco["intestazioni"], blocco.get("righe", []))
                righe.append("")
    percorso = Path(ctx.report).with_suffix(".txt")
    percorso.write_text("\n".join(righe).rstrip() + "\n", encoding="utf-8")
    return percorso


def _riepilogo(ctx) -> None:
    from core.modelli import Livello
    conteggio = {l: 0 for l in Livello}
    for f in ctx.finding:
        if f.priorita:
            conteggio[f.priorita.livello] += 1
    if any(conteggio.values()):
        print("Fase B: " + "  ".join(f"{l.name}={n}" for l, n in conteggio.items()))
    if ctx.report:
        print(f"Fase B: report PDF -> {ctx.report}")
        try:
            txt = scrivi_report_txt(ctx)
            if txt:
                print(f"Fase B: report TXT -> {txt}")
        except Exception:
            log.exception("Report TXT non generato")


def main(argv=None) -> int:
    arg = leggi_argomenti(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")

    if arg.controlla:
        return controlla()

    if not _e_windows() and not arg.json:
        print("Errore: la raccolta gira su Windows. Per provare la pipeline altrove, passa un JSON "
              "gia' raccolto con --json stato_windows.json.", file=sys.stderr)
        return 1

    from fase_b_interna import fase_b
    try:
        ctx = fase_b.esegui(arg.da, arg.a, arg.json)
    except KeyboardInterrupt:
        print("\nInterrotto.", file=sys.stderr)
        return 130
    except (PermissionError, FileNotFoundError, ValueError, RuntimeError) as errore:
        print(f"Errore Fase B: {errore}", file=sys.stderr)
        return 1
    except Exception:
        log.exception("Errore inatteso nella Fase B")
        return 1
    _riepilogo(ctx)
    return 0


if __name__ == "__main__":
    sys.exit(main())
