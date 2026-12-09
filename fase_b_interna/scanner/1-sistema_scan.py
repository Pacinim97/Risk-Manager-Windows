"""Scanner 'sistema': stato del sistema operativo e aggiornamenti di sicurezza mancanti.

Legge dal collector:
  - sistema: edizione, build, versione -> avviso se il sistema e' fuori supporto;
  - update_mancanti: aggiornamenti non installati secondo l'agent di Windows Update.
    E' la fonte piu' affidabile per i CVE su Windows: ogni update porta con se' i CVE
    che corregge, che finiscono nella pipeline NVD/KEV/EPSS come nella versione Linux.
  - windows_update_config: avvisi se gli aggiornamenti automatici sono disattivati.
"""
from __future__ import annotations

from datetime import date, datetime

import config
from core import dati as D
from core.modelli import Finding, RisultatoScan

TOOL = "sistema"

_MSRC = {"critical": "critical", "important": "high", "moderate": "medium", "low": "low"}


def _severita_msrc(valore: str) -> str:
    return _MSRC.get((valore or "").strip().lower(), "high")  # un update di sicurezza senza grado: high


def _oggi(dati: dict) -> date:
    try:
        return datetime.fromisoformat(str(dati.get("meta", {}).get("generato_il"))).date()
    except Exception:
        return date.today()


def _data(iso: str) -> date | None:
    try:
        return date.fromisoformat(iso)
    except Exception:
        return None


def _versione(sistema: dict) -> tuple[str, str, str]:
    """Restituisce (display_version, build, etichetta)."""
    dv = (sistema.get("display_version") or "").upper().strip()
    build = str(sistema.get("build") or "").strip()
    if not dv and build in config.WIN_BUILD_VERSIONE:
        dv = config.WIN_BUILD_VERSIONE[build]
    etichetta = " ".join(x for x in (dv, f"build {build}" if build else "") if x)
    return dv, build, etichetta


def _finding_supporto(sistema: dict, oggi: date) -> list[Finding]:
    """Valuta lo stato di supporto della versione di Windows (nessun finding se supportata)."""
    caption = (sistema.get("caption") or "")
    cap = caption.lower()
    dv, build, etichetta = _versione(sistema)

    # Windows 10: supporto consumer terminato
    if "windows 10" in cap:
        return [Finding(
            fonte=TOOL, titolo="Windows 10: supporto terminato", componente="Sistema operativo",
            versione=etichetta, severita="critical",
            extra={"tipo": "fine_supporto",
                   "dettaglio": "Windows 10 ha raggiunto la fine del supporto consumer (14 ottobre 2025) e "
                                "il programma ESU per i privati si e' concluso. Senza piu' aggiornamenti di "
                                "sicurezza il sistema va considerato vulnerabile per definizione.",
                   "soluzione": "Aggiornare a Windows 11 (o sostituire l'hardware se non compatibile). "
                                "Fino ad allora, ridurre l'esposizione di rete."})]

    # Windows 11: confronto con la tabella del ciclo di vita
    if "windows 11" in cap:
        fine_iso = config.WIN11_SUPPORTO_HOME.get(dv)
        if not fine_iso:
            return [Finding(
                fonte=TOOL, titolo=f"Versione di Windows 11 non riconosciuta ({etichetta or 'ignota'})",
                componente="Sistema operativo", versione=etichetta, severita="medium",
                extra={"tipo": "fine_supporto",
                       "soluzione": "Verificare manualmente lo stato di supporto della versione e "
                                    "aggiornare config.WIN11_SUPPORTO_HOME."})]
        fine = _data(fine_iso)
        if fine is None:
            return []
        giorni = (fine - oggi).days
        if giorni < 0:
            return [Finding(
                fonte=TOOL, titolo=f"Windows 11 {dv}: supporto terminato il {fine_iso}",
                componente="Sistema operativo", versione=etichetta, severita="critical",
                extra={"tipo": "fine_supporto",
                       "soluzione": f"Aggiornare alla versione di Windows 11 piu' recente tramite "
                                    f"Windows Update (la {dv} non riceve piu' aggiornamenti di sicurezza)."})]
        if giorni <= config.GIORNI_AVVISO_FINE_SUPPORTO:
            return [Finding(
                fonte=TOOL, titolo=f"Windows 11 {dv}: fine supporto vicina ({fine_iso})",
                componente="Sistema operativo", versione=etichetta, severita="medium",
                extra={"tipo": "fine_supporto",
                       "dettaglio": f"Mancano {giorni} giorni alla fine del supporto dell'edizione Home.",
                       "soluzione": "Pianificare l'aggiornamento alla versione successiva di Windows 11."})]
        # versione supportata: nessun finding (lo stato va nel riepilogo via meta)
        return []

    return []


def _finding_update(update_mancanti: list) -> list[Finding]:
    finding: list[Finding] = []
    for u in update_mancanti:
        cve = [c for c in (u.get("cve") or []) if str(c).upper().startswith("CVE-")]
        kb = u.get("kb") or []
        categorie = [str(c).lower() for c in (u.get("categorie") or [])]
        e_sicurezza = any("secur" in c for c in categorie) or bool(cve) or bool(u.get("gravita"))
        titolo = u.get("titolo") or (", ".join(kb) if kb else "Aggiornamento mancante")
        soluzione = ("Installare l'aggiornamento " + ", ".join(kb) if kb else
                     "Eseguire Windows Update e installare gli aggiornamenti in sospeso")
        finding.append(Finding(
            fonte=TOOL,
            titolo=titolo,
            componente="Windows Update",
            severita=_severita_msrc(u.get("gravita")) if e_sicurezza else "low",
            cve_ids=cve,
            extra={
                "kb": ", ".join(kb),
                "gravita_msrc": u.get("gravita") or "",
                "categorie": ", ".join(u.get("categorie") or []),
                "soluzione": soluzione,
                "testo": u.get("descrizione") or "",
            },
        ))
    return finding


def scansiona(dati: dict) -> RisultatoScan:
    if D.sezione_fallita(dati, "update_mancanti"):
        nota = "ricerca aggiornamenti non riuscita (servono rete e, a volte, privilegi di amministratore)"
        base = []
    else:
        nota = ""
        base = _finding_update(D.elenco(dati, "update_mancanti"))

    sistema = D.sezione(dati, "sistema") or {}
    fsupporto = _finding_supporto(sistema, _oggi(dati))
    finding = fsupporto + base

    wu = D.sezione(dati, "windows_update_config") or {}
    if str(wu.get("no_auto_update")) == "1":
        finding.append(Finding(
            fonte=TOOL, titolo="Aggiornamenti automatici disattivati", componente="Windows Update",
            severita="high",
            extra={"tipo": "configurazione",
                   "soluzione": "Riattivare gli aggiornamenti automatici di Windows Update."},
        ))

    _, _, etichetta = _versione(sistema)
    stato_supporto = ("fuori supporto o in scadenza" if fsupporto else "in supporto")
    meta = {"sistema": sistema, "numero_update_mancanti": len(base),
            "versione_etichetta": etichetta, "stato_supporto": stato_supporto}
    return RisultatoScan(TOOL, finding=finding, meta=meta, nota=nota)
