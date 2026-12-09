"""Scanner 'privesc': configurazioni che favoriscono l'escalation di privilegi locali.

Legge la sezione privesc del collector: percorsi di servizio senza virgolette (unquoted
service path) e AlwaysInstallElevated. Finding senza CVE, priorita' dalla severita'.
"""
from __future__ import annotations

from core import dati as D
from core.modelli import Finding, RisultatoScan

TOOL = "privesc"


def scansiona(dati: dict) -> RisultatoScan:
    pe = D.sezione(dati, "privesc")
    if pe is None:
        return RisultatoScan(TOOL, saltato=True, nota="sezione privesc non disponibile")

    finding: list[Finding] = []
    for u in pe.get("unquoted_service_path") or []:
        finding.append(Finding(
            fonte=TOOL,
            titolo=f"Percorso di servizio senza virgolette: {u.get('servizio')}",
            componente=u.get("servizio") or "servizio",
            severita="high",
            extra={
                "tipo": "unquoted_service_path",
                "dettaglio": u.get("percorso") or "",
                "soluzione": "Racchiudere tra virgolette il percorso dell'eseguibile nel registro "
                             "(ImagePath del servizio). Un percorso con spazi non quotato permette a un "
                             "utente che scriva in una cartella intermedia di dirottare l'avvio del servizio.",
            },
        ))

    aie_hklm = str(pe.get("always_install_elevated_hklm"))
    aie_hkcu = str(pe.get("always_install_elevated_hkcu"))
    if aie_hklm == "1" and aie_hkcu == "1":
        finding.append(Finding(
            fonte=TOOL,
            titolo="AlwaysInstallElevated attivo",
            componente="Windows Installer",
            severita="critical",
            extra={
                "tipo": "always_install_elevated",
                "soluzione": "Disattivare AlwaysInstallElevated in HKLM e HKCU: consente a qualsiasi "
                             "utente di installare pacchetti MSI con privilegi di SYSTEM (escalation diretta).",
            },
        ))

    if not finding:
        return RisultatoScan(TOOL, finding=[], nota="nessuna configurazione di escalation evidente")
    return RisultatoScan(TOOL, finding=finding)
