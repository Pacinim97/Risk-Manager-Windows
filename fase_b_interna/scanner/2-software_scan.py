"""Scanner 'software': inventario dei programmi installati.

Produce un finding informativo per ogni programma con nome+versione: e' la base per il
matching CVE (cve/2-match.py cerca gli ID eventualmente citati nel nome) e per la lettura
manuale. NON inventa CVE per i programmi: su Windows non esiste un equivalente offline di
Trivy che emetta CVE per il software di terze parti; i CVE affidabili arrivano dagli update
mancanti (scanner 'sistema'). Qui si evidenziano i runtime notoriamente a rischio se obsoleti.
"""
from __future__ import annotations

from core import dati as D
from core.modelli import Finding, RisultatoScan

TOOL = "software"

# Runtime e applicazioni la cui versione obsoleta e' una causa frequente di vulnerabilita'.
_SORVEGLIATI = ("java", "python", "node", "adobe", "acrobat", "flash", "chrome", "firefox",
                "openssl", "openvpn", "vlc", "7-zip", "winrar", "putty", "notepad++",
                "visual c++", "microsoft edge", "zoom", "teamviewer", "anydesk", "wireshark")


def scansiona(dati: dict) -> RisultatoScan:
    software = D.elenco(dati, "software")
    if not software:
        return RisultatoScan(TOOL, saltato=True, nota="inventario software non disponibile")

    finding: list[Finding] = []
    for s in software:
        nome = (s.get("nome") or "").strip()
        if not nome:
            continue
        versione = (s.get("versione") or "").strip()
        n = nome.lower()
        sorvegliato = any(k in n for k in _SORVEGLIATI)
        finding.append(Finding(
            fonte=TOOL,
            titolo=nome,
            componente=nome,
            versione=versione,
            severita="low" if sorvegliato else "",
            extra={
                "publisher": s.get("publisher") or "",
                "tipo": "software_installato",
                "sorvegliato": sorvegliato,
                "soluzione": ("Verificare che sia all'ultima versione e aggiornarlo dal fornitore"
                              if sorvegliato else "Verificare periodicamente la presenza di aggiornamenti"),
            },
        ))
    return RisultatoScan(TOOL, finding=finding, meta={"totale_software": len(finding)})
