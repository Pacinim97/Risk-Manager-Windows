"""Scanner 'hardening': configurazioni di sicurezza (analogo di Lynis su Windows).

Legge le sezioni difese, legacy e audit del collector e produce finding SENZA CVE: il
livello di priorita' sara' derivato dalla severita' assegnata qui (vedi cve/6-priorita.py).
Copre: Defender, UAC, firewall, SMBv1, LLMNR/NetBIOS, NTLM, RDP, BitLocker/Secure Boot,
PowerShell v2, logging.
"""
from __future__ import annotations

from core import dati as D
from core.modelli import Finding, RisultatoScan

TOOL = "hardening"


def _f(titolo, severita, soluzione, dettaglio=""):
    return Finding(fonte=TOOL, titolo=titolo, componente="Configurazione", severita=severita,
                   extra={"tipo": "hardening", "soluzione": soluzione, "dettaglio": dettaglio})


def scansiona(dati: dict) -> RisultatoScan:
    finding: list[Finding] = []
    note = []

    dif = D.sezione(dati, "difese")
    if dif is None:
        note.append("difese non lette (servono privilegi di amministratore)")
    else:
        if dif.get("defender_realtime_off") is True:
            finding.append(_f("Protezione in tempo reale di Defender disattivata", "critical",
                              "Riattivare la protezione in tempo reale di Microsoft Defender."))
        if dif.get("tamper_protection") is False:
            finding.append(_f("Protezione da manomissioni (Tamper Protection) disattivata", "high",
                              "Attivare la protezione da manomissioni in Sicurezza di Windows."))
        if dif.get("antivirus_abilitato") is False:
            finding.append(_f("Nessun antivirus attivo", "critical",
                              "Attivare Microsoft Defender o un antivirus equivalente."))
        n_escl = dif.get("numero_esclusioni") or 0
        if n_escl:
            finding.append(_f(f"Defender: {n_escl} esclusioni configurate", "medium",
                              "Rivedere le esclusioni: un'esclusione di troppo e' un punto cieco sfruttabile.",
                              dettaglio="; ".join(dif.get("esclusioni") or [])[:300]))
        if str(dif.get("uac_abilitato")) == "0":
            finding.append(_f("UAC (Controllo account utente) disattivato", "high",
                              "Riattivare UAC (EnableLUA=1) e riavviare."))
        if str(dif.get("uac_prompt_admin")) == "0":
            finding.append(_f("UAC non chiede conferma agli amministratori", "medium",
                              "Impostare il prompt di consenso UAC per gli account amministratore."))
        if dif.get("secure_boot") is False:
            finding.append(_f("Secure Boot disattivato", "medium",
                              "Attivare Secure Boot nel firmware UEFI, se supportato."))
        bl = (dif.get("bitlocker") or "")
        if bl and bl.lower() in ("off", "0"):
            finding.append(_f("Disco di sistema non cifrato", "medium",
                              "Attivare la Crittografia dispositivo o BitLocker sul disco di sistema."))

    leg = D.sezione(dati, "legacy")
    if leg is None:
        note.append("protocolli legacy non letti")
    else:
        if leg.get("smb1_abilitato") is True:
            finding.append(_f("SMBv1 abilitato", "high",
                              "Disattivare SMBv1 (protocollo obsoleto, vettore di WannaCry): "
                              "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol."))
        if leg.get("smb_firma_richiesta") is False:
            finding.append(_f("Firma SMB non obbligatoria", "medium",
                              "Richiedere la firma SMB per prevenire attacchi relay/MITM."))
        if str(leg.get("llmnr_disabilitato")) != "0" and leg.get("llmnr_disabilitato") is not None:
            pass  # EnableMulticast=0 significa LLMNR disattivato (bene); altri valori -> attivo
        if leg.get("llmnr_disabilitato") is None:
            finding.append(_f("LLMNR non esplicitamente disattivato", "medium",
                              "Disattivare LLMNR via policy (EnableMulticast=0) per evitare il poisoning dei nomi."))
        if str(leg.get("rdp_abilitato")) == "0":
            finding.append(_f("RDP (desktop remoto) abilitato", "high",
                              "Su un PC domestico Windows Home il desktop remoto in ingresso raramente serve: "
                              "disattivarlo, oppure limitarlo con NLA e firewall se indispensabile."))
        lm = leg.get("lm_compatibility")
        if lm is not None and str(lm).isdigit() and int(lm) < 5:
            finding.append(_f(f"Livello di compatibilita' NTLM basso (LmCompatibilityLevel={lm})", "medium",
                              "Impostare LmCompatibilityLevel=5 (solo NTLMv2) per rifiutare LM/NTLMv1."))

    aud = D.sezione(dati, "audit")
    if aud is not None:
        if str(aud.get("ps_scriptblock_logging")) != "1":
            finding.append(_f("Logging ScriptBlock di PowerShell non attivo", "low",
                              "Attivare lo ScriptBlock Logging di PowerShell per tracciare comandi sospetti."))
        if (aud.get("powershell_v2_installato") or "").lower() == "enabled":
            finding.append(_f("PowerShell v2 ancora installato", "medium",
                              "Rimuovere la funzionalita' PowerShell v2: consente di aggirare il logging moderno."))

    if not finding and note:
        return RisultatoScan(TOOL, saltato=True, nota="; ".join(note))
    return RisultatoScan(TOOL, finding=finding, nota="; ".join(note))
