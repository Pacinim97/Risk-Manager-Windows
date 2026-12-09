"""Scanner 'rete': censimento di TUTTE le porte in ascolto e analisi dell'esposizione.

Per ogni porta TCP/UDP in ascolto il collector ha gia' raccolto: indirizzo di bind,
processo e servizio proprietari. Qui si stabilisce, DALL'INTERNO della macchina, quanto
ogni porta e' esposta, incrociando tre informazioni:

  1. l'indirizzo di bind  -> solo localhost, oppure tutte le interfacce / una interfaccia;
  2. il firewall          -> sul profilo di rete ATTIVO la porta e' permessa o bloccata?
  3. gli indirizzi IP      -> la macchina ha un IP pubblico diretto (niente NAT)?

Limite dichiarato: la raggiungibilita' REALE da Internet si conferma solo da un punto di
vista esterno (Fase A, da un'altra macchina o da un servizio di port-check). Questo scanner
fornisce la stima piu' accurata ottenibile dall'interno e lo dice nel report.
"""
from __future__ import annotations

import config
from core.modelli import Finding, RisultatoScan

TOOL = "rete"

# NetworkCategory di Windows -> nome del profilo nelle regole firewall
_CAT_PROFILO = {"public": "Public", "private": "Private", "domainauthenticated": "Domain"}
_LIVELLI = ["low", "medium", "high", "critical"]


def _alza(sev: str, passi: int = 1) -> str:
    if sev not in _LIVELLI:
        sev = "low"
    i = min(len(_LIVELLI) - 1, _LIVELLI.index(sev) + passi)
    return _LIVELLI[i]


def _porte_regola(valore: str) -> set:
    """'445' / '1-1024' / '80,443' / 'Any' -> insieme di porte (vuoto = qualsiasi)."""
    v = (valore or "").strip().lower()
    if v in ("", "any", "*"):
        return set()  # qualsiasi porta
    porte: set[int] = set()
    for pezzo in v.split(","):
        pezzo = pezzo.strip()
        if "-" in pezzo:
            try:
                a, b = pezzo.split("-", 1)
                porte.update(range(int(a), int(b) + 1))
            except ValueError:
                continue
        elif pezzo.isdigit():
            porte.add(int(pezzo))
    return porte


def _profilo_copre(profilo_regola: str, attivi: set) -> bool:
    p = (profilo_regola or "").lower()
    if "any" in p or p == "":
        return True
    return any(a.lower() in p for a in attivi)


def _firewall_permette(porta: int, protocollo: str, regole: list, profili_attivi: set,
                       default_block: bool) -> bool:
    """True se una regola inbound Allow abilitata copre questa porta sul profilo attivo."""
    for r in regole:
        if (r.get("protocollo") or "").upper() != protocollo.upper():
            continue
        if not _profilo_copre(r.get("profilo", ""), profili_attivi):
            continue
        porte = _porte_regola(r.get("porta", ""))
        if not porte or porta in porte:
            return True
    # nessuna regola esplicita: dipende dall'azione di default del profilo attivo
    return not default_block


def scansiona(dati: dict) -> RisultatoScan:
    sez = dati.get("rete")
    rete = sez.get("dati") if isinstance(sez, dict) and sez.get("ok") else None
    if not rete:
        return RisultatoScan(TOOL, saltato=True, nota="sezione 'rete' non disponibile")

    porte = rete.get("porte") or []
    regole = rete.get("regole_inbound") or []
    profili = rete.get("profili_firewall") or []
    ha_pubblico = bool(rete.get("ha_ip_pubblico"))
    categorie = [str(c.get("categoria", "")).lower() for c in (rete.get("categoria_attiva") or [])]

    # profili firewall attivi (dalle categorie delle reti collegate) e loro azione di default
    profili_attivi = {_CAT_PROFILO.get(c, c.capitalize()) for c in categorie if c}
    if not profili_attivi:
        profili_attivi = {"Public"}  # prudenza: se non si sa, si assume il profilo piu' ostile
    default_block = True
    for p in profili:
        if p.get("nome") in profili_attivi and p.get("abilitato"):
            if (p.get("azione_in_default") or "").lower().startswith("allow"):
                default_block = False
    rete_pubblica_attiva = "public" in categorie

    finding: list[Finding] = []
    solo_locali = 0
    esposte_permesse = 0

    for p in porte:
        protocollo = (p.get("protocollo") or "TCP").upper()
        porta = int(p.get("porta") or 0)
        bind = p.get("bind") or "tutte_le_interfacce"
        processo = p.get("processo") or "?"
        servizi = p.get("servizi") or ""
        nome_porta, rischio_base = config.PORTE_NOTE.get(porta, ("", "low"))

        if bind in ("solo_locale", "link_locale"):
            solo_locali += 1
            continue  # non raggiungibile da altri host: non entra tra i finding di esposizione

        permette = _firewall_permette(porta, protocollo, regole, profili_attivi, default_block)
        etichetta = f"{protocollo}/{porta}" + (f" {nome_porta}" if nome_porta else "")
        comp = f"{protocollo} {porta} ({processo})"

        if not permette:
            severita = "low"
            stato_rete = f"in ascolto su tutte le interfacce ma BLOCCATA dal firewall sul profilo attivo ({', '.join(profili_attivi)})"
            soluzione = ("La porta non e' raggiungibile adesso. Resta un rischio latente: se il "
                         "profilo di rete cambia o una regola viene aperta, diventa accessibile. "
                         "Se il servizio non serve, disattivarlo.")
        else:
            severita = rischio_base if nome_porta else "medium"
            esposte_permesse += 1
            dove = "dalla rete locale"
            if rete_pubblica_attiva:
                severita = _alza(severita)            # rete classificata "Public": ostile
                dove = "dalla rete (profilo Public attivo)"
            if ha_pubblico:
                severita = _alza(severita)            # IP pubblico diretto: potenziale Internet
                dove = "potenzialmente da Internet (IP pubblico diretto sull'interfaccia)"
            if porta in config.PORTE_ALTO_RISCHIO_SE_ESPOSTE:
                severita = _alza(severita) if severita in ("low", "medium") else severita
            stato_rete = f"raggiungibile {dove}: il firewall la consente sul profilo attivo"
            soluzione = (f"Verificare che {processo} debba davvero ascoltare sulla rete. "
                         "Se serve solo in locale, vincolarlo a 127.0.0.1; altrimenti limitare la "
                         "regola firewall agli indirizzi/subnet fidati o chiudere la porta.")

        finding.append(Finding(
            fonte=TOOL,
            titolo=f"Porta {etichetta} in ascolto - {processo}",
            componente=comp,
            severita=severita,
            porta=porta,
            extra={
                "tipo": "porta_esposta",
                "protocollo": protocollo,
                "bind": bind,
                "indirizzo": p.get("indirizzo", ""),
                "processo": processo,
                "servizi": servizi,
                "percorso_processo": p.get("percorso_proc", ""),
                "nome_servizio_porta": nome_porta,
                "firewall_permette": permette,
                "stato_rete": stato_rete,
                "soluzione": soluzione,
            },
        ))

    # ordina per gravita' decrescente
    ordine = {s: i for i, s in enumerate(reversed(_LIVELLI))}
    finding.sort(key=lambda f: ordine.get(f.severita, 99))

    analisi = {
        "porte_totali": len(porte),
        "solo_locali": solo_locali,
        "esposte_sulla_rete": len(finding),
        "esposte_e_permesse_dal_firewall": esposte_permesse,
        "ha_ip_pubblico_diretto": ha_pubblico,
        "categorie_rete_attive": categorie,
        "profili_firewall_attivi": sorted(profili_attivi),
        "profili_firewall_disattivati": [p.get("nome") for p in profili if not p.get("abilitato")],
        "interfacce": rete.get("interfacce") or [],
    }
    return RisultatoScan(TOOL, finding=finding, meta={"analisi_rete": analisi})
