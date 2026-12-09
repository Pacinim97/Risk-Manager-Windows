"""Report della Fase B (Windows): costruisce le sezioni e le passa al builder PDF condiviso.

Formato delle sezioni (letto da reporting/pdf_builder.py): lista di dict
  {"titolo": str, "blocchi": [blocco, ...]}      ogni sezione inizia su una nuova pagina
con blocchi di tre tipi:
  {"tipo": "paragrafo", "testo": str}
  {"tipo": "elenco",    "voci": [str, ...]}
  {"tipo": "tabella",   "intestazioni": [str, ...], "righe": [[str, ...], ...]}
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from core import paths
from core.modelli import ContestoFase, Finding, Livello
from cve import priorita

_MAX_CELLA = 90


def _taglia(testo: str, massimo: int = _MAX_CELLA) -> str:
    testo = " ".join(str(testo).split())
    return testo if len(testo) <= massimo else testo[: massimo - 3] + "..."


def _fmt(valore, formato: str = "{}") -> str:
    return "-" if valore is None else formato.format(valore)


def _meta_rete(ctx: ContestoFase) -> dict:
    for r in ctx.risultati_scan:
        if r.tool == "rete" and r.meta.get("analisi_rete"):
            return r.meta["analisi_rete"]
    return {}


def _sezione_riepilogo(ctx: ContestoFase) -> dict:
    conteggio = Counter(f.priorita.livello for f in ctx.finding if f.priorita)
    blocchi: list[dict] = [
        {"tipo": "paragrafo", "testo": f"Sistema analizzato: {ctx.sistema}. Avvio: {ctx.avviata_il}."},
        {"tipo": "tabella", "intestazioni": ["Priorita'", "Finding"],
         "righe": [[livello.value, str(conteggio.get(livello, 0))] for livello in Livello]},
        {"tipo": "tabella", "intestazioni": ["Scanner", "Esito", "Finding", "Note"],
         "righe": [[r.tool, "saltato" if r.saltato else "eseguito", str(len(r.finding)), _taglia(r.nota)]
                   for r in ctx.risultati_scan]},
    ]
    m = _meta_rete(ctx)
    if m:
        blocchi.append({"tipo": "paragrafo", "testo":
            f"Rete: {m.get('porte_totali', 0)} porte in ascolto, di cui {m.get('solo_locali', 0)} solo su "
            f"localhost e {m.get('esposte_sulla_rete', 0)} legate a interfacce di rete "
            f"({m.get('esposte_e_permesse_dal_firewall', 0)} effettivamente permesse dal firewall sul "
            f"profilo attivo). IP pubblico diretto: {'si' if m.get('ha_ip_pubblico_diretto') else 'no'}."})
    blocchi.append({"tipo": "paragrafo",
                    "testo": f"Finding validati: {len(ctx.finding)}. Scartati dalla validazione: {len(ctx.scartati)}."})
    return {"titolo": "Riepilogo", "blocchi": blocchi}


def _sezione_rete(ctx: ContestoFase) -> dict:
    m = _meta_rete(ctx)
    blocchi: list[dict] = []
    if not m:
        return {"titolo": "Esposizione di rete", "blocchi":
                [{"tipo": "paragrafo", "testo": "Dati di rete non disponibili."}]}

    cat = ", ".join(m.get("categorie_rete_attive") or []) or "sconosciuta"
    prof = ", ".join(m.get("profili_firewall_attivi") or [])
    disatt = ", ".join([p for p in (m.get("profili_firewall_disattivati") or []) if p]) or "nessuno"
    blocchi.append({"tipo": "paragrafo", "testo":
        f"Categoria della rete attiva: {cat}. Profilo firewall attivo: {prof}. "
        f"Profili firewall disattivati: {disatt}. "
        f"IP pubblico diretto sull'interfaccia: {'si' if m.get('ha_ip_pubblico_diretto') else 'no'}."})

    interfacce = m.get("interfacce") or []
    if interfacce:
        blocchi.append({"tipo": "tabella", "intestazioni": ["Interfaccia", "IP", "Famiglia", "Tipo"],
            "righe": [[_taglia(i.get("interfaccia", ""), 24), i.get("ip", ""), i.get("famiglia", ""),
                       i.get("tipo", "")] for i in interfacce]})

    blocchi.append({"tipo": "paragrafo", "testo":
        "Nota metodologica: l'esposizione qui sotto e' stimata DALL'INTERNO (bind + firewall + tipo di IP). "
        "La raggiungibilita' reale da Internet va confermata da un host esterno (Fase A / port-check)."})

    righe = []
    for f in ctx.finding:
        if f.fonte != "rete":
            continue
        e = f.extra
        righe.append([
            f.priorita.livello.value.split(" - ")[0] if f.priorita else "-",
            f"{e.get('protocollo','')}/{f.porta}",
            _taglia(e.get("nome_servizio_porta") or "-", 26),
            _taglia(e.get("processo") or "-", 22),
            e.get("bind", ""),
            "si" if e.get("firewall_permette") else "no",
            _taglia(e.get("stato_rete", ""), 60),
        ])
    if righe:
        blocchi.append({"tipo": "tabella",
            "intestazioni": ["Prio", "Proto/Porta", "Servizio", "Processo", "Bind", "FW", "Stato di rete"],
            "righe": righe})
    else:
        blocchi.append({"tipo": "paragrafo",
            "testo": "Nessuna porta in ascolto su interfacce di rete: tutte solo su localhost."})
    return {"titolo": "Esposizione di rete (porte e accessi dalla rete)", "blocchi": blocchi}


def _sezione_griglia(ctx: ContestoFase) -> dict:
    righe = [
        [r["priorita"].split(" - ")[0], _taglia(r["componente"], 30), _taglia(r["versione"], 18), _taglia(r["cve"], 30),
         _fmt(r["cvss"]), _fmt(r["epss"], "{:.0%}"), "si" if r["kev"] else "no", r["stato"], _taglia(r["azione"])]
        for r in priorita.griglia(ctx.finding)
    ]
    return {"titolo": "Griglia di priorita' di intervento", "blocchi": [
        {"tipo": "paragrafo", "testo": "P1 immediata, P2 alta, P3 media, P4 bassa. Ordinata dalla piu' urgente."},
        {"tipo": "tabella",
         "intestazioni": ["Prio", "Componente", "Versione", "CVE", "CVSS", "EPSS", "KEV", "Stato", "Azione"],
         "righe": righe},
    ]}


def _blocchi_finding(f: Finding) -> list[dict]:
    voci = [f"Priorita': {f.priorita.livello.value} - {f.priorita.motivo}",
            f"Fonti: {', '.join(sorted(f.fonti))}  |  Stato: {f.stato.value}"]
    voci += [str(n) for n in f.extra.get("verifica", [])]
    return [
        {"tipo": "paragrafo", "testo": f.titolo},
        {"tipo": "paragrafo", "testo": f.extra.get("spiegazione", "")},
        {"tipo": "elenco", "voci": voci},
    ]


def _sezione_dettaglio(ctx: ContestoFase) -> dict:
    blocchi: list[dict] = []
    omessi = 0
    for box in ctx.checkbox:
        da_mostrare = [f for f in box.finding if f.priorita and f.priorita.livello != Livello.P4]
        omessi += len(box.finding) - len(da_mostrare)
        if da_mostrare:
            blocchi.append({"tipo": "paragrafo", "testo": f"Gruppo {box.numero}"})
            for f in da_mostrare:
                blocchi += _blocchi_finding(f)
    if not blocchi:
        blocchi.append({"tipo": "paragrafo", "testo": "Nessun finding con priorita' P1-P3."})
    if omessi:
        blocchi.append({"tipo": "paragrafo",
                        "testo": f"{omessi} finding P4 non sono dettagliati qui: vedi la griglia di priorita'."})
    return {"titolo": "Dettaglio dei finding (P1-P3)", "blocchi": blocchi}


def _sezione_hardening(ctx: ContestoFase) -> dict:
    righe = [[f.fonte, _taglia(f.titolo, 60), f.severita or "-", _taglia(f.extra.get("soluzione") or "-", 70)]
             for f in ctx.finding if f.fonte in ("hardening", "privesc")]
    if not righe:
        return {"titolo": "Hardening e configurazione", "blocchi":
                [{"tipo": "paragrafo", "testo": "Nessun problema di configurazione rilevato."}]}
    return {"titolo": "Hardening e configurazione", "blocchi": [
        {"tipo": "tabella", "intestazioni": ["Ambito", "Problema", "Gravita'", "Rimedio"], "righe": righe}]}


def _sezione_note(ctx: ContestoFase) -> dict:
    voci: list[str] = []
    if any(f.extra.get("nvd_disponibile") is False for f in ctx.finding):
        voci.append("NVD non era raggiungibile: le CVE non sono state confrontate con la fonte ufficiale.")
    if any(f.extra.get("kev_epss_disponibili") is False for f in ctx.finding):
        voci.append("CISA KEV o EPSS non disponibili: le priorita' non ne tengono pienamente conto.")
    if any(f.extra.get("msrc_disponibile") is False for f in ctx.finding):
        voci.append("API MSRC non raggiungibile: i CVE delle KB mancanti non sono stati arricchiti "
                    "con i dati Microsoft (CVSS/sfruttato). Riprovare con rete disponibile.")
    if any(f.extra.get("msrc_cve") for f in ctx.finding):
        voci.append("Fonti CVE incrociate: NVD (CVSS/descrizione), MSRC (KB->CVE, CVSS, sfruttato), "
                    "CISA KEV ed EPSS. La colonna KEV indica sfruttamento reale (CISA KEV o MSRC).")
    non_riconosciute = sorted({c for f in ctx.finding for c in f.extra.get("cve_non_riconosciute", [])})
    if non_riconosciute:
        voci.append("ID non riconosciuti da NVD e quindi esclusi: " + ", ".join(non_riconosciute))
    if not (ctx.dati.get("meta", {}) or {}).get("amministratore", True):
        voci.append("Raccolta eseguita SENZA privilegi di amministratore: audit policy, alcune difese e "
                    "permessi possono risultare parziali. Rieseguire da un terminale amministratore per un quadro completo.")
    voci += [f"Scartato dalla validazione: {_taglia(f.titolo, 60)} ({'; '.join(m)})" for f, m in ctx.scartati]
    voci += [
        "L'esposizione di rete e' stimata dall'interno (bind + firewall + tipo di IP): la conferma da "
        "Internet richiede una verifica esterna (Fase A).",
        "I CVE affidabili su Windows provengono dagli aggiornamenti mancanti (Windows Update); l'inventario "
        "del software elenca i programmi ma non ne deduce i CVE per evitare falsi positivi.",
    ]
    return {"titolo": "Note e limiti", "blocchi": [{"tipo": "elenco", "voci": voci}]}


def costruisci_sezioni(ctx: ContestoFase) -> list[dict]:
    return [_sezione_riepilogo(ctx), _sezione_rete(ctx), _sezione_griglia(ctx),
            _sezione_dettaglio(ctx), _sezione_hardening(ctx), _sezione_note(ctx)]


def genera(ctx: ContestoFase) -> Path:
    """Rileva la pwd, crea ./report e salva il PDF della Fase B. Restituisce il percorso."""
    percorso = paths.percorso_report("B")
    try:
        from reporting import pdf_builder
    except ImportError as errore:
        raise RuntimeError(
            "reporting/pdf_builder.py mancante o reportlab non installato: ripeti con --da 7 dopo averlo aggiunto"
        ) from errore
    pdf_builder.genera_pdf(percorso, f"Risk assessment - Fase B (interna) - {ctx.sistema}", costruisci_sezioni(ctx))
    return percorso
