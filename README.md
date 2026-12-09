# Risk-Manager-Windows

Un insieme di strumenti per il **risk assessment interno (Fase B) di una macchina Windows**
(pensato per Windows 10/11 Home, funziona anche su Pro). È la controparte Windows di
`Risk-Manager-Linux`: raccoglie in **sola lettura** lo stato del sistema, incrocia le
vulnerabilità con NVD/CISA KEV/EPSS, **analizza l'esposizione di rete** (tutte le porte in
ascolto e quali sono raggiungibili dalla rete/Internet) e produce una tabella delle priorità
di intervento in **PDF** e **TXT**.

> ⚠️ Esegui l'assessment solo su sistemi di cui hai l'autorizzazione.

---

## Come funziona
L'analisi è in due tempi, come nella versione Linux, ma qui è tutta **interna** alla macchina:

1. **Raccolta** (`fase_b_interna/raccolta.ps1`): uno script PowerShell in **sola lettura**
   interroga WMI/CIM, il registro e i cmdlet di sistema e scrive un unico file
   `stato_windows.json`. Non modifica nulla.
2. **Pipeline Python** (7 blocchi, come la v1 Linux): aggrega i risultati, li confronta con
   **NVD** (CVSS/impatto), **MSRC** (mappa KB→CVE→CVSS→sfruttato per i prodotti Microsoft),
   **CISA KEV** (sfruttamento reale) ed **EPSS** (probabilità), assegna a ogni problema una
   priorità **P1–P4** e genera il report. Lo stato è salvato dopo ogni blocco, quindi con
   `--da N` si riprende dal punto voluto.

> **Perché MSRC.** Su Windows l'agent di Windows Update segnala spesso la KB mancante ma
> **non** i CVE che corregge, e NVD non sa fare KB→CVE. L'API ufficiale MSRC colma questo:
> dà i CVE, il CVSS e lo stato "sfruttato" per la KB e per la build in uso. È la fonte di
> confronto giusta per l'OS Windows; `cvedetails` (scraping, CPE grossolano) non lo è.

### Cosa viene esaminato
- **Sistema e aggiornamenti** — edizione/build, fine supporto (es. Windows 10), **aggiornamenti
  di sicurezza mancanti** da Windows Update (è la fonte dei CVE affidabili su Windows).
- **Software installato** — inventario (chiavi Uninstall 32/64 bit) per il controllo manuale e
  per evidenziare i runtime a rischio se obsoleti.
- **Esposizione di rete** — **tutte** le porte TCP/UDP in ascolto, con il processo e il servizio
  che le tengono aperte, e per ognuna un'analisi dell'esposizione: bind solo-locale o su tutte
  le interfacce, se il **firewall** la consente sul profilo attivo, e se la macchina ha un **IP
  pubblico diretto**.
- **Hardening** — Defender (real-time, tamper protection, esclusioni), UAC, Secure Boot,
  crittografia del disco, SMBv1, firma SMB, LLMNR/NetBIOS, NTLM, RDP, PowerShell v2, logging.
- **Escalation di privilegi** — unquoted service path, `AlwaysInstallElevated`.

### L'analisi dell'esposizione (porte e accessi dalla rete)
Dall'**interno** della macchina lo strumento stabilisce, per ogni porta in ascolto, un livello
di esposizione incrociando tre dati: l'**indirizzo di bind** (solo `localhost` o tutte le
interfacce), le **regole del firewall** sul profilo di rete attivo (Public/Private/Domain) e il
**tipo di IP** delle interfacce (privato dietro NAT o pubblico diretto).

> **Limite dichiarato.** La raggiungibilità **reale da Internet** si conferma solo da un punto di
> vista **esterno** (la Fase A della versione Linux, da un'altra macchina con Nmap, o un servizio
> di port-check). Questo strumento fornisce la stima più accurata ottenibile dall'interno e lo
> indica nel report.

---

## Come si calcola il rischio
Per le vulnerabilità con CVE: **impatto** = CVSS (NVD), **probabilità** = presenza in CISA KEV o
punteggio EPSS; il livello finale (P1–P4) viene dalla stessa matrice della versione Linux.
I problemi **senza CVE** (esposizione di rete, hardening, privesc) ricevono la priorità dalla
gravità assegnata dallo scanner: `critical → P1`, `high → P2`, `medium → P3`, `low → P4`.

---

## Requisiti
| Componente | Obbligatorio | Note |
|---|---|---|
| Windows 10/11 | sì | il collector usa WMI/CIM e cmdlet di Windows |
| PowerShell 5.1 (di serie) o 7 | sì | `raccolta.ps1` è compatibile con entrambi |
| Python ≥ 3.10 | sì | la pipeline di analisi |
| `reportlab` | sì | genera il PDF (`pip install reportlab`) |
| Privilegi di amministratore | consigliato | senza, alcune sezioni (audit, alcune difese) sono parziali |
| Accesso a Internet | consigliato | NVD, CISA KEV, EPSS; con `NVD_API_KEY` è molto più veloce |

```powershell
pip install reportlab
# facoltativo, per NVD a piena velocità:
setx NVD_API_KEY "la-tua-chiave"
```

---

## Uso
Dalla cartella del progetto, meglio da un **terminale aperto come amministratore**:

```powershell
python main.py --controlla            # verifica i prerequisiti, non scansiona
python main.py --fase B               # raccolta + analisi + report
python main.py --fase B --da 7        # rigenera solo il report dallo stato salvato
python main.py --fase B --json stato_windows.json   # usa un JSON già raccolto
```

### Raccolta separata (utile per lanciare con privilegi diversi)
```powershell
powershell -ExecutionPolicy Bypass -File fase_b_interna\raccolta.ps1 -Output stato_windows.json
python main.py --fase B --json stato_windows.json
```

### Risultati
In `.\report\`:
- `report_fase_B_<data>.pdf` — riepilogo, **esposizione di rete**, griglia di priorità
  (priorità / componente / CVE / CVSS / EPSS / KEV / stato / azione), dettaglio dei finding
  P1–P3, hardening e configurazione, note e limiti;
- `report_fase_B_<data>.txt` — stesso contenuto in testo;
- `stato_fase_B.pkl` — stato per la ripresa con `--da`;
- `stato_windows.json` — i dati grezzi del collector.

---

## Struttura
```
Risk-Manager-Windows/
├── main.py                       CLI: --fase B [--da/--a] [--json] | --controlla ; report PDF+TXT
├── config.py                     soglie, fonti CVE, note/rischio delle porte
├── core/                         componenti condivisi (runner, controllore, modelli, aggregatore,
│                                 validatore, caricatore del JSON del collector)
├── cve/                          NVD, match, verifica (Windows Update/hotfix), KEV/EPSS, spiegazione, priorità
├── fase_b_interna/
│   ├── raccolta.ps1              collector PowerShell in SOLA LETTURA -> stato_windows.json
│   ├── fase_b.py                 orchestratore a 7 blocchi
│   ├── report_b.py               sezioni del report (incl. esposizione di rete)
│   └── scanner/                  sistema, software, rete (porte+esposizione), hardening, privesc
├── reporting/pdf_builder.py      builder PDF condiviso (A4 orizzontale)
└── README.md · Schema-Albero.md
```

---

## Note e limiti
- Il collector è **in sola lettura**: non applica alcuna modifica di hardening, le propone soltanto.
- Senza privilegi di amministratore alcune sezioni (audit policy, alcune difese) risultano parziali:
  il report lo segnala.
- I CVE affidabili su Windows provengono dagli **aggiornamenti mancanti**; l'inventario del software
  elenca i programmi ma non ne deduce i CVE, per evitare falsi positivi (niente equivalente offline
  di Trivy per il software di terze parti).
- L'esposizione di rete è **stimata dall'interno**: per la conferma da Internet serve una verifica esterna.

## Riferimenti
- Rischio come impatto × probabilità: [NIST SP 800-30 Rev. 1](https://csrc.nist.gov/pubs/sp/800/30/r1/final)
- [CVSS – FIRST](https://www.first.org/cvss/) · [EPSS – FIRST](https://www.first.org/epss/) · [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [NVD API](https://nvd.nist.gov/developers/vulnerabilities)
