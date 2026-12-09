# Schema ad albero – Risk-Manager-Windows

Fase B (interna) per Windows. I file di `core/`, `cve/` e `fase_b_interna/scanner/` sono
numerati nell'ordine in cui intervengono; il codice li importa con il nome senza numero
(vedi `core/__init__.py`, `registra_numerati`).

```
Risk-Manager-Windows/
├── main.py                       CLI: --fase B [--da N --a N] [--json f] | --controlla ; report PDF+TXT
├── config.py                     soglie RAM/CPU, check-box, fonti CVE, collector, note/rischio porte
├── README.md
├── Schema-Albero.md              questo file
├── .gitignore
│
├── core/                         componenti condivisi
│   ├── __init__.py               rende importabili i file numerati (registra_numerati)
│   ├── 1-paths.py                rileva pwd, crea ./report, nome file con timestamp
│   ├── 2-runner.py               sottoprocessi/PowerShell senza shell, timeout, check amministratore
│   ├── 3-modelli.py              Finding / CVEInfo / Priorita / RisultatoScan / ContestoFase
│   ├── 4-sistema.py              info sistema Windows (dalla sezione 'sistema' del collector)
│   ├── 5-controllore.py          RAM/CPU → ok/stop, esecuzione parallela controllata
│   ├── 6-aggregatore.py          unifica i risultati e somma le fonti
│   ├── 7-checkbox.py             gruppi da max 3 + coda verso il report
│   ├── 8-validatore.py           validazione e normalizzazione finale
│   └── dati.py                   caricamento/accesso al JSON del collector ({ok,errore,dati})
│
├── cve/                          pipeline CVE
│   ├── __init__.py
│   ├── 1-nvd_client.py           NVD API 2.0, cache e limiti di richiesta
│   ├── 2-match.py                finding → CVE ufficiali (NVD)
│   ├── 3-verifica.py             verifica Windows: Windows Update / hotfix / inventario software
│   ├── 4-matrice.py              CISA KEV + EPSS
│   ├── 5-spiegazione.py          spiegazione CVE e rimedio in italiano
│   ├── 6-priorita.py             griglia di priorità P1–P4
│   └── 7-msrc.py                 MSRC: KB → CVE → CVSS → sfruttato (riempie le CVE dell'OS)
│
├── fase_b_interna/               analisi interna della macchina
│   ├── __init__.py
│   ├── raccolta.ps1              COLLECTOR PowerShell in SOLA LETTURA → stato_windows.json
│   ├── fase_b.py                 orchestratore a 7 blocchi (esegue il collector, poi gli scanner)
│   ├── report_b.py               sezioni: riepilogo, esposizione di rete, griglia, dettaglio, hardening, note
│   └── scanner/
│       ├── __init__.py
│       ├── 1-sistema_scan.py     fine supporto OS + aggiornamenti di sicurezza mancanti (con CVE)
│       ├── 2-software_scan.py    inventario del software installato
│       ├── 3-rete_scan.py        TUTTE le porte in ascolto + analisi dell'esposizione (il cuore)
│       ├── 4-hardening_scan.py   Defender, UAC, SMB1, firewall, RDP, NTLM, logging…
│       └── 5-privesc_scan.py     unquoted service path, AlwaysInstallElevated
│
└── reporting/
    ├── __init__.py
    └── pdf_builder.py            builder PDF multipagina condiviso (A4 orizzontale)

# creati a runtime (non versionati):
#   report/report_fase_B_<data>.pdf · .txt · stato_fase_B.pkl · stato_windows.json
```

## I 7 blocchi della Fase B
1. **Raccolta e scansione** – esegue `raccolta.ps1`, carica il JSON, lancia i 5 scanner.
2. **Aggregazione** – unifica i duplicati, somma le fonti.
3. **Match CVE (NVD)** – abbina gli ID CVE (dagli update mancanti) alle schede ufficiali.
4. **Verifica indipendente** – conferma via Windows Update / hotfix / inventario.
5. **KEV + EPSS** – sfruttamento reale e probabilità.
6. **Spiegazione e priorità** – testo in italiano e livello P1–P4.
7. **Validazione, check-box e report** – PDF + TXT in `./report/`.
