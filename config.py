"""Configurazione globale del risk assessment - Fase B (interna) per Windows.

Le chiavi API si leggono dalle variabili d'ambiente, mai scritte nel codice.
"""
import os

# --- Controllore risorse -------------------------------------------------
RAM_MIN_DISPONIBILE_PCT = 15.0   # sotto questa % di RAM libera -> STOP al parallelismo
LOAD_MAX_PER_CORE = 3.0          # carico per core oltre cui -> STOP (stima dai processi)
MAX_WORKER = 4                   # tetto massimo di verificatori in parallelo
ATTESA_CONTROLLORE_S = 5
ATTESA_MAX_S = 300

# --- Check-box -------------------------------------------------------------
CHECKBOX_MAX_ELEMENTI = 3

# --- Esecuzione sottoprocessi ----------------------------------------------
TIMEOUT_DEFAULT_S = 900

# --- Report ----------------------------------------------------------------
CARTELLA_REPORT = "report"

# --- Collector PowerShell --------------------------------------------------
# Script di raccolta (sola lettura) e nome del JSON prodotto nella cartella report.
SCRIPT_RACCOLTA = os.path.join("fase_b_interna", "raccolta.ps1")
FILE_STATO_JSON = "stato_windows.json"
TIMEOUT_RACCOLTA_S = 1200        # la ricerca degli update mancanti (COM) puo' essere lenta

# --- API esterne (da variabili d'ambiente) ---------------------------------
NVD_API_KEY = os.environ.get("NVD_API_KEY", "")

# --- Fonti CVE -------------------------------------------------------------
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
HTTP_TIMEOUT_S = 30
NVD_PAUSA_SENZA_KEY_S = 6.5
NVD_PAUSA_CON_KEY_S = 0.7

# --- MSRC (Microsoft Security Update Guide) ---------------------------------
# Mappa KB -> CVE -> CVSS -> "sfruttato" per i prodotti Microsoft. Riempie le CVE
# dell'OS quando Windows Update segnala la KB mancante ma non i CVE (campo frequente vuoto).
MSRC_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf"   # /<AAAA-Mmm>, es. 2026-Oct
MSRC_API_VERSION = "2024-08-01"      # parametro api-version dell'endpoint CVRF
MSRC_MESI_INDIETRO = 4               # quanti CVRF mensili scaricare per risolvere le KB
MSRC_TIMEOUT_S = 60

# --- Soglie della griglia di priorita --------------------------------------
CVSS_CRITICO = 9.0
CVSS_ALTO = 7.0
CVSS_MEDIO = 4.0
EPSS_MOLTO_ALTO = 0.5
EPSS_ALTO = 0.1

# --- Ciclo di vita di Windows (fine supporto, edizione Home) -----------------
# Serve allo scanner 'sistema' per dire se la versione in uso e' ancora supportata,
# senza segnalare falsi "fuori supporto". Aggiornare quando escono nuove versioni.
WIN10_FINE_SUPPORTO_HOME = "2025-10-14"     # Windows 10 22H2 Home/Pro: fine supporto consumer
WIN11_SUPPORTO_HOME = {                      # versione (DisplayVersion) -> fine supporto Home (ISO)
    "22H2": "2024-10-08",
    "23H2": "2025-11-11",
    "24H2": "2026-10-13",
    "25H2": "2027-10-12",                    # 24 mesi di servicing per l'edizione Home
}
# Mappa build -> versione, usata solo se manca DisplayVersion nel collector.
WIN_BUILD_VERSIONE = {
    "26200": "25H2", "26100": "24H2", "22631": "23H2", "22621": "22H2", "19045": "22H2",
}
GIORNI_AVVISO_FINE_SUPPORTO = 90            # entro questi giorni dalla fine supporto -> avviso

# --- Analisi dell'esposizione di rete (Fase B Windows) ----------------------
# Note e livello di rischio per le porte piu' sensibili quando sono raggiungibili
# dalla rete (bind non solo-locale). "rischio" guida la severita' del finding.
PORTE_NOTE = {
    135:  ("RPC Endpoint Mapper", "high"),
    137:  ("NetBIOS Name Service", "high"),
    138:  ("NetBIOS Datagram", "high"),
    139:  ("NetBIOS Session (SMB legacy)", "high"),
    445:  ("SMB (condivisione file)", "critical"),
    3389: ("RDP (desktop remoto)", "critical"),
    5985: ("WinRM HTTP", "high"),
    5986: ("WinRM HTTPS", "high"),
    1900: ("SSDP / UPnP", "medium"),
    5353: ("mDNS", "medium"),
    5355: ("LLMNR", "medium"),
    3702: ("WS-Discovery", "low"),
    5357: ("WSDAPI (dispositivi di rete)", "medium"),
    2869: ("UPnP host", "medium"),
    5040: ("Connected Devices Platform", "low"),
    7680: ("Delivery Optimization (P2P update)", "low"),
    22:   ("OpenSSH Server", "high"),
    23:   ("Telnet", "critical"),
    21:   ("FTP", "high"),
    3306: ("MySQL/MariaDB", "high"),
    5432: ("PostgreSQL", "high"),
    1433: ("Microsoft SQL Server", "high"),
    27017:("MongoDB", "high"),
    6379: ("Redis", "high"),
    9200: ("Elasticsearch", "high"),
    8080: ("HTTP alternativo / server di sviluppo", "medium"),
    3000: ("server di sviluppo (Node/React)", "medium"),
    5000: ("server di sviluppo (Flask/altro)", "medium"),
}
# Porte ad alto rischio quando raggiungibili dalla rete.
PORTE_ALTO_RISCHIO_SE_ESPOSTE = {135, 137, 138, 139, 445, 3389, 5985, 5986, 23, 21,
                                 3306, 5432, 1433, 27017, 6379, 9200}
