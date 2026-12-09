<#
    raccolta.ps1 - Collector in SOLA LETTURA per la Fase B (interna) di Risk-Manager-Windows.

    Raccoglie lo stato di una macchina Windows (pensato per Windows 10/11 Home) e lo
    scrive in un unico file JSON che la pipeline Python legge come fanno gli scanner
    della versione Linux. NON modifica niente: solo query a WMI/CIM, registro e cmdlet
    di sola lettura. Alcune voci richiedono privilegi di amministratore: se mancano,
    la sezione viene marcata con "accesso_negato" invece di fallire.

    Uso:
        powershell -ExecutionPolicy Bypass -File raccolta.ps1 -Output stato_windows.json

    Compatibile con Windows PowerShell 5.1 (quello di serie su Windows Home) e con
    PowerShell 7. Niente operatori ternari o '??' per restare compatibili con 5.1.
#>
[CmdletBinding()]
param(
    [string]$Output = "stato_windows.json"
)

$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"

function Test-Admin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $p = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

$IsAdmin = Test-Admin

# Esegue un blocco e restituisce un oggetto {ok, errore, dati}: non fa mai fallire lo script.
function Invoke-Sezione {
    param([scriptblock]$Blocco, [string]$Nome)
    try {
        $d = & $Blocco
        return [pscustomobject]@{ ok = $true; errore = ""; dati = $d }
    } catch {
        Write-Verbose "Sezione ${Nome}: $($_.Exception.Message)"
        return [pscustomobject]@{ ok = $false; errore = $_.Exception.Message; dati = $null }
    }
}

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try {
        $v = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
        return $v.$Name
    } catch { return $null }
}

Write-Host "Risk-Manager-Windows - raccolta Fase B (sola lettura)"
Write-Host ("Amministratore: {0}" -f $(if ($IsAdmin) { "si" } else { "no (alcune sezioni saranno parziali)" }))

# ------------------------------------------------------------------ 1. SISTEMA
$sistema = Invoke-Sezione -Nome "sistema" -Blocco {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    $cv = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    [pscustomobject]@{
        caption          = $os.Caption
        versione         = $os.Version
        build            = (Get-RegValue $cv "CurrentBuildNumber")
        ubr              = (Get-RegValue $cv "UBR")
        display_version  = (Get-RegValue $cv "DisplayVersion")
        edizione         = (Get-RegValue $cv "EditionID")
        architettura     = $os.OSArchitecture
        installato_il    = ($os.InstallDate)
        ultimo_avvio     = ($os.LastBootUpTime)
        hostname         = $os.CSName
        dominio          = $cs.Domain
        parte_di_dominio = $cs.PartOfDomain
        produttore       = $cs.Manufacturer
        modello          = $cs.Model
    }
}

# --------------------------------------------------------------- 2. AGGIORNAMENTI
$hotfix = Invoke-Sezione -Nome "hotfix" -Blocco {
    Get-HotFix | Sort-Object InstalledOn -Descending |
        Select-Object HotFixID, Description, @{n="InstalledOn";e={ "$($_.InstalledOn)" }}
}

# Aggiornamenti di sicurezza MANCANTI secondo l'agent di Windows Update (COM, sola lettura).
# Da qui si estraggono i CVE: e' la fonte piu' affidabile per il matching su Windows.
$update_mancanti = Invoke-Sezione -Nome "update_mancanti" -Blocco {
    $sess = New-Object -ComObject Microsoft.Update.Session
    $searcher = $sess.CreateUpdateSearcher()
    $ris = $searcher.Search("IsInstalled=0 and IsHidden=0")
    $out = @()
    foreach ($u in $ris.Updates) {
        $kb = @(); foreach ($k in $u.KBArticleIDs) { $kb += "KB$k" }
        $cve = @(); foreach ($c in $u.CveIDs) { $cve += "$c" }
        $cat = @(); foreach ($ct in $u.Categories) { $cat += $ct.Name }
        $out += [pscustomobject]@{
            titolo     = $u.Title
            gravita    = "$($u.MsrcSeverity)"
            kb         = $kb
            cve        = $cve
            categorie  = $cat
            descrizione= $u.Description
        }
    }
    $out
}

$wu_config = Invoke-Sezione -Nome "windows_update_config" -Blocco {
    $au = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update"
    [pscustomobject]@{
        servizio_wuauserv = (Get-Service wuauserv -ErrorAction SilentlyContinue).Status.ToString()
        ultimo_successo   = (Get-RegValue "$au\Results\Install" "LastSuccessTime")
        no_auto_update    = (Get-RegValue $au "NoAutoUpdate")
    }
}

# --------------------------------------------------------- 3. SOFTWARE INSTALLATO
# Base per il matching CVE: nome + versione + publisher. Legge le chiavi Uninstall
# (64 e 32 bit) e aggiunge, se presente, l'inventario winget.
$software = Invoke-Sezione -Nome "software" -Blocco {
    $percorsi = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    $out = @()
    foreach ($p in $percorsi) {
        Get-ItemProperty $p -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.DisplayName) {
                $out += [pscustomobject]@{
                    nome        = "$($_.DisplayName)"
                    versione    = "$($_.DisplayVersion)"
                    publisher   = "$($_.Publisher)"
                    posizione   = "$($_.InstallLocation)"
                }
            }
        }
    }
    # deduplica per nome+versione
    $out | Sort-Object nome, versione -Unique
}

# ---------------------------------------------------------------- 4. ACCOUNT
$account = Invoke-Sezione -Nome "account" -Blocco {
    $utenti = @()
    Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" | ForEach-Object {
        $utenti += [pscustomobject]@{
            nome       = $_.Name
            attivo     = $_.Disabled -eq $false
            scade_mai  = $_.PasswordExpires -eq $false
            richiede_pw= $_.PasswordRequired
            sid        = $_.SID
        }
    }
    $amministratori = @()
    try {
        Get-LocalGroupMember -Group "Administrators" -ErrorAction Stop | ForEach-Object {
            $amministratori += "$($_.Name)"
        }
    } catch {
        # nomi localizzati (es. "Amministratori") o assenza del cmdlet su 5.1 minimal
        try {
            $g = [ADSI]"WinNT://./Administrators,group"
            $g.Invoke("Members") | ForEach-Object {
                $amministratori += ([ADSI]$_).InvokeGet("Name")
            }
        } catch {}
    }
    # policy password / blocco account da 'net accounts'
    $na = (net accounts 2>$null) -join "`n"
    [pscustomobject]@{
        utenti_locali   = $utenti
        amministratori  = $amministratori
        net_accounts    = $na
    }
}

# ---------------------------------------------------- 5. SERVIZI + ATTIVITA'
$servizi = Invoke-Sezione -Nome "servizi" -Blocco {
    Get-CimInstance Win32_Service | ForEach-Object {
        [pscustomobject]@{
            nome        = $_.Name
            visualizzato= $_.DisplayName
            stato       = $_.State
            avvio       = $_.StartMode
            account     = $_.StartName
            percorso    = $_.PathName
        }
    }
}

$attivita = Invoke-Sezione -Nome "attivita_pianificate" -Blocco {
    $out = @()
    Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
        $azioni = @()
        foreach ($a in $_.Actions) {
            $exec = "$($a.Execute)"
            if ($a.Arguments) { $exec += " $($a.Arguments)" }
            if ($exec.Trim()) { $azioni += $exec }
        }
        $out += [pscustomobject]@{
            nome    = $_.TaskName
            percorsoTask = $_.TaskPath
            stato   = "$($_.State)"
            utente  = "$($_.Principal.UserId)"
            runlevel= "$($_.Principal.RunLevel)"
            azioni  = $azioni
        }
    }
    $out
}

# ------------------------------------------- 6. RETE: PORTE + ESPOSIZIONE (il cuore)
# Enumera TUTTE le porte in ascolto (TCP e UDP), associa il processo e il servizio,
# classifica l'indirizzo di bind e incrocia con le regole del firewall per profilo.
$rete = Invoke-Sezione -Nome "rete" -Blocco {

    # indirizzi IP delle interfacce, con classificazione privato/pubblico (APIPA a parte)
    $interfacce = @()
    Get-NetIPAddress -ErrorAction SilentlyContinue |
        Where-Object { $_.AddressState -eq "Preferred" } | ForEach-Object {
        $ip = $_.IPAddress
        $tipo = "altro"
        if ($_.AddressFamily -eq "IPv4") {
            if ($ip -match "^10\." -or $ip -match "^192\.168\." -or
                $ip -match "^172\.(1[6-9]|2[0-9]|3[0-1])\." -or $ip -match "^169\.254\." -or
                $ip -match "^127\.") { $tipo = "privato" } else { $tipo = "pubblico" }
        } elseif ($_.AddressFamily -eq "IPv6") {
            if ($ip -match "^fe80" -or $ip -match "^::1" -or $ip -match "^fd" -or $ip -match "^fc") {
                $tipo = "privato"
            } else { $tipo = "pubblico" }
        }
        $interfacce += [pscustomobject]@{
            ip = $ip; famiglia = "$($_.AddressFamily)"; interfaccia = $_.InterfaceAlias; tipo = $tipo
        }
    }
    $ha_ip_pubblico = ($interfacce | Where-Object { $_.tipo -eq "pubblico" }).Count -gt 0

    # profili firewall
    $profili = @()
    Get-NetFirewallProfile -ErrorAction SilentlyContinue | ForEach-Object {
        $profili += [pscustomobject]@{
            nome                   = "$($_.Name)"
            abilitato              = [bool]$_.Enabled
            azione_in_default      = "$($_.DefaultInboundAction)"
            azione_out_default     = "$($_.DefaultOutboundAction)"
            notifica_blocco        = "$($_.NotifyOnListen)"
        }
    }
    # profilo di rete attivo (Public/Private/DomainAuthenticated)
    $categoria_attiva = @()
    Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object {
        $categoria_attiva += [pscustomobject]@{
            interfaccia = $_.InterfaceAlias; categoria = "$($_.NetworkCategory)"
        }
    }

    # tabella pid -> processo
    $proc = @{}
    Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $proc[$_.Id] = $_ }
    # tabella pid -> servizio (per i processi svchost e simili)
    $svcPerPid = @{}
    Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.ProcessId } | ForEach-Object {
        if (-not $svcPerPid.ContainsKey([int]$_.ProcessId)) { $svcPerPid[[int]$_.ProcessId] = @() }
        $svcPerPid[[int]$_.ProcessId] += $_.Name
    }

    function Classifica-Bind([string]$addr) {
        if ($addr -eq "127.0.0.1" -or $addr -eq "::1") { return "solo_locale" }
        if ($addr -eq "0.0.0.0" -or $addr -eq "::") { return "tutte_le_interfacce" }
        if ($addr -match "^169\.254\." -or $addr -match "^fe80") { return "link_locale" }
        return "interfaccia_specifica"
    }

    function Info-Processo([int]$id) {
        $nome = "?"; $percorso = ""
        if ($proc.ContainsKey($id)) {
            $nome = $proc[$id].ProcessName
            try { $percorso = $proc[$id].Path } catch {}
        }
        $svc = ""
        if ($svcPerPid.ContainsKey($id)) { $svc = ($svcPerPid[$id] -join ",") }
        return @{ nome = $nome; percorso = $percorso; servizi = $svc }
    }

    # porte TCP in ascolto
    $porte = @()
    Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
        $pi = Info-Processo ([int]$_.OwningProcess)
        $porte += [pscustomobject]@{
            protocollo    = "TCP"
            indirizzo     = "$($_.LocalAddress)"
            porta         = [int]$_.LocalPort
            bind          = (Classifica-Bind "$($_.LocalAddress)")
            pid           = [int]$_.OwningProcess
            processo      = $pi.nome
            percorso_proc = $pi.percorso
            servizi       = $pi.servizi
        }
    }
    # endpoint UDP (connectionless: "in ascolto" = endpoint aperto)
    Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object {
        $pi = Info-Processo ([int]$_.OwningProcess)
        $porte += [pscustomobject]@{
            protocollo    = "UDP"
            indirizzo     = "$($_.LocalAddress)"
            porta         = [int]$_.LocalPort
            bind          = (Classifica-Bind "$($_.LocalAddress)")
            pid           = [int]$_.OwningProcess
            processo      = $pi.nome
            percorso_proc = $pi.percorso
            servizi       = $pi.servizi
        }
    }

    # regole firewall inbound ABILITATE che permettono (Allow), con porte, per profilo.
    # Serve a dire se una porta in ascolto e' anche aperta nel firewall.
    $regole_inbound = @()
    try {
        $pf = Get-NetFirewallPortFilter -ErrorAction Stop
        $mappaPorte = @{}
        foreach ($f in $pf) {
            if ($f.InstanceID) { $mappaPorte[$f.InstanceID] = $f }
        }
        Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction Stop | ForEach-Object {
            $f = $null
            if ($mappaPorte.ContainsKey($_.InstanceID)) { $f = $mappaPorte[$_.InstanceID] }
            if ($f -and $f.Protocol -in @("TCP","UDP")) {
                $regole_inbound += [pscustomobject]@{
                    nome       = "$($_.DisplayName)"
                    profilo    = "$($_.Profile)"
                    protocollo = "$($f.Protocol)"
                    porta      = "$($f.LocalPort)"
                }
            }
        }
    } catch {}

    [pscustomobject]@{
        interfacce        = $interfacce
        ha_ip_pubblico    = $ha_ip_pubblico
        profili_firewall  = $profili
        categoria_attiva  = $categoria_attiva
        porte             = $porte
        regole_inbound    = $regole_inbound
    }
}

# ------------------------------------------------- 7. PROTOCOLLI / CONFIG LEGACY
$legacy = Invoke-Sezione -Nome "legacy" -Blocco {
    $smb1 = $null
    try { $smb1 = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch {}
    $smbSign = $null
    try { $smbSign = (Get-SmbServerConfiguration -ErrorAction Stop).RequireSecuritySignature } catch {}
    $share = @()
    try { Get-SmbShare -ErrorAction Stop | ForEach-Object { $share += [pscustomobject]@{ nome=$_.Name; percorso=$_.Path } } } catch {}
    [pscustomobject]@{
        smb1_abilitato        = $smb1
        smb_firma_richiesta   = $smbSign
        share                 = $share
        llmnr_disabilitato    = (Get-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" "EnableMulticast")
        netbios_su_tcpip      = (Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters" "NodeType")
        lm_compatibility      = (Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "LmCompatibilityLevel")
        rdp_abilitato         = (Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" "fDenyTSConnections")
    }
}

# ---------------------------------------------------- 8. DIFESE DI SICUREZZA
$difese = Invoke-Sezione -Nome "difese" -Blocco {
    $mp = $null
    try { $mp = Get-MpPreference -ErrorAction Stop } catch {}
    $ms = $null
    try { $ms = Get-MpComputerStatus -ErrorAction Stop } catch {}
    $esclusioni = @()
    if ($mp) {
        foreach ($e in $mp.ExclusionPath) { $esclusioni += "path:$e" }
        foreach ($e in $mp.ExclusionProcess) { $esclusioni += "proc:$e" }
        foreach ($e in $mp.ExclusionExtension) { $esclusioni += "ext:$e" }
    }
    $uac = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    [pscustomobject]@{
        defender_realtime_off = $(if ($mp) { [bool]$mp.DisableRealtimeMonitoring } else { $null })
        tamper_protection     = $(if ($ms) { [bool]$ms.IsTamperProtected } else { $null })
        antivirus_abilitato   = $(if ($ms) { [bool]$ms.AntivirusEnabled } else { $null })
        firme_aggiornate_il   = $(if ($ms) { "$($ms.AntivirusSignatureLastUpdated)" } else { $null })
        esclusioni            = $esclusioni
        numero_esclusioni     = $esclusioni.Count
        uac_abilitato         = (Get-RegValue $uac "EnableLUA")
        uac_prompt_admin      = (Get-RegValue $uac "ConsentPromptBehaviorAdmin")
        secure_boot           = $(try { [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $null })
        bitlocker             = $(try { ((Get-BitLockerVolume -ErrorAction Stop | Where-Object { $_.MountPoint -eq $env:SystemDrive }).ProtectionStatus).ToString() } catch { $null })
    }
}

# ------------------------------------------------- 9. PRIVILEGE ESCALATION
$privesc = Invoke-Sezione -Nome "privesc" -Blocco {
    # unquoted service path: percorso con spazi non tra virgolette e non in system dir
    $unquoted = @()
    Get-CimInstance Win32_Service | ForEach-Object {
        $p = "$($_.PathName)"
        if ($p -and $p -notmatch '^\s*"' -and $p -match '\s' -and $p -match '^[A-Za-z]:\\') {
            $eseguibile = ($p -split '\.exe')[0]
            if ($eseguibile -match '\s') {
                $unquoted += [pscustomobject]@{ servizio=$_.Name; percorso=$p; avvio=$_.StartMode }
            }
        }
    }
    [pscustomobject]@{
        unquoted_service_path  = $unquoted
        always_install_elevated_hklm = (Get-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer" "AlwaysInstallElevated")
        always_install_elevated_hkcu = (Get-RegValue "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer" "AlwaysInstallElevated")
    }
}

# ---------------------------------------------------------- 10. AUDIT / LOG
$audit = Invoke-Sezione -Nome "audit" -Blocco {
    $ap = ""
    if ($IsAdmin) { $ap = (auditpol /get /category:* 2>$null) -join "`n" }
    $psl = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell"
    [pscustomobject]@{
        auditpol                   = $ap
        ps_scriptblock_logging     = (Get-RegValue "$psl\ScriptBlockLogging" "EnableScriptBlockLogging")
        ps_transcription           = (Get-RegValue "$psl\Transcription" "EnableTranscripting")
        powershell_v2_installato   = $(try { ((Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2 -ErrorAction Stop).State).ToString() } catch { $null })
    }
}

# ------------------------------------------------------------------ ASSEMBLAGGIO
$stato = [pscustomobject]@{
    meta = [pscustomobject]@{
        generato_il = (Get-Date).ToString("s")
        host        = $env:COMPUTERNAME
        utente      = $env:USERNAME
        amministratore = $IsAdmin
        collector_versione = "1.0.0"
    }
    sistema              = $sistema
    hotfix               = $hotfix
    update_mancanti      = $update_mancanti
    windows_update_config= $wu_config
    software             = $software
    account              = $account
    servizi              = $servizi
    attivita_pianificate = $attivita
    rete                 = $rete
    legacy               = $legacy
    difese               = $difese
    privesc              = $privesc
    audit                = $audit
}

# profondita' alta: la struttura e' annidata (porte, regole, ecc.)
$json = $stato | ConvertTo-Json -Depth 8
# UTF-8 senza BOM, cosi' Python lo legge pulito
$sw = New-Object System.IO.StreamWriter($Output, $false, (New-Object System.Text.UTF8Encoding($false)))
$sw.Write($json); $sw.Close()

Write-Host ("Scritto: {0}" -f (Resolve-Path $Output))
if (-not $IsAdmin) {
    Write-Host "NOTA: eseguito senza privilegi di amministratore; audit policy, alcune difese e permessi possono mancare."
}
