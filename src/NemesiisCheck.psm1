# Controllo di sola lettura per NemesIIS (CVE-2026-142748) e IIS2Bleed (CVE-2026-145705).
# Soglie prese da MSRC (api.msrc.microsoft.com, documento 2026-Dec, revisione 2026-12-13).
# Non viene mai inviato alcun exploit: si leggono solo versioni e configurazione.

$script:DataSoglie = '13/12/2026'

# Http = IIS2Bleed, HttpKb = la sua patch (0 = non interessato).
# Iis = CVE-2026-105519, Kb = la sua patch: solo una nota, non cambia lo stato.
# *Hot = build hotpatch; HotMax = prima build "normale" di dicembre, dove finisce la serie hotpatch.
$script:OsTable = @{
    '14393'        = @{ Iis = 9784;  Http = 0;     Kb = 'KB5143581' }
    '17763'        = @{ Iis = 9625;  Http = 9623;  Kb = 'KB5143582'; HttpKb = 'KB5134640' }
    '19044'        = @{ Iis = 7943;  Http = 7940;  Kb = 'KB5143583'; HttpKb = 'KB5134642' }
    '19045'        = @{ Iis = 7943;  Http = 7940;  Kb = 'KB5143583'; HttpKb = 'KB5134642' }
    '20348'        = @{ Iis = 6019;  Http = 6016;  Kb = 'KB5143584'; HttpKb = 'KB5133464' }
    '26100'        = @{ Iis = 10251; Http = 10248; IisHot = 10187; HttpHot = 10185; HotMax = 10248; Kb = 'KB5143579'; HttpKb = 'KB5135566' }
    '26200'        = @{ Iis = 10251; Http = 10248; IisHot = 10187; HttpHot = 10185; HotMax = 10248; Kb = 'KB5143579'; HttpKb = 'KB5135566' }
    '26300'        = @{ Iis = 10251; Http = 10248; IisHot = 10187; HttpHot = 10185; HotMax = 10248; Kb = 'KB5143579'; HttpKb = 'KB5135566' }
    '28000'        = @{ Iis = 3782;  Http = 3779;  Kb = 'KB5143578'; HttpKb = 'KB5135564' }
    '26100-Server' = @{ Iis = 34034; Http = 34029; IisHot = 33922; HttpHot = 33917; HotMax = 34029; Kb = 'KB5143580'; HttpKb = 'KB5134635' }
}

# Versione minima corretta di .NET Framework 3.5
$script:Net35Table = @{
    '14393' = '2.0.50727.8990'; '17763' = '2.0.50727.9077'
    '19044' = '2.0.50727.9192'; '19045' = '2.0.50727.9192'; '20348' = '2.0.50727.9192'
    '26100' = '2.0.50727.9192'; '26200' = '2.0.50727.9192'; '26300' = '2.0.50727.9192'; '28000' = '2.0.50727.9192'
}

# Eseguito sul PC da controllare (locale o remoto): deve restare autonomo.
$script:Collector = {
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $os = Get-WmiObject Win32_OperatingSystem
    $boot = $os.ConvertToDateTime($os.LastBootUpTime)

    $iisSvc = Get-Service W3SVC -ErrorAction SilentlyContinue
    $comp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp\Components' -ErrorAction SilentlyContinue

    # Si tiene la versione piu' bassa tra 32 bit, 64 bit e ARM64: basta una copia vecchia per essere esposti.
    $lowest = {
        param($sub)
        $v = @(foreach ($d in 'Framework', 'Framework64', 'FrameworkArm64') {
            $p = Join-Path $env:windir "Microsoft.NET\$d\$sub\System.Web.dll"
            if (Test-Path $p) {
                $i = (Get-Item $p).VersionInfo
                New-Object Version $i.FileMajorPart, $i.FileMinorPart, $i.FileBuildPart, $i.FilePrivatePart
            }
        })
        if ($v.Count) { [string]($v | Sort-Object | Select-Object -First 1) }
    }
    $net35 = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction SilentlyContinue).Install -eq 1

    # Si usa il valore grezzo (testo in formato USA): la proprieta' di PowerShell dipende dalla lingua.
    $last = $null
    foreach ($h in @(Get-WmiObject Win32_QuickFixEngineering -ErrorAction SilentlyContinue)) {
        $dt = [datetime]::MinValue
        if ([datetime]::TryParseExact([string]$h.PSBase.Properties['InstalledOn'].Value, 'M/d/yyyy', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$dt)) {
            if ($null -eq $last -or $dt -gt $last) { $last = $dt }
        }
    }
    $pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
               (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
               ($last -and $boot.Date -lt $last)

    New-Object PSObject -Property @{
        Name       = $env:COMPUTERNAME
        OsName     = ([string]$os.Caption).Trim()
        Build      = [string]$cv.CurrentBuild
        Ubr        = [int]$cv.UBR
        IsServer   = ($os.ProductType -ne 1)
        Iis        = [bool]$iisSvc
        IisRunning = ($iisSvc -and [string]$iisSvc.Status -eq 'Running')
        AspNet     = ($comp.ASPNET -eq 1 -or $comp.ASPNET45 -eq 1)
        Net4       = (& $lowest 'v4.0.30319')
        Net35      = $(if ($net35) { & $lowest 'v2.0.50727' })
        LastUpdate = $(if ($last) { $last.ToString('yyyy-MM-dd') })
        Pending    = [bool]$pending
    }
}

function Test-Net4Patched([string]$Version, [string]$Build) {
    if (-not $Version) { return $true }
    $v = [version]$Version
    if ($v.Major -ne 4) { return $false }
    if ($v.Minor -lt 8)         { $min = '4.7.4152.0' }
    elseif ($v.Build -lt 9000)  { $min = '4.8.4813.0' }
    elseif ($Build -eq '26300') { $min = '4.8.10011.0' }
    else                        { $min = '4.8.9366.0' }
    return $v -ge [version]$min
}

function Test-OsPatched([int]$Ubr, $Row, [string]$Key) {
    if ($Row[$Key] -eq 0 -or $Ubr -ge $Row[$Key]) { return $true }
    $hot = $Row[$Key + 'Hot']
    return [bool]($hot -and $Ubr -ge $hot -and $Ubr -lt $Row.HotMax)
}

# Trasforma i dati raccolti in un esito comprensibile.
function Get-Verdict {
    param([Parameter(Mandatory = $true)]$Info, [string]$Address = '')

    $key = $Info.Build
    if ($Info.IsServer -and $key -eq '26100') { $key = '26100-Server' }
    $row = $script:OsTable[$key]
    $missing = @(); $note = ''; $nemesiis = '?'; $bleed = '?'

    if (-not $row) {
        if ([int]$Info.Build -gt 28000) {
            $status = 'NON VERIFICATO'
            $missing += "Windows build $($Info.Build) piu' recente dei dati di questo programma"
            $action = 'Esegui Windows Update e cerca una versione aggiornata di questo programma.'
        } elseif ($Info.Iis) {
            $status = 'VULNERABILE'
            $missing += 'Versione di Windows per cui Microsoft non elenca una correzione'
            $action = 'Scollega questo PC da Internet e fallo sostituire o aggiornare a un Windows supportato.'
        } else {
            $status = 'DA AGGIORNARE'
            $missing += 'Versione di Windows per cui Microsoft non elenca una correzione'
            $action = 'Passa a una versione di Windows supportata.'
        }
    } else {
        $netOk = Test-Net4Patched $Info.Net4 $Info.Build
        if ($Info.Net35) { $netOk = $netOk -and ([version]$Info.Net35 -ge [version]$script:Net35Table[$Info.Build]) }
        $iisOk  = Test-OsPatched $Info.Ubr $row 'Iis'
        $httpOk = Test-OsPatched $Info.Ubr $row 'Http'
        $nemesiis = $(if ($netOk) { 'Patch presente' } else { 'PATCH MANCANTE' })
        $bleed = $(if ($row.Http -eq 0) { 'Non interessato' } elseif ($httpOk) { 'Patch presente' } else { 'PATCH MANCANTE' })
        if (-not $netOk)  { $missing += "NemesIIS: manca l'aggiornamento .NET Framework dell'8/12/2026" }
        if (-not $httpOk) { $missing += "IIS2Bleed: manca l'aggiornamento Windows dell'8/12/2026 ($($row.HttpKb) o successivo)" }
        if (-not $iisOk -and $Info.Iis) { $note = "Nota: manca anche $($row.Kb) del 10/12/2026 per un'altra falla IIS gia' sfruttata (CVE-2026-105519)." }

        $exposed = $Info.Iis -and (($Info.AspNet -and -not $netOk) -or -not $httpOk)
        if ($exposed) {
            $status = 'VULNERABILE'
            $action = 'URGENTE: esegui Windows Update, installa tutto e riavvia. Poi fai cercare a un tecnico eventuali intrusioni e sostituire le machineKey: la patch non lo fa.'
        } elseif ($missing.Count) {
            $status = 'DA AGGIORNARE'
            $action = 'Esegui Windows Update, installa tutto e riavvia.'
        } elseif ($Info.Pending) {
            $status = 'DA RIAVVIARE'
            $action = "Riavvia il PC: finche' non riavvii la protezione potrebbe non essere attiva."
        } else {
            $status = 'OK'
            $action = 'Nessuna azione necessaria.'
            if ($Info.Iis) { $action = "Patch presenti. Se IIS era esposto prima dell'aggiornamento, fai cercare eventuali intrusioni e sostituire le machineKey." }
        }
        if ($Info.Pending -and $missing.Count) { $missing += 'riavvio in sospeso' }
    }

    $details = $(if ($missing.Count) { $missing -join '; ' } else { 'Patch per NemesIIS e IIS2Bleed presenti' })
    if ($note) { $details += ". $note" }

    $iisText = 'No'
    if ($Info.Iis) {
        $iisText = $(if ($Info.IisRunning) { 'Si, attivo' } else { 'Si, fermo' })
        if ($Info.AspNet) { $iisText += ' + ASP.NET' }
    }
    [pscustomobject]@{
        Stato = $status; PC = $Info.Name; Indirizzo = $Address
        Windows = "$($Info.OsName) ($($Info.Build).$($Info.Ubr))"
        IIS = $iisText; NemesIIS = $nemesiis; IIS2Bleed = $bleed; UltimoAggiornamento = [string]$Info.LastUpdate
        Dettagli = $details
        CosaFare = $action
    }
}

function New-Unverified([string]$Name, [string]$Address, [string]$Detail, [string]$Server) {
    $iis = $Server -match 'Microsoft-IIS'
    [pscustomobject]@{
        Stato = 'NON VERIFICATO'; PC = $Name; Indirizzo = $Address; Windows = '?'
        IIS = $(if ($iis) { "Si, visto in rete ($Server)" } else { '?' }); NemesIIS = '?'; IIS2Bleed = '?'; UltimoAggiornamento = ''
        Dettagli = $Detail
        CosaFare = $(if ($iis) { "PRIORITA' ALTA: ha un server web IIS. Apri questo programma su quel PC e premi 'Controlla questo PC'." }
                     else { "Se e' un PC Windows, apri questo programma su quel PC e premi 'Controlla questo PC'." })
    }
}

function Test-PrivateAddress([string]$Ip) {
    $b = ([Net.IPAddress]::Parse($Ip)).GetAddressBytes()
    return ($b[0] -eq 10) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31)
}

# "192.168.1.0/24" o singolo IP -> elenco indirizzi. Solo reti private, massimo 1024 indirizzi.
function Expand-Network([string]$Text) {
    $t = $Text.Trim()
    if ($t -notmatch '^(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?$') { throw "Rete non valida: '$t'. Esempio corretto: 192.168.1.0/24" }
    $ip = $Matches[1]; $prefix = 32
    if ($Matches[2]) { $prefix = [int]$Matches[2] }
    $parsed = $null
    if (-not [Net.IPAddress]::TryParse($ip, [ref]$parsed)) { throw "Indirizzo non valido: $ip" }
    if ($prefix -lt 22 -or $prefix -gt 32) { throw 'Rete troppo grande: usa un valore tra /22 e /32 (di solito /24).' }
    if (-not (Test-PrivateAddress $ip)) { throw 'Per sicurezza si possono controllare solo reti private (10.x, 172.16-31.x, 192.168.x).' }
    $b = $parsed.GetAddressBytes(); [Array]::Reverse($b)
    $n = [int64][BitConverter]::ToUInt32($b, 0)
    $size = [int64][math]::Pow(2, 32 - $prefix)
    $start = $n - ($n % $size); $end = $start + $size - 1
    if ($prefix -lt 31) { $start++; $end-- }
    for ($i = $start; $i -le $end; $i++) {
        '{0}.{1}.{2}.{3}' -f (($i -shr 24) -band 255), (($i -shr 16) -band 255), (($i -shr 8) -band 255), ($i -band 255)
    }
}

# Rete della scheda principale, mai piu' ampia di /24.
function Get-LocalNetwork {
    $c = Get-WmiObject Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' |
        Where-Object { $_.DefaultIPGateway } | Sort-Object IPConnectionMetric | Select-Object -First 1
    if (-not $c) { return '' }
    for ($i = 0; $i -lt $c.IPAddress.Count; $i++) {
        $ip = $c.IPAddress[$i]
        if ($ip -notmatch '^\d+\.\d+\.\d+\.\d+$' -or -not (Test-PrivateAddress $ip)) { continue }
        $bits = 0
        foreach ($o in $c.IPSubnet[$i].Split('.')) { $bits += ([Convert]::ToString([int]$o, 2) -replace '0', '').Length }
        if ($bits -lt 24) { $bits = 24 }
        $first = @(Expand-Network "$ip/$bits")[0]
        if ($bits -lt 31) { $p = $first.Split('.'); $p[3] = [int]$p[3] - 1; $first = $p -join '.' }
        return "$first/$bits"
    }
    return ''
}

# Ping e prova di connessione TCP, a gruppi. Restituisce gli indirizzi che rispondono.
function Find-Hosts([string[]]$Ips, [int]$TimeoutMs = 1000, [scriptblock]$OnStep) {
    $ports = 5985, 445, 135, 80, 443
    for ($o = 0; $o -lt $Ips.Count; $o += 64) {
        if ($OnStep) { & $OnStep $o $Ips.Count }
        $group = $Ips[$o..([math]::Min($o + 63, $Ips.Count - 1))]
        $tries = @(foreach ($ip in $group) {
            $ping = New-Object Net.NetworkInformation.Ping
            @{ Ip = $ip; Port = 0; Obj = $ping; Task = $ping.SendPingAsync($ip, $TimeoutMs) }
            foreach ($p in $ports) {
                $c = New-Object Net.Sockets.TcpClient
                @{ Ip = $ip; Port = $p; Obj = $c; Task = $c.ConnectAsync($ip, $p) }
            }
        })
        Start-Sleep -Milliseconds ($TimeoutMs + 200)
        $up = @{}
        foreach ($t in $tries) {
            if ([string]$t.Task.Status -eq 'RanToCompletion' -and ($t.Port -or [string]$t.Task.Result.Status -eq 'Success')) {
                $up[$t.Ip] = @($up[$t.Ip]) + $t.Port
            }
            try { $t.Obj.Dispose() } catch { }
        }
        foreach ($ip in $group) {
            if ($up.ContainsKey($ip)) { [pscustomobject]@{ Ip = $ip; Ports = @($up[$ip] | Where-Object { $_ }) } }
        }
    }
}

# Una normale richiesta HEAD, per leggere il nome del server web.
function Get-WebServer([string]$Ip, [int]$Port) {
    $c = New-Object Net.Sockets.TcpClient
    try {
        if (-not $c.ConnectAsync($Ip, $Port).Wait(1500)) { return '' }
        $s = $c.GetStream(); $s.ReadTimeout = 2000; $s.WriteTimeout = 2000
        if ($Port -eq 443) {
            $s = New-Object Net.Security.SslStream($s, $false, ([Net.Security.RemoteCertificateValidationCallback] { $true }))
            $s.AuthenticateAsClient($Ip, $null, [Security.Authentication.SslProtocols]::Tls12, $false)
        }
        $q = [Text.Encoding]::ASCII.GetBytes("HEAD / HTTP/1.1`r`nHost: $Ip`r`nConnection: close`r`n`r`n")
        $s.Write($q, 0, $q.Length)
        $buf = New-Object byte[] 4096
        $n = $s.Read($buf, 0, $buf.Length)
        if ([Text.Encoding]::ASCII.GetString($buf, 0, $n) -match '(?im)^Server:\s*([^\r\n]{1,80})') { return $Matches[1].Trim() }
        return ''
    } catch { return '' } finally { $c.Close() }
}

function Invoke-LocalCheck { Get-Verdict -Info (& $script:Collector) -Address 'questo PC' }

function Invoke-NetworkCheck {
    param([string]$Network, $Credential, [scriptblock]$Progress = { })

    $ips = @(Expand-Network $Network)
    $mine = @([Net.Dns]::GetHostAddresses([Net.Dns]::GetHostName()) | ForEach-Object { $_.ToString() })
    Invoke-LocalCheck

    $found = @(Find-Hosts -Ips $ips -OnStep { param($a, $b) & $Progress "Cerco i PC accesi... $a di $b" } |
        Where-Object { $mine -notcontains $_.Ip })
    & $Progress "Trovati $($found.Count) dispositivi, leggo i nomi..."

    $lookups = @{}
    foreach ($f in $found) { $lookups[$f.Ip] = [Net.Dns]::GetHostEntryAsync($f.Ip) }
    if ($found.Count) { try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($lookups.Values), 6000) } catch { } }
    $names = @{}
    foreach ($f in $found) {
        $t = $lookups[$f.Ip]
        if ([string]$t.Status -eq 'RanToCompletion' -and $t.Result.HostName -ne $f.Ip) { $names[$f.Ip] = $t.Result.HostName }
    }

    # Solo Kerberos: le credenziali non vengono mai inviate in NTLM a macchine sconosciute.
    $targets = @($found | Where-Object { $_.Ports -contains 5985 -and $names[$_.Ip] } | ForEach-Object { $names[$_.Ip] } | Select-Object -Unique)
    $results = @{}
    if ($targets.Count) {
        & $Progress "Controllo le patch su $($targets.Count) PC..."
        $a = @{
            ComputerName = $targets; ScriptBlock = $script:Collector; Authentication = 'Kerberos'; ThrottleLimit = 32
            SessionOption = (New-PSSessionOption -OpenTimeout 10000 -OperationTimeout 60000 -MaxConnectionRetryCount 1)
            ErrorAction = 'SilentlyContinue'
        }
        if ($Credential) { $a.Credential = $Credential }
        foreach ($r in @(Invoke-Command @a)) { if ($r.Build) { $results[$r.PSComputerName] = $r } }
    }

    $i = 0
    foreach ($f in $found) {
        $i++
        $name = [string]$names[$f.Ip]
        if ($name -and $results.ContainsKey($name)) { Get-Verdict -Info $results[$name] -Address $f.Ip; continue }
        & $Progress "Controllo i server web... $i di $($found.Count)"
        $server = ''
        foreach ($p in 80, 443) {
            if ($f.Ports -contains $p) { $s = Get-WebServer $f.Ip $p; if ($s -match 'IIS' -or -not $server) { $server = $s } }
        }
        $why = 'Gestione remota (WinRM) non disponibile su questo dispositivo'
        if ($f.Ports -contains 5985) {
            $why = $(if ($name) { 'Accesso remoto non riuscito: di solito servono credenziali di amministratore del dominio' } else { 'Nome del PC non trovato nel DNS' })
        }
        New-Unverified $name $f.Ip $why $server
    }
}

function Export-Report([object[]]$Results, [string]$Path) {
    if ([IO.Path]::GetExtension($Path) -eq '.csv') {
        $Results | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8 -Delimiter ';'
        return
    }
    $color = @{ 'VULNERABILE' = '#f8b4b4'; 'DA AGGIORNARE' = '#ffe08a'; 'DA RIAVVIARE' = '#ffe08a'; 'OK' = '#b7e4c0'; 'NON VERIFICATO' = '#dddddd' }
    $cols = 'Stato', 'PC', 'Indirizzo', 'Windows', 'IIS', 'NemesIIS', 'IIS2Bleed', 'UltimoAggiornamento', 'Dettagli', 'CosaFare'
    $rows = foreach ($r in $Results) {
        $cells = foreach ($c in $cols) { '<td>' + [Net.WebUtility]::HtmlEncode([string]$r.$c) + '</td>' }
        "<tr style=`"background:$($color[$r.Stato])`">$($cells -join '')</tr>"
    }
    $html = '<!DOCTYPE html><html lang="it"><meta charset="utf-8"><title>Report NemesIIS e IIS2Bleed</title>' +
        '<style>body{font:15px Segoe UI,sans-serif;margin:2em}table{border-collapse:collapse}td,th{border:1px solid #999;padding:6px;text-align:left;vertical-align:top}</style>' +
        "<h1>Report NemesIIS e IIS2Bleed</h1><p>$(Get-Date -Format 'dd/MM/yyyy HH:mm') - dati Microsoft del $script:DataSoglie</p>" +
        "<table><tr><th>$($cols -join '</th><th>')</th></tr>$($rows -join '')</table>" +
        '<p>Il controllo verifica le patch, non se un PC &egrave; gi&agrave; stato violato.</p></html>'
    [IO.File]::WriteAllText($Path, $html, (New-Object Text.UTF8Encoding $true))
}

Export-ModuleMember -Function Invoke-LocalCheck, Invoke-NetworkCheck, Get-LocalNetwork, Expand-Network, Get-Verdict, Export-Report, Find-Hosts, Get-WebServer
