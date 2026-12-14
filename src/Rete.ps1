# Riconoscimento dei PC in rete. Caricato da NemesiisCheck.psm1.

# Versioni di Windows per cui Microsoft non elenca correzioni di dicembre 2026.
$script:OldBuilds = @{
    7600 = 'Windows 7 / Server 2008 R2'; 7601 = 'Windows 7 / Server 2008 R2'; 9200 = 'Windows 8 / Server 2012'
    9600 = 'Windows 8.1 / Server 2012 R2'; 10240 = 'Windows 10 1507'; 10586 = 'Windows 10 1511'; 15063 = 'Windows 10 1703'
    16299 = 'Windows 10 1709'; 17134 = 'Windows 10 1803'; 18362 = 'Windows 10 1903/1909'
    22000 = 'Windows 11 21H2'; 22621 = 'Windows 11 22H2/23H2'; 25398 = 'Windows Server 23H2'
}
# In rete le edizioni con lo stesso nucleo mostrano la stessa build (es. 22H2 appare come 19041).
$script:KnownBuilds = @{
    14393 = 'Windows 10 1607 / Server 2016'; 17763 = 'Windows 10 1809 / Server 2019'; 19041 = 'Windows 10 2004-22H2'
    20348 = 'Windows Server 2022'; 26100 = 'Windows 11 24H2-26H2 / Server 2025'; 28000 = 'Windows 11 26H1'
}

function Read-Bytes($Stream, [int]$Count) {
    $buf = New-Object byte[] $Count; $got = 0
    while ($got -lt $Count) {
        $n = $Stream.Read($buf, $got, $Count - $got)
        if ($n -le 0) { throw 'connessione chiusa' }
        $got += $n
    }
    , $buf
}

# Legge nome e build dalla risposta di benvenuto NTLM di Windows.
function ConvertFrom-NtlmChallenge([byte[]]$Data) {
    $p = [Text.Encoding]::GetEncoding(28591).GetString($Data).IndexOf("NTLMSSP$([char]0)$([char]2)", [StringComparison]::Ordinal)
    if ($p -lt 0) { return }
    $r = @{ Build = [int][BitConverter]::ToUInt16($Data, $p + 50); Name = ''; Dns = ''; Domain = '' }
    $o = $p + [BitConverter]::ToInt32($Data, $p + 44); $end = $o + [BitConverter]::ToUInt16($Data, $p + 40)
    while ($o + 4 -le $end) {
        $id = [BitConverter]::ToUInt16($Data, $o); $len = [BitConverter]::ToUInt16($Data, $o + 2)
        if ($id -eq 0) { break }
        $key = @{ 1 = 'Name'; 3 = 'Dns'; 4 = 'Domain' }[[int]$id]
        if ($key) { $r[$key] = [Text.Encoding]::Unicode.GetString($Data, $o + 4, $len) -replace '[^\w.\-]', '' }
        $o += 4 + $len
    }
    $r
}

# Chiede a un PC di presentarsi (porta 445 o 135). Non invia nomi utente ne' password.
function Get-WindowsIdentity([string]$Ip, [int]$Port) {
    $zero = { param($n) , (New-Object byte[] $n) }
    $hex = { param($s) , [byte[]]@($s -split ' ' | ForEach-Object { [Convert]::ToByte($_, 16) }) }
    $hello = [byte[]]([Text.Encoding]::ASCII.GetBytes("NTLMSSP`0") + (& $hex '01 00 00 00 97 82 08 E2') + (& $zero 16) + (& $hex '0A 00 63 45 00 00 00 0F'))
    $c = New-Object Net.Sockets.TcpClient
    try {
        if (-not $c.ConnectAsync($Ip, $Port).Wait(1500)) { return }
        $s = $c.GetStream(); $s.ReadTimeout = 2000; $s.WriteTimeout = 2000
        if ($Port -eq 135) {
            $m = [byte[]]((& $hex '05 00 0B 03 10 00 00 00 78 00 28 00 01 00 00 00 B8 10 B8 10 00 00 00 00 01 00 00 00 00 00 01 00') +
                (& $hex '08 83 AF E1 1F 5D C9 11 91 A4 08 00 2B 14 A0 FA 03 00 00 00') +
                (& $hex '04 5D 88 8A EB 1C C9 11 9F E8 08 00 2B 10 48 60 02 00 00 00 0A 02 00 00 00 00 00 00') + $hello)
            $s.Write($m, 0, $m.Length)
            $head = Read-Bytes $s 16
            return ConvertFrom-NtlmChallenge (Read-Bytes $s ([BitConverter]::ToUInt16($head, 8) - 16))
        }
        # SMB2: prima si concorda la versione, poi si apre la presentazione.
        $bodies = @(
            [byte[]]((& $hex '24 00 02 00 01 00 00 00 00 00 00 00') + [guid]::NewGuid().ToByteArray() + (& $zero 8) + (& $hex '02 02 10 02')),
            [byte[]]((& $hex '19 00 00 01 00 00 00 00 00 00 00 00 58 00 28 00') + (& $zero 8) + $hello)
        )
        for ($i = 0; $i -lt 2; $i++) {
            $m = [byte[]]((& $hex 'FE 53 4D 42 40 00 00 00 00 00 00 00') + [byte[]]($i, 0, 1, 0) + (& $zero 8) + [byte[]]($i, 0, 0, 0) + (& $zero 36) + $bodies[$i])
            $m = [byte[]]([byte[]](0, 0, 0, $m.Length) + $m)
            $s.Write($m, 0, $m.Length)
            $head = Read-Bytes $s 4
            $reply = Read-Bytes $s ($head[1] * 65536 + $head[2] * 256 + $head[3])
        }
        return ConvertFrom-NtlmChallenge $reply
    } catch { return } finally { $c.Close() }
}

# Stessi dati del controllo locale, letti via WMI. Deve restare autonomo: gira in runspace separati.
$script:WmiCollector = {
    param($Computer, $Domain)
    $w = @{ ErrorAction = 'Stop' }
    if ($Computer) {
        # Secondo la rete, Kerberos accetta il nome breve oppure quello completo.
        $w.ComputerName = $Computer; $w.Authority = "kerberos:$Domain\$($Computer.Split('.')[0])"
        try { $os = Get-WmiObject Win32_OperatingSystem @w }
        catch [UnauthorizedAccessException] { throw }
        catch { $w.Authority = "kerberos:$Domain\$Computer" }
    }
    if (-not $os) { $os = Get-WmiObject Win32_OperatingSystem @w }
    $reg = Get-WmiObject -List -Class StdRegProv -Namespace root\default @w
    $hklm = [uint32]2147483650
    $dword = { param($k, $n) $reg.GetDWORDValue($hklm, $k, $n).uValue }
    $exists = { param($k) $reg.EnumKey($hklm, $k).ReturnValue -eq 0 }
    $lowest = {
        param($sub)
        $v = @(foreach ($d in 'Framework', 'Framework64', 'FrameworkArm64') {
            $f = "$($os.WindowsDirectory)\Microsoft.NET\$d\$sub\System.Web.dll" -replace '\\', '\\'
            $x = Get-WmiObject CIM_DataFile -Filter "Name='$f'" @w
            if ($x.Version) { [version]$x.Version }
        })
        if ($v.Count) { [string]($v | Sort-Object | Select-Object -First 1) }
    }
    $svc = Get-WmiObject Win32_Service -Filter "Name='W3SVC'" @w
    $last = $null
    foreach ($h in @(Get-WmiObject Win32_QuickFixEngineering @w)) {
        $dt = [datetime]::MinValue
        if ([datetime]::TryParseExact([string]$h.PSBase.Properties['InstalledOn'].Value, 'M/d/yyyy', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$dt)) {
            if ($null -eq $last -or $dt -gt $last) { $last = $dt }
        }
    }
    $cv = 'SOFTWARE\Microsoft\Windows\CurrentVersion'
    $net4 = & $lowest 'v4.0.30319'
    if (-not $net4) { throw 'versione .NET non leggibile' }
    New-Object PSObject -Property @{
        Name       = $os.CSName
        OsName     = ([string]$os.Caption).Trim()
        Build      = [string]$os.BuildNumber
        Ubr        = [int](& $dword 'SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR')
        IsServer   = ($os.ProductType -ne 1)
        Iis        = [bool]$svc
        IisRunning = ($svc -and $svc.State -eq 'Running')
        AspNet     = ((& $dword 'SOFTWARE\Microsoft\InetStp\Components' 'ASPNET') -eq 1 -or (& $dword 'SOFTWARE\Microsoft\InetStp\Components' 'ASPNET45') -eq 1)
        Net4       = $net4
        Net35      = $(if ((& $dword 'SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' 'Install') -eq 1) { & $lowest 'v2.0.50727' })
        LastUpdate = $(if ($last) { $last.ToString('yyyy-MM-dd') })
        Pending    = [bool]((& $exists "$cv\Component Based Servicing\RebootPending") -or (& $exists "$cv\WindowsUpdate\Auto Update\RebootRequired") -or
                     ($last -and $os.ConvertToDateTime($os.LastBootUpTime).Date -lt $last))
    }
}

# Legge piu' PC insieme via WMI. Solo Kerberos, con l'utente che ha avviato il programma.
function Invoke-WmiCheck([string[]]$Names, [int]$TimeoutSec = 90) {
    $pool = [RunspaceFactory]::CreateRunspacePool(1, 16); $pool.Open()
    $jobs = @(foreach ($n in $Names) {
        $ps = [PowerShell]::Create(); $ps.RunspacePool = $pool
        [void]$ps.AddScript($script:WmiCollector.ToString()).AddArgument($n).AddArgument($n.Substring($n.IndexOf('.') + 1))
        @{ Name = $n; Ps = $ps; Handle = $ps.BeginInvoke() }
    })
    $limit = (Get-Date).AddSeconds($TimeoutSec)
    foreach ($j in $jobs) {
        $info = $null; $why = 'WMI non risponde'
        $left = [math]::Max(0, ($limit - (Get-Date)).TotalMilliseconds)
        if ($j.Handle.AsyncWaitHandle.WaitOne([int]$left)) {
            try { $info = @($j.Ps.EndInvoke($j.Handle))[0] }
            catch {
                $e = $_.Exception.GetBaseException()
                if ($e.ErrorRecord) { $e = $e.ErrorRecord.Exception.GetBaseException() }
                $why = 'WMI bloccato dal firewall o non disponibile'
                if ($e -is [UnauthorizedAccessException]) { $why = 'accesso negato: serve un amministratore di quel PC' }
                if ($e.HResult -eq 0x800706D3) { $why = 'Kerberos non disponibile: avvia il programma con un utente del dominio' }
            }
            $j.Ps.Dispose()
        } else { [void]$j.Ps.BeginStop($null, $null) }
        [pscustomobject]@{ Name = $j.Name; Info = $info; Why = $why }
    }
}

# Riga per un dispositivo di cui non si sono potute leggere le patch.
function New-Unverified($Device) {
    $iis = $Device.Server -match 'Microsoft-IIS'
    $old = $script:OldBuilds[[int]$Device.Build]
    $windows = $Device.Build -gt 0 -or $iis -or $Device.Ports -contains 5985 -or $Device.Ports -contains 135
    $maybe = -not $windows -and -not $Device.Samba -and $Device.Ttl -gt 64 -and $Device.Ttl -le 128

    if ($old -and $iis) { $status = 'VULNERABILE' } elseif ($old) { $status = 'DA AGGIORNARE' }
    elseif ($windows -or $maybe) { $status = 'NON VERIFICATO' } else { $status = 'ALTRO DISPOSITIVO' }

    $os = 'Non sembra Windows'
    if ($old) { $os = $old }
    elseif ($Device.Build -gt 0) { $os = $script:KnownBuilds[[int]$Device.Build]; if (-not $os) { $os = "Windows build $($Device.Build)" } }
    elseif ($windows) { $os = 'Windows' } elseif ($maybe) { $os = 'Forse Windows' }

    if ($old) {
        $detail = 'Versione di Windows per cui Microsoft non elenca una correzione'
        $todo = $(if ($iis) { 'Scollega questo PC da Internet e fallo sostituire o aggiornare a un Windows supportato.' } else { 'Passa a una versione di Windows supportata.' })
    } elseif ($windows) {
        $detail = "Patch non leggibili: $($Device.Why)"
        $todo = $(if ($iis) { "PRIORITA' ALTA: ha un server web IIS. " } else { '' }) + "Apri questo programma su quel PC e premi 'Controlla questo PC'."
    } elseif ($maybe) {
        $detail = 'Risponde come un PC Windows, ma il firewall blocca tutto il resto'
        $todo = "Se e' un PC, apri questo programma su quel PC e premi 'Controlla questo PC'."
    } else {
        $detail = 'Stampante, telefono, router, NAS o simile. Raramente un PC con firewall chiuso'
        $todo = 'Di solito si puo'' ignorare.'
    }
    [pscustomobject]@{
        Stato = $status; PC = $Device.Name; Indirizzo = $Device.Ip; Windows = $os
        IIS = $(if ($iis) { "Si, visto in rete ($($Device.Server))" } else { '?' }); NemesIIS = '?'; IIS2Bleed = '?'; UltimoAggiornamento = ''
        Dettagli = $detail; CosaFare = $todo
    }
}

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

    $i = 0
    $devices = @(foreach ($f in $found) {
        $i++; & $Progress "Riconosco i dispositivi... $i di $($found.Count)"
        $d = @{ Ip = $f.Ip; Ports = $f.Ports; Ttl = $f.Ttl; Name = ''; Fqdn = ''; Build = 0; Samba = $false; Server = ''; Why = '' }
        $t = $lookups[$f.Ip]
        if ([string]$t.Status -eq 'RanToCompletion' -and $t.Result.HostName -ne $f.Ip) { $d.Name = $t.Result.HostName }
        $id = $null
        foreach ($p in 445, 135) { if (-not $id -and $f.Ports -contains $p) { $id = Get-WindowsIdentity $f.Ip $p } }
        if ($id) {
            $d.Build = $id.Build; $d.Samba = $id.Build -eq 0
            if ($id.Name) { $d.Name = $id.Name }
            if ($id.Domain -and $id.Dns -like "*.$($id.Domain)") { $d.Fqdn = $id.Dns }
        } elseif ($d.Name -like '*.*') { $d.Fqdn = $d.Name }
        # Il nome dichiarato vale solo se il DNS lo associa davvero a questo indirizzo.
        if ($d.Fqdn) {
            $ok = $false
            try { $q = [Net.Dns]::GetHostAddressesAsync($d.Fqdn); $ok = $q.Wait(3000) -and @($q.Result | ForEach-Object { "$_" }) -contains $f.Ip } catch { }
            if (-not $ok) { $d.Fqdn = '' }
        }
        foreach ($p in 80, 443) {
            if ($f.Ports -contains $p) { $s = Get-WebServer $f.Ip $p; if ($s -match 'IIS' -or -not $d.Server) { $d.Server = $s } }
        }
        if (-not $d.Fqdn) { $d.Why = 'il PC non e'' nel dominio o il DNS non lo conosce' }
        elseif ($f.Ports -notcontains 5985 -and $f.Ports -notcontains 135) { $d.Why = 'WinRM e WMI chiusi dal firewall' }
        $d
    })

    # Solo Kerberos: le credenziali non vengono mai inviate in NTLM a macchine sconosciute.
    $results = @{}
    $targets = @($devices | Where-Object { $_.Fqdn -and $_.Ports -contains 5985 } | ForEach-Object { $_.Fqdn } | Select-Object -Unique)
    if ($targets.Count) {
        & $Progress "Leggo le patch di $($targets.Count) PC (WinRM)..."
        $a = @{
            ComputerName = $targets; ScriptBlock = $script:Collector; Authentication = 'Kerberos'; ThrottleLimit = 32
            SessionOption = (New-PSSessionOption -OpenTimeout 10000 -OperationTimeout 60000 -MaxConnectionRetryCount 1)
            ErrorAction = 'SilentlyContinue'
        }
        if ($Credential) { $a.Credential = $Credential }
        foreach ($r in @(Invoke-Command @a)) { if ($r.Build) { $results[$r.PSComputerName] = $r } }
        foreach ($d in $devices) { if ($targets -contains $d.Fqdn) { $d.Why = 'accesso rifiutato: serve un amministratore di quel PC' } }
    }
    $targets = @($devices | Where-Object { $_.Fqdn -and $_.Ports -contains 135 -and -not $results.ContainsKey($_.Fqdn) } | ForEach-Object { $_.Fqdn } | Select-Object -Unique)
    if ($targets.Count) {
        & $Progress "Leggo le patch di $($targets.Count) PC (WMI), puo' servire un minuto..."
        foreach ($r in @(Invoke-WmiCheck $targets)) {
            if ($r.Info) { $results[$r.Name] = $r.Info }
            else { foreach ($d in $devices) { if ($d.Fqdn -eq $r.Name) { $d.Why = $r.Why } } }
        }
    }

    foreach ($d in $devices) {
        if ($d.Fqdn -and $results.ContainsKey($d.Fqdn)) { Get-Verdict -Info $results[$d.Fqdn] -Address $d.Ip } else { New-Unverified $d }
    }
}
