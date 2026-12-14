# Esegui: powershell -ExecutionPolicy Bypass -File tests\Test.ps1   (non contatta altri PC)
Import-Module (Join-Path $PSScriptRoot '..\src\NemesiisCheck.psm1') -Force
$script:fail = 0
function Check($what, $got, $want) {
    if ("$got" -eq "$want") { "ok     $what" } else { "ERRORE $what : atteso '$want', ottenuto '$got'"; $script:fail++ }
}
function Pc($build, $ubr, $net4, $net35, [switch]$Iis, [switch]$Server, [switch]$Pending, [switch]$NoAsp) {
    (Get-Verdict -Info ([pscustomobject]@{
        Name = 'T'; OsName = 'W'; Build = "$build"; Ubr = $ubr; IsServer = [bool]$Server; Iis = [bool]$Iis
        IisRunning = [bool]$Iis; AspNet = ([bool]$Iis -and -not $NoAsp); Net4 = $net4; Net35 = $net35; LastUpdate = ''; Pending = [bool]$Pending
    })).Stato
}
Check 'Server 2022 aggiornato'              (Pc 20348 6019 '4.8.4813.0' -Iis -Server) 'OK'
Check 'Server 2022 senza patch .NET'        (Pc 20348 6019 '4.8.4812.0' -Iis -Server) 'VULNERABILE'
Check 'Server 2022 patch 8/12, non 10/12'   (Pc 20348 6016 '4.8.4813.0' -Iis -Server) 'OK'
Check 'Server 2022 senza patch IIS2Bleed'   (Pc 20348 6015 '4.8.4813.0' -Iis -Server) 'VULNERABILE'
Check 'Server 2016 escluso da IIS2Bleed'    (Pc 14393 1 '4.7.4152.0' -Iis -Server) 'OK'
Check 'Patch .NET assente ma senza ASP.NET' (Pc 20348 6019 '4.8.4812.0' -Iis -Server -NoAsp) 'DA AGGIORNARE'
Check 'Server 2025 aggiornato'              (Pc 26100 34034 '4.8.9366.0' -Iis -Server) 'OK'
Check 'Server 2025 hotpatch'                (Pc 26100 33922 '4.8.9366.0' -Iis -Server) 'OK'
Check 'Server 2025 patch 8/12'              (Pc 26100 34029 '4.8.9366.0' -Iis -Server) 'OK'
Check 'Server 2025 prima della patch'       (Pc 26100 33916 '4.8.9366.0' -Iis -Server) 'VULNERABILE'
Check 'Windows 11 hotpatch'                 (Pc 26200 10187 '4.8.9366.0') 'OK'
Check 'Windows 11 patch 8/12'               (Pc 26200 10248 '4.8.9366.0') 'OK'
Check 'Windows 11 prima della patch'        (Pc 26200 10184 '4.8.9366.0') 'DA AGGIORNARE'
Check 'Windows 11 26H2 .NET vecchio'        (Pc 26300 10251 '4.8.10010.0') 'DA AGGIORNARE'
Check 'Server 2016 .NET 4.7'                (Pc 14393 9784 '4.7.4152.0' '2.0.50727.8990' -Iis -Server) 'OK'
Check 'Server 2019 .NET 3.5 vecchio'        (Pc 17763 9625 '4.8.4813.0' '2.0.50727.9076' -Iis -Server) 'VULNERABILE'
Check 'Server 2012 R2 con IIS'              (Pc 9600 1 '4.8.4813.0' -Iis -Server) 'VULNERABILE'
Check 'Aggiornato ma da riavviare'          (Pc 20348 6019 '4.8.4813.0' -Iis -Server -Pending) 'DA RIAVVIARE'
Check 'Windows futuro'                      (Pc 30000 1 '4.8.9366.0') 'NON VERIFICATO'
Check 'Rete /24'                            (@(Expand-Network '192.168.1.77/24').Count) 254
Check 'Primo indirizzo'                     (@(Expand-Network '192.168.1.77/24')[0]) '192.168.1.1'
Check 'Indirizzo singolo'                   (@(Expand-Network '10.0.0.5') -join ',') '10.0.0.5'
foreach ($bad in '8.8.8.0/24', '10.0.0.0/8', 'ciao', '192.168.1.300/24') {
    $r = 'accettata'; try { [void]@(Expand-Network $bad) } catch { $r = 'rifiutata' }
    Check "Rete $bad" $r 'rifiutata'
}
$tmp = Join-Path $env:TEMP "nemesiis-test-$PID.html"
Export-Report @([pscustomobject]@{ Stato = 'OK'; PC = '<script>x' }) $tmp
Check 'Report senza HTML iniettato' ([IO.File]::ReadAllText($tmp).Contains('<script>')) 'False'
Remove-Item $tmp
Check 'Controllo reale di questo PC' ([bool](Invoke-LocalCheck).Stato) 'True'
Check 'Data ultimo aggiornamento leggibile' ((Invoke-LocalCheck).UltimoAggiornamento -match '^\d{4}-\d\d-\d\d$') 'True'
if ($script:fail) { "`n$script:fail test falliti"; exit 1 } else { "`nTutti i test superati" }
