param([switch]$NoShow)   # NoShow: usato solo per le prove automatiche

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()
$modulePath = Join-Path $PSScriptRoot 'NemesiisCheck.psm1'
Import-Module $modulePath -Force
$title = 'Controllo NemesIIS'
$script:Results = @()
$script:Job = $null

$form = New-Object Windows.Forms.Form -Property @{
    Text = $title; Size = '1180,680'; MinimumSize = '1120,500'; StartPosition = 'CenterScreen'
    Font = (New-Object Drawing.Font 'Segoe UI', 10); BackColor = 'White'
}
function New-Button($text, $x, $w, $color) {
    $b = New-Object Windows.Forms.Button -Property @{ Text = $text; Left = $x; Top = 62; Width = $w; Height = 46; FlatStyle = 'Flat'; BackColor = $color }
    $form.Controls.Add($b); $b
}
$head = New-Object Windows.Forms.Label -Property @{
    Text = 'I tuoi PC sono protetti da NemesIIS e IIS2Bleed?'; Left = 16; Top = 12; AutoSize = $true
    Font = (New-Object Drawing.Font 'Segoe UI Semibold', 18)
}
$btnLocal = New-Button 'Controlla questo PC' 20 190 'LightSkyBlue'
$btnNet = New-Button 'Controlla la rete' 220 190 'LightSkyBlue'
$btnSave = New-Button 'Salva report' 420 130 'WhiteSmoke'
$btnWU = New-Button 'Apri Windows Update' 560 180 'WhiteSmoke'
$btnSave.Enabled = $false
$lblNet = New-Object Windows.Forms.Label -Property @{ Text = 'Rete da controllare:'; Left = 760; Top = 62; AutoSize = $true }
$txtNet = New-Object Windows.Forms.TextBox -Property @{ Left = 900; Top = 59; Width = 160; Text = (Get-LocalNetwork) }
$chkCred = New-Object Windows.Forms.CheckBox -Property @{ Text = 'Usa un altro utente amministratore'; Left = 763; Top = 88; AutoSize = $true }
$status = New-Object Windows.Forms.Label -Property @{
    Text = 'Premi "Controlla questo PC" per iniziare.'; Left = 18; Top = 120; Width = 1120; Height = 26
    Anchor = 'Top,Left,Right'; Font = (New-Object Drawing.Font 'Segoe UI Semibold', 11)
}
$bar = New-Object Windows.Forms.ProgressBar -Property @{ Left = 20; Top = 148; Width = 1122; Height = 8; Anchor = 'Top,Left,Right'; Style = 'Marquee'; Visible = $false }
$grid = New-Object Windows.Forms.DataGridView -Property @{
    Left = 20; Top = 164; Width = 1122; Height = 462; Anchor = 'Top,Bottom,Left,Right'; ReadOnly = $true
    AllowUserToAddRows = $false; AllowUserToResizeRows = $false; RowHeadersVisible = $false; BackgroundColor = 'White'
    AutoSizeColumnsMode = 'Fill'; AutoSizeRowsMode = 'AllCells'; SelectionMode = 'FullRowSelect'
}
$grid.DefaultCellStyle.WrapMode = 'True'
$grid.ColumnHeadersHeightSizeMode = 'AutoSize'
$columns = [ordered]@{ Stato = 'Stato'; PC = 'PC'; Indirizzo = 'Indirizzo'; Windows = 'Windows'; IIS = 'Server web IIS'; NemesIIS = 'NemesIIS'; IIS2Bleed = 'IIS2Bleed'; UltimoAggiornamento = 'Ultimo aggiornamento'; Dettagli = 'Dettagli'; CosaFare = 'Cosa fare' }
$weights = 12, 11, 11, 13, 9, 9, 9, 11, 17, 17
$n = 0
foreach ($k in $columns.Keys) { $i = $grid.Columns.Add($k, $columns[$k]); $grid.Columns[$i].FillWeight = $weights[$n++] }
$form.Controls.AddRange(@($head, $lblNet, $txtNet, $chkCred, $status, $bar, $grid))
$colors = @{ 'VULNERABILE' = 'LightCoral'; 'DA AGGIORNARE' = 'Khaki'; 'DA RIAVVIARE' = 'Khaki'; 'OK' = 'LightGreen'; 'NON VERIFICATO' = 'Gainsboro'; 'ALTRO DISPOSITIVO' = 'White' }
$order = @{ 'VULNERABILE' = 0; 'DA AGGIORNARE' = 1; 'DA RIAVVIARE' = 2; 'NON VERIFICATO' = 3; 'OK' = 4; 'ALTRO DISPOSITIVO' = 5 }

function Set-Busy([bool]$busy) {
    foreach ($c in $btnLocal, $btnNet, $txtNet, $chkCred) { $c.Enabled = -not $busy }
    $btnSave.Enabled = (-not $busy) -and $script:Results.Count -gt 0
    $bar.Visible = $busy
}

# Il controllo gira in un runspace separato, cosi' la finestra non si blocca.
function Start-Check([string]$network, $credential) {
    $grid.Rows.Clear(); $script:Results = @()
    $shared = [hashtable]::Synchronized(@{ Text = 'Controllo in corso...' })
    $ps = [PowerShell]::Create()
    [void]$ps.AddScript({
        param($module, $network, $credential, $shared)
        Import-Module $module -Force
        if ($network) { Invoke-NetworkCheck -Network $network -Credential $credential -Progress { param($t) $shared.Text = $t }.GetNewClosure() }
        else { Invoke-LocalCheck }
    }).AddArgument($modulePath).AddArgument($network).AddArgument($credential).AddArgument($shared)
    $script:Job = @{ Ps = $ps; Handle = $ps.BeginInvoke(); Shared = $shared }
    Set-Busy $true
    $timer.Start()
}

$timer = New-Object Windows.Forms.Timer -Property @{ Interval = 250 }
$timer.Add_Tick({
    $status.Text = $script:Job.Shared.Text
    if (-not $script:Job.Handle.IsCompleted) { return }
    $timer.Stop()
    $problem = ''
    try { $script:Results = @($script:Job.Ps.EndInvoke($script:Job.Handle) | Where-Object { $_.Stato } | Sort-Object { $order[$_.Stato] }, { $_.IIS -notlike 'Si*' }, { $_.Windows -like 'Forse*' }, { $v = $null; [void][version]::TryParse($_.Indirizzo, [ref]$v); $v }) }
    catch { $problem = $_.Exception.GetBaseException().Message }
    if (-not $script:Results.Count -and -not $problem) { $problem = 'nessun dato ricevuto. ' + ($script:Job.Ps.Streams.Error | Select-Object -First 1) }
    $script:Job.Ps.Dispose()
    foreach ($r in $script:Results) {
        $i = $grid.Rows.Add([object[]]@(foreach ($k in $columns.Keys) { [string]$r.$k }))
        $style = $grid.Rows[$i].DefaultCellStyle
        $style.BackColor = $colors[$r.Stato]; $style.SelectionBackColor = $colors[$r.Stato]; $style.SelectionForeColor = 'Black'
    }
    $grid.ClearSelection()
    if ($problem) { $status.Text = "Controllo non riuscito: $problem" }
    else {
        $c = @{}; foreach ($r in $script:Results) { $c[$r.Stato] = 1 + $c[$r.Stato] }
        $status.Text = 'Finito. Vulnerabili: {0}   Da aggiornare/riavviare: {1}   Non verificati: {2}   OK: {3}   Altri dispositivi: {4}' -f `
            [int]$c['VULNERABILE'], ([int]$c['DA AGGIORNARE'] + [int]$c['DA RIAVVIARE']), [int]$c['NON VERIFICATO'], [int]$c['OK'], [int]$c['ALTRO DISPOSITIVO']
    }
    Set-Busy $false
})

$btnLocal.Add_Click({ Start-Check '' $null })
$btnNet.Add_Click({
    try { $count = @(Expand-Network $txtNet.Text).Count }
    catch { [void][Windows.Forms.MessageBox]::Show($_.Exception.Message, $title, 'OK', 'Warning'); return }
    $q = "Verranno controllati $count indirizzi nella rete $($txtNet.Text).`n`nContinua solo se la rete e' tua o hai il permesso di chi la gestisce. Continuare?"
    if ([Windows.Forms.MessageBox]::Show($q, $title, 'YesNo', 'Question') -ne 'Yes') { return }
    $cred = $null
    if ($chkCred.Checked) {
        try { $cred = Get-Credential -Message 'Utente amministratore del dominio (DOMINIO\utente)' } catch { }
        if (-not $cred) { return }
    }
    Start-Check $txtNet.Text $cred
})
$btnSave.Add_Click({
    $d = New-Object Windows.Forms.SaveFileDialog -Property @{ Filter = 'Pagina web (*.html)|*.html|Excel CSV (*.csv)|*.csv'; FileName = "report-nemesiis-$(Get-Date -Format yyyyMMdd)" }
    if ($d.ShowDialog() -ne 'OK') { return }
    try { Export-Report $script:Results $d.FileName; Start-Process $d.FileName }
    catch { [void][Windows.Forms.MessageBox]::Show("Report non salvato: $($_.Exception.Message)", $title, 'OK', 'Error') }
})
$btnWU.Add_Click({ Start-Process 'ms-settings:windowsupdate' })

if (-not $NoShow) { [void]$form.ShowDialog() }
