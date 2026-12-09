# Vom Setup (Admin) aufgerufen: das vom Setup bei Microsoft geladene Sysmon entpacken, Signatur pruefen, mit BaitGuards
# Konfiguration installieren (ist es schon da: nur die Konfiguration setzen). Sysmon darf laut Sysinternals-Lizenz
# nicht mitgeliefert werden, darum der Download.
# Laeuft im abgesicherten BaitGuard-Ordner (nur Admins schreiben dort): niemand kann die exe zwischen
# Signaturpruefung und Start austauschen.
param([Parameter(Mandatory)][string]$Dir)
# keine Module aus Dokumente\WindowsPowerShell\Modules (fuer jedes Programm beschreibbar) in diese Admin-Shell laden
$PSModuleAutoLoadingPreference = 'None'
$m = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules"
foreach ($n in 'Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Security', 'Microsoft.PowerShell.Archive') {
    Import-Module "$m\$n" -ErrorAction Stop
}
$ErrorActionPreference = 'Stop'
$cfg = Join-Path $Dir 'sysmon-config.xml'
$exe = Join-Path $Dir ($(if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'Sysmon64a.exe' } else { 'Sysmon64.exe' }))
$zip = Join-Path $Dir 'Sysmon.zip'  # vom Setup heruntergeladen (PowerShell selbst koennte per Firewall gesperrt sein)
if (Test-Path $zip) {
    Expand-Archive $zip $Dir -Force
    Remove-Item $zip
}
if (-not (Test-Path $exe)) { exit 3 }
$sig = Get-AuthenticodeSignature $exe
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
    Remove-Item $exe
    exit 2
}
$have = [bool](Get-Service Sysmon64, Sysmon -ErrorAction SilentlyContinue)
if ($have) { & $exe -c $cfg } else { & $exe -accepteula -i $cfg }
exit $LASTEXITCODE
