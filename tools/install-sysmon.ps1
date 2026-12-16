# Called by setup (admin): extract the Sysmon that setup downloaded from Microsoft, verify the signature, install it with BaitGuard's
# configuration (if it is already there: only set the configuration). Per the Sysinternals license Sysmon must
# not be bundled, hence the download.
# Runs in the protected BaitGuard folder (only admins write there): nobody can swap the exe between
# signature check and start.
param([Parameter(Mandatory)][string]$Dir)
# do not load modules from Documents\WindowsPowerShell\Modules (writable by every program) into this admin shell
$PSModuleAutoLoadingPreference = 'None'
$m = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules"
foreach ($n in 'Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Security', 'Microsoft.PowerShell.Archive') {
    Import-Module "$m\$n" -ErrorAction Stop
}
$ErrorActionPreference = 'Stop'
$cfg = Join-Path $Dir 'sysmon-config.xml'
$exe = Join-Path $Dir ($(if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'Sysmon64a.exe' } else { 'Sysmon64.exe' }))
$zip = Join-Path $Dir 'Sysmon.zip'  # downloaded by setup (PowerShell itself could be blocked by the firewall)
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
if ($have) { & $exe -c $cfg; exit $LASTEXITCODE }
& $exe -accepteula -i $cfg
$rc = $LASTEXITCODE
# marker: uninstalling BaitGuard removes only a Sysmon it installed itself
if ($rc -eq 0) { Set-Content (Join-Path $Dir 'installed-by-baitguard') '' }
exit $rc
