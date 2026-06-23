#Requires -RunAsAdministrator
# Keyhole capture on Windows with no Wireshark. pktmon (built into Windows 10/11)
# records the packets; keyhole decrypts. Run from an elevated PowerShell, from
# the repository root, after building keyhole.exe (see README).
#
# Example:
#   .\capture-windows.ps1 -HostFilter claude `
#     "C:\Program Files\Google\Chrome\Application\chrome.exe" `
#     --user-data-dir=$env:TEMP\kh-capture --disable-quic https://claude.ai

param(
    [string]$HostFilter = "claude",
    [Parameter(Mandatory = $true, ValueFromRemainingArguments = $true)]
    [string[]]$App
)
$ErrorActionPreference = "Stop"

$Key  = Join-Path $env:TEMP "ai-sslkeys.log"
$Etl  = Join-Path $env:TEMP "ai-capture.etl"
$Pcap = Join-Path $env:TEMP "ai-capture.pcapng"
Remove-Item $Key, $Etl, $Pcap -ErrorAction SilentlyContinue
New-Item -ItemType File -Path $Key -Force | Out-Null

# 1. Key logging on, for the app we are about to launch (it inherits this).
$env:SSLKEYLOGFILE = $Key

# 2. Capture port 443 (TCP and QUIC/UDP) to an ETL file.
pktmon filter remove | Out-Null
pktmon filter add -p 443 | Out-Null
pktmon start --capture --pkt-size 0 --file-name $Etl | Out-Null
Write-Host "Capturing. The app is launching; use it (send one message), then press ENTER."

# 3. Launch the app. A fresh --user-data-dir is required: a reused browser
#    instance hands off and ignores SSLKEYLOGFILE.
$exe  = $App[0]
$rest = if ($App.Count -gt 1) { $App[1..($App.Count - 1)] } else { @() }
$proc = if ($rest.Count -gt 0) { Start-Process -FilePath $exe -ArgumentList $rest -PassThru }
        else { Start-Process -FilePath $exe -PassThru }
Read-Host "Press ENTER to stop"

# 4. Stop and convert ETL -> pcapng (the format keyhole reads).
pktmon stop | Out-Null
pktmon etl2pcap $Etl -o $Pcap | Out-Null
if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -ErrorAction SilentlyContinue }

# 5. Decrypt.
Write-Host "----------------------------------------------------------------------"
& .\keyhole.exe -pcap $Pcap -keylog $Key -filter $HostFilter -v
Write-Host "----------------------------------------------------------------------"
Write-Host "Capture kept at $Pcap (keys at $Key). Re-run offline, e.g.:"
Write-Host "  .\keyhole.exe -pcap $Pcap -keylog $Key -v"
Write-Host "Delete when done (they hold a session token + prompt):"
Write-Host "  Remove-Item '$Key','$Etl','$Pcap'"
