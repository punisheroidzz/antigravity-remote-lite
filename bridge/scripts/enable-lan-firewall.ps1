param(
  [ValidateRange(1, 65535)][int]$LanPort = 8443,
  [ValidateRange(0, 65535)][int]$RendezvousPort = 41927
)

$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  Write-Error 'Administrator privileges are required to configure Windows Defender Firewall rules.'
  exit 1
}

$LegacyRuleName = 'Antigravity Remote Lite Bridge (Private LAN)'
$TcpRuleName = 'Antigravity Remote Lite Bridge (LAN TLS TCP)'
$UdpRuleName = 'Antigravity Remote Lite Bridge (LAN Discovery UDP)'

foreach ($name in @($LegacyRuleName, $TcpRuleName, $UdpRuleName)) {
  Remove-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
}

New-NetFirewallRule `
  -DisplayName $TcpRuleName `
  -Direction Inbound `
  -Action Allow `
  -Protocol TCP `
  -LocalPort $LanPort `
  -Profile Private,Public `
  -RemoteAddress LocalSubnet `
  -Description 'Allows Antigravity Remote Lite mobile clients on the local Wi-Fi subnet to connect to the Bridge LAN TLS listener.' | Out-Null

if ($RendezvousPort -gt 0) {
  New-NetFirewallRule `
    -DisplayName $UdpRuleName `
    -Direction Inbound `
    -Action Allow `
    -Protocol UDP `
    -LocalPort $RendezvousPort `
    -Profile Private,Public `
    -RemoteAddress LocalSubnet `
    -Description 'Allows paired Antigravity Remote Lite mobile clients on the local subnet to probe LAN rendezvous.' | Out-Null
}

Write-Host "[firewall] Enabled LocalSubnet Windows Firewall rules (TCP $LanPort, UDP $RendezvousPort; Private,Public)."
