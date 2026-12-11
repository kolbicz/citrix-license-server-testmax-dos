# Detection and mitigation

## Detect

Look for a combination of:

- `CITRIX.exe` crashes; Windows Application log may name `vdxudlic.dll`.
- `Citrix Licensing` service running while TCP/7279 has no listener.
- `lmgrd` log shows the vendor daemon exiting/restarting repeatedly.
- `lmstat` cannot reach the vendor daemon.
- Repeated short TCP/7279 connections with a UD `?testmax` payload.

```powershell
Get-Service "Citrix Licensing" | Format-List Name,Status,StartType
Get-NetTCPConnection -LocalPort 7279 -ErrorAction SilentlyContinue

Get-WinEvent -FilterHashtable @{LogName='Application'; Level=2} -MaxEvents 100 |
  Where-Object { $_.Message -match 'CITRIX|vdxudlic' } |
  Select-Object TimeCreated, Id, ProviderName, Message
```

```powershell
& "${env:ProgramFiles(x86)}\Citrix\Licensing\LS\lmstat.exe" -a -c 27000@<license-server>
```

## Mitigate

1. **Upgrade** to **11.17.2.0 Build 57100** or later.
2. **Restrict TCP/7279 and 27000** to trusted license clients. Keep the firewall's default inbound action as
   Block; do not add a broad Allow rule for 7279.

   ```powershell
   New-NetFirewallRule `
     -DisplayName "Citrix Licensing vendor daemon - trusted clients" `
     -Direction Inbound -Protocol TCP -LocalPort 7279 `
     -RemoteAddress 10.0.0.0/24 -Action Allow
   ```

   Adjust the subnet/port to the deployment. On Windows Firewall an explicit Block rule can override an Allow
   rule; test the effective policy.

3. **Monitor** `CITRIX.exe` restarts, service health, port 7279, and license checkout failures.
4. **Recover** a downed daemon:

   ```powershell
   Restart-Service "Citrix Licensing"
   ```

5. Segment the License Server; do not co-host it with Internet-facing services.

## Verify after the fix

- Installed build is 11.17.2.0 Build 57100 or later.
- TCP/7279 is filtered from untrusted networks.
- A single authorized test request no longer crashes the daemon.
