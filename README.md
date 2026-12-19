# Zentcore Endpoint Security Platform

SIEM + endpoint agent + admin dashboard for monitoring and controlling office computers.

```
 Windows PCs (agent, SYSTEM)  ──HTTPS──►  Server (FastAPI + SQLite)  ◄──  Admin dashboard (browser)
   collect • enforce • respond            detect • policy • commands
```

## What it does
| Capability | Implementation |
|---|---|
| Process monitoring | New processes, suspicious command lines (encoded PowerShell, shadow-copy deletion, certutil downloads, log clearing…) |
| Logons | Windows Security log 4625/4624 → brute-force + off-hours alerts |
| USB | Detects removable drives; enforces `block / readonly / allow` per role via USBSTOR + WriteProtect |
| Software | Installed-software inventory + diff → "new software" alerts |
| Network | New listening ports |
| Files / ransomware | Watchdog on user folders; bulk-change / ransomware-extension heuristic → CRITICAL (+ optional auto-isolate) |
| RBAC | Roles (`employee`, `it_admin`, `finance`) in policy JSON; blocked apps are killed; user-writable-location EXEs blocked |
| Response | lock, isolate / release (firewall), USB on/off, scan (Defender), kill process, block app, disable user, restore policy |
| Integrity | Per-agent API key, HMAC-signed commands with replay protection, offline-agent alerts, audit log of every admin action |

## 1. Run the server
```bash
cd server
pip install -r requirements.txt
uvicorn app:app --host 0.0.0.0 --port 8443
```
First start prints an **ADMIN TOKEN** and **ENROLL TOKEN** (also saved in `server_secrets.json`; keep it private).
Open `https://<server>:8443/` and sign in with the admin token.

**Use TLS in production.** Self-signed example:
```bash
openssl req -x509 -newkey rsa:4096 -nodes -keyout key.pem -out cert.pem -days 730 -subj "/CN=siem.company.local"
uvicorn app:app --host 0.0.0.0 --port 8443 --ssl-keyfile key.pem --ssl-certfile cert.pem
```
Give agents `-CaBundle cert.pem` so they verify the server. Put it behind a VPN/firewall; only agents and admins should reach port 8443.

## 2. Build and deploy the agent
On a Windows build PC: `cd agent; .\build_agent.ps1` → `dist\zentcore-agent.exe`.
On each computer (as Administrator), or push via Intune/GPO:
```powershell
.\install.ps1 -ServerUrl https://siem.company.local:8443 -EnrollToken <ENROLL TOKEN> -CaBundle C:\path\cert.pem
```
Each PC appears in **Computers** within ~10 seconds, with the `employee` role by default. Change roles from the dashboard.

Quick test without building: `pip install -r requirements.txt`, create `config.json`, `python agent.py run` (set `ZENT_AGENT_HOME`).

## 3. Policy
Edit under **Policy & Roles** (JSON). Per role: `usb`, `blocked_processes`, `allowed_processes`, `block_user_writable_exec`, `allow_install`.
Global: `failed_login_threshold`, `off_hours`, `offline_after_seconds`, `auto_isolate_on_critical`.

## Tested
End-to-end on Linux (enroll, check-in, process blocking, suspicious command, ransomware heuristic, signed commands, forged-command rejection, auth). **Windows-only paths (event log, registry USB control, netsh isolation, Defender scan, software inventory) need a pilot on a test PC before rollout.**

## Limits to know about
- This is a detect-and-respond layer. For hard prevention of installs/unapproved apps, also deploy **AppLocker / WDAC** and **Intune** policies; the agent's kill-on-launch is reactive (a program may run for a moment).
- Local admins can stop the agent. Mitigate: remove local admin rights, ACLs (installer sets them), and rely on the **AGENT_OFFLINE** alert. Code-sign the exe and add it to your EDR/AV allow list.
- `lock` from a SYSTEM service is best-effort (falls back to disconnecting the console session).
- Process command lines can contain secrets; restrict dashboard access and set retention. SQLite suits ~100–200 PCs; move to PostgreSQL/OpenSearch (as in your bank SIEM) for more.
- **Monitor lawfully and transparently**: tell employees in a written policy and get any consent your jurisdiction requires (e.g. Kenya's Data Protection Act). The agent deliberately does not capture keystrokes, screens or message content.
