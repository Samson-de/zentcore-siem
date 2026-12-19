"""
Zentcore Endpoint Agent (Windows-first, basic Linux support)

Transparent security agent: reports process starts, logon failures/successes, USB
storage, installed software, listening ports and bulk file changes; enforces the
role policy from the server; executes signed response commands.
It does NOT capture keystrokes, screens, clipboard, or message content.

Usage:  agent.py run          (normal operation - run as SYSTEM / root)
        agent.py version
Config: <HOME>/config.json  {"server_url": "https://siem.example.com:8443",
                              "enroll_token": "...", "interval": 10,
                              "ca_bundle": "", "watch_paths": []}
"""
import collections, ctypes, hashlib, hmac, json, logging, os, platform, re, socket, subprocess
import sys, threading, time
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

import psutil
import requests

VERSION = "1.0.0"
IS_WIN = platform.system() == "Windows"
HOME = Path(os.environ.get("ZENT_AGENT_HOME",
            r"C:\ProgramData\ZentcoreAgent" if IS_WIN else "/var/lib/zentcore-agent"))
HOME.mkdir(parents=True, exist_ok=True)
CONFIG_PATH, STATE_PATH, LOG_PATH = HOME / "config.json", HOME / "state.json", HOME / "agent.log"

logging.basicConfig(filename=str(LOG_PATH), level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("agent")

# Never terminate these, whatever the policy says.
PROTECTED = {"system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
             "services.exe", "lsass.exe", "svchost.exe", "explorer.exe", "dwm.exe", "fontdrvhost.exe",
             "systemd", "init", "sshd"}
SUSPICIOUS = [
    (r"-e(nc|ncodedcommand)\s+[A-Za-z0-9+/=]{20,}", "PowerShell encoded command"),
    (r"downloadstring|downloadfile|invoke-webrequest.*\|\s*iex|iex\s*\(", "PowerShell download/execute"),
    (r"frombase64string", "Base64 decode in script"),
    (r"-nop\b.*-w(indowstyle)?\s+hidden|-w(indowstyle)?\s+hidden.*-nop\b", "Hidden PowerShell"),
    (r"certutil.*-urlcache", "certutil download"),
    (r"bitsadmin.*/transfer", "bitsadmin download"),
    (r"vssadmin.*delete\s+shadows", "Shadow copy deletion"),
    (r"wmic.*shadowcopy.*delete", "Shadow copy deletion"),
    (r"bcdedit.*recoveryenabled\s+no", "Recovery disabled"),
    (r"wevtutil.*\s(cl|clear-log)\s", "Event log clearing"),
    (r"net\s+user\s+\S+\s+\S+\s+/add", "Local account creation"),
    (r"mimikatz|sekurlsa::", "Credential dumping tool"),
]
SUSPICIOUS = [(re.compile(p, re.I), n) for p, n in SUSPICIOUS]
RANSOM_EXT = {".locked", ".encrypted", ".crypt", ".crypted", ".enc", ".lockbit", ".ryk", ".conti", ".akira", ".blackcat"}
USER_WRITABLE = ("\\downloads\\", "\\desktop\\", "\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\users\\public\\")

def sh(cmd, timeout=60):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, shell=isinstance(cmd, str))
    return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()

def own_hash() -> str:
    try:
        target = sys.executable if getattr(sys, "frozen", False) else __file__
        return hashlib.sha256(Path(target).read_bytes()).hexdigest()
    except Exception:
        return ""

def local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return ""

def current_user() -> str:
    try:
        us = psutil.users()
        if us:
            return us[0].name
    except Exception:
        pass
    return os.environ.get("USERNAME") or os.environ.get("USER", "")


class Agent:
    def __init__(self):
        self.cfg = json.loads(CONFIG_PATH.read_text())
        self.state = json.loads(STATE_PATH.read_text()) if STATE_PATH.exists() else {}
        self.server = self.cfg["server_url"].rstrip("/")
        self.verify = self.cfg.get("ca_bundle") or True
        self.interval = int(self.cfg.get("interval", 10))
        self.queue = collections.deque(maxlen=5000)
        self.rules: dict = {}
        self.role = ""
        self.seen_proc = set()
        self.first_proc_scan = True
        self.ports = None
        self.removables = None
        self.software = None
        self.last_inventory = 0
        self.last_software_scan = 0
        self.last_auth = {"4625": 0, "4624": 0}
        self.applied_usb = None
        self.fim_lock = threading.Lock()
        self.fim_events = collections.deque()      # (ts, path, ext_hit)
        self.fim_reported = 0
        self.fim_sensitive_budget = collections.deque()
        self.last_ransom_alert = 0

    # ------------------------------------------------------------------ plumbing
    def save_state(self):
        STATE_PATH.write_text(json.dumps(self.state))
        try:
            os.chmod(STATE_PATH, 0o600)
        except OSError:
            pass

    def emit(self, typ, data):
        self.queue.append({"ts": int(time.time()), "type": typ, "data": data})

    def headers(self):
        return {"X-Agent-Id": self.state["agent_id"], "X-Api-Key": self.state["api_key"]}

    def enroll(self):
        r = requests.post(f"{self.server}/api/agent/enroll", timeout=20, verify=self.verify, json={
            "enroll_token": self.cfg["enroll_token"], "hostname": socket.gethostname(),
            "os": f"{platform.system()} {platform.release()}", "ip": local_ip(),
            "user": current_user(), "agent_version": VERSION})
        r.raise_for_status()
        self.state.update(r.json())
        self.save_state()
        log.info("enrolled as %s", self.state["agent_id"])

    # ------------------------------------------------------------------ collectors
    def scan_processes(self):
        rules = self.rules
        blocked = {p.lower() for p in rules.get("blocked_processes", [])} | {p.lower() for p in self.state.get("blocked_extra", [])}
        allowed = {p.lower() for p in rules.get("allowed_processes", [])}
        for p in psutil.process_iter(["pid", "name", "exe", "cmdline", "username", "create_time"]):
            try:
                i = p.info
                name = (i["name"] or "").lower()
                if not name or name in PROTECTED or i["pid"] in (0, 4, os.getpid()):
                    continue
                key = (i["pid"], i["create_time"])
                is_new = key not in self.seen_proc
                self.seen_proc.add(key)
                exe = (i["exe"] or "").lower()
                reason = None
                if name in blocked:
                    reason = "application is blocked by policy"
                elif (is_new and not self.first_proc_scan and rules.get("block_user_writable_exec")
                      and IS_WIN and name not in allowed and any(w in exe for w in USER_WRITABLE)):
                    reason = "executable launched from user-writable location"
                if reason:
                    killed = self.kill(p)
                    self.emit("process_blocked", {"name": i["name"], "exe": i["exe"], "user": i["username"],
                                                  "reason": reason, "killed": killed})
                    continue
                if is_new and not self.first_proc_scan:
                    cl = " ".join(i["cmdline"] or [])
                    for rx, label in SUSPICIOUS:
                        if rx.search(cl):
                            self.emit("suspicious_command", {"name": i["name"], "pattern": label,
                                                             "user": i["username"], "cmdline": cl[:400]})
                            break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        self.first_proc_scan = False
        if len(self.seen_proc) > 50000:
            self.seen_proc = {(p.pid, p.create_time()) for p in psutil.process_iter()}

    def kill(self, p) -> bool:
        try:
            for c in p.children(recursive=True):
                try: c.kill()
                except Exception: pass
            p.kill()
            return True
        except Exception as e:
            log.warning("kill failed: %s", e)
            return False

    def scan_auth(self):
        if not IS_WIN:
            return
        window_ms = max(self.interval * 3, 45) * 1000
        for eid, typ in (("4625", "auth_failure"), ("4624", "auth_success")):
            q = f"*[System[(EventID={eid}) and TimeCreated[timediff(@SystemTime) <= {window_ms}]]]"
            try:
                rc, out = sh(["wevtutil", "qe", "Security", f"/q:{q}", "/f:xml", "/c:50", "/rd:true"], 20)
            except Exception:
                continue
            if rc != 0 or not out:
                continue
            ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
            try:
                root = ET.fromstring("<r>" + out + "</r>")
            except ET.ParseError:
                continue
            newest = self.last_auth[eid]
            for ev in root.findall("e:Event", ns):
                rid = int(ev.findtext("e:System/e:EventRecordID", "0", ns))
                if rid <= self.last_auth[eid]:
                    continue
                newest = max(newest, rid)
                d = {x.get("Name"): (x.text or "") for x in ev.findall("e:EventData/e:Data", ns)}
                user = d.get("TargetUserName", "")
                if typ == "auth_success" and (user.endswith("$") or user in ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE")
                                             or user.upper().startswith(("DWM-", "UMFD-"))):
                    continue
                self.emit(typ, {"user": user, "src": d.get("IpAddress", ""), "logon_type": d.get("LogonType", ""),
                                "workstation": d.get("WorkstationName", "")})
            self.last_auth[eid] = newest

    def scan_usb(self):
        cur = set()
        for part in psutil.disk_partitions(all=False):
            if "removable" in part.opts.lower() or (IS_WIN and "cdrom" not in part.opts.lower() and part.fstype and
                                                    self._win_drive_type(part.mountpoint) == 2):
                cur.add(part.device)
        if self.removables is not None:
            for dev in cur - self.removables:
                self.emit("usb_connected", {"device": dev})
            for dev in self.removables - cur:
                self.emit("usb_removed", {"device": dev})
        self.removables = cur

    @staticmethod
    def _win_drive_type(mount):
        try:
            return ctypes.windll.kernel32.GetDriveTypeW(mount)
        except Exception:
            return 0

    def scan_ports(self):
        cur = set()
        try:
            for c in psutil.net_connections(kind="inet"):
                if c.status == psutil.CONN_LISTEN and c.laddr:
                    name = ""
                    try: name = psutil.Process(c.pid).name() if c.pid else ""
                    except Exception: pass
                    cur.add((c.laddr.port, name))
        except (psutil.AccessDenied, OSError):
            return
        if self.ports is not None:
            for port, name in cur - self.ports:
                self.emit("listening_port_new", {"port": port, "process": name})
        self.ports = cur

    def read_software(self) -> dict:
        out = {}
        if IS_WIN:
            import winreg
            roots = [(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
                     (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")]
            for hive, path in roots:
                try:
                    k = winreg.OpenKey(hive, path)
                except OSError:
                    continue
                for n in range(winreg.QueryInfoKey(k)[0]):
                    try:
                        sk = winreg.OpenKey(k, winreg.EnumKey(k, n))
                        name = winreg.QueryValueEx(sk, "DisplayName")[0]
                        try: ver = winreg.QueryValueEx(sk, "DisplayVersion")[0]
                        except OSError: ver = ""
                        try: pub = winreg.QueryValueEx(sk, "Publisher")[0]
                        except OSError: pub = ""
                        out[name] = {"version": ver, "publisher": pub}
                    except OSError:
                        continue
        else:
            rc, txt = sh("dpkg-query -W -f='${Package} ${Version}\\n' 2>/dev/null || rpm -qa --qf '%{NAME} %{VERSION}\\n' 2>/dev/null")
            for line in txt.splitlines():
                parts = line.split(" ", 1)
                out[parts[0]] = {"version": parts[1] if len(parts) > 1 else "", "publisher": ""}
        return out

    def scan_software(self):
        if time.time() - self.last_software_scan < 600:
            return
        self.last_software_scan = time.time()
        cur = self.read_software()
        if self.software is not None:
            for name in set(cur) - set(self.software):
                self.emit("software_installed", {"name": name, **cur[name]})
            for name in set(self.software) - set(cur):
                self.emit("software_removed", {"name": name})
        self.software = cur

    # ---- file integrity / ransomware heuristic
    def start_fim(self):
        try:
            from watchdog.observers import Observer
            from watchdog.events import FileSystemEventHandler
        except ImportError:
            log.warning("watchdog not installed - file monitoring disabled")
            return
        paths = self.cfg.get("watch_paths") or ([r"C:\Users"] if IS_WIN else ["/home"])
        sensitive = [s.lower() for s in self.cfg.get("sensitive_paths", [])]
        agent = self

        class H(FileSystemEventHandler):
            def on_any_event(self, ev):
                if ev.is_directory:
                    return
                p = (getattr(ev, "dest_path", "") or ev.src_path)
                pl = p.lower()
                if "\\appdata\\" in pl or "/.cache/" in pl or pl.endswith((".tmp", ".log", ".crdownload")):
                    return
                ext_hit = os.path.splitext(pl)[1] in RANSOM_EXT
                with agent.fim_lock:
                    agent.fim_events.append((time.time(), p, ext_hit))
                if sensitive and any(pl.startswith(s) for s in sensitive):
                    now = time.time()
                    while agent.fim_sensitive_budget and now - agent.fim_sensitive_budget[0] > 60:
                        agent.fim_sensitive_budget.popleft()
                    if len(agent.fim_sensitive_budget) < 30:
                        agent.fim_sensitive_budget.append(now)
                        agent.emit("fim_change", {"action": ev.event_type, "path": p})

        obs = Observer()
        for path in paths:
            if os.path.isdir(path):
                try:
                    obs.schedule(H(), path, recursive=True)
                except Exception as e:
                    log.warning("cannot watch %s: %s", path, e)
        obs.daemon = True
        obs.start()

    def check_ransomware(self):
        window = int(self.cfg.get("ransom_window", 10))
        threshold = int(self.cfg.get("ransom_threshold", 150))
        now = time.time()
        with self.fim_lock:
            while self.fim_events and now - self.fim_events[0][0] > window:
                self.fim_events.popleft()
            count = len(self.fim_events)
            ext_hits = sum(1 for e in self.fim_events if e[2])
        if (count >= threshold or ext_hits >= 10) and now - self.last_ransom_alert > 300:
            self.last_ransom_alert = now
            self.emit("ransomware_suspected", {"count": count, "ext_hits": ext_hits, "window": window})

    # ------------------------------------------------------------------ policy
    def apply_policy(self):
        usb = self.rules.get("usb", "allow")
        if usb == self.applied_usb or not IS_WIN:
            self.applied_usb = usb
            return
        try:
            self.set_usb(usb)
            self.applied_usb = usb
            log.info("usb policy applied: %s", usb)
        except Exception as e:
            log.error("usb policy failed: %s", e)

    @staticmethod
    def set_usb(mode):
        import winreg
        k = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\USBSTOR", 0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(k, "Start", 0, winreg.REG_DWORD, 4 if mode == "block" else 3)
        k2 = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies", 0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(k2, "WriteProtect", 0, winreg.REG_DWORD, 1 if mode == "readonly" else 0)

    # ------------------------------------------------------------------ commands
    def verify_cmd(self, c) -> bool:
        msg = f"{c['id']}|{c['cmd']}|{c['args']}|{c['issued']}".encode()
        good = hmac.new(self.state["sign_key"].encode(), msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(good, c.get("sig", "")):
            return False
        if abs(time.time() - c["issued"]) > 86400 * 2:
            return False
        done = self.state.setdefault("done_cmds", [])
        return c["id"] not in done

    def execute(self, c):
        args = json.loads(c["args"] or "{}")
        cmd = c["cmd"]
        try:
            ok, out = getattr(self, "cmd_" + cmd)(args)
        except Exception as e:
            ok, out = False, f"exception: {e}"
        done = self.state.setdefault("done_cmds", [])
        done.append(c["id"]); del done[:-200]
        self.save_state()
        try:
            requests.post(f"{self.server}/api/agent/result", headers=self.headers(), timeout=20, verify=self.verify,
                          json={"command_id": c["id"], "ok": ok, "output": out})
        except requests.RequestException:
            log.warning("could not report result for %s", c["id"])

    def cmd_lock(self, a):
        if IS_WIN:
            # LockWorkStation only works in the interactive session; tsdiscon is the fallback for SYSTEM.
            rc, out = sh("tsdiscon console") if not ctypes.windll.user32.LockWorkStation() else (0, "locked")
            return rc == 0, out or "locked"
        rc, out = sh("loginctl lock-sessions")
        return rc == 0, out or "locked"

    def _server_ip(self):
        return socket.gethostbyname(urlparse(self.server).hostname)

    def cmd_isolate(self, a):
        ip, port = self._server_ip(), urlparse(self.server).port or 443
        if IS_WIN:
            sh('netsh advfirewall firewall delete rule name="ZENT-ISOLATE-OUT"')
            sh('netsh advfirewall firewall delete rule name="ZENT-ISOLATE-IN"')
            sh(f'netsh advfirewall firewall add rule name="ZENT-ISOLATE-OUT" dir=out action=allow remoteip={ip} protocol=TCP remoteport={port}')
            sh(f'netsh advfirewall firewall add rule name="ZENT-ISOLATE-IN" dir=in action=allow remoteip={ip}')
            rc, out = sh("netsh advfirewall set allprofiles state on firewallpolicy blockinbound,blockoutbound")
        else:
            sh("iptables -N ZENT-ISOLATE 2>/dev/null; iptables -F ZENT-ISOLATE")
            sh(f"iptables -A ZENT-ISOLATE -d {ip} -p tcp --dport {port} -j ACCEPT")
            sh(f"iptables -A ZENT-ISOLATE -s {ip} -j ACCEPT")
            sh("iptables -A ZENT-ISOLATE -o lo -j ACCEPT; iptables -A ZENT-ISOLATE -j DROP")
            rc, out = sh("iptables -C OUTPUT -j ZENT-ISOLATE 2>/dev/null || iptables -I OUTPUT 1 -j ZENT-ISOLATE")
        self.state["isolated"] = True; self.save_state()
        return rc == 0, out or f"isolated; only {ip}:{port} reachable"

    def cmd_unisolate(self, a):
        if IS_WIN:
            sh('netsh advfirewall firewall delete rule name="ZENT-ISOLATE-OUT"')
            sh('netsh advfirewall firewall delete rule name="ZENT-ISOLATE-IN"')
            rc, out = sh("netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound")
        else:
            sh("iptables -D OUTPUT -j ZENT-ISOLATE 2>/dev/null; iptables -F ZENT-ISOLATE; iptables -X ZENT-ISOLATE")
            rc, out = 0, ""
        self.state["isolated"] = False; self.save_state()
        return rc == 0, out or "network access restored"

    def cmd_disable_usb(self, a):
        if not IS_WIN: return False, "windows only"
        self.set_usb("block"); self.applied_usb = "block"; return True, "USB storage disabled"

    def cmd_enable_usb(self, a):
        if not IS_WIN: return False, "windows only"
        self.set_usb("allow"); self.applied_usb = "allow"; return True, "USB storage enabled"

    def cmd_scan(self, a):
        if IS_WIN:
            exe = next((str(p) for p in Path(r"C:\ProgramData\Microsoft\Windows Defender\Platform").glob("*/MpCmdRun.exe")),
                       r"C:\Program Files\Windows Defender\MpCmdRun.exe")
            rc, out = sh([exe, "-Scan", "-ScanType", "1"], 1800)
        else:
            rc, out = sh("clamscan -r --infected /home 2>&1 | tail -20", 1800)
        return rc == 0, out[-1500:]

    def cmd_kill_process(self, a):
        n = 0
        for p in psutil.process_iter(["pid", "name"]):
            if (a.get("pid") and p.info["pid"] == int(a["pid"])) or \
               (a.get("name") and (p.info["name"] or "").lower() == a["name"].lower()):
                if (p.info["name"] or "").lower() in PROTECTED:
                    continue
                n += self.kill(p)
        return n > 0, f"killed {n} process(es)"

    def cmd_block_app(self, a):
        name = (a.get("name") or "").lower().strip()
        if not name: return False, "name required"
        lst = self.state.setdefault("blocked_extra", [])
        if name not in lst: lst.append(name)
        self.save_state(); return True, f"{name} blocked"

    def cmd_unblock_app(self, a):
        name = (a.get("name") or "").lower().strip()
        lst = self.state.setdefault("blocked_extra", [])
        if name in lst: lst.remove(name)
        self.save_state(); return True, f"{name} unblocked"

    def cmd_disable_user(self, a):
        u = a.get("user", "")
        if not re.fullmatch(r"[\w.\- ]{1,64}", u): return False, "invalid user"
        rc, out = sh(["net", "user", u, "/active:no"]) if IS_WIN else sh(["usermod", "-L", u])
        return rc == 0, out

    def cmd_enable_user(self, a):
        u = a.get("user", "")
        if not re.fullmatch(r"[\w.\- ]{1,64}", u): return False, "invalid user"
        rc, out = sh(["net", "user", u, "/active:yes"]) if IS_WIN else sh(["usermod", "-U", u])
        return rc == 0, out

    def cmd_restore_policy(self, a):
        self.applied_usb = None; self.apply_policy(); return True, "policy re-applied"

    def cmd_collect_inventory(self, a):
        self.last_inventory = 0; return True, "inventory queued"

    # ------------------------------------------------------------------ main loop
    def inventory(self):
        sw = self.software if self.software is not None else self.read_software()
        return {"cpu_count": psutil.cpu_count(), "memory_gb": round(psutil.virtual_memory().total / 2**30, 1),
                "boot_time": int(psutil.boot_time()), "software": [{"name": k, **v} for k, v in sorted(sw.items())][:1500],
                "listening": sorted([{"port": p, "process": n} for p, n in (self.ports or [])], key=lambda x: x["port"])[:200],
                "isolated": bool(self.state.get("isolated"))}

    def tick(self):
        for fn in (self.scan_processes, self.scan_auth, self.scan_usb, self.scan_ports, self.scan_software, self.check_ransomware):
            try: fn()
            except Exception as e: log.exception("collector %s failed: %s", fn.__name__, e)
        body = {"hostname": socket.gethostname(), "os": f"{platform.system()} {platform.release()}",
                "ip": local_ip(), "user": current_user(), "agent_version": VERSION, "agent_hash": own_hash()}
        if time.time() - self.last_inventory > 3600:
            body["inventory"] = self.inventory()
        batch = []
        while self.queue and len(batch) < 500:
            batch.append(self.queue.popleft())
        body["events"] = batch
        try:
            r = requests.post(f"{self.server}/api/agent/checkin", headers=self.headers(), json=body,
                              timeout=20, verify=self.verify)
            if r.status_code == 401:
                log.error("credentials rejected - re-enrolling")
                self.state.pop("agent_id", None); self.enroll(); return
            r.raise_for_status()
        except requests.RequestException as e:
            log.warning("checkin failed (%s) - %d events buffered", e, len(batch))
            self.queue.extendleft(reversed(batch))
            return
        if "inventory" in body:
            self.last_inventory = time.time()
        data = r.json()
        self.role, self.rules = data.get("role", ""), data.get("rules", {})
        self.apply_policy()
        for c in data.get("commands", []):
            if self.verify_cmd(c):
                log.info("executing %s", c["cmd"])
                self.execute(c)
            else:
                log.warning("rejected command %s (bad signature/replay)", c.get("id"))
                self.emit("agent_tamper", {"detail": f"rejected unsigned/replayed command {c.get('id')}"})

    def run(self):
        log.info("agent %s starting", VERSION)
        while "agent_id" not in self.state:
            try: self.enroll()
            except Exception as e:
                log.warning("enroll failed: %s", e); time.sleep(15)
        self.start_fim()
        while True:
            t0 = time.time()
            try: self.tick()
            except Exception: log.exception("tick failed")
            time.sleep(max(1, self.interval - (time.time() - t0)))


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "version":
        print(VERSION); sys.exit()
    if not CONFIG_PATH.exists():
        print(f"missing config: {CONFIG_PATH}"); sys.exit(1)
    Agent().run()
