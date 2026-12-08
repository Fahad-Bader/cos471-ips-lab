#!/usr/bin/env python3
"""COS 471 - Central IPS.

Receives Snort alerts from the sensors (syslog over UDP), decides, and blocks
the attacker's IP on Core-SW by adding a 'deny' line to the ACL IPS-BLOCK.
Usage:
  python3 ips.py           run the IPS (normally started by systemd)
  python3 ips.py --list    show what is blocked on Core-SW
  python3 ips.py --reset   remove all blocks (after a demo)
"""
import configparser
import logging
import re
import socket
import subprocess
import sys
import time

# ---------------------------------------------------------------- settings
cfg = configparser.ConfigParser()
cfg.read("/etc/ips/ips.conf")
LISTEN_PORT = cfg.getint("ips", "listen_port", fallback=5140)
BLOCK_MAX_PRIORITY = cfg.getint("ips", "block_max_priority", fallback=2)
WHITELIST = set(cfg.get("ips", "whitelist", fallback="").split())
SWITCH_IP = cfg.get("switch", "ip", fallback="192.168.20.2")
SWITCH_USER = cfg.get("switch", "user", fallback="ips")
SWITCH_PASS = cfg.get("switch", "password", fallback="")
ACL = "IPS-BLOCK"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    handlers=[logging.FileHandler("/var/log/ips.log"), logging.StreamHandler()],
)
log = logging.getLogger("ips")

# One Snort alert, as rsyslog sends it, e.g.
# <169>Nov 29 00:50:00 sensor1 snort[1494]: [1:1000001:1] COS471 ICMP ping ...
#   [Priority: 3] {ICMP} 192.168.20.66 -> 192.168.20.10
ALERT_RE = re.compile(
    r"(?P<sensor>\S+) snort\[\d+\]:.*?\[1:(?P<sid>\d+):\d+\] (?P<msg>.*?)"
    r"(?: \[Classification: [^\]]*\])? \[Priority: (?P<prio>\d+)\] \{(?P<proto>\w+)\} "
    r"(?P<src>\d+\.\d+\.\d+\.\d+)(?::\d+)? -> (?P<dst>\d+\.\d+\.\d+\.\d+)"
)


# ---------------------------------------------------------- talk to switch
class SwitchSession:
    """Minimal Telnet client (Python 3.13 removed telnetlib)."""

    IAC, DO, DONT, WILL, WONT, SB, SE = 255, 253, 254, 251, 252, 250, 240

    def __init__(self, host):
        self.sock = socket.create_connection((host, 23), timeout=10)

    def _clean(self, data):
        """Remove Telnet option negotiation bytes and refuse every option."""
        out, i = bytearray(), 0
        while i < len(data):
            b = data[i]
            if b == self.IAC and i + 1 < len(data):
                cmd = data[i + 1]
                if cmd in (self.DO, self.DONT, self.WILL, self.WONT) and i + 2 < len(data):
                    opt = data[i + 2]
                    if cmd == self.DO:
                        self.sock.sendall(bytes([self.IAC, self.WONT, opt]))
                    elif cmd == self.WILL:
                        self.sock.sendall(bytes([self.IAC, self.DONT, opt]))
                    i += 3
                    continue
                if cmd == self.SB:  # skip sub-negotiation until IAC SE
                    end = data.find(bytes([self.IAC, self.SE]), i)
                    i = len(data) if end < 0 else end + 2
                    continue
                i += 2
                continue
            out.append(b)
            i += 1
        return out.decode(errors="ignore")

    def read_until(self, token, timeout=10):
        text, end = "", time.time() + timeout
        while token not in text and time.time() < end:
            try:
                data = self.sock.recv(4096)
            except socket.timeout:
                break
            if not data:
                break
            text += self._clean(data)
        return text

    def send(self, line):
        self.sock.sendall(line.encode() + b"\r\n")

    def login(self, user, password):
        self.read_until("Username:")
        self.send(user)
        self.read_until("Password:")
        self.send(password)
        out = self.read_until("#")
        if "#" not in out:
            raise RuntimeError("login to switch failed")
        self.send("terminal length 0")
        self.read_until("#")

    def run(self, command):
        self.send(command)
        return self.read_until("#")

    def close(self):
        self.send("exit")
        self.sock.close()


def switch_commands(commands):
    """Log in to Core-SW, run the commands, return all output."""
    s = SwitchSession(SWITCH_IP)
    try:
        s.login(SWITCH_USER, SWITCH_PASS)
        return "".join(s.run(c) for c in commands)
    finally:
        s.close()


def blocked_on_switch():
    """Read the ACL and return {ip: sequence_number} that are denied now."""
    out = switch_commands([f"show ip access-lists {ACL}"])
    return {ip: int(seq) for seq, ip in re.findall(r"(\d+) deny ip host (\S+) any", out)}


# ------------------------------------------------------------- the action
def block(ip, blocked):
    # IOS renumbers named ACLs (10, 20, ...) after a reload, so first move every
    # existing line to 1000+ and put the new deny line in the free space below it.
    seq = 10 + 10 * len(blocked)  # 10, 20, 30 ... always above the 'permit any' line
    out = switch_commands([
        "configure terminal",
        f"ip access-list resequence {ACL} 1000 10",
        f"ip access-list extended {ACL}",
        f"{seq} deny ip host {ip} any",
        "end",
    ])
    if "% " in out:                              # IOS errors look like "% Invalid input"
        log.error("switch refused block of %s: %s", ip, out)
        return
    blocked[ip] = seq
    log.warning("BLOCKED %s on Core-SW (ACL %s line %d)", ip, ACL, seq)


def handle(text, blocked):
    m = ALERT_RE.search(text)
    if not m:
        return
    a = m.groupdict()
    prio, src = int(a["prio"]), a["src"]
    log.info("ALERT from %s: %s | prio %d | %s %s -> %s",
             a["sensor"], a["msg"], prio, a["proto"], src, a["dst"])

    if prio > BLOCK_MAX_PRIORITY:
        return                                   # info only (e.g. ping)
    if src in WHITELIST:
        log.info("  %s is whitelisted, not blocking", src)
        return
    if src in blocked:
        return                                   # already blocked
    try:
        block(src, blocked)
    except Exception as e:                       # switch down, wrong password...
        log.error("could not block %s: %s", src, e)


def main():
    if "--list" in sys.argv:
        print(blocked_on_switch() or "nothing blocked")
        return
    if "--reset" in sys.argv:
        cmds = ["configure terminal", f"ip access-list extended {ACL}"]
        cmds += [f"no {seq}" for seq in blocked_on_switch().values()]
        switch_commands(cmds + ["end"])
        print("all blocks removed")
        # the running service keeps its own list in memory: restart it so it forgets old blocks
        subprocess.run(["systemctl", "restart", "ips"], check=False)
        print("ips service restarted")
        return

    try:
        blocked = blocked_on_switch()
    except Exception as e:
        log.error("cannot reach Core-SW at start: %s", e)
        blocked = {}
    log.info("IPS started, listening UDP %d, already blocked: %s",
             LISTEN_PORT, list(blocked) or "none")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", LISTEN_PORT))
    while True:
        data, _ = sock.recvfrom(4096)
        handle(data.decode(errors="ignore"), blocked)


if __name__ == "__main__":
    main()
