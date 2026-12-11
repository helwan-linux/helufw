"""
HelUfw core: validation, rule building, output parsers, security audit and the
privileged helper protocol.  This module has NO Qt dependency so it can be
unit-tested anywhere.

Security model
--------------
* The GUI never builds shell strings.  It sends structured requests
  (JSON lines) to a small root helper that was started ONCE through pkexec.
* The helper re-validates every request and runs `ufw` with an argv list
  (no shell), so port/comment/IP fields can never inject commands.
"""
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
from collections import Counter

VERSION = "1.0.0"

ACTIONS = ("allow", "deny", "reject", "limit")
POLICIES = ("allow", "deny", "reject")
DIRECTIONS = ("incoming", "outgoing", "routed")
LOG_LEVELS = ("off", "low", "medium", "high", "full")


class ValidationError(ValueError):
    """Carries an i18n key (translated by the UI) plus a technical detail."""

    def __init__(self, key, detail=""):
        super().__init__(f"{key}: {detail}" if detail else key)
        self.key = key
        self.detail = detail


# --------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------
_SERVICE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,30}$")
_IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,14}$")
_APP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,63}$")


def validate_port(value, proto=""):
    """Return a normalised port expression ('' if empty) or raise."""
    value = (value or "").strip().replace(" ", "")
    if not value:
        return ""
    parts = value.split(",")
    if len(parts) > 15:
        raise ValidationError("err_port", value)
    for part in parts:
        if re.fullmatch(r"\d{1,5}", part):
            if not 1 <= int(part) <= 65535:
                raise ValidationError("err_port", part)
        elif re.fullmatch(r"\d{1,5}:\d{1,5}", part):
            a, b = (int(x) for x in part.split(":"))
            if not (1 <= a < b <= 65535):
                raise ValidationError("err_port", part)
        elif _SERVICE_RE.match(part):
            pass  # service name such as "ssh" (resolved by ufw)
        else:
            raise ValidationError("err_port", part)
    if ("," in value or ":" in value) and proto not in ("tcp", "udp"):
        raise ValidationError("err_port_needs_proto", value)
    return value


def validate_addr(value):
    value = (value or "").strip()
    if value.lower() in ("", "any", "anywhere"):
        return "any"
    try:
        ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise ValidationError("err_addr", value)
    return value


def validate_iface(value):
    value = (value or "").strip()
    if not value:
        return ""
    if not _IFACE_RE.match(value):
        raise ValidationError("err_iface", value)
    return value


def validate_comment(value):
    value = (value or "").strip()
    if len(value) > 100:
        raise ValidationError("err_comment_long")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValidationError("err_comment_chars")
    return value


def normalize_spec(spec):
    """Validate a rule spec dict and return a clean copy (or raise)."""
    action = (spec.get("action") or "").lower()
    if action not in ACTIONS:
        raise ValidationError("err_action", action)
    direction = (spec.get("direction") or "").lower()
    if direction not in ("", "in", "out"):
        raise ValidationError("err_direction", direction)
    proto = (spec.get("proto") or "").lower()
    if proto not in ("", "tcp", "udp", "ah", "esp", "gre", "ipv6", "igmp"):
        raise ValidationError("err_proto", proto)
    log = spec.get("log") or ""
    if log not in ("", "log", "log-all"):
        raise ValidationError("err_action", log)

    out = {
        "action": action,
        "direction": direction,
        "iface": validate_iface(spec.get("iface")),
        "proto": proto,
        "src": validate_addr(spec.get("src")),
        "sport": validate_port(spec.get("sport"), proto),
        "dst": validate_addr(spec.get("dst")),
        "dport": validate_port(spec.get("dport"), proto),
        "app": (spec.get("app") or "").strip(),
        "comment": validate_comment(spec.get("comment")),
        "log": log,
        "insert": None,
    }
    if out["app"]:
        if not _APP_RE.match(out["app"]):
            raise ValidationError("err_app", out["app"])
        if out["dport"] or out["proto"]:
            raise ValidationError("err_app_conflict")
    if out["proto"] in ("ah", "esp", "gre", "ipv6", "igmp") and (out["sport"] or out["dport"]):
        raise ValidationError("err_port_needs_proto", out["proto"])

    ins = spec.get("insert")
    if ins not in (None, "", 0):
        try:
            ins = int(ins)
        except (TypeError, ValueError):
            raise ValidationError("err_insert", str(ins))
        if ins < 1 or ins > 9999:
            raise ValidationError("err_insert", str(ins))
        out["insert"] = ins

    meaningful = (out["dport"] or out["sport"] or out["app"] or out["iface"]
                  or out["src"] != "any" or out["dst"] != "any")
    if not meaningful:
        raise ValidationError("err_empty_rule")
    return out


def build_rule_argv(spec):
    """Turn a (validated) spec into ufw arguments (without the 'ufw' word)."""
    s = normalize_spec(spec)
    argv = []
    if s["insert"]:
        argv += ["insert", str(s["insert"])]
    argv.append(s["action"])
    if s["direction"]:
        argv.append(s["direction"])
    if s["iface"]:
        argv += ["on", s["iface"]]
    if s["log"]:
        argv.append(s["log"])
    if s["proto"]:
        argv += ["proto", s["proto"]]
    argv += ["from", s["src"]]
    if s["sport"]:
        argv += ["port", s["sport"]]
    argv += ["to", s["dst"]]
    if s["app"]:
        argv += ["app", s["app"]]
    elif s["dport"]:
        argv += ["port", s["dport"]]
    if s["comment"]:
        argv += ["comment", s["comment"]]
    return argv


def spec_to_text(spec):
    """Human readable command preview (for dialogs / export)."""
    return "ufw " + " ".join(shlex.quote(a) for a in build_rule_argv(spec))


# --------------------------------------------------------------------------
# Parsing ufw rule text (used for import / restore)
# --------------------------------------------------------------------------
def parse_rule_tokens(tokens):
    """Parse tokens that follow the word 'ufw' into a spec dict.

    Supports the extended syntax and the simple `allow 22/tcp` form that
    `ufw show added` emits.  Raises ValidationError on anything unexpected.
    """
    t = list(tokens)
    spec = {"direction": "", "iface": "", "proto": "", "src": "any", "sport": "",
            "dst": "any", "dport": "", "app": "", "comment": "", "log": "", "insert": None}
    i = 0
    if i < len(t) and t[i] == "insert":
        spec["insert"] = t[i + 1] if i + 1 < len(t) else None
        i += 2
    if i >= len(t) or t[i].lower() not in ACTIONS:
        raise ValidationError("err_action", t[i] if i < len(t) else "")
    spec["action"] = t[i].lower()
    i += 1
    if i < len(t) and t[i] in ("in", "out"):
        spec["direction"] = t[i]
        i += 1
    if i + 1 < len(t) and t[i] == "on":
        spec["iface"] = t[i + 1]
        i += 2
    if i < len(t) and t[i] in ("log", "log-all"):
        spec["log"] = t[i]
        i += 1

    def need(idx):
        if idx >= len(t):
            raise ValidationError("err_import_line", " ".join(t))
        return t[idx]

    side = None
    simple_seen = False
    while i < len(t):
        w = t[i]
        if w == "proto":
            spec["proto"] = need(i + 1).lower(); i += 2
        elif w == "from":
            spec["src"] = need(i + 1); side = "src"; i += 2
        elif w == "to":
            spec["dst"] = need(i + 1); side = "dst"; i += 2
        elif w == "port":
            val = need(i + 1)
            spec["sport" if side == "src" else "dport"] = val
            i += 2
        elif w == "app":
            spec["app"] = need(i + 1); i += 2
        elif w == "comment":
            spec["comment"] = " ".join(t[i + 1:]); i = len(t)
        elif not simple_seen and side is None and not spec["dport"]:
            # simple form: "22/tcp", "80", "OpenSSH"
            m = re.fullmatch(r"([\w:,.-]+)(?:/(tcp|udp))?", w)
            if m and re.search(r"\d", m.group(1)) or (m and _SERVICE_RE.match(m.group(1))):
                spec["dport"] = m.group(1)
                if m.group(2):
                    spec["proto"] = m.group(2)
            else:
                spec["app"] = w
            simple_seen = True
            i += 1
        else:
            raise ValidationError("err_import_line", " ".join(t))
    return normalize_spec(spec)


def parse_import_line(line):
    """Return ('rule', spec) | ('default', policy, direction) |
    ('logging', level) | None (comment/blank). Raises ValidationError."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    try:
        tokens = shlex.split(line)
    except ValueError:
        raise ValidationError("err_import_line", line)
    if tokens and tokens[0] == "ufw":
        tokens = tokens[1:]
    if not tokens:
        return None
    if tokens[0] == "default" and len(tokens) == 3:
        if tokens[1] in POLICIES and tokens[2] in DIRECTIONS:
            return ("default", tokens[1], tokens[2])
        raise ValidationError("err_import_line", line)
    if tokens[0] == "logging" and len(tokens) == 2:
        if tokens[1] in LOG_LEVELS:
            return ("logging", tokens[1])
        raise ValidationError("err_import_line", line)
    return ("rule", parse_rule_tokens(tokens))


# --------------------------------------------------------------------------
# Output parsers
# --------------------------------------------------------------------------
def parse_verbose(text):
    info = {"active": False, "logging": "off", "defaults": {}, "raw": text or ""}
    for line in (text or "").splitlines():
        s = line.strip()
        if s.startswith("Status:"):
            info["active"] = "inactive" not in s.lower()
        elif s.startswith("Logging:"):
            m = re.search(r"Logging:\s*(\w+)(?:\s*\((\w+)\))?", s)
            if m:
                if m.group(1) == "off":
                    info["logging"] = "off"
                else:
                    info["logging"] = m.group(2) or "low"
        elif s.startswith("Default:"):
            for pol, d in re.findall(r"(\w+(?:\s\(\w+\))?)\s*\((incoming|outgoing|routed)\)", s):
                info["defaults"][d] = pol.split()[0].lower()
            for m in re.finditer(r"(allow|deny|reject|disabled)\s*\((incoming|outgoing|routed)\)", s):
                info["defaults"][m.group(2)] = m.group(1)
    return info


_RULE_LINE = re.compile(r"^\[\s*(\d+)\]\s+(.*)$")


def parse_numbered(text):
    """Parse `ufw status numbered` into a list of rule dicts."""
    rules = []
    for line in (text or "").splitlines():
        m = _RULE_LINE.match(line.strip())
        if not m:
            continue
        num = int(m.group(1))
        rest = m.group(2)
        comment = ""
        cm = re.search(r"\s#\s?(.*)$", rest)
        if cm:
            comment = cm.group(1).strip()
            rest = rest[:cm.start()]
        cols = re.split(r"\s{2,}", rest.strip())
        if len(cols) < 3:
            # e.g. "22/tcp ALLOW IN Anywhere" with single spaces - best effort
            mm = re.match(r"^(.*?)\s+((?:ALLOW|DENY|REJECT|LIMIT)(?:\s+(?:IN|OUT|FWD))?)\s+(.*)$", rest.strip())
            if not mm:
                continue
            cols = [mm.group(1), mm.group(2), mm.group(3)]
        to, action, frm = cols[0], cols[1], " ".join(cols[2:])
        parts = action.split()
        rules.append({
            "num": num, "to": to, "action": action.upper(),
            "verb": parts[0].upper(), "dir": parts[1].upper() if len(parts) > 1 else "IN",
            "from": frm, "comment": comment,
            "v6": "(v6)" in to or "(v6)" in frm,
        })
    return rules


def _strip_v6(s):
    return s.replace("(v6)", "").strip()


def rule_key(r):
    return (_strip_v6(r["to"]), r["action"], _strip_v6(r["from"]), r["comment"])


def twin_numbers(rules, num):
    """Rule numbers that are the IPv4/IPv6 twin of rule `num` (excluding it)."""
    base = next((r for r in rules if r["num"] == num), None)
    if not base:
        return []
    k = rule_key(base)
    return [r["num"] for r in rules if r["num"] != num and r["v6"] != base["v6"] and rule_key(r) == k]


def parse_show_added(text):
    return [ln.strip() for ln in (text or "").splitlines() if ln.strip().startswith("ufw ")]


def parse_ss(text):
    ports, seen = [], set()
    for line in (text or "").splitlines():
        cols = line.split(None, 6)
        if len(cols) < 6:
            continue
        netid, state, local = cols[0], cols[1], cols[4]
        if netid not in ("tcp", "udp"):
            continue
        if netid == "tcp" and state != "LISTEN":
            continue
        addr, _, port = local.rpartition(":")
        addr = addr.strip("[]").split("%")[0] or "*"
        if not port.isdigit():
            continue
        proc, pid = "", ""
        if len(cols) > 6:
            pm = re.search(r'\("([^"]+)",pid=(\d+)', cols[6])
            if pm:
                proc, pid = pm.group(1), pm.group(2)
        local_only = addr.startswith("127.") or addr == "::1"
        key = (netid, addr, int(port), proc)
        if key in seen:
            continue
        seen.add(key)
        ports.append({"proto": netid, "addr": addr, "port": int(port), "proc": proc,
                      "pid": pid, "exposed": not local_only})
    ports.sort(key=lambda p: (not p["exposed"], p["port"], p["proto"]))
    return ports


_KV = re.compile(r"(\w+)=(\S*)")


def parse_log_line(line):
    m = re.search(r"\[UFW (\w+)\]", line)
    if not m:
        return None
    kv = dict(_KV.findall(line))
    if re.match(r"^\d{4}-\d\d-\d\dT", line):
        when = line.split()[0].replace("T", " ")[:19]
    else:
        when = " ".join(line.split()[:3])
    return {
        "time": when, "action": m.group(1).upper(),
        "iface": kv.get("IN") or kv.get("OUT", ""),
        "src": kv.get("SRC", ""), "dst": kv.get("DST", ""),
        "proto": kv.get("PROTO", ""), "sport": kv.get("SPT", ""), "dport": kv.get("DPT", ""),
    }


def top_sources(entries, n=5):
    c = Counter(e["src"] for e in entries if e["action"] == "BLOCK" and e["src"])
    return c.most_common(n)


# --------------------------------------------------------------------------
# Port coverage + security audit
# --------------------------------------------------------------------------
_TO_PORT = re.compile(r"^(?P<ports>[\d:,]+)(?:/(?P<proto>tcp|udp))?$")


def _port_in(expr, port):
    for part in expr.split(","):
        if ":" in part:
            a, b = (int(x) for x in part.split(":"))
            if a <= port <= b:
                return True
        elif part.isdigit() and int(part) == port:
            return True
    return False


def port_verdict(rules, port, proto):
    """'allow' | 'deny' | 'limit' | '' - first matching incoming rule wins."""
    for r in rules:
        if r["v6"] or r["dir"] != "IN":
            continue
        to = _strip_v6(r["to"])
        m = _TO_PORT.match(to)
        if not m or not _port_in(m.group("ports"), port):
            continue
        if m.group("proto") and m.group("proto") != proto:
            continue
        if _strip_v6(r["from"]).lower() not in ("anywhere", "any"):
            continue
        return {"ALLOW": "allow", "DENY": "deny", "REJECT": "deny", "LIMIT": "limit"}.get(r["verb"], "")
    return ""


def security_audit(info, rules, ports):
    """Return (score 0-100, findings).  Finding: dict(level, key, args, fix)."""
    findings = []
    score = 100

    def add(level, key, fix=None, **args):
        nonlocal score
        findings.append({"level": level, "key": key, "args": args, "fix": fix})
        score -= {"bad": 30, "warn": 10, "ok": 0}[level]

    if info.get("active"):
        add("ok", "audit_enabled_ok")
    else:
        add("bad", "audit_enabled_bad", fix={"op": "set_enabled", "enabled": True})

    din = info.get("defaults", {}).get("incoming", "")
    if din in ("deny", "reject"):
        add("ok", "audit_default_ok")
    else:
        add("bad", "audit_default_bad", fix={"op": "default", "policy": "deny", "direction": "incoming"})

    if info.get("logging", "off") != "off":
        add("ok", "audit_logging_ok")
    else:
        add("warn", "audit_logging_bad", fix={"op": "logging", "level": "low"})

    ssh_plain = [r for r in rules if not r["v6"] and r["verb"] == "ALLOW" and r["dir"] == "IN"
                 and _TO_PORT.match(_strip_v6(r["to"])) and _port_in(_TO_PORT.match(_strip_v6(r["to"])).group("ports"), 22)
                 and _strip_v6(r["from"]).lower() == "anywhere"]
    if ssh_plain:
        add("warn", "audit_ssh_open",
            fix={"op": "rule_add", "spec": {"action": "limit", "proto": "tcp", "dport": "22",
                                            "comment": "SSH (rate limited)"}})

    wide = [r for r in rules if not r["v6"] and r["verb"] == "ALLOW" and r["dir"] == "IN"
            and _strip_v6(r["to"]).lower() == "anywhere" and _strip_v6(r["from"]).lower() == "anywhere"]
    if wide:
        add("bad", "audit_wide_open", count=len(wide))

    if info.get("active") and din == "allow":
        exposed = [p for p in ports if p["exposed"] and not port_verdict(rules, p["port"], p["proto"])]
        if exposed:
            add("warn", "audit_exposed", count=len(exposed))

    return max(0, min(100, score)), findings


# --------------------------------------------------------------------------
# Privileged service (runs as root inside the helper) + mock
# --------------------------------------------------------------------------
class UfwService:
    """Executes validated operations.  Subclasses supply the raw system calls."""

    def run_ufw(self, args):  # -> (rc, stdout, stderr)
        raise NotImplementedError

    def run_ss(self):
        raise NotImplementedError

    def read_logs(self, n):
        raise NotImplementedError

    # ---- dispatcher -------------------------------------------------------
    def handle(self, op, params):
        cmds = []

        def ufw(*args):
            cmds.append("ufw " + " ".join(shlex.quote(a) for a in args))
            return self.run_ufw(list(args))

        def result(rc, out, err, extra=None):
            ok = rc == 0
            d = {"ok": ok, "cmds": cmds, "data": extra if extra is not None else (out or "").strip()}
            if not ok:
                d["error"] = (err or out or f"exit code {rc}").strip()
            return d

        try:
            if op == "ping":
                return {"ok": True, "cmds": [], "data": {"version": VERSION, "uid": os.geteuid()}}
            if op == "snapshot":
                rc1, verbose, e1 = ufw("status", "verbose")
                if rc1 != 0:
                    return result(rc1, verbose, e1)
                _, numbered, _ = ufw("status", "numbered")
                _, added, _ = ufw("show", "added")
                return {"ok": True, "cmds": cmds,
                        "data": {"verbose": verbose, "numbered": numbered, "added": added}}
            if op == "set_enabled":
                return result(*ufw("--force", "enable" if params.get("enabled") else "disable"))
            if op == "default":
                pol, d = params.get("policy"), params.get("direction")
                if pol not in POLICIES or d not in DIRECTIONS:
                    raise ValidationError("err_action")
                return result(*ufw("default", pol, d))
            if op == "logging":
                lvl = params.get("level")
                if lvl not in LOG_LEVELS:
                    raise ValidationError("err_action")
                return result(*ufw("logging", lvl))
            if op == "rule_add":
                return result(*ufw(*build_rule_argv(params.get("spec") or {})))
            if op == "rule_delete":
                nums = sorted({int(n) for n in params.get("numbers", [])}, reverse=True)
                if not nums or len(nums) > 500:
                    raise ValidationError("err_action")
                last = (0, "", "")
                for n in nums:
                    last = ufw("--force", "delete", str(n))
                    if last[0] != 0:
                        break
                return result(*last)
            if op == "reset":
                return result(*ufw("--force", "reset"))
            if op == "apps":
                rc, out, err = ufw("app", "list")
                apps = [ln.strip() for ln in out.splitlines()[1:] if ln.strip()] if rc == 0 else []
                return result(rc, out, err, extra=apps)
            if op == "ports":
                cmds.append("ss -H -tulnp")
                rc, out, err = self.run_ss()
                return result(rc, out, err, extra=out)
            if op == "logs":
                n = max(50, min(int(params.get("n", 300)), 3000))
                cmds.append(f"tail -n {n} ufw.log")
                rc, out, err = self.read_logs(n)
                return result(rc, out, err, extra=out)
            if op == "import":
                done, failed = 0, []
                for item in params.get("items", [])[:1000]:
                    kind = item.get("kind")
                    if kind == "rule":
                        r = ufw(*build_rule_argv(item["spec"]))
                    elif kind == "default":
                        if item["policy"] not in POLICIES or item["direction"] not in DIRECTIONS:
                            continue
                        r = ufw("default", item["policy"], item["direction"])
                    elif kind == "logging":
                        if item["level"] not in LOG_LEVELS:
                            continue
                        r = ufw("logging", item["level"])
                    else:
                        continue
                    if r[0] == 0:
                        done += 1
                    else:
                        failed.append((r[2] or r[1]).strip())
                return {"ok": True, "cmds": cmds, "data": {"done": done, "failed": failed}}
            return {"ok": False, "error": f"unknown operation: {op}", "cmds": cmds}
        except ValidationError as e:
            return {"ok": False, "error": str(e), "key": e.key, "cmds": cmds}
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "timeout", "cmds": cmds}
        except Exception as e:  # never kill the helper loop
            return {"ok": False, "error": f"{type(e).__name__}: {e}", "cmds": cmds}


class RealUfw(UfwService):
    def __init__(self):
        self.ufw = shutil.which("ufw") or "/usr/sbin/ufw"
        self.env = dict(os.environ, LC_ALL="C", LANG="C")

    def _run(self, argv, timeout=30):
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=self.env)
        return p.returncode, p.stdout, p.stderr

    def run_ufw(self, args):
        if not os.path.exists(self.ufw):
            return 127, "", "ufw is not installed"
        return self._run([self.ufw] + args)

    def run_ss(self):
        ss = shutil.which("ss")
        if not ss:
            return 127, "", "ss (iproute2) is not installed"
        return self._run([ss, "-H", "-tulnp"])

    def read_logs(self, n):
        for path in ("/var/log/ufw.log", "/var/log/kern.log", "/var/log/messages"):
            if os.path.exists(path):
                rc, out, err = self._run(["tail", "-n", str(n * 6), path])
                lines = [ln for ln in out.splitlines() if "[UFW " in ln][-n:]
                if lines:
                    return 0, "\n".join(lines), ""
        jc = shutil.which("journalctl")
        if jc:
            rc, out, err = self._run([jc, "-k", "--no-pager", "-o", "short-iso", "-g", r"\[UFW ", "-n", str(n)])
            if rc == 0:
                return 0, out, ""
        return 0, "", ""


class MockUfw(UfwService):
    """In-memory fake ufw used for --demo and for tests."""

    def __init__(self):
        self.active = True
        self.logging = "low"
        self.defaults = {"incoming": "deny", "outgoing": "allow", "routed": "disabled"}
        self.rules = []  # each: dict(argv-spec text pieces)
        for to, verb, frm, c in [
            ("22/tcp", "ALLOW", "Anywhere", "SSH"), ("80/tcp", "ALLOW", "Anywhere", "Web"),
            ("443/tcp", "ALLOW", "Anywhere", "HTTPS"), ("3306/tcp", "DENY", "Anywhere", "MySQL private"),
            ("5432/tcp", "ALLOW", "192.168.1.0/24", "Postgres LAN")]:
            self.rules.append({"to": to, "verb": verb, "dir": "IN", "from": frm, "comment": c})
        self.log_lines = []
        now = time.time()
        for i, (src, port, act) in enumerate([
                ("185.220.101.4", 22, "BLOCK"), ("45.155.205.9", 3389, "BLOCK"), ("185.220.101.4", 22, "BLOCK"),
                ("103.77.192.8", 23, "BLOCK"), ("192.168.1.20", 445, "BLOCK"), ("185.220.101.4", 2222, "BLOCK"),
                ("91.240.118.3", 8080, "BLOCK"), ("45.155.205.9", 3389, "BLOCK")]):
            ts = time.strftime("%b %d %H:%M:%S", time.localtime(now - i * 47))
            self.log_lines.append(
                f"{ts} demo kernel: [1234.5] [UFW {act}] IN=eth0 OUT= MAC=aa SRC={src} DST=192.168.1.10 "
                f"LEN=60 PROTO=TCP SPT=4444 DPT={port} WINDOW=1024")

    def _fmt_rules(self):
        lines = []
        n = 0
        for r in self.rules:
            for v6 in ((False, True) if r.get("v6", True) else (False,)):
                n += 1
                to = r["to"] + (" (v6)" if v6 else "")
                frm = r["from"] + (" (v6)" if v6 and r["from"] == "Anywhere" else "")
                if v6 and r["from"] != "Anywhere":
                    n -= 1
                    continue
                act = f"{r['verb']} {r['dir']}"
                c = f"   # {r['comment']}" if r["comment"] else ""
                lines.append(f"[{n:2d}] {to:<26}{act:<12}{frm:<26}{c}")
        return lines

    def run_ufw(self, a):
        a = [x for x in a if x != "--force"]
        if a[:2] == ["status", "verbose"] or a[:2] == ["status", "numbered"]:
            if not self.active:
                return 0, "Status: inactive\n", ""
            head = "Status: active\n"
            if a[1] == "verbose":
                head += (f"Logging: {'off' if self.logging == 'off' else 'on (' + self.logging + ')'}\n"
                         f"Default: {self.defaults['incoming']} (incoming), {self.defaults['outgoing']} (outgoing), "
                         f"{self.defaults['routed']} (routed)\nNew profiles: skip\n")
            head += "\n     To                         Action      From\n     --                         ------      ----\n"
            return 0, head + "\n".join(self._fmt_rules()) + "\n", ""
        if a[:2] == ["show", "added"]:
            out = "Added user rules (see 'ufw status' for running firewall):\n"
            for r in self.rules:
                tail = f" comment '{r['comment']}'" if r["comment"] else ""
                out += f"ufw {r['verb'].lower()} {r['to']}{tail}\n"
            return 0, out, ""
        if a == ["enable"]:
            self.active = True
            return 0, "Firewall is active and enabled on system startup\n", ""
        if a == ["disable"]:
            self.active = False
            return 0, "Firewall stopped and disabled on system startup\n", ""
        if a[0] == "default":
            self.defaults[a[2]] = a[1]
            return 0, f"Default {a[2]} policy changed to '{a[1]}'\n", ""
        if a[0] == "logging":
            self.logging = a[1]
            return 0, f"Logging {'enabled' if a[1] != 'off' else 'disabled'}\n", ""
        if a[0] == "delete":
            idx = int(a[1])
            flat = []
            for ri, r in enumerate(self.rules):
                flat.append(ri)
                if r.get("v6", True) and r["from"] == "Anywhere":
                    flat.append(ri)
            if not 1 <= idx <= len(flat):
                return 1, "", "ERROR: Could not delete non-existent rule\n"
            ri = flat[idx - 1]
            if flat.count(ri) == 2 and idx - 1 == flat.index(ri) + 1:
                self.rules[ri]["v6"] = False  # delete only the v6 half
            elif flat.count(ri) == 2:
                self.rules[ri]["v6"] = False
                self.rules[ri]["_v4gone"] = True
                self.rules.pop(ri)
            else:
                self.rules.pop(ri)
            return 0, "Rule deleted\n", ""
        if a[0] == "reset":
            self.rules.clear()
            self.active = False
            return 0, "Resetting all rules to installed defaults.\n", ""
        if a[:2] == ["app", "list"]:
            return 0, "Available applications:\n  Nginx Full\n  OpenSSH\n  CUPS\n", ""
        try:
            spec = parse_rule_tokens(a)
        except ValidationError as e:
            return 1, "", f"ERROR: Bad rule ({e})\n"
        to = spec["dport"] + (f"/{spec['proto']}" if spec["proto"] and spec["dport"] else "") or spec["app"] or "Anywhere"
        rule = {"to": to, "verb": spec["action"].upper(), "dir": (spec["direction"] or "in").upper(),
                "from": spec["src"] if spec["src"] != "any" else "Anywhere", "comment": spec["comment"]}
        if spec["insert"] and spec["insert"] <= len(self.rules):
            self.rules.insert(spec["insert"] - 1, rule)
        else:
            self.rules.append(rule)
        return 0, "Rule added\n", ""

    def run_ss(self):
        return 0, (
            'tcp   LISTEN 0 128 0.0.0.0:22     0.0.0.0:*  users:(("sshd",pid=801,fd=3))\n'
            'tcp   LISTEN 0 511 0.0.0.0:80     0.0.0.0:*  users:(("nginx",pid=912,fd=6))\n'
            'tcp   LISTEN 0 511 0.0.0.0:8080   0.0.0.0:*  users:(("python3",pid=2210,fd=4))\n'
            'tcp   LISTEN 0 244 127.0.0.1:5432 0.0.0.0:*  users:(("postgres",pid=640,fd=5))\n'
            'tcp   LISTEN 0 128 [::]:22        [::]:*     users:(("sshd",pid=801,fd=4))\n'
            'udp   UNCONN 0 0   0.0.0.0:68     0.0.0.0:*  users:(("dhcpcd",pid=410,fd=7))\n'
            'udp   UNCONN 0 0   127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=500,fd=13))\n'), ""

    def read_logs(self, n):
        return 0, "\n".join(self.log_lines[-n:]), ""


# --------------------------------------------------------------------------
# Clients (used by the GUI)
# --------------------------------------------------------------------------
class LocalClient:
    """Direct, in-process access (already root, or demo mode)."""

    def __init__(self, service):
        self.service = service
        self.lock = threading.Lock()
        self.started = False

    def start(self):
        self.started = True
        return {"ok": True}

    def call(self, op, **params):
        with self.lock:
            return self.service.handle(op, params)

    def close(self):
        pass


class HelperClient:
    """Talks to the root helper (started once with pkexec -> one password prompt)."""

    def __init__(self):
        self.proc = None
        self.lock = threading.Lock()
        self.started = False

    def start(self):
        script = os.path.abspath(__file__).replace("helufw_core.py", "helufw.py")
        pk = shutil.which("pkexec")
        if not pk:
            return {"ok": False, "error": "pkexec_missing"}
        try:
            self.proc = subprocess.Popen(
                [pk, sys.executable, script, "--helper"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, bufsize=1)
            line = self.proc.stdout.readline()
            if not line:
                err = (self.proc.stderr.read() or "").strip()
                rc = self.proc.poll()
                return {"ok": False, "error": "cancelled" if rc in (126, 127) else (err or "helper_failed")}
            hello = json.loads(line)
            if not hello.get("ready"):
                return {"ok": False, "error": "helper_failed"}
            self.started = True
            return {"ok": True, "data": hello}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def call(self, op, **params):
        with self.lock:
            if not self.proc or self.proc.poll() is not None:
                self.started = False
                return {"ok": False, "error": "disconnected", "cmds": []}
            try:
                self.proc.stdin.write(json.dumps({"op": op, "params": params}) + "\n")
                self.proc.stdin.flush()
                line = self.proc.stdout.readline()
                if not line:
                    self.started = False
                    return {"ok": False, "error": "disconnected", "cmds": []}
                return json.loads(line)
            except Exception as e:
                return {"ok": False, "error": str(e), "cmds": []}

    def close(self):
        try:
            if self.proc:
                self.proc.stdin.close()
                self.proc.wait(timeout=2)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass


def helper_main():
    """Entry point of `helufw.py --helper` (runs as root via pkexec)."""
    if os.geteuid() != 0 and not os.environ.get("HELUFW_ALLOW_NONROOT"):
        sys.stderr.write("helper must run as root\n")
        sys.exit(2)
    service = MockUfw() if os.environ.get("HELUFW_MOCK") else RealUfw()
    out = sys.stdout
    out.write(json.dumps({"ready": True, "version": VERSION, "uid": os.geteuid()}) + "\n")
    out.flush()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            resp = service.handle(str(req.get("op", "")), req.get("params") or {})
        except Exception as e:
            resp = {"ok": False, "error": f"bad request: {e}", "cmds": []}
        out.write(json.dumps(resp) + "\n")
        out.flush()
