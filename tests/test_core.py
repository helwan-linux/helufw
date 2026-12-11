import os, sys, json, subprocess
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "HelUfw"))
import helufw_core as c

def raises(fn, key):
    try: fn()
    except c.ValidationError as e:
        assert e.key == key, (e.key, key); return
    raise AssertionError("no error for " + key)

# ---- validation / injection attempts
raises(lambda: c.validate_port("80; rm -rf /"), "err_port")
raises(lambda: c.validate_port("$(reboot)"), "err_port")
raises(lambda: c.validate_port("0"), "err_port")
raises(lambda: c.validate_port("70000"), "err_port")
raises(lambda: c.validate_port("1000:500", "tcp"), "err_port")
raises(lambda: c.validate_port("1000:2000", ""), "err_port_needs_proto")
raises(lambda: c.validate_port("80,443", ""), "err_port_needs_proto")
assert c.validate_port("80,443", "tcp") == "80,443"
assert c.validate_port(" 22 ") == "22" and c.validate_port("ssh") == "ssh"
raises(lambda: c.validate_addr("1.2.3.4; id"), "err_addr")
assert c.validate_addr("") == "any" and c.validate_addr("10.0.0.0/8") == "10.0.0.0/8"
assert c.validate_addr("2001:db8::/32") == "2001:db8::/32"
raises(lambda: c.validate_iface("eth0;ls"), "err_iface")
raises(lambda: c.validate_comment("a\nb"), "err_comment_chars")

# ---- rule building
a = c.build_rule_argv({"action":"allow","proto":"tcp","dport":"22","comment":"SSH 'x'; ls"})
assert a == ["allow","proto","tcp","from","any","to","any","port","22","comment","SSH 'x'; ls"], a
a = c.build_rule_argv({"action":"deny","src":"1.2.3.4"})
assert a == ["deny","from","1.2.3.4","to","any"], a
a = c.build_rule_argv({"action":"allow","direction":"in","iface":"eth0","proto":"udp","src":"10.0.0.0/8","dport":"1000:2000","insert":2})
assert a[:2]==["insert","2"] and "on" in a, a
raises(lambda: c.build_rule_argv({"action":"allow"}), "err_empty_rule")
raises(lambda: c.build_rule_argv({"action":"hack","dport":"1"}), "err_action")
raises(lambda: c.build_rule_argv({"action":"allow","app":"X","dport":"80"}), "err_app_conflict")
raises(lambda: c.build_rule_argv({"action":"allow","app":"X; id"}), "err_app")
assert c.build_rule_argv({"action":"allow","app":"Nginx Full"})[-2:] == ["app","Nginx Full"]

# ---- import parsing roundtrip
for line, kind in [("ufw allow 22/tcp","rule"),("ufw limit 22/tcp comment 'SSH x'","rule"),
    ("ufw allow from 192.168.1.0/24 to any port 5432 proto tcp","rule"),
    ("ufw allow in on eth0 to any port 80 proto tcp","rule"),("ufw allow OpenSSH","rule"),
    ("ufw default deny incoming","default"),("ufw logging low","logging"),("# hi",None),("",None)]:
    r = c.parse_import_line(line)
    assert (r[0] if r else None) == kind, (line, r)
    if r and r[0]=="rule": c.build_rule_argv(r[1])
for bad in ["ufw allow 22/tcp; reboot","ufw frobnicate","ufw allow 99999","ufw default foo bar","ufw logging crazy","rm -rf /"]:
    try: c.parse_import_line(bad)
    except c.ValidationError: pass
    else: raise AssertionError("accepted "+bad)
r = c.parse_import_line("ufw allow 22/tcp comment 'My SSH'")[1]
assert r["dport"]=="22" and r["proto"]=="tcp" and r["comment"]=="My SSH", r

# ---- parsers against real-format ufw output
REAL = """Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
[ 1] 22/tcp                     ALLOW IN    Anywhere                   # SSH main
[ 2] 80,443/tcp                 ALLOW IN    192.168.1.0/24
[ 3] 22/tcp (v6)                ALLOW IN    Anywhere (v6)              # SSH main
[ 4] Anywhere                   DENY IN     185.220.101.4
[10] 53                         LIMIT IN    Anywhere on eth0
[11] 8080                       ALLOW OUT   Anywhere (out)
"""
v = c.parse_verbose(REAL)
assert v["active"] and v["logging"]=="low" and v["defaults"]=={"incoming":"deny","outgoing":"allow","routed":"disabled"}, v
rules = c.parse_numbered(REAL)
assert [r["num"] for r in rules]==[1,2,3,4,10,11], rules
assert rules[0]["comment"]=="SSH main" and rules[0]["verb"]=="ALLOW" and rules[2]["v6"]
assert rules[1]["from"]=="192.168.1.0/24" and rules[3]["to"]=="Anywhere"
assert rules[4]["verb"]=="LIMIT" and rules[5]["dir"]=="OUT"
assert c.twin_numbers(rules,1)==[3] and c.twin_numbers(rules,3)==[1] and c.twin_numbers(rules,2)==[]
assert c.parse_verbose("Status: inactive")["active"] is False
assert c.parse_verbose("Logging: off")["logging"]=="off"
assert c.parse_verbose("Logging: on (medium)\nStatus: active")["logging"]=="medium"

ss = c.parse_ss('''tcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=801,fd=3))
tcp   LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=801,fd=4))
tcp   LISTEN 0 4096 127.0.0.1:631 0.0.0.0:*
tcp   ESTAB 0 0 1.1.1.1:22 2.2.2.2:5000
udp   UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=5,fd=13))
udp   UNCONN 0 0 *:5353 *:*''')
assert len(ss)==5, ss
assert ss[0]["exposed"] and not [p for p in ss if p["port"]==631][0]["exposed"]
assert [p for p in ss if p["port"]==53][0]["addr"]=="127.0.0.53"

L = "Dec 11 10:22:01 host kernel: [123.4] [UFW BLOCK] IN=eth0 OUT= MAC=00 SRC=1.2.3.4 DST=5.6.7.8 LEN=60 PROTO=TCP SPT=4444 DPT=22 WINDOW=1"
e = c.parse_log_line(L)
assert e["action"]=="BLOCK" and e["src"]=="1.2.3.4" and e["dport"]=="22" and e["time"]=="Dec 11 10:22:01" and e["iface"]=="eth0", e
e2 = c.parse_log_line("2026-12-11T10:22:01+0200 h kernel: [UFW ALLOW] IN=lo OUT= SRC=1.1.1.1 DST=2.2.2.2 PROTO=UDP DPT=53")
assert e2["time"]=="2026-12-11 10:22:01" and e2["action"]=="ALLOW"
assert c.parse_log_line("random line") is None
assert c.top_sources([e,e,e2])==[("1.2.3.4",2)]

# ---- verdict + audit
assert c.port_verdict(rules,22,"tcp")=="allow" and c.port_verdict(rules,443,"tcp")==""  # 80,443 only from LAN
assert c.port_verdict(rules,443,"udp")=="" and c.port_verdict(rules,9999,"tcp")==""
info = c.parse_verbose(REAL)
score, f = c.security_audit(info, rules, ss)
keys = [x["key"] for x in f]
assert "audit_enabled_ok" in keys and "audit_default_ok" in keys and "audit_logging_ok" in keys and "audit_ssh_open" in keys, keys
s2, f2 = c.security_audit({"active":False,"defaults":{"incoming":"allow"},"logging":"off"}, [], ss)
assert s2 < 40 and any(x["fix"] for x in f2), (s2, f2)

# ---- service + mock end to end
m = c.LocalClient(c.MockUfw())
snap = m.call("snapshot")
assert snap["ok"]
rl = c.parse_numbered(snap["data"]["numbered"]); n0 = len(rl)
assert n0 >= 5 and c.parse_verbose(snap["data"]["verbose"])["active"]
r = m.call("rule_add", spec={"action":"allow","proto":"tcp","dport":"8443","comment":"x"}); assert r["ok"], r
rl2 = c.parse_numbered(m.call("snapshot")["data"]["numbered"]); assert len(rl2)==n0+2  # v4 + v6 twin
r = m.call("rule_add", spec={"action":"allow","dport":"1;reboot"}); assert not r["ok"] and r["key"]=="err_port"
assert m.call("set_enabled", enabled=False)["ok"]
assert not c.parse_verbose(m.call("snapshot")["data"]["verbose"])["active"]
assert not m.call("evil")["ok"]
assert not m.call("default", policy="x", direction="incoming")["ok"]
assert m.call("rule_delete", numbers=[rl2[-1]["num"]])["ok"]
imp = m.call("import", items=[{"kind":"rule","spec":{"action":"allow","dport":"2000","proto":"tcp"}},{"kind":"logging","level":"high"}])
assert imp["ok"] and imp["data"]["done"]==2, imp
assert m.call("apps")["data"]==["Nginx Full","OpenSSH","CUPS"]
assert len([x for x in map(c.parse_log_line, m.call("logs")["data"].splitlines()) if x])==8
assert len(c.parse_ss(m.call("ports")["data"]))>=6

# ---- real helper process over pipes (non-root allowed via env, mock service)
env = dict(os.environ, HELUFW_ALLOW_NONROOT="1", HELUFW_MOCK="1")
p = subprocess.Popen([sys.executable, "HelUfw/helufw.py", "--helper"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env) if os.path.exists("HelUfw/helufw.py") and "--helper" in open("HelUfw/helufw.py").read() else None
if p:
    assert json.loads(p.stdout.readline())["ready"]
    p.stdin.write(json.dumps({"op":"snapshot","params":{}})+"\n"); p.stdin.flush()
    assert json.loads(p.stdout.readline())["ok"]
    p.stdin.write("garbage\n"); p.stdin.flush()
    assert json.loads(p.stdout.readline())["ok"] is False
    p.stdin.close(); p.wait(timeout=3)
    print("helper subprocess OK")
print("ALL CORE TESTS PASSED")
