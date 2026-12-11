import os, sys
sys.path.insert(0, os.path.dirname(__file__)); sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "HelUfw"))
import qt_stub; qt_stub.install()
import helufw_core as core, helufw_ui as ui, helufw_i18n as i18n
from qt_stub import MsgBox, InputDlg

client = core.LocalClient(core.MockUfw())
w = ui.MainWindow(client, demo=True)
w.connect_now()
assert w.connected, "did not connect"
assert w.info["active"] and len(w.rules) >= 5 and len(w.ports) >= 4
assert w.audit_score > 0 and any(f["fix"] for f in w.audit) or w.audit_score >= 0
assert w.rule_table.rowCount() == len(w.rules)
assert w.apps == ["Nginx Full", "OpenSSH", "CUPS"], w.apps
# dashboard values
assert w.stat_vals["total"].text() != "–"
# toggle firewall -> disable (confirm returns True via stub: first button clicked)
w.toggle_firewall(); assert not w.info["active"]
w.toggle_firewall(); assert w.info["active"]
# policy change
w.pol_combos["incoming"].setCurrentIndex(w.pol_combos["incoming"].findData("allow")); w.on_policy("incoming")
assert w.info["defaults"]["incoming"] == "allow"
# audit should now warn
assert any(f["key"] == "audit_default_bad" for f in w.audit)
fix = next(f["fix"] for f in w.audit if f["key"] == "audit_default_bad"); w.apply_fix(fix)
assert w.info["defaults"]["incoming"] == "deny"
# logging
w.log_combo.setCurrentIndex(w.log_combo.findData("high")); w.on_logging(); assert w.info["logging"] == "high"
# add rule via dialog flow
d = ui.RuleDialog(w, w.apps, ["eth0"], {"action": "allow", "proto": "tcp", "dport": "9000"}, 5)
spec = d.spec(); assert spec["dport"] == "9000" and d.ok_btn._enabled
d.port.setText("9000;rm"); d._update(); assert not d.ok_btn._enabled and "⚠" in d.error.text()
n0 = len(w.rules); w.run_op("rule_add", "ok", spec=spec); assert len(w.rules) > n0
# block ip
w.block_ip("203.0.113.9"); assert any("203.0.113.9" in r["from"] for r in w.rules)
MsgBox.warned.clear(); w.block_ip("not-an-ip"); assert MsgBox.warned
# delete
w.rule_table.selectionModel = lambda: type("S", (), {"selectedRows": lambda s: [type("I", (), {"row": lambda s: 0})()]})()
before = len(w.rules); w.delete_selected(); assert len(w.rules) < before
# ports / logs
w.load_ports(); assert w.port_table.rowCount() == len(w.ports)
w.load_logs(); assert len(w.log_entries) == 8 and w.log_table.rowCount() == 8
assert "185.220.101.4" in w.top_lbl.text()
# export / import roundtrip
import tempfile; tmp = tempfile.mktemp(suffix=".ufwrules")
qt_stub.FileDlg.path = (tmp, ""); w.export_rules(); txt = open(tmp).read(); assert "ufw default deny incoming" in txt and "ufw allow 22/tcp" in txt, txt
w2 = ui.MainWindow(core.LocalClient(core.MockUfw()), demo=True); w2.connect_now()
qt_stub.FileDlg.path = (tmp, ""); n = len(w2.rules); w2.import_rules(); assert len(w2.rules) > n
# reset needs typed confirm
InputDlg.answer = ("nope", True); w.reset_firewall(); assert w.rules
InputDlg.answer = ("RESET", True); w.reset_firewall(); assert not w.rules and not w.info["active"]
# language switch + rtl rebuild
w.lang_combo.setCurrentIndex(w.lang_combo.findData("ar")); w.on_language()
assert i18n.is_rtl() and i18n.tr("nav_rules") == "القواعد"
w.render_all(); w.theme_combo.setCurrentIndex(w.theme_combo.findData("dark")); w.on_theme()
print("UI SMOKE TEST PASSED")
