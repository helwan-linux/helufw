"""HelUfw user interface (PyQt5)."""
import os
import time
from datetime import datetime

from PyQt5.QtCore import Qt, QTimer, QObject, pyqtSignal, QRunnable, QThreadPool, QSettings, QRectF
from PyQt5.QtGui import QIcon, QPainter, QColor, QPen, QFont, QGuiApplication
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QPushButton, QLabel, QFrame,
    QListWidget, QListWidgetItem, QStackedWidget, QTableWidget, QTableWidgetItem,
    QHeaderView, QAbstractItemView, QLineEdit, QComboBox, QDialog, QDialogButtonBox,
    QFormLayout, QGroupBox, QMessageBox, QInputDialog, QFileDialog, QCheckBox,
    QPlainTextEdit, QScrollArea, QSpinBox, QMenu, QSizePolicy, QApplication,
)

import helufw_core as core
from helufw_i18n import tr, set_language, LANGUAGES, is_rtl

APP_DIR = os.path.dirname(os.path.abspath(__file__))

PRESETS = [
    ("SSH", "tcp", "22"), ("HTTP", "tcp", "80"), ("HTTPS", "tcp", "443"),
    ("Web (HTTP + HTTPS)", "tcp", "80,443"), ("DNS", "udp", "53"), ("FTP", "tcp", "21"),
    ("SMTP", "tcp", "25"), ("IMAP / IMAPS", "tcp", "143,993"), ("POP3 / POP3S", "tcp", "110,995"),
    ("MySQL / MariaDB", "tcp", "3306"), ("PostgreSQL", "tcp", "5432"), ("MongoDB", "tcp", "27017"),
    ("Redis", "tcp", "6379"), ("RDP", "tcp", "3389"), ("VNC", "tcp", "5900"),
    ("Samba (SMB)", "tcp", "445"), ("NFS", "tcp", "2049"), ("WireGuard", "udp", "51820"),
    ("OpenVPN", "udp", "1194"), ("Syncthing", "tcp", "22000"), ("Minecraft", "tcp", "25565"),
    ("HTTP alternate", "tcp", "8080"), ("KDE Connect / GSConnect", "tcp", "1714:1764"),
]

# ----------------------------------------------------------------------------
# Theme
# ----------------------------------------------------------------------------
LIGHT = dict(bg="#f3f5f9", card="#ffffff", text="#1b2433", muted="#667085", border="#e3e7ee",
             accent="#2563eb", accent_h="#1d4ed8", ok="#16a34a", bad="#dc2626", warn="#d97706",
             side="#101828", side_text="#cbd5e1", side_sel="#2563eb", input="#ffffff",
             row_alt="#f8fafc", sel="#dbeafe")
DARK = dict(bg="#0b1220", card="#151e2e", text="#e5eaf3", muted="#8b98ad", border="#26324a",
            accent="#3b82f6", accent_h="#2563eb", ok="#22c55e", bad="#f87171", warn="#fbbf24",
            side="#070c16", side_text="#9fb0c8", side_sel="#2563eb", input="#101828",
            row_alt="#111a2a", sel="#1e3a8a")


def build_qss(p):
    return f"""
    QWidget {{ font-size: 13px; color: {p['text']}; }}
    QWidget#root, QWidget#content {{ background: {p['bg']}; }}
    QScrollArea, QScrollArea > QWidget > QWidget {{ background: transparent; border: none; }}
    QFrame#sidebar {{ background: {p['side']}; }}
    QLabel#logo {{ color: white; font-size: 20px; font-weight: 700; padding: 6px 4px; }}
    QLabel#version {{ color: {p['side_text']}; font-size: 11px; }}
    QListWidget#nav {{ background: transparent; border: none; outline: none; }}
    QListWidget#nav::item {{ color: {p['side_text']}; padding: 11px 14px; margin: 2px 0; border-radius: 9px; }}
    QListWidget#nav::item:hover {{ background: rgba(255,255,255,0.07); }}
    QListWidget#nav::item:selected {{ background: {p['side_sel']}; color: white; }}
    QLabel#pill {{ border-radius: 11px; padding: 5px 12px; font-weight: 600; color: white; }}
    QLabel#pill[on="true"] {{ background: {p['ok']}; }}
    QLabel#pill[on="false"] {{ background: {p['bad']}; }}
    QFrame#card {{ background: {p['card']}; border: 1px solid {p['border']}; border-radius: 14px; }}
    QLabel {{ background: transparent; }}
    QLabel#h1 {{ font-size: 24px; font-weight: 700; }}
    QLabel#h2 {{ font-size: 15px; font-weight: 700; }}
    QLabel#big {{ font-size: 30px; font-weight: 800; }}
    QLabel#muted {{ color: {p['muted']}; }}
    QLabel#mono {{ font-family: monospace; color: {p['muted']}; }}
    QPushButton {{ background: {p['card']}; border: 1px solid {p['border']}; border-radius: 8px;
                   padding: 8px 14px; font-weight: 600; }}
    QPushButton:hover {{ border-color: {p['accent']}; }}
    QPushButton:disabled {{ color: {p['muted']}; background: {p['bg']}; }}
    QPushButton#primary {{ background: {p['accent']}; color: white; border: none; }}
    QPushButton#primary:hover {{ background: {p['accent_h']}; }}
    QPushButton#primary:disabled {{ background: {p['border']}; color: {p['muted']}; }}
    QPushButton#danger {{ background: {p['bad']}; color: white; border: none; }}
    QPushButton#fix {{ background: {p['warn']}; color: #111; border: none; padding: 5px 12px; }}
    QPushButton#power {{ border-radius: 46px; border: none; font-size: 40px; color: white; }}
    QPushButton#power[on="true"] {{ background: {p['ok']}; }}
    QPushButton#power[on="false"] {{ background: {p['bad']}; }}
    QLineEdit, QComboBox, QSpinBox, QPlainTextEdit {{ background: {p['input']}; border: 1px solid {p['border']};
                   border-radius: 8px; padding: 7px 9px; selection-background-color: {p['accent']}; }}
    QLineEdit:focus, QComboBox:focus, QSpinBox:focus {{ border-color: {p['accent']}; }}
    QComboBox QAbstractItemView {{ background: {p['card']}; selection-background-color: {p['sel']};
                   selection-color: {p['text']}; border: 1px solid {p['border']}; }}
    QTableWidget {{ background: {p['card']}; alternate-background-color: {p['row_alt']};
                   border: 1px solid {p['border']}; border-radius: 12px; gridline-color: transparent;
                   selection-background-color: {p['sel']}; selection-color: {p['text']}; }}
    QTableWidget::item {{ padding: 6px; border: none; }}
    QHeaderView::section {{ background: {p['bg']}; color: {p['muted']}; border: none;
                   border-bottom: 1px solid {p['border']}; padding: 9px 8px; font-weight: 700; }}
    QGroupBox {{ background: {p['card']}; border: 1px solid {p['border']}; border-radius: 12px;
                   margin-top: 14px; padding: 16px 12px 10px 12px; font-weight: 700; }}
    QGroupBox::title {{ subcontrol-origin: margin; left: 14px; padding: 0 6px; color: {p['muted']}; }}
    QLabel#toast {{ border-radius: 10px; padding: 11px 16px; font-weight: 600; color: white; }}
    QLabel#toast[kind="ok"] {{ background: {p['ok']}; }}
    QLabel#toast[kind="err"] {{ background: {p['bad']}; }}
    QLabel#toast[kind="info"] {{ background: {p['accent']}; }}
    QDialog, QMessageBox, QInputDialog {{ background: {p['bg']}; }}
    QMenu {{ background: {p['card']}; border: 1px solid {p['border']}; padding: 4px; }}
    QMenu::item {{ padding: 7px 22px; border-radius: 6px; }}
    QMenu::item:selected {{ background: {p['sel']}; }}
    QScrollBar:vertical {{ background: transparent; width: 10px; }}
    QScrollBar::handle:vertical {{ background: {p['border']}; border-radius: 5px; min-height: 30px; }}
    QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; width: 0; }}
    """


# ----------------------------------------------------------------------------
# Async bridge
# ----------------------------------------------------------------------------
class _Task(QRunnable):
    def __init__(self, fn, cb, api):
        super().__init__()
        self.fn, self.cb, self.api = fn, cb, api

    def run(self):
        try:
            res = self.fn()
        except Exception as e:  # pragma: no cover
            res = {"ok": False, "error": str(e), "cmds": []}
        self.api.finished.emit(self.cb, res)


class Api(QObject):
    finished = pyqtSignal(object, object)
    logged = pyqtSignal(object)

    def __init__(self, client):
        super().__init__()
        self.client = client
        self.pool = QThreadPool()
        self.pool.setMaxThreadCount(1)  # serialise privileged calls
        self.finished.connect(self._deliver)

    def _deliver(self, cb, res):
        self.logged.emit(res)
        if cb:
            cb(res)

    def submit(self, fn, cb=None):
        self.pool.start(_Task(fn, cb, self))

    def call(self, op, cb=None, **params):
        self.submit(lambda: self.client.call(op, **params), cb)


def error_text(res):
    if res.get("key"):
        d = ""
        return tr(res["key"]) + d
    err = str(res.get("error", ""))
    mapping = {"pkexec_missing": "err_pkexec", "cancelled": "err_cancelled",
               "disconnected": "err_disconnected", "helper_failed": "err_helper"}
    return tr(mapping[err]) if err in mapping else err


# ----------------------------------------------------------------------------
# Small widgets
# ----------------------------------------------------------------------------
def make_card():
    f = QFrame()
    f.setObjectName("card")
    return f


def label(text, name=None, wrap=False):
    l = QLabel(text)
    if name:
        l.setObjectName(name)
    l.setWordWrap(wrap)
    return l


def table_item(text, color=None, bold=False, data=None, center=False):
    it = QTableWidgetItem(str(text))
    it.setFlags(it.flags() & ~Qt.ItemIsEditable)
    if color:
        it.setForeground(QColor(color))
    if bold:
        f = it.font()
        f.setBold(True)
        it.setFont(f)
    if data is not None:
        it.setData(Qt.UserRole, data)
    if center:
        it.setTextAlignment(Qt.AlignCenter)
    return it


def make_table(headers, stretch_col):
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().setVisible(False)
    t.setSelectionBehavior(QAbstractItemView.SelectRows)
    t.setSelectionMode(QAbstractItemView.ExtendedSelection)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.setAlternatingRowColors(True)
    t.setShowGrid(False)
    t.setFocusPolicy(Qt.StrongFocus)
    h = t.horizontalHeader()
    h.setSectionResizeMode(QHeaderView.ResizeToContents)
    h.setSectionResizeMode(stretch_col, QHeaderView.Stretch)
    h.setHighlightSections(False)
    return t


class ScoreRing(QWidget):
    def __init__(self):
        super().__init__()
        self.score = 0
        self.color = QColor("#16a34a")
        self.track = QColor("#e3e7ee")
        self.text_color = QColor("#1b2433")
        self.setMinimumSize(130, 130)
        self.setMaximumSize(130, 130)

    def set_score(self, score, color, track, text):
        self.score, self.color, self.track, self.text_color = score, QColor(color), QColor(track), QColor(text)
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        rect = QRectF(12, 12, self.width() - 24, self.height() - 24)
        pen = QPen(self.track, 11)
        pen.setCapStyle(Qt.RoundCap)
        p.setPen(pen)
        p.drawArc(rect, 0, 360 * 16)
        pen.setColor(self.color)
        p.setPen(pen)
        p.drawArc(rect, 90 * 16, int(-360 * 16 * self.score / 100))
        p.setPen(self.text_color)
        f = QFont(self.font())
        f.setPointSize(24)
        f.setBold(True)
        p.setFont(f)
        p.drawText(self.rect(), Qt.AlignCenter, str(self.score))


# ----------------------------------------------------------------------------
# Add-rule dialog
# ----------------------------------------------------------------------------
class RuleDialog(QDialog):
    def __init__(self, parent, apps, ifaces, prefill=None, max_pos=0):
        super().__init__(parent)
        self.setWindowTitle(tr("dlg_add_rule"))
        self.setMinimumWidth(560)
        pre = prefill or {}
        lay = QVBoxLayout(self)
        lay.setSpacing(12)
        lay.addWidget(label(tr("dlg_add_rule"), "h2"))

        form = QFormLayout()
        form.setSpacing(9)
        self.preset = QComboBox()
        self.preset.addItem(tr("preset_custom"), None)
        for name, proto, port in PRESETS:
            self.preset.addItem(f"{name}  ({port}/{proto})", (name, proto, port))
        self.preset.activated.connect(self._apply_preset)
        form.addRow(tr("f_preset"), self.preset)

        self.action = QComboBox()
        for a in core.ACTIONS:
            self.action.addItem(tr("act_" + a), a)
        self.action.setCurrentIndex(core.ACTIONS.index(pre.get("action", "allow")))
        form.addRow(tr("f_action"), self.action)

        self.direction = QComboBox()
        for d, k in (("in", "dir_in"), ("out", "dir_out")):
            self.direction.addItem(tr(k), d)
        self.direction.setCurrentIndex(1 if pre.get("direction") == "out" else 0)
        form.addRow(tr("f_direction"), self.direction)

        row = QHBoxLayout()
        self.port = QLineEdit(pre.get("dport", ""))
        self.port.setPlaceholderText(tr("ph_port"))
        self.proto = QComboBox()
        for v, k in (("", "proto_any"), ("tcp", "TCP"), ("udp", "UDP")):
            self.proto.addItem(tr(k) if k == "proto_any" else k, v)
        idx = self.proto.findData(pre.get("proto", ""))
        self.proto.setCurrentIndex(max(0, idx))
        row.addWidget(self.port, 1)
        row.addWidget(self.proto)
        form.addRow(tr("f_port"), row)

        self.comment = QLineEdit(pre.get("comment", ""))
        self.comment.setPlaceholderText(tr("ph_comment"))
        self.comment.setMaxLength(100)
        form.addRow(tr("f_comment"), self.comment)
        lay.addLayout(form)

        self.adv = QGroupBox(tr("advanced"))
        self.adv.setCheckable(True)
        self.adv.setChecked(bool(pre.get("src") or pre.get("dst") or pre.get("iface")))
        af = QFormLayout(self.adv)
        self.src = QLineEdit(pre.get("src", ""))
        self.src.setPlaceholderText(tr("ph_addr"))
        self.sport = QLineEdit()
        self.sport.setPlaceholderText(tr("ph_port"))
        self.dst = QLineEdit(pre.get("dst", ""))
        self.dst.setPlaceholderText(tr("ph_addr"))
        self.iface = QComboBox()
        self.iface.setEditable(True)
        self.iface.addItem("")
        self.iface.addItems(ifaces)
        self.iface.setCurrentText(pre.get("iface", ""))
        self.app = QComboBox()
        self.app.addItem("")
        self.app.addItems(apps)
        self.log = QCheckBox(tr("f_log"))
        self.pos = QSpinBox()
        self.pos.setRange(0, 9999)
        self.pos.setSpecialValueText(tr("pos_end"))
        self.pos.setToolTip(tr("pos_tip", n=max_pos))
        af.addRow(tr("f_src"), self.src)
        af.addRow(tr("f_sport"), self.sport)
        af.addRow(tr("f_dst"), self.dst)
        af.addRow(tr("f_iface"), self.iface)
        af.addRow(tr("f_app"), self.app)
        af.addRow(tr("f_position"), self.pos)
        af.addRow("", self.log)
        lay.addWidget(self.adv)

        self.preview = label("", "mono", wrap=True)
        self.preview.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.error = label("", None, wrap=True)
        lay.addWidget(self.preview)
        lay.addWidget(self.error)

        self.buttons = QDialogButtonBox()
        self.ok_btn = self.buttons.addButton(tr("btn_add"), QDialogButtonBox.AcceptRole)
        self.ok_btn.setObjectName("primary")
        cancel = self.buttons.addButton(tr("btn_cancel"), QDialogButtonBox.RejectRole)
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        lay.addWidget(self.buttons)

        for w in (self.port, self.comment, self.src, self.sport, self.dst):
            w.textChanged.connect(self._update)
        for w in (self.action, self.direction, self.proto, self.app):
            w.currentIndexChanged.connect(self._update)
        self.iface.editTextChanged.connect(self._update)
        self.log.toggled.connect(self._update)
        self.pos.valueChanged.connect(self._update)
        self.adv.toggled.connect(self._update)
        self._update()

    def _apply_preset(self, _):
        data = self.preset.currentData()
        if not data:
            return
        name, proto, port = data
        self.port.setText(port)
        self.proto.setCurrentIndex(self.proto.findData(proto))
        if not self.comment.text():
            self.comment.setText(name.split(" (")[0])

    def spec(self):
        s = {"action": self.action.currentData(), "direction": self.direction.currentData(),
             "proto": self.proto.currentData(), "dport": self.port.text(), "comment": self.comment.text()}
        if self.adv.isChecked():
            s.update({"src": self.src.text(), "sport": self.sport.text(), "dst": self.dst.text(),
                      "iface": self.iface.currentText(), "app": self.app.currentText(),
                      "log": "log" if self.log.isChecked() else "",
                      "insert": self.pos.value() or None})
        return s

    def _update(self, *_):
        try:
            self.preview.setText(core.spec_to_text(self.spec()))
            self.error.setText("")
            self.ok_btn.setEnabled(True)
        except core.ValidationError as e:
            self.preview.setText("")
            msg = tr(e.key)
            if e.detail and e.key not in ("err_empty_rule",):
                msg += f"  ({e.detail})"
            self.error.setText(f"<span style='color:#dc2626'>⚠ {msg}</span>")
            self.ok_btn.setEnabled(False)


# ----------------------------------------------------------------------------
# Main window
# ----------------------------------------------------------------------------
NAV = [("🏠", "nav_dashboard"), ("🛡️", "nav_rules"), ("🔌", "nav_ports"),
       ("📜", "nav_logs"), ("💻", "nav_console"), ("⚙️", "nav_settings")]


class MainWindow(QWidget):
    def __init__(self, client, demo=False):
        super().__init__()
        self.setObjectName("root")
        self.settings = QSettings("Helwan", "HelUfw")
        self.demo = demo
        self.client = client
        self.api = Api(client)
        self.api.logged.connect(self._log_result)
        self.connected = False
        self.info, self.rules, self.ports, self.apps = {}, [], [], []
        self.added_lines, self.log_entries = [], []
        self.audit_score, self.audit = 0, []
        self.console_lines = []
        self.busy = 0

        set_language(self.settings.value("lang", "en"))
        self.setWindowTitle("HelUfw — " + tr("app_subtitle"))
        self.resize(1120, 720)
        icon = os.path.join(APP_DIR, "helufw_icon_256.png")
        if not os.path.exists(icon):
            icon = os.path.join(APP_DIR, "helufw_icon.png")
        if os.path.exists(icon):
            self.setWindowIcon(QIcon(icon))

        self.log_timer = QTimer(self)
        self.log_timer.timeout.connect(self.load_logs)
        self.toast_timer = QTimer(self)
        self.toast_timer.setSingleShot(True)
        self.toast_timer.timeout.connect(lambda: self.toast_lbl.hide())

        self.build_ui()
        QTimer.singleShot(150, self.connect_now)

    # ------------------------------------------------------------- building
    def is_dark(self):
        mode = self.settings.value("theme", "auto")
        if mode == "dark":
            return True
        if mode == "light":
            return False
        return QApplication.palette().window().color().lightness() < 128

    def palette_dict(self):
        return DARK if self.is_dark() else LIGHT

    def build_ui(self):
        old = self.layout()
        if old is not None:
            QWidget().setLayout(old)
        self.setLayoutDirection(Qt.RightToLeft if is_rtl() else Qt.LeftToRight)
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        self.root_stack = QStackedWidget()
        root.addWidget(self.root_stack)
        self.root_stack.addWidget(self.build_connect_page())
        self.root_stack.addWidget(self.build_main_page())
        self.setStyleSheet(build_qss(self.palette_dict()))
        if self.connected:
            self.root_stack.setCurrentIndex(1)
            self.render_all()

    # connect page ---------------------------------------------------------
    def build_connect_page(self):
        page = QWidget()
        page.setObjectName("content")
        lay = QVBoxLayout(page)
        lay.setAlignment(Qt.AlignCenter)
        shield = label("🛡️")
        shield.setStyleSheet("font-size: 84px;")
        shield.setAlignment(Qt.AlignCenter)
        title = label("HelUfw", "h1")
        title.setAlignment(Qt.AlignCenter)
        self.connect_msg = label(tr("connect_msg"), "muted", wrap=True)
        self.connect_msg.setAlignment(Qt.AlignCenter)
        self.connect_msg.setMaximumWidth(460)
        self.connect_btn = QPushButton(tr("btn_unlock"))
        self.connect_btn.setObjectName("primary")
        self.connect_btn.setMinimumWidth(220)
        self.connect_btn.clicked.connect(self.connect_now)
        for w in (shield, title):
            lay.addWidget(w)
        lay.addWidget(self.connect_msg, 0, Qt.AlignCenter)
        lay.addSpacing(14)
        lay.addWidget(self.connect_btn, 0, Qt.AlignCenter)
        return page

    # main page ------------------------------------------------------------
    def build_main_page(self):
        page = QWidget()
        page.setObjectName("content")
        h = QHBoxLayout(page)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(0)

        side = QFrame()
        side.setObjectName("sidebar")
        side.setFixedWidth(220)
        sl = QVBoxLayout(side)
        sl.setContentsMargins(14, 18, 14, 14)
        sl.addWidget(label("🛡️ HelUfw", "logo"))
        sl.addSpacing(10)
        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        for icon, key in NAV:
            QListWidgetItem(f"{icon}   {tr(key)}", self.nav)
        self.nav.setFocusPolicy(Qt.NoFocus)
        sl.addWidget(self.nav, 1)
        self.side_pill = label("…", "pill")
        self.side_pill.setAlignment(Qt.AlignCenter)
        self.side_pill.setProperty("on", False)
        sl.addWidget(self.side_pill)
        sl.addSpacing(6)
        ver = label(f"v{core.VERSION}" + ("  •  DEMO" if self.demo else ""), "version")
        ver.setAlignment(Qt.AlignCenter)
        sl.addWidget(ver)
        h.addWidget(side)

        right = QVBoxLayout()
        right.setContentsMargins(22, 18, 22, 16)
        self.stack = QStackedWidget()
        self.stack.addWidget(self.build_dashboard())
        self.stack.addWidget(self.build_rules())
        self.stack.addWidget(self.build_ports())
        self.stack.addWidget(self.build_logs())
        self.stack.addWidget(self.build_console())
        self.stack.addWidget(self.build_settings())
        right.addWidget(self.stack, 1)
        self.toast_lbl = label("", "toast", wrap=True)
        self.toast_lbl.hide()
        right.addWidget(self.toast_lbl)
        h.addLayout(right, 1)

        self.nav.currentRowChanged.connect(self.on_nav)
        self.nav.setCurrentRow(0)
        return page

    def on_nav(self, row):
        self.stack.setCurrentIndex(row)
        self.log_timer.stop()
        if not self.connected:
            return
        if row == 2:
            self.load_ports()
        elif row == 3:
            self.load_logs()
            self.update_log_timer()

    # --- dashboard
    def build_dashboard(self):
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        body = QWidget()
        lay = QVBoxLayout(body)
        lay.setContentsMargins(0, 0, 6, 0)
        lay.setSpacing(16)
        lay.addWidget(label(tr("nav_dashboard"), "h1"))

        hero = make_card()
        hl = QHBoxLayout(hero)
        hl.setContentsMargins(24, 20, 24, 20)
        hl.setSpacing(22)
        self.power = QPushButton("⏻")
        self.power.setObjectName("power")
        self.power.setFixedSize(92, 92)
        self.power.setCursor(Qt.PointingHandCursor)
        self.power.setToolTip(tr("tip_power"))
        self.power.clicked.connect(self.toggle_firewall)
        hl.addWidget(self.power)
        col = QVBoxLayout()
        self.hero_title = label("…", "big")
        self.hero_sub = label("", "muted", wrap=True)
        col.addStretch()
        col.addWidget(self.hero_title)
        col.addWidget(self.hero_sub)
        col.addStretch()
        hl.addLayout(col, 1)
        ring_col = QVBoxLayout()
        self.ring = ScoreRing()
        ring_col.addWidget(self.ring, 0, Qt.AlignCenter)
        ring_col.addWidget(label(tr("security_score"), "muted"), 0, Qt.AlignCenter)
        hl.addLayout(ring_col)
        lay.addWidget(hero)

        grid = QGridLayout()
        grid.setSpacing(14)
        self.stat_vals = {}
        for i, (key, tkey) in enumerate([("total", "stat_rules"), ("allow", "stat_allow"),
                                         ("deny", "stat_deny"), ("exposed", "stat_exposed")]):
            c = make_card()
            cl = QVBoxLayout(c)
            cl.setContentsMargins(18, 14, 18, 14)
            v = label("–", "big")
            self.stat_vals[key] = v
            cl.addWidget(v)
            cl.addWidget(label(tr(tkey), "muted"))
            grid.addWidget(c, 0, i)
        lay.addLayout(grid)

        row = QHBoxLayout()
        row.setSpacing(14)
        pol = QGroupBox(tr("grp_policies"))
        pf = QFormLayout(pol)
        pf.setSpacing(10)
        self.pol_combos = {}
        for d in core.DIRECTIONS:
            cb = QComboBox()
            for p in core.POLICIES:
                cb.addItem(tr("pol_" + p), p)
            cb.addItem(tr("pol_disabled"), "disabled")
            cb.activated.connect(lambda _i, d=d: self.on_policy(d))
            self.pol_combos[d] = cb
            pf.addRow(tr("dir_" + d), cb)
        self.log_combo = QComboBox()
        for lv in core.LOG_LEVELS:
            self.log_combo.addItem(tr("log_" + lv), lv)
        self.log_combo.activated.connect(self.on_logging)
        pf.addRow(tr("f_logging"), self.log_combo)
        row.addWidget(pol, 2)

        audit = QGroupBox(tr("grp_audit"))
        self.audit_lay = QVBoxLayout(audit)
        self.audit_lay.setSpacing(8)
        row.addWidget(audit, 3)
        lay.addLayout(row)
        lay.addStretch()
        scroll.setWidget(body)
        return scroll

    # --- rules
    def build_rules(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)
        lay.addWidget(label(tr("nav_rules"), "h1"))

        bar = QHBoxLayout()
        self.rule_search = QLineEdit()
        self.rule_search.setPlaceholderText("🔎  " + tr("ph_search"))
        self.rule_search.setClearButtonEnabled(True)
        self.rule_search.textChanged.connect(self.apply_rule_filter)
        self.rule_filter = QComboBox()
        for k, v in (("all", "flt_all"), ("allow", "act_allow"), ("deny", "flt_deny"), ("limit", "act_limit")):
            self.rule_filter.addItem(tr(v), k)
        self.rule_filter.currentIndexChanged.connect(self.apply_rule_filter)
        bar.addWidget(self.rule_search, 1)
        bar.addWidget(self.rule_filter)
        add = QPushButton("＋  " + tr("btn_add_rule"))
        add.setObjectName("primary")
        add.clicked.connect(lambda: self.open_rule_dialog())
        add.setShortcut("Ctrl+N")
        block = QPushButton("⛔  " + tr("btn_block_ip"))
        block.clicked.connect(self.block_ip)
        self.del_btn = QPushButton("🗑  " + tr("btn_delete"))
        self.del_btn.setObjectName("danger")
        self.del_btn.setEnabled(False)
        self.del_btn.clicked.connect(self.delete_selected)
        for b in (add, block, self.del_btn):
            bar.addWidget(b)
        lay.addLayout(bar)

        self.rule_table = make_table(["#", tr("col_action"), tr("col_to"), tr("col_from"), tr("col_comment")], 4)
        self.rule_table.itemSelectionChanged.connect(
            lambda: self.del_btn.setEnabled(bool(self.rule_table.selectionModel().selectedRows())))
        self.rule_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.rule_table.customContextMenuRequested.connect(self.rule_menu)
        self.rule_table.keyPressEvent = self._rule_keys
        lay.addWidget(self.rule_table, 1)
        self.rules_empty = label(tr("rules_empty"), "muted", wrap=True)
        self.rules_empty.setAlignment(Qt.AlignCenter)
        lay.addWidget(self.rules_empty)

        foot = QHBoxLayout()
        self.rules_count = label("", "muted")
        foot.addWidget(self.rules_count, 1)
        ref = QPushButton("⟳  " + tr("btn_refresh"))
        ref.setShortcut("Ctrl+R")
        ref.clicked.connect(self.refresh_all)
        foot.addWidget(ref)
        lay.addLayout(foot)
        return page

    def _rule_keys(self, ev):
        if ev.key() == Qt.Key_Delete and self.del_btn.isEnabled():
            self.delete_selected()
        else:
            QTableWidget.keyPressEvent(self.rule_table, ev)

    # --- ports
    def build_ports(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)
        lay.addWidget(label(tr("nav_ports"), "h1"))
        lay.addWidget(label(tr("ports_help"), "muted", wrap=True))
        bar = QHBoxLayout()
        self.allow_port_btn = QPushButton("✅  " + tr("btn_allow_port"))
        self.block_port_btn = QPushButton("⛔  " + tr("btn_block_port"))
        for b, a in ((self.allow_port_btn, "allow"), (self.block_port_btn, "deny")):
            b.setEnabled(False)
            b.clicked.connect(lambda _c, a=a: self.rule_from_port(a))
            bar.addWidget(b)
        bar.addStretch()
        ref = QPushButton("⟳  " + tr("btn_refresh"))
        ref.clicked.connect(self.load_ports)
        bar.addWidget(ref)
        lay.addLayout(bar)
        self.port_table = make_table([tr("col_port"), tr("col_proto"), tr("col_addr"), tr("col_process"),
                                      tr("col_exposure"), tr("col_fw")], 3)
        self.port_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.port_table.itemSelectionChanged.connect(self._port_sel)
        lay.addWidget(self.port_table, 1)
        return page

    def _port_sel(self):
        on = bool(self.port_table.selectionModel().selectedRows())
        self.allow_port_btn.setEnabled(on)
        self.block_port_btn.setEnabled(on)

    # --- logs
    def build_logs(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)
        lay.addWidget(label(tr("nav_logs"), "h1"))
        bar = QHBoxLayout()
        self.log_search = QLineEdit()
        self.log_search.setPlaceholderText("🔎  " + tr("ph_search"))
        self.log_search.setClearButtonEnabled(True)
        self.log_search.textChanged.connect(self.render_logs)
        self.log_filter = QComboBox()
        for k, v in (("all", "flt_all"), ("BLOCK", "log_blocked"), ("ALLOW", "log_allowed")):
            self.log_filter.addItem(tr(v), k)
        self.log_filter.currentIndexChanged.connect(self.render_logs)
        self.auto_chk = QCheckBox(tr("auto_refresh"))
        self.auto_chk.setChecked(True)
        self.auto_chk.toggled.connect(self.update_log_timer)
        blk = QPushButton("⛔  " + tr("btn_block_src"))
        blk.clicked.connect(self.block_selected_log_src)
        ref = QPushButton("⟳  " + tr("btn_refresh"))
        ref.clicked.connect(self.load_logs)
        for w in (self.log_search, self.log_filter, self.auto_chk, blk, ref):
            bar.addWidget(w, 1 if w is self.log_search else 0)
        lay.addLayout(bar)
        self.top_lbl = label("", "muted", wrap=True)
        lay.addWidget(self.top_lbl)
        self.log_table = make_table([tr("col_time"), tr("col_event"), tr("col_src"), tr("col_dst"),
                                     tr("col_proto"), tr("col_port"), tr("col_iface")], 2)
        self.log_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.log_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.log_table.customContextMenuRequested.connect(self.log_menu)
        lay.addWidget(self.log_table, 1)
        self.logs_empty = label(tr("logs_empty"), "muted", wrap=True)
        self.logs_empty.setAlignment(Qt.AlignCenter)
        lay.addWidget(self.logs_empty)
        return page

    # --- console
    def build_console(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)
        lay.addWidget(label(tr("nav_console"), "h1"))
        lay.addWidget(label(tr("console_help"), "muted", wrap=True))
        self.console = QPlainTextEdit()
        self.console.setReadOnly(True)
        self.console.setFont(QFont("monospace", 10))
        self.console.setPlainText("\n".join(self.console_lines))
        lay.addWidget(self.console, 1)
        clr = QPushButton(tr("btn_clear"))
        clr.clicked.connect(self.clear_console)
        lay.addWidget(clr, 0, Qt.AlignRight)
        return page

    # --- settings
    def build_settings(self):
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        body = QWidget()
        lay = QVBoxLayout(body)
        lay.setContentsMargins(0, 0, 6, 0)
        lay.setSpacing(16)
        lay.addWidget(label(tr("nav_settings"), "h1"))

        look = QGroupBox(tr("grp_appearance"))
        lf = QFormLayout(look)
        lf.setSpacing(10)
        self.lang_combo = QComboBox()
        for code, name in LANGUAGES.items():
            self.lang_combo.addItem(name, code)
        self.lang_combo.setCurrentIndex(max(0, self.lang_combo.findData(self.settings.value("lang", "en"))))
        self.lang_combo.activated.connect(self.on_language)
        lf.addRow(tr("f_language"), self.lang_combo)
        self.theme_combo = QComboBox()
        for k in ("auto", "light", "dark"):
            self.theme_combo.addItem(tr("theme_" + k), k)
        self.theme_combo.setCurrentIndex(max(0, self.theme_combo.findData(self.settings.value("theme", "auto"))))
        self.theme_combo.activated.connect(self.on_theme)
        lf.addRow(tr("f_theme"), self.theme_combo)
        lay.addWidget(look)

        bk = QGroupBox(tr("grp_backup"))
        bl = QVBoxLayout(bk)
        bl.addWidget(label(tr("backup_help"), "muted", wrap=True))
        r = QHBoxLayout()
        ex = QPushButton("⬆  " + tr("btn_export"))
        ex.clicked.connect(self.export_rules)
        im = QPushButton("⬇  " + tr("btn_import"))
        im.clicked.connect(self.import_rules)
        r.addWidget(ex)
        r.addWidget(im)
        r.addStretch()
        bl.addLayout(r)
        lay.addWidget(bk)

        dz = QGroupBox(tr("grp_danger"))
        dl = QVBoxLayout(dz)
        dl.addWidget(label(tr("reset_help"), "muted", wrap=True))
        rb = QPushButton("⚠  " + tr("btn_reset"))
        rb.setObjectName("danger")
        rb.clicked.connect(self.reset_firewall)
        dl.addWidget(rb, 0, Qt.AlignLeft)
        lay.addWidget(dz)

        about = QGroupBox(tr("grp_about"))
        al = QVBoxLayout(about)
        al.addWidget(label(f"<b>HelUfw</b> v{core.VERSION} — {tr('app_subtitle')}<br>"
                           f"{tr('about_text')}<br><br>© Helwan Linux — GPL-3.0", None, wrap=True))
        lay.addWidget(about)
        lay.addStretch()
        scroll.setWidget(body)
        return scroll

    # ------------------------------------------------------------ plumbing
    def toast(self, text, kind="ok"):
        self.toast_lbl.setProperty("kind", kind)
        self.toast_lbl.style().unpolish(self.toast_lbl)
        self.toast_lbl.style().polish(self.toast_lbl)
        self.toast_lbl.setText(text)
        self.toast_lbl.show()
        self.toast_timer.start(5000 if kind == "err" else 3500)

    def _log_result(self, res):
        stamp = datetime.now().strftime("%H:%M:%S")
        mark = "✓" if res.get("ok") else "✗"
        for cmd in res.get("cmds", []):
            self.console_lines.append(f"[{stamp}] {mark} {cmd}")
        if not res.get("ok") and res.get("error"):
            self.console_lines.append(f"[{stamp}]   ↳ {str(res['error'])[:300]}")
        self.console_lines = self.console_lines[-500:]
        if hasattr(self, "console") and self.console is not None:
            try:
                self.console.setPlainText("\n".join(self.console_lines))
                sb = self.console.verticalScrollBar()
                sb.setValue(sb.maximum())
            except RuntimeError:
                pass

    def clear_console(self):
        self.console_lines = []
        self.console.clear()

    def confirm(self, title, text, danger=False, checkbox=None):
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Warning if danger else QMessageBox.Question)
        box.setWindowTitle(title)
        box.setText(text)
        yes = box.addButton(tr("btn_yes"), QMessageBox.AcceptRole)
        box.addButton(tr("btn_cancel"), QMessageBox.RejectRole)
        box.setDefaultButton(box.buttons()[-1])
        cb = None
        if checkbox:
            cb = QCheckBox(checkbox)
            box.setCheckBox(cb)
        box.exec_()
        ok = box.clickedButton() is yes
        return (ok, cb.isChecked()) if checkbox else ok

    def run_op(self, op, ok_msg=None, refresh=True, after=None, **params):
        QApplication.setOverrideCursor(Qt.BusyCursor)

        def done(res):
            QApplication.restoreOverrideCursor()
            if res.get("ok"):
                if ok_msg:
                    self.toast(ok_msg, "ok")
                if refresh:
                    self.refresh_all()
                if after:
                    after(res)
            else:
                self.toast(error_text(res), "err")
                QMessageBox.warning(self, tr("err_title"), error_text(res))
                if refresh:
                    self.refresh_all()
        self.api.call(op, done, **params)

    # ----------------------------------------------------------- connection
    def connect_now(self):
        if self.connected:
            return
        self.connect_btn.setEnabled(False)
        self.connect_msg.setText(tr("connect_wait"))

        def done(res):
            self.connect_btn.setEnabled(True)
            if res.get("ok"):
                self.connected = True
                self.root_stack.setCurrentIndex(1)
                self.refresh_all()
                self.api.call("apps", self._got_apps)
            else:
                self.connect_msg.setText(error_text(res) + "\n\n" + tr("connect_msg"))
        self.api.submit(self.client.start, done)

    def _got_apps(self, res):
        self.apps = res.get("data") or [] if res.get("ok") else []

    def refresh_all(self):
        if not self.connected:
            return

        def got_snapshot(res):
            if not res.get("ok"):
                if res.get("error") == "disconnected":
                    self.connected = False
                    self.root_stack.setCurrentIndex(0)
                    self.connect_msg.setText(tr("err_disconnected"))
                else:
                    self.toast(error_text(res), "err")
                return
            d = res["data"]
            self.info = core.parse_verbose(d["verbose"])
            self.rules = core.parse_numbered(d["numbered"])
            self.added_lines = core.parse_show_added(d["added"])
            self.api.call("ports", got_ports)

        def got_ports(res):
            self.ports = core.parse_ss(res["data"]) if res.get("ok") else []
            self.audit_score, self.audit = core.security_audit(self.info, self.rules, self.ports)
            self.render_all()
        self.api.call("snapshot", got_snapshot)

    # -------------------------------------------------------------- render
    def render_all(self):
        self.render_dashboard()
        self.render_rules()
        self.render_ports()

    def render_dashboard(self):
        p = self.palette_dict()
        active = bool(self.info.get("active"))
        self.power.setProperty("on", active)
        self.power.style().unpolish(self.power)
        self.power.style().polish(self.power)
        self.side_pill.setText(tr("pill_on") if active else tr("pill_off"))
        self.side_pill.setProperty("on", active)
        self.side_pill.style().unpolish(self.side_pill)
        self.side_pill.style().polish(self.side_pill)
        self.hero_title.setText(tr("fw_active") if active else tr("fw_inactive"))
        self.hero_sub.setText(tr("fw_active_sub") if active else tr("fw_inactive_sub"))

        score = self.audit_score
        color = p["ok"] if score >= 80 else p["warn"] if score >= 50 else p["bad"]
        self.ring.set_score(score, color, p["border"], p["text"])

        v4 = [r for r in self.rules if not r["v6"]] or self.rules
        self.stat_vals["total"].setText(str(len(v4)))
        self.stat_vals["allow"].setText(str(sum(1 for r in v4 if r["verb"] in ("ALLOW", "LIMIT"))))
        self.stat_vals["deny"].setText(str(sum(1 for r in v4 if r["verb"] in ("DENY", "REJECT"))))
        self.stat_vals["exposed"].setText(str(sum(1 for x in self.ports if x["exposed"])))

        for d, cb in self.pol_combos.items():
            cb.setCurrentIndex(max(0, cb.findData(self.info.get("defaults", {}).get(d, "disabled"))))
        self.log_combo.setCurrentIndex(max(0, self.log_combo.findData(self.info.get("logging", "off"))))

        while self.audit_lay.count():
            w = self.audit_lay.takeAt(0).widget()
            if w:
                w.deleteLater()
        icons = {"ok": ("✅", p["ok"]), "warn": ("⚠️", p["warn"]), "bad": ("❌", p["bad"])}
        for f in self.audit:
            row = QWidget()
            rl = QHBoxLayout(row)
            rl.setContentsMargins(0, 0, 0, 0)
            ic, col = icons[f["level"]]
            rl.addWidget(label(ic))
            t = label(tr(f["key"], **f["args"]), None, wrap=True)
            rl.addWidget(t, 1)
            if f["fix"]:
                b = QPushButton(tr("btn_fix"))
                b.setObjectName("fix")
                b.setCursor(Qt.PointingHandCursor)
                b.clicked.connect(lambda _c, fx=f["fix"]: self.apply_fix(fx))
                rl.addWidget(b)
            self.audit_lay.addWidget(row)

    def render_rules(self):
        t = self.rule_table
        t.setUpdatesEnabled(False)
        t.setRowCount(0)
        p = self.palette_dict()
        colors = {"ALLOW": p["ok"], "LIMIT": p["warn"], "DENY": p["bad"], "REJECT": p["bad"]}
        for r in self.rules:
            row = t.rowCount()
            t.insertRow(row)
            col = colors.get(r["verb"], p["text"])
            t.setItem(row, 0, table_item(r["num"], p["muted"], data=r["num"]))
            label_txt = tr("verb_" + r["verb"].lower())
            if r["dir"] in ("IN", "OUT"):
                label_txt += "  ·  " + tr("dir_" + r["dir"].lower())
            t.setItem(row, 1, table_item(label_txt, col, bold=True))
            t.setItem(row, 2, table_item(r["to"]))
            t.setItem(row, 3, table_item(r["from"]))
            t.setItem(row, 4, table_item(r["comment"], p["muted"]))
            t.item(row, 1).setData(Qt.UserRole, r["verb"])
        t.setUpdatesEnabled(True)
        self.rules_empty.setVisible(not self.rules)
        t.setVisible(bool(self.rules))
        self.apply_rule_filter()
        self.del_btn.setEnabled(False)

    def apply_rule_filter(self, *_):
        q = self.rule_search.text().strip().lower()
        flt = self.rule_filter.currentData()
        shown = 0
        for row in range(self.rule_table.rowCount()):
            verb = self.rule_table.item(row, 1).data(Qt.UserRole)
            text = " ".join(self.rule_table.item(row, c).text().lower() for c in (0, 2, 3, 4))
            ok = (not q or q in text) and (flt == "all" or (flt == "allow" and verb == "ALLOW")
                                          or (flt == "deny" and verb in ("DENY", "REJECT"))
                                          or (flt == "limit" and verb == "LIMIT"))
            self.rule_table.setRowHidden(row, not ok)
            shown += 1 if ok else 0
        self.rules_count.setText(tr("rules_shown", shown=shown, total=len(self.rules)))

    def render_ports(self):
        t = self.port_table
        t.setRowCount(0)
        p = self.palette_dict()
        names = {"allow": ("fw_allowed", p["ok"]), "limit": ("fw_limited", p["warn"]),
                 "deny": ("fw_blocked", p["bad"]), "": ("fw_none", p["muted"])}
        for x in self.ports:
            row = t.rowCount()
            t.insertRow(row)
            verdict = core.port_verdict(self.rules, x["port"], x["proto"])
            key, col = names[verdict]
            t.setItem(row, 0, table_item(x["port"], bold=True, data=x))
            t.setItem(row, 1, table_item(x["proto"].upper()))
            t.setItem(row, 2, table_item(x["addr"]))
            t.setItem(row, 3, table_item(x["proc"] or "—"))
            t.setItem(row, 4, table_item(tr("exp_public") if x["exposed"] else tr("exp_local"),
                                         p["warn"] if x["exposed"] else p["ok"], bold=True))
            t.setItem(row, 5, table_item(tr(key), col, bold=True))

    def render_logs(self, *_):
        flt = self.log_filter.currentData()
        q = self.log_search.text().strip().lower()
        rows = [e for e in self.log_entries if (flt == "all" or e["action"] == flt)
                and (not q or q in " ".join(str(v) for v in e.values()).lower())]
        rows = rows[-500:][::-1]
        t = self.log_table
        t.setUpdatesEnabled(False)
        t.setRowCount(0)
        p = self.palette_dict()
        for e in rows:
            row = t.rowCount()
            t.insertRow(row)
            col = p["bad"] if e["action"] == "BLOCK" else p["ok"] if e["action"] == "ALLOW" else p["warn"]
            t.setItem(row, 0, table_item(e["time"], p["muted"]))
            t.setItem(row, 1, table_item(e["action"], col, bold=True, data=e))
            t.setItem(row, 2, table_item(e["src"]))
            t.setItem(row, 3, table_item(e["dst"]))
            t.setItem(row, 4, table_item(e["proto"]))
            t.setItem(row, 5, table_item(e["dport"]))
            t.setItem(row, 6, table_item(e["iface"], p["muted"]))
        t.setUpdatesEnabled(True)
        self.logs_empty.setVisible(not self.log_entries)
        t.setVisible(bool(self.log_entries))
        top = core.top_sources(self.log_entries)
        self.top_lbl.setText(tr("top_sources") + "  " + "   •   ".join(f"{ip} ({n})" for ip, n in top) if top else "")

    # ------------------------------------------------------------- actions
    def ssh_risk(self):
        ssh_listening = any(x["port"] == 22 and x["proto"] == "tcp" and x["exposed"] for x in self.ports)
        return ssh_listening and core.port_verdict(self.rules, 22, "tcp") not in ("allow", "limit")

    def toggle_firewall(self):
        active = bool(self.info.get("active"))
        if active:
            if not self.confirm(tr("dlg_disable"), tr("confirm_disable"), danger=True):
                return
        elif self.ssh_risk() and self.info.get("defaults", {}).get("incoming") != "allow":
            if not self.confirm(tr("dlg_enable"), tr("confirm_ssh_risk"), danger=True):
                return
        self.run_op("set_enabled", tr("ok_disabled") if active else tr("ok_enabled"), enabled=not active)

    def on_policy(self, direction):
        pol = self.pol_combos[direction].currentData()
        if pol == "disabled":
            self.render_dashboard()
            return
        if direction == "incoming" and pol != "allow" and self.info.get("active") and self.ssh_risk():
            if not self.confirm(tr("dlg_policy"), tr("confirm_ssh_risk"), danger=True):
                self.render_dashboard()
                return
        self.run_op("default", tr("ok_policy"), policy=pol, direction=direction)

    def on_logging(self):
        self.run_op("logging", tr("ok_logging"), level=self.log_combo.currentData())

    def apply_fix(self, fix):
        if fix["op"] == "set_enabled":
            self.toggle_firewall()
            return
        params = {k: v for k, v in fix.items() if k != "op"}
        self.run_op(fix["op"], tr("ok_fixed"), **params)

    def open_rule_dialog(self, prefill=None):
        try:
            ifaces = sorted(os.listdir("/sys/class/net"))
        except OSError:
            ifaces = []
        dlg = RuleDialog(self, self.apps, ifaces, prefill, max_pos=len(self.rules))
        if dlg.exec_() == QDialog.Accepted:
            self.run_op("rule_add", tr("ok_rule_added"), spec=dlg.spec())

    def block_ip(self, ip=None):
        if not isinstance(ip, str):
            ip, ok = QInputDialog.getText(self, tr("btn_block_ip"), tr("block_ip_prompt"))
            if not ok:
                return
        try:
            spec = {"action": "deny", "src": ip, "insert": 1 if self.rules else None,
                    "comment": f"Blocked {datetime.now():%Y-%m-%d}"}
            if core.validate_addr(ip) == "any":
                raise core.ValidationError("err_addr")
            core.build_rule_argv(spec)
        except core.ValidationError as e:
            QMessageBox.warning(self, tr("err_title"), f"{tr(e.key)}  {e.detail}")
            return
        self.run_op("rule_add", tr("ok_blocked", ip=ip), spec=spec)

    def selected_rule_numbers(self):
        rows = {i.row() for i in self.rule_table.selectionModel().selectedRows()}
        return sorted(self.rule_table.item(r, 0).data(Qt.UserRole) for r in rows)

    def delete_selected(self):
        nums = set(self.selected_rule_numbers())
        if not nums:
            return
        for n in list(nums):
            nums.update(core.twin_numbers(self.rules, n))
        by_num = {r["num"]: r for r in self.rules}
        lines = [f"#{n}  {by_num[n]['to']}  ←  {by_num[n]['from']}" for n in sorted(nums) if n in by_num]
        shown = "\n".join(lines[:8]) + ("\n…" if len(lines) > 8 else "")
        if self.confirm(tr("dlg_delete"), tr("confirm_delete", n=len(nums)) + "\n\n" + shown, danger=True):
            self.run_op("rule_delete", tr("ok_deleted", n=len(nums)), numbers=sorted(nums))

    def rule_menu(self, pos):
        if not self.selected_rule_numbers():
            return
        m = QMenu(self)
        m.addAction("🗑  " + tr("btn_delete"), self.delete_selected)
        m.addAction("📋  " + tr("ctx_copy"), self.copy_selected_rules)
        m.exec_(self.rule_table.viewport().mapToGlobal(pos))

    def copy_selected_rules(self):
        by_num = {r["num"]: r for r in self.rules}
        text = "\n".join(f"{by_num[n]['to']}  {by_num[n]['action']}  {by_num[n]['from']}"
                         for n in self.selected_rule_numbers() if n in by_num)
        QGuiApplication.clipboard().setText(text)
        self.toast(tr("ok_copied"), "info")

    def rule_from_port(self, action):
        rows = self.port_table.selectionModel().selectedRows()
        if not rows:
            return
        x = self.port_table.item(rows[0].row(), 0).data(Qt.UserRole)
        self.open_rule_dialog({"action": action, "proto": x["proto"], "dport": str(x["port"]),
                               "comment": x["proc"]})

    # --- ports / logs loading
    def load_ports(self):
        if not self.connected:
            return

        def done(res):
            self.ports = core.parse_ss(res["data"]) if res.get("ok") else []
            self.render_ports()
        self.api.call("ports", done)

    def load_logs(self):
        if not self.connected:
            return

        def done(res):
            if res.get("ok"):
                self.log_entries = [e for e in map(core.parse_log_line, (res["data"] or "").splitlines()) if e]
                self.render_logs()
        self.api.call("logs", done, n=600)

    def update_log_timer(self, *_):
        self.log_timer.stop()
        if self.connected and self.stack.currentIndex() == 3 and self.auto_chk.isChecked():
            self.log_timer.start(4000)

    def _selected_log_entry(self):
        rows = self.log_table.selectionModel().selectedRows()
        return self.log_table.item(rows[0].row(), 1).data(Qt.UserRole) if rows else None

    def block_selected_log_src(self):
        e = self._selected_log_entry()
        if e and e["src"]:
            self.block_ip(e["src"])
        else:
            self.toast(tr("select_log_first"), "info")

    def log_menu(self, pos):
        e = self._selected_log_entry()
        if not e or not e["src"]:
            return
        m = QMenu(self)
        m.addAction("⛔  " + tr("btn_block_src") + f"  ({e['src']})", lambda: self.block_ip(e["src"]))
        m.exec_(self.log_table.viewport().mapToGlobal(pos))

    # --- settings actions
    def on_language(self):
        code = self.lang_combo.currentData()
        self.settings.setValue("lang", code)
        set_language(code)
        self.setWindowTitle("HelUfw — " + tr("app_subtitle"))
        self.build_ui()
        self.nav.setCurrentRow(5)  # stay on the settings page

    def on_theme(self):
        self.settings.setValue("theme", self.theme_combo.currentData())
        self.setStyleSheet(build_qss(self.palette_dict()))
        if self.connected:
            self.render_all()

    def export_rules(self):
        default = f"helufw-backup-{datetime.now():%Y%m%d}.ufwrules"
        path, _ = QFileDialog.getSaveFileName(self, tr("btn_export"), default, "HelUfw (*.ufwrules);;Text (*.txt)")
        if not path:
            return
        lines = [f"# HelUfw backup {datetime.now():%Y-%m-%d %H:%M}", f"# HelUfw v{core.VERSION}"]
        for d, pol in self.info.get("defaults", {}).items():
            if pol in core.POLICIES:
                lines.append(f"ufw default {pol} {d}")
        if self.info.get("logging", "off") != "off":
            lines.append(f"ufw logging {self.info['logging']}")
        lines += self.added_lines
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            self.toast(tr("ok_exported", n=len(self.added_lines)), "ok")
        except OSError as e:
            QMessageBox.warning(self, tr("err_title"), str(e))

    def import_rules(self):
        path, _ = QFileDialog.getOpenFileName(self, tr("btn_import"), "", "HelUfw (*.ufwrules *.txt);;All (*)")
        if not path:
            return
        try:
            with open(path, encoding="utf-8") as f:
                raw = f.read(2_000_000).splitlines()
        except OSError as e:
            QMessageBox.warning(self, tr("err_title"), str(e))
            return
        items, bad = [], 0
        for line in raw:
            try:
                r = core.parse_import_line(line)
            except core.ValidationError:
                bad += 1
                continue
            if r is None:
                continue
            if r[0] == "rule":
                items.append({"kind": "rule", "spec": r[1]})
            elif r[0] == "default":
                items.append({"kind": "default", "policy": r[1], "direction": r[2]})
            else:
                items.append({"kind": "logging", "level": r[1]})
        if not items:
            QMessageBox.information(self, tr("btn_import"), tr("import_nothing"))
            return
        ok, replace = self.confirm(tr("btn_import"), tr("import_confirm", n=len(items), bad=bad),
                                   checkbox=tr("import_replace"))
        if not ok:
            return
        was_active = bool(self.info.get("active"))

        def do_import(_res=None):
            def finished(res):
                d = res["data"]
                self.toast(tr("import_done", done=d["done"], failed=len(d["failed"])),
                           "ok" if not d["failed"] else "err")
                if replace and was_active:
                    self.run_op("set_enabled", None, enabled=True)
            self.run_op("import", None, after=finished, items=items)

        if replace:
            self.run_op("reset", None, refresh=False, after=do_import)
        else:
            do_import()

    def reset_firewall(self):
        text, ok = QInputDialog.getText(self, tr("btn_reset"), tr("reset_prompt"))
        if ok and text.strip() == "RESET":
            self.run_op("reset", tr("ok_reset"))

    def closeEvent(self, ev):
        self.log_timer.stop()
        try:
            self.client.close()
        finally:
            super().closeEvent(ev)
