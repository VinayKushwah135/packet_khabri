"""
PacketKhabri – Dashboard UI
A dark-themed, professional NIDS dashboard built with PyQt5.

Layout (inspired by the reference design):
  ┌─ Sidebar ──┬─────────────────────────────────────────────────────────┐
  │  Logo      │  Header: status pill + controls                         │
  │  Nav items │  ── Stat Cards (Critical / High / Medium / Low) ───     │
  │            │  ┌── Live Packets ────┐  ┌── Active Alerts ─────────┐  │
  │            │  │  scrolling log     │  │  threat table            │  │
  │            │  └────────────────────┘  └──────────────────────────┘  │
  │            │  ── Footer: packet stats ──────────────────────────     │
  └────────────┴─────────────────────────────────────────────────────────┘
"""

import sys
import time
import queue
import threading
import platform
import logging
from datetime import datetime

from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QFrame, QScrollArea, QSizePolicy,
    QTableWidget, QTableWidgetItem, QHeaderView, QComboBox,
    QTextEdit, QSplitter, QSpacerItem, QGraphicsDropShadowEffect,
    QAbstractItemView, QStackedWidget,
)
from PyQt5.QtCore import (
    Qt, QTimer, pyqtSignal, QObject, QThread, QSize, QPropertyAnimation,
    QEasingCurve, QRect,
)
from PyQt5.QtGui import (
    QColor, QFont, QPainter, QPen, QBrush, QLinearGradient,
    QPixmap, QIcon, QPalette, QFontDatabase,
)

logger = logging.getLogger("PacketKhabri.UI")

# ── Colour palette ─────────────────────────────────────────────────────────────
C = {
    "bg":          "#0B0D1A",    # near-black navy
    "surface":     "#111428",    # card background
    "surface2":    "#161930",    # slightly lighter surface
    "border":      "#1E2240",    # subtle borders
    "accent":      "#7C3AED",    # vivid violet (primary)
    "accent2":     "#5B21B6",    # darker violet
    "accent_glow": "#A78BFA",    # lighter violet for glows
    "text":        "#E2E8F0",    # primary text
    "text_dim":    "#64748B",    # muted text
    "text_bright": "#F8FAFC",    # headings
    "safe":        "#10B981",    # emerald green
    "warn":        "#F59E0B",    # amber
    "danger":      "#EF4444",    # red
    "critical":    "#FF4D6A",    # hot pink-red
    "high":        "#F97316",    # orange
    "medium":      "#EAB308",    # yellow
    "low":         "#06B6D4",    # cyan
    "arp":         "#A855F7",    # purple for ARP
    "dns":         "#3B82F6",    # blue for DNS
    "dhcp":        "#EC4899",    # pink for DHCP
    "tcp":         "#6EE7B7",    # teal for TCP
    "other":       "#94A3B8",    # slate for other
}

# ── Font sizes ─────────────────────────────────────────────────────────────────
F = {
    "xs":   9,
    "sm":  10,
    "md":  12,
    "lg":  14,
    "xl":  18,
    "2xl": 24,
    "3xl": 32,
}


# ══════════════════════════════════════════════════════════════════════════════
#  Signal bridge (thread-safe communication from backend → UI)
# ══════════════════════════════════════════════════════════════════════════════

class SignalBridge(QObject):
    """Emit signals from any thread; Qt routes them to the UI thread."""
    new_packet = pyqtSignal(dict)
    new_alert  = pyqtSignal(dict)
    stats_update = pyqtSignal(dict)


# ══════════════════════════════════════════════════════════════════════════════
#  Reusable styled widgets
# ══════════════════════════════════════════════════════════════════════════════

def _label(text: str, size: int = F["md"], color: str = C["text"],
           bold: bool = False, parent=None) -> QLabel:
    lbl = QLabel(text, parent)
    font = QFont("Consolas", size)
    font.setBold(bold)
    lbl.setFont(font)
    lbl.setStyleSheet(f"color: {color}; background: transparent;")
    return lbl


def _separator(horizontal: bool = True) -> QFrame:
    line = QFrame()
    line.setFrameShape(QFrame.HLine if horizontal else QFrame.VLine)
    line.setStyleSheet(f"color: {C['border']}; background-color: {C['border']};")
    line.setFixedHeight(1 if horizontal else 0)
    return line


class GlowButton(QPushButton):
    """Rounded violet button with hover glow effect."""

    def __init__(self, text: str, danger: bool = False, parent=None):
        super().__init__(text, parent)
        self._danger  = danger
        self._base_bg = C["danger"] if danger else C["accent"]
        self._hov_bg  = "#DC2626" if danger else C["accent_glow"]
        self._apply_style(False)
        self.setFixedHeight(38)
        self.setMinimumWidth(130)
        font = QFont("Consolas", F["md"])
        font.setBold(True)
        self.setFont(font)
        self.setCursor(Qt.PointingHandCursor)

    def _apply_style(self, hovered: bool):
        bg = self._hov_bg if hovered else self._base_bg
        self.setStyleSheet(f"""
            QPushButton {{
                background: {bg};
                color: {C['text_bright']};
                border: none;
                border-radius: 8px;
                padding: 6px 18px;
                letter-spacing: 0.5px;
            }}
        """)

    def enterEvent(self, e):
        self._apply_style(True)
        super().enterEvent(e)

    def leaveEvent(self, e):
        self._apply_style(False)
        super().leaveEvent(e)


class StatCard(QFrame):
    """
    Top stat card:  Icon | Label
                    Count  ▲ delta
    """

    def __init__(self, title: str, icon: str, color: str, parent=None):
        super().__init__(parent)
        self._color = color
        self._count = 0

        self.setObjectName("StatCard")
        self.setStyleSheet(f"""
            #StatCard {{
                background: qlineargradient(
                    x1:0, y1:0, x2:1, y2:1,
                    stop:0 {C['surface']}, stop:1 {C['surface2']}
                );
                border: 1px solid {C['border']};
                border-left: 3px solid {color};
                border-radius: 10px;
            }}
        """)
        self.setMinimumWidth(150)
        self.setMinimumHeight(100)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(4)

        # Row 1: icon + title
        row1 = QHBoxLayout()
        row1.setSpacing(8)
        icon_lbl = _label(icon, size=F["lg"], color=color)
        title_lbl = _label(title.upper(), size=F["xs"], color=C["text_dim"])
        title_lbl.setStyleSheet(f"color: {C['text_dim']}; letter-spacing: 1px; background: transparent;")
        row1.addWidget(icon_lbl)
        row1.addWidget(title_lbl)
        row1.addStretch()

        # Row 2: big number
        self._count_lbl = _label("0", size=F["3xl"], color=C["text_bright"], bold=True)

        # Row 3: "This session"
        self._sub_lbl = _label("This session", size=F["xs"], color=C["text_dim"])

        root.addLayout(row1)
        root.addWidget(self._count_lbl)
        root.addWidget(self._sub_lbl)

    def set_count(self, n: int):
        if n != self._count:
            self._count = n
            self._count_lbl.setText(str(n))
            self._count_lbl.setStyleSheet(
                f"color: {self._color if n > 0 else C['text_bright']};"
                f"background: transparent;"
            )


class PulsingDot(QWidget):
    """Animated status dot (green when safe, red when under attack)."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._safe  = True
        self._alpha = 255
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._pulse)
        self._timer.start(50)
        self._dir = -1
        self.setFixedSize(12, 12)

    def set_safe(self, safe: bool):
        self._safe = safe

    def _pulse(self):
        self._alpha += self._dir * 8
        if self._alpha <= 100:
            self._dir = 1
        elif self._alpha >= 255:
            self._dir = -1
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        color = QColor(C["safe"] if self._safe else C["danger"])
        color.setAlpha(self._alpha)
        p.setBrush(QBrush(color))
        p.setPen(Qt.NoPen)
        p.drawEllipse(1, 1, 10, 10)


class PacketRow(QWidget):
    """Single row in the live packet feed."""

    TYPE_COLORS = {
        "ARP":  C["arp"],
        "DNS":  C["dns"],
        "DHCP": C["dhcp"],
        "TCP":  C["tcp"],
        "UDP":  C["other"],
        "ERROR": C["critical"],
    }

    def __init__(self, pkt: dict, parent=None):
        super().__init__(parent)
        self.setFixedHeight(32)

        ts   = datetime.fromtimestamp(pkt["timestamp"]).strftime("%H:%M:%S")
        ptype = pkt.get("type", "?")
        src  = pkt.get("src_ip") or pkt.get("src_mac", "N/A") or "N/A"
        dst  = pkt.get("dst_ip", "N/A") or "N/A"
        detail = _summarise(pkt)
        color = self.TYPE_COLORS.get(ptype, C["other"])

        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 0, 10, 0)
        layout.setSpacing(12)

        ts_lbl = _label(ts, size=F["xs"], color=C["text_dim"])
        ts_lbl.setFixedWidth(65)

        badge = QLabel(ptype)
        badge.setFixedWidth(48)
        badge.setAlignment(Qt.AlignCenter)
        badge.setFont(QFont("Consolas", F["xs"], QFont.Bold))
        badge.setStyleSheet(f"""
            color: {color};
            background: {color}22;
            border: 1px solid {color}55;
            border-radius: 4px;
            padding: 1px 4px;
        """)

        src_lbl  = _label(src[:18],    size=F["xs"], color=C["text"])
        src_lbl.setFixedWidth(130)
        dst_lbl  = _label(dst[:18],    size=F["xs"], color=C["text_dim"])
        dst_lbl.setFixedWidth(130)
        det_lbl  = _label(detail[:60], size=F["xs"], color=C["text_dim"])

        layout.addWidget(ts_lbl)
        layout.addWidget(badge)
        layout.addWidget(src_lbl)
        layout.addWidget(dst_lbl)
        layout.addWidget(det_lbl, 1)

        self.setStyleSheet("background: transparent;")

        # Alternate row tinting
        self._tint = True   # set externally

    def set_tint(self, tint: bool):
        self._tint = tint
        if tint:
            self.setStyleSheet(f"background: {C['surface2']};")
        else:
            self.setStyleSheet("background: transparent;")


def _summarise(pkt: dict) -> str:
    """One-liner description of a packet."""
    d = pkt.get("details", {})
    ptype = pkt.get("type", "")
    if ptype == "ARP":
        return f"ARP {d.get('op','?')} {d.get('psrc','?')} → {d.get('pdst','?')}"
    if ptype == "DNS":
        answers = d.get("answers", [])
        suffix  = f"→ {', '.join(answers[:2])}" if answers else "(query)"
        return f"{d.get('qname', '?')} {suffix}"
    if ptype == "DHCP":
        names = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline",
                 5: "Ack", 6: "Nak", 7: "Release", 8: "Inform"}
        return f"DHCP {names.get(d.get('msg_type', 0), '?')}"
    if ptype == "ERROR":
        return pkt.get("message", "Error")
    return pkt.get("type", "Unknown")


# ══════════════════════════════════════════════════════════════════════════════
#  Main Window
# ══════════════════════════════════════════════════════════════════════════════

class PacketKhabriApp(QMainWindow):

    def __init__(self):
        super().__init__()
        self.setWindowTitle("PacketKhabri — Network Intrusion Detection")
        self.setMinimumSize(1200, 750)
        self.resize(1400, 850)

        # Shared queue (sniffer / simulator → UI)
        self.packet_queue  = queue.Queue(maxsize=2000)
        self.signal_bridge = SignalBridge()

        # Backend references (set when monitoring starts)
        self._sniffer   = None
        self._detector  = None
        self._simulator = None
        self._alert_logger = None
        self._monitoring = False

        # Alert & packet state
        self._alert_rows:  list[dict] = []
        self._packet_rows: list[PacketRow] = []
        self._max_packet_rows = 200
        self._row_tint = False

        # Stats
        self._pkt_stats  = {"total": 0, "arp": 0, "dns": 0, "dhcp": 0}
        self._alert_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

        self._apply_global_style()
        self._build_ui()

        # Connect signals (always runs on UI thread)
        self.signal_bridge.new_packet.connect(self._on_new_packet)
        self.signal_bridge.new_alert.connect(self._on_new_alert)

        # Poll the queue every 80 ms
        self._poll_timer = QTimer(self)
        self._poll_timer.timeout.connect(self._drain_queue)
        self._poll_timer.start(80)

        # Stats refresh every 1 s
        self._stats_timer = QTimer(self)
        self._stats_timer.timeout.connect(self._refresh_stats)
        self._stats_timer.start(1000)

        logger.info("UI initialised.")

    # ── Global stylesheet ──────────────────────────────────────────────────────

    def _apply_global_style(self):
        self.setStyleSheet(f"""
            QMainWindow, QWidget {{
                background-color: {C['bg']};
                color: {C['text']};
                font-family: Consolas, 'Courier New', monospace;
            }}
            QScrollBar:vertical {{
                background: {C['surface']};
                width: 6px;
                border-radius: 3px;
            }}
            QScrollBar::handle:vertical {{
                background: {C['border']};
                border-radius: 3px;
                min-height: 20px;
            }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
                height: 0;
            }}
            QScrollBar:horizontal {{
                background: {C['surface']};
                height: 6px;
            }}
            QScrollBar::handle:horizontal {{
                background: {C['border']};
                border-radius: 3px;
            }}
            QComboBox {{
                background: {C['surface2']};
                border: 1px solid {C['border']};
                border-radius: 6px;
                color: {C['text']};
                padding: 4px 10px;
                font-family: Consolas;
                font-size: 11px;
            }}
            QComboBox::drop-down {{ border: none; }}
            QComboBox QAbstractItemView {{
                background: {C['surface2']};
                color: {C['text']};
                selection-background-color: {C['accent']};
            }}
            QTableWidget {{
                background: transparent;
                border: none;
                gridline-color: {C['border']};
                color: {C['text']};
                font-family: Consolas;
                font-size: 11px;
            }}
            QHeaderView::section {{
                background: {C['surface']};
                color: {C['text_dim']};
                border: none;
                border-bottom: 1px solid {C['border']};
                padding: 6px 10px;
                font-size: 10px;
                letter-spacing: 1px;
                text-transform: uppercase;
                font-family: Consolas;
            }}
            QTableWidget::item {{
                padding: 4px 8px;
                border: none;
            }}
            QTableWidget::item:selected {{
                background: {C['accent']}33;
            }}
        """)

    # ── Build UI ───────────────────────────────────────────────────────────────

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        root.addWidget(self._build_sidebar())

        right = QVBoxLayout()
        right.setContentsMargins(24, 20, 24, 20)
        right.setSpacing(16)
        right.addWidget(self._build_header())
        right.addLayout(self._build_stat_cards())
        right.addWidget(self._build_main_panels(), 1)
        right.addWidget(self._build_footer())

        right_widget = QWidget()
        right_widget.setLayout(right)
        root.addWidget(right_widget, 1)

    # ── Sidebar ────────────────────────────────────────────────────────────────

    def _build_sidebar(self) -> QWidget:
        sidebar = QFrame()
        sidebar.setFixedWidth(220)
        sidebar.setStyleSheet(f"""
            background: {C['surface']};
            border-right: 1px solid {C['border']};
        """)
        v = QVBoxLayout(sidebar)
        v.setContentsMargins(0, 0, 0, 20)
        v.setSpacing(0)

        # Logo
        logo_frame = QFrame()
        logo_frame.setFixedHeight(70)
        logo_frame.setStyleSheet(f"background: {C['surface']}; border-bottom: 1px solid {C['border']};")
        logo_layout = QHBoxLayout(logo_frame)
        logo_layout.setContentsMargins(18, 0, 18, 0)

        dot = QFrame()
        dot.setFixedSize(32, 32)
        dot.setStyleSheet(f"""
            background: qlineargradient(x1:0,y1:0,x2:1,y2:1,
                stop:0 {C['accent']}, stop:1 {C['accent2']});
            border-radius: 10px;
        """)
        dot_layout = QVBoxLayout(dot)
        dot_layout.setContentsMargins(0, 0, 0, 0)
        dot_icon = QLabel("⬡")
        dot_icon.setAlignment(Qt.AlignCenter)
        dot_icon.setStyleSheet(f"color: white; font-size: 16px; background: transparent;")
        dot_layout.addWidget(dot_icon)

        logo_text = QVBoxLayout()
        logo_text.setSpacing(1)
        logo_title = _label("PacketKhabri", size=F["md"], color=C["text_bright"], bold=True)
        logo_sub   = _label("NIDS v1.0", size=F["xs"], color=C["text_dim"])
        logo_text.addWidget(logo_title)
        logo_text.addWidget(logo_sub)

        logo_layout.addWidget(dot)
        logo_layout.addSpacing(10)
        logo_layout.addLayout(logo_text)
        logo_layout.addStretch()
        v.addWidget(logo_frame)

        v.addSpacing(12)

        # Navigation items
        nav_items = [
            ("◈", "Dashboard",       True),
            ("◉", "Live Capture",    False),
            ("◎", "Threat Alerts",   False),
            ("◇", "IP Map",          False),
            ("◆", "Reports",         False),
            ("◌", "Settings",        False),
        ]
        for icon, label, active in nav_items:
            btn = self._nav_item(icon, label, active)
            v.addWidget(btn)

        v.addStretch()
        v.addWidget(_separator())
        v.addSpacing(10)

        # Interface selector
        iface_label = _label("  INTERFACE", size=F["xs"], color=C["text_dim"])
        iface_label.setStyleSheet(f"color: {C['text_dim']}; letter-spacing: 1.5px; background: transparent; padding: 0 16px;")
        v.addWidget(iface_label)
        v.addSpacing(4)

        self._iface_combo = QComboBox()
        self._iface_combo.setStyleSheet(f"""
            QComboBox {{
                background: {C['surface2']};
                border: 1px solid {C['border']};
                border-radius: 6px;
                color: {C['text']};
                padding: 4px 10px;
                margin: 0 14px;
                font-size: 11px;
            }}
        """)
        self._populate_interfaces()
        v.addWidget(self._iface_combo)
        v.addSpacing(10)

        # Mode selector
        mode_label = _label("  MODE", size=F["xs"], color=C["text_dim"])
        mode_label.setStyleSheet(f"color: {C['text_dim']}; letter-spacing: 1.5px; background: transparent; padding: 0 16px;")
        v.addWidget(mode_label)
        v.addSpacing(4)

        self._mode_combo = QComboBox()
        self._mode_combo.addItems(["🔴  Live Capture", "🎮  Demo / Simulation"])
        self._mode_combo.setStyleSheet(self._iface_combo.styleSheet())
        v.addWidget(self._mode_combo)

        return sidebar

    def _nav_item(self, icon: str, label: str, active: bool) -> QWidget:
        btn = QFrame()
        btn.setFixedHeight(42)
        if active:
            btn.setStyleSheet(f"""
                background: {C['accent']}22;
                border-left: 3px solid {C['accent']};
            """)
        else:
            btn.setStyleSheet("background: transparent; border-left: 3px solid transparent;")

        h = QHBoxLayout(btn)
        h.setContentsMargins(16, 0, 16, 0)
        h.setSpacing(12)

        icon_c = C["accent_glow"] if active else C["text_dim"]
        icon_lbl = _label(icon, size=F["md"], color=icon_c)
        text_lbl = _label(label, size=F["sm"], color=C["text"] if active else C["text_dim"])

        h.addWidget(icon_lbl)
        h.addWidget(text_lbl)
        h.addStretch()

        return btn

    def _populate_interfaces(self):
        self._iface_combo.addItem("auto (default)")
        try:
            from sniffer.packet_sniffer import PacketSniffer
            for iface in PacketSniffer.list_interfaces():
                self._iface_combo.addItem(iface)
        except Exception:
            for iface in ["eth0", "wlan0", "Wi-Fi", "lo"]:
                self._iface_combo.addItem(iface)

    # ── Header ─────────────────────────────────────────────────────────────────

    def _build_header(self) -> QWidget:
        frame = QFrame()
        frame.setStyleSheet("background: transparent;")
        h = QHBoxLayout(frame)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(16)

        # Page title
        v_title = QVBoxLayout()
        v_title.setSpacing(2)
        page_title = _label("Network Intrusion Detection", size=F["xl"],
                             color=C["text_bright"], bold=True)
        page_sub = _label("Real-time packet analysis • Zero-trust Wi-Fi monitoring",
                           size=F["sm"], color=C["text_dim"])
        v_title.addWidget(page_title)
        v_title.addWidget(page_sub)

        h.addLayout(v_title, 1)

        # Status pill
        self._status_frame = QFrame()
        self._status_frame.setFixedHeight(34)
        self._status_frame.setStyleSheet(f"""
            background: {C['safe']}22;
            border: 1px solid {C['safe']};
            border-radius: 17px;
            padding: 0 12px;
        """)
        pill_h = QHBoxLayout(self._status_frame)
        pill_h.setContentsMargins(12, 0, 14, 0)
        pill_h.setSpacing(8)

        self._pulse_dot = PulsingDot()
        self._status_lbl = _label("SAFE", size=F["sm"], color=C["safe"], bold=True)
        self._status_lbl.setStyleSheet(f"color: {C['safe']}; letter-spacing: 1.5px; background: transparent;")
        pill_h.addWidget(self._pulse_dot)
        pill_h.addWidget(self._status_lbl)

        h.addWidget(self._status_frame)

        # Start / Stop buttons
        self._start_btn = GlowButton("▶  Start Monitoring")
        self._start_btn.clicked.connect(self._start_monitoring)

        self._stop_btn = GlowButton("◼  Stop", danger=True)
        self._stop_btn.clicked.connect(self._stop_monitoring)
        self._stop_btn.setEnabled(False)

        h.addWidget(self._start_btn)
        h.addWidget(self._stop_btn)

        return frame

    # ── Stat Cards ─────────────────────────────────────────────────────────────

    def _build_stat_cards(self) -> QHBoxLayout:
        h = QHBoxLayout()
        h.setSpacing(14)

        self._card_critical = StatCard("Critical", "⛔", C["critical"])
        self._card_high     = StatCard("High",     "⚠", C["high"])
        self._card_medium   = StatCard("Medium",   "◎", C["medium"])
        self._card_low      = StatCard("Low",      "○", C["low"])

        for card in (self._card_critical, self._card_high,
                     self._card_medium, self._card_low):
            h.addWidget(card)

        return h

    # ── Main panels ────────────────────────────────────────────────────────────

    def _build_main_panels(self) -> QSplitter:
        splitter = QSplitter(Qt.Horizontal)
        splitter.setHandleWidth(2)
        splitter.setStyleSheet(f"QSplitter::handle {{ background: {C['border']}; }}")

        splitter.addWidget(self._build_packet_panel())
        splitter.addWidget(self._build_alert_panel())
        splitter.setSizes([560, 640])

        return splitter

    # ── Live Packet Panel ──────────────────────────────────────────────────────

    def _build_packet_panel(self) -> QFrame:
        frame = QFrame()
        frame.setObjectName("Panel")
        frame.setStyleSheet(f"""
            #Panel {{
                background: {C['surface']};
                border: 1px solid {C['border']};
                border-radius: 12px;
            }}
        """)
        v = QVBoxLayout(frame)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(0)

        # Panel header
        ph = QFrame()
        ph.setFixedHeight(46)
        ph.setStyleSheet(f"background: {C['surface2']}; border-radius: 12px 12px 0 0; border-bottom: 1px solid {C['border']};")
        ph_h = QHBoxLayout(ph)
        ph_h.setContentsMargins(16, 0, 16, 0)
        ph_h.addWidget(_label("◈  LIVE PACKET STREAM", size=F["sm"],
                               color=C["accent_glow"], bold=True))
        ph_h.addStretch()

        self._pkt_count_lbl = _label("0 packets", size=F["xs"], color=C["text_dim"])
        ph_h.addWidget(self._pkt_count_lbl)
        v.addWidget(ph)

        # Column headers
        ch = QFrame()
        ch.setFixedHeight(28)
        ch.setStyleSheet(f"background: {C['surface']}; border-bottom: 1px solid {C['border']};")
        ch_h = QHBoxLayout(ch)
        ch_h.setContentsMargins(10, 0, 10, 0)
        ch_h.setSpacing(12)
        for text, width in [("TIME", 65), ("TYPE", 48), ("SRC", 130), ("DST", 130), ("DETAIL", 0)]:
            lbl = _label(text, size=F["xs"], color=C["text_dim"])
            lbl.setStyleSheet(f"color: {C['text_dim']}; letter-spacing: 1px; background: transparent;")
            if width:
                lbl.setFixedWidth(width)
            ch_h.addWidget(lbl, 0 if width else 1)
        v.addWidget(ch)

        # Scrollable packet list
        self._pkt_scroll = QScrollArea()
        self._pkt_scroll.setWidgetResizable(True)
        self._pkt_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self._pkt_scroll.setStyleSheet("background: transparent; border: none;")

        self._pkt_container = QWidget()
        self._pkt_container.setStyleSheet("background: transparent;")
        self._pkt_layout = QVBoxLayout(self._pkt_container)
        self._pkt_layout.setContentsMargins(0, 0, 0, 0)
        self._pkt_layout.setSpacing(0)
        self._pkt_layout.addStretch()

        self._pkt_scroll.setWidget(self._pkt_container)
        v.addWidget(self._pkt_scroll, 1)

        return frame

    # ── Alert Panel ────────────────────────────────────────────────────────────

    def _build_alert_panel(self) -> QFrame:
        frame = QFrame()
        frame.setObjectName("AlertPanel")
        frame.setStyleSheet(f"""
            #AlertPanel {{
                background: {C['surface']};
                border: 1px solid {C['border']};
                border-radius: 12px;
            }}
        """)
        v = QVBoxLayout(frame)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(0)

        # Panel header
        ph = QFrame()
        ph.setFixedHeight(46)
        ph.setStyleSheet(f"background: {C['surface2']}; border-radius: 12px 12px 0 0; border-bottom: 1px solid {C['border']};")
        ph_h = QHBoxLayout(ph)
        ph_h.setContentsMargins(16, 0, 16, 0)
        ph_h.addWidget(_label("⚠  THREAT ALERTS", size=F["sm"], color=C["critical"], bold=True))
        ph_h.addStretch()

        self._alert_count_lbl = _label("0 threats", size=F["xs"], color=C["text_dim"])
        ph_h.addWidget(self._alert_count_lbl)
        v.addWidget(ph)

        # Alert table
        self._alert_table = QTableWidget(0, 5)
        self._alert_table.setHorizontalHeaderLabels(
            ["TIME", "SEVERITY", "ATTACK TYPE", "SRC IP / MAC", "DESCRIPTION"]
        )
        self._alert_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self._alert_table.horizontalHeader().setDefaultSectionSize(90)
        self._alert_table.verticalHeader().setVisible(False)
        self._alert_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self._alert_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self._alert_table.setShowGrid(False)
        self._alert_table.setAlternatingRowColors(False)
        self._alert_table.setStyleSheet(f"""
            QTableWidget {{
                background: transparent;
                color: {C['text']};
                font-size: 11px;
                border: none;
            }}
            QTableWidget::item {{
                padding: 6px 8px;
                border-bottom: 1px solid {C['border']};
            }}
            QTableWidget::item:selected {{
                background: {C['accent']}33;
            }}
        """)
        v.addWidget(self._alert_table, 1)

        # Log panel (expandable)
        log_header = QFrame()
        log_header.setFixedHeight(36)
        log_header.setStyleSheet(f"background: {C['surface2']}; border-top: 1px solid {C['border']};")
        lh_h = QHBoxLayout(log_header)
        lh_h.setContentsMargins(16, 0, 16, 0)
        lh_h.addWidget(_label("◌  SYSTEM LOG", size=F["xs"], color=C["text_dim"]))
        lh_h.addStretch()
        clear_btn = QPushButton("Clear")
        clear_btn.setFixedHeight(22)
        clear_btn.setStyleSheet(f"""
            QPushButton {{
                background: transparent;
                color: {C['text_dim']};
                border: 1px solid {C['border']};
                border-radius: 4px;
                padding: 0 8px;
                font-size: 10px;
            }}
            QPushButton:hover {{ color: {C['text']}; border-color: {C['accent']}; }}
        """)
        clear_btn.clicked.connect(self._clear_log)
        lh_h.addWidget(clear_btn)
        v.addWidget(log_header)

        self._log_view = QTextEdit()
        self._log_view.setReadOnly(True)
        self._log_view.setFixedHeight(110)
        self._log_view.setStyleSheet(f"""
            QTextEdit {{
                background: {C['bg']};
                color: {C['text_dim']};
                border: none;
                font-family: Consolas;
                font-size: 10px;
                padding: 8px;
            }}
        """)
        v.addWidget(self._log_view)

        return frame

    # ── Footer ─────────────────────────────────────────────────────────────────

    def _build_footer(self) -> QFrame:
        frame = QFrame()
        frame.setFixedHeight(36)
        frame.setStyleSheet(f"background: {C['surface']}; border-radius: 8px; border: 1px solid {C['border']};")
        h = QHBoxLayout(frame)
        h.setContentsMargins(16, 0, 16, 0)
        h.setSpacing(24)

        self._footer_labels: dict[str, QLabel] = {}
        for key, label in [
            ("total", "Packets: 0"),
            ("arp",   "ARP: 0"),
            ("dns",   "DNS: 0"),
            ("dhcp",  "DHCP: 0"),
            ("uptime","Uptime: 00:00"),
            ("os",    f"OS: {platform.system()}"),
        ]:
            lbl = _label(label, size=F["xs"], color=C["text_dim"])
            self._footer_labels[key] = lbl
            h.addWidget(lbl)

        h.addStretch()

        version = _label("PacketKhabri v1.0  •  Hackathon Edition", size=F["xs"], color=C["text_dim"])
        h.addWidget(version)

        return frame

    # ══════════════════════════════════════════════════════════════════════════
    #  Monitoring control
    # ══════════════════════════════════════════════════════════════════════════

    def _start_monitoring(self):
        if self._monitoring:
            return

        from detection.attack_detector import AttackDetector
        from utils.helpers import AlertLogger, privilege_warning

        # Check privileges
        warn = privilege_warning()
        demo_mode = self._mode_combo.currentIndex() == 1

        if warn and not demo_mode:
            self._log(f"⚠ {warn}", color=C["warn"])

        # Reset state
        self._alert_table.setRowCount(0)
        self._alert_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        self._pkt_stats    = {"total": 0, "arp": 0, "dns": 0, "dhcp": 0}
        self._packet_rows.clear()
        while self._pkt_layout.count() > 1:
            item = self._pkt_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        self._start_time = time.time()

        # Set up detector
        self._detector = AttackDetector(on_alert=self._on_alert_callback)

        if demo_mode:
            # ── Demo / simulation mode ──────────────────────────────────────
            from utils.simulator import AttackSimulator
            self._simulator = AttackSimulator(self.packet_queue)
            self._simulator.run_demo()
            self._log("🎮  Demo mode active. Running scripted attack sequence…", color=C["accent_glow"])
        else:
            # ── Live capture mode ───────────────────────────────────────────
            from sniffer.packet_sniffer import PacketSniffer
            iface_text = self._iface_combo.currentText()
            iface = None if "auto" in iface_text else iface_text
            self._sniffer = PacketSniffer(self.packet_queue, iface=iface)
            self._sniffer.start()
            self._log(f"▶ Live capture started on: {iface or 'default interface'}", color=C["safe"])

        # Set up alert logger
        try:
            from utils.helpers import AlertLogger
            self._alert_logger = AlertLogger()
        except Exception:
            self._alert_logger = None

        # Start polling
        self._monitoring = True
        self._start_btn.setEnabled(False)
        self._stop_btn.setEnabled(True)
        self._set_status(safe=True)

        # Detector runs in its own thread; receives packets from _drain_queue
        self._log("◈  PacketKhabri monitoring is ACTIVE", color=C["accent_glow"])

    def _stop_monitoring(self):
        if not self._monitoring:
            return

        if self._sniffer:
            self._sniffer.stop()
            self._sniffer = None

        if self._simulator:
            self._simulator.stop()
            self._simulator = None

        if self._alert_logger:
            self._alert_logger.close()
            self._alert_logger = None

        self._monitoring = False
        self._start_btn.setEnabled(True)
        self._stop_btn.setEnabled(False)
        self._set_status(safe=True)
        self._log("◼  Monitoring stopped.", color=C["text_dim"])

    # ══════════════════════════════════════════════════════════════════════════
    #  Queue polling & callbacks
    # ══════════════════════════════════════════════════════════════════════════

    def _drain_queue(self):
        """
        Pull up to 30 packets per tick from the shared queue.
        Runs detector on each packet, then emits UI signal.
        """
        if not self._monitoring:
            return

        for _ in range(30):
            try:
                pkt = self.packet_queue.get_nowait()
            except queue.Empty:
                break

            # Run detector (thread-safe; detector uses its own lock)
            if self._detector:
                self._detector.analyze(pkt)

            # Update local stats
            ptype = pkt.get("type", "")
            self._pkt_stats["total"] += 1
            if ptype in self._pkt_stats:
                self._pkt_stats[ptype] += 1

            # Emit to UI thread
            self.signal_bridge.new_packet.emit(pkt)

    def _on_alert_callback(self, alert: dict):
        """Called from any thread; safely emits to UI."""
        if self._alert_logger:
            try:
                self._alert_logger.write(alert)
            except Exception:
                pass
        self.signal_bridge.new_alert.emit(alert)

    # ══════════════════════════════════════════════════════════════════════════
    #  UI update slots (always on UI thread)
    # ══════════════════════════════════════════════════════════════════════════

    def _on_new_packet(self, pkt: dict):
        """Add one row to the live packet stream."""
        row = PacketRow(pkt)
        self._row_tint = not self._row_tint
        row.set_tint(self._row_tint)

        # Insert before the trailing stretch
        count = self._pkt_layout.count()
        self._pkt_layout.insertWidget(count - 1, row)
        self._packet_rows.append(row)

        # Cap to max rows
        while len(self._packet_rows) > self._max_packet_rows:
            old = self._packet_rows.pop(0)
            self._pkt_layout.removeWidget(old)
            old.deleteLater()

        # Auto-scroll
        sb = self._pkt_scroll.verticalScrollBar()
        sb.setValue(sb.maximum())

        self._pkt_count_lbl.setText(f"{self._pkt_stats['total']:,} packets")

    def _on_new_alert(self, alert: dict):
        """Add one row to the alert table and update status."""
        sev  = alert["severity"]
        self._alert_counts[sev] = self._alert_counts.get(sev, 0) + 1
        total_alerts = sum(self._alert_counts.values())
        self._alert_count_lbl.setText(f"{total_alerts} threat{'s' if total_alerts != 1 else ''}")

        # Insert at top of table
        self._alert_table.insertRow(0)

        ts_item   = QTableWidgetItem(datetime.fromtimestamp(alert["timestamp"]).strftime("%H:%M:%S"))
        sev_item  = QTableWidgetItem(sev)
        type_item = QTableWidgetItem(alert["attack_type"])
        src_item  = QTableWidgetItem(f"{alert['src_ip']} / {alert['src_mac'][:17]}")
        msg_item  = QTableWidgetItem(alert["message"][:120])

        sev_color = {
            "CRITICAL": C["critical"],
            "HIGH":     C["high"],
            "MEDIUM":   C["medium"],
            "LOW":      C["low"],
        }.get(sev, C["text"])

        sev_item.setForeground(QColor(sev_color))
        for col, item in enumerate([ts_item, sev_item, type_item, src_item, msg_item]):
            item.setFont(QFont("Consolas", F["xs"]))
            if sev in ("CRITICAL", "HIGH"):
                item.setBackground(QColor(C["critical"] + "18"))
            self._alert_table.setItem(0, col, item)
        self._alert_table.setRowHeight(0, 36)

        # Update status pill
        if sev == "CRITICAL":
            self._set_status(safe=False)
        elif sev == "HIGH" and self._pulse_dot._safe:
            self._set_status(safe=False)

        # Log line
        self._log(
            f"[{sev}] {alert['attack_type']} — {alert['message'][:80]}",
            color=sev_color
        )

    def _refresh_stats(self):
        """Refresh stat cards and footer every second."""
        self._card_critical.set_count(self._alert_counts.get("CRITICAL", 0))
        self._card_high.set_count(    self._alert_counts.get("HIGH",     0))
        self._card_medium.set_count(  self._alert_counts.get("MEDIUM",   0))
        self._card_low.set_count(     self._alert_counts.get("LOW",      0))

        # Footer counters
        self._footer_labels["total"].setText(f"Packets: {self._pkt_stats['total']:,}")
        self._footer_labels["arp"].setText(  f"ARP: {self._pkt_stats.get('arp', 0)}")
        self._footer_labels["dns"].setText(  f"DNS: {self._pkt_stats.get('dns', 0)}")
        self._footer_labels["dhcp"].setText( f"DHCP: {self._pkt_stats.get('dhcp', 0)}")

        if self._monitoring and hasattr(self, "_start_time"):
            elapsed = int(time.time() - self._start_time)
            m, s = divmod(elapsed, 60)
            self._footer_labels["uptime"].setText(f"Uptime: {m:02d}:{s:02d}")

    # ── Helpers ────────────────────────────────────────────────────────────────

    def _set_status(self, safe: bool):
        self._pulse_dot.set_safe(safe)
        if safe:
            self._status_lbl.setText("SAFE")
            self._status_lbl.setStyleSheet(f"color: {C['safe']}; letter-spacing: 1.5px; background: transparent;")
            self._status_frame.setStyleSheet(f"""
                background: {C['safe']}22;
                border: 1px solid {C['safe']};
                border-radius: 17px;
                padding: 0 12px;
            """)
        else:
            self._status_lbl.setText("UNDER ATTACK")
            self._status_lbl.setStyleSheet(f"color: {C['critical']}; letter-spacing: 1.5px; background: transparent;")
            self._status_frame.setStyleSheet(f"""
                background: {C['critical']}22;
                border: 1px solid {C['critical']};
                border-radius: 17px;
                padding: 0 12px;
            """)

    def _log(self, message: str, color: str = None):
        color = color or C["text_dim"]
        ts    = datetime.now().strftime("%H:%M:%S")
        self._log_view.append(
            f'<span style="color:{C["text_dim"]}">[{ts}]</span> '
            f'<span style="color:{color}">{message}</span>'
        )
        sb = self._log_view.verticalScrollBar()
        sb.setValue(sb.maximum())

    def _clear_log(self):
        self._log_view.clear()

    def closeEvent(self, event):
        self._stop_monitoring()
        super().closeEvent(event)


# ══════════════════════════════════════════════════════════════════════════════
#  Standalone test
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import logging
    logging.basicConfig(level=logging.DEBUG)
    app = QApplication(sys.argv)
    win = PacketKhabriApp()
    win.show()
    sys.exit(app.exec_())
