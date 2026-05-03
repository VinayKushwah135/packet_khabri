"""
PacketKhabri - Packet Sniffer Engine
Captures live packets using Scapy in promiscuous mode.
Runs in a background daemon thread and feeds a shared queue.
"""

import threading
import queue
import time
import platform
import logging
import socket

logger = logging.getLogger("PacketKhabri.Sniffer")

# ──────────────────────────────────────────────
# Try to import Scapy; gracefully fall back so
# the UI can still launch even without root/Npcap
# ──────────────────────────────────────────────
try:
    from scapy.all import (
        sniff, ARP, DNS, DNSQR, DNSRR,
        DHCP, Ether, IP, UDP, TCP, BOOTP,
        get_if_list, conf
    )
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    logger.warning("Scapy not available – running in simulation mode.")


class PacketSniffer:
    """
    Wraps Scapy's sniff() in a daemon thread.

    Parameters
    ----------
    packet_queue : queue.Queue
        Shared queue; detected events are pushed here for the UI to consume.
    iface : str | None
        Network interface to listen on (None = Scapy default).
    """

    def __init__(self, packet_queue: queue.Queue, iface: str = None):
        self.packet_queue = packet_queue
        self.iface = iface
        self.running = False
        self._thread: threading.Thread | None = None
        self._stats = {
            "total":  0,
            "arp":    0,
            "dns":    0,
            "dhcp":   0,
            "tcp":    0,
            "udp":    0,
            "other":  0,
        }

    # ── Public API ────────────────────────────

    def start(self):
        if self.running:
            return
        self.running = True
        self._thread = threading.Thread(
            target=self._sniff_loop,
            daemon=True,
            name="SnifferThread"
        )
        self._thread.start()
        logger.info("Sniffer started on interface: %s", self.iface or "default")

    def stop(self):
        self.running = False
        logger.info("Sniffer stop requested.")

    def get_stats(self) -> dict:
        return dict(self._stats)

    @staticmethod
    def list_interfaces() -> list[str]:
        """Return available network interfaces."""
        if SCAPY_AVAILABLE:
            return get_if_list()
        return ["eth0", "wlan0", "lo"]   # safe fallback

    # ── Internal ──────────────────────────────

    def _sniff_loop(self):
        """Main capture loop – runs until self.running is False."""
        if not SCAPY_AVAILABLE:
            logger.warning("Scapy unavailable – no live capture.")
            return

        try:
            sniff(
                iface=self.iface,
                prn=self._process_packet,
                store=False,
                stop_filter=lambda _p: not self.running,
                # Filter only protocols we care about for efficiency
                filter="arp or port 53 or port 67 or port 68",
            )
        except PermissionError:
            logger.error(
                "Permission denied. "
                "Run as root (Linux) or install Npcap (Windows)."
            )
            self._push({
                "type": "ERROR",
                "message": "Permission denied. Run as Administrator/root.",
                "timestamp": time.time(),
            })
        except Exception as exc:
            logger.error("Sniffer error: %s", exc)
            self._push({
                "type": "ERROR",
                "message": str(exc),
                "timestamp": time.time(),
            })

    def _process_packet(self, packet):
        """Called by Scapy for every captured packet."""
        self._stats["total"] += 1
        info = self._extract_info(packet)
        if info:
            self._push(info)

    def _extract_info(self, packet) -> dict | None:
        """Parse a raw Scapy packet into a clean dictionary."""
        info = {
            "timestamp": time.time(),
            "type": "UNKNOWN",
            "src_mac": None,
            "dst_mac": None,
            "src_ip":  None,
            "dst_ip":  None,
            "details": {},
            "raw":     packet,          # kept for future deep inspection
        }

        # ── Layer 2 ──────────────────────────
        if packet.haslayer(Ether):
            info["src_mac"] = packet[Ether].src
            info["dst_mac"] = packet[Ether].dst

        # ── Layer 3 ──────────────────────────
        if packet.haslayer(IP):
            info["src_ip"] = packet[IP].src
            info["dst_ip"] = packet[IP].dst

        # ── ARP ──────────────────────────────
        if packet.haslayer(ARP):
            self._stats["arp"] += 1
            info["type"] = "ARP"
            arp = packet[ARP]
            info["details"] = {
                "op":    "request" if arp.op == 1 else "reply",
                "hwsrc": arp.hwsrc,
                "psrc":  arp.psrc,
                "hwdst": arp.hwdst,
                "pdst":  arp.pdst,
            }
            return info

        # ── DNS ──────────────────────────────
        if packet.haslayer(DNS):
            self._stats["dns"] += 1
            info["type"] = "DNS"
            details = {"qname": "", "answers": [], "is_response": False}
            if packet.haslayer(DNSQR):
                try:
                    details["qname"] = packet[DNSQR].qname.decode().rstrip(".")
                except Exception:
                    details["qname"] = str(packet[DNSQR].qname)
            dns = packet[DNS]
            details["is_response"] = bool(dns.qr)
            if dns.qr and dns.ancount > 0:
                rr = dns.an
                while rr and rr.type != 0:
                    try:
                        details["answers"].append(str(rr.rdata))
                    except Exception:
                        pass
                    rr = rr.payload if hasattr(rr, "payload") else None
            info["details"] = details
            return info

        # ── DHCP ─────────────────────────────
        if packet.haslayer(DHCP):
            self._stats["dhcp"] += 1
            info["type"] = "DHCP"
            dhcp_options = {}
            try:
                for opt in packet[DHCP].options:
                    if isinstance(opt, tuple):
                        dhcp_options[opt[0]] = opt[1]
            except Exception:
                pass
            info["details"] = {
                "msg_type": dhcp_options.get("message-type", 0),
                "options":  dhcp_options,
            }
            # Also capture BOOTP chaddr (client MAC)
            if packet.haslayer(BOOTP):
                info["details"]["chaddr"] = packet[BOOTP].chaddr.hex()
            return info

        # ── TCP / UDP (lightweight logging) ──
        if packet.haslayer(TCP):
            self._stats["tcp"] += 1
            info["type"] = "TCP"
            return info
        if packet.haslayer(UDP):
            self._stats["udp"] += 1
            info["type"] = "UDP"
            return info

        self._stats["other"] += 1
        return info

    def _push(self, data: dict):
        """Non-blocking push to the shared queue."""
        try:
            self.packet_queue.put_nowait(data)
        except queue.Full:
            pass   # Drop oldest packet if UI is slow – never block capture
