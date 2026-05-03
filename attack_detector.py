"""
PacketKhabri - Attack Detection Engine
Stateful analysis of packet stream to identify:
  • ARP Spoofing   – same IP mapped to multiple MACs
  • DNS Poisoning  – DNS responses with unexpected/mismatched IPs
  • DHCP Flooding  – burst of DHCP Discover/Request from many MACs
"""

import time
import logging
import threading
from collections import defaultdict, deque
from typing import Callable

logger = logging.getLogger("PacketKhabri.Detector")

# ── Severity constants ────────────────────────────────────────────────────────
SEV_CRITICAL = "CRITICAL"
SEV_HIGH     = "HIGH"
SEV_MEDIUM   = "MEDIUM"
SEV_LOW      = "LOW"

# ── DHCP message type codes ───────────────────────────────────────────────────
DHCP_DISCOVER = 1
DHCP_REQUEST  = 3

# ── Trusted DNS servers (expand as needed) ────────────────────────────────────
TRUSTED_DNS_SERVERS = {
    "8.8.8.8", "8.8.4.4",          # Google
    "1.1.1.1", "1.0.0.1",          # Cloudflare
    "9.9.9.9",                      # Quad9
    "208.67.222.222",               # OpenDNS
}


class AttackDetector:
    """
    Stateful rule engine.  Feed it parsed packet dicts from the sniffer;
    it calls ``on_alert(alert_dict)`` when an attack is confirmed.

    Parameters
    ----------
    on_alert : Callable[[dict], None]
        Callback invoked on every new alert (runs in the calling thread).
    arp_threshold     : int   – # of distinct MACs per IP before ARP alert
    dhcp_window       : float – time window (seconds) for DHCP flood check
    dhcp_threshold    : int   – # of DHCP Discover/Request in window = flood
    dns_trusted_only  : bool  – alert if DNS reply comes from untrusted server
    """

    def __init__(
        self,
        on_alert: Callable[[dict], None],
        arp_threshold:    int   = 2,
        dhcp_window:      float = 10.0,
        dhcp_threshold:   int   = 20,
        dns_trusted_only: bool  = True,
    ):
        self.on_alert = on_alert
        self._lock    = threading.Lock()

        # ── ARP state ──────────────────────────────────────────────────────
        self._arp_threshold = arp_threshold
        # ip → set of MACs seen claiming that IP
        self._arp_ip_to_macs: dict[str, set] = defaultdict(set)
        # ip → canonical MAC (first seen) used for gateway consistency check
        self._arp_first_mac:  dict[str, str] = {}

        # ── DNS state ──────────────────────────────────────────────────────
        self._dns_trusted_only = dns_trusted_only
        # domain → set of IPs seen in legitimate responses (first 3 unique)
        self._dns_known: dict[str, set] = defaultdict(set)
        # domain → set of IPs seen total (detect sudden new IPs)
        self._dns_history: dict[str, list] = defaultdict(list)

        # ── DHCP state ─────────────────────────────────────────────────────
        self._dhcp_window     = dhcp_window
        self._dhcp_threshold  = dhcp_threshold
        # Sliding window: deque of (timestamp, src_mac)
        self._dhcp_requests: deque = deque()
        # Track unique source MACs in window for spoofed-MAC detection
        self._dhcp_macs_seen: set = set()

        # ── Alert dedup cache ──────────────────────────────────────────────
        # key → last alert timestamp; prevents spam every packet
        self._alert_cache: dict[str, float] = {}
        self._alert_cooldown = 15.0  # seconds between identical alerts

        # ── Stats ──────────────────────────────────────────────────────────
        self.stats = {
            SEV_CRITICAL: 0,
            SEV_HIGH:     0,
            SEV_MEDIUM:   0,
            SEV_LOW:      0,
        }

    # ── Public API ────────────────────────────────────────────────────────────

    def analyze(self, pkt: dict):
        """Analyze one parsed packet dict from the sniffer."""
        ptype = pkt.get("type", "")
        with self._lock:
            if ptype == "ARP":
                self._check_arp(pkt)
            elif ptype == "DNS":
                self._check_dns(pkt)
            elif ptype == "DHCP":
                self._check_dhcp(pkt)

    def reset(self):
        """Clear all state (call when monitoring is restarted)."""
        with self._lock:
            self._arp_ip_to_macs.clear()
            self._arp_first_mac.clear()
            self._dns_known.clear()
            self._dns_history.clear()
            self._dhcp_requests.clear()
            self._dhcp_macs_seen.clear()
            self._alert_cache.clear()
            self.stats = {k: 0 for k in self.stats}

    # ── ARP Spoofing Detection ─────────────────────────────────────────────────

    def _check_arp(self, pkt: dict):
        """
        Detects gratuitous ARP and IP→MAC conflicts.

        ARP spoofing = attacker broadcasts fake ARP replies claiming
        their MAC owns a legitimate IP (usually the gateway).
        """
        d   = pkt.get("details", {})
        ip  = d.get("psrc", "")
        mac = d.get("hwsrc", "")

        if not ip or not mac or ip.startswith("0.") or ip == "0.0.0.0":
            return

        macs = self._arp_ip_to_macs[ip]
        macs.add(mac)

        # Record first-seen MAC as ground truth
        if ip not in self._arp_first_mac:
            self._arp_first_mac[ip] = mac
            return

        original_mac = self._arp_first_mac[ip]
        if mac == original_mac:
            return   # same MAC, all good

        # Multiple MACs claim same IP → Spoofing!
        if len(macs) >= self._arp_threshold:
            self._emit_alert(
                attack_type = "ARP Spoofing",
                severity    = SEV_CRITICAL,
                key         = f"arp:{ip}",
                message     = (
                    f"IP {ip} is being claimed by multiple MACs! "
                    f"Original: {original_mac} → Imposter: {mac}"
                ),
                src_ip  = pkt.get("src_ip", ip),
                src_mac = mac,
                dst_ip  = pkt.get("dst_ip"),
                details = {
                    "target_ip":    ip,
                    "original_mac": original_mac,
                    "attacker_mac": mac,
                    "all_macs":     list(macs),
                }
            )

    # ── DNS Poisoning Detection ────────────────────────────────────────────────

    def _check_dns(self, pkt: dict):
        """
        Detects DNS cache poisoning.

        Flags:
        • DNS response arriving from an untrusted source IP
        • A domain suddenly resolves to a NEW IP after being stable
        """
        d = pkt.get("details", {})
        if not d.get("is_response") or not d.get("answers"):
            return

        domain    = d.get("qname", "")
        answers   = d.get("answers", [])
        src_ip    = pkt.get("src_ip", "")

        if not domain or not answers:
            return

        # ── Check 1: Untrusted DNS server ────────────────────────────────
        if self._dns_trusted_only and src_ip not in TRUSTED_DNS_SERVERS:
            self._emit_alert(
                attack_type = "DNS Poisoning",
                severity    = SEV_HIGH,
                key         = f"dns:src:{src_ip}",
                message     = (
                    f"DNS response for '{domain}' from UNTRUSTED server {src_ip} "
                    f"→ {', '.join(answers)}"
                ),
                src_ip  = src_ip,
                src_mac = pkt.get("src_mac"),
                dst_ip  = pkt.get("dst_ip"),
                details = {
                    "domain":      domain,
                    "resolved_to": answers,
                    "from_server": src_ip,
                }
            )

        # ── Check 2: IP mismatch for previously stable domain ─────────────
        known = self._dns_known[domain]
        new_ips = [a for a in answers if a not in known]

        if known and new_ips:
            # Domain resolved to a new IP it hasn't used before
            self._emit_alert(
                attack_type = "DNS Poisoning",
                severity    = SEV_HIGH,
                key         = f"dns:mismatch:{domain}",
                message     = (
                    f"Domain '{domain}' suddenly resolved to NEW IP(s): "
                    f"{', '.join(new_ips)} (known: {', '.join(known)})"
                ),
                src_ip  = src_ip,
                src_mac = pkt.get("src_mac"),
                dst_ip  = pkt.get("dst_ip"),
                details = {
                    "domain":    domain,
                    "new_ips":   new_ips,
                    "known_ips": list(known),
                }
            )

        # Update known IPs (cap at 5 to prevent unbounded growth)
        for a in answers:
            if len(known) < 5:
                known.add(a)

    # ── DHCP Flood Detection ───────────────────────────────────────────────────

    def _check_dhcp(self, pkt: dict):
        """
        Detects DHCP starvation/flooding attacks.

        Attacker sends rapid DHCP Discover/Request from random MAC addresses
        to exhaust the DHCP pool, denying IPs to legitimate clients.
        """
        d        = pkt.get("details", {})
        msg_type = d.get("msg_type", 0)
        src_mac  = pkt.get("src_mac") or d.get("chaddr", "unknown")

        if msg_type not in (DHCP_DISCOVER, DHCP_REQUEST):
            return

        now = time.time()

        # Prune entries older than the window
        while self._dhcp_requests and (now - self._dhcp_requests[0][0]) > self._dhcp_window:
            old_ts, old_mac = self._dhcp_requests.popleft()
            # Don't remove from _dhcp_macs_seen – we only grow it per window
            pass

        self._dhcp_requests.append((now, src_mac))
        self._dhcp_macs_seen.add(src_mac)

        count        = len(self._dhcp_requests)
        unique_macs  = len(self._dhcp_macs_seen)

        if count >= self._dhcp_threshold:
            sev = SEV_CRITICAL if unique_macs > self._dhcp_threshold // 2 else SEV_HIGH
            self._emit_alert(
                attack_type = "DHCP Flooding",
                severity    = sev,
                key         = "dhcp:flood",
                message     = (
                    f"DHCP Flood detected! {count} requests in "
                    f"{self._dhcp_window:.0f}s from {unique_macs} unique MACs. "
                    "DHCP pool starvation in progress."
                ),
                src_ip  = pkt.get("src_ip", "0.0.0.0"),
                src_mac = src_mac,
                dst_ip  = "255.255.255.255",
                details = {
                    "requests_in_window": count,
                    "unique_macs":        unique_macs,
                    "window_seconds":     self._dhcp_window,
                }
            )

    # ── Alert Emitter ─────────────────────────────────────────────────────────

    def _emit_alert(
        self,
        attack_type: str,
        severity:    str,
        key:         str,
        message:     str,
        src_ip:      str  = None,
        src_mac:     str  = None,
        dst_ip:      str  = None,
        details:     dict = None,
    ):
        """Build an alert dict and pass it to the callback (with cooldown)."""
        now = time.time()
        last_seen = self._alert_cache.get(key, 0)

        if (now - last_seen) < self._alert_cooldown:
            return   # Suppress duplicate alert within cooldown window

        self._alert_cache[key] = now
        self.stats[severity] += 1

        alert = {
            "id":          f"{key}:{int(now)}",
            "timestamp":   now,
            "attack_type": attack_type,
            "severity":    severity,
            "message":     message,
            "src_ip":      src_ip  or "N/A",
            "src_mac":     src_mac or "N/A",
            "dst_ip":      dst_ip  or "N/A",
            "details":     details or {},
        }

        logger.warning("[%s] %s – %s", severity, attack_type, message)

        try:
            self.on_alert(alert)
        except Exception as exc:
            logger.error("on_alert callback raised: %s", exc)
