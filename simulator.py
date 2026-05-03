"""
PacketKhabri – Attack Simulator
Injects realistic fake attack events into the shared queue
so you can demo PacketKhabri without needing a real attack.

Usage:
    sim = AttackSimulator(packet_queue)
    sim.run_demo()         # runs a scripted sequence of all attack types
    sim.inject_arp()       # one-shot injection
"""

import time
import queue
import random
import threading
import logging

logger = logging.getLogger("PacketKhabri.Simulator")


def _rand_mac() -> str:
    """Generate a random MAC address."""
    return ":".join(f"{random.randint(0, 255):02x}" for _ in range(6))


def _rand_ip(prefix: str = "192.168.1") -> str:
    return f"{prefix}.{random.randint(2, 254)}"


def _rand_domain() -> str:
    domains = [
        "bankofamerica.com", "paypal.com", "gmail.com",
        "facebook.com", "amazon.com", "apple.com",
    ]
    return random.choice(domains)


class AttackSimulator:
    """
    Pushes crafted packet dictionaries into the shared queue,
    triggering the detection engine exactly as real packets would.
    """

    def __init__(self, packet_queue: queue.Queue):
        self.q       = packet_queue
        self._stop   = threading.Event()
        self._thread: threading.Thread | None = None

    # ── Public API ────────────────────────────────────────────────────────────

    def start_continuous(self, interval: float = 0.3):
        """Emit a mix of benign and attack packets continuously."""
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._continuous_loop,
            args=(interval,),
            daemon=True,
            name="SimulatorThread"
        )
        self._thread.start()
        logger.info("Simulator started (continuous mode, interval=%.1fs)", interval)

    def stop(self):
        self._stop.set()

    def run_demo(self):
        """Scripted 60-second demo sequence (blocking in its own thread)."""
        t = threading.Thread(target=self._demo_script, daemon=True, name="DemoThread")
        t.start()

    # ── Injection Methods ─────────────────────────────────────────────────────

    def inject_arp(self, victim_ip: str = None, attacker_mac: str = None):
        """Simulate an ARP spoofing attack."""
        victim_ip    = victim_ip    or _rand_ip()
        real_mac     = _rand_mac()
        attacker_mac = attacker_mac or _rand_mac()

        # First: legitimate ARP reply (real MAC)
        self._push_arp(ip=victim_ip, mac=real_mac, op="reply")
        time.sleep(0.05)

        # Second: spoofed ARP reply (attacker MAC claiming same IP)
        self._push_arp(ip=victim_ip, mac=attacker_mac, op="reply")

    def inject_dns_poison(self, domain: str = None):
        """Simulate a DNS poisoning attack (rogue server or IP mismatch)."""
        domain       = domain or _rand_domain()
        real_ip      = _rand_ip("93.184")        # legit-looking IP
        poisoned_ip  = _rand_ip("10.0.0")         # attacker's LAN IP
        rogue_server = _rand_ip("192.168.1")       # untrusted server

        # First: legitimate-looking response
        self._push_dns(
            domain=domain,
            answers=[real_ip],
            src_ip="8.8.8.8",
            is_response=True
        )
        time.sleep(0.05)

        # Second: rogue response (different IP, untrusted source)
        self._push_dns(
            domain=domain,
            answers=[poisoned_ip],
            src_ip=rogue_server,
            is_response=True
        )

    def inject_dhcp_flood(self, count: int = 25, burst_delay: float = 0.05):
        """Simulate a DHCP flood/starvation attack."""
        logger.info("Injecting DHCP flood (%d requests)…", count)
        for i in range(count):
            self._push_dhcp(src_mac=_rand_mac(), msg_type=1)   # DHCP Discover
            time.sleep(burst_delay)

    def inject_benign_traffic(self, n: int = 5):
        """Push harmless background packets for realism."""
        for _ in range(n):
            ptype = random.choice(["ARP", "DNS", "DHCP", "TCP", "UDP"])
            ip    = _rand_ip()
            mac   = _rand_mac()

            if ptype == "ARP":
                self._push_arp(ip=ip, mac=mac, op="request")
            elif ptype == "DNS":
                self._push_dns(
                    domain=random.choice(["google.com", "github.com", "reddit.com"]),
                    answers=[_rand_ip("142.250")],
                    src_ip="8.8.8.8",
                    is_response=True
                )
            elif ptype == "DHCP":
                self._push_dhcp(src_mac=mac, msg_type=random.choice([1, 2, 5]))
            else:
                self._push_generic(ptype, ip, mac)

            time.sleep(random.uniform(0.05, 0.15))

    # ── Demo Script ───────────────────────────────────────────────────────────

    def _demo_script(self):
        """Scripted walkthrough for hackathon demo."""
        logger.info("[DEMO] Starting scripted attack sequence…")

        # Phase 1 – Normal traffic (10 s)
        logger.info("[DEMO] Phase 1: Normal traffic…")
        for _ in range(3):
            if self._stop.is_set():
                return
            self.inject_benign_traffic(n=5)
            time.sleep(2)

        # Phase 2 – ARP Spoofing (5 s)
        logger.info("[DEMO] Phase 2: ARP Spoofing…")
        for i in range(3):
            if self._stop.is_set():
                return
            self.inject_arp(victim_ip="192.168.1.1")   # spoof gateway
            time.sleep(1.5)

        # Phase 3 – DNS Poisoning (5 s)
        logger.info("[DEMO] Phase 3: DNS Poisoning…")
        for domain in ["paypal.com", "bankofamerica.com", "gmail.com"]:
            if self._stop.is_set():
                return
            self.inject_dns_poison(domain=domain)
            time.sleep(1.5)

        # Phase 4 – DHCP Flood (10 s)
        logger.info("[DEMO] Phase 4: DHCP Flooding…")
        self.inject_dhcp_flood(count=30, burst_delay=0.1)

        # Phase 5 – Mixed tail (normal traffic)
        logger.info("[DEMO] Phase 5: Cooling down…")
        self.inject_benign_traffic(n=10)

        logger.info("[DEMO] Demo sequence complete.")

    def _continuous_loop(self, interval: float):
        """Emit a mix of benign packets with occasional attacks."""
        attack_prob = 0.15   # 15 % chance of attack each cycle

        while not self._stop.is_set():
            self.inject_benign_traffic(n=random.randint(1, 3))

            if random.random() < attack_prob:
                attack = random.choice([
                    self.inject_arp,
                    self.inject_dns_poison,
                    lambda: self.inject_dhcp_flood(count=5, burst_delay=0.02),
                ])
                attack()

            time.sleep(interval)

    # ── Packet Builders ───────────────────────────────────────────────────────

    def _push(self, pkt: dict):
        try:
            self.q.put_nowait(pkt)
        except queue.Full:
            pass

    def _push_arp(self, ip: str, mac: str, op: str = "reply"):
        self._push({
            "timestamp": time.time(),
            "type":      "ARP",
            "src_mac":   mac,
            "dst_mac":   "ff:ff:ff:ff:ff:ff",
            "src_ip":    ip,
            "dst_ip":    "0.0.0.0",
            "details": {
                "op":    op,
                "hwsrc": mac,
                "psrc":  ip,
                "hwdst": "00:00:00:00:00:00",
                "pdst":  ip,
            },
        })

    def _push_dns(self, domain: str, answers: list, src_ip: str, is_response: bool):
        self._push({
            "timestamp": time.time(),
            "type":      "DNS",
            "src_ip":    src_ip,
            "dst_ip":    _rand_ip(),
            "src_mac":   _rand_mac(),
            "dst_mac":   _rand_mac(),
            "details": {
                "qname":       domain,
                "answers":     answers,
                "is_response": is_response,
            },
        })

    def _push_dhcp(self, src_mac: str, msg_type: int):
        self._push({
            "timestamp": time.time(),
            "type":      "DHCP",
            "src_ip":    "0.0.0.0",
            "dst_ip":    "255.255.255.255",
            "src_mac":   src_mac,
            "dst_mac":   "ff:ff:ff:ff:ff:ff",
            "details": {
                "msg_type": msg_type,
                "chaddr":   src_mac.replace(":", ""),
                "options":  {"message-type": msg_type},
            },
        })

    def _push_generic(self, ptype: str, ip: str, mac: str):
        self._push({
            "timestamp": time.time(),
            "type":      ptype,
            "src_ip":    ip,
            "dst_ip":    _rand_ip(),
            "src_mac":   mac,
            "dst_mac":   _rand_mac(),
            "details":   {},
        })
