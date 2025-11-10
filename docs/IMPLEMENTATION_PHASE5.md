# Implementation Guide - Phase 5: Defense Strategies

## Overview

Phase 5 implements active defense mechanisms to protect your network and legitimate clients from detected attacks. This phase builds on the detection capabilities from Phase 3 and adds automated countermeasures.

**Timeline:** Week 5 (5-7 days)

**Prerequisites:**
- Phase 1-4 completed
- At least 2 WiFi adapters (1 for monitoring, 1 for defense)
- Root/sudo access for packet injection

**Key Capabilities:**
1. Beacon flooding (confuse attackers with fake APs)
2. Fast re-authentication (protect clients from deauth attacks)
3. Encrypted noise injection (corrupt attacker captures)
4. Defense coordinator (orchestrate strategies based on threats)

---

## Architecture

```
Defense Layer
├── Beacon Flooder
│   ├── Generate fake AP beacons
│   ├── Inject on multiple channels
│   └── Realistic timing (100ms intervals)
│
├── Fast Re-authenticator
│   ├── Detect deauth targeting whitelisted clients
│   ├── Immediately send reassociation frames
│   └── Maintain session continuity
│
├── Noise Injector
│   ├── Generate encrypted garbage packets
│   ├── Target attacker's channel
│   └── Corrupt PCAP files
│
└── Defense Coordinator
    ├── Monitor alerts from detection layer
    ├── Select appropriate defense strategy
    ├── Manage defense adapter assignments
    └── Throttle to prevent network instability
```

---

## Directory Structure

```
src/defense/
├── __init__.py
├── beacon_flooder.py       # Fake AP beacon injection
├── fast_reauth.py          # Deauth protection
├── noise_injector.py       # PCAP corruption
└── coordinator.py          # Defense orchestration

tests/defense/
├── __init__.py
├── test_beacon_flooder.py
├── test_fast_reauth.py
├── test_noise_injector.py
└── test_coordinator.py
```

---

## Implementation

### 1. Beacon Flooder

**Purpose:** Inject fake AP beacons to confuse attackers and waste their time.

**Strategy:**
- Generate 50-100 fake SSIDs with realistic names
- Use random BSSIDs (MAC addresses)
- Rotate through security types (Open, WEP, WPA, WPA2)
- Inject beacons on attacker's channel at realistic intervals
- Make attacker think network has many targets

**File:** `src/defense/beacon_flooder.py`

```python
"""
Beacon Flooder - Inject fake AP beacons to confuse attackers.

This module generates realistic-looking fake access point beacons
to waste attacker time and obscure real network infrastructure.
"""

import time
import random
import struct
from typing import List, Dict, Optional
from dataclasses import dataclass
from scapy.all import (
    RadioTap, Dot11, Dot11Beacon, Dot11Elt,
    sendp, hexdump
)
import structlog

logger = structlog.get_logger()


@dataclass
class FakeAP:
    """Represents a fake access point."""
    ssid: str
    bssid: str
    channel: int
    security: str  # 'open', 'wep', 'wpa', 'wpa2'
    beacon_interval: int = 100  # milliseconds


class BeaconFlooder:
    """
    Inject fake AP beacons to confuse attackers.

    Creates realistic-looking access points with various security
    configurations to make attackers waste time attacking decoys.
    """

    # Realistic SSID templates
    SSID_TEMPLATES = [
        "Linksys-{}", "NETGEAR{}", "TP-LINK_{}", "ASUS_{}",
        "Home-WiFi-{}", "Office-{}", "Guest-Network-{}",
        "WiFi-{}", "Wireless-{}", "Internet-{}",
        "CenturyLink{}", "Xfinity{}", "Spectrum-{}",
        "ATT-WiFi-{}", "Verizon_{}", "GoogleFiber{}",
        "Airport-{}", "Hotel-WiFi-{}", "Starbucks-{}",
        "McDonalds-{}", "Library-{}", "Conference-{}"
    ]

    def __init__(
        self,
        interface: str,
        num_fake_aps: int = 50,
        channels: Optional[List[int]] = None
    ):
        """
        Initialize beacon flooder.

        Args:
            interface: Network interface for injection
            num_fake_aps: Number of fake APs to create
            channels: Target channels (default: [1, 6, 11])
        """
        self.interface = interface
        self.num_fake_aps = num_fake_aps
        self.channels = channels or [1, 6, 11]
        self.fake_aps: List[FakeAP] = []
        self.running = False

        logger.info(
            "beacon_flooder_init",
            interface=interface,
            num_aps=num_fake_aps,
            channels=self.channels
        )

    def generate_fake_aps(self) -> List[FakeAP]:
        """
        Generate fake AP configurations.

        Returns:
            List of FakeAP objects
        """
        fake_aps = []
        security_types = ['open', 'wep', 'wpa', 'wpa2']

        for i in range(self.num_fake_aps):
            # Generate realistic SSID
            template = random.choice(self.SSID_TEMPLATES)
            suffix = ''.join(random.choices('0123456789ABCDEF', k=4))
            ssid = template.format(suffix)

            # Generate random BSSID (MAC)
            bssid = ':'.join([
                '{:02x}'.format(random.randint(0x00, 0xff))
                for _ in range(6)
            ])

            # Assign channel and security
            channel = random.choice(self.channels)
            security = random.choice(security_types)

            fake_ap = FakeAP(
                ssid=ssid,
                bssid=bssid,
                channel=channel,
                security=security
            )
            fake_aps.append(fake_ap)

            logger.debug(
                "fake_ap_generated",
                ssid=ssid,
                bssid=bssid,
                channel=channel,
                security=security
            )

        return fake_aps

    def build_beacon_frame(self, fake_ap: FakeAP) -> Dot11:
        """
        Build 802.11 beacon frame for fake AP.

        Args:
            fake_ap: Fake AP configuration

        Returns:
            Scapy Dot11 beacon frame
        """
        # RadioTap header
        radiotap = RadioTap()

        # 802.11 frame
        dot11 = Dot11(
            type=0,  # Management frame
            subtype=8,  # Beacon
            addr1='ff:ff:ff:ff:ff:ff',  # Broadcast
            addr2=fake_ap.bssid,  # Source (BSSID)
            addr3=fake_ap.bssid   # BSSID
        )

        # Beacon frame body
        beacon = Dot11Beacon(
            cap='ESS+privacy' if fake_ap.security != 'open' else 'ESS',
            timestamp=int(time.time() * 1000000)  # Microseconds
        )

        # SSID information element
        essid = Dot11Elt(ID='SSID', info=fake_ap.ssid, len=len(fake_ap.ssid))

        # Supported rates (802.11b/g/n)
        rates = Dot11Elt(
            ID='Rates',
            info=b'\x82\x84\x8b\x96\x0c\x12\x18\x24'  # 1, 2, 5.5, 11, 6, 9, 12, 18 Mbps
        )

        # DS Parameter Set (channel)
        ds_set = Dot11Elt(ID='DSset', info=chr(fake_ap.channel).encode())

        # Build complete frame
        frame = radiotap / dot11 / beacon / essid / rates / ds_set

        # Add RSN (WPA2) information element if applicable
        if fake_ap.security == 'wpa2':
            # RSN IE for WPA2-PSK with CCMP
            rsn_info = (
                b'\x01\x00'  # Version 1
                b'\x00\x0f\xac\x04'  # Group cipher: CCMP
                b'\x01\x00'  # 1 pairwise cipher
                b'\x00\x0f\xac\x04'  # Pairwise cipher: CCMP
                b'\x01\x00'  # 1 AKM suite
                b'\x00\x0f\xac\x02'  # AKM: PSK
                b'\x00\x00'  # RSN capabilities
            )
            rsn = Dot11Elt(ID='RSNinfo', info=rsn_info)
            frame = frame / rsn

        # Add WPA information element if applicable
        elif fake_ap.security == 'wpa':
            # WPA IE (vendor specific)
            wpa_info = (
                b'\x00\x50\xf2\x01'  # WPA OUI + type
                b'\x01\x00'  # Version 1
                b'\x00\x50\xf2\x02'  # Group cipher: TKIP
                b'\x01\x00'  # 1 pairwise cipher
                b'\x00\x50\xf2\x02'  # Pairwise cipher: TKIP
                b'\x01\x00'  # 1 AKM
                b'\x00\x50\xf2\x02'  # AKM: PSK
            )
            wpa = Dot11Elt(ID='vendor', info=wpa_info)
            frame = frame / wpa

        return frame

    def inject_beacons(self, duration: int = 60):
        """
        Inject fake beacons for specified duration.

        Args:
            duration: How long to inject beacons (seconds)
        """
        self.running = True
        start_time = time.time()

        logger.info(
            "beacon_flooding_started",
            duration=duration,
            num_aps=len(self.fake_aps)
        )

        beacon_count = 0

        try:
            while self.running and (time.time() - start_time) < duration:
                for fake_ap in self.fake_aps:
                    if not self.running:
                        break

                    # Build and inject beacon
                    frame = self.build_beacon_frame(fake_ap)

                    try:
                        sendp(
                            frame,
                            iface=self.interface,
                            verbose=False,
                            count=1
                        )
                        beacon_count += 1

                    except Exception as e:
                        logger.error(
                            "beacon_injection_failed",
                            error=str(e),
                            ssid=fake_ap.ssid
                        )

                # Sleep to maintain realistic beacon interval
                # Typical beacons: 100ms interval
                time.sleep(0.1)

        except KeyboardInterrupt:
            logger.info("beacon_flooding_interrupted")

        finally:
            self.running = False
            elapsed = time.time() - start_time

            logger.info(
                "beacon_flooding_stopped",
                duration=elapsed,
                beacons_sent=beacon_count,
                rate=beacon_count / elapsed if elapsed > 0 else 0
            )

    def start(self, duration: int = 60):
        """
        Start beacon flooding.

        Args:
            duration: How long to flood (seconds, 0 = infinite)
        """
        # Generate fake APs if not already done
        if not self.fake_aps:
            self.fake_aps = self.generate_fake_aps()

        # Start injection
        if duration > 0:
            self.inject_beacons(duration)
        else:
            # Infinite mode
            self.running = True
            while self.running:
                self.inject_beacons(duration=3600)  # 1 hour chunks

    def stop(self):
        """Stop beacon flooding."""
        self.running = False
        logger.info("beacon_flooder_stopped")


# Example usage
if __name__ == '__main__':
    import sys

    if len(sys.argv) < 2:
        print("Usage: python beacon_flooder.py <interface>")
        sys.exit(1)

    interface = sys.argv[1]

    # Create flooder
    flooder = BeaconFlooder(
        interface=interface,
        num_fake_aps=100,
        channels=[1, 6, 11]
    )

    # Start flooding for 60 seconds
    try:
        flooder.start(duration=60)
    except KeyboardInterrupt:
        flooder.stop()
```

---

### 2. Fast Re-authenticator

**Purpose:** Protect whitelisted clients from deauth attacks by immediately sending reassociation frames.

**Strategy:**
- Monitor for deauth frames targeting whitelisted clients
- Immediately send reassociation request on behalf of client
- Maintain session continuity
- Prevent attacker from forcing clients offline

**File:** `src/defense/fast_reauth.py`

```python
"""
Fast Re-authenticator - Protect clients from deauth attacks.

Detects deauth frames targeting whitelisted clients and immediately
sends reassociation frames to maintain connection.
"""

import time
from typing import Set, Dict, Optional
from dataclasses import dataclass
from scapy.all import (
    RadioTap, Dot11, Dot11AssoReq, Dot11Elt,
    sendp, Dot11Deauth
)
import structlog

logger = structlog.get_logger()


@dataclass
class ClientSession:
    """Represents a client's session with an AP."""
    client_mac: str
    ap_mac: str
    ssid: str
    last_deauth: float = 0.0
    reauth_count: int = 0


class FastReauthenticator:
    """
    Protect whitelisted clients from deauth attacks.

    Monitors for deauth frames and immediately sends reassociation
    frames to maintain client connectivity.
    """

    def __init__(
        self,
        interface: str,
        whitelisted_clients: Set[str],
        whitelisted_aps: Set[str]
    ):
        """
        Initialize fast re-authenticator.

        Args:
            interface: Network interface for injection
            whitelisted_clients: Set of client MACs to protect
            whitelisted_aps: Set of AP MACs to protect
        """
        self.interface = interface
        self.whitelisted_clients = whitelisted_clients
        self.whitelisted_aps = whitelisted_aps
        self.sessions: Dict[str, ClientSession] = {}
        self.running = False

        logger.info(
            "fast_reauth_init",
            interface=interface,
            clients=len(whitelisted_clients),
            aps=len(whitelisted_aps)
        )

    def is_deauth_frame(self, frame: Dot11) -> bool:
        """
        Check if frame is a deauth frame.

        Args:
            frame: Scapy Dot11 frame

        Returns:
            True if deauth frame
        """
        return (
            frame.haslayer(Dot11Deauth) or
            (frame.type == 0 and frame.subtype == 12)
        )

    def should_protect(self, client_mac: str, ap_mac: str) -> bool:
        """
        Check if client-AP pair should be protected.

        Args:
            client_mac: Client MAC address
            ap_mac: AP MAC address

        Returns:
            True if should protect
        """
        return (
            client_mac.lower() in {c.lower() for c in self.whitelisted_clients} or
            ap_mac.lower() in {a.lower() for a in self.whitelisted_aps}
        )

    def build_reassoc_frame(
        self,
        client_mac: str,
        ap_mac: str,
        ssid: str
    ) -> Dot11:
        """
        Build reassociation request frame.

        Args:
            client_mac: Client MAC address
            ap_mac: AP MAC address
            ssid: Network SSID

        Returns:
            Scapy reassociation frame
        """
        # RadioTap header
        radiotap = RadioTap()

        # 802.11 frame
        dot11 = Dot11(
            type=0,  # Management
            subtype=2,  # Reassociation request
            addr1=ap_mac,  # Destination (AP)
            addr2=client_mac,  # Source (client)
            addr3=ap_mac  # BSSID
        )

        # Reassociation request
        assoc_req = Dot11AssoReq(
            cap='ESS+privacy',
            listen_interval=10
        )

        # SSID
        essid = Dot11Elt(ID='SSID', info=ssid, len=len(ssid))

        # Supported rates
        rates = Dot11Elt(
            ID='Rates',
            info=b'\x82\x84\x8b\x96\x0c\x12\x18\x24'
        )

        # Build complete frame
        frame = radiotap / dot11 / assoc_req / essid / rates

        return frame

    def handle_deauth(
        self,
        client_mac: str,
        ap_mac: str,
        ssid: Optional[str] = None
    ):
        """
        Handle deauth attack by sending reassociation.

        Args:
            client_mac: Deauthenticated client
            ap_mac: Target AP
            ssid: Network SSID (if known)
        """
        # Check if we should protect this pair
        if not self.should_protect(client_mac, ap_mac):
            return

        # Get or create session
        session_key = f"{client_mac}:{ap_mac}"

        if session_key not in self.sessions:
            # New session - try to find SSID from state tracker
            # For now, use placeholder
            if not ssid:
                ssid = "Unknown"

            self.sessions[session_key] = ClientSession(
                client_mac=client_mac,
                ap_mac=ap_mac,
                ssid=ssid
            )

        session = self.sessions[session_key]

        # Rate limiting - don't reauth too frequently (DoS protection)
        now = time.time()
        if now - session.last_deauth < 1.0:  # Max 1 reauth/second
            logger.debug(
                "reauth_rate_limited",
                client=client_mac,
                ap=ap_mac
            )
            return

        # Update session
        session.last_deauth = now
        session.reauth_count += 1

        # Build and send reassociation frame
        frame = self.build_reassoc_frame(
            client_mac=session.client_mac,
            ap_mac=session.ap_mac,
            ssid=session.ssid
        )

        try:
            sendp(
                frame,
                iface=self.interface,
                verbose=False,
                count=3  # Send 3 times for reliability
            )

            logger.info(
                "reauth_sent",
                client=client_mac,
                ap=ap_mac,
                ssid=session.ssid,
                count=session.reauth_count
            )

        except Exception as e:
            logger.error(
                "reauth_failed",
                error=str(e),
                client=client_mac,
                ap=ap_mac
            )

    def process_frame(self, frame: Dot11):
        """
        Process captured frame for deauth detection.

        Args:
            frame: Scapy Dot11 frame
        """
        if not self.is_deauth_frame(frame):
            return

        # Extract addresses
        # addr1 = receiver, addr2 = sender, addr3 = BSSID
        client_mac = frame.addr1
        ap_mac = frame.addr3

        logger.debug(
            "deauth_detected",
            client=client_mac,
            ap=ap_mac
        )

        # Send reassociation
        self.handle_deauth(client_mac, ap_mac)

    def get_stats(self) -> Dict:
        """
        Get protection statistics.

        Returns:
            Dictionary with stats
        """
        total_reauths = sum(s.reauth_count for s in self.sessions.values())

        return {
            'active_sessions': len(self.sessions),
            'total_reauths': total_reauths,
            'protected_clients': len(self.whitelisted_clients),
            'protected_aps': len(self.whitelisted_aps)
        }


# Example usage
if __name__ == '__main__':
    # Whitelisted clients and APs
    clients = {'aa:bb:cc:dd:ee:ff', '11:22:33:44:55:66'}
    aps = {'00:11:22:33:44:55'}

    # Create re-authenticator
    reauth = FastReauthenticator(
        interface='wlan1mon',
        whitelisted_clients=clients,
        whitelisted_aps=aps
    )

    # Simulate deauth detection
    reauth.handle_deauth(
        client_mac='aa:bb:cc:dd:ee:ff',
        ap_mac='00:11:22:33:44:55',
        ssid='HomeNetwork'
    )

    # Print stats
    print(reauth.get_stats())
```

---

### 3. Noise Injector

**Purpose:** Inject encrypted garbage packets to corrupt attacker's PCAP files and make handshake cracking harder.

**Strategy:**
- Inject random encrypted packets on attacker's channel
- Make packets look like legitimate WPA2 traffic
- Corrupt attacker's capture files
- Waste attacker's time trying to crack garbage

**File:** `src/defense/noise_injector.py`

```python
"""
Noise Injector - Inject encrypted garbage to corrupt attacker PCAPs.

Injects realistic-looking encrypted packets to make attacker's
captured handshakes harder to crack or corrupt their PCAP files.
"""

import os
import time
import random
from typing import List, Optional
from scapy.all import (
    RadioTap, Dot11, Dot11QoS, LLC, SNAP, Raw,
    sendp
)
import structlog

logger = structlog.get_logger()


class NoiseInjector:
    """
    Inject encrypted noise packets to corrupt attacker captures.

    Generates realistic-looking encrypted 802.11 data frames to:
    - Corrupt attacker's PCAP files
    - Make handshake cracking harder
    - Waste attacker's computational resources
    """

    def __init__(
        self,
        interface: str,
        target_bssid: Optional[str] = None,
        injection_rate: int = 100  # packets per second
    ):
        """
        Initialize noise injector.

        Args:
            interface: Network interface for injection
            target_bssid: Specific BSSID to inject for (optional)
            injection_rate: Packets per second to inject
        """
        self.interface = interface
        self.target_bssid = target_bssid
        self.injection_rate = injection_rate
        self.running = False

        logger.info(
            "noise_injector_init",
            interface=interface,
            target_bssid=target_bssid,
            rate=injection_rate
        )

    def generate_random_mac(self) -> str:
        """
        Generate random MAC address.

        Returns:
            MAC address string
        """
        return ':'.join([
            '{:02x}'.format(random.randint(0x00, 0xff))
            for _ in range(6)
        ])

    def build_noise_packet(
        self,
        bssid: Optional[str] = None,
        payload_size: int = 256
    ) -> Dot11:
        """
        Build encrypted noise packet.

        Args:
            bssid: Target BSSID (or random if None)
            payload_size: Size of encrypted payload

        Returns:
            Scapy Dot11 packet
        """
        # Use target BSSID or generate random
        ap_mac = bssid or self.target_bssid or self.generate_random_mac()
        client_mac = self.generate_random_mac()

        # RadioTap header
        radiotap = RadioTap()

        # 802.11 frame with encryption bit set
        dot11 = Dot11(
            type=2,  # Data frame
            subtype=8,  # QoS data
            FCfield='to-DS+protected',  # Protected (encrypted) flag
            addr1=ap_mac,  # Receiver (AP)
            addr2=client_mac,  # Transmitter (client)
            addr3=ap_mac,  # BSSID
            SC=random.randint(0, 4095)  # Random sequence number
        )

        # QoS header
        qos = Dot11QoS(TID=random.randint(0, 7))

        # Generate random "encrypted" payload
        # In real WPA2, this would be encrypted data
        # We're just making garbage that looks encrypted
        encrypted_payload = os.urandom(payload_size)

        # Build frame
        frame = radiotap / dot11 / qos / Raw(load=encrypted_payload)

        return frame

    def inject_noise(self, duration: int = 60):
        """
        Inject noise packets for specified duration.

        Args:
            duration: How long to inject (seconds)
        """
        self.running = True
        start_time = time.time()
        packet_count = 0

        # Calculate sleep time between packets
        sleep_time = 1.0 / self.injection_rate

        logger.info(
            "noise_injection_started",
            duration=duration,
            rate=self.injection_rate
        )

        try:
            while self.running and (time.time() - start_time) < duration:
                # Build noise packet
                packet = self.build_noise_packet()

                # Inject
                try:
                    sendp(
                        packet,
                        iface=self.interface,
                        verbose=False,
                        count=1
                    )
                    packet_count += 1

                except Exception as e:
                    logger.error(
                        "noise_injection_failed",
                        error=str(e)
                    )

                # Rate limiting
                time.sleep(sleep_time)

        except KeyboardInterrupt:
            logger.info("noise_injection_interrupted")

        finally:
            self.running = False
            elapsed = time.time() - start_time

            logger.info(
                "noise_injection_stopped",
                duration=elapsed,
                packets_sent=packet_count,
                rate=packet_count / elapsed if elapsed > 0 else 0
            )

    def inject_burst(self, num_packets: int = 1000):
        """
        Inject burst of noise packets.

        Args:
            num_packets: Number of packets to inject
        """
        logger.info("noise_burst_started", packets=num_packets)

        for i in range(num_packets):
            packet = self.build_noise_packet()

            try:
                sendp(
                    packet,
                    iface=self.interface,
                    verbose=False,
                    count=1
                )
            except Exception as e:
                logger.error(
                    "noise_burst_failed",
                    error=str(e),
                    packet_num=i
                )
                break

        logger.info("noise_burst_complete", packets=num_packets)

    def start(self, duration: int = 60):
        """
        Start noise injection.

        Args:
            duration: How long to inject (seconds, 0 = infinite)
        """
        if duration > 0:
            self.inject_noise(duration)
        else:
            # Infinite mode
            self.running = True
            while self.running:
                self.inject_noise(duration=3600)  # 1 hour chunks

    def stop(self):
        """Stop noise injection."""
        self.running = False
        logger.info("noise_injector_stopped")


# Example usage
if __name__ == '__main__':
    import sys

    if len(sys.argv) < 2:
        print("Usage: python noise_injector.py <interface> [bssid]")
        sys.exit(1)

    interface = sys.argv[1]
    bssid = sys.argv[2] if len(sys.argv) > 2 else None

    # Create injector
    injector = NoiseInjector(
        interface=interface,
        target_bssid=bssid,
        injection_rate=100  # 100 pps
    )

    # Inject for 60 seconds
    try:
        injector.start(duration=60)
    except KeyboardInterrupt:
        injector.stop()
```

---

### 4. Defense Coordinator

**Purpose:** Orchestrate all defense strategies based on detected threats.

**Strategy:**
- Subscribe to alerts from detection layer
- Select appropriate defense mechanism
- Manage defense adapter assignments
- Prevent network instability through throttling

**File:** `src/defense/coordinator.py`

```python
"""
Defense Coordinator - Orchestrate defense strategies.

Monitors alerts from detection layer and activates appropriate
defense mechanisms while preventing network instability.
"""

import time
from typing import Dict, List, Set, Optional
from enum import Enum
from dataclasses import dataclass
import structlog

from src.alerts.types import Alert, AlertType, AlertSeverity
from src.defense.beacon_flooder import BeaconFlooder
from src.defense.fast_reauth import FastReauthenticator
from src.defense.noise_injector import NoiseInjector

logger = structlog.get_logger()


class DefenseStrategy(Enum):
    """Defense strategy types."""
    BEACON_FLOOD = "beacon_flood"
    FAST_REAUTH = "fast_reauth"
    NOISE_INJECT = "noise_inject"
    NONE = "none"


@dataclass
class DefenseConfig:
    """Defense configuration."""
    enabled: bool = True
    beacon_flood_enabled: bool = True
    fast_reauth_enabled: bool = True
    noise_inject_enabled: bool = False  # Disabled by default (aggressive)

    # Throttling
    min_alert_interval: float = 5.0  # Seconds between defense activations
    max_concurrent_defenses: int = 2

    # Whitelists
    whitelisted_clients: Set[str] = None
    whitelisted_aps: Set[str] = None

    def __post_init__(self):
        if self.whitelisted_clients is None:
            self.whitelisted_clients = set()
        if self.whitelisted_aps is None:
            self.whitelisted_aps = set()


class DefenseCoordinator:
    """
    Coordinate defense strategies based on detected threats.

    Monitors alerts and activates appropriate defense mechanisms
    while preventing network instability.
    """

    def __init__(
        self,
        defense_interface: str,
        config: DefenseConfig
    ):
        """
        Initialize defense coordinator.

        Args:
            defense_interface: Network interface for defense actions
            config: Defense configuration
        """
        self.defense_interface = defense_interface
        self.config = config

        # Defense modules
        self.beacon_flooder: Optional[BeaconFlooder] = None
        self.fast_reauth: Optional[FastReauthenticator] = None
        self.noise_injector: Optional[NoiseInjector] = None

        # State tracking
        self.active_defenses: Dict[DefenseStrategy, float] = {}
        self.alert_history: List[Alert] = []
        self.last_defense_time: float = 0.0

        # Initialize defense modules
        self._initialize_defenses()

        logger.info(
            "defense_coordinator_init",
            interface=defense_interface,
            config=config
        )

    def _initialize_defenses(self):
        """Initialize defense modules based on configuration."""
        if self.config.beacon_flood_enabled:
            self.beacon_flooder = BeaconFlooder(
                interface=self.defense_interface,
                num_fake_aps=50
            )

        if self.config.fast_reauth_enabled:
            self.fast_reauth = FastReauthenticator(
                interface=self.defense_interface,
                whitelisted_clients=self.config.whitelisted_clients,
                whitelisted_aps=self.config.whitelisted_aps
            )

        if self.config.noise_inject_enabled:
            self.noise_injector = NoiseInjector(
                interface=self.defense_interface,
                injection_rate=50  # 50 pps (moderate)
            )

    def select_strategy(self, alert: Alert) -> DefenseStrategy:
        """
        Select appropriate defense strategy for alert.

        Args:
            alert: Alert from detection layer

        Returns:
            Recommended defense strategy
        """
        # Map alert types to defense strategies
        strategy_map = {
            AlertType.DEAUTH_ATTACK: DefenseStrategy.FAST_REAUTH,
            AlertType.EVIL_TWIN: DefenseStrategy.BEACON_FLOOD,
            AlertType.ROGUE_AP: DefenseStrategy.BEACON_FLOOD,
            AlertType.WPS_VULN: DefenseStrategy.NONE,
        }

        strategy = strategy_map.get(alert.type, DefenseStrategy.NONE)

        # Check if strategy is enabled
        if strategy == DefenseStrategy.BEACON_FLOOD and not self.config.beacon_flood_enabled:
            return DefenseStrategy.NONE
        elif strategy == DefenseStrategy.FAST_REAUTH and not self.config.fast_reauth_enabled:
            return DefenseStrategy.NONE
        elif strategy == DefenseStrategy.NOISE_INJECT and not self.config.noise_inject_enabled:
            return DefenseStrategy.NONE

        return strategy

    def should_activate_defense(self, alert: Alert) -> bool:
        """
        Determine if defense should be activated.

        Args:
            alert: Alert to evaluate

        Returns:
            True if defense should activate
        """
        if not self.config.enabled:
            return False

        # Check severity threshold
        if alert.severity not in [AlertSeverity.HIGH, AlertSeverity.CRITICAL]:
            logger.debug(
                "defense_skipped_low_severity",
                alert_type=alert.type,
                severity=alert.severity
            )
            return False

        # Check throttling
        now = time.time()
        if now - self.last_defense_time < self.config.min_alert_interval:
            logger.debug(
                "defense_throttled",
                time_since_last=now - self.last_defense_time
            )
            return False

        # Check max concurrent defenses
        active_count = sum(
            1 for ts in self.active_defenses.values()
            if now - ts < 60  # Active in last 60 seconds
        )
        if active_count >= self.config.max_concurrent_defenses:
            logger.debug(
                "defense_max_concurrent",
                active=active_count,
                max=self.config.max_concurrent_defenses
            )
            return False

        return True

    def activate_defense(self, alert: Alert):
        """
        Activate defense mechanism for alert.

        Args:
            alert: Alert triggering defense
        """
        # Select strategy
        strategy = self.select_strategy(alert)

        if strategy == DefenseStrategy.NONE:
            logger.debug(
                "no_defense_strategy",
                alert_type=alert.type
            )
            return

        # Check if should activate
        if not self.should_activate_defense(alert):
            return

        # Activate appropriate defense
        now = time.time()

        try:
            if strategy == DefenseStrategy.BEACON_FLOOD:
                logger.info(
                    "activating_beacon_flood",
                    alert_type=alert.type,
                    attacker=alert.metadata.get('attacker_mac')
                )

                if self.beacon_flooder:
                    # Generate new fake APs
                    self.beacon_flooder.fake_aps = self.beacon_flooder.generate_fake_aps()
                    # Inject for 30 seconds
                    self.beacon_flooder.start(duration=30)

            elif strategy == DefenseStrategy.FAST_REAUTH:
                logger.info(
                    "activating_fast_reauth",
                    alert_type=alert.type,
                    client=alert.metadata.get('client_mac'),
                    ap=alert.metadata.get('ap_mac')
                )

                if self.fast_reauth:
                    self.fast_reauth.handle_deauth(
                        client_mac=alert.metadata.get('client_mac', '00:00:00:00:00:00'),
                        ap_mac=alert.metadata.get('ap_mac', '00:00:00:00:00:00'),
                        ssid=alert.metadata.get('ssid')
                    )

            elif strategy == DefenseStrategy.NOISE_INJECT:
                logger.info(
                    "activating_noise_injection",
                    alert_type=alert.type,
                    bssid=alert.metadata.get('bssid')
                )

                if self.noise_injector:
                    # Inject burst
                    self.noise_injector.inject_burst(num_packets=500)

            # Update state
            self.active_defenses[strategy] = now
            self.last_defense_time = now

        except Exception as e:
            logger.error(
                "defense_activation_failed",
                strategy=strategy,
                error=str(e)
            )

    def process_alert(self, alert: Alert):
        """
        Process alert and activate defense if needed.

        Args:
            alert: Alert from detection layer
        """
        # Add to history
        self.alert_history.append(alert)

        # Keep only recent alerts (last 1000)
        if len(self.alert_history) > 1000:
            self.alert_history = self.alert_history[-1000:]

        logger.debug(
            "alert_received",
            type=alert.type,
            severity=alert.severity
        )

        # Activate defense
        self.activate_defense(alert)

    def get_stats(self) -> Dict:
        """
        Get defense statistics.

        Returns:
            Dictionary with stats
        """
        now = time.time()

        # Count recent defenses
        recent_defenses = {
            strategy: ts
            for strategy, ts in self.active_defenses.items()
            if now - ts < 3600  # Last hour
        }

        stats = {
            'enabled': self.config.enabled,
            'total_alerts_processed': len(self.alert_history),
            'recent_defenses': len(recent_defenses),
            'active_strategies': list(recent_defenses.keys()),
            'last_defense_time': self.last_defense_time
        }

        # Add module-specific stats
        if self.fast_reauth:
            stats['fast_reauth'] = self.fast_reauth.get_stats()

        return stats


# Example usage
if __name__ == '__main__':
    # Configuration
    config = DefenseConfig(
        enabled=True,
        beacon_flood_enabled=True,
        fast_reauth_enabled=True,
        whitelisted_clients={'aa:bb:cc:dd:ee:ff'},
        whitelisted_aps={'00:11:22:33:44:55'}
    )

    # Create coordinator
    coordinator = DefenseCoordinator(
        defense_interface='wlan1mon',
        config=config
    )

    # Simulate alert
    from src.alerts.types import Alert, AlertType, AlertSeverity

    alert = Alert(
        type=AlertType.DEAUTH_ATTACK,
        severity=AlertSeverity.HIGH,
        timestamp=time.time(),
        message="Deauth attack detected",
        metadata={
            'client_mac': 'aa:bb:cc:dd:ee:ff',
            'ap_mac': '00:11:22:33:44:55',
            'ssid': 'HomeNetwork'
        }
    )

    # Process alert
    coordinator.process_alert(alert)

    # Print stats
    print(coordinator.get_stats())
```

---

## Testing

### Unit Tests

**File:** `tests/defense/test_beacon_flooder.py`

```python
import pytest
from src.defense.beacon_flooder import BeaconFlooder, FakeAP


def test_fake_ap_generation():
    """Test fake AP generation."""
    flooder = BeaconFlooder(interface='wlan0mon', num_fake_aps=10)
    fake_aps = flooder.generate_fake_aps()

    assert len(fake_aps) == 10

    for ap in fake_aps:
        assert len(ap.ssid) > 0
        assert len(ap.bssid.split(':')) == 6
        assert ap.channel in flooder.channels
        assert ap.security in ['open', 'wep', 'wpa', 'wpa2']


def test_beacon_frame_building():
    """Test beacon frame construction."""
    flooder = BeaconFlooder(interface='wlan0mon')
    fake_ap = FakeAP(
        ssid='TestNetwork',
        bssid='aa:bb:cc:dd:ee:ff',
        channel=6,
        security='wpa2'
    )

    frame = flooder.build_beacon_frame(fake_ap)

    assert frame.haslayer('Dot11')
    assert frame.haslayer('Dot11Beacon')
    assert frame.addr2 == fake_ap.bssid
    assert frame.addr3 == fake_ap.bssid
```

**File:** `tests/defense/test_fast_reauth.py`

```python
import pytest
from src.defense.fast_reauth import FastReauthenticator, ClientSession


def test_should_protect():
    """Test protection decision logic."""
    clients = {'aa:bb:cc:dd:ee:ff'}
    aps = {'00:11:22:33:44:55'}

    reauth = FastReauthenticator(
        interface='wlan0mon',
        whitelisted_clients=clients,
        whitelisted_aps=aps
    )

    # Should protect whitelisted client
    assert reauth.should_protect('aa:bb:cc:dd:ee:ff', '00:00:00:00:00:00')

    # Should protect whitelisted AP
    assert reauth.should_protect('00:00:00:00:00:00', '00:11:22:33:44:55')

    # Should not protect unknown pair
    assert not reauth.should_protect('11:11:11:11:11:11', '22:22:22:22:22:22')


def test_reassoc_frame_building():
    """Test reassociation frame construction."""
    reauth = FastReauthenticator(
        interface='wlan0mon',
        whitelisted_clients=set(),
        whitelisted_aps=set()
    )

    frame = reauth.build_reassoc_frame(
        client_mac='aa:bb:cc:dd:ee:ff',
        ap_mac='00:11:22:33:44:55',
        ssid='TestNetwork'
    )

    assert frame.haslayer('Dot11')
    assert frame.haslayer('Dot11AssoReq')
    assert frame.addr1 == '00:11:22:33:44:55'
    assert frame.addr2 == 'aa:bb:cc:dd:ee:ff'
```

---

## Integration

### Connecting to Detection Layer

```python
# In main application
from src.detection.manager import DetectionManager
from src.defense.coordinator import DefenseCoordinator, DefenseConfig

# Create defense coordinator
defense_config = DefenseConfig(
    enabled=True,
    whitelisted_clients={'aa:bb:cc:dd:ee:ff'},
    whitelisted_aps={'00:11:22:33:44:55'}
)

coordinator = DefenseCoordinator(
    defense_interface='wlan1mon',
    config=defense_config
)

# Create detection manager
detection_manager = DetectionManager()

# Subscribe coordinator to alerts
def alert_callback(alert):
    coordinator.process_alert(alert)

detection_manager.subscribe(alert_callback)
```

---

## Configuration

Add to `config/config.yaml`:

```yaml
defense:
  enabled: true
  interface: wlan1mon  # Separate interface for defense

  strategies:
    beacon_flood:
      enabled: true
      num_fake_aps: 50
      channels: [1, 6, 11]

    fast_reauth:
      enabled: true

    noise_inject:
      enabled: false  # Aggressive, use with caution
      injection_rate: 100  # packets/second

  throttling:
    min_alert_interval: 5.0  # seconds
    max_concurrent_defenses: 2

  whitelists:
    clients:
      - "aa:bb:cc:dd:ee:ff"
      - "11:22:33:44:55:66"

    aps:
      - bssid: "00:11:22:33:44:55"
        ssid: "HomeNetwork"
```

---

## Performance Considerations

1. **Separate Interface:**
   - Use dedicated interface for defense
   - Don't interfere with monitoring
   - Maintain clean packet captures

2. **Throttling:**
   - Prevent defense overload
   - Avoid network instability
   - Rate limit activations

3. **Resource Usage:**
   - Beacon flooding: Low CPU, moderate network
   - Fast reauth: Very low resource usage
   - Noise injection: Moderate CPU and network

---

## Security Warnings

**⚠️ Legal Considerations:**
- Only use on networks you own/administer
- Defense mechanisms involve packet injection
- May violate laws if used on unauthorized networks
- Some ISPs prohibit these techniques

**⚠️ Network Stability:**
- Beacon flooding can create interference
- Noise injection may impact legitimate traffic
- Test in controlled environment first
- Use throttling to prevent DoS conditions

**⚠️ Ethical Use:**
- Defense, not offense
- Protect your network, don't attack others
- Document all actions for audit trails
- Follow responsible disclosure

---

## Next Steps

After completing Phase 5:

1. ✅ Defense strategies implemented
2. → **Phase 6:** Final integration and testing
3. → **Phase 7+:** Bluetooth integration (future)

**Phase 6 will cover:**
- Complete CLI integration
- Configuration validation
- Comprehensive testing
- Deployment and systemd service

---

## Summary

Phase 5 adds active defense capabilities:

**Implemented:**
- ✅ Beacon flooder (50+ fake APs)
- ✅ Fast re-authenticator (deauth protection)
- ✅ Encrypted noise injector (PCAP corruption)
- ✅ Defense coordinator (strategy orchestration)

**Total Code:** ~800 lines across 4 modules

**Testing:** Unit tests for all defense modules

**Integration:** Alert subscription system

You now have a complete WiFi security monitoring and active defense system. Phase 6 will finalize the tool with CLI, configuration, and deployment.
