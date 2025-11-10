# Implementation Guide - Phase 2: Packet Capture & Processing

## Overview

Phase 2 builds the packet capture and processing system. This is the heart of the monitoring tool - capturing 802.11 frames from multiple antennas, parsing them, and tracking network state.

**Duration**: Week 2 (5-7 days)

---

## Step 2.1: Multi-Process Packet Sniffer

### Architecture

```
Main Process
    ├─> Capture Process 1 (wlan0, channels 1-4)
    ├─> Capture Process 2 (wlan1, channels 5-9)
    ├─> Capture Process 3 (wlan2, channels 10-13)
    └─> Parser Process (consumes from shared queue)
```

### Implementation

```python
# File: src/capture/sniffer.py

from multiprocessing import Process, Queue, Event
from typing import Callable, Optional, List
import structlog
from scapy.all import sniff, Dot11
import time

logger = structlog.get_logger()

class PacketSniffer:
    """Multi-process packet capture system"""

    def __init__(self, interfaces: List[str], packet_queue: Queue):
        """
        Initialize packet sniffer

        Args:
            interfaces: List of interface names to capture on
            packet_queue: Shared queue for captured packets
        """
        self.interfaces = interfaces
        self.packet_queue = packet_queue
        self.processes: List[Process] = []
        self.stop_event = Event()

    def start(self):
        """Start capture on all interfaces"""
        logger.info("starting_packet_capture", interfaces=self.interfaces)

        for interface in self.interfaces:
            # Create process for each interface
            p = Process(
                target=self._capture_worker,
                args=(interface, self.packet_queue, self.stop_event)
            )
            p.start()
            self.processes.append(p)

            logger.info("capture_process_started", interface=interface, pid=p.pid)

    def stop(self):
        """Stop all capture processes"""
        logger.info("stopping_packet_capture")
        self.stop_event.set()

        # Wait for processes to finish
        for p in self.processes:
            p.join(timeout=5)
            if p.is_alive():
                p.terminate()

        logger.info("packet_capture_stopped")

    @staticmethod
    def _capture_worker(interface: str, queue: Queue, stop_event: Event):
        """
        Worker process for packet capture

        Args:
            interface: Interface to capture on
            queue: Queue to put captured packets
            stop_event: Event to signal stop
        """
        # Setup logging in subprocess
        logger = structlog.get_logger()

        logger.info("capture_worker_started", interface=interface)

        def packet_handler(packet):
            """Handle captured packet"""
            if stop_event.is_set():
                return True  # Stop sniffing

            # Only process 802.11 frames
            if packet.haslayer(Dot11):
                try:
                    # Put packet in queue (non-blocking with timeout)
                    queue.put(packet, block=True, timeout=0.1)
                except:
                    # Queue full, drop packet
                    pass

        try:
            # Start sniffing
            # store=0 means don't store packets in memory (performance)
            sniff(
                iface=interface,
                prn=packet_handler,
                store=0,
                stop_filter=lambda p: stop_event.is_set()
            )
        except Exception as e:
            logger.error("capture_error", interface=interface, error=str(e))

        logger.info("capture_worker_stopped", interface=interface)


class CaptureMetrics:
    """Track capture statistics"""

    def __init__(self):
        self.packets_captured = 0
        self.packets_dropped = 0
        self.start_time = time.time()

    def update(self, captured: int = 0, dropped: int = 0):
        """Update metrics"""
        self.packets_captured += captured
        self.packets_dropped += dropped

    def get_rate(self) -> float:
        """Get packets per second"""
        elapsed = time.time() - self.start_time
        return self.packets_captured / elapsed if elapsed > 0 else 0

    def __str__(self):
        return (
            f"Captured: {self.packets_captured}, "
            f"Dropped: {self.packets_dropped}, "
            f"Rate: {self.get_rate():.1f} pps"
        )
```

---

## Step 2.2: 802.11 Frame Parser

```python
# File: src/capture/parser.py

from dataclasses import dataclass
from typing import Optional
from scapy.all import Dot11, Dot11Beacon, Dot11Elt, RadioTap
import structlog

logger = structlog.get_logger()

@dataclass
class Dot11Info:
    """Parsed 802.11 frame information"""
    # Frame type and subtype
    frame_type: int  # 0=Management, 1=Control, 2=Data
    frame_subtype: int

    # MAC addresses
    addr1: Optional[str] = None  # Destination
    addr2: Optional[str] = None  # Source
    addr3: Optional[str] = None  # BSSID or additional address

    # Additional info
    ssid: Optional[str] = None
    channel: Optional[int] = None
    rssi: Optional[int] = None  # Signal strength

    # Frame control flags
    to_ds: bool = False
    from_ds: bool = False
    protected: bool = False

    def __str__(self):
        return f"Dot11Info(type={self.frame_type}, subtype={self.frame_subtype}, ssid={self.ssid})"


class PacketParser:
    """Parse 802.11 frames"""

    # Frame types
    TYPE_MANAGEMENT = 0
    TYPE_CONTROL = 1
    TYPE_DATA = 2

    # Management subtypes
    SUBTYPE_BEACON = 8
    SUBTYPE_PROBE_REQ = 4
    SUBTYPE_PROBE_RESP = 5
    SUBTYPE_AUTH = 11
    SUBTYPE_DEAUTH = 12
    SUBTYPE_ASSOC_REQ = 0
    SUBTYPE_ASSOC_RESP = 1
    SUBTYPE_REASSOC_REQ = 2
    SUBTYPE_REASSOC_RESP = 3
    SUBTYPE_DISASSOC = 10

    def parse_packet(self, packet) -> Optional[Dot11Info]:
        """
        Parse 802.11 packet

        Args:
            packet: Scapy packet

        Returns:
            Dot11Info object or None if parsing fails
        """
        if not packet.haslayer(Dot11):
            return None

        try:
            dot11 = packet[Dot11]

            # Extract basic info
            info = Dot11Info(
                frame_type=dot11.type,
                frame_subtype=dot11.subtype,
                addr1=dot11.addr1,
                addr2=dot11.addr2,
                addr3=dot11.addr3,
                to_ds=bool(dot11.FCfield & 0x01),
                from_ds=bool(dot11.FCfield & 0x02),
                protected=bool(dot11.FCfield & 0x40)
            )

            # Extract RSSI if RadioTap present
            if packet.haslayer(RadioTap):
                radiotap = packet[RadioTap]
                if hasattr(radiotap, 'dBm_AntSignal'):
                    info.rssi = radiotap.dBm_AntSignal

            # Parse management frames
            if dot11.type == self.TYPE_MANAGEMENT:
                self._parse_management_frame(packet, info)

            return info

        except Exception as e:
            logger.error("parse_error", error=str(e))
            return None

    def _parse_management_frame(self, packet, info: Dot11Info):
        """Parse management frame for SSID, channel, etc."""

        # Parse beacon or probe response
        if packet.haslayer(Dot11Beacon) or packet.haslayer(Dot11Elt):
            elt = packet[Dot11Elt]

            while elt:
                # SSID (ID=0)
                if elt.ID == 0:
                    try:
                        info.ssid = elt.info.decode('utf-8', errors='ignore')
                    except:
                        info.ssid = "<hidden>"

                # DS Parameter Set (channel) (ID=3)
                elif elt.ID == 3 and elt.len == 1:
                    info.channel = ord(elt.info)

                # Move to next element
                elt = elt.payload.getlayer(Dot11Elt)

    def classify_frame(self, info: Dot11Info) -> str:
        """
        Classify frame type into readable string

        Args:
            info: Parsed frame info

        Returns:
            Human-readable frame classification
        """
        if info.frame_type == self.TYPE_MANAGEMENT:
            subtypes = {
                self.SUBTYPE_BEACON: "Beacon",
                self.SUBTYPE_PROBE_REQ: "Probe Request",
                self.SUBTYPE_PROBE_RESP: "Probe Response",
                self.SUBTYPE_AUTH: "Authentication",
                self.SUBTYPE_DEAUTH: "Deauthentication",
                self.SUBTYPE_ASSOC_REQ: "Association Request",
                self.SUBTYPE_ASSOC_RESP: "Association Response",
                self.SUBTYPE_REASSOC_REQ: "Reassociation Request",
                self.SUBTYPE_REASSOC_RESP: "Reassociation Response",
                self.SUBTYPE_DISASSOC: "Disassociation",
            }
            return subtypes.get(info.frame_subtype, f"Management (subtype {info.frame_subtype})")

        elif info.frame_type == self.TYPE_CONTROL:
            return f"Control (subtype {info.frame_subtype})"

        elif info.frame_type == self.TYPE_DATA:
            return f"Data (subtype {info.frame_subtype})"

        return "Unknown"
```

---

## Step 2.3: Channel Hopper

```python
# File: src/capture/channel_hopper.py

import asyncio
import subprocess
from typing import List
import structlog

logger = structlog.get_logger()

class ChannelHopper:
    """Handle channel hopping for an interface"""

    def __init__(self, interface: str, channels: List[int], dwell_time: int = 2):
        """
        Args:
            interface: Interface name
            channels: List of channels to hop through
            dwell_time: Seconds to stay on each channel
        """
        self.interface = interface
        self.channels = channels
        self.dwell_time = dwell_time
        self.current_channel = channels[0] if channels else 1
        self.running = False
        self._task = None

    async def start(self):
        """Start channel hopping"""
        self.running = True
        self._task = asyncio.create_task(self._hop_loop())
        logger.info(
            "channel_hopper_started",
            interface=self.interface,
            channels=self.channels
        )

    async def stop(self):
        """Stop channel hopping"""
        self.running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    async def _hop_loop(self):
        """Channel hopping loop"""
        idx = 0

        while self.running:
            channel = self.channels[idx]

            # Set channel
            success = await self._set_channel(channel)
            if success:
                self.current_channel = channel
                logger.debug(
                    "channel_hop",
                    interface=self.interface,
                    channel=channel
                )

            # Dwell
            await asyncio.sleep(self.dwell_time)

            # Next channel (circular)
            idx = (idx + 1) % len(self.channels)

    async def _set_channel(self, channel: int) -> bool:
        """Set channel on interface"""
        try:
            proc = await asyncio.create_subprocess_exec(
                'iw', 'dev', self.interface, 'set', 'channel', str(channel),
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL
            )
            await proc.wait()
            return proc.returncode == 0

        except Exception as e:
            logger.error(
                "channel_set_failed",
                interface=self.interface,
                channel=channel,
                error=str(e)
            )
            return False


class MultiChannelHopper:
    """Manage channel hopping for multiple interfaces"""

    def __init__(self, interface_channels: dict, dwell_time: int = 2):
        """
        Args:
            interface_channels: Dict of {interface: [channels]}
            dwell_time: Seconds per channel
        """
        self.hoppers = [
            ChannelHopper(iface, channels, dwell_time)
            for iface, channels in interface_channels.items()
        ]

    async def start_all(self):
        """Start all hoppers"""
        tasks = [hopper.start() for hopper in self.hoppers]
        await asyncio.gather(*tasks)

    async def stop_all(self):
        """Stop all hoppers"""
        tasks = [hopper.stop() for hopper in self.hoppers]
        await asyncio.gather(*tasks)

    def get_current_channels(self) -> dict:
        """Get current channel for each interface"""
        return {
            hopper.interface: hopper.current_channel
            for hopper in self.hoppers
        }
```

---

## Step 2.4: State Tracker

```python
# File: src/state/tracker.py

from typing import Dict, Set, Optional
import time
import sqlite3
from dataclasses import dataclass, asdict
import structlog

logger = structlog.get_logger()

@dataclass
class AccessPoint:
    """Access Point information"""
    bssid: str
    ssid: str
    channel: int
    rssi: int
    first_seen: float
    last_seen: float
    packet_count: int
    clients: Set[str]
    encryption: str = "Unknown"

    def to_dict(self):
        """Convert to dict for JSON serialization"""
        d = asdict(self)
        d['clients'] = list(self.clients)  # Convert set to list
        return d


@dataclass
class Client:
    """Client device information"""
    mac: str
    associated_ap: Optional[str]
    first_seen: float
    last_seen: float
    packet_count: int
    whitelisted: bool = False

    def to_dict(self):
        return asdict(self)


class StateTracker:
    """Track network state (APs, clients, associations)"""

    def __init__(self, db_path: str = "data/database/monitor.db"):
        """
        Initialize state tracker

        Args:
            db_path: Path to SQLite database
        """
        self.db_path = db_path

        # In-memory state
        self.access_points: Dict[str, AccessPoint] = {}
        self.clients: Dict[str, Client] = {}

        # Initialize database
        self._init_database()

    def _init_database(self):
        """Initialize SQLite database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Access Points table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS access_points (
                bssid TEXT PRIMARY KEY,
                ssid TEXT,
                channel INTEGER,
                rssi INTEGER,
                first_seen REAL,
                last_seen REAL,
                packet_count INTEGER,
                encryption TEXT
            )
        """)

        # Clients table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS clients (
                mac TEXT PRIMARY KEY,
                associated_ap TEXT,
                first_seen REAL,
                last_seen REAL,
                packet_count INTEGER,
                whitelisted INTEGER,
                FOREIGN KEY (associated_ap) REFERENCES access_points(bssid)
            )
        """)

        # Associations table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS associations (
                client_mac TEXT,
                ap_bssid TEXT,
                timestamp REAL,
                PRIMARY KEY (client_mac, ap_bssid, timestamp)
            )
        """)

        conn.commit()
        conn.close()

        logger.info("database_initialized", path=self.db_path)

    def update_ap(self, bssid: str, ssid: str, channel: int, rssi: int):
        """
        Update or create access point

        Args:
            bssid: AP BSSID
            ssid: AP SSID
            channel: WiFi channel
            rssi: Signal strength
        """
        now = time.time()

        if bssid in self.access_points:
            # Update existing
            ap = self.access_points[bssid]
            ap.last_seen = now
            ap.packet_count += 1
            ap.rssi = rssi  # Update with latest

            # Update SSID if it was hidden before
            if ap.ssid in ["", "<hidden>"] and ssid:
                ap.ssid = ssid

        else:
            # Create new
            ap = AccessPoint(
                bssid=bssid,
                ssid=ssid or "<hidden>",
                channel=channel,
                rssi=rssi,
                first_seen=now,
                last_seen=now,
                packet_count=1,
                clients=set()
            )
            self.access_points[bssid] = ap

            logger.info("new_ap_detected", bssid=bssid, ssid=ssid, channel=channel)

        # Persist to database
        self._save_ap_to_db(ap)

    def update_client(self, mac: str, associated_ap: Optional[str] = None):
        """
        Update or create client

        Args:
            mac: Client MAC address
            associated_ap: Associated AP BSSID
        """
        now = time.time()

        if mac in self.clients:
            # Update existing
            client = self.clients[mac]
            client.last_seen = now
            client.packet_count += 1

            if associated_ap:
                client.associated_ap = associated_ap

        else:
            # Create new
            client = Client(
                mac=mac,
                associated_ap=associated_ap,
                first_seen=now,
                last_seen=now,
                packet_count=1,
                whitelisted=False
            )
            self.clients[mac] = client

            logger.info("new_client_detected", mac=mac)

        # Update AP's client list
        if associated_ap and associated_ap in self.access_points:
            self.access_points[associated_ap].clients.add(mac)

        # Persist to database
        self._save_client_to_db(client)

    def get_ap(self, bssid: str) -> Optional[AccessPoint]:
        """Get AP by BSSID"""
        return self.access_points.get(bssid)

    def get_client(self, mac: str) -> Optional[Client]:
        """Get client by MAC"""
        return self.clients.get(mac)

    def get_all_aps(self) -> Dict[str, AccessPoint]:
        """Get all tracked APs"""
        return self.access_points.copy()

    def get_all_clients(self) -> Dict[str, Client]:
        """Get all tracked clients"""
        return self.clients.copy()

    def cleanup_old_entries(self, max_age: int = 300):
        """
        Remove entries not seen in max_age seconds

        Args:
            max_age: Maximum age in seconds (default 5 minutes)
        """
        now = time.time()
        cutoff = now - max_age

        # Remove old APs
        old_aps = [
            bssid for bssid, ap in self.access_points.items()
            if ap.last_seen < cutoff
        ]
        for bssid in old_aps:
            del self.access_points[bssid]
            logger.debug("ap_expired", bssid=bssid)

        # Remove old clients
        old_clients = [
            mac for mac, client in self.clients.items()
            if client.last_seen < cutoff
        ]
        for mac in old_clients:
            del self.clients[mac]
            logger.debug("client_expired", mac=mac)

    def _save_ap_to_db(self, ap: AccessPoint):
        """Save AP to database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            INSERT OR REPLACE INTO access_points
            (bssid, ssid, channel, rssi, first_seen, last_seen, packet_count, encryption)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            ap.bssid, ap.ssid, ap.channel, ap.rssi,
            ap.first_seen, ap.last_seen, ap.packet_count, ap.encryption
        ))

        conn.commit()
        conn.close()

    def _save_client_to_db(self, client: Client):
        """Save client to database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            INSERT OR REPLACE INTO clients
            (mac, associated_ap, first_seen, last_seen, packet_count, whitelisted)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            client.mac, client.associated_ap, client.first_seen,
            client.last_seen, client.packet_count, int(client.whitelisted)
        ))

        conn.commit()
        conn.close()

    def get_statistics(self) -> dict:
        """Get current statistics"""
        return {
            'total_aps': len(self.access_points),
            'total_clients': len(self.clients),
            'total_associations': sum(
                len(ap.clients) for ap in self.access_points.values()
            )
        }
```

---

## Step 2.5: Attacker Detection

```python
# File: src/capture/attacker_detector.py

from typing import Optional, List, Dict
from collections import defaultdict
import time
import structlog

logger = structlog.get_logger()

class AttackerDetector:
    """Detect potential attackers by behavior analysis"""

    def __init__(self, deauth_threshold: int = 3):
        """
        Args:
            deauth_threshold: Number of deauths to consider as attack
        """
        self.deauth_threshold = deauth_threshold

        # Track deauth sources
        self.deauth_counts: Dict[str, int] = defaultdict(int)
        self.deauth_timestamps: Dict[str, List[float]] = defaultdict(list)

        self.detected_attacker: Optional[str] = None

    def analyze_packet(self, frame_info) -> Optional[str]:
        """
        Analyze packet for attacker behavior

        Args:
            frame_info: Parsed Dot11Info object

        Returns:
            Attacker MAC if detected, None otherwise
        """
        # Check for deauth frames
        if frame_info.frame_type == 0 and frame_info.frame_subtype == 12:
            source_mac = frame_info.addr2

            # Track deauth from this source
            self.deauth_counts[source_mac] += 1
            self.deauth_timestamps[source_mac].append(time.time())

            # Check threshold
            if self.deauth_counts[source_mac] >= self.deauth_threshold:
                if not self.detected_attacker:
                    self.detected_attacker = source_mac
                    logger.warning(
                        "attacker_detected",
                        mac=source_mac,
                        deauth_count=self.deauth_counts[source_mac]
                    )
                return source_mac

        return None

    def get_attacker_mac(self) -> Optional[str]:
        """Get detected attacker MAC"""
        return self.detected_attacker

    def get_deauth_statistics(self) -> Dict[str, int]:
        """Get deauth statistics by MAC"""
        return dict(self.deauth_counts)
```

---

## Step 2.6: Putting It All Together

```python
# File: src/capture/capture_manager.py

from multiprocessing import Queue
import asyncio
from typing import List
import structlog

from capture.sniffer import PacketSniffer
from capture.parser import PacketParser
from capture.channel_hopper import MultiChannelHopper
from capture.attacker_detector import AttackerDetector
from state.tracker import StateTracker

logger = structlog.get_logger()

class CaptureManager:
    """Manage the entire capture pipeline"""

    def __init__(self, interfaces: List[str], channel_distribution: dict):
        """
        Args:
            interfaces: List of interface names
            channel_distribution: Dict of {interface: [channels]}
        """
        self.interfaces = interfaces
        self.channel_distribution = channel_distribution

        # Components
        self.packet_queue = Queue(maxsize=10000)
        self.sniffer = PacketSniffer(interfaces, self.packet_queue)
        self.parser = PacketParser()
        self.state_tracker = StateTracker()
        self.attacker_detector = AttackerDetector()
        self.channel_hopper = MultiChannelHopper(channel_distribution)

        self.running = False

    def start(self):
        """Start capture system"""
        logger.info("starting_capture_manager")

        # Start packet capture
        self.sniffer.start()

        # Start channel hopping (async)
        asyncio.run(self.channel_hopper.start_all())

        # Start processing packets
        self.running = True
        self._process_packets()

    def stop(self):
        """Stop capture system"""
        logger.info("stopping_capture_manager")
        self.running = False

        # Stop components
        self.sniffer.stop()
        asyncio.run(self.channel_hopper.stop_all())

    def _process_packets(self):
        """Process packets from queue"""
        logger.info("packet_processing_started")

        while self.running:
            try:
                # Get packet from queue (blocking with timeout)
                packet = self.packet_queue.get(timeout=1)

                # Parse packet
                frame_info = self.parser.parse_packet(packet)
                if not frame_info:
                    continue

                # Update state
                if frame_info.frame_type == 0 and frame_info.frame_subtype == 8:
                    # Beacon frame - update AP
                    if frame_info.addr3:  # BSSID
                        self.state_tracker.update_ap(
                            bssid=frame_info.addr3,
                            ssid=frame_info.ssid or "",
                            channel=frame_info.channel or 0,
                            rssi=frame_info.rssi or 0
                        )

                # Check for attacker
                attacker_mac = self.attacker_detector.analyze_packet(frame_info)
                if attacker_mac:
                    logger.warning("attacker_behavior_detected", mac=attacker_mac)

            except Exception as e:
                if self.running:
                    logger.error("packet_processing_error", error=str(e))

        logger.info("packet_processing_stopped")
```

---

## Step 2.7: Testing Phase 2

```python
# File: tests/integration/test_capture_pipeline.py

import pytest
from multiprocessing import Queue
import time

from capture.sniffer import PacketSniffer
from capture.parser import PacketParser
from state.tracker import StateTracker

@pytest.mark.integration
@pytest.mark.requires_hardware
def test_capture_pipeline():
    """Test complete capture pipeline"""

    # Setup
    interfaces = ['wlan0mon']  # Assumes already in monitor mode
    packet_queue = Queue(maxsize=100)

    # Start sniffer
    sniffer = PacketSniffer(interfaces, packet_queue)
    sniffer.start()

    # Capture for 5 seconds
    time.sleep(5)

    # Stop sniffer
    sniffer.stop()

    # Parse packets
    parser = PacketParser()
    state_tracker = StateTracker(db_path=":memory:")  # In-memory DB

    packet_count = 0
    while not packet_queue.empty():
        packet = packet_queue.get()
        frame_info = parser.parse_packet(packet)

        if frame_info:
            packet_count += 1

            # Update state if beacon
            if frame_info.frame_type == 0 and frame_info.frame_subtype == 8:
                state_tracker.update_ap(
                    frame_info.addr3,
                    frame_info.ssid or "",
                    frame_info.channel or 0,
                    frame_info.rssi or 0
                )

    print(f"Captured {packet_count} packets")
    print(f"Detected {len(state_tracker.access_points)} APs")

    assert packet_count > 0
    assert len(state_tracker.access_points) >= 0

# Run with: sudo pytest tests/integration/test_capture_pipeline.py -v -s
```

---

## Step 2.8: Update Main CLI

```python
# File: src/main.py (add to existing)

def cmd_capture(args):
    """Start packet capture"""
    print("Starting packet capture...")

    # Parse interfaces
    interfaces = args.interfaces.split(',')

    # Channel distribution (from config or default)
    channel_distribution = {
        interfaces[0]: [1, 2, 3, 4],
        interfaces[1]: [5, 6, 7, 8, 9] if len(interfaces) > 1 else [],
        interfaces[2]: [10, 11, 12, 13] if len(interfaces) > 2 else [],
    }
    channel_distribution = {k: v for k, v in channel_distribution.items() if v}

    # Create capture manager
    from capture.capture_manager import CaptureManager
    manager = CaptureManager(interfaces, channel_distribution)

    try:
        manager.start()

        # Run until Ctrl+C
        print("Capturing packets (Ctrl+C to stop)...")
        while True:
            time.sleep(1)
            stats = manager.state_tracker.get_statistics()
            print(f"\rAPs: {stats['total_aps']}, Clients: {stats['total_clients']}", end='')

    except KeyboardInterrupt:
        print("\nStopping...")
        manager.stop()

# Add to argparse
capture_parser = subparsers.add_parser('capture', help='Start packet capture')
capture_parser.add_argument('--interfaces', required=True)
```

---

## Phase 2 Complete!

### What We Built:
✅ Multi-process packet capture (one per antenna)
✅ 802.11 frame parser (RadioTap + Dot11)
✅ Channel hopping (async, per-interface)
✅ State tracking (APs, clients, SQLite persistence)
✅ Attacker detection (deauth pattern analysis)
✅ Integration tests

### Test It:
```bash
# Setup monitor mode
sudo python -m src.main setup --interfaces wlan0,wlan1,wlan2

# Start capture
sudo python -m src.main capture --interfaces wlan0,wlan1,wlan2
```

**Next: Phase 3 - Attack Detection**
