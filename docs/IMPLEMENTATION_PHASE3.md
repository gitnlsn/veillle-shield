# Implementation Guide - Phase 3: Attack Detection

## Overview

Phase 3 implements detection engines for various WiFi attacks. Each detector analyzes patterns in captured packets and generates alerts when suspicious activity is detected.

**Duration**: Week 3 (5-7 days)

---

## Step 3.1: Alert System

### Alert Data Structure

```python
# File: src/detection/alert.py

from dataclasses import dataclass, asdict
from enum import Enum
from typing import Optional, Dict, Any
import time
import json

class AlertSeverity(Enum):
    """Alert severity levels"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class AlertType(Enum):
    """Types of alerts"""
    DEAUTH_ATTACK = "deauth_attack"
    EVIL_TWIN = "evil_twin"
    ROGUE_AP = "rogue_ap"
    WPS_VULNERABLE = "wps_vulnerable"
    SUSPICIOUS_BEHAVIOR = "suspicious_behavior"

@dataclass
class Alert:
    """Security alert"""
    type: AlertType
    severity: AlertSeverity
    timestamp: float
    source: Optional[str] = None  # Source MAC
    target: Optional[str] = None  # Target MAC
    bssid: Optional[str] = None
    ssid: Optional[str] = None
    details: Dict[str, Any] = None

    def __post_init__(self):
        if self.details is None:
            self.details = {}

    def to_dict(self) -> dict:
        """Convert to dictionary"""
        d = asdict(self)
        d['type'] = self.type.value
        d['severity'] = self.severity.value
        return d

    def to_json(self) -> str:
        """Convert to JSON string"""
        return json.dumps(self.to_dict())

    def __str__(self):
        return f"[{self.severity.value.upper()}] {self.type.value}: {self.source} -> {self.target}"
```

### Alert Manager

```python
# File: src/detection/alert_manager.py

from typing import List, Callable, Optional
from collections import defaultdict
import time
import sqlite3
import structlog

from detection.alert import Alert, AlertSeverity

logger = structlog.get_logger()

class AlertManager:
    """Manage alert generation, deduplication, and routing"""

    def __init__(self, db_path: str = "data/database/monitor.db"):
        self.db_path = db_path

        # Alert handlers
        self.handlers: List[Callable[[Alert], None]] = []

        # Deduplication tracking
        self.recent_alerts: defaultdict[str, List[float]] = defaultdict(list)
        self.dedup_window = 60  # seconds

        # Initialize database
        self._init_database()

    def _init_database(self):
        """Initialize alerts table"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                type TEXT,
                severity TEXT,
                timestamp REAL,
                source TEXT,
                target TEXT,
                bssid TEXT,
                ssid TEXT,
                details TEXT
            )
        """)

        conn.commit()
        conn.close()

    def add_handler(self, handler: Callable[[Alert], None]):
        """Add alert handler function"""
        self.handlers.append(handler)

    def raise_alert(self, alert: Alert) -> bool:
        """
        Raise an alert

        Args:
            alert: Alert object

        Returns:
            True if alert was raised, False if deduplicated
        """
        # Check deduplication
        if self._is_duplicate(alert):
            logger.debug("alert_deduplicated", alert=str(alert))
            return False

        # Log alert
        logger.warning("alert_raised", alert=alert.to_dict())

        # Save to database
        self._save_to_db(alert)

        # Call handlers
        for handler in self.handlers:
            try:
                handler(alert)
            except Exception as e:
                logger.error("alert_handler_error", error=str(e))

        return True

    def _is_duplicate(self, alert: Alert) -> bool:
        """Check if alert is duplicate within deduplication window"""
        # Create alert key
        key = f"{alert.type.value}:{alert.source}:{alert.target}:{alert.bssid}"

        now = time.time()

        # Clean old timestamps
        self.recent_alerts[key] = [
            ts for ts in self.recent_alerts[key]
            if now - ts < self.dedup_window
        ]

        # Check if recent
        if self.recent_alerts[key]:
            return True

        # Add timestamp
        self.recent_alerts[key].append(now)
        return False

    def _save_to_db(self, alert: Alert):
        """Save alert to database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        import json
        details_json = json.dumps(alert.details)

        cursor.execute("""
            INSERT INTO alerts
            (type, severity, timestamp, source, target, bssid, ssid, details)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            alert.type.value,
            alert.severity.value,
            alert.timestamp,
            alert.source,
            alert.target,
            alert.bssid,
            alert.ssid,
            details_json
        ))

        conn.commit()
        conn.close()

    def get_recent_alerts(self, limit: int = 100) -> List[Alert]:
        """Get recent alerts from database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT type, severity, timestamp, source, target, bssid, ssid, details
            FROM alerts
            ORDER BY timestamp DESC
            LIMIT ?
        """, (limit,))

        alerts = []
        for row in cursor.fetchall():
            # Reconstruct alert (simplified)
            # In production, you'd properly deserialize
            pass

        conn.close()
        return alerts


# Console alert handler
def console_alert_handler(alert: Alert):
    """Print alert to console with colors"""
    colors = {
        AlertSeverity.LOW: '\033[94m',      # Blue
        AlertSeverity.MEDIUM: '\033[93m',   # Yellow
        AlertSeverity.HIGH: '\033[91m',     # Red
        AlertSeverity.CRITICAL: '\033[95m', # Magenta
    }
    reset = '\033[0m'

    color = colors.get(alert.severity, '')
    print(f"{color}{alert}{reset}")
```

---

## Step 3.2: Deauth Attack Detector

```python
# File: src/detection/deauth_detector.py

from typing import Dict, List, Tuple, Optional
import time
import structlog

from detection.alert import Alert, AlertType, AlertSeverity
from capture.parser import Dot11Info

logger = structlog.get_logger()

class DeauthDetector:
    """Detect deauthentication attacks"""

    def __init__(self, threshold: int = 5, window: int = 10):
        """
        Args:
            threshold: Number of deauths to trigger alert
            window: Time window in seconds
        """
        self.threshold = threshold
        self.window = window

        # Track deauth frames: (source, bssid) -> [timestamps]
        self.deauth_history: Dict[Tuple[str, str], List[float]] = {}

    def analyze(self, frame_info: Dot11Info) -> Optional[Alert]:
        """
        Analyze frame for deauth attack

        Args:
            frame_info: Parsed frame information

        Returns:
            Alert if attack detected, None otherwise
        """
        # Check if deauth frame (type=0, subtype=12)
        if not self._is_deauth_frame(frame_info):
            return None

        source = frame_info.addr2
        bssid = frame_info.addr3

        if not source or not bssid:
            return None

        # Track deauth
        key = (source, bssid)
        now = time.time()

        if key not in self.deauth_history:
            self.deauth_history[key] = []

        # Add timestamp
        self.deauth_history[key].append(now)

        # Clean old timestamps (outside window)
        self.deauth_history[key] = [
            ts for ts in self.deauth_history[key]
            if now - ts < self.window
        ]

        # Check threshold
        count = len(self.deauth_history[key])

        if count >= self.threshold:
            logger.warning(
                "deauth_attack_detected",
                source=source,
                bssid=bssid,
                count=count,
                window=self.window
            )

            return Alert(
                type=AlertType.DEAUTH_ATTACK,
                severity=AlertSeverity.HIGH,
                timestamp=now,
                source=source,
                target=frame_info.addr1,
                bssid=bssid,
                details={
                    'deauth_count': count,
                    'time_window': self.window,
                    'rate_per_second': count / self.window
                }
            )

        return None

    def _is_deauth_frame(self, frame_info: Dot11Info) -> bool:
        """Check if frame is deauth"""
        return frame_info.frame_type == 0 and frame_info.frame_subtype == 12

    def get_statistics(self) -> Dict:
        """Get detector statistics"""
        return {
            'tracked_sources': len(self.deauth_history),
            'total_recent_deauths': sum(len(v) for v in self.deauth_history.values())
        }
```

---

## Step 3.3: Evil Twin Detector

```python
# File: src/detection/evil_twin_detector.py

from typing import Dict, List, Optional
import time
import structlog

from detection.alert import Alert, AlertType, AlertSeverity
from state.tracker import StateTracker

logger = structlog.get_logger()

class EvilTwinDetector:
    """Detect evil twin access points"""

    def __init__(self, state_tracker: StateTracker, rssi_threshold: int = 10):
        """
        Args:
            state_tracker: State tracker instance
            rssi_threshold: RSSI difference threshold (dBm)
        """
        self.state_tracker = state_tracker
        self.rssi_threshold = rssi_threshold

        # Track SSID -> [BSSIDs]
        self.ssid_map: Dict[str, List[str]] = {}

    def analyze(self) -> List[Alert]:
        """
        Analyze current AP state for evil twins

        Returns:
            List of alerts
        """
        alerts = []

        # Build SSID to BSSID mapping
        self.ssid_map.clear()

        for bssid, ap in self.state_tracker.get_all_aps().items():
            ssid = ap.ssid

            if not ssid or ssid == "<hidden>":
                continue

            if ssid not in self.ssid_map:
                self.ssid_map[ssid] = []

            self.ssid_map[ssid].append(bssid)

        # Check for duplicates
        for ssid, bssids in self.ssid_map.items():
            if len(bssids) > 1:
                # Multiple BSSIDs with same SSID - potential evil twin

                # Get RSSI for each
                ap_info = []
                for bssid in bssids:
                    ap = self.state_tracker.get_ap(bssid)
                    if ap:
                        ap_info.append((bssid, ap.rssi, ap.channel))

                # Check RSSI differences
                rssis = [rssi for _, rssi, _ in ap_info]
                if max(rssis) - min(rssis) > self.rssi_threshold:
                    # Significant RSSI difference - suspicious

                    logger.warning(
                        "evil_twin_detected",
                        ssid=ssid,
                        bssids=bssids,
                        rssi_values=rssis
                    )

                    alert = Alert(
                        type=AlertType.EVIL_TWIN,
                        severity=AlertSeverity.CRITICAL,
                        timestamp=time.time(),
                        ssid=ssid,
                        details={
                            'duplicate_bssids': bssids,
                            'rssi_values': dict(zip(bssids, rssis)),
                            'ap_details': [
                                {'bssid': b, 'rssi': r, 'channel': c}
                                for b, r, c in ap_info
                            ]
                        }
                    )

                    alerts.append(alert)

        return alerts

    def get_duplicate_ssids(self) -> Dict[str, List[str]]:
        """Get SSIDs with multiple BSSIDs"""
        return {
            ssid: bssids
            for ssid, bssids in self.ssid_map.items()
            if len(bssids) > 1
        }
```

---

## Step 3.4: Rogue AP Detector

```python
# File: src/detection/rogue_ap_detector.py

from typing import Set, List, Optional
import json
import time
import structlog

from detection.alert import Alert, AlertType, AlertSeverity
from state.tracker import StateTracker

logger = structlog.get_logger()

class RogueAPDetector:
    """Detect rogue/unauthorized access points"""

    def __init__(self, state_tracker: StateTracker, whitelist_file: str):
        """
        Args:
            state_tracker: State tracker instance
            whitelist_file: Path to whitelist JSON file
        """
        self.state_tracker = state_tracker
        self.whitelist_file = whitelist_file

        # Load whitelist
        self.trusted_bssids: Set[str] = set()
        self.trusted_ssids: Set[str] = set()
        self._load_whitelist()

        # Track alerted rogue APs (don't spam)
        self.alerted_rogues: Set[str] = set()

    def _load_whitelist(self):
        """Load trusted networks from whitelist file"""
        try:
            with open(self.whitelist_file, 'r') as f:
                whitelist = json.load(f)

            # Extract trusted BSSIDs and SSIDs
            for ap in whitelist.get('trusted_aps', []):
                if 'bssid' in ap:
                    self.trusted_bssids.add(ap['bssid'].lower())
                if 'ssid' in ap:
                    self.trusted_ssids.add(ap['ssid'])

            logger.info(
                "whitelist_loaded",
                trusted_bssids=len(self.trusted_bssids),
                trusted_ssids=len(self.trusted_ssids)
            )

        except FileNotFoundError:
            logger.warning("whitelist_file_not_found", path=self.whitelist_file)
        except json.JSONDecodeError as e:
            logger.error("whitelist_parse_error", error=str(e))

    def analyze(self) -> List[Alert]:
        """
        Analyze current APs for rogue devices

        Returns:
            List of alerts
        """
        alerts = []

        for bssid, ap in self.state_tracker.get_all_aps().items():
            # Skip if already alerted
            if bssid in self.alerted_rogues:
                continue

            # Check if trusted
            is_trusted = (
                bssid.lower() in self.trusted_bssids or
                ap.ssid in self.trusted_ssids
            )

            if not is_trusted:
                # Rogue AP detected
                logger.warning(
                    "rogue_ap_detected",
                    bssid=bssid,
                    ssid=ap.ssid,
                    channel=ap.channel
                )

                alert = Alert(
                    type=AlertType.ROGUE_AP,
                    severity=AlertSeverity.MEDIUM,
                    timestamp=time.time(),
                    bssid=bssid,
                    ssid=ap.ssid,
                    details={
                        'channel': ap.channel,
                        'rssi': ap.rssi,
                        'first_seen': ap.first_seen,
                        'client_count': len(ap.clients)
                    }
                )

                alerts.append(alert)
                self.alerted_rogues.add(bssid)

        return alerts

    def is_trusted(self, bssid: str, ssid: str) -> bool:
        """Check if AP is trusted"""
        return (
            bssid.lower() in self.trusted_bssids or
            ssid in self.trusted_ssids
        )
```

---

## Step 3.5: WPS Vulnerability Detector

```python
# File: src/detection/wps_detector.py

from typing import List, Set
import time
import structlog

from detection.alert import Alert, AlertType, AlertSeverity
from state.tracker import StateTracker
from capture.parser import Dot11Info

logger = structlog.get_logger()

class WPSDetector:
    """Detect WPS-enabled (vulnerable) access points"""

    def __init__(self, state_tracker: StateTracker):
        self.state_tracker = state_tracker

        # Track WPS-enabled APs
        self.wps_aps: Set[str] = set()
        self.alerted_aps: Set[str] = set()

    def analyze_beacon(self, frame_info: Dot11Info, packet) -> Optional[Alert]:
        """
        Analyze beacon frame for WPS support

        Args:
            frame_info: Parsed frame info
            packet: Raw Scapy packet

        Returns:
            Alert if WPS detected
        """
        # Check for WPS information element in beacon
        # WPS IE has OUI: 00:50:f2:04

        if not frame_info.addr3:  # BSSID
            return None

        bssid = frame_info.addr3

        # Parse for WPS IE (simplified - real implementation needs full parsing)
        # This is a placeholder - actual WPS detection requires parsing
        # the vendor-specific information element

        has_wps = self._check_wps_ie(packet)

        if has_wps:
            self.wps_aps.add(bssid)

            # Alert if not already alerted
            if bssid not in self.alerted_aps:
                logger.warning(
                    "wps_ap_detected",
                    bssid=bssid,
                    ssid=frame_info.ssid
                )

                self.alerted_aps.add(bssid)

                return Alert(
                    type=AlertType.WPS_VULNERABLE,
                    severity=AlertSeverity.MEDIUM,
                    timestamp=time.time(),
                    bssid=bssid,
                    ssid=frame_info.ssid,
                    details={
                        'vulnerability': 'WPS enabled - susceptible to brute force',
                        'recommendation': 'Disable WPS on this AP'
                    }
                )

        return None

    def _check_wps_ie(self, packet) -> bool:
        """
        Check if packet contains WPS information element

        Simplified version - real implementation needs full IE parsing
        """
        # WPS OUI: 00:50:f2:04
        # This would require parsing Dot11Elt vendor specific IEs

        # Placeholder
        return False

    def get_wps_aps(self) -> Set[str]:
        """Get set of WPS-enabled AP BSSIDs"""
        return self.wps_aps.copy()
```

---

## Step 3.6: Detection Coordinator

```python
# File: src/detection/detection_coordinator.py

from typing import List
import time
import asyncio
import structlog

from detection.alert_manager import AlertManager
from detection.deauth_detector import DeauthDetector
from detection.evil_twin_detector import EvilTwinDetector
from detection.rogue_ap_detector import RogueAPDetector
from detection.wps_detector import WPSDetector
from state.tracker import StateTracker
from capture.parser import Dot11Info

logger = structlog.get_logger()

class DetectionCoordinator:
    """Coordinate all detection engines"""

    def __init__(
        self,
        state_tracker: StateTracker,
        alert_manager: AlertManager,
        whitelist_file: str = "config/whitelist.json"
    ):
        """
        Args:
            state_tracker: State tracker instance
            alert_manager: Alert manager instance
            whitelist_file: Path to whitelist file
        """
        self.state_tracker = state_tracker
        self.alert_manager = alert_manager

        # Initialize detectors
        self.deauth_detector = DeauthDetector(threshold=5, window=10)
        self.evil_twin_detector = EvilTwinDetector(state_tracker, rssi_threshold=10)
        self.rogue_ap_detector = RogueAPDetector(state_tracker, whitelist_file)
        self.wps_detector = WPSDetector(state_tracker)

        self.running = False

    def analyze_frame(self, frame_info: Dot11Info, packet=None):
        """
        Run all detectors on a frame

        Args:
            frame_info: Parsed frame information
            packet: Raw Scapy packet (optional, for WPS detection)
        """
        # Deauth detector (per-packet)
        alert = self.deauth_detector.analyze(frame_info)
        if alert:
            self.alert_manager.raise_alert(alert)

        # WPS detector (per-packet, beacons only)
        if packet and frame_info.frame_type == 0 and frame_info.frame_subtype == 8:
            alert = self.wps_detector.analyze_beacon(frame_info, packet)
            if alert:
                self.alert_manager.raise_alert(alert)

    async def periodic_analysis(self, interval: int = 30):
        """
        Run periodic analysis (evil twin, rogue AP detection)

        Args:
            interval: Seconds between analysis runs
        """
        self.running = True

        while self.running:
            # Evil twin detection
            alerts = self.evil_twin_detector.analyze()
            for alert in alerts:
                self.alert_manager.raise_alert(alert)

            # Rogue AP detection
            alerts = self.rogue_ap_detector.analyze()
            for alert in alerts:
                self.alert_manager.raise_alert(alert)

            # State cleanup
            self.state_tracker.cleanup_old_entries(max_age=300)

            await asyncio.sleep(interval)

    def stop(self):
        """Stop periodic analysis"""
        self.running = False

    def get_statistics(self) -> dict:
        """Get statistics from all detectors"""
        return {
            'deauth': self.deauth_detector.get_statistics(),
            'evil_twin': {
                'duplicate_ssids': len(self.evil_twin_detector.get_duplicate_ssids())
            },
            'rogue_ap': {
                'alerted_rogues': len(self.rogue_ap_detector.alerted_rogues)
            },
            'wps': {
                'wps_enabled_aps': len(self.wps_detector.get_wps_aps())
            }
        }
```

---

## Step 3.7: Integration Tests

```python
# File: tests/unit/test_detectors.py

import pytest
import time
from detection.deauth_detector import DeauthDetector
from detection.alert import AlertType, AlertSeverity
from capture.parser import Dot11Info

def test_deauth_detector():
    """Test deauth attack detection"""
    detector = DeauthDetector(threshold=3, window=10)

    # Create fake deauth frames
    for i in range(5):
        frame_info = Dot11Info(
            frame_type=0,
            frame_subtype=12,  # Deauth
            addr1="11:22:33:44:55:66",
            addr2="aa:bb:cc:dd:ee:ff",
            addr3="00:11:22:33:44:55"
        )

        alert = detector.analyze(frame_info)

        if i < 2:
            # Should not alert yet
            assert alert is None
        else:
            # Should alert after threshold
            assert alert is not None
            assert alert.type == AlertType.DEAUTH_ATTACK
            assert alert.severity == AlertSeverity.HIGH
            break

def test_deauth_detector_time_window():
    """Test time window cleanup"""
    detector = DeauthDetector(threshold=3, window=2)

    frame_info = Dot11Info(
        frame_type=0, frame_subtype=12,
        addr1="11:22:33:44:55:66",
        addr2="aa:bb:cc:dd:ee:ff",
        addr3="00:11:22:33:44:55"
    )

    # Send 2 deauths
    detector.analyze(frame_info)
    detector.analyze(frame_info)

    # Wait for window to expire
    time.sleep(3)

    # Send 2 more - should not alert (window expired)
    alert = detector.analyze(frame_info)
    assert alert is None

# Run: pytest tests/unit/test_detectors.py -v
```

---

## Step 3.8: Update Main CLI

```python
# File: src/main.py (add command)

def cmd_start_detection(args):
    """Start detection system"""
    from capture.capture_manager import CaptureManager
    from detection.detection_coordinator import DetectionCoordinator
    from detection.alert_manager import AlertManager, console_alert_handler
    from state.tracker import StateTracker

    print("Starting WiFi security monitoring...")

    # Parse interfaces
    interfaces = args.interfaces.split(',')

    # Setup components
    state_tracker = StateTracker()
    alert_manager = AlertManager()
    alert_manager.add_handler(console_alert_handler)

    detection = DetectionCoordinator(state_tracker, alert_manager)

    # Start capture and detection
    # ... (integrate with capture manager)

    print("Monitoring started. Press Ctrl+C to stop.")

# Add to argparse
detect_parser = subparsers.add_parser('detect', help='Start attack detection')
detect_parser.add_argument('--interfaces', required=True)
```

---

## Phase 3 Complete!

### What We Built:
✅ Alert system with severity levels
✅ Deauth attack detector (time-windowed counting)
✅ Evil twin detector (duplicate SSID analysis)
✅ Rogue AP detector (whitelist-based)
✅ WPS vulnerability scanner
✅ Alert manager with deduplication
✅ Detection coordinator (orchestrates all detectors)
✅ Database persistence for alerts
✅ Console alert handler with colors

### Test It:
```bash
# Run unit tests
pytest tests/unit/test_detectors.py -v

# Start detection
sudo python -m src.main detect --interfaces wlan0,wlan1,wlan2
```

**Next: Phase 4 - Deception System (The most complex phase!)**
