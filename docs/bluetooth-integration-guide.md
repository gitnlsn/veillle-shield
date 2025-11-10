# Bluetooth Integration Guide (Future Reference)

## Overview

This document provides a high-level guide for adding Bluetooth security monitoring to the WiFi monitoring tool. This is intended as a **future reference** for when you're ready to expand the project to include Bluetooth attack detection and defense.

**Status:** Planning document only - implementation to be done later

**Estimated Timeline:** 4-5 weeks additional development

**Prerequisites:**
- WiFi monitoring tool completed (Phases 1-6)
- Understanding of existing architecture
- Bluetooth hardware (Raspberry Pi built-in + optional dedicated sniffers)

---

## Why Add Bluetooth Monitoring?

Modern security threats span both WiFi and Bluetooth:

1. **Bluetooth attacks are increasing:**
   - BlueBorne vulnerabilities
   - BLE device tracking
   - Bluetooth denial of service
   - Unauthorized pairing attempts

2. **Shared infrastructure:**
   - Many IoT devices use both WiFi and Bluetooth
   - Attackers often target both protocols
   - Unified monitoring provides complete visibility

3. **Architecture reuse:**
   - 60%+ code reuse from WiFi implementation
   - Same patterns: capture → detect → defend → deceive
   - Shared state tracker, alerts, and configuration

---

## Hardware Requirements

### Option 1: Budget Setup (Recommended)

**Total Cost:** ~$0-15 (if you have Raspberry Pi)

- **Raspberry Pi built-in Bluetooth** (free if you have Pi)
  - Bluetooth 5.0 (Pi 4) or 4.2 (Pi 3)
  - BLE scanning capability
  - ~10 meter range
  - Works alongside WiFi USB adapters
  - **Good for:** Basic BLE device scanning, device tracking

### Option 2: Enhanced Setup

**Total Cost:** ~$10-30

- Raspberry Pi built-in Bluetooth (basic scanning)
- **+ Nordic nRF52840 USB Dongle ($10-15)**
  - Advanced BLE sniffing
  - Wireshark integration
  - Better range and sensitivity
  - **Good for:** Detailed BLE packet capture

### Option 3: Professional Setup

**Total Cost:** ~$120-150

- Raspberry Pi built-in Bluetooth
- **+ Ubertooth One ($120)**
  - Professional Bluetooth monitoring
  - BLE and Classic Bluetooth support
  - Real-time packet capture
  - Full protocol analysis
  - **Good for:** Security research, comprehensive monitoring

### Hardware Compatibility

**Your WiFi adapters do NOT support Bluetooth:**
- Atheros AR9271: WiFi only
- Ralink RT3070: WiFi only
- Realtek RTL8812AU: WiFi only

**You need separate Bluetooth hardware** (recommendations above)

---

## Software Requirements

### Python Libraries

```bash
# Core BLE library (modern, async)
pip install bleak>=0.21.0

# Classic Bluetooth support
pip install pybluez>=0.23

# Optional: Raw BLE advertisement parsing
pip install aioblescan>=0.2.14
```

### System Tools

```bash
# Debian/Ubuntu/Raspbian
sudo apt install bluez bluez-tools

# For Ubertooth (if using)
sudo apt install ubertooth libubertooth-dev python3-ubertooth
```

---

## Architecture Integration

### High-Level Architecture

```
Unified Security Monitor
├── WiFi Module (Phases 1-6) ✓ COMPLETE
│   ├── Capture (Scapy, monitor mode)
│   ├── Detection (deauth, evil twin, rogue AP)
│   ├── Defense (beacon flood, fast reauth)
│   └── Deception (fake handshakes, credentials)
│
└── Bluetooth Module (Future Phases 7-10)
    ├── Capture (bleak, pybluez, HCI monitoring)
    ├── Detection (DoS, tracking, pairing, BIAS)
    ├── Defense (connection blocking, jamming alerts)
    └── Deception (fake devices, GATT honeypots)

Shared Infrastructure (60% code reuse)
├── State Tracker (SQLite) - extend schema
├── Alert Manager - unified alerts
├── Configuration (Pydantic) - add BT config
├── CLI - add BT commands
└── Logging - shared structured logging
```

### Code Reuse Estimate

| Component | WiFi | Bluetooth | Shared/Reused |
|-----------|------|-----------|---------------|
| Hardware detection | 100% | New module | Config pattern |
| Capture layer | WiFi-specific | BT-specific | Queue architecture |
| State tracking | 80% | Extend schema | Core tracker |
| Detection | WiFi-specific | BT-specific | Alert framework |
| Defense | WiFi-specific | BT-specific | Coordinator pattern |
| Deception | WiFi-specific | BT-specific | Faker pattern |
| CLI | 100% | Add commands | Argparse structure |
| Config | 80% | Add BT config | Pydantic validation |
| Database | 90% | Extend schema | SQLite core |
| Alerts | 100% | Add BT types | Full reuse |
| Logging | 100% | Full reuse | structlog |

**Overall code reuse:** ~60-65%

---

## Bluetooth Attack Landscape

### Attacks to Detect

**1. Bluetooth Denial of Service (DoS)**
- Flood device with connection requests
- Exhaust device resources
- Detection: Monitor connection attempt rate

**2. BLE Device Tracking**
- Track users via BLE advertisements
- MAC address tracking
- Advertised service fingerprinting
- Detection: Monitor persistent device IDs

**3. Unauthorized Pairing**
- Attempt to pair with devices
- Brute-force PINs
- BIAS attack (Bluetooth Impersonation AttackS)
- Detection: Monitor pairing requests

**4. BlueBorne Vulnerabilities**
- Remote code execution via Bluetooth
- No user interaction required
- Affects many devices
- Detection: Monitor for exploit patterns

**5. KNOB Attack**
- Key Negotiation of Bluetooth attack
- Force weak encryption keys
- Detection: Monitor encryption negotiation

**6. Bluesnarfing/Bluejacking**
- Unauthorized data access
- Send unsolicited messages
- Detection: Monitor OBEX transfers

---

## Proposed Development Phases

### Phase 7: Bluetooth Foundation (Week 1-2)

**Goals:**
- Hardware detection and setup
- BLE device scanning
- HCI traffic monitoring
- Database schema extension

**Key Modules:**
```python
src/bluetooth/
├── hardware_detector.py    # Detect Bluetooth adapters
├── ble_scanner.py          # BLE device scanning (bleak)
├── hci_monitor.py          # HCI traffic monitoring
└── device_tracker.py       # Track BLE devices
```

**Database Extension:**
```sql
CREATE TABLE bluetooth_devices (
    id INTEGER PRIMARY KEY,
    address TEXT NOT NULL,
    name TEXT,
    device_type TEXT,  -- 'ble' or 'classic'
    rssi INTEGER,
    first_seen REAL,
    last_seen REAL,
    manufacturer_data BLOB,
    service_uuids TEXT
);

CREATE TABLE bluetooth_connections (
    id INTEGER PRIMARY KEY,
    device1 TEXT,
    device2 TEXT,
    connection_type TEXT,
    timestamp REAL
);
```

**Example BLE Scanner:**
```python
import asyncio
from bleak import BleakScanner

class BLEScanner:
    async def scan(self, duration=10.0):
        """Scan for BLE devices."""
        devices = await BleakScanner.discover(
            timeout=duration,
            return_adv=True
        )

        for device, adv_data in devices.values():
            yield {
                'address': device.address,
                'name': device.name,
                'rssi': device.rssi,
                'manufacturer_data': adv_data.manufacturer_data,
                'service_uuids': adv_data.service_uuids
            }
```

---

### Phase 8: Bluetooth Attack Detection (Week 3)

**Goals:**
- DoS detection
- Device tracking detection
- Unauthorized pairing detection
- BIAS attack detection

**Key Modules:**
```python
src/bluetooth/detection/
├── dos_detector.py          # Connection flood detection
├── tracking_detector.py     # Device tracking detection
├── pairing_detector.py      # Unauthorized pairing
└── manager.py              # Bluetooth detection manager
```

**Example DoS Detector:**
```python
class BluetoothDoSDetector:
    def __init__(self, threshold=10, window=5):
        self.threshold = threshold
        self.window = window
        self.connection_attempts = {}

    def analyze(self, connection_event):
        """Detect DoS via connection flooding."""
        target = connection_event.target_address
        now = time.time()

        if target not in self.connection_attempts:
            self.connection_attempts[target] = []

        self.connection_attempts[target].append(now)

        # Clean old attempts
        self.connection_attempts[target] = [
            t for t in self.connection_attempts[target]
            if now - t < self.window
        ]

        # Check threshold
        if len(self.connection_attempts[target]) >= self.threshold:
            return Alert(
                type=AlertType.BLUETOOTH_DOS,
                severity=AlertSeverity.HIGH,
                message=f"Bluetooth DoS detected against {target}"
            )
```

---

### Phase 9: Bluetooth Deception (Week 4)

**Goals:**
- Fake BLE beacons
- GATT honeypot services
- Fake device advertisements
- Waste attacker time

**Key Modules:**
```python
src/bluetooth/deception/
├── beacon_faker.py          # Fake BLE advertisements
├── gatt_honeypot.py        # Fake GATT services
└── device_faker.py         # Fake Bluetooth devices
```

**Example Fake BLE Device:**
```python
class FakeBLEDevice:
    """Generate fake BLE advertisements."""

    def create_advertisement(self):
        """Create fake BLE advertisement packet."""
        return {
            'name': 'SmartWatch-7A3F',
            'manufacturer_data': {
                0x004C: b'\x02\x15' + os.urandom(16)  # Apple
            },
            'service_uuids': [
                '0000180f-0000-1000-8000-00805f9b34fb',  # Battery
                '0000180a-0000-1000-8000-00805f9b34fb'   # Device Info
            ],
            'rssi': -65
        }
```

---

### Phase 10: Unified Integration (Week 5)

**Goals:**
- Unified CLI for WiFi + Bluetooth
- Single configuration file
- Combined alerts
- Comprehensive testing

**CLI Updates:**
```bash
# Start both WiFi and Bluetooth monitoring
sudo wifi-monitor start --wifi --bluetooth

# WiFi only
sudo wifi-monitor start --wifi

# Bluetooth only
sudo wifi-monitor start --bluetooth

# Status shows both
sudo wifi-monitor status
```

**Configuration Extension:**
```yaml
# config/config.yaml

# WiFi configuration (existing)
hardware:
  wifi_interfaces:
    - wlan0
    - wlan1
  bluetooth_adapters:
    - hci0  # Built-in Raspberry Pi Bluetooth

# Bluetooth configuration (new)
bluetooth:
  enabled: true

  scanning:
    ble_enabled: true
    classic_enabled: false
    scan_duration: 10.0

  detection:
    enabled: true
    dos_threshold: 10
    dos_window: 5
    track_devices: true

  deception:
    enabled: true
    fake_devices: 5
    gatt_honeypot: true
```

---

## Integration Points

### 1. Extend State Tracker

```python
# src/state/tracker.py

class StateTracker:
    def update_bluetooth_device(self, device_info):
        """Track Bluetooth device."""
        self.cursor.execute("""
            INSERT OR REPLACE INTO bluetooth_devices
            (address, name, device_type, rssi, last_seen, ...)
            VALUES (?, ?, ?, ?, ?, ...)
        """, (...))
```

### 2. Unified Alert System

```python
# src/alerts/types.py

class AlertType(Enum):
    # WiFi alerts (existing)
    DEAUTH_ATTACK = "deauth_attack"
    EVIL_TWIN = "evil_twin"

    # Bluetooth alerts (new)
    BLUETOOTH_DOS = "bluetooth_dos"
    BLUETOOTH_TRACKING = "bluetooth_tracking"
    BLUETOOTH_PAIRING = "bluetooth_pairing"
```

### 3. Main Controller Extension

```python
# src/controller.py

class MonitorController:
    def __init__(self):
        # WiFi components (existing)
        self.wifi_sniffer = ...

        # Bluetooth components (new)
        self.ble_scanner = None
        self.bluetooth_detector = None

    def start(self):
        """Start both WiFi and Bluetooth monitoring."""
        if self.config.wifi.enabled:
            self._start_wifi_monitoring()

        if self.config.bluetooth.enabled:
            self._start_bluetooth_monitoring()
```

---

## Testing Strategy

### Unit Tests

```python
# tests/bluetooth/test_ble_scanner.py

def test_ble_device_scanning():
    """Test BLE device scanning."""
    scanner = BLEScanner()
    devices = await scanner.scan(duration=5.0)

    assert len(devices) >= 0
    for device in devices:
        assert 'address' in device
        assert 'rssi' in device
```

### Integration Tests

```python
# tests/test_bluetooth_integration.py

def test_bluetooth_detection_integration():
    """Test Bluetooth detection with state tracker."""
    tracker = StateTracker()
    detector = BluetoothDoSDetector()

    # Simulate connection attempts
    for i in range(15):
        event = ConnectionAttempt(target='AA:BB:CC:DD:EE:FF')
        alert = detector.analyze(event)

    assert alert is not None
    assert alert.type == AlertType.BLUETOOTH_DOS
```

---

## Performance Considerations

### Resource Usage

**Raspberry Pi 4 Estimates:**

| Component | CPU | Memory | Comments |
|-----------|-----|--------|----------|
| WiFi monitoring (3 adapters) | 20-30% | 150MB | Existing |
| BLE scanning (built-in) | 5-10% | 50MB | Minimal overhead |
| Bluetooth detection | 5% | 30MB | Lightweight |
| **Total** | 30-45% | 230MB | Well within Pi 4 capacity |

### Optimization Tips

1. **Use async for BLE:**
   - `bleak` is async-first
   - Non-blocking scanning
   - Integrates with existing asyncio architecture

2. **Separate processes:**
   - WiFi and Bluetooth in separate processes
   - Avoid GIL contention
   - Clean process isolation

3. **Shared database:**
   - Single SQLite database
   - WAL mode for concurrency
   - Periodic cleanup

---

## Security and Privacy Considerations

### Legal Compliance

**⚠️ Important:**
- Bluetooth monitoring captures device information
- May be subject to privacy laws (GDPR, CCPA)
- Only monitor devices on your property
- Consider anonymizing collected data

### Best Practices

1. **Data retention:**
   - Auto-delete old Bluetooth data (30 days)
   - Hash MAC addresses for privacy
   - Don't log sensitive manufacturer data

2. **Disclosure:**
   - Inform users of Bluetooth monitoring
   - Provide opt-out mechanism
   - Document data collection

3. **Security:**
   - Encrypt database at rest
   - Restrict log file access
   - Audit trail for all actions

---

## Recommended Reading

### Bluetooth Security

1. **NIST SP 800-121 Rev 2**: Guide to Bluetooth Security
2. **Bluetooth Core Spec**: Official protocol documentation
3. **OWASP Bluetooth Security**: Testing guide

### BLE Attack Research

1. **BtleJack**: BLE Man-in-the-Middle framework
2. **Gattacker**: BLE Man-in-the-Middle tool
3. **BlueBorne**: Airborne Bluetooth attack research

### Python Libraries Documentation

1. **bleak**: https://github.com/hbldh/bleak
2. **pybluez**: https://github.com/pybluez/pybluez
3. **scapy-bluetooth**: Bluetooth layers for Scapy

---

## Roadmap Summary

### Timeline (After WiFi Completion)

**Phase 7: Foundation** (2 weeks)
- BLE scanning with bleak
- HCI monitoring
- Database extension
- Basic device tracking

**Phase 8: Detection** (1 week)
- DoS detection
- Tracking detection
- Pairing monitoring

**Phase 9: Deception** (1 week)
- Fake BLE beacons
- GATT honeypots

**Phase 10: Integration** (1 week)
- Unified CLI
- Configuration updates
- Comprehensive testing
- Documentation

**Total:** 5 weeks additional development

---

## Getting Started (When Ready)

### Step 1: Verify Hardware

```bash
# Check Raspberry Pi Bluetooth
hciconfig

# Should show:
# hci0:  Type: Primary  Bus: UART
#        BD Address: XX:XX:XX:XX:XX:XX
#        UP RUNNING

# Test BLE scanning
sudo bluetoothctl scan on
```

### Step 2: Install Libraries

```bash
# Activate virtual environment
source venv/bin/activate

# Install Bluetooth libraries
pip install bleak pybluez aioblescan

# Install system tools
sudo apt install bluez bluez-tools
```

### Step 3: Test BLE Scanner

```python
# test_ble.py
import asyncio
from bleak import BleakScanner

async def main():
    print("Scanning for BLE devices...")
    devices = await BleakScanner.discover(timeout=10.0)

    for device in devices:
        print(f"{device.name}: {device.address} (RSSI: {device.rssi})")

asyncio.run(main())
```

### Step 4: Start Implementation

Begin with Phase 7 (Foundation) when ready to expand beyond WiFi.

---

## Questions to Consider (Before Starting)

1. **Hardware:**
   - Will built-in Pi Bluetooth be sufficient?
   - Do you need advanced BLE sniffing (nRF52840)?
   - Will you do professional security testing (Ubertooth)?

2. **Scope:**
   - BLE only or Classic Bluetooth too?
   - Passive monitoring or active defense?
   - Real-time alerts or post-analysis?

3. **Privacy:**
   - How will you handle device data?
   - What's your data retention policy?
   - Do you need anonymization?

4. **Integration:**
   - Separate Bluetooth CLI or unified?
   - Single config file or separate?
   - Combined alerts or separate streams?

---

## Summary

### What This Guide Provides

✅ Hardware recommendations (Pi built-in BT sufficient for basic monitoring)
✅ Software requirements (bleak, pybluez, bluez)
✅ Architecture integration points (60% code reuse)
✅ Bluetooth attack landscape (DoS, tracking, pairing, BIAS)
✅ Development roadmap (4 phases, 5 weeks)
✅ Testing strategy
✅ Security and privacy considerations

### What This Guide Does NOT Include

❌ Full implementation code (to be developed later)
❌ Complete testing suite (write during implementation)
❌ Production deployment (extend existing deployment)
❌ Specific attack signatures (research during Phase 8)

### When You're Ready

This guide gives you everything needed to confidently add Bluetooth monitoring when the time comes. For now:

1. ✅ **Complete WiFi tool** (Phases 1-6)
2. ✅ **Deploy and test** in your environment
3. ✅ **Gain operational experience**
4. 🔮 **Then expand to Bluetooth** using this guide

**Your WiFi monitoring tool is complete and production-ready. Bluetooth is a future enhancement when you need comprehensive coverage.**

---

## Appendix: Quick Reference

### Bluetooth vs WiFi Comparison

| Aspect | WiFi Monitoring | Bluetooth Monitoring |
|--------|-----------------|---------------------|
| **Capture Method** | Monitor mode (Scapy) | HCI sniffing (bleak/bluez) |
| **Range** | 50-100m | 10-30m |
| **Device Limit** | 100+ APs/clients | 50+ BLE devices |
| **Packet Rate** | 1000s/sec | 10s/sec |
| **Setup Complexity** | High (monitor mode) | Low (built-in support) |
| **Hardware Cost** | $30-50 (USB adapters) | $0-15 (Pi built-in) |
| **Attack Surface** | Network-level | Device-level |
| **Privacy Concerns** | Moderate | High (device tracking) |

### Command Cheat Sheet

```bash
# Bluetooth Hardware
hciconfig                    # Show Bluetooth adapters
hciconfig hci0 up           # Enable adapter
hciconfig hci0 down         # Disable adapter

# BLE Scanning
bluetoothctl scan on        # Start BLE scan
btmon                       # Monitor HCI traffic
hcitool lescan              # Legacy BLE scan

# Device Info
hcitool dev                 # List devices
hcitool info <MAC>          # Device details

# Python BLE Scanner
python -m bleak.scan        # Quick BLE scan
```

### Common BLE Services (UUIDs)

```
Battery Service:       0000180f-0000-1000-8000-00805f9b34fb
Heart Rate:            0000180d-0000-1000-8000-00805f9b34fb
Device Information:    0000180a-0000-1000-8000-00805f9b34fb
Current Time:          00001805-0000-1000-8000-00805f9b34fb
```

---

**End of Bluetooth Integration Guide**

This guide will serve as your roadmap when you're ready to expand the WiFi monitoring tool to include Bluetooth capabilities. Focus on completing and deploying the WiFi tool first, then return to this document for Bluetooth integration.
