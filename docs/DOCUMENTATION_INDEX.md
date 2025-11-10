# Documentation Index

## Completed Documentation

### ✅ Core Documentation

1. **[README.md](README.md)** - Project overview, quick start, and feature summary
2. **[architecture.md](architecture.md)** - Complete system architecture with diagrams
3. **[hardware-setup.md](hardware-setup.md)** - WiFi antenna detection and monitor mode configuration
4. **[mac-spoofing.md](mac-spoofing.md)** - MAC address spoofing strategies and implementation
5. **[deception-system.md](deception-system.md)** - Honeypot traffic injection techniques

## Remaining Documentation (To Be Created)

### 📋 Attack Detection

**File**: `attack-detection.md`

**Contents**:
- Deauth attack detection algorithm (time-windowed counting)
- Evil twin detection (SSID-to-BSSID mapping)
- Rogue AP detection (whitelist comparison)
- WPS vulnerability scanning
- Alert severity levels and thresholds
- Real-time alert generation

**Key Topics**:
```python
# Deauth Detection Algorithm
class DeauthDetector:
    threshold = 5  # alerts in window
    window = 10    # seconds

    # Track deauth frames per (source, bssid) pair
    # Alert when threshold exceeded in time window
```

### 📋 Defense Strategies

**File**: `defense-strategies.md`

**Contents**:
- Beacon flooding (100+ fake APs)
- Fast re-authentication for whitelisted clients
- Encrypted noise injection to corrupt attacker PCAP
- Timestamp manipulation
- Network stability preservation (no deauth attacks)
- Passive vs active defense triggers

**Key Strategies**:
- **Passive**: Always-on beacon flooding, MAC rotation
- **Reactive**: Triggered by attack detection
- **Protective**: Whitelist-based client protection

### 📋 Packet Injection

**File**: `packet-injection.md`

**Contents**:
- 802.11 frame structure (RadioTap + Dot11)
- Management frames (beacons, probe req/resp, deauth)
- Control frames
- Data frames (with LLC/SNAP/IP/TCP)
- Scapy packet crafting examples
- Injection verification and troubleshooting

**Frame Types**:
```
Type 0 (Management):
  - Subtype 8: Beacon
  - Subtype 12: Deauth
  - Subtype 4/5: Probe Request/Response

Type 2 (Data):
  - Subtype 0: Data
  - With encryption flags
```

### 📋 Configuration

**File**: `configuration.md`

**Complete YAML Schema**:
```yaml
hardware:
  interfaces: [...]
  monitor_mode: {...}
  mac_spoofing: {...}

capture:
  channel_hopping: {...}
  buffer_size: ...
  pcap_rotation: ...

detection:
  deauth_detector: {...}
  evil_twin_detector: {...}
  rogue_ap_detector: {...}
  wps_scanner: {...}

deception:
  enabled: true
  strategies:
    http_auth: {...}
    email_auth: {...}
    ftp_sessions: {...}
    wpa_handshakes: {...}
    database_auth: {...}
    telnet: {...}
  timing:
    realistic_delays: true
    intervals: {...}

defense:
  beacon_flooding: {...}
  fast_reauth: {...}
  noise_injection: {...}
  safety:
    never_deauth: true
    whitelist_protection: true
    max_injection_rate: 1000

logging:
  level: INFO
  destinations: [console, file, database]
  pcap_rotation: 100MB
  alert_methods: [...]

whitelist:
  file: whitelist.json
  trusted_aps: [...]
  trusted_clients: [...]
```

### 📋 API Reference

**File**: `api-reference.md`

**Module Documentation**:

```python
# Hardware Module
src.hardware.detector.WiFiDetector
  .detect_interfaces() -> List[Interface]
  .check_monitor_capable(interface) -> bool

src.hardware.configurator.MonitorModeConfigurator
  .setup_monitor_mode(interface) -> bool
  .set_channel(interface, channel) -> bool

src.hardware.mac_spoofer.MACSpoofer
  .setup_interfaces(interfaces, attacker_mac) -> str
  .generate_random_mac() -> str

# Capture Module
src.capture.sniffer.PacketSniffer
  .start_capture(interface, callback) -> None
  .stop_capture() -> None

src.capture.parser.PacketParser
  .parse_dot11(packet) -> Dot11Info
  .classify_frame(packet) -> FrameType

# Detection Module
src.detection.deauth_detector.DeauthDetector
  .analyze(packet) -> Optional[Alert]

src.detection.evil_twin_detector.EvilTwinDetector
  .analyze(ap_list) -> Optional[Alert]

# Deception Module
src.deception.http_faker.HTTPAuthFaker
  .inject_fake_auth(interface, username, password) -> None

src.deception.wpa_handshake_faker.WPAHandshakeFaker
  .inject_fake_handshake(interface, ssid, password) -> None

# Defense Module
src.defense.beacon_flooder.BeaconFlooder
  .start_flooding(interface, count) -> None

src.defense.noise_injector.NoiseInjector
  .inject_noise(interface, intensity) -> None
```

### 📋 Testing

**File**: `testing.md`

**Test Structure**:
```
tests/
├── unit/
│   ├── test_detectors.py
│   ├── test_parsers.py
│   └── test_injectors.py
├── integration/
│   ├── test_capture_flow.py
│   ├── test_detection_flow.py
│   └── test_deception_flow.py
├── system/
│   └── test_end_to_end.py
└── fixtures/
    ├── deauth_attack.pcap
    ├── evil_twin.pcap
    └── wpa_handshake.pcap
```

**Test Examples**:
```python
# Unit test with mocked packet
def test_deauth_detection():
    detector = DeauthDetector(threshold=3)

    # Create fake deauth packets
    for _ in range(5):
        packet = create_deauth_packet(
            src="aa:bb:cc:dd:ee:ff",
            dst="11:22:33:44:55:66"
        )
        alert = detector.analyze(packet)

    assert alert is not None
    assert alert.severity == "HIGH"

# Integration test with real PCAP
def test_with_real_pcap():
    packets = rdpcap("fixtures/deauth_attack.pcap")
    detector = DeauthDetector()

    alerts = []
    for packet in packets:
        alert = detector.analyze(packet)
        if alert:
            alerts.append(alert)

    assert len(alerts) > 0
```

### 📋 Performance

**File**: `performance.md`

**Optimization Strategies**:

1. **Multi-Process Architecture**
   - One process per antenna
   - Shared memory communication
   - Bypass Python GIL

2. **Fast Packet Parsing**
   - Use pypacker (17,938 pps) instead of Scapy for parsing
   - Use Scapy only for injection
   - Minimize packet copying

3. **Efficient State Management**
   - In-memory dictionaries for hot data
   - SQLite for persistence
   - Periodic cleanup of old entries

4. **Bounded Queues**
   - Prevent memory exhaustion
   - Backpressure handling
   - Drop old packets if queue full

**Benchmarks**:
```
Single Antenna Performance:
- Scapy parsing: ~726 pps
- pypacker parsing: ~17,938 pps
- dpkt parsing: ~12,431 pps

Multi-Antenna (3 antennas):
- Total throughput: ~50,000+ pps
- CPU usage: ~60-75% (RPi 4)
- Memory: ~200-300MB
```

### 📋 Legal & Ethics

**File**: `legal-ethics.md`

**Legal Use Cases**:
- ✅ Authorized penetration testing (written permission)
- ✅ Security research (educational purposes)
- ✅ Network defense (your own networks)
- ✅ CTF competitions and security training

**Illegal Use Cases**:
- ❌ Unauthorized network monitoring
- ❌ Attacking networks without permission
- ❌ Intercepting communications (wiretapping)
- ❌ Denial of service attacks
- ❌ Impersonation for malicious purposes

**Jurisdictional Considerations**:
- USA: Computer Fraud and Abuse Act (CFAA), Wiretap Act
- EU: General Data Protection Regulation (GDPR)
- UK: Computer Misuse Act 1990

**Best Practices**:
1. Always obtain written authorization
2. Define scope of testing
3. Document all activities
4. Protect captured data
5. Report findings responsibly
6. Delete captures after testing

**Authorization Template**:
```
PENETRATION TESTING AUTHORIZATION

I, [Client Name], authorize [Your Name/Company] to perform
wireless security testing on the following networks:

Network SSIDs: [...]
Date Range: [...]
Scope: [...]

Testing may include:
- WiFi packet capture and analysis
- Security vulnerability identification
- Deception/honeypot techniques
- Active defense testing

Signed: _________________ Date: _________
```

## Quick Reference

### Command Cheatsheet

```bash
# List interfaces
python -m src.main list-interfaces

# Setup monitor mode
sudo python -m src.main setup --interfaces wlan0,wlan1,wlan2

# Start monitoring (detection only)
sudo python -m src.main start --detect-all

# Start with deception
sudo python -m src.main start --detect-all --deceive

# Start with full defense
sudo python -m src.main start --detect-all --deceive --defend

# View alerts
python -m src.main alerts --follow

# Stop all
sudo python -m src.main stop
```

### Configuration Quick Reference

```yaml
# Minimal config
hardware:
  interfaces: [wlan0, wlan1, wlan2]

deception:
  enabled: true

defense:
  beacon_flooding: true
  fast_reauth: true

# Full config: See configuration.md
```

### Troubleshooting Quick Reference

```bash
# Check monitor mode
iw dev wlan0 info | grep monitor

# Check if capturing packets
sudo tcpdump -i wlan0 -c 5

# Check MAC address
cat /sys/class/net/wlan0/address

# Kill interfering processes
sudo airmon-ng check kill

# Check logs
tail -f /var/log/wifi-monitor/monitor.log
```

## Documentation Status

| Document | Status | Priority | Size |
|----------|--------|----------|------|
| README.md | ✅ Complete | High | 5KB |
| architecture.md | ✅ Complete | High | 15KB |
| hardware-setup.md | ✅ Complete | High | 12KB |
| mac-spoofing.md | ✅ Complete | High | 10KB |
| deception-system.md | ✅ Complete | High | 14KB |
| attack-detection.md | 📝 Planned | High | ~10KB |
| defense-strategies.md | 📝 Planned | High | ~8KB |
| packet-injection.md | 📝 Planned | Medium | ~10KB |
| configuration.md | 📝 Planned | High | ~6KB |
| api-reference.md | 📝 Planned | Medium | ~8KB |
| testing.md | 📝 Planned | Medium | ~6KB |
| performance.md | 📝 Planned | Low | ~5KB |
| legal-ethics.md | 📝 Planned | High | ~4KB |

## Next Steps

To complete the documentation:

1. Create attack-detection.md with detection algorithms
2. Create defense-strategies.md with active defense techniques
3. Create packet-injection.md with 802.11 frame crafting guide
4. Create configuration.md with complete YAML schema
5. Create api-reference.md with all module APIs
6. Create testing.md with test strategies and examples
7. Create performance.md with optimization techniques
8. Create legal-ethics.md with usage guidelines

All planned documents follow the same detailed, technical style as the completed ones.
