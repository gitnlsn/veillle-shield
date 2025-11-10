# Project Roadmap

## WiFi Security Monitoring & Active Deception Tool

This roadmap outlines the development phases for building a complete WiFi security monitoring system with active deception capabilities.

---

## Overview

**Goal**: Build a production-ready WiFi monitoring and defense system that can:
- Detect attacks in real-time
- Deceive attackers with fake data
- Protect network stability
- Scale to multiple WiFi antennas

**Timeline**: 4-6 weeks (depending on complexity and testing depth)

**Language**: Pure Python 3.9+

---

## Phase 1: Foundation & Hardware Management
**Duration**: Week 1 (5-7 days)
**Status**: 📋 Planned

### Objectives
- [ ] Set up project structure
- [ ] Implement hardware detection
- [ ] Implement monitor mode configuration
- [ ] Basic MAC spoofing functionality
- [ ] Multi-antenna coordination

### Deliverables

#### 1.1 Project Setup
```bash
home-wifi-monitor/
├── config/
│   ├── config.yaml (template)
│   └── whitelist.json (template)
├── src/
│   └── __init__.py
├── tests/
│   └── __init__.py
├── requirements.txt
└── setup.py
```

**Tasks**:
- [ ] Create directory structure
- [ ] Set up virtual environment
- [ ] Install dependencies (scapy, pypacker, pyyaml, pydantic, structlog, pytest)
- [ ] Configure git repository
- [ ] Set up logging infrastructure

#### 1.2 Hardware Detection Module
**File**: `src/hardware/detector.py`

**Tasks**:
- [ ] Implement `WiFiDetector.detect_interfaces()`
- [ ] Implement `WiFiDetector.detect_chipset()`
- [ ] Implement `WiFiDetector.check_monitor_capable()`
- [ ] Add interface metadata collection (MAC, driver, status)
- [ ] Write unit tests with mocked system calls

**Expected Output**:
```python
detector = WiFiDetector()
interfaces = detector.detect_interfaces()
# Returns: [{'name': 'wlan0', 'mac': 'aa:bb:cc:dd:ee:ff', ...}, ...]
```

#### 1.3 Monitor Mode Configuration
**File**: `src/hardware/configurator.py`

**Tasks**:
- [ ] Implement `MonitorModeConfigurator.setup_monitor_mode()`
- [ ] Implement `MonitorModeConfigurator.kill_interfering_processes()`
- [ ] Implement `MonitorModeConfigurator.verify_monitor_mode()`
- [ ] Implement `MonitorModeConfigurator.set_channel()`
- [ ] Add error handling and logging
- [ ] Write integration tests

**Expected Output**:
```bash
$ sudo python -m src.main setup --interfaces wlan0,wlan1
✓ wlan0 configured for monitor mode (channel 1)
✓ wlan1 configured for monitor mode (channel 6)
```

#### 1.4 MAC Spoofing Module
**File**: `src/hardware/mac_spoofer.py`

**Tasks**:
- [ ] Implement `generate_random_mac()`
- [ ] Implement `generate_vendor_mac(vendor)`
- [ ] Implement `MACSpoofer.setup_interfaces()`
- [ ] Implement `UnifiedMACManager.set_unified_mac()`
- [ ] Implement `UnifiedMACManager.verify_unified_mac()`
- [ ] Add MAC rotation capability
- [ ] Write unit tests

#### 1.5 Multi-Antenna Setup
**File**: `src/hardware/multi_antenna_setup.py`

**Tasks**:
- [ ] Implement channel distribution logic
- [ ] Implement `MultiAntennaSetup.setup_all_antennas()`
- [ ] Create validation script
- [ ] Test with 2-3 real antennas

### Success Criteria
- ✅ Can detect all WiFi interfaces automatically
- ✅ Can set monitor mode on all interfaces
- ✅ Can set same MAC on all interfaces
- ✅ Each antenna monitors different channel range
- ✅ All changes logged and verifiable

---

## Phase 2: Packet Capture & Processing
**Duration**: Week 2 (5-7 days)
**Status**: 📋 Planned

### Objectives
- [ ] Multi-process packet capture
- [ ] 802.11 frame parsing
- [ ] Channel hopping
- [ ] State management (APs, clients)
- [ ] Attacker detection

### Deliverables

#### 2.1 Packet Sniffer
**File**: `src/capture/sniffer.py`

**Tasks**:
- [ ] Implement `PacketSniffer` with Scapy
- [ ] Multi-process architecture (one process per antenna)
- [ ] Shared memory queue for packet passing
- [ ] Packet filtering (management frames priority)
- [ ] Error recovery and restart logic
- [ ] Performance monitoring (packets/sec)

**Expected Performance**:
- Single antenna: ~10,000+ packets/sec
- Three antennas: ~30,000+ packets/sec combined

#### 2.2 Packet Parser
**File**: `src/capture/parser.py`

**Tasks**:
- [ ] Implement RadioTap layer parsing
- [ ] Implement Dot11 layer parsing
- [ ] Frame type classifier (Management/Control/Data)
- [ ] Extract: SSID, BSSID, MAC addresses, channel, RSSI
- [ ] Use pypacker for performance-critical parsing
- [ ] Write unit tests with sample PCAP files

**Expected Output**:
```python
parser = PacketParser()
info = parser.parse_dot11(packet)
# Returns: Dot11Info(type=0, subtype=8, ssid="Network", bssid="...", ...)
```

#### 2.3 Channel Hopping
**File**: `src/capture/channel_hopper.py`

**Tasks**:
- [ ] Implement `ChannelHopper` class
- [ ] Async channel switching
- [ ] Configurable dwell time (default 2 seconds)
- [ ] Per-antenna channel groups
- [ ] Synchronization across antennas (optional)

#### 2.4 State Tracker
**File**: `src/state/tracker.py`

**Tasks**:
- [ ] In-memory AP tracking (dictionary)
- [ ] In-memory client tracking (dictionary)
- [ ] Association tracking (client ↔ AP)
- [ ] SQLite persistence layer
- [ ] Periodic cleanup (remove old entries)
- [ ] Query API for detectors

**Schema**:
```python
access_points = {
    "AA:BB:CC:DD:EE:FF": {
        "ssid": "Network",
        "channel": 6,
        "first_seen": timestamp,
        "last_seen": timestamp,
        "packet_count": 1523,
        "clients": set([...]),
        "rssi": -45
    }
}
```

#### 2.5 Attacker Detection
**File**: `src/capture/attacker_detector.py`

**Tasks**:
- [ ] Detect MACs sending deauth frames
- [ ] Detect MACs in monitor mode (promiscuous)
- [ ] Identify injection attempts
- [ ] Track suspicious behavior patterns
- [ ] Return attacker MAC for spoofing

### Success Criteria
- ✅ Captures packets from all antennas simultaneously
- ✅ Parses 802.11 frames correctly
- ✅ Tracks all APs and clients in range
- ✅ Channel hopping works smoothly
- ✅ Can identify attacker MAC address

---

## Phase 3: Attack Detection
**Duration**: Week 3 (5-7 days)
**Status**: 📋 Planned

### Objectives
- [ ] Deauth attack detection
- [ ] Evil twin detection
- [ ] Rogue AP detection
- [ ] WPS vulnerability scanning
- [ ] Alert system

### Deliverables

#### 3.1 Deauth Detector
**File**: `src/detection/deauth_detector.py`

**Tasks**:
- [ ] Implement time-windowed counting algorithm
- [ ] Configurable threshold (default: 5 in 10 seconds)
- [ ] Track per (source, bssid) pair
- [ ] Generate high-severity alerts
- [ ] Write unit tests with synthetic deauth packets

**Algorithm**:
```python
class DeauthDetector:
    def analyze(self, packet) -> Optional[Alert]:
        if is_deauth_frame(packet):
            key = (packet.addr2, packet.addr3)
            count_in_window = count_recent(key, window=10)
            if count_in_window >= threshold:
                return Alert(type="DEAUTH_ATTACK", severity="HIGH")
```

#### 3.2 Evil Twin Detector
**File**: `src/detection/evil_twin_detector.py`

**Tasks**:
- [ ] Build SSID-to-BSSID mapping
- [ ] Detect duplicate SSIDs with different BSSIDs
- [ ] RSSI comparison (fake AP often stronger signal)
- [ ] Alert generation with both BSSIDs
- [ ] Write unit tests

#### 3.3 Rogue AP Detector
**File**: `src/detection/rogue_ap_detector.py`

**Tasks**:
- [ ] Load whitelist from config
- [ ] Compare detected APs against whitelist
- [ ] Alert on unknown SSID/BSSID combinations
- [ ] Track first-seen timestamp
- [ ] Write unit tests

#### 3.4 WPS Vulnerability Scanner
**File**: `src/detection/wps_detector.py`

**Tasks**:
- [ ] Detect WPS-enabled APs from beacon frames
- [ ] Check for vulnerable WPS configurations
- [ ] Alert on WPS vulnerabilities
- [ ] Write unit tests

#### 3.5 Alert Manager
**File**: `src/detection/alert_manager.py`

**Tasks**:
- [ ] Centralized alert collection
- [ ] Severity-based routing (LOW, MEDIUM, HIGH, CRITICAL)
- [ ] Deduplication (don't spam same alert)
- [ ] Rate limiting
- [ ] Multi-channel output:
  - [ ] Console (colored output)
  - [ ] File (structured JSON logs)
  - [ ] Database (SQLite)
  - [ ] Email (optional, for critical alerts)

### Success Criteria
- ✅ Detects deauth attacks within 10 seconds
- ✅ Detects evil twin APs accurately
- ✅ Identifies rogue APs via whitelist
- ✅ Alerts are actionable and not duplicated
- ✅ All detectors have >90% test coverage

---

## Phase 4: Deception System (Honeypot)
**Duration**: Week 4-5 (7-10 days)
**Status**: 📋 Planned

### Objectives
- [ ] Fake HTTP authentication injection
- [ ] Fake email credential injection
- [ ] Fake FTP session injection
- [ ] **Fake WPA2 handshake injection**
- [ ] Fake database credential injection
- [ ] Fake Telnet session injection
- [ ] Deception engine coordinator

### Deliverables

#### 4.1 HTTP Auth Faker
**File**: `src/deception/http_faker.py`

**Tasks**:
- [ ] Implement HTTP Basic Auth packet creation
- [ ] Load fake credentials from config
- [ ] Realistic timing (10-45 second intervals)
- [ ] Random URL paths
- [ ] Inject across all antennas
- [ ] Write unit tests

#### 4.2 Email Auth Faker
**File**: `src/deception/email_faker.py`

**Tasks**:
- [ ] Implement POP3 authentication injection
- [ ] Implement IMAP authentication injection
- [ ] Load fake email accounts from config
- [ ] Realistic email addresses and passwords
- [ ] Write unit tests

#### 4.3 FTP Session Faker
**File**: `src/deception/ftp_faker.py`

**Tasks**:
- [ ] Implement complete FTP login sequence
- [ ] USER, PASS, LIST, CWD commands
- [ ] Multiple fake accounts
- [ ] Realistic timing between commands
- [ ] Write unit tests

#### 4.4 WPA Handshake Faker (CRITICAL)
**File**: `src/deception/wpa_handshake_faker.py`

**Tasks**:
- [ ] Research WPA2 4-way handshake structure
- [ ] Implement EAPOL frame generation
- [ ] Create cryptographically valid MIC
- [ ] Use intentionally weak passwords
- [ ] Test with aircrack-ng (should be crackable)
- [ ] Multiple fake networks
- [ ] Write unit tests

**This is the most complex module**:
- Must generate valid EAPOL frames
- Must be crackable by standard tools
- Password should look corporate but be fake

#### 4.5 Database Auth Faker
**File**: `src/deception/database_faker.py`

**Tasks**:
- [ ] Implement MySQL authentication protocol
- [ ] Implement PostgreSQL authentication (optional)
- [ ] Load fake DB credentials from config
- [ ] Write unit tests

#### 4.6 Telnet Session Faker
**File**: `src/deception/telnet_faker.py`

**Tasks**:
- [ ] Implement Telnet login sequence
- [ ] Classic default credentials (cisco/cisco, root/toor)
- [ ] Router-like responses
- [ ] Write unit tests

#### 4.7 Deception Engine Coordinator
**File**: `src/deception/deception_engine.py`

**Tasks**:
- [ ] Coordinate all deception modules
- [ ] Parallel async injection
- [ ] Load fake data from YAML config
- [ ] Timing coordinator (realistic intervals)
- [ ] Per-antenna distribution
- [ ] Rate limiting (don't flood)
- [ ] Start/stop control

### Success Criteria
- ✅ All fake traffic is protocol-accurate
- ✅ Attacker can extract credentials from PCAP
- ✅ Fake WPA handshakes crack successfully
- ✅ Timing appears realistic (random intervals)
- ✅ No impact on real network traffic

---

## Phase 5: Defense Strategies
**Duration**: Week 5 (3-5 days)
**Status**: 📋 Planned

### Objectives
- [ ] Beacon flooding
- [ ] Fast re-authentication
- [ ] Encrypted noise injection
- [ ] Timestamp manipulation
- [ ] Defense coordinator

### Deliverables

#### 5.1 Beacon Flooder
**File**: `src/defense/beacon_flooder.py`

**Tasks**:
- [ ] Generate 100+ fake beacon frames
- [ ] Random SSIDs
- [ ] Vendor MAC addresses
- [ ] Various encryption types (Open, WEP, WPA, WPA2)
- [ ] Continuous injection
- [ ] Configurable intensity

#### 5.2 Fast Re-Authentication
**File**: `src/defense/fast_reauth.py`

**Tasks**:
- [ ] Monitor for deauth on whitelisted clients
- [ ] Inject authentication frames immediately
- [ ] Inject association frames
- [ ] Speed up reconnection
- [ ] Whitelist protection only

#### 5.3 Noise Injector
**File**: `src/defense/noise_injector.py`

**Tasks**:
- [ ] Generate encrypted data frames
- [ ] Random payload (can't be decrypted)
- [ ] Looks legitimate
- [ ] Corrupts attacker's PCAP
- [ ] Configurable intensity

#### 5.4 Defense Coordinator
**File**: `src/defense/defense_coordinator.py`

**Tasks**:
- [ ] Passive defense (always on): beacon flooding
- [ ] Reactive defense (on attack): fast reauth, noise injection
- [ ] Trigger from attack detection
- [ ] Safety controls (max injection rate)
- [ ] Whitelist protection enforcement

### Success Criteria
- ✅ Beacon flooding hides real network
- ✅ Whitelisted clients stay connected during attacks
- ✅ Attacker's PCAP is corrupted with noise
- ✅ No harm to real network traffic

---

## Phase 6: Integration & Testing
**Duration**: Week 6 (5-7 days)
**Status**: 📋 Planned

### Objectives
- [ ] End-to-end integration
- [ ] Comprehensive testing
- [ ] Performance optimization
- [ ] Documentation completion
- [ ] Deployment scripts

### Deliverables

#### 6.1 Main CLI Application
**File**: `src/main.py`

**Tasks**:
- [ ] Implement CLI with argparse/click
- [ ] Commands:
  - [ ] `list-interfaces`: Show available WiFi interfaces
  - [ ] `setup`: Configure monitor mode
  - [ ] `start`: Start monitoring/detection/deception
  - [ ] `stop`: Stop all processes
  - [ ] `alerts`: View real-time alerts
  - [ ] `status`: System status
  - [ ] `validate-hardware`: Pre-flight checks
- [ ] Configuration loading
- [ ] Process orchestration
- [ ] Graceful shutdown
- [ ] Error handling

#### 6.2 Testing Suite

**Unit Tests**:
- [ ] Hardware detection (mocked)
- [ ] Monitor mode setup (mocked)
- [ ] Packet parsing (real PCAP files)
- [ ] All detectors (synthetic packets)
- [ ] All injectors (verify packet structure)

**Integration Tests**:
- [ ] Capture → Parse → Detect flow
- [ ] Detect → Alert flow
- [ ] Deception injection flow
- [ ] Defense trigger flow

**System Tests**:
- [ ] End-to-end with real hardware (if available)
- [ ] Multi-antenna coordination
- [ ] Long-running stability (12+ hours)
- [ ] Attack simulation

**Performance Tests**:
- [ ] Packet processing throughput
- [ ] Memory usage over time
- [ ] CPU usage per antenna
- [ ] Queue backpressure handling

**Coverage Goal**: >80% code coverage

#### 6.3 Configuration System
**File**: `config/config.yaml`

**Tasks**:
- [ ] Create comprehensive config template
- [ ] Pydantic validation schemas
- [ ] Default values
- [ ] Environment variable support
- [ ] Config documentation

#### 6.4 Logging System
**File**: `src/logging/logger.py`

**Tasks**:
- [ ] Structured logging with structlog
- [ ] Log levels (DEBUG, INFO, WARNING, ERROR)
- [ ] Multiple outputs (console, file, database)
- [ ] Log rotation
- [ ] PCAP file rotation (100MB limit)

#### 6.5 Deployment Scripts

**Tasks**:
- [ ] `scripts/setup.sh`: Install dependencies
- [ ] `scripts/start_monitoring.sh`: Start system
- [ ] `scripts/stop_monitoring.sh`: Stop system
- [ ] Systemd service file (optional)
- [ ] Docker container (optional)

### Success Criteria
- ✅ All tests pass
- ✅ CLI is user-friendly
- ✅ System runs stable for 24+ hours
- ✅ Performance meets targets (50k+ pps)
- ✅ All features working together

---

## Phase 7: Documentation & Polish
**Duration**: Ongoing throughout + 2-3 days final
**Status**: 🔄 In Progress

### Completed Documentation
- ✅ README.md
- ✅ architecture.md
- ✅ hardware-setup.md
- ✅ mac-spoofing.md
- ✅ deception-system.md

### Remaining Documentation
- [ ] attack-detection.md
- [ ] defense-strategies.md
- [ ] packet-injection.md
- [ ] configuration.md
- [ ] api-reference.md
- [ ] testing.md
- [ ] performance.md
- [ ] legal-ethics.md

### Additional Documentation
- [ ] CONTRIBUTING.md
- [ ] CHANGELOG.md
- [ ] FAQ.md
- [ ] TROUBLESHOOTING.md

---

## Future Enhancements (Post-MVP)

### Phase 8: Advanced Features (Optional)

#### Web Dashboard
- [ ] Real-time visualization (Grafana/custom)
- [ ] Network map (APs and clients)
- [ ] Alert dashboard
- [ ] Configuration UI
- [ ] Historical analysis

#### Machine Learning
- [ ] Anomaly detection (behavioral)
- [ ] Attack pattern recognition
- [ ] Adaptive thresholds
- [ ] Predictive alerts

#### 5GHz Support
- [ ] Dual-band monitoring
- [ ] 802.11ac/ax support
- [ ] 5GHz-specific attacks

#### Advanced Injection
- [ ] WPA3 handshake injection
- [ ] 802.11w (management frame protection) bypass
- [ ] Karma attack detection
- [ ] Krack attack detection

#### Reporting
- [ ] Automated report generation
- [ ] PDF/HTML output
- [ ] Timeline visualization
- [ ] Attack statistics

#### Integration
- [ ] Webhook alerts (Slack, Discord, Teams)
- [ ] SIEM integration (Splunk, ELK)
- [ ] Threat intelligence feeds
- [ ] Automated response actions

---

## Development Principles

### Code Quality
- **Type hints**: All functions have type annotations
- **Docstrings**: All modules, classes, functions documented
- **Testing**: >80% code coverage
- **Linting**: pylint, mypy, bandit (security)
- **Formatting**: black, isort

### Security
- **Privilege separation**: Drop root after setup
- **Input validation**: All packet data validated
- **No secrets in code**: Use environment variables
- **Secure defaults**: Whitelist protection enabled

### Performance
- **Multi-processing**: Bypass Python GIL
- **Efficient parsing**: Use pypacker where possible
- **Bounded resources**: Queue limits, memory limits
- **Profiling**: Regular performance profiling

### Usability
- **Clear CLI**: Intuitive commands
- **Good defaults**: Works out of box
- **Helpful errors**: Clear error messages
- **Documentation**: Comprehensive and accurate

---

## Milestones & Timeline

| Milestone | Duration | Completion Criteria |
|-----------|----------|-------------------|
| **M1: Foundation** | Week 1 | Hardware detection, monitor mode, MAC spoofing working |
| **M2: Capture** | Week 2 | Multi-antenna capture, parsing, state tracking working |
| **M3: Detection** | Week 3 | All attack detectors implemented and tested |
| **M4: Deception** | Week 4-5 | All fake traffic injection working, WPA handshakes crackable |
| **M5: Defense** | Week 5 | Beacon flooding, reauth, noise injection working |
| **M6: Integration** | Week 6 | Full system working end-to-end, tested, documented |
| **M7: Release** | Week 6+ | All documentation complete, deployment ready |

**Total**: 6-8 weeks to production-ready system

---

## Risk Assessment

| Risk | Impact | Mitigation |
|------|--------|------------|
| Hardware incompatibility | High | Test with multiple chipsets, document requirements |
| WPA handshake injection complexity | High | Research thoroughly, use existing tools as reference |
| Performance bottlenecks | Medium | Profile early, optimize hot paths, use pypacker |
| Legal concerns | High | Clear documentation, authorization templates |
| False positives in detection | Medium | Tunable thresholds, extensive testing |
| Stability issues | Medium | Error recovery, process isolation, monitoring |

---

## Success Metrics

### Functional
- ✅ Detects 95%+ of deauth attacks within 10 seconds
- ✅ Fake WPA handshakes crack successfully with aircrack-ng
- ✅ System runs stable for 24+ hours
- ✅ All antennas capture simultaneously

### Performance
- ✅ 50,000+ packets/second throughput (3 antennas)
- ✅ <100ms detection latency
- ✅ <300MB memory usage
- ✅ <80% CPU usage on Raspberry Pi 4

### Quality
- ✅ >80% test coverage
- ✅ Zero critical security issues (bandit scan)
- ✅ All type checks pass (mypy)
- ✅ Documentation complete

---

## Current Status

📊 **Overall Progress**: ~10% (Documentation phase)

| Phase | Status | Progress |
|-------|--------|----------|
| Phase 1: Foundation | 📋 Planned | 0% |
| Phase 2: Capture | 📋 Planned | 0% |
| Phase 3: Detection | 📋 Planned | 0% |
| Phase 4: Deception | 📋 Planned | 0% |
| Phase 5: Defense | 📋 Planned | 0% |
| Phase 6: Integration | 📋 Planned | 0% |
| Phase 7: Documentation | 🔄 In Progress | 40% |

**Next Steps**:
1. Complete remaining documentation (attack-detection.md, etc.)
2. Begin Phase 1: Foundation implementation
3. Set up development environment and testing framework

---

## Resources Needed

### Hardware
- 3+ USB WiFi adapters with monitor mode support
- Raspberry Pi 4 (4GB+ RAM) or equivalent Linux system
- Powered USB hub (recommended)
- MicroSD card (32GB+)

### Software
- Python 3.9+
- Linux OS (Raspberry Pi OS, Kali, Ubuntu)
- Git for version control
- Testing devices (phones, laptops) for validation

### Knowledge
- 802.11 protocol understanding
- Python multiprocessing
- Scapy packet manipulation
- WPA2 cryptography (for handshake injection)
- Network security fundamentals

---

## Contact & Contribution

This is currently a solo project. Future contributions will focus on:
- Additional attack detection algorithms
- More sophisticated deception techniques
- Performance optimizations
- Platform support (BSD, macOS)

---

**Last Updated**: 2025-11-10
**Version**: 1.0
**Status**: Active Development
