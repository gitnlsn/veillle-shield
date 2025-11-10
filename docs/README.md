# WiFi Security Monitoring & Active Deception Tool

## Overview

A comprehensive WiFi security monitoring and active defense system designed to detect attacks and deceive attackers with realistic fake data. Built entirely in Python with Scapy for maximum control and customization.

## Key Features

### 1. Hardware Management
- **Auto-detection**: Automatically discover all WiFi interfaces
- **Monitor Mode**: Configure multiple antennas for monitor mode simultaneously
- **MAC Spoofing**: Set all antennas to attacker's MAC or random MAC addresses
- **Multi-Antenna Support**: Handle 3+ antennas with independent channel coverage

### 2. Packet Capture & Processing
- **Real-time Capture**: Multi-process architecture for parallel packet capture
- **802.11 Frame Parsing**: Complete RadioTap and Dot11 layer parsing
- **Channel Coverage**: Distribute antennas across channels 1-13 for full spectrum coverage
- **State Tracking**: Track access points, clients, and their relationships

### 3. Attack Detection
- **Deauth Attack Detection**: Identify deauthentication flooding attacks
- **Evil Twin Detection**: Detect duplicate SSIDs with different BSSIDs
- **Rogue AP Detection**: Identify unauthorized access points via whitelist comparison
- **WPS Vulnerability Scanning**: Detect WPS-enabled APs susceptible to attacks
- **Real-time Alerts**: Console, file, and database alerting

### 4. Active Deception System (Honeypot)
- **Fake HTTP Authentication**: Inject realistic unencrypted HTTP Basic Auth
- **Fake Email Credentials**: Generate POP3/IMAP authentication traffic
- **Fake FTP Sessions**: Complete FTP login sequences
- **Fake WPA2 Handshakes**: Craftable handshakes with intentionally weak passwords
- **Fake Database Credentials**: MySQL/PostgreSQL authentication
- **Fake Telnet Sessions**: Old-school protocol with default credentials

### 5. Stealthy Defense Mechanisms
- **Beacon Flooding**: Inject 100+ fake APs to hide real network
- **Fast Re-authentication**: Keep whitelisted clients connected during attacks
- **Encrypted Noise Injection**: Corrupt attacker's PCAP captures
- **Timestamp Manipulation**: Invalidate handshake captures
- **Network Stability**: NO deauth attacks to maintain stable network

## Technology Stack

- **Language**: Python 3.9+
- **Packet Library**: Scapy (capture, parsing, injection)
- **Performance**: multiprocessing, pypacker for fast parsing
- **Testing**: pytest, mypy (type checking)
- **Configuration**: YAML with Pydantic validation
- **Logging**: structlog, SQLite, rotating PCAP files

## Project Structure

```
home-wifi-monitor/
├── config/
│   ├── config.yaml              # Main configuration
│   ├── whitelist.json           # Trusted networks/devices
│   └── deception_data.yaml      # Fake credentials database
├── src/
│   ├── hardware/
│   │   ├── detector.py          # Hardware detection
│   │   ├── configurator.py      # Monitor mode setup
│   │   └── mac_spoofer.py       # MAC address manipulation
│   ├── capture/
│   │   ├── sniffer.py           # Packet capture
│   │   ├── parser.py            # 802.11 frame parsing
│   │   └── attacker_detector.py # Attacker identification
│   ├── detection/
│   │   ├── deauth_detector.py   # Deauth attack detection
│   │   ├── evil_twin_detector.py
│   │   └── rogue_ap_detector.py
│   ├── deception/               # Honeypot system
│   │   ├── traffic_generator.py
│   │   ├── http_faker.py
│   │   ├── email_faker.py
│   │   ├── ftp_faker.py
│   │   ├── wpa_handshake_faker.py
│   │   ├── database_faker.py
│   │   └── deception_engine.py
│   ├── defense/
│   │   ├── beacon_flooder.py
│   │   ├── fast_reauth.py
│   │   ├── noise_injector.py
│   │   └── defense_coordinator.py
│   ├── state/
│   │   └── tracker.py           # State management
│   ├── logging/
│   │   └── logger.py            # Structured logging
│   └── main.py                  # CLI entry point
├── tests/
│   ├── unit/
│   ├── integration/
│   └── fixtures/                # Test PCAP files
├── docs/
│   ├── README.md                # This file
│   ├── architecture.md
│   ├── hardware-setup.md
│   ├── mac-spoofing.md
│   ├── deception-system.md
│   ├── attack-detection.md
│   ├── defense-strategies.md
│   ├── packet-injection.md
│   ├── configuration.md
│   ├── api-reference.md
│   ├── testing.md
│   ├── performance.md
│   └── legal-ethics.md
└── requirements.txt
```

## Quick Start

### Prerequisites

```bash
# Required packages
sudo apt update
sudo apt install -y python3-pip iw airmon-ng

# Python dependencies
pip install scapy pypacker pyyaml pydantic structlog pytest
```

### Basic Usage

```bash
# 1. List available WiFi interfaces
python -m src.main list-interfaces

# 2. Configure antennas for monitor mode
python -m src.main setup --interfaces wlan0,wlan1,wlan2

# 3. Start monitoring with detection only
python -m src.main start --detect-all

# 4. Start with active deception and defense
python -m src.main start --detect-all --deceive --defend

# 5. View real-time alerts
python -m src.main alerts --follow
```

## How It Works

### The Attack Scenario

```
Attacker's Goal:
1. Capture WiFi packets in monitor mode
2. Deauth clients to capture WPA handshakes
3. Crack handshakes to get WiFi password
4. Analyze unencrypted traffic for credentials
5. Write penetration testing report

Your Defense:
1. Detect the attacker's presence
2. Inject realistic fake traffic
3. Waste attacker's time with false data
4. Protect real network stability
5. Make attacker think attack succeeded
```

### The Deception Flow

```
┌─────────────────────────────────────────────────────────┐
│  Attacker captures for 2 hours...                       │
│  • Sees 50,000 packets                                  │
│  • Captures 5 "WPA handshakes"                          │
│  • Sees HTTP auth, FTP, email credentials               │
└─────────────────────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────┐
│  Attacker spends hours analyzing...                     │
│  • Cracks "WPA password": CompanyWiFi2024!              │
│  • Extracts HTTP creds: admin/P@ssw0rd123               │
│  • Finds FTP access: ftpuser/FtpPass456!                │
│  • Discovers MySQL root: MySQLRootPass2024!             │
└─────────────────────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────┐
│  Attacker writes report: "Critical security issues!"    │
│  Reality: 100% fake data, real network untouched        │
└─────────────────────────────────────────────────────────┘
```

## Core Concepts

### MAC Spoofing Strategy

All WiFi antennas are configured to use the **same MAC address** (either the attacker's MAC or a random one):

- **No interference**: Different channels prevent conflicts
- **Attacker confusion**: Sees own MAC sending packets
- **Anonymity**: Your real hardware identity is hidden
- **Multi-channel coverage**: Each antenna handles different channels

See [docs/mac-spoofing.md](mac-spoofing.md) for details.

### Deception System

Inject realistic but completely fake traffic:

- **Unencrypted credentials**: HTTP, FTP, email, Telnet
- **Weak WPA handshakes**: Crackable passwords that lead nowhere
- **Realistic timing**: Random delays, human-like patterns
- **Protocol accuracy**: Proper packet structure
- **Silent operation**: Attacker doesn't suspect deception

See [docs/deception-system.md](deception-system.md) for details.

### Attack Detection

Detect common WiFi attacks without external tools:

- **Deauth attacks**: Time-windowed packet counting
- **Evil twins**: SSID-to-BSSID mapping analysis
- **Rogue APs**: Whitelist comparison
- **Pattern recognition**: Signature-based detection

See [docs/attack-detection.md](attack-detection.md) for details.

## Performance

- **Multi-antenna support**: 3+ antennas simultaneously
- **Packet processing**: ~50,000 packets/second
- **Detection latency**: <100ms from capture to alert
- **Channel coverage**: Full 2.4GHz spectrum (channels 1-13)
- **CPU usage**: ~60-80% on Raspberry Pi 4 (distributed across cores)
- **Memory**: ~200-300MB total

See [docs/performance.md](performance.md) for optimization details.

## Security Considerations

### Legal & Ethical Use

This tool is designed for:

- **Authorized security testing**: With written permission
- **Network defense**: Protecting your own networks
- **Security research**: Educational and research purposes
- **Penetration testing**: Professional engagements only

**NOT for:**

- Unauthorized network monitoring
- Attacking networks you don't own/manage
- Malicious deception
- Illegal surveillance

See [docs/legal-ethics.md](legal-ethics.md) for full guidelines.

### Safety Features

- **Whitelist protection**: Never attack whitelisted devices
- **No deauth attacks**: Maintains network stability
- **Injection rate limits**: Prevents accidental DoS
- **Configurable intensity**: Control deception volume
- **Emergency shutdown**: Quick stop mechanism

## Documentation

- [Architecture](architecture.md) - System design and component interaction
- [Hardware Setup](hardware-setup.md) - WiFi antenna configuration
- [MAC Spoofing](mac-spoofing.md) - MAC address strategies
- [Deception System](deception-system.md) - Honeypot traffic injection
- [Attack Detection](attack-detection.md) - Detection algorithms
- [Defense Strategies](defense-strategies.md) - Active defense mechanisms
- [Packet Injection](packet-injection.md) - Crafting and sending packets
- [Configuration](configuration.md) - Config file reference
- [API Reference](api-reference.md) - Module documentation
- [Testing](testing.md) - Testing strategies
- [Performance](performance.md) - Optimization guide
- [Legal & Ethics](legal-ethics.md) - Usage guidelines

## Contributing

This is a security tool - contributions should focus on:

- Improving detection accuracy
- Adding new deception techniques
- Performance optimizations
- Better testing coverage
- Documentation improvements

## License

Use responsibly and legally. This tool is for authorized security testing only.

## Support

For issues, questions, or contributions, please refer to the detailed documentation in the `docs/` folder.
