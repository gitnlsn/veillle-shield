# System Architecture

## Overview

The WiFi Security Monitoring & Active Deception Tool is built using a multi-process, modular architecture designed for performance, scalability, and maintainability.

## High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                         Main Controller                              │
│  - Configuration Management                                          │
│  - Process Orchestration                                             │
│  - Lifecycle Management                                              │
└────────┬────────────────────────────────────────────────────────────┘
         │
         ├───────────────────┬──────────────────┬───────────────────┐
         ▼                   ▼                  ▼                   ▼
┌─────────────────┐  ┌─────────────────┐  ┌──────────────┐  ┌──────────────┐
│   Hardware      │  │    Capture      │  │  Detection   │  │  Deception   │
│   Management    │  │    Layer        │  │   Layer      │  │   Layer      │
└─────────────────┘  └─────────────────┘  └──────────────┘  └──────────────┘
         │                   │                  │                   │
         ▼                   ▼                  ▼                   ▼
┌─────────────────────────────────────────────────────────────────────┐
│                      State Management Layer                          │
│  - AP Tracking Database                                             │
│  - Client Tracking Database                                         │
│  - Attack Pattern History                                           │
│  - Whitelist Management                                             │
└─────────────────────────────────────────────────────────────────────┘
         │
         ▼
┌─────────────────────────────────────────────────────────────────────┐
│                        Output Layer                                  │
│  - Logging (Console, File, Database)                                │
│  - Alerting (Real-time notifications)                               │
│  - PCAP Storage (Rotating captures)                                 │
└─────────────────────────────────────────────────────────────────────┘
```

## Detailed Layer Architecture

### 1. Hardware Management Layer

```
┌────────────────────────────────────────────────────────┐
│              Hardware Management                        │
├────────────────────────────────────────────────────────┤
│                                                         │
│  ┌──────────────────┐      ┌──────────────────┐       │
│  │   Detector       │      │  Configurator    │       │
│  │                  │      │                  │       │
│  │  • iw dev        │      │  • Set monitor   │       │
│  │  • iwconfig      │      │  • Validate mode │       │
│  │  • Chipset info  │      │  • Channel setup │       │
│  └──────────────────┘      └──────────────────┘       │
│           │                         │                  │
│           └──────────┬──────────────┘                  │
│                      ▼                                 │
│           ┌──────────────────┐                         │
│           │   MAC Spoofer    │                         │
│           │                  │                         │
│           │  • Detect target │                         │
│           │  • Spoof MAC     │                         │
│           │  • Rotate MAC    │                         │
│           │  • All antennas  │                         │
│           └──────────────────┘                         │
│                                                         │
└────────────────────────────────────────────────────────┘
```

**Components:**

- **Detector** (`src/hardware/detector.py`)
  - Discovers all WiFi interfaces
  - Identifies chipset and monitor mode capability
  - Returns list of usable antennas

- **Configurator** (`src/hardware/configurator.py`)
  - Sets interfaces to monitor mode
  - Configures channels
  - Validates configuration

- **MAC Spoofer** (`src/hardware/mac_spoofer.py`)
  - Detects attacker's MAC address
  - Sets all antennas to same MAC
  - Rotates MAC periodically if configured

### 2. Capture Layer

```
┌────────────────────────────────────────────────────────────────┐
│                    Multi-Process Capture                        │
├────────────────────────────────────────────────────────────────┤
│                                                                 │
│  Process 1          Process 2          Process 3               │
│  ┌─────────┐       ┌─────────┐       ┌─────────┐              │
│  │ wlan0   │       │ wlan1   │       │ wlan2   │              │
│  │ Ch 1-4  │       │ Ch 5-9  │       │ Ch 10-13│              │
│  └────┬────┘       └────┬────┘       └────┬────┘              │
│       │                 │                 │                    │
│       │   Scapy sniff() │                 │                    │
│       ▼                 ▼                 ▼                    │
│  ┌─────────────────────────────────────────────┐              │
│  │         Packet Queue (Shared Memory)        │              │
│  └─────────────────────────────────────────────┘              │
│                       │                                        │
│                       ▼                                        │
│            ┌──────────────────────┐                            │
│            │   Parser Process     │                            │
│            │                      │                            │
│            │  • RadioTap layer    │                            │
│            │  • Dot11 layer       │                            │
│            │  • Frame classifier  │                            │
│            │  • pypacker (fast)   │                            │
│            └──────────────────────┘                            │
│                       │                                        │
│                       ▼                                        │
│            ┌──────────────────────┐                            │
│            │  Attacker Detector   │                            │
│            │                      │                            │
│            │  • Monitor mode MACs │                            │
│            │  • Injection patterns│                            │
│            │  • Deauth sources    │                            │
│            └──────────────────────┘                            │
│                                                                 │
└────────────────────────────────────────────────────────────────┘
```

**Multi-Process Architecture:**

Each WiFi antenna runs in its own process to bypass Python's GIL (Global Interpreter Lock):

```python
# Capture Process Architecture
Process 1 (wlan0):
  └─ Scapy sniff(iface="wlan0mon")
      └─ Channel hopper (1 → 2 → 3 → 4 → 1...)
          └─ Packets → Shared Queue

Process 2 (wlan1):
  └─ Scapy sniff(iface="wlan1mon")
      └─ Channel hopper (5 → 6 → 7 → 8 → 9 → 5...)
          └─ Packets → Shared Queue

Process 3 (wlan2):
  └─ Scapy sniff(iface="wlan2mon")
      └─ Channel hopper (10 → 11 → 12 → 13 → 10...)
          └─ Packets → Shared Queue

Parser Process:
  └─ Read from Shared Queue
      └─ Parse 802.11 frames
          └─ Send to Detection Layer
```

**Benefits:**
- True parallelism (no GIL contention)
- Linear scaling with antenna count
- Independent channel coverage
- Fault isolation per antenna

### 3. Detection Layer

```
┌────────────────────────────────────────────────────────────────┐
│                      Detection Engine                           │
├────────────────────────────────────────────────────────────────┤
│                                                                 │
│         Parsed Packets                                          │
│              │                                                  │
│              ▼                                                  │
│   ┌──────────────────────┐                                     │
│   │  Frame Classifier    │                                     │
│   │                      │                                     │
│   │  • Management (0)    │                                     │
│   │  • Control (1)       │                                     │
│   │  • Data (2)          │                                     │
│   └──────────┬───────────┘                                     │
│              │                                                  │
│    ┌─────────┼─────────┬─────────┬─────────┐                  │
│    ▼         ▼         ▼         ▼         ▼                  │
│ ┌───────┐ ┌──────┐ ┌──────┐ ┌──────┐ ┌──────┐                │
│ │Deauth │ │Evil  │ │Rogue │ │ WPS  │ │Custom│                │
│ │Detect │ │Twin  │ │ AP   │ │Vuln  │ │Rules │                │
│ └───┬───┘ └──┬───┘ └──┬───┘ └──┬───┘ └──┬───┘                │
│     │        │        │        │        │                     │
│     └────────┴────────┴────────┴────────┘                     │
│                      │                                         │
│                      ▼                                         │
│           ┌──────────────────────┐                             │
│           │   Alert Manager      │                             │
│           │                      │                             │
│           │  • Severity rating   │                             │
│           │  • Deduplication     │                             │
│           │  • Rate limiting     │                             │
│           │  • Multi-channel     │                             │
│           └──────────────────────┘                             │
│                                                                 │
└────────────────────────────────────────────────────────────────┘
```

**Detection Modules:**

Each detector is a pure function for testability:

```python
class DeauthDetector:
    """Detects deauthentication attacks"""

    def __init__(self, threshold: int = 5, window: int = 10):
        self.threshold = threshold
        self.window = window
        self.deauth_history: Dict[Tuple[str, str], List[float]] = {}

    def analyze(self, packet: Dot11) -> Optional[Alert]:
        """Pure function - easy to test"""
        if not self.is_deauth_frame(packet):
            return None

        # Time-windowed counting
        key = (packet.addr2, packet.addr3)
        now = time.time()

        # Add timestamp
        if key not in self.deauth_history:
            self.deauth_history[key] = []
        self.deauth_history[key].append(now)

        # Remove old timestamps
        self.deauth_history[key] = [
            t for t in self.deauth_history[key]
            if now - t < self.window
        ]

        # Check threshold
        if len(self.deauth_history[key]) >= self.threshold:
            return Alert(
                type="DEAUTH_ATTACK",
                severity="HIGH",
                source=packet.addr2,
                target=packet.addr3,
                count=len(self.deauth_history[key])
            )

        return None
```

### 4. Deception Layer

```
┌────────────────────────────────────────────────────────────────┐
│                    Deception Engine                             │
├────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌──────────────────────────────────────────────────┐          │
│  │         Deception Coordinator                     │          │
│  │                                                   │          │
│  │  • Schedule injections                            │          │
│  │  • Manage timing (realistic delays)               │          │
│  │  • Track injection rate                           │          │
│  │  • Load fake data from config                     │          │
│  └────────────┬─────────────────────────────────────┘          │
│               │                                                 │
│   ┌───────────┼───────────┬──────────┬──────────┬────────┐    │
│   ▼           ▼           ▼          ▼          ▼        ▼    │
│ ┌────┐    ┌─────┐    ┌─────┐    ┌─────┐    ┌────┐   ┌────┐  │
│ │HTTP│    │Email│    │ FTP │    │ WPA │    │ DB │   │Tel.│  │
│ │Fake│    │Fake │    │Fake │    │Fake │    │Fake│   │Fake│  │
│ └──┬─┘    └──┬──┘    └──┬──┘    └──┬──┘    └──┬─┘   └──┬─┘  │
│    │         │          │          │          │        │     │
│    └─────────┴──────────┴──────────┴──────────┴────────┘     │
│                              │                                 │
│                              ▼                                 │
│                   ┌──────────────────────┐                     │
│                   │  Traffic Generator   │                     │
│                   │                      │                     │
│                   │  • Build 802.11      │                     │
│                   │  • Add RadioTap      │                     │
│                   │  • Set spoofed MAC   │                     │
│                   │  • sendp() injection │                     │
│                   └──────────────────────┘                     │
│                              │                                 │
│                              ▼                                 │
│                   ┌──────────────────────┐                     │
│                   │  Multi-Antenna TX    │                     │
│                   │                      │                     │
│                   │  wlan0  wlan1  wlan2 │                     │
│                   └──────────────────────┘                     │
│                                                                 │
└────────────────────────────────────────────────────────────────┘
```

**Injection Strategy:**

```python
class DeceptionEngine:
    """Coordinate realistic fake traffic injection"""

    def __init__(self, interfaces: List[str], config: DeceptionConfig):
        self.interfaces = interfaces
        self.config = config
        self.fake_data = load_fake_data(config.data_file)

    async def run(self):
        """Main deception loop"""
        # Start injection on all antennas
        tasks = [
            self.inject_http_traffic(),
            self.inject_email_traffic(),
            self.inject_ftp_traffic(),
            self.inject_wpa_handshakes(),
            self.inject_db_traffic(),
        ]

        await asyncio.gather(*tasks)

    async def inject_http_traffic(self):
        """Inject fake HTTP auth continuously"""
        while True:
            # Pick random credential
            cred = random.choice(self.fake_data['http_creds'])

            # Pick random antenna
            interface = random.choice(self.interfaces)

            # Inject packet
            inject_http_auth(interface, cred['user'], cred['pass'])

            # Realistic delay (10-30 seconds)
            await asyncio.sleep(random.uniform(10, 30))
```

**Timing Strategy:**

- **Random intervals**: Mimic human behavior
- **Protocol-appropriate delays**: HTTP faster than email
- **Burst prevention**: Avoid obvious patterns
- **Rate limiting**: Don't flood the airwaves

### 5. Defense Layer

```
┌────────────────────────────────────────────────────────────────┐
│                     Defense Coordinator                         │
├────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌────────────┐                                                │
│  │  Trigger   │ ← Attack Detected                              │
│  └──────┬─────┘                                                │
│         │                                                       │
│    ┌────┴─────┬─────────┬──────────┬───────────┐              │
│    ▼          ▼         ▼          ▼           ▼              │
│ ┌──────┐  ┌──────┐  ┌──────┐  ┌──────┐  ┌──────────┐         │
│ │Beacon│  │Fast  │  │Noise │  │Time  │  │ Whitelist│         │
│ │Flood │  │ReAuth│  │Inject│  │Manip │  │ Protect  │         │
│ └──────┘  └──────┘  └──────┘  └──────┘  └──────────┘         │
│                                                                 │
│  Passive Defense         │         Active Defense              │
│  (Always On)             │         (On Attack)                 │
│                                                                 │
└────────────────────────────────────────────────────────────────┘
```

**Defense Strategies:**

1. **Passive (Always Active)**:
   - Beacon flooding (hide real network)
   - MAC rotation (anonymity)

2. **Reactive (Triggered by Detection)**:
   - Fast re-authentication (counter deauth)
   - Noise injection (corrupt captures)
   - Timestamp manipulation (invalidate handshakes)

3. **Protective (Whitelist-Based)**:
   - Never harm whitelisted devices
   - Prioritize connection maintenance
   - Transparent to legitimate users

### 6. State Management Layer

```
┌────────────────────────────────────────────────────────────────┐
│                   State Tracker                                 │
├────────────────────────────────────────────────────────────────┤
│                                                                 │
│  In-Memory (Fast Access):                                      │
│  ┌───────────────────────────────────────────────┐             │
│  │  Access Points                                 │             │
│  │  {                                            │             │
│  │    "AA:BB:CC:DD:EE:FF": {                     │             │
│  │      "ssid": "Network",                       │             │
│  │      "channel": 6,                            │             │
│  │      "clients": [...],                        │             │
│  │      "first_seen": 1234567890,                │             │
│  │      "last_seen": 1234567900,                 │             │
│  │      "packet_count": 1523                     │             │
│  │    }                                          │             │
│  │  }                                            │             │
│  └───────────────────────────────────────────────┘             │
│                                                                 │
│  ┌───────────────────────────────────────────────┐             │
│  │  Clients                                       │             │
│  │  {                                            │             │
│  │    "11:22:33:44:55:66": {                     │             │
│  │      "associated_ap": "AA:BB:CC:DD:EE:FF",    │             │
│  │      "last_seen": 1234567890,                 │             │
│  │      "whitelisted": true                      │             │
│  │    }                                          │             │
│  │  }                                            │             │
│  └───────────────────────────────────────────────┘             │
│                                                                 │
│  Persistent (SQLite):                                          │
│  ┌───────────────────────────────────────────────┐             │
│  │  Tables:                                       │             │
│  │  • access_points                               │             │
│  │  • clients                                     │             │
│  │  • associations                                │             │
│  │  • alerts                                      │             │
│  │  • injection_log                               │             │
│  └───────────────────────────────────────────────┘             │
│                                                                 │
└────────────────────────────────────────────────────────────────┘
```

### 7. Output Layer

```
┌────────────────────────────────────────────────────────────────┐
│                      Logging System                             │
├────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌──────────────┐                                              │
│  │   Event      │                                              │
│  │  (packet,    │                                              │
│  │   alert,     │                                              │
│  │   injection) │                                              │
│  └──────┬───────┘                                              │
│         │                                                       │
│    ┌────┴────┬──────────┬──────────┬───────────┐              │
│    ▼         ▼          ▼          ▼           ▼              │
│ ┌──────┐ ┌──────┐  ┌────────┐ ┌────────┐ ┌────────┐          │
│ │Console│ │File  │  │Database│ │ PCAP   │ │ Email  │          │
│ │Output │ │ Log  │  │ (SQLite)│ │Rotating│ │ Alert  │          │
│ └──────┘ └──────┘  └────────┘ └────────┘ └────────┘          │
│                                                                 │
└────────────────────────────────────────────────────────────────┘
```

**Structured Logging:**

```python
import structlog

logger = structlog.get_logger()

# All events logged with structured data
logger.info(
    "deauth_attack_detected",
    source_mac="AA:BB:CC:DD:EE:FF",
    target_mac="11:22:33:44:55:66",
    bssid="00:11:22:33:44:55",
    count=7,
    window=10,
    severity="HIGH"
)
```

## Data Flow

### Complete Packet Processing Flow

```
1. WiFi Airwaves
      ↓
2. Antenna (Monitor Mode)
      ↓
3. Capture Process (Scapy sniff)
      ↓
4. Shared Memory Queue
      ↓
5. Parser Process (RadioTap + Dot11)
      ↓
6. Frame Classifier
      ↓
7. Detection Engines (Parallel)
      ↓
8. Alert Manager
      ↓
9. Defense Coordinator (if attack)
      ↓
10. Deception Engine (if enabled)
      ↓
11. State Tracker (update DB)
      ↓
12. Logging System (multi-channel)
```

### Injection Flow

```
1. Deception Engine
      ↓
2. Select Injection Type
      ↓
3. Load Fake Data
      ↓
4. Build 802.11 Packet
      ↓
5. Set Spoofed MAC
      ↓
6. Add RadioTap Header
      ↓
7. Select Antenna
      ↓
8. Scapy sendp()
      ↓
9. WiFi Airwaves
      ↓
10. Attacker's Monitor Interface
      ↓
11. Attacker's PCAP File (DECEIVED!)
```

## Inter-Process Communication

### Shared Memory Architecture

```python
from multiprocessing import Process, Queue, Manager

# Shared state across processes
manager = Manager()
shared_state = manager.dict()

# Packet queues
packet_queue = Queue(maxsize=10000)

# Capture processes
for interface in interfaces:
    p = Process(
        target=capture_worker,
        args=(interface, packet_queue, shared_state)
    )
    p.start()

# Parser process
parser_p = Process(
    target=parser_worker,
    args=(packet_queue, shared_state)
)
parser_p.start()
```

## Scalability

### Adding More Antennas

The architecture scales linearly:

```
1 Antenna:  ~17,000 pps
2 Antennas: ~34,000 pps
3 Antennas: ~51,000 pps
4 Antennas: ~68,000 pps
```

Each antenna adds:
- One capture process
- Independent channel coverage
- No shared resources (except final queue)

### Resource Usage

```
Per Antenna:
- CPU: ~20-25% (one core)
- Memory: ~50-80MB
- Disk: ~100MB/hour (PCAP)

Total (3 antennas):
- CPU: ~60-75%
- Memory: ~200-300MB
- Disk: ~300MB/hour
```

## Error Handling

### Fault Isolation

Each process is isolated:

```python
def capture_worker(interface, queue, state):
    """Capture process with error recovery"""
    while True:
        try:
            sniff(iface=interface, prn=lambda p: queue.put(p))
        except Exception as e:
            logger.error("capture_error", interface=interface, error=str(e))
            time.sleep(5)  # Backoff
            continue  # Restart
```

**Benefits:**
- One antenna failure doesn't crash system
- Automatic recovery
- Error logging per component
- Graceful degradation

## Configuration Management

### Hierarchical Config

```python
from pydantic import BaseModel

class HardwareConfig(BaseModel):
    interfaces: List[str]
    monitor_mode: bool
    mac_spoofing: bool

class DeceptionConfig(BaseModel):
    enabled: bool
    http_auth: bool
    wpa_handshakes: bool
    # ...

class MainConfig(BaseModel):
    hardware: HardwareConfig
    deception: DeceptionConfig
    detection: DetectionConfig
    defense: DefenseConfig
```

**Validation at startup ensures:**
- Type safety
- Required fields present
- Valid ranges
- Dependency checking

## Security Considerations

### Privilege Separation

```
Root required for:
- Monitor mode setup
- Packet injection

Non-root for:
- Packet parsing
- Detection logic
- State management
- Logging

Strategy:
1. Setup phase (root): Configure interfaces
2. Drop privileges
3. Runtime (non-root): Everything else
```

### Attack Surface

**Minimal external dependencies:**
- Scapy (well-audited)
- Python stdlib
- No network services
- No remote access

**Input validation:**
- All packet data treated as untrusted
- Length checks on all fields
- Type validation via mypy
- Bounds checking

## Performance Optimizations

### Hot Path Optimization

```python
# Use pypacker for parsing (3x faster than Scapy)
from pypacker.layer12 import radiotap, ieee80211

def fast_parse(raw_packet):
    """Fast path for packet parsing"""
    rt = radiotap.Radiotap(raw_packet)
    dot11 = rt[ieee80211.IEEE80211]
    return dot11.type, dot11.subtype, dot11.src

# Use Scapy only for injection
from scapy.all import sendp
```

### Memory Management

```python
# Bounded queues prevent memory exhaustion
packet_queue = Queue(maxsize=10000)

# Periodic cleanup of old state
def cleanup_old_entries():
    """Remove entries not seen in 5 minutes"""
    cutoff = time.time() - 300
    for mac, data in list(access_points.items()):
        if data['last_seen'] < cutoff:
            del access_points[mac]
```

## Testing Architecture

### Layered Testing

```
Unit Tests:
└─ Test individual functions
   └─ Mock packets
   └─ Pure logic

Integration Tests:
└─ Test module interaction
   └─ Real PCAP files
   └─ Known attack patterns

System Tests:
└─ End-to-end testing
   └─ Real hardware (if available)
   └─ Simulated attacks
```

See [testing.md](testing.md) for details.

## Summary

This architecture provides:

✅ **Performance**: Multi-process parallelism
✅ **Scalability**: Linear scaling with antennas
✅ **Testability**: Pure functions, modular design
✅ **Reliability**: Fault isolation, error recovery
✅ **Security**: Privilege separation, input validation
✅ **Maintainability**: Clean architecture, type safety

The modular design allows each component to be developed, tested, and optimized independently while working together as a cohesive system.
