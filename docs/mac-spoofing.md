# MAC Address Spoofing Strategies

## Overview

MAC (Media Access Control) address spoofing is a powerful technique for:
- **Anonymity**: Hide your real hardware identity
- **Deception**: Confuse attackers by using their own MAC
- **Multi-antenna coordination**: Use same MAC across all interfaces

This document explains why and how to spoof MAC addresses in the WiFi monitoring system.

## Understanding MAC Addresses

### What is a MAC Address?

```
Format: AA:BB:CC:DD:EE:FF (6 bytes, 48 bits)

┌──────────────────┬──────────────────┐
│   OUI (24 bits)  │   NIC (24 bits)  │
│ Vendor Assigned  │ Unique ID        │
└──────────────────┴──────────────────┘

Example: 00:1e:13:aa:bb:cc
         └──┬──┘
            └─ Cisco OUI
```

### MAC Address Types

**Universally Administered (UA):**
- Bit 1 of first byte = 0
- Assigned by manufacturer
- Example: `00:1e:13:aa:bb:cc` (Cisco)

**Locally Administered (LA):**
- Bit 1 of first byte = 1
- Can be set by software
- Example: `02:1e:13:aa:bb:cc` (locally set)

**Unicast vs Multicast:**
- Bit 0 of first byte = 0: Unicast
- Bit 0 of first byte = 1: Multicast

### Common Vendor OUIs

```
00:1e:13:xx:xx:xx  → Cisco Systems
00:14:bf:xx:xx:xx  → Linksys
f4:ec:38:xx:xx:xx  → TP-Link
00:0c:29:xx:xx:xx  → VMware
08:00:27:xx:xx:xx  → Oracle VirtualBox
00:50:56:xx:xx:xx  → VMware ESX
```

## Why Spoof MAC Addresses?

### 1. Anonymity

**Without spoofing:**
```
Attacker's monitor mode capture:
- Source MAC: aa:bb:cc:dd:ee:ff (YOUR real hardware)
- Attacker can identify your device
- Can track your activity
- Can target you specifically
```

**With spoofing:**
```
Attacker's capture:
- Source MAC: 02:11:22:33:44:55 (random)
- Cannot identify your device
- Cannot track you
- Anonymous injection
```

### 2. Attacker Confusion

**Using attacker's own MAC:**
```
Attacker captures:
- Deauth from aa:bb:cc:dd:ee:ff (attacker's own MAC!)
- Fake beacons from aa:bb:cc:dd:ee:ff (attacker's own MAC!)
- Strange traffic from own MAC

Attacker's reaction:
"Am I being attacked?"
"Is someone else using my MAC?"
"Is my capture corrupted?"
→ Confusion and paranoia
```

### 3. Multi-Antenna Coordination

**Same MAC on all antennas:**
```
wlan0 (channel 1-4):   MAC aa:bb:cc:dd:ee:ff
wlan1 (channel 5-9):   MAC aa:bb:cc:dd:ee:ff
wlan2 (channel 10-13): MAC aa:bb:cc:dd:ee:ff

Benefit:
- Appears as single device to attacker
- No interference (different channels)
- Unified identity across all antennas
```

## MAC Spoofing Strategies

### Strategy 1: Random MAC (Maximum Anonymity)

**Use case**: Hide your identity completely

```python
import random

def generate_random_mac() -> str:
    """
    Generate a random locally administered unicast MAC address

    Returns:
        MAC address in format AA:BB:CC:DD:EE:FF
    """
    mac = [random.randint(0x00, 0xff) for _ in range(6)]

    # Ensure locally administered (bit 1 = 1)
    # Ensure unicast (bit 0 = 0)
    mac[0] = (mac[0] & 0xfc) | 0x02

    return ':'.join(f'{x:02x}' for x in mac)

# Example output: 02:a4:7b:c9:3f:81
```

**Binary explanation:**
```
Original byte:     10101010 (0xaa)
& 0xfc:           11111100
Result:           10101000
| 0x02:           00000010
Final:            10101010
                  ││
                  │└─ Bit 0 = 0 (unicast)
                  └── Bit 1 = 1 (locally administered)
```

**Advantages:**
- Complete anonymity
- Unpredictable
- Cannot be traced

**Disadvantages:**
- Obviously spoofed (local bit set)
- May look suspicious to advanced analysis

### Strategy 2: Vendor Spoofing (Realistic Disguise)

**Use case**: Appear as legitimate network device

```python
VENDOR_OUIS = {
    'cisco': ['00:1e:13', '00:1e:14', '00:1e:15'],
    'linksys': ['00:14:bf', '00:18:39', '00:1c:10'],
    'tplink': ['f4:ec:38', 'a4:2b:8c', '50:c7:bf'],
    'netgear': ['00:14:6c', '00:1b:2f', '00:1e:2a'],
    'dlink': ['00:05:5d', '00:0d:88', '00:11:95'],
    'asus': ['00:1f:c6', '00:22:15', '00:26:18'],
}

def generate_vendor_mac(vendor: str = 'cisco') -> str:
    """
    Generate MAC with real vendor OUI

    Args:
        vendor: Vendor name (cisco, linksys, tplink, etc.)

    Returns:
        Realistic MAC address
    """
    if vendor not in VENDOR_OUIS:
        vendor = random.choice(list(VENDOR_OUIS.keys()))

    # Pick random OUI for vendor
    oui = random.choice(VENDOR_OUIS[vendor])

    # Generate random NIC portion
    nic = ':'.join(f'{random.randint(0x00, 0xff):02x}' for _ in range(3))

    return f"{oui}:{nic}"

# Example output: 00:1e:13:a4:7b:c9 (looks like Cisco)
```

**Advantages:**
- Looks like legitimate device
- Passes casual inspection
- Less suspicious

**Disadvantages:**
- Still trackable via NIC portion
- Advanced tools can detect inconsistencies

### Strategy 3: Attacker MAC Spoofing (Maximum Deception)

**Use case**: Confuse and deceive the attacker

```python
class AttackerMACSpoofer:
    """Detect and spoof attacker's MAC address"""

    def detect_attacker_mac(self, packets: List) -> Optional[str]:
        """
        Detect attacker's MAC by identifying monitoring behavior

        Attacker characteristics:
        - MAC in monitor mode (promiscuous)
        - Not associated with any AP
        - Source of injection attacks
        - High packet reception (capturing everything)

        Returns:
            Detected attacker MAC or None
        """
        # Track MACs sending deauth frames
        deauth_sources = {}

        for packet in packets:
            if packet.haslayer(Dot11Deauth):
                src = packet.addr2
                deauth_sources[src] = deauth_sources.get(src, 0) + 1

        # MAC sending most deauths is likely attacker
        if deauth_sources:
            attacker_mac = max(deauth_sources, key=deauth_sources.get)
            logger.info(
                "attacker_detected",
                mac=attacker_mac,
                deauth_count=deauth_sources[attacker_mac]
            )
            return attacker_mac

        return None

    def spoof_attacker_mac(self, interface: str, attacker_mac: str):
        """
        Set interface MAC to attacker's MAC

        Args:
            interface: Interface to configure
            attacker_mac: Detected attacker's MAC
        """
        subprocess.run(['ip', 'link', 'set', interface, 'down'])
        subprocess.run(['ip', 'link', 'set', interface, 'address', attacker_mac])
        subprocess.run(['ip', 'link', 'set', interface, 'up'])

        logger.info(
            "mac_spoofed",
            interface=interface,
            spoofed_mac=attacker_mac,
            reason="attacker_deception"
        )
```

**Effect on attacker:**
```
Attacker's PCAP shows:
1. Deauth from aa:bb:cc:dd:ee:ff (attacker's own MAC)
2. Fake beacons from aa:bb:cc:dd:ee:ff (attacker's own MAC)
3. Strange traffic from aa:bb:cc:dd:ee:ff (attacker's own MAC)

Attacker thinks:
"Someone is spoofing MY MAC!"
"Am I compromised?"
"Is there a duplicate device?"
→ Paranoia, confusion, wasted time investigating
```

### Strategy 4: MAC Rotation (Anti-Tracking)

**Use case**: Change MAC periodically to prevent tracking

```python
import asyncio

class MACRotator:
    """Periodically rotate MAC addresses"""

    def __init__(self, interfaces: List[str], interval: int = 300):
        """
        Args:
            interfaces: List of interfaces to rotate
            interval: Rotation interval in seconds (default: 5 minutes)
        """
        self.interfaces = interfaces
        self.interval = interval
        self.running = False

    async def start_rotation(self):
        """Start MAC rotation loop"""
        self.running = True

        while self.running:
            for interface in self.interfaces:
                new_mac = generate_random_mac()
                self.set_mac(interface, new_mac)

                logger.info(
                    "mac_rotated",
                    interface=interface,
                    new_mac=new_mac
                )

            # Wait before next rotation
            await asyncio.sleep(self.interval)

    def set_mac(self, interface: str, mac: str):
        """Change interface MAC address"""
        subprocess.run(['ip', 'link', 'set', interface, 'down'])
        subprocess.run(['ip', 'link', 'set', interface, 'address', mac])
        subprocess.run(['ip', 'link', 'set', interface, 'up'])

    def stop(self):
        """Stop rotation"""
        self.running = False
```

**Benefits:**
- Cannot be tracked over time
- Each rotation appears as new device
- Automated, no manual intervention

## Multi-Antenna Same MAC Strategy

### Why It Works

**Key insight**: Same MAC on different channels doesn't cause interference

```
Traditional WiFi (managed mode):
- Device associates with single AP
- Communicates on single channel
- MAC must be unique on that channel

Monitor mode (injection):
- No association
- Each antenna on different channel
- No collision between channels
```

### Implementation

```python
class UnifiedMACManager:
    """Manage same MAC across all antennas"""

    def set_unified_mac(self, interfaces: List[str], mac: str):
        """
        Set same MAC on all interfaces

        Args:
            interfaces: List of interface names
            mac: MAC address to use

        Why this works:
        - Each interface monitors/injects on different channel
        - Packets on channel 1 don't interfere with channel 6
        - Appears as single device to outside observer
        """
        for interface in interfaces:
            try:
                # Bring down
                subprocess.run(
                    ['ip', 'link', 'set', interface, 'down'],
                    check=True
                )

                # Set MAC
                subprocess.run(
                    ['ip', 'link', 'set', interface, 'address', mac],
                    check=True
                )

                # Bring up
                subprocess.run(
                    ['ip', 'link', 'set', interface, 'up'],
                    check=True
                )

                logger.info(
                    "mac_set",
                    interface=interface,
                    mac=mac
                )

            except subprocess.CalledProcessError as e:
                logger.error(
                    "mac_set_failed",
                    interface=interface,
                    error=str(e)
                )

    def verify_unified_mac(self, interfaces: List[str]) -> bool:
        """Verify all interfaces have same MAC"""
        macs = []

        for interface in interfaces:
            result = subprocess.run(
                ['cat', f'/sys/class/net/{interface}/address'],
                capture_output=True,
                text=True
            )
            macs.append(result.stdout.strip())

        # All should be identical
        return len(set(macs)) == 1
```

### Channel Isolation

```
Channel Spectrum (2.4 GHz):

Ch 1:  2412 MHz  ┌─────┐
Ch 2:  2417 MHz    ┌─────┐
Ch 3:  2422 MHz      ┌─────┐
Ch 4:  2427 MHz        ┌─────┐
Ch 5:  2432 MHz          ┌─────┐
Ch 6:  2437 MHz            ┌─────┐
Ch 7:  2442 MHz              ┌─────┐

Antenna 1 (MAC: AA:AA:AA:AA:AA:AA) → Ch 1
Antenna 2 (MAC: AA:AA:AA:AA:AA:AA) → Ch 6
                                      ↑
                                      No collision!
                                      (5 channels apart)

Even on overlapping channels:
- Timing differences prevent collision
- Monitor mode doesn't ACK
- No association state to conflict
```

## Implementation Example

### Complete MAC Spoofing Module

```python
# src/hardware/mac_spoofer.py

from typing import List, Optional
from enum import Enum
import subprocess
import random
import time

class MACStrategy(Enum):
    """MAC spoofing strategies"""
    RANDOM = "random"
    VENDOR = "vendor"
    ATTACKER = "attacker"
    ROTATE = "rotate"

class MACSpoofer:
    """Handle all MAC spoofing operations"""

    def __init__(self, strategy: MACStrategy = MACStrategy.RANDOM):
        self.strategy = strategy
        self.current_mac: Optional[str] = None
        self.attacker_mac: Optional[str] = None

    def setup_interfaces(
        self,
        interfaces: List[str],
        attacker_mac: Optional[str] = None
    ) -> str:
        """
        Setup all interfaces with spoofed MAC

        Args:
            interfaces: List of interface names
            attacker_mac: Detected attacker MAC (if available)

        Returns:
            MAC address used
        """
        # Determine MAC based on strategy
        if self.strategy == MACStrategy.ATTACKER and attacker_mac:
            target_mac = attacker_mac
            logger.info("using_attacker_mac", mac=attacker_mac)

        elif self.strategy == MACStrategy.VENDOR:
            target_mac = generate_vendor_mac('cisco')
            logger.info("using_vendor_mac", mac=target_mac)

        else:  # RANDOM
            target_mac = generate_random_mac()
            logger.info("using_random_mac", mac=target_mac)

        # Apply to all interfaces
        unified = UnifiedMACManager()
        unified.set_unified_mac(interfaces, target_mac)

        # Verify
        if unified.verify_unified_mac(interfaces):
            self.current_mac = target_mac
            logger.info(
                "mac_spoofing_complete",
                mac=target_mac,
                interfaces=interfaces
            )
            return target_mac
        else:
            raise Exception("MAC spoofing verification failed")

    def inject_packet_with_spoofed_source(
        self,
        packet,
        source_mac: Optional[str] = None
    ):
        """
        Inject packet with spoofed source MAC

        Args:
            packet: Scapy packet to inject
            source_mac: Source MAC (if None, use current)
        """
        if source_mac is None:
            source_mac = self.current_mac

        # Set source MAC in packet
        if packet.haslayer(Dot11):
            packet[Dot11].addr2 = source_mac

        return packet
```

### Usage in Main System

```python
# Main initialization

# 1. Detect attacker (if present)
attacker_detector = AttackerMACSpoofer()
attacker_mac = attacker_detector.detect_attacker_mac(initial_packets)

# 2. Setup MAC spoofing
spoofer = MACSpoofer(strategy=MACStrategy.ATTACKER)
unified_mac = spoofer.setup_interfaces(
    interfaces=['wlan0', 'wlan1', 'wlan2'],
    attacker_mac=attacker_mac
)

logger.info(
    "system_ready",
    unified_mac=unified_mac,
    interfaces=['wlan0', 'wlan1', 'wlan2']
)

# 3. Start monitoring and injection
# All antennas now use same MAC (attacker's or random)
```

## Security Considerations

### Legal Implications

**MAC spoofing is legal when:**
- Used on your own network
- Used with authorization
- For defensive security testing

**MAC spoofing is illegal when:**
- Used to impersonate others on networks you don't own
- Used for unauthorized access
- Used for malicious purposes

### Detection Risks

**Attacker might detect spoofing by:**

1. **Timing analysis**: Multiple packets from same MAC on different channels simultaneously
2. **OUI lookup**: Local bit set (obviously spoofed)
3. **Behavioral analysis**: MAC doesn't match typical device behavior

**Mitigation:**
- Use vendor MACs (appears more legitimate)
- Coordinate timing across antennas
- Ensure realistic packet patterns

### Fingerprinting

Even with MAC spoofing, devices can be fingerprinted by:
- Packet timing patterns
- TCP/IP stack behavior
- Injection technique signatures
- Channel hopping patterns

**Defense in depth:**
- Randomize timing
- Rotate MACs periodically
- Vary injection patterns
- Mix with legitimate traffic

## Configuration

```yaml
# config/config.yaml

mac_spoofing:
  enabled: true

  strategy: "attacker"  # random, vendor, attacker, rotate

  vendor:
    preferred: "cisco"  # cisco, linksys, tplink, netgear, dlink, asus

  rotation:
    enabled: false
    interval: 300  # seconds (5 minutes)

  unified:
    all_antennas_same_mac: true

  attacker_detection:
    enabled: true
    deauth_threshold: 3  # Deauths before considering as attacker
    confidence_level: 0.8
```

## Best Practices

### 1. Always Verify

```python
# After setting MAC, always verify
def verify_mac_set(interface: str, expected_mac: str) -> bool:
    """Verify MAC was set correctly"""
    with open(f'/sys/class/net/{interface}/address') as f:
        actual_mac = f.read().strip()

    return actual_mac.lower() == expected_mac.lower()
```

### 2. Handle Failures Gracefully

```python
try:
    set_mac(interface, new_mac)
except Exception as e:
    logger.error("mac_set_failed", error=str(e))
    # Fall back to hardware MAC
    logger.warning("using_hardware_mac", interface=interface)
```

### 3. Log All Changes

```python
logger.info(
    "mac_changed",
    interface=interface,
    old_mac=old_mac,
    new_mac=new_mac,
    reason=reason,
    timestamp=time.time()
)
```

### 4. Coordinate with Packet Injection

```python
# Ensure injected packets use current spoofed MAC
def inject_with_current_mac(packet):
    packet[Dot11].addr2 = spoofer.current_mac
    sendp(packet, iface=interface)
```

## Troubleshooting

### MAC Not Changing

```bash
# Some drivers don't support MAC change in monitor mode

# Solution: Change MAC before setting monitor mode
sudo ip link set wlan0 down
sudo ip link set wlan0 address 02:11:22:33:44:55
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up
```

### MAC Resets After Mode Change

```bash
# Some drivers reset MAC when changing modes

# Solution: Set MAC after monitor mode
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 down
sudo ip link set wlan0 address 02:11:22:33:44:55
sudo ip link set wlan0 up
```

### Verification Commands

```bash
# Check current MAC
ip link show wlan0 | grep link/ether
cat /sys/class/net/wlan0/address

# Check hardware MAC (original)
ethtool -P wlan0

# Compare all antennas
for i in wlan0 wlan1 wlan2; do
    echo "$i: $(cat /sys/class/net/$i/address)"
done
```

## Summary

MAC spoofing provides:

✅ **Anonymity**: Hide real hardware identity
✅ **Deception**: Confuse attackers with their own MAC
✅ **Coordination**: Unified identity across antennas
✅ **Anti-tracking**: Rotation prevents long-term tracking

**Key Takeaways:**
- Same MAC on all antennas is safe (different channels)
- Using attacker's MAC creates maximum confusion
- Vendor MACs appear more legitimate
- Rotation prevents tracking
- Always verify MAC changes

Next: [Deception System](deception-system.md)
