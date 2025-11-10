# Hardware Setup Guide

## Overview

This guide covers WiFi hardware detection, monitor mode configuration, and multi-antenna setup for the WiFi Security Monitoring tool.

## Prerequisites

### Required Hardware

**WiFi Adapters:**
- External USB WiFi adapters (recommended for Raspberry Pi)
- Chipsets that support monitor mode and packet injection
- Ideally 3+ adapters for full channel coverage

**Recommended Chipsets:**
- **Atheros AR9271** (excellent support, widely available)
- **Ralink RT3070/RT5370** (good compatibility)
- **Realtek RTL8812AU** (dual-band support)
- **MediaTek MT7612U** (good performance)

**Raspberry Pi Considerations:**
- Built-in WiFi (Broadcom/Cypress) requires Nexmon patches
- External USB adapters are more reliable
- Ensure adequate power supply (especially with multiple adapters)

### Required Software

```bash
# Update system
sudo apt update && sudo apt upgrade -y

# Install wireless tools
sudo apt install -y \
    iw \
    wireless-tools \
    net-tools \
    aircrack-ng \
    python3-pip \
    python3-dev

# Install Python dependencies
pip3 install scapy pypacker pyyaml pydantic structlog
```

## Hardware Detection

### Automatic Detection

The tool automatically detects available WiFi interfaces:

```python
# src/hardware/detector.py

from typing import List, Dict
import subprocess
import re

class WiFiDetector:
    """Detect available WiFi interfaces"""

    def detect_interfaces(self) -> List[Dict[str, any]]:
        """
        Detect all WiFi interfaces on the system

        Returns:
            List of interfaces with metadata
        """
        interfaces = []

        # Method 1: Using iw dev (preferred)
        result = subprocess.run(
            ['iw', 'dev'],
            capture_output=True,
            text=True
        )

        current_interface = {}
        for line in result.stdout.split('\n'):
            if 'Interface' in line:
                if current_interface:
                    interfaces.append(current_interface)
                current_interface = {
                    'name': line.split()[-1]
                }
            elif 'addr' in line:
                current_interface['mac'] = line.split()[-1]
            elif 'type' in line:
                current_interface['type'] = line.split()[-1]

        if current_interface:
            interfaces.append(current_interface)

        # Enhance with chipset information
        for interface in interfaces:
            interface['chipset'] = self.detect_chipset(interface['name'])
            interface['monitor_capable'] = self.check_monitor_capable(interface['name'])

        return interfaces

    def detect_chipset(self, interface: str) -> str:
        """Detect WiFi chipset"""
        try:
            result = subprocess.run(
                ['ethtool', '-i', interface],
                capture_output=True,
                text=True
            )
            for line in result.stdout.split('\n'):
                if 'driver:' in line:
                    return line.split(':')[1].strip()
        except:
            pass
        return "Unknown"

    def check_monitor_capable(self, interface: str) -> bool:
        """Check if interface supports monitor mode"""
        result = subprocess.run(
            ['iw', 'phy'],
            capture_output=True,
            text=True
        )

        # Look for "monitor" in supported interface modes
        return 'monitor' in result.stdout.lower()
```

### Manual Detection Commands

#### List All Interfaces

```bash
# Using iw (modern)
iw dev

# Output:
# phy#0
#     Interface wlan0
#         ifindex 3
#         wdev 0x1
#         addr aa:bb:cc:dd:ee:ff
#         type managed

# Using iwconfig (legacy)
iwconfig

# Output:
# wlan0     IEEE 802.11  ESSID:off/any
#           Mode:Managed  Access Point: Not-Associated
```

#### Check Monitor Mode Support

```bash
# List supported modes
iw list | grep -A 10 "Supported interface modes"

# Output should include:
#  * monitor
```

#### Identify Chipset

```bash
# Method 1: lsusb (for USB adapters)
lsusb

# Method 2: ethtool
sudo ethtool -i wlan0

# Method 3: dmesg
dmesg | grep -i wifi
```

### Detection Output Example

```bash
$ python -m src.main list-interfaces

Found 3 WiFi interfaces:

[1] wlan0
    MAC: aa:bb:cc:dd:ee:ff
    Chipset: ath9k_htc (Atheros AR9271)
    Monitor Mode: ✓ Supported
    Current Mode: Managed
    Status: Available

[2] wlan1
    MAC: 11:22:33:44:55:66
    Chipset: rt2800usb (Ralink RT5370)
    Monitor Mode: ✓ Supported
    Current Mode: Managed
    Status: Available

[3] wlan2
    MAC: 77:88:99:aa:bb:cc
    Chipset: rtl8812au (Realtek RTL8812AU)
    Monitor Mode: ✓ Supported
    Current Mode: Managed
    Status: Available

All interfaces ready for monitor mode configuration.
```

## Monitor Mode Configuration

### Automated Setup (Recommended)

```python
# src/hardware/configurator.py

class MonitorModeConfigurator:
    """Configure WiFi interfaces for monitor mode"""

    def setup_monitor_mode(self, interface: str) -> bool:
        """
        Configure interface for monitor mode

        Args:
            interface: Interface name (e.g., "wlan0")

        Returns:
            True if successful, False otherwise
        """
        try:
            # 1. Kill interfering processes
            self.kill_interfering_processes()

            # 2. Bring interface down
            subprocess.run(
                ['ip', 'link', 'set', interface, 'down'],
                check=True
            )

            # 3. Set monitor mode
            subprocess.run(
                ['iw', 'dev', interface, 'set', 'type', 'monitor'],
                check=True
            )

            # 4. Bring interface up
            subprocess.run(
                ['ip', 'link', 'set', interface, 'up'],
                check=True
            )

            # 5. Verify
            return self.verify_monitor_mode(interface)

        except subprocess.CalledProcessError as e:
            logger.error(
                "monitor_mode_setup_failed",
                interface=interface,
                error=str(e)
            )
            return False

    def kill_interfering_processes(self):
        """Kill processes that interfere with monitor mode"""
        interfering = [
            'NetworkManager',
            'wpa_supplicant',
            'dhclient'
        ]

        for process in interfering:
            try:
                subprocess.run(['killall', process], stderr=subprocess.DEVNULL)
            except:
                pass

    def verify_monitor_mode(self, interface: str) -> bool:
        """Verify interface is in monitor mode"""
        result = subprocess.run(
            ['iw', 'dev', interface, 'info'],
            capture_output=True,
            text=True
        )

        return 'type monitor' in result.stdout.lower()

    def set_channel(self, interface: str, channel: int) -> bool:
        """Set WiFi channel"""
        try:
            subprocess.run(
                ['iw', 'dev', interface, 'set', 'channel', str(channel)],
                check=True
            )
            return True
        except subprocess.CalledProcessError:
            return False
```

### Manual Setup Methods

#### Method 1: Using iw (Recommended)

```bash
# 1. Bring interface down
sudo ip link set wlan0 down

# 2. Set monitor mode
sudo iw dev wlan0 set type monitor

# 3. Bring interface up
sudo ip link set wlan0 up

# 4. Verify
iw dev wlan0 info
# Should show: "type monitor"

# 5. Set channel (optional)
sudo iw dev wlan0 set channel 6
```

#### Method 2: Using airmon-ng (Convenience)

```bash
# Kill interfering processes
sudo airmon-ng check kill

# Enable monitor mode
sudo airmon-ng start wlan0

# This creates wlan0mon interface

# Verify
iwconfig wlan0mon
# Should show: "Mode:Monitor"

# To disable later:
sudo airmon-ng stop wlan0mon
```

#### Method 3: Using iwconfig (Legacy)

```bash
# Bring interface down
sudo ifconfig wlan0 down

# Set monitor mode
sudo iwconfig wlan0 mode monitor

# Bring interface up
sudo ifconfig wlan0 up

# Verify
iwconfig wlan0
```

### Verification

```bash
# Check interface mode
iw dev wlan0 info | grep type
# Expected: type monitor

# Check with iwconfig
iwconfig wlan0 | grep Mode
# Expected: Mode:Monitor

# Test packet capture (should see packets)
sudo tcpdump -i wlan0 -c 10
```

## Multi-Antenna Configuration

### Channel Distribution Strategy

For full 2.4GHz coverage (channels 1-13):

```
Antenna 1 (wlan0): Channels 1, 2, 3, 4
Antenna 2 (wlan1): Channels 5, 6, 7, 8, 9
Antenna 3 (wlan2): Channels 10, 11, 12, 13
```

**Why this distribution:**
- Non-overlapping groups
- Even load distribution
- Full spectrum coverage
- Efficient channel hopping

### Setup Script

```python
# src/hardware/multi_antenna_setup.py

class MultiAntennaSetup:
    """Configure multiple antennas with channel distribution"""

    CHANNEL_DISTRIBUTION = {
        0: [1, 2, 3, 4],
        1: [5, 6, 7, 8, 9],
        2: [10, 11, 12, 13],
    }

    def setup_all_antennas(self, interfaces: List[str]) -> bool:
        """
        Setup all antennas for monitor mode

        Args:
            interfaces: List of interface names

        Returns:
            True if all successful
        """
        configurator = MonitorModeConfigurator()
        success = True

        for idx, interface in enumerate(interfaces):
            logger.info(
                "configuring_antenna",
                interface=interface,
                index=idx
            )

            # Setup monitor mode
            if not configurator.setup_monitor_mode(interface):
                logger.error("failed_to_setup", interface=interface)
                success = False
                continue

            # Set initial channel
            channel_group = self.CHANNEL_DISTRIBUTION.get(idx, [6])
            initial_channel = channel_group[0]

            if configurator.set_channel(interface, initial_channel):
                logger.info(
                    "antenna_ready",
                    interface=interface,
                    channel=initial_channel,
                    channel_group=channel_group
                )
            else:
                logger.warning(
                    "channel_set_failed",
                    interface=interface,
                    channel=initial_channel
                )

        return success
```

### Channel Hopping

```python
# src/capture/channel_hopper.py

import asyncio
from typing import List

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
        self.current_channel = channels[0]
        self.running = False

    async def start_hopping(self):
        """Start channel hopping loop"""
        self.running = True
        idx = 0

        while self.running:
            channel = self.channels[idx]

            # Set channel
            subprocess.run(
                ['iw', 'dev', self.interface, 'set', 'channel', str(channel)],
                stderr=subprocess.DEVNULL
            )

            self.current_channel = channel

            logger.debug(
                "channel_hop",
                interface=self.interface,
                channel=channel
            )

            # Dwell
            await asyncio.sleep(self.dwell_time)

            # Next channel
            idx = (idx + 1) % len(self.channels)

    def stop(self):
        """Stop hopping"""
        self.running = False
```

### Usage Example

```bash
# Setup all antennas
$ sudo python -m src.main setup --interfaces wlan0,wlan1,wlan2

Configuring WiFi Antennas for Monitor Mode
==========================================

[1/3] Setting up wlan0...
  ✓ Interface down
  ✓ Monitor mode enabled
  ✓ Interface up
  ✓ Channel set to 1
  ✓ Channels assigned: 1, 2, 3, 4

[2/3] Setting up wlan1...
  ✓ Interface down
  ✓ Monitor mode enabled
  ✓ Interface up
  ✓ Channel set to 5
  ✓ Channels assigned: 5, 6, 7, 8, 9

[3/3] Setting up wlan2...
  ✓ Interface down
  ✓ Monitor mode enabled
  ✓ Interface up
  ✓ Channel set to 10
  ✓ Channels assigned: 10, 11, 12, 13

All antennas configured successfully!

Status:
  wlan0: Monitor mode, channel 1 (hopping 1-4)
  wlan1: Monitor mode, channel 5 (hopping 5-9)
  wlan2: Monitor mode, channel 10 (hopping 10-13)

Ready to start monitoring.
```

## Troubleshooting

### Common Issues

#### 1. "Operation not supported"

```bash
# Error:
sudo iw dev wlan0 set type monitor
# command failed: Operation not supported (-95)

# Solution: Interface may be up
sudo ip link set wlan0 down
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up
```

#### 2. "Device or resource busy"

```bash
# Error:
SIOCSIFFLAGS: Device or resource busy

# Solution: Kill interfering processes
sudo airmon-ng check kill

# Or manually:
sudo killall NetworkManager
sudo killall wpa_supplicant
```

#### 3. Interface not showing packets

```bash
# Check if in monitor mode
iw dev wlan0 info | grep monitor

# Check if interface is up
ip link show wlan0 | grep UP

# Try setting channel manually
sudo iw dev wlan0 set channel 6

# Test with tcpdump
sudo tcpdump -i wlan0 -c 5
```

#### 4. Raspberry Pi built-in WiFi not working

```bash
# Install Nexmon for built-in WiFi
sudo apt install brcmfmac-nexmon-dkms firmware-nexmon

# Reboot
sudo reboot

# Then setup monitor mode normally
```

#### 5. USB adapter not recognized

```bash
# Check if detected
lsusb

# Check kernel messages
dmesg | tail -20

# Try different USB port (use USB 2.0 if available)

# Check if driver loaded
lsmod | grep <driver_name>
```

### Power Issues (Multiple USB Adapters)

```bash
# Raspberry Pi may not provide enough power for 3+ USB WiFi adapters

# Solution 1: Use powered USB hub
# Solution 2: Reduce number of adapters
# Solution 3: Use better power supply (3A minimum)

# Check for USB errors
dmesg | grep -i "usb.*power"
```

### Diagnostic Commands

```bash
# Full interface information
iw dev wlan0 info

# Physical device information
iw phy

# List all wireless interfaces
iw dev

# Check current channel
iw dev wlan0 info | grep channel

# Monitor interface traffic
sudo tcpdump -i wlan0 -n -c 10

# Check interface statistics
ifconfig wlan0

# View wireless extensions
iwconfig wlan0
```

## Hardware Validation

### Pre-Flight Checklist

```python
def validate_hardware_setup() -> bool:
    """Validate all hardware is properly configured"""

    checks = [
        ("Interface in monitor mode", check_monitor_mode),
        ("Interface is UP", check_interface_up),
        ("Can capture packets", check_packet_capture),
        ("Can inject packets", check_packet_injection),
        ("Channel hopping works", check_channel_hopping),
    ]

    all_passed = True

    for check_name, check_func in checks:
        try:
            if check_func():
                print(f"✓ {check_name}")
            else:
                print(f"✗ {check_name}")
                all_passed = False
        except Exception as e:
            print(f"✗ {check_name}: {e}")
            all_passed = False

    return all_passed
```

### Test Script

```bash
# Run hardware validation
$ sudo python -m src.main validate-hardware

WiFi Hardware Validation
========================

Checking wlan0:
  ✓ Interface exists
  ✓ Monitor mode enabled
  ✓ Interface is UP
  ✓ Can capture packets (received 10 in 5s)
  ✓ Can inject packets
  ✓ Channel hopping works

Checking wlan1:
  ✓ Interface exists
  ✓ Monitor mode enabled
  ✓ Interface is UP
  ✓ Can capture packets (received 8 in 5s)
  ✓ Can inject packets
  ✓ Channel hopping works

Checking wlan2:
  ✓ Interface exists
  ✓ Monitor mode enabled
  ✓ Interface is UP
  ✓ Can capture packets (received 12 in 5s)
  ✓ Can inject packets
  ✓ Channel hopping works

All hardware checks passed! Ready for operation.
```

## Best Practices

### 1. Use External USB Adapters

**Advantages:**
- Better monitor mode support
- More reliable packet injection
- Can add more antennas
- Easier troubleshooting

### 2. Choose Quality Chipsets

**Recommended:**
- Atheros (best support)
- Ralink (good compatibility)
- Realtek (if dual-band needed)

**Avoid:**
- Broadcom (limited monitor mode)
- Generic/unknown chipsets

### 3. Adequate Power Supply

- Use quality power supply (3A+ for RPi with multiple adapters)
- Consider powered USB hub
- Monitor for USB errors in dmesg

### 4. Interface Naming

```bash
# Keep original interface names (wlan0, wlan1, etc.)
# Don't use airmon-ng naming (wlan0mon) for simplicity
```

### 5. Regular Validation

```bash
# Periodically check interfaces are still in monitor mode
# Some drivers reset after errors

# Automated check every 5 minutes
while true; do
    python -m src.main validate-hardware --quiet
    sleep 300
done
```

## Configuration File

```yaml
# config/config.yaml

hardware:
  interfaces:
    - name: wlan0
      type: monitor
      channels: [1, 2, 3, 4]
      channel_hop_interval: 2  # seconds

    - name: wlan1
      type: monitor
      channels: [5, 6, 7, 8, 9]
      channel_hop_interval: 2

    - name: wlan2
      type: monitor
      channels: [10, 11, 12, 13]
      channel_hop_interval: 2

  monitor_mode:
    auto_setup: true
    kill_interfering_processes: true
    verify_on_start: true

  power_management:
    disable: true  # Prevent WiFi power saving
```

## Summary

Proper hardware setup is critical for the WiFi monitoring tool:

✅ **Detection**: Automatically find all WiFi interfaces
✅ **Configuration**: Set monitor mode reliably
✅ **Multi-Antenna**: Distribute channels efficiently
✅ **Validation**: Verify everything works before starting
✅ **Troubleshooting**: Handle common issues gracefully

Next: [MAC Spoofing Strategies](mac-spoofing.md)
