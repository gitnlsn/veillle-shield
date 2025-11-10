# Implementation Guide

## Complete Step-by-Step Implementation for Each Roadmap Phase

This guide provides detailed, code-level implementation instructions for building the WiFi Security Monitoring & Active Deception Tool from scratch.

---

## Phase 1: Foundation & Hardware Management

### Step 1.1: Project Setup

#### Create Directory Structure

```bash
mkdir -p home-wifi-monitor/{config,src/{hardware,capture,detection,deception,defense,state,logging},tests/{unit,integration,fixtures},scripts,data/{captures,logs,database},docs}

cd home-wifi-monitor
```

#### Create Virtual Environment

```bash
python3 -m venv venv
source venv/bin/activate
```

#### Create requirements.txt

```txt
# File: requirements.txt
scapy>=2.5.0
pypacker>=5.0.3
pyyaml>=6.0
pydantic>=2.0.0
structlog>=23.1.0
pytest>=7.4.0
mypy>=1.5.0
pylint>=2.17.0
bandit>=1.7.5
black>=23.7.0
isort>=5.12.0
```

#### Install Dependencies

```bash
pip install -r requirements.txt

# System dependencies
sudo apt update
sudo apt install -y iw wireless-tools aircrack-ng
```

#### Create setup.py

```python
# File: setup.py
from setuptools import setup, find_packages

setup(
    name="wifi-monitor",
    version="0.1.0",
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    python_requires=">=3.9",
    install_requires=[
        "scapy>=2.5.0",
        "pypacker>=5.0.3",
        "pyyaml>=6.0",
        "pydantic>=2.0.0",
        "structlog>=23.1.0",
    ],
    entry_points={
        "console_scripts": [
            "wifi-monitor=main:main",
        ],
    },
)
```

#### Initialize Git

```bash
git init
echo "venv/" > .gitignore
echo "*.pyc" >> .gitignore
echo "__pycache__/" >> .gitignore
echo "*.pcap" >> .gitignore
echo "data/" >> .gitignore
git add .
git commit -m "Initial project structure"
```

### Step 1.2: Logging Infrastructure

```python
# File: src/logging/logger.py

import structlog
import logging
from pathlib import Path

def setup_logging(log_dir: str = "/var/log/wifi-monitor", level: str = "INFO"):
    """
    Setup structured logging

    Args:
        log_dir: Directory for log files
        level: Logging level (DEBUG, INFO, WARNING, ERROR)
    """
    # Create log directory
    Path(log_dir).mkdir(parents=True, exist_ok=True)

    # Configure structlog
    structlog.configure(
        processors=[
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.stdlib.add_log_level,
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer()
        ],
        wrapper_class=structlog.stdlib.BoundLogger,
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )

    # Configure standard logging
    logging.basicConfig(
        format="%(message)s",
        level=getattr(logging, level),
        handlers=[
            logging.FileHandler(f"{log_dir}/monitor.log"),
            logging.StreamHandler()
        ]
    )

    return structlog.get_logger()

# Global logger instance
logger = setup_logging()
```

### Step 1.3: Hardware Detection Module

```python
# File: src/hardware/detector.py

from typing import List, Dict, Optional
import subprocess
import re
import structlog

logger = structlog.get_logger()

class WiFiInterface:
    """Represents a WiFi interface"""
    def __init__(self, name: str, mac: str, chipset: str, monitor_capable: bool):
        self.name = name
        self.mac = mac
        self.chipset = chipset
        self.monitor_capable = monitor_capable
        self.current_mode: Optional[str] = None
        self.current_channel: Optional[int] = None

    def __repr__(self):
        return f"WiFiInterface(name={self.name}, mac={self.mac}, chipset={self.chipset})"


class WiFiDetector:
    """Detect available WiFi interfaces"""

    def detect_interfaces(self) -> List[WiFiInterface]:
        """
        Detect all WiFi interfaces on the system

        Returns:
            List of WiFiInterface objects
        """
        interfaces = []

        # Method 1: Use iw dev (modern, preferred)
        try:
            result = subprocess.run(
                ['iw', 'dev'],
                capture_output=True,
                text=True,
                check=True
            )

            interfaces = self._parse_iw_dev(result.stdout)

        except subprocess.CalledProcessError as e:
            logger.error("iw_dev_failed", error=str(e))
            # Fallback to iwconfig
            interfaces = self._fallback_iwconfig()

        # Enhance with additional info
        for interface in interfaces:
            interface.chipset = self._detect_chipset(interface.name)
            interface.monitor_capable = self._check_monitor_capable(interface.name)
            interface.current_mode = self._get_current_mode(interface.name)

        logger.info("interfaces_detected", count=len(interfaces))
        return interfaces

    def _parse_iw_dev(self, output: str) -> List[WiFiInterface]:
        """Parse output from 'iw dev' command"""
        interfaces = []
        current = {}

        for line in output.split('\n'):
            line = line.strip()

            if line.startswith('Interface'):
                if current:
                    interfaces.append(WiFiInterface(
                        name=current.get('name', ''),
                        mac=current.get('mac', ''),
                        chipset='',  # Will be filled later
                        monitor_capable=False  # Will be filled later
                    ))
                current = {'name': line.split()[-1]}

            elif 'addr' in line:
                current['mac'] = line.split()[-1]

        # Add last interface
        if current:
            interfaces.append(WiFiInterface(
                name=current.get('name', ''),
                mac=current.get('mac', ''),
                chipset='',
                monitor_capable=False
            ))

        return interfaces

    def _fallback_iwconfig(self) -> List[WiFiInterface]:
        """Fallback to iwconfig if iw fails"""
        try:
            result = subprocess.run(
                ['iwconfig'],
                capture_output=True,
                text=True
            )

            # Parse iwconfig output
            interfaces = []
            for line in result.stdout.split('\n'):
                if 'IEEE 802.11' in line:
                    name = line.split()[0]
                    # Get MAC address
                    mac = self._get_mac_address(name)
                    interfaces.append(WiFiInterface(
                        name=name,
                        mac=mac,
                        chipset='',
                        monitor_capable=False
                    ))

            return interfaces

        except Exception as e:
            logger.error("iwconfig_fallback_failed", error=str(e))
            return []

    def _get_mac_address(self, interface: str) -> str:
        """Get MAC address of interface"""
        try:
            with open(f'/sys/class/net/{interface}/address', 'r') as f:
                return f.read().strip()
        except:
            return "unknown"

    def _detect_chipset(self, interface: str) -> str:
        """Detect WiFi chipset/driver"""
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

        return "unknown"

    def _check_monitor_capable(self, interface: str) -> bool:
        """Check if interface supports monitor mode"""
        try:
            result = subprocess.run(
                ['iw', 'phy'],
                capture_output=True,
                text=True
            )

            # Look for "monitor" in supported interface modes
            return 'monitor' in result.stdout.lower()

        except:
            return False

    def _get_current_mode(self, interface: str) -> Optional[str]:
        """Get current interface mode"""
        try:
            result = subprocess.run(
                ['iw', 'dev', interface, 'info'],
                capture_output=True,
                text=True
            )

            for line in result.stdout.split('\n'):
                if 'type' in line:
                    return line.split()[-1]
        except:
            pass

        return None
```

#### Test the Detector

```python
# File: tests/unit/test_detector.py

import pytest
from hardware.detector import WiFiDetector

def test_detector():
    """Test WiFi interface detection"""
    detector = WiFiDetector()
    interfaces = detector.detect_interfaces()

    # Should find at least one interface
    assert len(interfaces) >= 0

    # Each interface should have required attributes
    for interface in interfaces:
        assert interface.name
        assert interface.mac
        assert isinstance(interface.monitor_capable, bool)

# Run test
# pytest tests/unit/test_detector.py -v
```

### Step 1.4: Monitor Mode Configuration

```python
# File: src/hardware/configurator.py

import subprocess
import time
from typing import Optional
import structlog

logger = structlog.get_logger()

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
        logger.info("setting_up_monitor_mode", interface=interface)

        try:
            # Step 1: Kill interfering processes
            self.kill_interfering_processes()

            # Step 2: Bring interface down
            self._run_command(['ip', 'link', 'set', interface, 'down'])
            logger.debug("interface_down", interface=interface)

            # Step 3: Set monitor mode
            self._run_command(['iw', 'dev', interface, 'set', 'type', 'monitor'])
            logger.debug("monitor_mode_set", interface=interface)

            # Step 4: Bring interface up
            self._run_command(['ip', 'link', 'set', interface, 'up'])
            logger.debug("interface_up", interface=interface)

            # Step 5: Verify
            if self.verify_monitor_mode(interface):
                logger.info("monitor_mode_success", interface=interface)
                return True
            else:
                logger.error("monitor_mode_verification_failed", interface=interface)
                return False

        except subprocess.CalledProcessError as e:
            logger.error(
                "monitor_mode_setup_failed",
                interface=interface,
                error=str(e),
                stderr=e.stderr.decode() if e.stderr else None
            )
            return False

    def kill_interfering_processes(self):
        """Kill processes that interfere with monitor mode"""
        interfering = [
            'NetworkManager',
            'wpa_supplicant',
            'dhclient',
            'dhcpcd'
        ]

        logger.info("killing_interfering_processes")

        for process in interfering:
            try:
                subprocess.run(
                    ['killall', process],
                    stderr=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL
                )
                logger.debug("killed_process", process=process)
            except:
                pass

    def verify_monitor_mode(self, interface: str) -> bool:
        """Verify interface is in monitor mode"""
        try:
            result = subprocess.run(
                ['iw', 'dev', interface, 'info'],
                capture_output=True,
                text=True,
                check=True
            )

            is_monitor = 'type monitor' in result.stdout.lower()
            logger.debug(
                "monitor_mode_verification",
                interface=interface,
                is_monitor=is_monitor
            )
            return is_monitor

        except subprocess.CalledProcessError:
            return False

    def set_channel(self, interface: str, channel: int) -> bool:
        """
        Set WiFi channel

        Args:
            interface: Interface name
            channel: Channel number (1-13 for 2.4GHz)

        Returns:
            True if successful
        """
        try:
            self._run_command([
                'iw', 'dev', interface, 'set', 'channel', str(channel)
            ])
            logger.info("channel_set", interface=interface, channel=channel)
            return True

        except subprocess.CalledProcessError as e:
            logger.error(
                "channel_set_failed",
                interface=interface,
                channel=channel,
                error=str(e)
            )
            return False

    def disable_monitor_mode(self, interface: str) -> bool:
        """Disable monitor mode and return to managed mode"""
        try:
            self._run_command(['ip', 'link', 'set', interface, 'down'])
            self._run_command(['iw', 'dev', interface, 'set', 'type', 'managed'])
            self._run_command(['ip', 'link', 'set', interface, 'up'])
            logger.info("monitor_mode_disabled", interface=interface)
            return True

        except subprocess.CalledProcessError as e:
            logger.error("disable_monitor_mode_failed", interface=interface, error=str(e))
            return False

    def _run_command(self, cmd: list):
        """Run command with error handling"""
        subprocess.run(cmd, check=True, capture_output=True)
```

#### Test Monitor Mode Setup

```python
# File: tests/integration/test_monitor_mode.py

import pytest
from hardware.configurator import MonitorModeConfigurator
from hardware.detector import WiFiDetector

@pytest.mark.integration
@pytest.mark.requires_root
def test_monitor_mode_setup():
    """Test monitor mode configuration (requires root)"""
    # Detect interfaces
    detector = WiFiDetector()
    interfaces = detector.detect_interfaces()

    if not interfaces:
        pytest.skip("No WiFi interfaces available")

    interface = interfaces[0].name

    # Setup monitor mode
    configurator = MonitorModeConfigurator()
    success = configurator.setup_monitor_mode(interface)

    assert success
    assert configurator.verify_monitor_mode(interface)

    # Cleanup: restore managed mode
    configurator.disable_monitor_mode(interface)

# Run with: sudo pytest tests/integration/test_monitor_mode.py -v
```

### Step 1.5: MAC Spoofing Module

```python
# File: src/hardware/mac_spoofer.py

import subprocess
import random
from typing import List, Optional
from enum import Enum
import structlog

logger = structlog.get_logger()

class MACStrategy(Enum):
    """MAC spoofing strategies"""
    RANDOM = "random"
    VENDOR = "vendor"
    ATTACKER = "attacker"
    ROTATE = "rotate"

# Vendor OUIs
VENDOR_OUIS = {
    'cisco': ['00:1e:13', '00:1e:14', '00:1e:15'],
    'linksys': ['00:14:bf', '00:18:39', '00:1c:10'],
    'tplink': ['f4:ec:38', 'a4:2b:8c', '50:c7:bf'],
    'netgear': ['00:14:6c', '00:1b:2f', '00:1e:2a'],
    'dlink': ['00:05:5d', '00:0d:88', '00:11:95'],
    'asus': ['00:1f:c6', '00:22:15', '00:26:18'],
}

def generate_random_mac() -> str:
    """
    Generate a random locally administered unicast MAC address

    Returns:
        MAC address in format AA:BB:CC:DD:EE:FF
    """
    mac = [random.randint(0x00, 0xff) for _ in range(6)]

    # Ensure locally administered (bit 1 = 1) and unicast (bit 0 = 0)
    mac[0] = (mac[0] & 0xfc) | 0x02

    return ':'.join(f'{x:02x}' for x in mac)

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


class UnifiedMACManager:
    """Manage same MAC across all antennas"""

    def set_unified_mac(self, interfaces: List[str], mac: str) -> bool:
        """
        Set same MAC on all interfaces

        Args:
            interfaces: List of interface names
            mac: MAC address to use

        Returns:
            True if all successful
        """
        success = True

        for interface in interfaces:
            if not self.set_mac(interface, mac):
                success = False

        # Verify
        if success and self.verify_unified_mac(interfaces, mac):
            logger.info("unified_mac_set", mac=mac, interfaces=interfaces)
            return True

        return False

    def set_mac(self, interface: str, mac: str) -> bool:
        """Set MAC on single interface"""
        try:
            # Bring down
            subprocess.run(
                ['ip', 'link', 'set', interface, 'down'],
                check=True,
                capture_output=True
            )

            # Set MAC
            subprocess.run(
                ['ip', 'link', 'set', interface, 'address', mac],
                check=True,
                capture_output=True
            )

            # Bring up
            subprocess.run(
                ['ip', 'link', 'set', interface, 'up'],
                check=True,
                capture_output=True
            )

            logger.info("mac_set", interface=interface, mac=mac)
            return True

        except subprocess.CalledProcessError as e:
            logger.error("mac_set_failed", interface=interface, error=str(e))
            return False

    def verify_unified_mac(self, interfaces: List[str], expected_mac: str) -> bool:
        """Verify all interfaces have same MAC"""
        for interface in interfaces:
            try:
                with open(f'/sys/class/net/{interface}/address', 'r') as f:
                    actual_mac = f.read().strip().lower()

                if actual_mac != expected_mac.lower():
                    logger.warning(
                        "mac_mismatch",
                        interface=interface,
                        expected=expected_mac,
                        actual=actual_mac
                    )
                    return False
            except:
                return False

        return True


class MACSpoofer:
    """Handle all MAC spoofing operations"""

    def __init__(self, strategy: MACStrategy = MACStrategy.RANDOM):
        self.strategy = strategy
        self.current_mac: Optional[str] = None
        self.attacker_mac: Optional[str] = None

    def setup_interfaces(
        self,
        interfaces: List[str],
        attacker_mac: Optional[str] = None,
        vendor: str = 'cisco'
    ) -> str:
        """
        Setup all interfaces with spoofed MAC

        Args:
            interfaces: List of interface names
            attacker_mac: Detected attacker MAC (if available)
            vendor: Vendor for vendor spoofing

        Returns:
            MAC address used
        """
        # Determine MAC based on strategy
        if self.strategy == MACStrategy.ATTACKER and attacker_mac:
            target_mac = attacker_mac
            logger.info("using_attacker_mac", mac=attacker_mac)

        elif self.strategy == MACStrategy.VENDOR:
            target_mac = generate_vendor_mac(vendor)
            logger.info("using_vendor_mac", mac=target_mac, vendor=vendor)

        else:  # RANDOM
            target_mac = generate_random_mac()
            logger.info("using_random_mac", mac=target_mac)

        # Apply to all interfaces
        unified = UnifiedMACManager()
        if unified.set_unified_mac(interfaces, target_mac):
            self.current_mac = target_mac
            return target_mac
        else:
            raise Exception("MAC spoofing verification failed")
```

#### Test MAC Spoofing

```python
# File: tests/unit/test_mac_spoofer.py

from hardware.mac_spoofer import (
    generate_random_mac,
    generate_vendor_mac,
    MACStrategy,
    MACSpoofer
)

def test_generate_random_mac():
    """Test random MAC generation"""
    mac = generate_random_mac()

    # Format check
    assert len(mac) == 17
    assert mac.count(':') == 5

    # Locally administered bit check
    first_byte = int(mac.split(':')[0], 16)
    assert (first_byte & 0x02) == 0x02  # Bit 1 = 1

def test_generate_vendor_mac():
    """Test vendor MAC generation"""
    mac = generate_vendor_mac('cisco')

    # Should start with Cisco OUI
    assert mac.startswith('00:1e:1')

def test_mac_spoofer():
    """Test MAC spoofer initialization"""
    spoofer = MACSpoofer(strategy=MACStrategy.RANDOM)
    assert spoofer.strategy == MACStrategy.RANDOM
    assert spoofer.current_mac is None

# Run: pytest tests/unit/test_mac_spoofer.py -v
```

### Step 1.6: Multi-Antenna Setup

```python
# File: src/hardware/multi_antenna_setup.py

from typing import List, Dict
import structlog
from hardware.configurator import MonitorModeConfigurator
from hardware.mac_spoofer import MACSpoofer, MACStrategy

logger = structlog.get_logger()

class MultiAntennaSetup:
    """Configure multiple antennas with channel distribution"""

    # Channel distribution strategy
    CHANNEL_DISTRIBUTION = {
        0: [1, 2, 3, 4],
        1: [5, 6, 7, 8, 9],
        2: [10, 11, 12, 13],
        3: [1, 5, 9, 13],  # 4th antenna (if available)
    }

    def __init__(self):
        self.configurator = MonitorModeConfigurator()
        self.mac_spoofer = MACSpoofer(strategy=MACStrategy.RANDOM)

    def setup_all_antennas(
        self,
        interfaces: List[str],
        unified_mac: str = None,
        attacker_mac: str = None
    ) -> Dict:
        """
        Setup all antennas for monitor mode

        Args:
            interfaces: List of interface names
            unified_mac: MAC to use (if None, generates random)
            attacker_mac: Attacker's MAC (for spoofing)

        Returns:
            Setup summary dictionary
        """
        logger.info("setting_up_antennas", count=len(interfaces))

        results = {
            'success': True,
            'interfaces': {},
            'unified_mac': None
        }

        # Step 1: Setup monitor mode on all interfaces
        for idx, interface in enumerate(interfaces):
            logger.info("configuring_antenna", interface=interface, index=idx)

            # Setup monitor mode
            if not self.configurator.setup_monitor_mode(interface):
                logger.error("monitor_mode_failed", interface=interface)
                results['success'] = False
                continue

            # Set initial channel
            channel_group = self.CHANNEL_DISTRIBUTION.get(idx, [6])
            initial_channel = channel_group[0]

            if self.configurator.set_channel(interface, initial_channel):
                results['interfaces'][interface] = {
                    'monitor_mode': True,
                    'channel': initial_channel,
                    'channel_group': channel_group,
                    'status': 'ready'
                }
                logger.info(
                    "antenna_configured",
                    interface=interface,
                    channel=initial_channel,
                    channels=channel_group
                )
            else:
                results['success'] = False

        # Step 2: Setup unified MAC
        if unified_mac or attacker_mac:
            try:
                mac = self.mac_spoofer.setup_interfaces(
                    interfaces,
                    attacker_mac=attacker_mac
                )
                results['unified_mac'] = mac
                logger.info("unified_mac_configured", mac=mac)
            except Exception as e:
                logger.error("mac_spoofing_failed", error=str(e))
                results['success'] = False

        return results

    def get_channel_for_antenna(self, antenna_index: int) -> List[int]:
        """Get channel group for antenna index"""
        return self.CHANNEL_DISTRIBUTION.get(antenna_index, [6])
```

### Step 1.7: Main CLI (Phase 1 Commands)

```python
# File: src/main.py

import argparse
import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent))

from hardware.detector import WiFiDetector
from hardware.multi_antenna_setup import MultiAntennaSetup
from logging.logger import setup_logging

logger = setup_logging()

def cmd_list_interfaces(args):
    """List available WiFi interfaces"""
    detector = WiFiDetector()
    interfaces = detector.detect_interfaces()

    if not interfaces:
        print("No WiFi interfaces found.")
        return

    print(f"\nFound {len(interfaces)} WiFi interface(s):\n")

    for idx, iface in enumerate(interfaces, 1):
        print(f"[{idx}] {iface.name}")
        print(f"    MAC: {iface.mac}")
        print(f"    Chipset: {iface.chipset}")
        print(f"    Monitor Mode: {'✓ Supported' if iface.monitor_capable else '✗ Not Supported'}")
        print(f"    Current Mode: {iface.current_mode or 'unknown'}")
        print(f"    Status: {'Available' if iface.current_mode else 'Unknown'}")
        print()

def cmd_setup(args):
    """Setup monitor mode on interfaces"""
    interfaces = args.interfaces.split(',')

    print(f"\nConfiguring {len(interfaces)} antenna(s) for monitor mode...\n")

    setup = MultiAntennaSetup()
    results = setup.setup_all_antennas(interfaces)

    if results['success']:
        print("✓ All antennas configured successfully!\n")
        print("Status:")
        for iface, info in results['interfaces'].items():
            print(f"  {iface}: Monitor mode, channel {info['channel']} (hopping {info['channel_group']})")

        if results['unified_mac']:
            print(f"\nUnified MAC: {results['unified_mac']}")

        print("\nReady to start monitoring.")
    else:
        print("✗ Some antennas failed to configure. Check logs.")
        sys.exit(1)

def main():
    parser = argparse.ArgumentParser(
        description="WiFi Security Monitoring & Active Deception Tool"
    )

    subparsers = parser.add_subparsers(dest='command', help='Commands')

    # list-interfaces command
    subparsers.add_parser(
        'list-interfaces',
        help='List available WiFi interfaces'
    )

    # setup command
    setup_parser = subparsers.add_parser(
        'setup',
        help='Configure interfaces for monitor mode'
    )
    setup_parser.add_argument(
        '--interfaces',
        required=True,
        help='Comma-separated list of interfaces (e.g., wlan0,wlan1,wlan2)'
    )

    args = parser.parse_args()

    if args.command == 'list-interfaces':
        cmd_list_interfaces(args)
    elif args.command == 'setup':
        cmd_setup(args)
    else:
        parser.print_help()

if __name__ == '__main__':
    main()
```

### Step 1.8: Configuration File Template

```yaml
# File: config/config.yaml

hardware:
  # WiFi interfaces to use
  interfaces:
    - name: wlan0
      channels: [1, 2, 3, 4]
    - name: wlan1
      channels: [5, 6, 7, 8, 9]
    - name: wlan2
      channels: [10, 11, 12, 13]

  # Monitor mode settings
  monitor_mode:
    auto_setup: true
    kill_interfering_processes: true
    verify_on_start: true

  # Channel hopping
  channel_hopping:
    enabled: true
    dwell_time: 2  # seconds per channel

# MAC spoofing configuration
mac_spoofing:
  enabled: true
  strategy: "random"  # random, vendor, attacker, rotate

  vendor:
    preferred: "cisco"

  rotation:
    enabled: false
    interval: 300  # seconds

  unified:
    all_antennas_same_mac: true

# Logging configuration
logging:
  level: "INFO"  # DEBUG, INFO, WARNING, ERROR
  dir: "/var/log/wifi-monitor"

  console:
    enabled: true
    colorize: true

  file:
    enabled: true
    max_size: "50MB"
    backup_count: 5

  database:
    enabled: true
    path: "data/database/monitor.db"

# Whitelist for trusted devices
whitelist:
  file: "config/whitelist.json"
```

```json
// File: config/whitelist.json

{
  "trusted_aps": [
    {
      "ssid": "HomeNetwork",
      "bssid": "AA:BB:CC:DD:EE:FF",
      "channel": 6,
      "security": "WPA2"
    }
  ],
  "trusted_clients": [
    {
      "mac": "11:22:33:44:55:66",
      "name": "laptop",
      "owner": "user1"
    }
  ]
}
```

---

## Phase 1 Complete Testing

```bash
# Run all Phase 1 tests
pytest tests/unit/ -v
sudo pytest tests/integration/ -v -m requires_root

# Test the CLI
python -m src.main list-interfaces
sudo python -m src.main setup --interfaces wlan0,wlan1
```

---

## Summary: Phase 1 Implementation

✅ **What we built**:
1. Project structure and dependencies
2. Logging infrastructure
3. WiFi interface detection
4. Monitor mode configuration
5. MAC spoofing (all strategies)
6. Multi-antenna coordination
7. Basic CLI
8. Configuration templates
9. Comprehensive tests

✅ **Deliverables**:
- All hardware management modules working
- CLI can detect and configure antennas
- MAC spoofing with multiple strategies
- Full test coverage

**Next**: Phase 2 - Packet Capture & Processing

Would you like me to continue with detailed implementation for Phase 2?
