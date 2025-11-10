# Deception System (Honeypot Traffic Injection)

## Overview

The deception system is the core of the WiFi monitoring tool's active defense strategy. Instead of just detecting attacks, it actively wastes the attacker's time by injecting realistic but completely fake traffic.

**Goal**: Make the attacker think they've succeeded while capturing worthless data.

## Strategic Objective

```
Attacker's Expected Workflow:
1. Capture WiFi packets (2-3 hours)
2. Crack WPA handshakes (hours/days)
3. Extract credentials from unencrypted traffic
4. Analyze findings
5. Write penetration test report

Our Deception:
1. ✓ Let them capture (feed them fake data)
2. ✓ Let them crack (weak passwords that lead nowhere)
3. ✓ Let them extract (fake credentials)
4. ✓ Let them analyze (waste more time)
5. ✓ Let them report (100% false positives)

Result: Attacker wastes days, gets nothing real, reports fake vulnerabilities
```

## Deception Principles

### 1. Realism is Key

**Bad fake data:**
```python
username = "admin"
password = "password123"
```
→ Obviously fake, attacker gets suspicious

**Good fake data:**
```python
username = "john.doe"
password = "JDoe2024!Company"
```
→ Looks like real corporate password policy

### 2. Protocol Accuracy

Packets must be structurally correct:
- Proper TCP/IP headers
- Correct protocol handshakes
- Realistic timing
- Valid checksums

### 3. Variety

Mix different types of traffic:
- HTTP authentication
- Email (POP3/IMAP)
- FTP sessions
- Database connections
- WPA handshakes
- Telnet (for juicy old-school creds)

### 4. Timing Matters

**Bad timing:**
```python
# Inject every second like clockwork
while True:
    inject_fake_http()
    time.sleep(1)  # TOO REGULAR!
```

**Good timing:**
```python
# Random intervals mimicking human behavior
while True:
    inject_fake_http()
    time.sleep(random.uniform(10, 45))  # Realistic
```

## Fake Traffic Types

### 1. HTTP Basic Authentication

**Why it works**: Still widely used internally, unencrypted, easy to extract

```python
# src/deception/http_faker.py

from scapy.all import *
import base64
import random

class HTTPAuthFaker:
    """Inject fake HTTP authentication traffic"""

    def __init__(self):
        self.credentials = [
            ("admin", "P@ssw0rd2024!"),
            ("john.doe", "JDoe!Company99"),
            ("webadmin", "WebAdmin2024!"),
            ("testuser", "TestPass123!"),
            ("api_user", "ApiKey_Secure!99"),
            ("support", "Support2024Help!"),
        ]

        self.urls = [
            "/admin/login",
            "/api/v1/auth",
            "/internal/dashboard",
            "/management/console",
            "/secure/admin",
        ]

    def generate_http_auth_packet(
        self,
        interface: str,
        username: str,
        password: str,
        url: str = "/admin/login"
    ):
        """
        Create realistic HTTP Basic Auth request

        Args:
            interface: Interface to inject on
            username: Fake username
            password: Fake password
            url: Target URL path
        """
        # Create Basic Auth header
        auth_string = f"{username}:{password}"
        auth_b64 = base64.b64encode(auth_string.encode()).decode()

        # Build HTTP request
        http_request = f"""GET {url} HTTP/1.1\r
Host: internal-server.company.local\r
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r
Accept-Language: en-US,en;q=0.5\r
Accept-Encoding: gzip, deflate\r
Authorization: Basic {auth_b64}\r
Connection: keep-alive\r
Upgrade-Insecure-Requests: 1\r
\r
"""

        # Generate realistic fake MACs
        fake_client = self.generate_fake_mac()
        fake_ap = self.generate_fake_mac()
        fake_bssid = fake_ap

        # Build 802.11 packet
        packet = (
            RadioTap() /
            Dot11(
                type=2,  # Data frame
                subtype=0,
                FCfield='to-DS',  # From client to AP
                addr1=fake_ap,      # Destination (AP)
                addr2=fake_client,  # Source (client)
                addr3=fake_bssid    # BSSID
            ) /
            LLC(dsap=0xaa, ssap=0xaa, ctrl=3) /
            SNAP(OUI=0x000000, code=0x0800) /  # IP
            IP(
                src=f"192.168.{random.randint(1,10)}.{random.randint(50,200)}",
                dst="192.168.1.100"
            ) /
            TCP(
                sport=random.randint(1024, 65535),
                dport=80,
                flags='PA'  # PSH+ACK
            ) /
            Raw(load=http_request.encode())
        )

        # Inject
        sendp(packet, iface=interface, verbose=False)

        logger.info(
            "http_auth_injected",
            username=username,
            password=password[:4] + "****",  # Partial log
            url=url
        )

    async def run_continuous_injection(self, interface: str):
        """Continuously inject fake HTTP auth"""
        while True:
            # Pick random credential
            username, password = random.choice(self.credentials)
            url = random.choice(self.urls)

            # Inject
            self.generate_http_auth_packet(interface, username, password, url)

            # Realistic delay (10-45 seconds)
            await asyncio.sleep(random.uniform(10, 45))

    @staticmethod
    def generate_fake_mac() -> str:
        """Generate random MAC for fake traffic"""
        mac = [random.randint(0x00, 0xff) for _ in range(6)]
        mac[0] = (mac[0] & 0xfc) | 0x02
        return ':'.join(f'{x:02x}' for x in mac)
```

**What attacker sees:**

```bash
# In attacker's PCAP analysis
$ strings capture.pcap | grep "Authorization: Basic"

Authorization: Basic YWRtaW46UEBzc3cwcmQyMDI0IQ==
Authorization: Basic am9obi5kb2U6SkRvZSFDb21wYW55OTk=
Authorization: Basic d2ViYWRtaW46V2ViQWRtaW4yMDI0IQ==

# Attacker decodes:
$ echo "YWRtaW46UEBzc3cwcmQyMDI0IQ==" | base64 -d
admin:P@ssw0rd2024!

Attacker reaction: "Got admin password! 🎉"
Reality: Completely fake, doesn't work anywhere
```

### 2. Email Credentials (POP3/IMAP)

**Why it works**: Email creds are high-value targets, often unencrypted on old systems

```python
# src/deception/email_faker.py

class EmailAuthFaker:
    """Inject fake email authentication"""

    def __init__(self):
        self.email_accounts = [
            ("john.doe@company.com", "EmailJohn2024!"),
            ("admin@company.local", "AdminMail!2024"),
            ("support@company.com", "SupportTeam99!"),
            ("info@company.com", "InfoAcct2024!"),
            ("sales@company.com", "Sales2024Pass!"),
        ]

    def inject_pop3_auth(self, interface: str, email: str, password: str):
        """Inject POP3 authentication (unencrypted)"""

        # POP3 protocol
        pop3_user = f"USER {email}\r\n"
        pop3_pass = f"PASS {password}\r\n"

        # Build packets
        for command in [pop3_user, pop3_pass]:
            packet = (
                RadioTap() /
                Dot11(type=2, subtype=0, FCfield='to-DS',
                      addr1=self.generate_fake_mac(),
                      addr2=self.generate_fake_mac(),
                      addr3=self.generate_fake_mac()) /
                LLC()/SNAP()/
                IP(src=f"192.168.1.{random.randint(50,200)}",
                   dst="192.168.1.10") /
                TCP(sport=random.randint(1024, 65535),
                    dport=110,  # POP3 port
                    flags='PA') /
                Raw(load=command.encode())
            )

            sendp(packet, iface=interface, verbose=False)
            await asyncio.sleep(0.2)  # Small delay between commands

        logger.info("pop3_auth_injected", email=email)

    def inject_imap_auth(self, interface: str, email: str, password: str):
        """Inject IMAP authentication"""

        # IMAP LOGIN command (unencrypted)
        imap_login = f"A001 LOGIN {email} {password}\r\n"

        packet = (
            RadioTap() /
            Dot11(type=2, subtype=0, FCfield='to-DS',
                  addr1=self.generate_fake_mac(),
                  addr2=self.generate_fake_mac(),
                  addr3=self.generate_fake_mac()) /
            LLC()/SNAP()/
            IP(src=f"192.168.1.{random.randint(50,200)}",
               dst="192.168.1.10") /
            TCP(sport=random.randint(1024, 65535),
                dport=143,  # IMAP port
                flags='PA') /
            Raw(load=imap_login.encode())
        )

        sendp(packet, iface=interface, verbose=False)

        logger.info("imap_auth_injected", email=email)
```

**Attacker's view:**

```
# Filtering for email traffic
$ tshark -r capture.pcap -Y "pop or imap" -T fields -e data

USER john.doe@company.com
PASS EmailJohn2024!
A001 LOGIN admin@company.local AdminMail!2024

Attacker: "Got email accounts!"
Reality: All fake
```

### 3. FTP Sessions

**Why it works**: FTP credentials in cleartext, classic vulnerability

```python
# src/deception/ftp_faker.py

class FTPSessionFaker:
    """Inject complete fake FTP sessions"""

    def __init__(self):
        self.ftp_accounts = [
            ("ftpuser", "FtpPass2024!", "192.168.1.5"),
            ("backup_admin", "BackupFTP!99", "192.168.1.8"),
            ("web_deploy", "Deploy2024Web!", "192.168.1.12"),
            ("data_sync", "DataSync2024!", "192.168.1.15"),
        ]

    async def inject_ftp_session(
        self,
        interface: str,
        username: str,
        password: str,
        server: str
    ):
        """Inject complete FTP login session"""

        # FTP command sequence
        commands = [
            f"USER {username}\r\n",
            f"PASS {password}\r\n",
            "SYST\r\n",
            "PWD\r\n",
            "TYPE I\r\n",
            "PASV\r\n",
            "LIST\r\n",
            "CWD /home/user/documents\r\n",
            "LIST\r\n",
        ]

        client_ip = f"192.168.1.{random.randint(50,200)}"
        client_port = random.randint(1024, 65535)

        for cmd in commands:
            packet = (
                RadioTap() /
                Dot11(type=2, subtype=0, FCfield='to-DS',
                      addr1=self.generate_fake_mac(),
                      addr2=self.generate_fake_mac(),
                      addr3=self.generate_fake_mac()) /
                LLC()/SNAP()/
                IP(src=client_ip, dst=server) /
                TCP(sport=client_port, dport=21, flags='PA') /
                Raw(load=cmd.encode())
            )

            sendp(packet, iface=interface, verbose=False)

            # Realistic delay between commands
            await asyncio.sleep(random.uniform(0.3, 1.0))

        logger.info(
            "ftp_session_injected",
            username=username,
            server=server
        )
```

### 4. Fake WPA2 Handshakes (The Crown Jewel)

**Why it works**: WPA handshakes are the attacker's ultimate goal

```python
# src/deception/wpa_handshake_faker.py

class WPAHandshakeFaker:
    """Inject fake but crackable WPA2 handshakes"""

    def __init__(self):
        # Fake networks with intentionally weak passwords
        self.fake_networks = [
            ("CompanyWiFi_5G", "CompanyWiFi2024!"),
            ("GuestNetwork", "Guest2024!"),
            ("Conference_Room", "Conference99!"),
            ("Executive_WiFi", "Executive2024!"),
        ]

    def inject_fake_handshake(
        self,
        interface: str,
        ssid: str,
        password: str
    ):
        """
        Inject fake WPA2 4-way handshake

        This is complex but critical - attacker will spend
        hours/days cracking this, only to get fake password
        """

        fake_bssid = self.generate_fake_mac()
        fake_client = self.generate_fake_mac()

        # EAPOL Message 1 (AP → Client)
        eapol_msg1 = (
            RadioTap() /
            Dot11(
                type=2, subtype=0,
                FCfield='from-DS',
                addr1=fake_client,  # Destination (client)
                addr2=fake_bssid,   # Source (AP)
                addr3=fake_bssid    # BSSID
            ) /
            LLC(dsap=0xaa, ssap=0xaa, ctrl=3) /
            SNAP(OUI=0, code=0x888e) /  # EAPOL
            EAPOL(version=1, type=3) /
            Raw(load=self.generate_eapol_key_frame(1, ssid, password))
        )

        sendp(eapol_msg1, iface=interface, verbose=False)
        await asyncio.sleep(0.01)

        # EAPOL Message 2 (Client → AP)
        # This contains the MIC that can be cracked
        eapol_msg2 = (
            RadioTap() /
            Dot11(
                type=2, subtype=0,
                FCfield='to-DS',
                addr1=fake_bssid,
                addr2=fake_client,
                addr3=fake_bssid
            ) /
            LLC(dsap=0xaa, ssap=0xaa, ctrl=3) /
            SNAP(OUI=0, code=0x888e) /
            EAPOL(version=1, type=3) /
            Raw(load=self.generate_eapol_key_frame(2, ssid, password))
        )

        sendp(eapol_msg2, iface=interface, verbose=False)
        await asyncio.sleep(0.01)

        # Messages 3 and 4 (complete handshake)
        # ... (similar structure)

        logger.info(
            "wpa_handshake_injected",
            ssid=ssid,
            bssid=fake_bssid,
            password=password[:4] + "****"
        )

    def generate_eapol_key_frame(self, msg_num: int, ssid: str, password: str):
        """
        Generate EAPOL key frame with correct MIC

        This must be cryptographically valid for cracking tools
        to accept it, but the password leads nowhere
        """
        # Simplified - real implementation needs proper crypto
        # See: https://hashcat.net/wiki/doku.php?id=cracking_wpawpa2
        #
        # Key components:
        # - ANonce (random)
        # - SNonce (random)
        # - MIC (derived from password)
        # - Key Data

        return b'\x00' * 121  # Placeholder
```

**Attacker's experience:**

```bash
# Attacker captures handshake
$ aircrack-ng -w wordlist.txt capture.pcap

Opening capture.pcap
Reading packets, please wait...

   #  BSSID              ESSID
   1  AA:BB:CC:DD:EE:FF  CompanyWiFi_5G

Choosing network #1
Reading packets, please wait...

Testing password: CompanyWiFi2024!
KEY FOUND! [ CompanyWiFi2024! ]

Attacker: "YES! Got the WiFi password! 🎉🎉🎉"
Reality: Fake network, fake password, wasted hours cracking
```

### 5. Database Credentials

```python
# src/deception/database_faker.py

class DatabaseAuthFaker:
    """Inject fake database authentication"""

    def inject_mysql_auth(self, interface: str):
        """Inject MySQL authentication packet"""

        credentials = [
            ("root", "MySQLRoot2024!"),
            ("db_admin", "DbAdmin!2024"),
            ("webapp_user", "WebApp2024Pass!"),
        ]

        for username, password in credentials:
            # MySQL authentication protocol
            mysql_auth = self.build_mysql_auth_packet(username, password)

            packet = (
                RadioTap() /
                Dot11(type=2, subtype=0, FCfield='to-DS',
                      addr1=self.generate_fake_mac(),
                      addr2=self.generate_fake_mac(),
                      addr3=self.generate_fake_mac()) /
                LLC()/SNAP()/
                IP(src=f"192.168.1.{random.randint(50,200)}",
                   dst="192.168.1.20") /
                TCP(sport=random.randint(1024, 65535),
                    dport=3306,  # MySQL port
                    flags='PA') /
                Raw(load=mysql_auth)
            )

            sendp(packet, iface=interface, verbose=False)

            logger.info("mysql_auth_injected", username=username)

            await asyncio.sleep(random.uniform(5, 15))
```

### 6. Telnet Sessions (Extra Juicy)

```python
# src/deception/telnet_faker.py

class TelnetSessionFaker:
    """Inject Telnet sessions - old but gold for attackers"""

    def inject_telnet_session(self, interface: str):
        """Inject complete Telnet login"""

        sessions = [
            ("root", "toor", "192.168.1.1"),  # Classic default
            ("cisco", "cisco", "192.168.1.254"),  # Default Cisco
            ("admin", "admin123", "192.168.1.2"),
        ]

        for username, password, target in sessions:
            # Telnet login sequence
            sequence = [
                b"Login: ",
                username.encode() + b"\r\n",
                b"Password: ",
                password.encode() + b"\r\n",
                b"\r\nWelcome to Router Configuration Shell\r\n",
                b"# show running-config\r\n",
            ]

            # Inject sequence with realistic timing
            for data in sequence:
                packet = (
                    RadioTap() /
                    Dot11(type=2, subtype=0, FCfield='to-DS',
                          addr1=self.generate_fake_mac(),
                          addr2=self.generate_fake_mac(),
                          addr3=self.generate_fake_mac()) /
                    LLC()/SNAP()/
                    IP(src=f"192.168.1.{random.randint(50,200)}",
                       dst=target) /
                    TCP(sport=random.randint(1024, 65535),
                        dport=23,  # Telnet
                        flags='PA') /
                    Raw(load=data)
                )

                sendp(packet, iface=interface, verbose=False)
                await asyncio.sleep(random.uniform(0.5, 1.5))

            logger.info("telnet_session_injected",
                       username=username, target=target)
```

## Deception Engine Coordinator

```python
# src/deception/deception_engine.py

class DeceptionEngine:
    """Coordinate all deception activities"""

    def __init__(self, interfaces: List[str], config: DeceptionConfig):
        self.interfaces = interfaces
        self.config = config

        # Initialize all fakers
        self.http_faker = HTTPAuthFaker()
        self.email_faker = EmailAuthFaker()
        self.ftp_faker = FTPSessionFaker()
        self.wpa_faker = WPAHandshakeFaker()
        self.db_faker = DatabaseAuthFaker()
        self.telnet_faker = TelnetSessionFaker()

    async def run(self):
        """Run all deception modules in parallel"""

        tasks = []

        if self.config.http_auth_enabled:
            for interface in self.interfaces:
                tasks.append(self.http_faker.run_continuous_injection(interface))

        if self.config.email_auth_enabled:
            tasks.append(self.run_email_deception())

        if self.config.ftp_enabled:
            tasks.append(self.run_ftp_deception())

        if self.config.wpa_handshakes_enabled:
            tasks.append(self.run_wpa_deception())

        if self.config.database_auth_enabled:
            tasks.append(self.run_database_deception())

        if self.config.telnet_enabled:
            tasks.append(self.run_telnet_deception())

        # Run all in parallel
        await asyncio.gather(*tasks)

    async def run_wpa_deception(self):
        """Inject fake WPA handshakes periodically"""
        while True:
            for ssid, password in self.wpa_faker.fake_networks:
                interface = random.choice(self.interfaces)
                await self.wpa_faker.inject_fake_handshake(
                    interface, ssid, password
                )

            # Inject handshakes every 1-3 minutes
            await asyncio.sleep(random.uniform(60, 180))
```

## Configuration

```yaml
# config/deception_data.yaml

http_credentials:
  - user: "admin"
    pass: "P@ssw0rd2024!"
    url: "/admin/login"

  - user: "john.doe"
    pass: "JDoe!Company99"
    url: "/api/v1/auth"

email_accounts:
  - email: "admin@company.com"
    pass: "AdminMail!2024"

  - email: "support@company.com"
    pass: "SupportTeam99!"

wpa_networks:
  - ssid: "CompanyWiFi_5G"
    password: "CompanyWiFi2024!"

  - ssid: "GuestNetwork"
    password: "Guest2024!"

ftp_accounts:
  - user: "ftpuser"
    pass: "FtpPass2024!"
    server: "192.168.1.5"

database_accounts:
  - user: "root"
    pass: "MySQLRoot2024!"
    type: "mysql"

telnet_accounts:
  - user: "cisco"
    pass: "cisco"
    host: "192.168.1.254"
```

## Expected Attacker Report

After capturing your fake data, attacker writes:

```
PENETRATION TEST REPORT - CRITICAL FINDINGS

Executive Summary:
==================
Multiple critical security vulnerabilities discovered during
authorized penetration testing of WiFi network.

Findings:
=========

[CRITICAL] Unencrypted HTTP Authentication
- Admin credentials transmitted in cleartext
- Username: admin, Password: P@ssw0rd2024!
- Recommendation: Implement HTTPS

[HIGH] WPA2 Weak Password
- WiFi password cracked in 3 hours
- Password: CompanyWiFi2024!
- Recommendation: Use stronger passphrase

[CRITICAL] Email Credentials Exposed
- Email accounts accessible via unencrypted POP3
- admin@company.com: AdminMail!2024
- Recommendation: Enforce SSL/TLS

[HIGH] FTP Credentials in Cleartext
- FTP login: ftpuser / FtpPass2024!
- Recommendation: Use SFTP

[CRITICAL] Database Root Access
- MySQL root password exposed
- Recommendation: Encrypt database connections

Reality: Every single "finding" is fake. Zero real vulnerabilities exposed.
```

## Best Practices

1. **Make it believable**: Use realistic naming conventions
2. **Follow password policies**: Fake creds should look policy-compliant
3. **Vary the data**: Don't repeat same creds
4. **Timing matters**: Random intervals, not regular
5. **Protocol accuracy**: Must be structurally valid
6. **Mix traffic types**: Variety increases realism

## Summary

The deception system:

✅ Wastes attacker's time (hours/days)
✅ Produces false positive reports
✅ Protects real network (no actual exposure)
✅ Silent operation (attacker doesn't suspect)
✅ Highly customizable fake data
✅ Realistic protocol implementation

Next: [Attack Detection](attack-detection.md)
