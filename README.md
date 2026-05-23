# Wireless Security Toolkit

A modular toolkit for wireless security auditing covering WiFi, Bluetooth/BLE, and RFID/NFC technologies.

**For authorized security testing and educational purposes only.**

## Tools

| Tool | Protocol | Key Checks |
|------|----------|------------|
| `wifi_scanner.py` | WiFi (802.11) | AP discovery, Encryption (WEP/WPA/WPA2/WPA3), Deauth, PMKID, Evil twin |
| `bluetooth_scanner.py` | BT/BLE | Classic + BLE scan, Service enum, BlueBorne, Advertisement analysis |
| `rfid_nfc.py` | RFID/NFC | Tag identification, Mifare crack, NTAG bypass, Clone detection |

## Installation

```bash
git clone https://github.com/ridhinva/Wireless-Security-Toolkit.git
cd Wireless-Security-Toolkit
pip3 install -r requirements.txt
```

### System Dependencies (Linux)

```bash
# WiFi tools
sudo apt install aircrack-ng wireless-tools iw

# Bluetooth tools
sudo apt install bluez bluez-tools

# NFC/RFID tools
sudo apt install libnfc-bin mfoc mfcuk
```

## Usage

### WiFi Scanner

```bash
# Scan for networks
sudo python3 wifi_scanner.py --scan

# Full security audit
sudo python3 wifi_scanner.py --full

# Check encryption strength
sudo python3 wifi_scanner.py --check-encryption

# Detect evil twin APs
sudo python3 wifi_scanner.py --evil-twin

# Detect deauth attacks (requires monitor mode)
sudo airmon-ng start wlan0
sudo python3 wifi_scanner.py --deauth-detect -i wlan0mon --duration 60

# Channel congestion analysis
sudo python3 wifi_scanner.py --channels

# Export results
sudo python3 wifi_scanner.py --full --report json --output wifi_audit.json
sudo python3 wifi_scanner.py --full --report csv --output wifi_audit.csv
```

### Bluetooth Scanner

```bash
# Scan for classic Bluetooth devices
sudo python3 bluetooth_scanner.py --scan

# Scan for BLE devices
sudo python3 bluetooth_scanner.py --scan-ble

# Enumerate services on a device
sudo python3 bluetooth_scanner.py --services --address AA:BB:CC:DD:EE:FF

# Check for known vulnerabilities
sudo python3 bluetooth_scanner.py --vuln

# Full audit
sudo python3 bluetooth_scanner.py --full

# Export results
sudo python3 bluetooth_scanner.py --full --report json --output bt_audit.json
```

### RFID/NFC Toolkit

```bash
# Identify a tag
sudo python3 rfid_nfc.py --identify

# Dump tag contents
sudo python3 rfid_nfc.py --dump --output tag_dump

# Crack Mifare Classic keys
sudo python3 rfid_nfc.py --crack-mifare

# Test NTAG password bypass
sudo python3 rfid_nfc.py --ntag-bypass

# Detect cloned tags
sudo python3 rfid_nfc.py --clone-detect

# Simulate a tag (educational)
sudo python3 rfid_nfc.py --simulate --uid AABBCCDD

# Full audit
sudo python3 rfid_nfc.py --full --report json --output nfc_audit.json
```

## WiFi Security Checks

| Check | Severity | Description |
|-------|----------|-------------|
| Open Network | CRITICAL | No encryption |
| WEP Encryption | CRITICAL | Easily crackable (Aircrack-ng) |
| WPA (TKIP) | HIGH | Vulnerable to TKIP exploits |
| WPS Enabled | HIGH | Brute-force PIN attack |
| Evil Twin | CRITICAL | Rogue AP mimicking legitimate |
| Deauth Attack | HIGH | Management frame flooding |
| Hidden SSID | LOW | Security through obscurity |
| Channel Congestion | LOW | Performance/deauth risk |

## Bluetooth Security Checks

| Check | CVE | Severity | Description |
|-------|-----|----------|-------------|
| BlueBorne | CVE-2017-0781/0782/0783/0785 | CRITICAL | Remote code execution |
| KNOB | CVE-2019-9506 | HIGH | Weak encryption key negotiation |
| BIAS | CVE-2020-10135 | HIGH | Authentication bypass |
| BrakTooth | CVE-2021-28139 | CRITICAL | Baseband DoS/RCE |
| Open Services | - | MEDIUM | File transfer, OBEX exposed |

## RFID/NFC Security Checks

| Check | Severity | Description |
|-------|----------|-------------|
| Mifare Classic Crypto1 | CRITICAL | Broken cipher, full key recovery |
| NTAG Default Password | HIGH | Factory default FFFFFFFF |
| Clone Detection | HIGH | Inconsistent UIDs |
| Magic Card Detection | MEDIUM | Writable UID (gen1a/gen2) |
| Open Access | MEDIUM | No authentication on tag |

## Hardware Requirements

| Tool | Minimum | Recommended |
|------|---------|-------------|
| WiFi | Built-in WiFi | USB adapter with monitor mode (Alfa AWUS036ACH) |
| Bluetooth | Built-in BT | USB BT 5.0 adapter |
| NFC/RFID | - | ACR122U or PN532 USB reader |
| Advanced | - | Proxmark3 RDV4 |

## Legal Disclaimer

This toolkit is for **authorized security testing and educational purposes only**. Unauthorized access to wireless networks, Bluetooth devices, or RFID systems is illegal. Always obtain written permission before testing.

## License

MIT License
