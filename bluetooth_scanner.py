#!/usr/bin/env python3
"""
Bluetooth Scanner - Bluetooth/BLE Security Auditor
Part of Wireless Security Toolkit

For authorized security testing and educational purposes only.
"""

import argparse
import sys
import os
import re
import json
import csv
import subprocess
import time
from collections import defaultdict
from datetime import datetime

try:
    from colorama import Fore, Style, init
    init(autoreset=True)
except ImportError:
    class Fore:
        RED = GREEN = YELLOW = CYAN = WHITE = MAGENTA = RESET = ""
    class Style:
        RESET_ALL = ""

VERSION = "1.0.0"

# Known BLE service UUIDs
BLE_SERVICES = {
    "1800": "Generic Access",
    "1801": "Generic Attribute",
    "1802": "Immediate Alert",
    "1803": "Link Loss",
    "1804": "Tx Power",
    "1805": "Current Time",
    "1806": "Reference Time Update",
    "1807": "Next DST Change",
    "1808": "Glucose",
    "1809": "Health Thermometer",
    "180a": "Device Information",
    "180d": "Heart Rate",
    "180e": "Phone Alert Status",
    "180f": "Battery Service",
    "1810": "Blood Pressure",
    "1811": "Alert Notification",
    "1812": "Human Interface Device",
    "1813": "Scan Parameters",
    "1814": "Running Speed and Cadence",
    "1815": "Automation IO",
    "1816": "Cycling Speed and Cadence",
    "1818": "Cycling Power",
    "1819": "Location and Navigation",
    "181a": "Environmental Sensing",
    "181b": "Body Composition",
    "181c": "User Data",
    "181d": "Weight Scale",
    "181e": "Bond Management",
    "181f": "Continuous Glucose Monitoring",
    "1820": "Internet Protocol Support",
    "1821": "Indoor Positioning",
    "1822": "Pulse Oximeter",
    "1823": "HTTP Proxy",
    "1824": "Transport Discovery",
    "1825": "Object Transfer",
    "1826": "Fitness Machine",
    "1827": "Mesh Provisioning",
    "1828": "Mesh Proxy",
    "1843": "Audio Input Control",
    "1844": "Volume Control",
    "1845": "Volume Offset Control",
    "1846": "Coordinated Set Identification",
    "1847": "Device Time",
    "1848": "Media Control",
    "1849": "Generic Media Control",
    "184a": "Constant Tone Extension",
    "184b": "Telephone Bearer",
    "184c": "Generic Telephone Bearer",
    "184d": "Microphone Control",
    "184e": "Audio Stream Control",
    "184f": "Broadcast Audio Scan",
    "1850": "Published Audio Capabilities",
    "1851": "Basic Audio Announcement",
    "1852": "Broadcast Audio Announcement",
    "1853": "Common Audio",
    "1854": "Hearing Access",
    "00001101": "Serial Port",
    "0000110a": "Audio Source",
    "0000110b": "Audio Sink",
    "0000110c": "A/V Remote Control Target",
    "0000110e": "A/V Remote Control",
    "00001112": "Headset - Audio Gateway",
    "0000111e": "Handsfree",
    "0000111f": "Handsfree Audio Gateway",
    "00001124": "Human Interface Device",
    "0000112f": "Phonebook Access",
    "00001132": "Message Access Server",
    "00001200": "PnP Information",
}

# Known vulnerable device patterns
VULNERABLE_PATTERNS = {
    "BlueBorne": {
        "cves": ["CVE-2017-0781", "CVE-2017-0782", "CVE-2017-0783", "CVE-2017-0785",
                  "CVE-2017-8628"],
        "description": "Remote code execution via Bluetooth",
        "severity": "CRITICAL",
    },
    "KNOB": {
        "cves": ["CVE-2019-9506"],
        "description": "Key Negotiation of Bluetooth - weak encryption",
        "severity": "HIGH",
    },
    "BIAS": {
        "cves": ["CVE-2020-10135"],
        "description": "Bluetooth Impersonation AttackS",
        "severity": "HIGH",
    },
    "BrakTooth": {
        "cves": ["CVE-2021-28139", "CVE-2021-31610", "CVE-2021-31611"],
        "description": "Baseband vulnerabilities causing DoS/code execution",
        "severity": "CRITICAL",
    },
}


def run_cmd(cmd, timeout=30):
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired:
        return "", "Timeout", 1
    except Exception as e:
        return "", str(e), 1


def check_bt_adapter():
    """Check for Bluetooth adapter."""
    stdout, _, rc = run_cmd("hciconfig -a")
    if rc != 0 or not stdout.strip():
        return None
    # Parse adapter info
    adapters = []
    current = {}
    for line in stdout.split('\n'):
        line = line.strip()
        if line.startswith('hci'):
            if current:
                adapters.append(current)
            current = {"device": line.split(':')[0], "address": "", "name": "", "class": ""}
        elif 'BD Address:' in line:
            current["address"] = line.split('BD Address:')[-1].strip()
        elif 'Name:' in line:
            current["name"] = line.split('Name:')[-1].strip().strip("'")
        elif 'Class:' in line:
            current["class"] = line.split('Class:')[-1].strip()
    if current:
        adapters.append(current)
    return adapters


class BluetoothScanner:
    def __init__(self, duration=10):
        self.duration = duration
        self.devices = []
        self.ble_devices = []
        self.services = {}
        self.vulnerabilities = []

    def classic_scan(self):
        """Scan for classic Bluetooth devices."""
        print(f"\n{Fore.CYAN}[*] Scanning for classic Bluetooth devices ({self.duration}s)...{Style.RESET_ALL}")

        stdout, stderr, rc = run_cmd(f"hcitool inq --length={self.duration // 1.28:.0f}", timeout=self.duration + 5)
        if rc != 0:
            print(f"  {Fore.RED}[!] Scan failed: {stderr}{Style.RESET_ALL}")
            print(f"  {Fore.YELLOW}[*] Ensure Bluetooth adapter is available and run with sudo{Style.RESET_ALL}")
            return self.devices

        for line in stdout.split('\n'):
            line = line.strip()
            match = re.match(r'([0-9A-F:]{17})\s+clock_offset:\s*(0x\w+)\s+class:\s*(0x\w+)', line)
            if match:
                addr = match.group(1)
                dev_class = match.group(3)
                device_type = self._classify_device(dev_class)

                device = {
                    "address": addr,
                    "type": "Classic",
                    "class": dev_class,
                    "device_type": device_type,
                    "name": "",
                    "rssi": None,
                    "services": [],
                    "vulnerabilities": [],
                }

                # Try to get device name
                name_out, _, _ = run_cmd(f"hcitool name {addr}", timeout=5)
                if name_out.strip():
                    device["name"] = name_out.strip()

                self.devices.append(device)
                print(f"  {Fore.GREEN}[+] {addr}  {device['name'] or '(unknown)'}  "
                      f"Type: {device_type}  Class: {dev_class}{Style.RESET_ALL}")

        if not self.devices:
            print(f"  {Fore.YELLOW}[-] No classic Bluetooth devices found{Style.RESET_ALL}")

        return self.devices

    def ble_scan(self):
        """Scan for BLE devices."""
        print(f"\n{Fore.CYAN}[*] Scanning for BLE devices ({self.duration}s)...{Style.RESET_ALL}")

        stdout, stderr, rc = run_cmd(f"hcitool lescan --duplicates", timeout=self.duration)

        ble_devices = []
        seen = set()

        for line in stdout.split('\n'):
            line = line.strip()
            match = re.match(r'([0-9A-F:]{17})\s+(.*)', line)
            if match:
                addr = match.group(1)
                name = match.group(2).strip()
                if addr not in seen:
                    seen.add(addr)
                    device = {
                        "address": addr,
                        "type": "BLE",
                        "class": "",
                        "device_type": "BLE Device",
                        "name": name if name != "(unknown)" else "",
                        "rssi": None,
                        "services": [],
                        "vulnerabilities": [],
                    }
                    ble_devices.append(device)
                    self.ble_devices.append(device)
                    print(f"  {Fore.GREEN}[+] {addr}  {name or '(unknown)'}  [BLE]{Style.RESET_ALL}")

        # Stop lescan
        run_cmd("killall hcitool 2>/dev/null", timeout=2)

        if not ble_devices:
            print(f"  {Fore.YELLOW}[-] No BLE devices found{Style.RESET_ALL}")

        return ble_devices

    def enumerate_services(self, address):
        """Enumerate Bluetooth services on a device."""
        print(f"\n{Fore.CYAN}[*] Enumerating services for {address}...{Style.RESET_ALL}")

        stdout, _, rc = run_cmd(f"sdptool browse {address}", timeout=15)
        if rc != 0:
            # Try with l2ping first to verify device is reachable
            run_cmd(f"l2ping -c 1 {address}", timeout=5)
            stdout, _, rc = run_cmd(f"sdptool browse {address}", timeout=15)

        services = []
        current_service = {}

        for line in stdout.split('\n'):
            if 'Service Name:' in line:
                if current_service:
                    services.append(current_service)
                name = line.split('Service Name:')[-1].strip()
                current_service = {"name": name, "uuid": "", "channel": ""}
            elif 'Service RecHandle:' in line:
                current_service["handle"] = line.split(':')[-1].strip()
            elif 'UUID' in line:
                uuid_match = re.search(r'UUID\s*:\s*(\S+)', line)
                if uuid_match:
                    uuid = uuid_match.group(1).lower()
                    current_service["uuid"] = uuid
                    # Check known UUIDs
                    uuid_short = uuid.replace("0000", "").replace("-0000-1000-8000-00805f9b34fb", "")
                    if uuid_short in BLE_SERVICES:
                        current_service["description"] = BLE_SERVICES[uuid_short]
            elif 'Channel:' in line or 'RFCOMM channel:' in line:
                ch_match = re.search(r'(\d+)', line)
                if ch_match:
                    current_service["channel"] = ch_match.group(1)

        if current_service:
            services.append(current_service)

        for svc in services:
            desc = svc.get("description", svc.get("name", "Unknown"))
            uuid = svc.get("uuid", "N/A")
            channel = svc.get("channel", "")
            ch_str = f" (CH {channel})" if channel else ""
            print(f"  {Fore.WHITE}[*]{Style.RESET_ALL} {desc}{ch_str} [{uuid}]")

        self.services[address] = services
        return services

    def check_advertisements(self):
        """Analyze BLE advertisements for security issues."""
        print(f"\n{Fore.CYAN}[*] Analyzing BLE advertisements...{Style.RESET_ALL}")

        issues = []
        for device in self.ble_devices:
            # Check for devices exposing services in advertisements
            if device["services"]:
                issues.append({
                    "address": device["address"],
                    "issue": "Services exposed in advertisement",
                    "severity": "MEDIUM",
                })

            # Check for default/generic names
            generic_names = ["ble", "device", "sensor", "tracker", "band", "watch"]
            if device["name"] and any(g in device["name"].lower() for g in generic_names):
                issues.append({
                    "address": device["address"],
                    "issue": f"Generic device name: {device['name']}",
                    "severity": "LOW",
                })

        return issues

    def check_vulnerabilities(self):
        """Check for known Bluetooth vulnerabilities."""
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"  VULNERABILITY ASSESSMENT")
        print(f"{'='*60}{Style.RESET_ALL}\n")

        all_devices = self.devices + self.ble_devices

        if not all_devices:
            print(f"  {Fore.YELLOW}[-] No devices to assess{Style.RESET_ALL}")
            return []

        vulnerabilities = []

        for device in all_devices:
            addr = device["address"]
            name = device["name"] or "(unknown)"

            print(f"  {Fore.WHITE}{addr} ({name}):{Style.RESET_ALL}")

            # BlueBorne check
            bt_version = self._get_bt_version(addr)
            if bt_version and bt_version < 4.2:
                vuln = {
                    "address": addr, "name": name, "type": "BlueBorne",
                    "cves": VULNERABLE_PATTERNS["BlueBorne"]["cves"],
                    "severity": "CRITICAL",
                    "detail": f"Bluetooth {bt_version} may be vulnerable to BlueBorne",
                }
                vulnerabilities.append(vuln)
                print(f"    {Fore.RED}[CRITICAL] Potentially vulnerable to BlueBorne (BT {bt_version}){Style.RESET_ALL}")
                print(f"      CVEs: {', '.join(vuln['cves'])}")

            # KNOB attack - check if encryption key can be reduced
            if device["type"] == "Classic":
                print(f"    {Fore.YELLOW}[INFO] KNOB attack possible if encryption key < 16 bytes{Style.RESET_ALL}")
                print(f"      Mitigation: Update firmware, enforce minimum key size")

            # BIAS attack
            if device["type"] == "Classic":
                print(f"    {Fore.YELLOW}[INFO] BIAS attack possible on legacy pairing{Style.RESET_ALL}")
                print(f"      Mitigation: Use Secure Connections pairing")

            # Check for open/unnamed devices
            if not device["name"]:
                vulnerabilities.append({
                    "address": addr, "name": name, "type": "Info Leak",
                    "severity": "LOW",
                    "detail": "Device does not broadcast a name",
                })

            # Service enumeration for interesting services
            if addr in self.services:
                for svc in self.services[addr]:
                    svc_name = svc.get("name", "").lower()
                    if "obex" in svc_name or "ftp" in svc_name or "object push" in svc_name:
                        vulnerabilities.append({
                            "address": addr, "name": name, "type": "File Transfer",
                            "severity": "MEDIUM",
                            "detail": f"File transfer service exposed: {svc.get('name')}",
                        })
                        print(f"    {Fore.MEDIUM}[MEDIUM] File transfer service: {svc.get('name')}{Style.RESET_ALL}")

        self.vulnerabilities = vulnerabilities

        # Summary
        if vulnerabilities:
            crit = sum(1 for v in vulnerabilities if v["severity"] == "CRITICAL")
            high = sum(1 for v in vulnerabilities if v["severity"] == "HIGH")
            med = sum(1 for v in vulnerabilities if v["severity"] == "MEDIUM")
            print(f"\n  {Fore.RED}CRITICAL: {crit}  HIGH: {high}  MEDIUM: {med}{Style.RESET_ALL}")
        else:
            print(f"  {Fore.GREEN}[+] No known vulnerabilities detected{Style.RESET_ALL}")

        return vulnerabilities

    def _get_bt_version(self, address):
        """Try to determine Bluetooth version."""
        stdout, _, _ = run_cmd(f"hcitool info {address}", timeout=5)
        version_match = re.search(r'Bluetooth version.*?(\d+\.\d+)', stdout)
        if version_match:
            return float(version_match.group(1))
        return None

    def _classify_device(self, class_hex):
        """Classify device type from class of device."""
        try:
            dev_class = int(class_hex, 16)
            major = (dev_class >> 8) & 0x1F
            major_types = {
                0: "Miscellaneous", 1: "Computer", 2: "Phone",
                3: "LAN/Network", 4: "Audio/Video", 5: "Peripheral",
                6: "Imaging", 7: "Wearable", 8: "Toy",
                9: "Health", 31: "Uncategorized",
            }
            return major_types.get(major, f"Unknown ({major})")
        except:
            return "Unknown"

    def full_audit(self):
        """Run full Bluetooth security audit."""
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"  BLUETOOTH SECURITY AUDIT")
        print(f"  Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*60}{Style.RESET_ALL}")

        # Check adapter
        adapters = check_bt_adapter()
        if adapters:
            print(f"\n  {Fore.WHITE}Adapter:{Style.RESET_ALL}")
            for a in adapters:
                print(f"    {a['device']}: {a['address']} ({a['name']})")

        self.classic_scan()
        self.ble_scan()

        # Enumerate services on discovered devices
        for device in self.devices:
            self.enumerate_services(device["address"])

        self.check_advertisements()
        self.check_vulnerabilities()

        # Summary
        all_devices = self.devices + self.ble_devices
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"  AUDIT SUMMARY")
        print(f"{'='*60}{Style.RESET_ALL}")
        print(f"  Classic devices: {len(self.devices)}")
        print(f"  BLE devices: {len(self.ble_devices)}")
        print(f"  Vulnerabilities: {len(self.vulnerabilities)}")

    def print_devices(self):
        """Print all discovered devices."""
        all_devices = self.devices + self.ble_devices
        if not all_devices:
            print(f"\n  {Fore.YELLOW}[-] No devices found{Style.RESET_ALL}")
            return

        print(f"\n{Fore.CYAN}{'='*80}")
        print(f"  {'Address':<18} {'Name':<25} {'Type':<8} {'Device Type':<15}")
        print(f"{'='*80}{Style.RESET_ALL}")

        for device in all_devices:
            addr = device["address"]
            name = (device["name"] or "(unknown)")[:24]
            dtype = device["type"]
            dtype2 = device["device_type"][:14]
            print(f"  {addr:<18} {name:<25} {dtype:<8} {dtype2:<15}")

    def export_json(self, filename):
        report = {
            "tool": "Bluetooth Scanner",
            "version": VERSION,
            "scan_time": datetime.now().isoformat(),
            "classic_devices": self.devices,
            "ble_devices": self.ble_devices,
            "services": self.services,
            "vulnerabilities": self.vulnerabilities,
        }
        with open(filename, 'w') as f:
            json.dump(report, f, indent=2)
        print(f"\n{Fore.GREEN}[+] Results saved to {filename}{Style.RESET_ALL}")

    def export_csv(self, filename):
        all_devices = self.devices + self.ble_devices
        with open(filename, 'w', newline='') as f:
            w = csv.writer(f)
            w.writerow(["Address", "Name", "Type", "Device Type", "Class", "Services", "Vulns"])
            for d in all_devices:
                svcs = "; ".join(s.get("name", "") for s in self.services.get(d["address"], []))
                w.writerow([d["address"], d["name"], d["type"], d["device_type"],
                           d["class"], svcs, len(d.get("vulnerabilities", []))])
        print(f"\n{Fore.GREEN}[+] Results saved to {filename}{Style.RESET_ALL}")


def main():
    parser = argparse.ArgumentParser(
        description="Bluetooth Scanner - Bluetooth/BLE Security Auditor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo %(prog)s --scan
  sudo %(prog)s --scan-ble
  sudo %(prog)s --services --address AA:BB:CC:DD:EE:FF
  sudo %(prog)s --vuln
  sudo %(prog)s --full --report json --output bt_audit.json
        """
    )

    parser.add_argument("--version", action="version", version=f"Bluetooth Scanner {VERSION}")
    parser.add_argument("--scan", action="store_true", help="Scan for classic Bluetooth devices")
    parser.add_argument("--scan-ble", action="store_true", help="Scan for BLE devices")
    parser.add_argument("--services", action="store_true", help="Enumerate services on device")
    parser.add_argument("--address", "-a", help="Target device address")
    parser.add_argument("--vuln", action="store_true", help="Check for known vulnerabilities")
    parser.add_argument("--full", action="store_true", help="Full Bluetooth security audit")
    parser.add_argument("--duration", type=int, default=10, help="Scan duration in seconds")
    parser.add_argument("--report", choices=["json", "csv"], help="Export format")
    parser.add_argument("--output", help="Output filename")

    args = parser.parse_args()

    print(f"\n{Fore.CYAN}╔══════════════════════════════════════╗")
    print(f"║  Bluetooth Scanner v{VERSION}           ║")
    print(f"║  Wireless Security Toolkit           ║")
    print(f"╚══════════════════════════════════════╝{Style.RESET_ALL}")

    scanner = BluetoothScanner(duration=args.duration)

    if args.full:
        scanner.full_audit()
    elif args.vuln:
        scanner.classic_scan()
        scanner.ble_scan()
        scanner.check_vulnerabilities()
    elif args.services:
        if not args.address:
            print(f"{Fore.RED}[!] --address required for service enumeration{Style.RESET_ALL}")
            sys.exit(1)
        scanner.enumerate_services(args.address)
    elif args.scan_ble:
        scanner.ble_scan()
    elif args.scan or not any([args.scan, args.scan_ble, args.services, args.vuln, args.full]):
        scanner.classic_scan()
        scanner.print_devices()

    scanner.print_devices()

    if args.report:
        outfile = args.output or f"bt_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        if not outfile.endswith(('.json', '.csv')):
            outfile += f".{args.report}"
        if args.report == "json":
            scanner.export_json(outfile)
        elif args.report == "csv":
            scanner.export_csv(outfile)


if __name__ == "__main__":
    main()
