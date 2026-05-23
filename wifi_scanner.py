#!/usr/bin/env python3
"""
WiFi Scanner - Wireless Network Security Auditor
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
import struct
import threading
from collections import defaultdict, Counter
from datetime import datetime

try:
    from colorama import Fore, Style, init
    init(autoreset=True)
except ImportError:
    class Fore:
        RED = GREEN = YELLOW = CYAN = WHITE = MAGENTA = BLUE = RESET = ""
    class Style:
        RESET_ALL = ""

VERSION = "1.0.0"

DEAUTH_SUBTYPE = 0x0C

WEAK_PASSWORDS = [
    "password", "12345678", "1234567890", "qwerty123", "admin123",
    "letmein", "welcome", "abc12345", "password1", "iloveyou",
    "00000000", "11111111", "123456789", "987654321",
]

ENCRYPTION_STRENGTH = {
    "Open": {"score": 0, "severity": "CRITICAL", "color": Fore.RED},
    "WEP": {"score": 10, "severity": "CRITICAL", "color": Fore.RED},
    "WPA": {"score": 30, "severity": "HIGH", "color": Fore.RED},
    "WPA2": {"score": 70, "severity": "LOW", "color": Fore.YELLOW},
    "WPA3": {"score": 95, "severity": "NONE", "color": Fore.GREEN},
    "WPA2/WPA3": {"score": 80, "severity": "LOW", "color": Fore.GREEN},
    "WPA/WPA2": {"score": 50, "severity": "MEDIUM", "color": Fore.YELLOW},
}


def run_cmd(cmd, timeout=30):
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired:
        return "", "Timeout", 1
    except Exception as e:
        return "", str(e), 1


def get_interfaces():
    interfaces = []
    stdout, _, rc = run_cmd("iw dev")
    if rc == 0:
        for line in stdout.split('\n'):
            if 'Interface' in line:
                interfaces.append(line.strip().split()[-1])
    if not interfaces:
        stdout, _, _ = run_cmd("iwconfig 2>/dev/null")
        for line in stdout.split('\n'):
            if 'IEEE 802.11' in line:
                interfaces.append(line.split()[0])
    return interfaces


class WiFiScanner:
    def __init__(self, interface=None, timeout=10):
        self.interface = interface or self._auto_detect_interface()
        self.timeout = timeout
        self.networks = []
        self.deauth_events = []
        self.running = True

    def _auto_detect_interface(self):
        interfaces = get_interfaces()
        if interfaces:
            return interfaces[0]
        return "wlan0"

    def scan_iw(self):
        """Scan using iw."""
        networks = []
        stdout, stderr, rc = run_cmd(f"iw dev {self.interface} scan", timeout=self.timeout)
        if rc != 0:
            return networks

        current = {}
        for line in stdout.split('\n'):
            line = line.strip()
            if line.startswith('BSS '):
                if current and current.get('ssid'):
                    networks.append(current)
                bssid = line.split('(')[0].replace('BSS ', '').strip()
                current = {
                    "bssid": bssid, "ssid": "", "channel": 0, "frequency": 0,
                    "signal": 0, "encryption": "Unknown", "cipher": "", "wps": False,
                    "wpa3": False, "hidden": False, "beacon_interval": 0,
                }
            elif not current:
                continue
            elif 'SSID:' in line:
                ssid = line.split('SSID:')[-1].strip()
                current["ssid"] = ssid
                if not ssid:
                    current["hidden"] = True
            elif 'signal:' in line:
                match = re.search(r'signal:\s*(-?\d+\.?\d*)', line)
                if match:
                    current["signal"] = float(match.group(1))
            elif 'freq:' in line:
                match = re.search(r'freq:\s*(\d+)', line)
                if match:
                    current["frequency"] = int(match.group(1))
                    freq = current["frequency"]
                    if 2412 <= freq <= 2484:
                        current["channel"] = (freq - 2407) // 5
                    elif 5170 <= freq <= 5825:
                        current["channel"] = (freq - 5000) // 5
            elif 'DS Parameter set: channel' in line:
                match = re.search(r'channel\s*(\d+)', line)
                if match:
                    current["channel"] = int(match.group(1))
            elif 'RSN:' in line or 'WPA:' in line:
                if 'RSN:' in line:
                    current["encryption"] = "WPA2"
                    # Check for SAE (WPA3)
                    if 'SAE' in line or 'MFP' in line:
                        current["wpa3"] = True
                        current["encryption"] = "WPA3"
                elif 'WPA:' in line:
                    current["encryption"] = "WPA"
            elif 'WEP:' in line:
                current["encryption"] = "WEP"
            elif 'WPS' in line:
                current["wps"] = True
            elif 'capability:' in line:
                if 'Privacy' not in line and current["encryption"] == "Unknown":
                    current["encryption"] = "Open"

        if current and current.get('ssid'):
            networks.append(current)

        return networks

    def scan_nmcli(self):
        """Scan using nmcli."""
        networks = []
        stdout, _, rc = run_cmd("nmcli -t -f BSSID,SSID,CHAN,SIGNAL,SECURITY,WIFI-VERSION dev wifi list --rescan yes")
        if rc != 0:
            return networks

        for line in stdout.split('\n'):
            if not line.strip():
                continue
            # nmcli output uses ':' as separator but BSSID also contains ':'
            # Format: BSSID:SSID:CHAN:SIGNAL:SECURITY:WIFI-VERSION
            match = re.match(r'^([0-9A-Fa-f:]{17}):(.+?):(\d+):(\d+):(.*?):(.*?)$', line)
            if match:
                bssid, ssid, channel, signal, security, wifi_ver = match.groups()
                enc = "Open"
                if "WPA3" in security:
                    enc = "WPA3"
                elif "WPA2" in security and "WPA" in security:
                    enc = "WPA/WPA2"
                elif "WPA2" in security:
                    enc = "WPA2"
                elif "WPA" in security:
                    enc = "WPA"
                elif "WEP" in security:
                    enc = "WEP"

                networks.append({
                    "bssid": bssid, "ssid": ssid or "<hidden>",
                    "channel": int(channel) if channel.isdigit() else 0,
                    "signal": int(signal) if signal.isdigit() else 0,
                    "encryption": enc, "cipher": "", "wps": False,
                    "wpa3": "WPA3" in security, "hidden": not ssid,
                    "frequency": 0, "beacon_interval": 0,
                })
        return networks

    def scan_iwlist(self):
        """Scan using iwlist."""
        networks = []
        stdout, _, rc = run_cmd(f"iwlist {self.interface} scan 2>/dev/null", timeout=self.timeout)
        if rc != 0:
            return networks

        current = {}
        for line in stdout.split('\n'):
            line = line.strip()
            if 'Cell' in line and 'Address:' in line:
                if current and current.get('ssid'):
                    networks.append(current)
                bssid = line.split('Address:')[-1].strip()
                current = {
                    "bssid": bssid, "ssid": "", "channel": 0, "frequency": 0,
                    "signal": 0, "encryption": "Unknown", "cipher": "", "wps": False,
                    "wpa3": False, "hidden": False, "beacon_interval": 0,
                }
            elif not current:
                continue
            elif 'ESSID:' in line:
                ssid = line.split('ESSID:')[-1].strip('"')
                current["ssid"] = ssid
                if not ssid:
                    current["hidden"] = True
            elif 'Channel:' in line:
                match = re.search(r'Channel:(\d+)', line)
                if match:
                    current["channel"] = int(match.group(1))
            elif 'Frequency:' in line:
                match = re.search(r'Frequency:([\d.]+)', line)
                if match:
                    current["frequency"] = int(float(match.group(1)) * 1000)
            elif 'Signal level' in line:
                match = re.search(r'Signal level[=:](-?\d+)', line)
                if match:
                    current["signal"] = int(match.group(1))
            elif 'Encryption key:on' in line:
                if current["encryption"] == "Unknown":
                    current["encryption"] = "WEP"
            elif 'IE: IEEE 802.11i/WPA2' in line:
                current["encryption"] = "WPA2"
            elif 'IE: WPA Version' in line:
                if current["encryption"] not in ("WPA2", "WPA3"):
                    current["encryption"] = "WPA"
            elif 'WPS' in line or 'Wi-Fi Protected Setup' in line:
                current["wps"] = True

        if current and current.get('ssid'):
            networks.append(current)

        return networks

    def scan(self):
        """Run full WiFi scan."""
        print(f"\n{Fore.CYAN}[*] Scanning WiFi networks on {self.interface}...{Style.RESET_ALL}")
        print(f"  Using multiple scan methods for best coverage\n")

        # Try all methods
        self.networks = self.scan_iw()
        if not self.networks:
            self.networks = self.scan_nmcli()
        if not self.networks:
            self.networks = self.scan_iwlist()

        # Deduplicate by BSSID
        seen = set()
        unique = []
        for net in self.networks:
            if net["bssid"] not in seen:
                seen.add(net["bssid"])
                unique.append(net)
        self.networks = unique

        return self.networks

    def analyze_encryption(self):
        """Analyze encryption strength of discovered networks."""
        print(f"\n{Fore.CYAN}{'='*80}")
        print(f"  ENCRYPTION ANALYSIS")
        print(f"{'='*80}{Style.RESET_ALL}\n")

        issues = []
        for net in self.networks:
            enc = net["encryption"]
            info = ENCRYPTION_STRENGTH.get(enc, ENCRYPTION_STRENGTH["Open"])
            ssid = net["ssid"] if not net["hidden"] else "<hidden>"

            marker = ""
            if enc in ("Open", "WEP"):
                marker = f" {Fore.RED}[CRITICAL]{Style.RESET_ALL}"
                issues.append({"ssid": ssid, "bssid": net["bssid"],
                              "issue": f"{enc} encryption", "severity": "CRITICAL"})
            elif enc in ("WPA",):
                marker = f" {Fore.RED}[VULNERABLE]{Style.RESET_ALL}"
                issues.append({"ssid": ssid, "bssid": net["bssid"],
                              "issue": f"{enc} - outdated encryption", "severity": "HIGH"})

            print(f"  {info['color']}{enc:<12}{Style.RESET_ALL} {ssid:<25} {net['bssid']}{marker}")

        if issues:
            print(f"\n  {Fore.RED}[!] {len(issues)} network(s) with weak encryption:{Style.RESET_ALL}")
            for iss in issues:
                print(f"    [{iss['severity']}] {iss['ssid']} ({iss['bssid']}): {iss['issue']}")

        return issues

    def check_wps(self):
        """Check for WPS-enabled networks."""
        print(f"\n{Fore.CYAN}{'='*80}")
        print(f"  WPS DETECTION")
        print(f"{'='*80}{Style.RESET_ALL}\n")

        wps_networks = [n for n in self.networks if n.get("wps")]
        if wps_networks:
            for net in wps_networks:
                ssid = net["ssid"] if not net["hidden"] else "<hidden>"
                print(f"  {Fore.RED}[!] WPS ENABLED: {ssid} ({net['bssid']}){Style.RESET_ALL}")
                print(f"      WPS is vulnerable to brute-force PIN attacks (Reaver/Bully)")
        else:
            print(f"  {Fore.GREEN}[+] No WPS-enabled networks detected{Style.RESET_ALL}")

        return wps_networks

    def detect_evil_twins(self):
        """Detect potential evil twin access points."""
        print(f"\n{Fore.CYAN}{'='*80}")
        print(f"  EVIL TWIN DETECTION")
        print(f"{'='*80}{Style.RESET_ALL}\n")

        ssid_groups = defaultdict(list)
        for net in self.networks:
            if net["ssid"] and not net["hidden"]:
                ssid_groups[net["ssid"]].append(net)

        evil_twins = []
        for ssid, group in ssid_groups.items():
            if len(group) > 1:
                encryptions = set(n["encryption"] for n in group)
                bssids = [n["bssid"] for n in group]
                signals = [n["signal"] for n in group]

                # Different encryption = suspicious
                if len(encryptions) > 1:
                    evil_twins.append({
                        "ssid": ssid, "bssids": bssids,
                        "encryptions": list(encryptions),
                        "reason": "Different encryption types",
                    })
                    print(f"  {Fore.RED}[!] EVIL TWIN SUSPECTED: {ssid}{Style.RESET_ALL}")
                    print(f"      BSSIDs: {', '.join(bssids)}")
                    print(f"      Encryptions: {', '.join(encryptions)}")
                    print(f"      Reason: Same SSID with different encryption types")
                # Very different signal strengths
                elif max(signals) - min(signals) > 30:
                    evil_twins.append({
                        "ssid": ssid, "bssids": bssids,
                        "signals": signals,
                        "reason": "Large signal strength difference",
                    })
                    print(f"  {Fore.YELLOW}[?] POSSIBLE EVIL TWIN: {ssid}{Style.RESET_ALL}")
                    print(f"      BSSIDs: {', '.join(bssids)}")
                    print(f"      Signals: {', '.join(str(s) for s in signals)} dBm")

        if not evil_twins:
            print(f"  {Fore.GREEN}[+] No evil twin APs detected{Style.RESET_ALL}")

        return evil_twins

    def detect_deauth(self, duration=30):
        """Detect deauthentication frames (requires monitor mode)."""
        print(f"\n{Fore.CYAN}{'='*80}")
        print(f"  DEAUTH DETECTION (monitoring for {duration}s)")
        print(f"{'='*80}{Style.RESET_ALL}\n")

        print(f"  {Fore.YELLOW}[*] This requires the interface in monitor mode{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}[*] Run: sudo airmon-ng start {self.interface}{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}[*] Then: sudo python3 wifi_scanner.py --deauth-detect -i {self.interface}mon{Style.RESET_ALL}")

        # Try using tcpdump for deauth detection
        mon_iface = self.interface
        if "mon" not in self.interface:
            mon_iface = self.interface + "mon"

        print(f"\n  {Fore.CYAN}[*] Attempting deauth frame capture on {mon_iface}...{Style.RESET_ALL}")

        try:
            # Capture management frames (type 0, subtype 12 = deauth)
            cmd = f"timeout {duration} tcpdump -i {mon_iface} -l 'type mgt and subtype deauth' 2>/dev/null"
            stdout, _, rc = run_cmd(cmd, timeout=duration + 5)

            if stdout.strip():
                lines = stdout.strip().split('\n')
                print(f"\n  {Fore.RED}[!] DEAUTH ATTACK DETECTED!{Style.RESET_ALL}")
                print(f"  {Fore.RED}    {len(lines)} deauth frames captured{Style.RESET_ALL}")
                for line in lines[:10]:
                    print(f"    {line.strip()}")
                if len(lines) > 10:
                    print(f"    ... and {len(lines) - 10} more")
                return lines
            else:
                print(f"  {Fore.GREEN}[+] No deauth frames detected in {duration}s window{Style.RESET_ALL}")

        except Exception as e:
            print(f"  {Fore.YELLOW}[!] Monitor mode not available: {e}{Style.RESET_ALL}")
            print(f"  {Fore.CYAN}[*] Alternative: sudo airodump-ng {mon_iface} --output-format csv{Style.RESET_ALL}")

        return []

    def channel_analysis(self):
        """Analyze channel distribution and congestion."""
        print(f"\n{Fore.CYAN}{'='*80}")
        print(f"  CHANNEL ANALYSIS")
        print(f"{'='*80}{Style.RESET_ALL}\n")

        channels_24 = Counter()
        channels_5 = Counter()

        for net in self.networks:
            ch = net["channel"]
            if 1 <= ch <= 14:
                channels_24[ch] += 1
            elif ch > 14:
                channels_5[ch] += 1

        if channels_24:
            print(f"  {Fore.WHITE}2.4 GHz Band:{Style.RESET_ALL}")
            max_count = max(channels_24.values())
            for ch in sorted(channels_24.keys()):
                count = channels_24[ch]
                bar = "█" * count
                color = Fore.RED if count > 3 else Fore.YELLOW if count > 1 else Fore.GREEN
                print(f"    CH {ch:>2}: {color}{bar}{Style.RESET_ALL} ({count})")

            # Recommend best channel
            for ch in [1, 6, 11]:
                if channels_24.get(ch, 0) == min(channels_24.get(c, 0) for c in [1, 6, 11]):
                    print(f"  {Fore.GREEN}[*] Recommended 2.4GHz channel: {ch}{Style.RESET_ALL}")
                    break

        if channels_5:
            print(f"\n  {Fore.WHITE}5 GHz Band:{Style.RESET_ALL}")
            for ch in sorted(channels_5.keys()):
                count = channels_5[ch]
                bar = "█" * count
                print(f"    CH {ch:>3}: {Fore.GREEN}{bar}{Style.RESET_ALL} ({count})")

        if not channels_24 and not channels_5:
            print(f"  {Fore.YELLOW}[!] No channel data available{Style.RESET_ALL}")

    def hidden_networks(self):
        """List hidden SSID networks."""
        print(f"\n{Fore.CYAN}{'='*80}")
        print(f"  HIDDEN SSID NETWORKS")
        print(f"{'='*80}{Style.RESET_ALL}\n")

        hidden = [n for n in self.networks if n.get("hidden")]
        if hidden:
            for net in hidden:
                print(f"  {Fore.YELLOW}[!] BSSID: {net['bssid']}  CH: {net['channel']}  "
                      f"Enc: {net['encryption']}  Signal: {net['signal']} dBm{Style.RESET_ALL}")
            print(f"\n  {Fore.CYAN}[*] Hidden SSIDs can often be revealed with:{Style.RESET_ALL}")
            print(f"    sudo airodump-ng {self.interface} --bssid <BSSID>")
        else:
            print(f"  {Fore.GREEN}[+] No hidden SSID networks detected{Style.RESET_ALL}")

        return hidden

    def print_networks(self):
        """Print discovered networks in a table."""
        if not self.networks:
            print(f"\n  {Fore.YELLOW}[!] No networks found{Style.RESET_ALL}")
            print(f"  {Fore.CYAN}[*] On Linux, run with: sudo python3 wifi_scanner.py --scan{Style.RESET_ALL}")
            return

        print(f"\n{Fore.CYAN}{'='*100}")
        print(f"  {'SSID':<25} {'BSSID':<18} {'CH':>3} {'Signal':>8} {'Encryption':<12} {'WPS':>4} {'WPA3':>5}")
        print(f"{'='*100}{Style.RESET_ALL}")

        for net in sorted(self.networks, key=lambda x: x.get("signal", 0), reverse=True):
            ssid = (net["ssid"][:24] if not net["hidden"] else "<hidden>") or "<hidden>"
            bssid = net["bssid"][:17]
            ch = str(net["channel"])[:3]
            signal = net["signal"]
            enc = net["encryption"][:11]
            wps = "Yes" if net.get("wps") else "No"
            wpa3 = "Yes" if net.get("wpa3") else "No"

            # Colors
            if signal > -50:
                sig_c = Fore.GREEN
            elif signal > -70:
                sig_c = Fore.YELLOW
            else:
                sig_c = Fore.RED

            enc_info = ENCRYPTION_STRENGTH.get(enc, ENCRYPTION_STRENGTH["Open"])
            enc_c = enc_info["color"]

            wps_c = Fore.RED if wps == "Yes" else Fore.GREEN

            print(f"  {ssid:<25} {bssid:<18} {ch:>3} {sig_c}{signal:>6} dBm{Style.RESET_ALL} "
                  f"{enc_c}{enc:<12}{Style.RESET_ALL} {wps_c}{wps:>4}{Style.RESET_ALL} {wpa3:>5}")

    def full_audit(self):
        """Run complete WiFi security audit."""
        print(f"\n{Fore.CYAN}{'='*80}")
        print(f"  WIRELESS SECURITY AUDIT")
        print(f"  Interface: {self.interface}")
        print(f"  Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*80}{Style.RESET_ALL}")

        self.scan()
        self.print_networks()

        all_issues = []
        all_issues.extend(self.analyze_encryption())
        all_issues.extend(self.check_wps())
        all_issues.extend(self.detect_evil_twins())
        self.hidden_networks()
        self.channel_analysis()

        # Summary
        print(f"\n{Fore.CYAN}{'='*80}")
        print(f"  AUDIT SUMMARY")
        print(f"{'='*80}{Style.RESET_ALL}")
        print(f"  Networks discovered: {len(self.networks)}")
        print(f"  Security issues: {len(all_issues)}")

        crit = sum(1 for i in all_issues if i.get("severity") == "CRITICAL")
        high = sum(1 for i in all_issues if i.get("severity") == "HIGH")
        if crit:
            print(f"  {Fore.RED}CRITICAL: {crit}{Style.RESET_ALL}")
        if high:
            print(f"  {Fore.RED}HIGH: {high}{Style.RESET_ALL}")
        if not all_issues:
            print(f"  {Fore.GREEN}No critical issues found{Style.RESET_ALL}")

        return all_issues

    def export_json(self, filename):
        report = {
            "tool": "WiFi Scanner",
            "version": VERSION,
            "interface": self.interface,
            "scan_time": datetime.now().isoformat(),
            "networks": self.networks,
        }
        with open(filename, 'w') as f:
            json.dump(report, f, indent=2)
        print(f"\n{Fore.GREEN}[+] Results saved to {filename}{Style.RESET_ALL}")

    def export_csv(self, filename):
        with open(filename, 'w', newline='') as f:
            w = csv.writer(f)
            w.writerow(["SSID", "BSSID", "Channel", "Signal", "Encryption", "WPS", "WPA3", "Hidden"])
            for net in self.networks:
                w.writerow([net["ssid"], net["bssid"], net["channel"], net["signal"],
                           net["encryption"], net.get("wps"), net.get("wpa3"), net.get("hidden")])
        print(f"\n{Fore.GREEN}[+] Results saved to {filename}{Style.RESET_ALL}")


def main():
    parser = argparse.ArgumentParser(
        description="WiFi Scanner - Wireless Network Security Auditor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo %(prog)s --scan
  sudo %(prog)s --scan -i wlan0
  sudo %(prog)s --analyze
  sudo %(prog)s --check-encryption
  sudo %(prog)s --deauth-detect -i wlan0mon --duration 60
  sudo %(prog)s --full --report json --output wifi_audit.json
        """
    )

    parser.add_argument("--version", action="version", version=f"WiFi Scanner {VERSION}")
    parser.add_argument("-i", "--interface", help="Wireless interface (auto-detected if not specified)")
    parser.add_argument("--scan", action="store_true", help="Scan for WiFi networks")
    parser.add_argument("--analyze", action="store_true", help="Analyze network security")
    parser.add_argument("--check-encryption", action="store_true", help="Check encryption strength")
    parser.add_argument("--check-wps", action="store_true", help="Check for WPS-enabled networks")
    parser.add_argument("--evil-twin", action="store_true", help="Detect evil twin APs")
    parser.add_argument("--deauth-detect", action="store_true", help="Detect deauthentication attacks")
    parser.add_argument("--duration", type=int, default=30, help="Monitoring duration in seconds")
    parser.add_argument("--hidden", action="store_true", help="List hidden SSID networks")
    parser.add_argument("--channels", action="store_true", help="Channel congestion analysis")
    parser.add_argument("--full", action="store_true", help="Full security audit")
    parser.add_argument("--report", choices=["json", "csv"], help="Export format")
    parser.add_argument("--output", help="Output filename")

    args = parser.parse_args()

    print(f"\n{Fore.CYAN}╔══════════════════════════════════════╗")
    print(f"║   WiFi Scanner v{VERSION}               ║")
    print(f"║   Wireless Security Toolkit          ║")
    print(f"╚══════════════════════════════════════╝{Style.RESET_ALL}")

    scanner = WiFiScanner(interface=args.interface)

    if args.full:
        scanner.full_audit()
    elif args.analyze:
        scanner.scan()
        scanner.print_networks()
        scanner.analyze_encryption()
        scanner.check_wps()
        scanner.detect_evil_twins()
    elif args.check_encryption:
        scanner.scan()
        scanner.analyze_encryption()
    elif args.check_wps:
        scanner.scan()
        scanner.check_wps()
    elif args.evil_twin:
        scanner.scan()
        scanner.detect_evil_twins()
    elif args.deauth_detect:
        scanner.detect_deauth(args.duration)
    elif args.hidden:
        scanner.scan()
        scanner.hidden_networks()
    elif args.channels:
        scanner.scan()
        scanner.channel_analysis()
    elif args.scan or not any([args.analyze, args.check_encryption, args.check_wps,
                                args.evil_twin, args.deauth_detect, args.hidden,
                                args.channels, args.full]):
        scanner.scan()
        scanner.print_networks()

    # Export
    if args.report:
        outfile = args.output or f"wifi_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        if not outfile.endswith(('.json', '.csv')):
            outfile += f".{args.report}"
        if args.report == "json":
            scanner.export_json(outfile)
        elif args.report == "csv":
            scanner.export_csv(outfile)


if __name__ == "__main__":
    main()
