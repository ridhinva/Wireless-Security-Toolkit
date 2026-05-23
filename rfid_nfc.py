#!/usr/bin/env python3
"""
RFID/NFC Toolkit - RFID/NFC Security Analyzer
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

# Known NFC tag types and their properties
TAG_TYPES = {
    "NTAG213": {"memory": 142, "pages": 45, "uid_length": 7, "password_protected": True},
    "NTAG215": {"memory": 504, "pages": 135, "uid_length": 7, "password_protected": True},
    "NTAG216": {"memory": 888, "pages": 231, "uid_length": 7, "password_protected": True},
    "Mifare Classic 1K": {"memory": 1024, "sectors": 16, "uid_length": 4, "crypto": "Crypto1"},
    "Mifare Classic 4K": {"memory": 4096, "sectors": 40, "uid_length": 4, "crypto": "Crypto1"},
    "Mifare Ultralight": {"memory": 64, "pages": 16, "uid_length": 7, "password_protected": False},
    "Mifare DESFire": {"memory": 8192, "uid_length": 7, "crypto": "AES-128/3DES"},
    "ISO 14443A": {"uid_length": "variable", "standard": "ISO 14443-3A"},
    "ISO 14443B": {"uid_length": "variable", "standard": "ISO 14443-3B"},
    "ISO 15693": {"uid_length": 8, "standard": "ISO 15693"},
    "FeliCa": {"uid_length": 8, "standard": "JIS X 6319-4"},
}

# Default passwords for various tag types
DEFAULT_PASSWORDS = {
    "NTAG": [
        b'\xff\xff\xff\xff',  # Factory default
        b'\x00\x00\x00\x00',  # Null password
    ],
    "Mifare Classic": [
        b'\xff\xff\xff\xff\xff\xff',  # Factory default
        b'\xa0\xa1\xa2\xa3\xa4\xa5',  # MAD key
        b'\xd3\xf7\xd3\xf7\xd3\xf7',  # Common key
        b'\x00\x00\x00\x00\x00\x00',  # Null key
        b'\xa0\xa1\xa2\xa3\xa4\xa5',  # NDEF key
        b'\xb0\xb1\xb2\xb3\xb4\xb5',
        b'\x4d\x3a\x99\xc3\x51\xdd',
        b'\x1a\x98\x2c\x7e\x45\x9a',
        b'\xaa\xbb\xcc\xdd\xee\xff',
        b'\x71\x4c\x5c\x88\x6e\x97',
        b'\x58\x7e\xe5\xf9\x35\x0f',
        b'\xa0\x47\x8c\xc3\x90\x91',
        b'\x53\x3c\xb6\xc7\x23\xf6',
        b'\x8f\xd0\xa4\xf2\x56\xe9',
    ],
}

# Sector trailer structure for Mifare Classic
SECTOR_TRAILER_KEYS = {
    "Key A": (0, 6),     # Bytes 0-5
    "Access Bits": (6, 9),  # Bytes 6-8
    "Key B": (9, 15),    # Bytes 9-14 (15 bytes total for 16-byte block, but typically 6+3+6)
}


def run_cmd(cmd, timeout=30):
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired:
        return "", "Timeout", 1
    except Exception as e:
        return "", str(e), 1


def hex_dump(data, width=16):
    """Create hex dump of binary data."""
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hex_str = ' '.join(f'{b:02x}' for b in chunk)
        ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f"  {i:04x}  {hex_str:<{width*3}}  {ascii_str}")
    return '\n'.join(lines)


class RFIDNFCToolkit:
    def __init__(self):
        self.tags = []
        self.dump_data = {}
        self.vulnerabilities = []

    def check_nfc_tools(self):
        """Check available NFC tools."""
        tools = {}
        for tool in ["nfc-list", "nfc-mfclassic", "nfc-mfultralight", "mfoc", "mfcuk",
                      "libnfc-bin", "nfc-anticol", "nfc-scan-device"]:
            stdout, _, rc = run_cmd(f"which {tool}")
            tools[tool] = rc == 0

        available = [t for t, ok in tools.items() if ok]
        missing = [t for t, ok in tools.items() if not ok]

        if available:
            print(f"  {Fore.GREEN}[+] Available tools: {', '.join(available)}{Style.RESET_ALL}")
        if missing:
            print(f"  {Fore.YELLOW}[-] Missing tools: {', '.join(missing)}{Style.RESET_ALL}")
            print(f"  {Fore.CYAN}[*] Install: sudo apt install libnfc-bin mfoc mfcuk{Style.RESET_ALL}")

        return tools

    def scan_device(self):
        """Scan for NFC/RFID reader and tags."""
        print(f"\n{Fore.CYAN}[*] Scanning for NFC devices...{Style.RESET_ALL}")

        # Check for NFC reader
        stdout, stderr, rc = run_cmd("nfc-scan-device")
        if rc == 0 and stdout.strip():
            print(f"  {Fore.GREEN}[+] NFC reader found:{Style.RESET_ALL}")
            for line in stdout.split('\n'):
                if line.strip():
                    print(f"    {line.strip()}")
        else:
            print(f"  {Fore.YELLOW}[-] No NFC reader detected{Style.RESET_ALL}")
            print(f"  {Fore.CYAN}[*] Ensure libnfc is installed and reader is connected{Style.RESET_ALL}")
            print(f"  {Fore.CYAN}[*] Supported readers: ACR122U, PN532, SCL3711{Style.RESET_ALL}")
            return False

        return True

    def identify_tag(self):
        """Identify NFC/RFID tag type."""
        print(f"\n{Fore.CYAN}[*] Identifying tag...{Style.RESET_ALL}")

        # nfc-anticol for ISO 14443A
        stdout, stderr, rc = run_cmd("nfc-anticol", timeout=10)
        if rc == 0 and stdout.strip():
            print(f"\n  {Fore.WHITE}Tag Response (ISO 14443A):{Style.RESET_ALL}")

            uid = ""
            atqa = ""
            sak = ""

            for line in stdout.split('\n'):
                line = line.strip()
                if 'UID' in line and ':' in line:
                    uid = line.split(':')[-1].strip()
                    print(f"    UID: {Fore.GREEN}{uid}{Style.RESET_ALL}")
                elif 'ATQA' in line:
                    atqa = line.split(':')[-1].strip() if ':' in line else ""
                    print(f"    ATQA: {atqa}")
                elif 'SAK' in line:
                    sak = line.split(':')[-1].strip() if ':' in line else ""
                    print(f"    SAK: {sak}")
                elif line.startswith('ATQA') or line.startswith('UID') or line.startswith('SAK'):
                    parts = line.split()
                    if len(parts) >= 2:
                        print(f"    {parts[0]}: {parts[1]}")

            # Identify tag type from SAK
            tag_type = self._identify_from_sak(sak)
            if tag_type:
                print(f"\n  {Fore.WHITE}Identified Type:{Style.RESET_ALL} {Fore.GREEN}{tag_type}{Style.RESET_ALL}")
                info = TAG_TYPES.get(tag_type, {})
                if info:
                    print(f"    Memory: {info.get('memory', 'N/A')} bytes")
                    if info.get('crypto'):
                        print(f"    Crypto: {info['crypto']}")
                    if info.get('password_protected'):
                        print(f"    Password Protected: Yes")

                tag_info = {
                    "uid": uid,
                    "atqa": atqa,
                    "sak": sak,
                    "type": tag_type,
                    "info": info,
                }
                self.tags.append(tag_info)
                return tag_info

        # Try nfc-list as fallback
        stdout, _, rc = run_cmd("nfc-list", timeout=5)
        if rc == 0 and "UID" in stdout:
            print(f"  {Fore.GREEN}[+] Tag detected via nfc-list{Style.RESET_ALL}")
            for line in stdout.split('\n'):
                if line.strip():
                    print(f"    {line.strip()}")

        return None

    def _identify_from_sak(self, sak):
        """Identify tag type from SAK (Select Acknowledge) value."""
        sak_map = {
            "00": "Mifare Ultralight",
            "04": "Mifare Classic (not NDEF formatted)",
            "08": "Mifare Classic 1K",
            "09": "Mifare Mini",
            "10": "Mifare Plus 2K",
            "11": "Mifare Plus 4K",
            "18": "Mifare Classic 4K",
            "20": "Mifare DESFire / NTAG",
            "44": "Mifare Ultralight / NTAG",
            "01": "Mifare Classic (other)",
        }

        # Normalize SAK
        if sak:
            sak_clean = sak.replace("0x", "").replace(" ", "").upper()
            return sak_map.get(sak_clean, f"Unknown SAK: {sak}")
        return None

    def dump_tag(self, output_file=None):
        """Dump tag contents."""
        print(f"\n{Fore.CYAN}[*] Dumping tag data...{Style.RESET_ALL}")

        if not output_file:
            output_file = f"tag_dump_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

        # Try nfc-mfclassic for Mifare Classic
        stdout, stderr, rc = run_cmd(f"nfc-mfclassic r a {output_file}.mfd", timeout=60)
        if rc == 0:
            print(f"  {Fore.GREEN}[+] Mifare Classic dump saved to {output_file}.mfd{Style.RESET_ALL}")

            # Read and display dump
            try:
                with open(f"{output_file}.mfd", 'rb') as f:
                    data = f.read()
                print(f"\n  {Fore.WHITE}Hex Dump (first 256 bytes):{Style.RESET_ALL}")
                print(hex_dump(data[:256]))
                self.dump_data = {"file": f"{output_file}.mfd", "size": len(data)}
            except:
                pass

            return True

        # Try nfc-mfultralight for Ultralight/NTAG
        stdout, stderr, rc = run_cmd(f"nfc-mfultralight r {output_file}.mfd", timeout=30)
        if rc == 0:
            print(f"  {Fore.GREEN}[+] Ultralight/NTAG dump saved to {output_file}.mfd{Style.RESET_ALL}")
            return True

        print(f"  {Fore.RED}[!] Dump failed: {stderr}{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}[*] Ensure a tag is on the reader{Style.RESET_ALL}")
        return False

    def crack_mifare(self):
        """Attempt to crack Mifare Classic keys."""
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"  MIFARE CLASSIC KEY CRACKING")
        print(f"{'='*60}{Style.RESET_ALL}\n")

        print(f"  {Fore.YELLOW}[*] Mifare Classic uses Crypto1 cipher (broken since 2008){Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}[*] Attack methods:{Style.RESET_ALL}")
        print(f"    1. Darkside attack (single key recovery)")
        print(f"    2. Nested authentication attack")
        print(f"    3. Static nonce attack")
        print()

        # Check for default keys first
        print(f"  {Fore.CYAN}[*] Checking default keys...{Style.RESET_ALL}")
        default_keys = DEFAULT_PASSWORDS.get("Mifare Classic", [])
        print(f"  Testing {len(default_keys)} known default keys...")

        for i, key in enumerate(default_keys):
            print(f"    Key {i+1}: {key.hex().upper()}", end="")
            # In real implementation, would test against the tag
            # For educational purposes, show the process
            print(f" {Fore.YELLOW}(would test){Style.RESET_ALL}")

        print(f"\n  {Fore.CYAN}[*] Tools for key cracking:{Style.RESET_ALL}")
        print(f"    mfoc - Mifare Classic Offline Cracker")
        print(f"      Usage: mfoc -O dump.mfd")
        print(f"    mfcuk - Mifare Classic Universal Toolkit")
        print(f"      Usage: mfcuk -C -R -0 -s 250 -S 256")

        # Try mfoc
        stdout, stderr, rc = run_cmd("which mfoc")
        if rc == 0:
            print(f"\n  {Fore.GREEN}[+] mfoc available - attempting key recovery...{Style.RESET_ALL}")
            stdout, stderr, rc = run_cmd("mfoc -O cracked_dump.mfd", timeout=120)
            if rc == 0:
                print(f"  {Fore.GREEN}[+] Keys recovered! Dump saved to cracked_dump.mfd{Style.RESET_ALL}")
                self.vulnerabilities.append({
                    "type": "Mifare Classic Crypto1",
                    "severity": "CRITICAL",
                    "detail": "All keys recovered via mfoc",
                })
                return True
            else:
                print(f"  {Fore.YELLOW}[-] mfoc failed: {stderr[:100]}{Style.RESET_ALL}")
        else:
            print(f"  {Fore.YELLOW}[-] mfoc not installed{Style.RESET_ALL}")
            print(f"  {Fore.CYAN}    Install: sudo apt install mfoc{Style.RESET_ALL}")

        return False

    def ntag_bypass(self):
        """Test NTAG password bypass techniques."""
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"  NTAG PASSWORD BYPASS")
        print(f"{'='*60}{Style.RESET_ALL}\n")

        print(f"  {Fore.YELLOW}[*] NTAG21x series support password protection{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}[*] Password is 4 bytes, transmitted in cleartext{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}[*] Can be sniffed from legitimate authentication{Style.RESET_ALL}\n")

        # Default passwords
        print(f"  {Fore.CYAN}[*] Testing default passwords...{Style.RESET_ALL}")
        default_pwds = DEFAULT_PASSWORDS.get("NTAG", [])

        for i, pwd in enumerate(default_pwds):
            print(f"    Password {i+1}: {pwd.hex().upper()}", end="")
            # In real implementation, would send PWD_AUTH command
            print(f" {Fore.YELLOW}(would test){Style.RESET_ALL}")

        print(f"\n  {Fore.CYAN}[*] NTAG Authentication Process:{Style.RESET_ALL}")
        print(f"    1. Reader sends PWD_AUTH command with 4-byte password")
        print(f"    2. Tag responds with 2-byte PACK (password acknowledge)")
        print(f"    3. Communication is in cleartext - sniffable!")

        print(f"\n  {Fore.CYAN}[*] Attack vectors:{Style.RESET_ALL}")
        print(f"    1. Default password: FFFFFFFF (factory default)")
        print(f"    2. Sniffing: Capture PWD_AUTH with Proxmark3 or ACR122U")
        print(f"    3. Brute force: 2^32 = ~4.3 billion possibilities")
        print(f"    4. UID-based: Some implementations derive password from UID")

        # Check if Proxmark3 is available for sniffing
        stdout, _, rc = run_cmd("which proxmark3")
        if rc == 0:
            print(f"\n  {Fore.GREEN}[+] Proxmark3 available for sniffing{Style.RESET_ALL}")
            print(f"    Use: proxmark3 hf mf sniff")
        else:
            print(f"\n  {Fore.YELLOW}[-] Proxmark3 not found (optional for advanced attacks){Style.RESET_ALL}")

        return False

    def clone_detection(self):
        """Detect cloned or tampered tags."""
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"  CLONE DETECTION")
        print(f"{'='*60}{Style.RESET_ALL}\n")

        print(f"  {Fore.CYAN}[*] Scanning for duplicate UIDs...{Style.RESET_ALL}")

        # Multiple reads to detect intermittent clones
        uids = []
        for i in range(5):
            stdout, _, rc = run_cmd("nfc-anticol", timeout=5)
            if rc == 0:
                for line in stdout.split('\n'):
                    if 'UID' in line:
                        uid = line.split(':')[-1].strip() if ':' in line else ""
                        if uid:
                            uids.append(uid)
                            print(f"    Read {i+1}: {uid}")
            time.sleep(1)

        if uids:
            unique_uids = set(uids)
            if len(unique_uids) > 1:
                print(f"\n  {Fore.RED}[!] INCONSISTENT UIDs DETECTED!{Style.RESET_ALL}")
                print(f"    Possible cloned or tampered tag")
                print(f"    UIDs seen: {', '.join(unique_uids)}")
                self.vulnerabilities.append({
                    "type": "Tag Clone",
                    "severity": "HIGH",
                    "detail": f"Inconsistent UIDs: {', '.join(unique_uids)}",
                })
                return True
            else:
                print(f"\n  {Fore.GREEN}[+] UID consistent across {len(uids)} reads{Style.RESET_ALL}")

        print(f"\n  {Fore.CYAN}[*] Additional clone indicators:{Style.RESET_ALL}")
        print(f"    - UID all zeros or all FFs (Chinese magic card)")
        print(f"    - SAK=00 on a Mifare Classic (gen1a magic card)")
        print(f"    - Write to block 0 succeeds (writable UID = magic card)")

        return False

    def simulate_tag(self, uid=None, tag_type="Mifare Classic 1K"):
        """Simulate a tag (educational - shows the process)."""
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"  TAG SIMULATION")
        print(f"{'='*60}{Style.RESET_ALL}\n")

        if not uid:
            uid = "AABBCCDD"

        print(f"  {Fore.YELLOW}[*] Tag simulation requires specialized hardware{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}[*] This shows the process for educational purposes{Style.RESET_ALL}\n")

        print(f"  {Fore.WHITE}Target:{Style.RESET_ALL}")
        print(f"    UID: {uid}")
        print(f"    Type: {tag_type}")

        info = TAG_TYPES.get(tag_type, {})
        if info:
            print(f"    Memory: {info.get('memory', 'N/A')} bytes")
            if info.get('crypto'):
                print(f"    Crypto: {info['crypto']}")

        print(f"\n  {Fore.WHITE}Simulation Methods:{Style.RESET_ALL}")
        print(f"    1. Proxmark3:")
        print(f"       proxmark3> hf mf eload -u {uid}")
        print(f"       proxmark3> hf mf sim -u {uid}")
        print(f"    2. ChameleonMini:")
        print(f"       Upload card dump via USB")
        print(f"    3. ACR122U + libnfc:")
        print(f"       nfc-emulate-forum-tag2 -i {uid}")

        print(f"\n  {Fore.RED}[!] Tag simulation/cloning for access control bypass is illegal{Style.RESET_ALL}")
        print(f"  {Fore.RED}[!] Only use on tags you own for security research{Style.RESET_ALL}")

    def full_audit(self):
        """Run full RFID/NFC security audit."""
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"  RFID/NFC SECURITY AUDIT")
        print(f"  Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*60}{Style.RESET_ALL}")

        self.check_nfc_tools()

        if self.scan_device():
            tag = self.identify_tag()
            if tag:
                tag_type = tag.get("type", "")

                if "Classic" in tag_type:
                    self.crack_mifare()
                elif "NTAG" in tag_type or "Ultralight" in tag_type:
                    self.ntag_bypass()

                self.clone_detection()

        # Summary
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"  AUDIT SUMMARY")
        print(f"{'='*60}{Style.RESET_ALL}")
        print(f"  Tags identified: {len(self.tags)}")
        print(f"  Vulnerabilities: {len(self.vulnerabilities)}")

        for v in self.vulnerabilities:
            color = {"CRITICAL": Fore.RED, "HIGH": Fore.RED,
                     "MEDIUM": Fore.YELLOW}.get(v["severity"], Fore.WHITE)
            print(f"  {color}[{v['severity']}] {v['type']}: {v['detail']}{Style.RESET_ALL}")

    def export_json(self, filename):
        report = {
            "tool": "RFID/NFC Toolkit",
            "version": VERSION,
            "scan_time": datetime.now().isoformat(),
            "tags": self.tags,
            "vulnerabilities": self.vulnerabilities,
            "dump_data": self.dump_data,
        }
        with open(filename, 'w') as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n{Fore.GREEN}[+] Results saved to {filename}{Style.RESET_ALL}")


def main():
    parser = argparse.ArgumentParser(
        description="RFID/NFC Toolkit - RFID/NFC Security Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo %(prog)s --identify
  sudo %(prog)s --dump --output tag_dump
  sudo %(prog)s --crack-mifare
  sudo %(prog)s --ntag-bypass
  sudo %(prog)s --clone-detect
  sudo %(prog)s --simulate --uid AABBCCDD
  sudo %(prog)s --full --report json --output nfc_audit.json
        """
    )

    parser.add_argument("--version", action="version", version=f"RFID/NFC Toolkit {VERSION}")
    parser.add_argument("--identify", action="store_true", help="Identify NFC/RFID tag")
    parser.add_argument("--dump", action="store_true", help="Dump tag contents")
    parser.add_argument("--crack-mifare", action="store_true", help="Crack Mifare Classic keys")
    parser.add_argument("--ntag-bypass", action="store_true", help="Test NTAG password bypass")
    parser.add_argument("--clone-detect", action="store_true", help="Detect cloned tags")
    parser.add_argument("--simulate", action="store_true", help="Simulate a tag (educational)")
    parser.add_argument("--uid", help="UID for simulation")
    parser.add_argument("--tag-type", default="Mifare Classic 1K", help="Tag type for simulation")
    parser.add_argument("--full", action="store_true", help="Full RFID/NFC security audit")
    parser.add_argument("--output", help="Output filename")
    parser.add_argument("--report", choices=["json"], help="Export format")

    args = parser.parse_args()

    print(f"\n{Fore.CYAN}╔══════════════════════════════════════╗")
    print(f"║   RFID/NFC Toolkit v{VERSION}           ║")
    print(f"║   Wireless Security Toolkit          ║")
    print(f"╚══════════════════════════════════════╝{Style.RESET_ALL}")

    toolkit = RFIDNFCToolkit()

    if args.full:
        toolkit.full_audit()
    elif args.identify:
        toolkit.scan_device()
        toolkit.identify_tag()
    elif args.dump:
        toolkit.scan_device()
        toolkit.dump_tag(args.output)
    elif args.crack_mifare:
        toolkit.scan_device()
        toolkit.crack_mifare()
    elif args.ntag_bypass:
        toolkit.ntag_bypass()
    elif args.clone_detect:
        toolkit.scan_device()
        toolkit.clone_detection()
    elif args.simulate:
        toolkit.simulate_tag(uid=args.uid, tag_type=args.tag_type)
    else:
        toolkit.full_audit()

    if args.report == "json":
        outfile = args.output or f"nfc_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        if not outfile.endswith('.json'):
            outfile += '.json'
        toolkit.export_json(outfile)


if __name__ == "__main__":
    main()
