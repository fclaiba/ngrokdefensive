import sys
import re

# Try to import Scapy, handle failure gracefully for the CLI to run
try:
    from scapy.all import sniff, Raw, UDP, TCP
    from scapy.layers.inet import IP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    
# --- Configuration & Threat Intel ---

# Known signatures for Pegasus/Predator style binary SMS parts (Mocked real-world examples)
THREAT_SIGNATURES = {
    b'\x0b\x05\x04': 'Pegasus_V1_WAP_Push',
    b'\x06\x05\x04\x0B\x84\x23\xF0': 'Generic_Binary_SMS_Exploit',
    b'\x23\x23\x23\x23': 'Debug_Overflow_Attempt',
    b'\x00\x01\x00\x01\x80': 'Malformed_OMA_Provisioning'
}

SUSPICIOUS_PORTS = [2948, 9200, 23000] # OMA WAP Push, OTA, Custom high ports

# --- Core Logic ---

class ThreatDatabase:
    @staticmethod
    def check_signature(payload_bytes):
        for sig, name in THREAT_SIGNATURES.items():
            if sig in payload_bytes:
                return name
        return None

class WapPushAnalyzer:
    @staticmethod
    def extract_url(payload_bytes):
        """
        Extracts URLs from WAP Push style payloads.
        Simplified extractor looking for string patterns in potentially binary WBXML.
        """
        try:
            # Decode ignoring errors to find ASCII strings buried in binary
            decoded = payload_bytes.decode('utf-8', errors='ignore')
            urls = []
            
            # Regex to find links that might be embedded
            # Handles http, https, and bare domains if needed (simplified here)
            found = re.findall(r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+', decoded)
            if found:
                urls.extend(found)
            return urls
        except Exception:
            return []

    @staticmethod
    def is_malicious_domain(url):
        # Mock Threat Intel API Check
        malicious_indicators = ["phishing", "exploit", "bit.ly", "free-prize"]
        for indicator in malicious_indicators:
            if indicator in url:
                return True
        return False

class PacketInspector:
    def __init__(self):
        self.threat_db = ThreatDatabase()
        self.wap_analyzer = WapPushAnalyzer()

    def analyze_packet(self, packet):
        """
        Main callback for Scapy sniffer.
        """
        # We only care about IP traffic for this layer of SIGINT (tunneled or direct)
        if not packet.haslayer(IP):
            return

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        
        # Check basic transport layers
        proto_layer = None
        if packet.haslayer(UDP): proto_layer = packet[UDP]
        elif packet.haslayer(TCP): proto_layer = packet[TCP]

        if proto_layer:
            # 2. Protocol Anomaly Detection (Fase 1.1)
            if proto_layer.dport in SUSPICIOUS_PORTS or proto_layer.sport in SUSPICIOUS_PORTS:
                 print(f"[!] Alert: Traffic on suspicious OTA/WAP port {proto_layer.dport} | {src_ip} -> {dst_ip}")

        if packet.haslayer(Raw):
            payload = packet[Raw].load

            # 1. Signature Scan (Fase 1.2)
            threat_name = self.threat_db.check_signature(payload)
            if threat_name:
                print(f"[!!!] CRITICAL: Exploit Signature Detected: {threat_name}")
                print(f"       Src: {src_ip} -> Dst: {dst_ip}")
                print(f"       Payload Hex: {payload[:20].hex()}...")
                return # Stop processing if critical threat found

            # 3. WAP Push Analysis (Fase 1.3 - Heuristic)
            # Look for common WAP Push PDU headers or just brute-force URL extraction
            urls = self.wap_analyzer.extract_url(payload)
            for url in urls:
                print(f"[*] WAP Push URL Found: {url}")
                if self.wap_analyzer.is_malicious_domain(url):
                    print(f"[!!!] BLOCKING: Malicious Domain Detected: {url}")


def start_monitoring(interface=None, offline_pcap=None):
    if not SCAPY_AVAILABLE:
        print("[ERR] Scapy library not found. NetSentinel cannot capture packets.")
        print("      Please run: pip install scapy")
        return

    inspector = PacketInspector()
    print(f"[*] NetSentinel Active. Signatures loaded: {len(THREAT_SIGNATURES)}")
    
    try:
        if offline_pcap:
            print(f"[*] Analyzing PCAP file: {offline_pcap}")
            sniff(offline=offline_pcap, prn=inspector.analyze_packet, store=0)
        else:
            if interface:
                 print(f"[*] Listening on {interface}...")
                 sniff(iface=interface, filter="ip", prn=inspector.analyze_packet, store=0)
            else:
                print("[*] Listening on all interfaces (default)...")
                # Warning: Capturing on all interfaces can be noisy
                sniff(filter="ip", prn=inspector.analyze_packet, store=0)
    except Exception as e:
        print(f"[ERR] Sniffer failed: {e}")

if __name__ == "__main__":
    # Test execution
    start_monitoring()
