import threading
import datetime
import os
import socket
from collections import defaultdict

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, get_if_list
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

LOG_FILE = "logs/http_traffic.log"
PACKET_LOG_FILE = "logs/all_packets.log"

class PacketSniffer:
    def __init__(self, callback=None, interface=None):
        self.callback = callback 
        self.interface = interface
        self.running = False
        self.thread = None
        self.packet_count = 0
        self.http_count = 0
        self.tcp_count = 0
        self.udp_count = 0
        self.icmp_count = 0
        self.stats = defaultdict(int)
        self._ensure_log_dir()

    def _ensure_log_dir(self):
        os.makedirs("logs", exist_ok=True)

    def get_interfaces(self):
        try:
            if SCAPY_AVAILABLE:
                return get_if_list()
            else:
                return [socket.gethostname()]
        except:
            return ["default"]

    def start(self, interface=None, filter_str=""):
        if self.running:
            return
        self.interface = interface
        self.filter_str = filter_str
        self.running = True
        self.thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False

    def _sniff_loop(self):
        if not SCAPY_AVAILABLE:
            self._simulate_packets()
            return
        try:
            kwargs = {
                "prn": self._process_packet,
                "store": False,
                "stop_filter": lambda p: not self.running
            }
            if self.interface and self.interface != "default":
                kwargs["iface"] = self.interface
            if hasattr(self, 'filter_str') and self.filter_str:
                kwargs["filter"] = self.filter_str
            sniff(**kwargs)
        except Exception as e:
            if self.callback:
                self.callback({
                    "type": "error",
                    "message": f"Sniff error: {str(e)}. Try running as root/admin."
                })
            self._simulate_packets()

    def _simulate_packets(self):
        """Demo mode when Scapy not available or no root privileges"""
        import time
        import random
        sample_data = [
            {"proto": "TCP", "src": "192.168.1.10", "dst": "93.184.216.34",
             "sport": 54231, "dport": 80, "size": 512,
             "http": "GET /index.html HTTP/1.1", "host": "example.com"},
            {"proto": "UDP", "src": "192.168.1.10", "dst": "8.8.8.8",
             "sport": 53421, "dport": 53, "size": 64, "http": None, "host": None},
            {"proto": "TCP", "src": "10.0.0.5", "dst": "172.217.14.206",
             "sport": 49812, "dport": 443, "size": 1024, "http": None, "host": None},
            {"proto": "TCP", "src": "192.168.1.15", "dst": "151.101.1.140",
             "sport": 56789, "dport": 80, "size": 256,
             "http": "POST /api/data HTTP/1.1", "host": "reddit.com"},
            {"proto": "ICMP", "src": "192.168.1.1", "dst": "192.168.1.10",
             "sport": 0, "dport": 0, "size": 84, "http": None, "host": None},
            {"proto": "TCP", "src": "192.168.1.10", "dst": "104.26.10.229",
             "sport": 51234, "dport": 80, "size": 340,
             "http": "GET /page HTTP/1.1", "host": "cloudflare.com"},
        ]
        while self.running:
            pkt = random.choice(sample_data)
            self.packet_count += 1
            timestamp = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]

            proto = pkt["proto"]
            if proto == "TCP": self.tcp_count += 1
            elif proto == "UDP": self.udp_count += 1
            elif proto == "ICMP": self.icmp_count += 1

            info = {
                "type": "packet",
                "id": self.packet_count,
                "timestamp": timestamp,
                "proto": proto,
                "src": pkt["src"],
                "dst": pkt["dst"],
                "sport": pkt["sport"],
                "dport": pkt["dport"],
                "size": pkt["size"],
                "http": pkt.get("http"),
                "host": pkt.get("host"),
                "stats": self._get_stats()
            }

            if pkt["http"]:
                self.http_count += 1
                info["type"] = "http"
                self._log_http(pkt, timestamp)

            self._log_packet(info)

            if self.callback:
                self.callback(info)

            time.sleep(random.uniform(0.3, 1.2))

    def _process_packet(self, packet):
        if not self.running:
            return

        timestamp = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]

        info = {
            "type": "packet",
            "timestamp": timestamp,
            "proto": None,
            "src": "?",
            "dst": "?",
            "sport": 0,
            "dport": 0,
            "size": len(packet),
            "http": None,
            "host": None,
        }

        if IP in packet:
            info["src"] = packet[IP].src
            info["dst"] = packet[IP].dst
            info["size"] = len(packet)

            if TCP in packet:
                info["proto"] = "TCP"
                info["sport"] = packet[TCP].sport
                info["dport"] = packet[TCP].dport
                self.tcp_count += 1

                if packet[TCP].dport == 80 or packet[TCP].sport == 80:
                    if Raw in packet:
                        try:
                            payload = packet[Raw].load.decode("utf-8", errors="ignore")
                            if payload.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ")):
                                lines = payload.split("\r\n")
                                info["http"] = lines[0]
                                for line in lines[1:]:
                                    if line.lower().startswith("host:"):
                                        info["host"] = line.split(":", 1)[1].strip()
                                        break
                                info["type"] = "http"
                                self.http_count += 1
                                self._log_http(info, timestamp)
                        except:
                            pass

            elif UDP in packet:
                info["proto"] = "UDP"
                info["sport"] = packet[UDP].sport
                info["dport"] = packet[UDP].dport
                self.udp_count += 1

            elif ICMP in packet:
                info["proto"] = "ICMP"
                self.icmp_count += 1

            else:
                return

        else:
            return

        self.packet_count += 1
        info["id"] = self.packet_count
        info["stats"] = self._get_stats()
        self._log_packet(info)

        if self.callback:
            self.callback(info)

    def _get_stats(self):
        return {
            "total": self.packet_count,
            "tcp": self.tcp_count,
            "udp": self.udp_count,
            "icmp": self.icmp_count,
            "http": self.http_count,
        }

    def _log_http(self, info, timestamp):
        try:
            with open(LOG_FILE, "a") as f:
                f.write(f"[{timestamp}] ")
                if isinstance(info, dict):
                    method_url = info.get("http", "")
                    host = info.get("host", "unknown")
                    src = info.get("src", "?")
                    dst = info.get("dst", "?")
                    f.write(f"HTTP | {src} -> {dst}\n")
                    f.write(f"  Method/URL : {method_url}\n")
                    f.write(f"  Host       : {host}\n")
                    f.write(f"  {'─'*50}\n")
        except:
            pass

    def _log_packet(self, info):
        try:
            with open(PACKET_LOG_FILE, "a") as f:
                f.write(
                    f"[{info['timestamp']}] #{info['id']:>5} | "
                    f"{info['proto']:<5} | "
                    f"{info['src']:<20} -> {info['dst']:<20} | "
                    f"Port {info['sport']:<6} -> {info['dport']:<6} | "
                    f"{info['size']} bytes\n"
                )
        except:
            pass