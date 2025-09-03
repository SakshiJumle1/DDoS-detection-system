import time
import subprocess
from collections import defaultdict
from scapy.all import sniff, IP


class DDoSProtection:
    def __init__(self, interface, threshold):
        self.interface = interface
        self.threshold = threshold
        self.traffic_data = defaultdict(int)

    def check_create_ipset(self):
        """Check if blacklist ipset exists, create if not."""
        result = subprocess.run(["ipset", "list", "blacklist"], capture_output=True, text=True)
        if result.returncode != 0:
            print("Creating 'blacklist' ipset...")
            subprocess.run(["ipset", "create", "blacklist", "hash:ip"], check=True)
        else:
            print("'blacklist' already exists.")

    def blacklist_ip(self, ip):
        """Add IP to blacklist and block via iptables."""
        try:
            print(f"Blocking IP {ip} ...")
            subprocess.run(["ipset", "add", "blacklist", ip], check=True, capture_output=True, text=True)
            subprocess.run(["iptables", "-A", "INPUT", "-m", "set", "--match-set", "blacklist", "src", "-j", "DROP"], check=True)
            print(f"IP {ip} successfully blacklisted and blocked.")
        except Exception as e:
            print(f"Error while blacklisting {ip}: {e}")

    def log_attack(self, ip):
        """Log detected attack to a file."""
        with open("attack_log.txt", "a") as log_file:
            log_file.write(f"[{time.ctime()}] Suspicious traffic detected from {ip}\n")
        print(f"Attack logged for {ip}")

    def monitor_traffic(self, packet):
        """Check packet source IP and apply mitigation if threshold exceeded."""
        if IP in packet:
            ip_src = packet[IP].src
            self.traffic_data[ip_src] += 1

            if self.traffic_data[ip_src] > self.threshold:
                print(f"Suspicious traffic detected from {ip_src}")
                self.log_attack(ip_src)
                self.mitigate_attack(ip_src)

    def mitigate_attack(self, ip):
        """Mitigate by blocking suspicious IP."""
        self.blacklist_ip(ip)
        print(f"Mitigation applied: IP {ip} blocked.")


if __name__ == "__main__":
    interface = "ens33"   # change this to your network interface
    threshold = 1000      # packet threshold before blacklisting

    ddos = DDoSProtection(interface, threshold)
    ddos.check_create_ipset()
    print(f"Starting DDoS protection on {interface}...")
    sniff(iface=interface, prn=ddos.monitor_traffic, store=False)
