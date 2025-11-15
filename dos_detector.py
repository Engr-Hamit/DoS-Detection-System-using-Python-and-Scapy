# ----------------------------------------------------------------------
# DoS Attack Detection System (Non-AI/ML)
# 
# ----------------------------------------------------------------------

from scapy.all import sniff, IP, TCP, UDP, ICMP
import time
import argparse
from collections import deque, defaultdict
import datetime

# --- 1. GLOBAL CONFIGURATION (THRESHOLDS) ---
class Thresholds:
    """Stores all heuristic thresholds for the detection engine."""
    
    # High Packet Rate: Total packets over the last 5 seconds
    HIGH_RATE_WINDOW_S = 5
    HIGH_RATE_THRESHOLD_PPS = 200  # Packets per second (PPS)
    HIGH_RATE_TOTAL_THRESHOLD = HIGH_RATE_THRESHOLD_PPS * HIGH_RATE_WINDOW_S

    # SYN Flood: Percentage of SYN-only packets vs total TCP packets in 5s
    SYN_FLOOD_WINDOW_S = 5
    SYN_FLOOD_RATIO = 0.75  # 75% or higher

    # Repeated IP: Packets from a single source IP in a 1-second window
    REPEATED_IP_WINDOW_S = 1
    REPEATED_IP_COUNT = 50 

    # Abnormal Spike: Current rate must be X times the long-term moving average
    SPIKE_AVERAGE_WINDOW_S = 30 # Longer window for the moving average
    SPIKE_DEVIATION_MULTIPLIER = 3 # Current rate must be 3x the average

# --- 2. DETECTION ENGINE ---
class DoSDetectionEngine:
    """Manages state, runs detection logic, and logs alerts."""
    
    def __init__(self, interface, target_ip):
        # Rolling window history: stores (timestamp, source_ip, protocol, flags) for each packet
        self.packet_history = deque(maxlen=Thresholds.SPIKE_AVERAGE_WINDOW_S * 2000)
        
        self.interface = interface
        self.target_ip = target_ip
        self.last_check_time = time.time()
        self.long_term_packet_count = 0

        self.console_log("Engine Initialized. Waiting for traffic on interface: " + self.interface)
        self.console_log(f"Target IP for analysis: {self.target_ip}")
        
    def console_log(self, message, is_alert=False):
        """Prints log messages with a timestamp. Red text for alerts."""
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_type = "ALERT" if is_alert else "INFO"
        
        # ANSI escape codes for coloring (use a simple print if coloring fails)
        color_code = '\033[91m' if is_alert else '\033[92m' if log_type == "INFO" else ''
        reset_code = '\033[0m'
        
        print(f"{color_code}[{log_type} {timestamp}]{reset_code} {message}")

    def analyze_and_detect(self):
        """Main detection function executed periodically."""
        current_time = time.time()
        
        # 1. Purge old packets from the history (rolling window)
        # Only keep packets from the last SPIKE_AVERAGE_WINDOW_S (30s)
        cutoff_time = current_time - Thresholds.SPIKE_AVERAGE_WINDOW_S
        
        # Optimization: use a temporary deque to rebuild only necessary elements
        temp_history = deque()
        while self.packet_history and self.packet_history[0][0] < cutoff_time:
            self.packet_history.popleft()

        # The core analysis will be done on a smaller, more recent window (e.g., 5 seconds)
        recent_cutoff_time = current_time - Thresholds.HIGH_RATE_WINDOW_S
        recent_packets = [p for p in self.packet_history if p[0] >= recent_cutoff_time]
        
        # Calculate rates
        recent_packet_count = len(recent_packets)
        recent_duration = current_time - recent_cutoff_time
        
        # Safety check for duration to avoid ZeroDivisionError
        if recent_duration < 1: 
            return # Not enough time passed since cutoff, wait for more data

        # Calculate long term average for Spike detection
        self.long_term_packet_count += recent_packet_count
        long_term_duration = Thresholds.SPIKE_AVERAGE_WINDOW_S # The max size of deque is our long-term window
        long_term_avg_pps = (len(self.packet_history) / long_term_duration) if long_term_duration > 0 else 0


        # --- RUN CHECKS ---
        self._check_high_rate(recent_packet_count)
        self._check_syn_flood(recent_packets)
        self._check_repeated_ip(recent_packets, current_time)
        self._check_abnormal_spike(recent_packet_count, recent_duration, long_term_avg_pps)

        self.last_check_time = current_time

    # --- DETECTION LOGIC METHODS ---
    
    def _check_high_rate(self, count):
        """Heuristic 1: Checks for general volumetric attacks."""
        if count >= Thresholds.HIGH_RATE_TOTAL_THRESHOLD:
            self.console_log(
                f"High Rate Alert! {count} packets detected in {Thresholds.HIGH_RATE_WINDOW_S}s. "
                f"Threshold: {Thresholds.HIGH_RATE_TOTAL_THRESHOLD}.",
                is_alert=True
            )

    def _check_syn_flood(self, packets):
        """Heuristic 2: Checks for TCP SYN flood attacks."""
        syn_only_count = 0
        total_tcp_count = 0
        
        for _, _, protocol, flags in packets:
            if protocol == 'TCP':
                total_tcp_count += 1
                # Check for SYN flag set, and ACK or RST flags NOT set
                # SYN=0x02, ACK=0x10, RST=0x04
                is_syn = (flags & 0x02)
                is_ack_or_rst = (flags & 0x14) # 0x10 | 0x04
                
                if is_syn and not is_ack_or_rst:
                    syn_only_count += 1
                    
        if total_tcp_count > 0:
            syn_ratio = syn_only_count / total_tcp_count
            if syn_ratio >= Thresholds.SYN_FLOOD_RATIO:
                self.console_log(
                    f"SYN Flood Alert! Ratio of SYN-only packets: {syn_ratio:.2f} "
                    f"({syn_only_count} of {total_tcp_count} TCP packets). "
                    f"Threshold: {Thresholds.SYN_FLOOD_RATIO * 100:.0f}%.",
                    is_alert=True
                )

    def _check_repeated_ip(self, packets, current_time):
        """Heuristic 3: Checks for repeated packets from a single source."""
        ip_counts = defaultdict(int)
        
        # Check only the most recent 1-second window
        recent_window_cutoff = current_time - Thresholds.REPEATED_IP_WINDOW_S
        
        for ts, src_ip, _, _ in packets:
            if ts >= recent_window_cutoff and src_ip != self.target_ip: # Exclude self-traffic
                ip_counts[src_ip] += 1
                
        for ip, count in ip_counts.items():
            if count >= Thresholds.REPEATED_IP_COUNT:
                self.console_log(
                    f"Repeated IP Alert! Source IP {ip} sent {count} packets "
                    f"in {Thresholds.REPEATED_IP_WINDOW_S}s. Threshold: {Thresholds.REPEATED_IP_COUNT}.",
                    is_alert=True
                )
                
    def _check_abnormal_spike(self, recent_count, recent_duration, long_term_avg_pps):
        """Heuristic 4: Checks for short, intense bursts (spikes)."""
        current_pps = recent_count / recent_duration
        
        # Only check if we have enough long-term data AND the average is non-zero
        if long_term_avg_pps > 0 and len(self.packet_history) > 100:
            if current_pps > (long_term_avg_pps * Thresholds.SPIKE_DEVIATION_MULTIPLIER):
                self.console_log(
                    f"Abnormal Spike Alert! Current Rate: {current_pps:.2f} PPS. "
                    f"Long-Term Average: {long_term_avg_pps:.2f} PPS. "
                    f"Deviation: {Thresholds.SPIKE_DEVIATION_MULTIPLIER}x multiplier exceeded.",
                    is_alert=True
                )


# --- 3. PACKET SNIFFER AND ANALYZER (The 'callback' function) ---

def packet_callback(packet, engine):
    """
    Called by Scapy for every captured packet. 
    This is the core Traffic Analyzer logic.
    """
    try:
        # Check if the packet has an IP layer
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            protocol = None
            flags = 0

            # Only analyze traffic directed to our target IP (the Victim VM)
            if dst_ip == engine.target_ip:
                
                # Check for TCP/UDP/ICMP layers
                if TCP in packet:
                    protocol = 'TCP'
                    flags = packet[TCP].flags
                elif UDP in packet:
                    protocol = 'UDP'
                elif ICMP in packet:
                    protocol = 'ICMP'
                
                # Store data point in the rolling history
                if protocol:
                    # Stored format: (timestamp, source_ip, protocol, flags)
                    engine.packet_history.append((time.time(), src_ip, protocol, flags))
                    
                # Periodic check of the detection logic
                if time.time() - engine.last_check_time >= 1.0:
                    engine.analyze_and_detect()
                    
    except Exception as e:
        # Handle potential malformed packets or Scapy errors gracefully
        engine.console_log(f"Error processing packet: {e}", is_alert=False)


# --- 4. MAIN EXECUTION ---

def main():
    """Handles command-line arguments and starts the sniffer."""
    parser = argparse.ArgumentParser(
        description="DoS Attack Detection System using Scapy.",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument('-i', '--interface', required=True, 
                        help="Network interface to sniff on (e.g., eth0, wlan0).")
    parser.add_argument('-t', '--target', required=True, 
                        help="The IP address of the victim/target VM to monitor.")
    parser.add_argument('-c', '--count', type=int, default=0,
                        help="Number of packets to capture (0 means unlimited).")

    args = parser.parse_args()

    # Create the Detection Engine instance
    detection_engine = DoSDetectionEngine(args.interface, args.target)

    # Start the sniffer
    # We use a filter to focus only on packets *to* the target for efficiency
    bpf_filter = f"dst host {args.target}"
    detection_engine.console_log(f"Starting sniffing with BPF filter: '{bpf_filter}'...")
    
    try:
        sniff(
            iface=args.interface, 
            filter=bpf_filter, 
            prn=lambda pkt: packet_callback(pkt, detection_engine), 
            count=args.count, 
            store=0
        )
    except OSError as e:
        print(f"\n[FATAL ERROR] Could not sniff on interface '{args.interface}'.")
        print("This usually means you need root/administrator privileges.")
        print(f"Details: {e}")
    except KeyboardInterrupt:
        print("\n[INFO] Sniffing stopped by user.")
    finally:
        print(f"[INFO] Total packets analyzed in history: {len(detection_engine.packet_history)}")

if __name__ == "__main__":
    main()
