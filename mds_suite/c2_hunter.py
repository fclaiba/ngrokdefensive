import sys
import json
import os
from collections import defaultdict

# Graceful fallback for heavy data libraries
try:
    import pandas as pd
    import numpy as np
    LIBS_AVAILABLE = True
except ImportError:
    LIBS_AVAILABLE = False
    pd = None
    np = None

class LogIngester:
    @staticmethod
    def load_data(filepath):
        """
        Loads network logs into a structured DataFrame.
        Supports:
        - CSV with columns: timestamp, src_ip, dst_ip, dst_port, proto
        """
        if not LIBS_AVAILABLE: return None
        
        try:
            # Assuming standard CSV format for simplicity in this version
            # Timestamps should be ISO or epoch
            df = pd.read_csv(filepath)
            
            # Normalize column names to lowercase
            df.columns = [c.lower() for c in df.columns]
            
            # Ensure timestamp processing
            if 'timestamp' in df.columns:
                df['timestamp'] = pd.to_datetime(df['timestamp'])
                
            return df
        except Exception as e:
            print(f"[ERR] Failed to load log file: {e}")
            return None

class BeaconDetector:
    def __init__(self, df):
        self.df = df
        self.suspects = []

    def analyze(self):
        """
        Main analysis flow:
        1. Group by connection pair (Src -> Dst)
        2. Calculate time deltas
        3. Statistical analysis (Jitter, Periodic Frequency)
        """
        if self.df is None or self.df.empty:
            return []

        print("[*] Grouping connections by flow (SrcIP -> DstIP)...")
        # Filter only outgoing traffic if direction is known, else all
        # Grouping by Destination IP and Port to find specific C2 channels
        groups = self.df.groupby(['dst_ip', 'dst_port'])

        print(f"[*] Analyzing {len(groups)} unique flows for beacons...")
        
        for (dst_ip, dst_port), group in groups:
            # Skip noise (flows with too few packets)
            if len(group) < 10: 
                continue

            # Sort by time
            group = group.sort_values('timestamp')
            
            # Calculate Deltas (Time difference between consecutive packets)
            deltas = group['timestamp'].diff().dropna().dt.total_seconds()
            
            # Skip if deltas are empty or zero-only (burst)
            if deltas.empty or deltas.sum() == 0:
                continue

            # --- Threat Heuristics ---
            
            # Metric 1: Jitter (Variance/StdDev of time intervals)
            # Low jitter = Automated machine behavior (potential Beacon)
            jitter = deltas.std()
            avg_interval = deltas.mean()
            
            # Metric 2: Periodicity Score (Coefficient of Variation)
            cv = jitter / avg_interval if avg_interval > 0 else 100

            # Threat definition:
            # - Consistent interval (CV < 0.1 or Jitter < 5s)
            # - Not super fast (Avg Interval > 5s) to avoid generic intense streams
            # - Long duration (persistency check omitted for simpler demo)
            
            threat_score = 0
            if cv < 0.1: threat_score += 40
            if jitter < 2.0: threat_score += 40
            if 30 < avg_interval < 300: threat_score += 20 # Common beacon interval range

            if threat_score >= 60:
                self.suspects.append({
                    'dst_ip': dst_ip,
                    'dst_port': dst_port,
                    'count': len(group),
                    'avg_interval': round(avg_interval, 2),
                    'jitter_score': round(jitter, 3),
                    'threat_score': threat_score,
                    'classification': 'High Confidence Beacon'
                })

        return self.suspects

class C2Hunter:
    def __init__(self):
        pass
        
    def generate_report(self, suspects, outfile="c2_report.json"):
        if not suspects:
            print("[*] No C2 threats detected.")
            return

        print(f"\n[!!!] DETECTED {len(suspects)} POTENTIAL C2 CHANNELS")
        print("-" * 60)
        print(f"{'Target IP':<20} | {'Port':<6} | {'Interval':<10} | {'Risk':<5}")
        print("-" * 60)
        
        for s in suspects:
            print(f"{s['dst_ip']:<20} | {s['dst_port']:<6} | {s['avg_interval']:<10} | {s['threat_score']:<5}")

        with open(outfile, 'w') as f:
            json.dump(suspects, f, indent=4)
        print(f"\n[INFO] Detailed report saved to {outfile}")

    def run_analysis(self, log_path):
        if not LIBS_AVAILABLE:
            print("[WARN] Pandas/Numpy required for C2 analysis.")
            print("       Running in skeletal mode (No analysis performed).")
            return

        print(f"[*] Ingesting logs from {log_path}...")
        df = LogIngester.load_data(log_path)
        
        if df is not None:
            detector = BeaconDetector(df)
            suspects = detector.analyze()
            self.generate_report(suspects)

if __name__ == "__main__":
    # Test stub
    hunter = C2Hunter()
    # Mock file for testing
    if len(sys.argv) > 1:
        hunter.run_analysis(sys.argv[1])
    else:
        print("[*] C2 Hunter Module Loaded. Provide a CSV log to analyze.")
