import os
import json
import subprocess
import shutil
import sys

class VolatilityOrchestrator:
    def __init__(self, vol_path=None):
        # Auto-detect volatility3 binary or python script
        self.vol_path = vol_path or shutil.which("vol") or shutil.which("vol.py")
        if not self.vol_path:
            # Fallback for common alias
             if sys.platform == "win32":
                 self.vol_path = shutil.which("python") # Assuming running as module if binary missing
                 self.is_python_module = True
             else:
                 self.is_python_module = False
        else:
             self.is_python_module = False

    def check_installed(self):
        return self.vol_path is not None

    def run_plugin(self, image_path, plugin_name, os_type="linux"):
        """
        Executes a Volatility plugin and returns parsed JSON output.
        Command: vol -f <image> -r json <os>.<plugin>
        """
        if not self.check_installed():
            print("[ERR] Volatility 3 not found in PATH.")
            return []

        full_plugin = f"{os_type}.{plugin_name}"
        
        # Construct command
        if self.is_python_module:
             # Try running as python module
             cmd = [self.vol_path, "-m", "volatility3.cli", "-f", image_path, "-r", "json", full_plugin]
        else:
             cmd = [self.vol_path, "-f", image_path, "-r", "json", full_plugin]
        
        print(f"[*] Running Volatility: {full_plugin}...")
        try:
            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode != 0:
                print(f"   [ERR] Plugin failed: {result.stderr[:200]}...")
                return []
            
            return json.loads(result.stdout)
        except json.JSONDecodeError:
            print("   [ERR] Failed to parse JSON output from Volatility.")
            return []
        except FileNotFoundError:
             print("[ERR] Volatility executable not found execution failed.")
             return []

class CrossViewAnalyzer:
    def __init__(self, orchestrator):
        self.vol = orchestrator

    def analyze_dkom(self, image_path):
        """
        Performs Cross-View Analysis to detect DKOM (Direct Kernel Object Manipulation).
        Compares 'pslist' (OS API view) vs 'psscan' (Memory scanning view).
        """
        print(f"\n[*] [Forense] Estructurando análisis DKOM para: {os.path.basename(image_path)}")

        # 1. Get Active Process List (What the OS admits)
        print("   -> Fetching PsList (Active List)...")
        pslist_data = self.vol.run_plugin(image_path, "pslist")
        
        # 2. Get Scanned Process List (What is physically in RAM)
        print("   -> Fetching PsScan (Pool Scanner)...")
        psscan_data = self.vol.run_plugin(image_path, "psscan")

        if not pslist_data or not psscan_data:
            print("   [WARN] Incomplete data. Aborting cross-view analysis.")
            return

        # Normalize data (Extract PIDs)
        # Volatility JSON structure varies, assuming standard dict keys usually 'PID' or 'pid'
        pslist_pids = set()
        for p in pslist_data:
            pid = p.get('PID') or p.get('pid')
            if pid: pslist_pids.add(int(pid))

        psscan_pids = set()
        psscan_map = {}
        for p in psscan_data:
            pid = p.get('PID') or p.get('pid')
            if pid: 
                pid = int(pid)
                psscan_pids.add(pid)
                psscan_map[pid] = p

        # 3. Compare sets
        # Hidden = Present in Scan (RAM) BUT Missing in List (OS API)
        hidden = psscan_pids - pslist_pids
        
        if hidden:
            print(f"\n[!!!] CRITICAL: DETECTED {len(hidden)} HIDDEN PROCESSES (DKOM)")
            print("-" * 50)
            for pid in hidden:
                proc_info = psscan_map.get(pid, {})
                name = proc_info.get('COMM') or proc_info.get('ImageFileName', 'Unknown')
                offset = proc_info.get('Offset', 'N/A')
                print(f"PID: {pid:<6} | Name: {name:<15} | Offset: {offset}")
            print("-" * 50)
            print("These processes have unlinked themselves from the scheduler list.")
        else:
            print("\n[PASS] No discrepancies found between PsList and PsScan.")

    def check_syscall_hooks(self, image_path):
        """
        Wrapper for syscall checking plugins (check_syscall, check_idt).
        """
        print("\n[*] [Forense] Checking for Kernel Hooks...")
        # Note: 'check_syscall' is not always present in standard Linux vol3 profiles without custom plugins
        # This acts as a wrapper for the capability
        
        data = self.vol.run_plugin(image_path, "check_syscall")
        if data:
            print(f"   [INFO] Hook analysis returned {len(data)} entries.")
            # Logic would parse for hooked addresses
        else:
            print("   [INFO] Hook detection plugin not available or returned no data.")

if __name__ == "__main__":
    # Internal Test
    if len(sys.argv) < 2:
        print("Usage: mem_forensics.py <memory_dump_path>")
        print("[*] Module loaded. Volatility integration ready.")
    else:
        vol = VolatilityOrchestrator()
        analyzer = CrossViewAnalyzer(vol)
        analyzer.analyze_dkom(sys.argv[1])
