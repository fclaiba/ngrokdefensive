import subprocess
import shutil
import os
import datetime

class ADBInterface:
    def __init__(self):
        self.adb_path = shutil.which("adb") or "adb"
        self.device_id = None
        self.connected = False
        self._connect()

    def _connect(self):
        """Attempts to connect to the first available USB device."""
        try:
            # List devices
            res = subprocess.run(f"{self.adb_path} devices", shell=True, capture_output=True, text=True)
            output = res.stdout.strip().split('\n')
            
            # Simple parser for "List of devices attached"
            for line in output[1:]:
                if "\tdevice" in line:
                    self.device_id = line.split('\t')[0]
                    self.connected = True
                    print(f"[*] ADB Connected to device: {self.device_id}")
                    return
            
            print("[WARN] No ADB device found. Ensure USB debugging is on.")
        except Exception as e:
            print(f"[ERR] ADB Driver not found or error: {e}")

    def run_command(self, cmd):
        if not self.connected: 
            return None
        try:
            full_cmd = f"{self.adb_path} -s {self.device_id} shell {cmd}"
            result = subprocess.run(full_cmd, shell=True, capture_output=True, text=True)
            return result.stdout.strip()
        except Exception as e:
            return f"Error executing {cmd}: {e}"

    def pull_file(self, remote_path, local_folder):
        if not self.connected: return False
        try:
            local_path = os.path.join(local_folder, os.path.basename(remote_path))
            full_cmd = f"{self.adb_path} -s {self.device_id} pull {remote_path} \"{local_path}\""
            subprocess.run(full_cmd, shell=True, capture_output=True)
            return os.path.exists(local_path)
        except:
            return False

class SecurityAuditor:
    def __init__(self, adb_interface):
        self.adb = adb_interface

    # --- Phase 2.1: System Integrity ---
    
    def check_dm_verity(self):
        print("\n[*] [Audit] Checking Boot Integrity (dm-verity/AVB)...")
        # Check standard properties for verified boot
        props = ["ro.boot.verifiedbootstate", "ro.boot.flash.locked"]
        for prop in props:
            val = self.adb.run_command(f"getprop {prop}")
            if val:
                if "green" in val or "locked" in val or "1" in val:
                    print(f"   [PASS] {prop}: {val}")
                else:
                    print(f"   [WARN] {prop}: {val} (Possible Bootloader Unlock/Tamper)")
            else:
                print(f"   [INFO] {prop} not found (Might be legacy device)")

    def check_mounts(self):
        print("\n[*] [Audit] Checking Filesystem Mounts (RW/RO)...")
        mounts = self.adb.run_command("mount")
        if not mounts: 
            print("   [ERR] Could not retrieve mount points.")
            return

        suspicious = []
        for line in mounts.split('\n'):
            # Look for /system or /vendor mounted as RW (Read-Write)
            if "/system " in line or "/vendor " in line:
                if "rw," in line:
                    suspicious.append(line)

        if suspicious:
            print(f"   [!!!] ALERT: {len(suspicious)} System Partitions Mounted RW!")
            for s in suspicious:
                print(f"      -> {s[:80]}...")
        else:
            print("   [PASS] Critical partitions are mounted Read-Only (RO).")

    # --- Phase 2.2: Application Analysis ---

    def analyze_apps(self):
        print("\n[*] [Audit] Analyzing Installed Applications...")
        # List 3rd party apps only
        apps = self.adb.run_command("pm list packages -3")
        if not apps:
            print("   [INFO] No 3rd party apps found or command failed.")
            return

        app_list = [line.replace("package:", "").strip() for line in apps.split('\n') if line.strip()]
        print(f"   Found {len(app_list)} User-installed apps.")

        # Dangerous permission check (Sampling top 5 for demo speed, or specific targets)
        DANGEROUS_PERMS = ["READ_SMS", "SEND_SMS", "ACCESS_FINE_LOCATION", "RECORD_AUDIO", "READ_CALL_LOG"]
        
        print("   -> Scanning permissions for suspicious apps...")
        count_flags = 0
        for app in app_list:
            # Optimization: In real scenario, we'd check all. 
            # Here we just dump info.
            dump = self.adb.run_command(f"dumpsys package {app}")
            if not dump: continue
            
            found_perms = []
            for perm in DANGEROUS_PERMS:
                if perm in dump:
                    found_perms.append(perm)
            
            if len(found_perms) >= 2: # Heuristic: +2 dangerous perms
                print(f"      [WARN] App {app} has critical permissions: {found_perms}")
                count_flags += 1

        if count_flags == 0:
            print("   [PASS] No high-risk anomalies detected in user apps subset.")

    # --- Phase 2.3: Artifact Extraction ---
    
    def extract_evidence(self, output_dir=None):
        print("\n[*] [Forensics] Extracting Volatile Evidence...")
        
        if output_dir:
            evidence_dir = output_dir
        else:
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            evidence_dir = f"evidence_{timestamp}"
        
        if not os.path.exists(evidence_dir):
            os.makedirs(evidence_dir)

        # 1. Logcat
        print(f"   -> Pulling Logcat to {evidence_dir}/logcat.txt...")
        logcat_out = self.adb.run_command("logcat -d")
        if logcat_out:
            with open(f"{evidence_dir}/logcat.txt", "w", encoding="utf-8") as f:
                f.write(logcat_out)
        
        # 2. Dumpsys (System State)
        print(f"   -> Pulling Dumpsys to {evidence_dir}/dumpsys.txt...")
        dumpsys_out = self.adb.run_command("dumpsys")
        if dumpsys_out:
            with open(f"{evidence_dir}/dumpsys.txt", "w", encoding="utf-8") as f:
                # Dumpsys can be huge and contain binary, handle carefully
                try:
                    f.write(dumpsys_out)
                except:
                    pass

        print(f"   [DONE] Evidence saved in ./{evidence_dir}")

if __name__ == "__main__":
    adb = ADBInterface()
    if adb.connected:
        auditor = SecurityAuditor(adb)
        auditor.check_dm_verity()
        auditor.check_mounts()
        auditor.analyze_apps()
        auditor.extract_evidence()
    else:
        print("[!] Running in simulation mode (No device)...")
        # Simulation Logic mainly for verification of script syntax
        print("\n[*] [Audit] Checking Boot Integrity (dm-verity/AVB)...")
        print("   [FAIL] Connection required for real verification.")
