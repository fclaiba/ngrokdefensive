import sys
import argparse
import os
import datetime
import uuid

# Robust Import Handling
try:
    from . import net_sentinel, device_auditor, c2_hunter, mem_forensics
except ImportError:
    import net_sentinel, device_auditor, c2_hunter, mem_forensics

class CaseManager:
    def __init__(self, case_id=None, base_dir="evidence"):
        self.case_id = case_id or f"CASE_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}"
        self.case_dir = os.path.join(base_dir, self.case_id)
        self._setup_workspace()

    def _setup_workspace(self):
        if not os.path.exists(self.case_dir):
            os.makedirs(self.case_dir)
            print(f"[*] Created Case Workspace: {self.case_dir}")
        else:
            print(f"[*] Resuming Case Workspace: {self.case_dir}")

    def get_path(self, filename):
        return os.path.join(self.case_dir, filename)

    def log_activity(self, message):
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(self.get_path("audit_trail.log"), "a") as f:
            f.write(f"[{timestamp}] {message}\n")

def main():
    parser = argparse.ArgumentParser(
        description="MDS-Suite: Mobile Defense System (v1.0)",
        epilog="Use 'python main_defense.py <command> --help' for module specific options."
    )
    
    # Global Arguments
    parser.add_argument("--case-id", help="Specify an existing Case ID or create a named one.", default=None)
    
    subparsers = parser.add_subparsers(dest="mode", help="Operational Modules")

    # Module: Validation (Red Team)
    parser_verify = subparsers.add_parser("verify", help="Active Security Validation (Red Team)")
    parser_verify.add_argument("target", help="Target IP address or 'adb' for connected device")
    parser_verify.add_argument("--test", choices=["recon", "flood", "c2", "all"], default="all", help="Test type")

    args = parser.parse_args()

    if not args.mode:
        parser.print_help()
        sys.exit(1)

    # Initialize Case
    manager = CaseManager(args.case_id)
    manager.log_activity(f"Command execution started: {args.mode} {sys.argv[1:]}")

    # Dispatcher
    try:
        if args.mode == 'network':
            # ... (Existing Network Code) ...
            print(f"[*] Starting Network Module (Logs -> {manager.case_dir})")
            net_sentinel.start_monitoring(interface=args.interface, offline_pcap=args.file)

        elif args.mode == 'audit':
            # ... (Existing Audit Code) ...
            print("[*] Starting Device Auditor...")
            adb = device_auditor.ADBInterface()
            if adb.connected:
                auditor = device_auditor.SecurityAuditor(adb)
                sys.stdout = open(manager.get_path("device_audit_report.txt"), "w")
                try:
                    auditor.check_dm_verity()
                    auditor.check_mounts()
                    auditor.analyze_apps()
                    if not args.skip_evidence:
                        auditor.extract_evidence(output_dir=manager.case_dir)
                finally:
                    sys.stdout.close()
                    sys.stdout = sys.__stdout__
                print(f"[SUCCESS] Audit Report generated at: {manager.get_path('device_audit_report.txt')}")
            else:
                print("[ERR] Device not connected. Aborting.")
                manager.log_activity("Audit failed: Device not connected")

        elif args.mode == 'c2':
            # ... (Existing C2 Code) ...
            print("[*] Starting C2 Hunter...")
            hunter = c2_hunter.C2Hunter()
            df = c2_hunter.LogIngester.load_data(args.log_file)
            if df is not None:
                detector = c2_hunter.BeaconDetector(df)
                suspects = detector.analyze()
                report_path = manager.get_path("c2_threat_report.json")
                hunter.generate_report(suspects, outfile=report_path)
                print(f"[SUCCESS] C2 Report saved to: {report_path}")

        elif args.mode == 'forensics':
            # ... (Existing Forensics Code) ...
            print("[*] Starting Memory Forensics...")
            vol = mem_forensics.VolatilityOrchestrator()
            if not vol.check_installed():
                print("[ERR] Volatility not found. Cannot proceed.")
                return
            analyzer = mem_forensics.CrossViewAnalyzer(vol)
            sys.stdout = open(manager.get_path("mem_forensics_log.txt"), "w")
            try:
                print(f"Analysis Target: {args.image}")
                if args.check in ["dkom", "all"]:
                    analyzer.analyze_dkom(args.image)
                if args.check in ["hooks", "all"]:
                    analyzer.check_syscall_hooks(args.image)
            finally:
                sys.stdout.close()
                sys.stdout = sys.__stdout__
            print(f"[SUCCESS] Forensics Log saved to: {manager.get_path('mem_forensics_log.txt')}")

        elif args.mode == 'verify':
            try:
                from . import red_team
            except ImportError:
                import red_team
            print("[*] Starting Red Team Validation Module...")
            
            target_ip = args.target
            # Handle special ADB target
            adb_connection = None
            if target_ip == 'adb' or target_ip == 'localhost':
                 # Try to retrieve IP from ADB or use localhost
                 adb = device_auditor.ADBInterface()
                 if adb.connected:
                     adb_connection = adb
                     target_ip = '127.0.0.1' # Fallback for network tests if using forwarded ports
                 else:
                     print("[WARN] No ADB device for hardening check. Network tests will target localhost.")
                     target_ip = '127.0.0.1'

            ops = red_team.RedTeamOps(target_ip)
            manager.log_activity(f"Validating Target: {target_ip}")

            # Execute Tests
            if args.test in ["recon", "all"]:
                ops.scan_ports()
            
            if args.test in ["flood", "all"]:
                ops.flood_simulation(packet_type="SYN", count=50)
                ops.simulate_exploits(count=2) # Inject specific signatures

            if args.test in ["c2", "all"]:
                ops.simulate_beacon(count=3) 

            if adb_connection and args.test == "all":
                 ops.verify_hardening(adb_connection)
                 ops.plant_bait_files(adb_connection)

    except KeyboardInterrupt:
        print("\n[!] Operation cancelled by user.")
        manager.log_activity("Operation cancelled by user")
    except Exception as e:
        print(f"\n[CRITICAL ERROR] {e}")
        import traceback
        traceback.print_exc()
        manager.log_activity(f"Critical Error: {e}")

if __name__ == "__main__":
    main()
