import socket
import time
import random
import threading
import sys

# Try Scapy for Flood simulation
try:
    from scapy.all import IP, TCP, UDP, ICMP, Raw, send
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

class RedTeamOps:
    def __init__(self, target_ip):
        self.target = target_ip

    # --- 1. Reconnaissance (Escaneo de Superficie) ---
    def scan_ports(self, ports=[21, 22, 23, 80, 443, 5555, 8080]):
        print(f"\n[*] [RedTeam] Escaneando superficie de ataque en {self.target}...")
        open_ports = []
        
        for port in ports:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1)
                result = s.connect_ex((self.target, port))
                if result == 0:
                    print(f"   [!!!] PUERTO ABIERTO: {port} (Riesgo Potencial)")
                    open_ports.append(port)
                    # Check for banners grabbing or specific service risks
                    if port == 5555:
                        print("         -> ALERTA: ADB Expuesto (Riesgo Crítico)")
                    elif port == 23:
                        print("         -> ALERTA: Telnet Expuesto (Obsoleto/Inseguro)")
                s.close()
            except Exception as e:
                pass
        
        if not open_ports:
            print("   [SAFE] Ningún puerto crítico detectado en la lista estándar.")
        return open_ports

    # --- 2. Beacon Simulation (Prueba C2 Hunter) ---
    def simulate_beacon(self, c2_host="8.8.8.8", interval=5, count=5):
        print(f"\n[*] [RedTeam] Simulando comportamiento de Malware (Beaconing)...")
        print(f"   Objetivo: Generar tráfico periódico hacia {c2_host}")
        
        for i in range(count):
            try:
                # Simular conexión HTTP "Phone Home"
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(2)
                # En un entorno real, conectaríamos a nuestro listener. 
                # Aquí usamos DNS de Google como "Safe Mock" para generar tráfico.
                s.connect((c2_host, 53)) 
                print(f"   -> Beacon #{i+1} enviado (Sleep {interval}s + Jitter)")
                s.close()
                
                # Sleep exacto para probar detección de periodicidad + pequeño jitter
                jitter = random.uniform(0.1, 0.5)
                time.sleep(interval + jitter)
            except Exception as e:
                print(f"   [ERR] Fallo al simular conexión: {e}")

    # --- 3. Stress Test / Flood (Prueba de Disponibilidad) ---
    def flood_simulation(self, packet_type="SYN", count=100):
        if not SCAPY_AVAILABLE:
            print("[ERR] Scapy no instalado. No se puede realizar Flood Test.")
            return

        print(f"\n[*] [RedTeam] Iniciando Stress Test ({packet_type} Flood)...")
        print(f"   Enviando {count} paquetes a {self.target}")
        
        try:
            if packet_type == "SYN":
                # Randomize Source Port
                src_port = random.randint(1024, 65535)
                ip = IP(dst=self.target)
                tcp = TCP(sport=src_port, dport=80, flags="S")
                pkt = ip/tcp
                send(pkt, count=count, verbose=0)
            elif packet_type == "ICMP":
                pkt = IP(dst=self.target)/ICMP()
                send(pkt, count=count, verbose=0)
                
            print(f"   [DONE] Ataque simulado completado. Verificar logs defensivos.")
        except PermissionError:
            print("   [ERR] Se requieren permisos de ROOT/ADMIN para crear paquetes raw.")
        except Exception as e:
            print(f"   [ERR] Fallo en flood: {e}")

    # --- 4. Hardening Check (Simulación de Acceso) ---
    def verify_hardening(self, adb_interface=None):
        print(f"\n[*] [RedTeam] Verificando Hardening Interno...")
        
        if not adb_interface or not adb_interface.connected:
            print("   [SKIP] Validaciones internas requieren conexión ADB activa.")
            return

        # Simular intento de lectura de archivo sensible
        print("   -> Intentando leer /data/system/packages.xml (Requiere Root)...")
        res = adb_interface.run_command("cat /data/system/packages.xml")
        
        if "Permission denied" in res:
             print("   [PASS] Bloqueo de permisos correcto (No se pudo leer archivo protegido).")
        elif "No such file" in res:
             print("   [INFO] Archivo no encontrado (Ruta diferente en este OS).")
        elif len(res) > 20: # Contenido devuelto
             print("   [FAIL] ALERTA: Se logró leer archivo crítico. El dispositivo está rooteado o mal configurado.")
        
        # Verificar si podemos escribir en /system
        print("   -> Intentando montar /system en RW...")
        res_mount = adb_interface.run_command("mount -o remount,rw /system")
        if "denied" in res_mount or "not permitted" in res_mount:
            print("   [PASS] Protección de escritura en sistema activa.")
        else:
            print("   [FAIL] ALERTA: Se logró remontar /system como RW. Integridad comprometida.")

    # --- 5. Exploit Signature Simulation (Phase 6.1) ---
    def simulate_exploits(self, count=3):
        if not SCAPY_AVAILABLE:
            print("[ERR] Scapy required for PDU injection.")
            return

        print(f"\n[*] [RedTeam] Injecting Specific Exploit Signatures (Testing NetSentinel)...")
        # Signatures matching net_sentinel.py
        signatures = [
            b'\x0b\x05\x04', # Pegasus WAP
            b'\x06\x05\x04\x0B\x84\x23\xF0', # Binary SMS
            b'\x00\x01\x00\x01\x80' # Malformed OMA
        ]
        
        try:
            for sig in signatures:
                print(f"   -> Sending UDP packet with signature: {sig.hex()}")
                # Send to high port often used by triggers
                pkt = IP(dst=self.target)/UDP(dport=2948)/Raw(load=sig)
                send(pkt, count=count, verbose=0)
            print("   [DONE] Exploit payloads sent.")
        except Exception as e:
            print(f"   [ERR] Injection failed: {e}")

    # --- 6. Device Anomalies (Phase 6.2) ---
    def plant_bait_files(self, adb_interface):
        print(f"\n[*] [RedTeam] Planting Bait Files (Testing File Monitors)...")
        if not adb_interface or not adb_interface.connected:
            print("   [SKIP] Requires ADB connection.")
            return

        # 1. Create a suspicious file in /data/local/tmp (usually writable)
        bait_file = "/data/local/tmp/com.suspicious.apk"
        try:
            adb_interface.run_command(f"touch {bait_file}")
            print(f"   -> Created bait file: {bait_file}")
            
            # 2. Try to set insecure permissions (777)
            res = adb_interface.run_command(f"chmod 777 {bait_file}")
            
            # Verify
            ls_out = adb_interface.run_command(f"ls -l {bait_file}")
            if "rwxrwxrwx" in ls_out:
                print(f"   [SUCCESS] Bait file established with 777 permissions.")
                print("             (Ideally, device_auditor should detect this or the filesystem change).")
            else:
                print(f"   [INFO] Bait file created but permission change restricted.")
                
        except Exception as e:
            print(f"   [ERR] Failed to plant bait: {e}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Uso: red_team.py <target_ip>")
    else:
        ops = RedTeamOps(sys.argv[1])
        ops.scan_ports()
        ops.simulate_beacon()
        ops.simulate_exploits()
