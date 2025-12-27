# Informe Técnico: Contramedidas, Detección y Scripting para Amenazas Móviles Avanzadas (APT)

**Clasificación:** CONFIDENCIAL / DEFENSA
**Para:** Departamento de SIGINT e Infraestructura Crítica
**De:** Consultor Senior en Ciberdefensa y Amenazas Móviles
**Asunto:** Protocolos de defensa ante flujo de ataque APT (Zero-Click -> Implantación Persistente)

---

## 1. Resumen Ejecutivo

Este informe detalla la arquitectura defensiva necesaria para detectar, contener y analizar una amenaza persistente avanzada (APT) dirigida a dispositivos móviles de alto perfil. El vector de ataque identificado utiliza exploits "Zero-Click" (sin interacción del usuario) para lograr ejecución de código, escalar privilegios e instalar implantes persistentes en espacio de usuario o kernel.

Las contramedidas se estructuran en cuatro fases críticas: Interceptación de Red (SIGINT), Endurecimiento del Dispositivo, Análisis de Tráfico (C2) y Forense de Memoria.

---

## Fase 1: Network SIGINT - Análisis de Vectores "Zero-Click"

### Teoría de Detección
Los ataques Zero-Click a menudo utilizan mensajes binarios malformados (SMS PDU, WAP Push, MMS) que explotan vulnerabilidades en el procesamiento de banda base o en demonios del sistema operativo (ej. bibliotecas de parsing de fuentes o imágenes).

**Indicadores de Compromiso (IoC) en Red:**
*   **SMS Binarios (Binary SMS):** Mensajes con `TP-UDHI` (User Data Header Indicator) activado apuntando a puertos no estándar (distintos a buzón de voz o configuración OTA).
*   **PDUs Malformados:** Longitudes de carga útil que discrepan de los encabezados, o caracteres no imprimibles en campos de texto, diseñados para desbordar buffers (Heap Spraying).
*   **Fragmentación Anómala:** Secuencias de mensajes fragmentados (Concatenated SMS) que intentan evadir inspección básica.

### Implementación Defensiva (Python + Scapy)
El siguiente script esboza un monitor de tráfico que analiza capturas PCAP (o tráfico en vivo si se dispone de interfaz GSM/LTE monitor) buscando PDUs sospechosos.

```python
import sys
from scapy.all import *
from scapy.layers.l2 import Ether
from scapy.layers.inet import IP, TCP, UDP

# Nota: Scapy no tiene un decodificador GSM complete nativo por defecto para todas las capas,
# pero podemos inspeccionar cargas útiles o usar bibliotecas específicas como mobile-env o pyshark.
# Este ejemplo asume que tenemos paquetes encapsulados (ej. GSM over UDP/IP via GPRS tunneling).

# Configuración de Alertas
SUSPICIOUS_PORTS = [2948, 9200]  # Puertos WAP/OTA a veces abusados
BINARY_SMS_HEADER_SIG = b'\x0b\x05\x04' # Ejemplo ficticio de firma de exploit conocido

def analyze_packet(packet):
    """
    Analiza paquetes en busca de firmas de explotación en tráfico móvil encapsulado.
    """
    if packet.haslayer(Raw):
        payload = packet[Raw].load
        
        # 1. Detección de SMS Binarios sospechosos (Heurística básica)
        # Buscamos estructuras que parecen headers PDU mal formados o conocidos exploits
        if b'WAP' in payload or b'Push' in payload:
            check_wap_push_integrity(payload, packet)

        # 2. Detección por firma simple (byte sequence matchmaking)
        if BINARY_SMS_HEADER_SIG in payload:
            alert_security_team(f"[CRITICAL] Firma de Exploit SMS detectada en {packet.summary()}")

def check_wap_push_integrity(payload, packet):
    """
    Verifica anomalías en mensajes WAP Push.
    """
    # Lógica: Si la URL del WAP Push apunta a dominios no whitelisted o IP directas
    try:
        content = payload.decode('utf-8', errors='ignore')
        if "http" in content:
            print(f"[WARN] WAP Push con URL detectada: {content[:50]}...")
            # Aquí se integraría con Threat Intelligence para validar la URL
    except Exception:
        pass

def alert_security_team(message):
    print(f"!!! ALERTA SIGINT !!! {message}")
    # En producción: Enviar a SIEM / SOAR

def start_monitoring(interface="eth0"):
    print(f"[*] Iniciando sonda SIGINT en {interface}...")
    # Filtrar tráfico relevante (ej. puertos de encapsulación GSM/GTP)
    sniff(iface=interface, filter="udp or tcp", prn=analyze_packet, store=0)

if __name__ == "__main__":
    # Para análisis offline de trazas interceptadas:
    # sniff(offline="intercepted_traffic.pcap", prn=analyze_packet)
    print("Este script debe ejecutarse en un entorno de tap de red autorizado.")
```

---

## Fase 2: Contención y Mitigación (Auditoría de Dispositivo)

### Mecanismos de Seguridad Clave
Para mitigar la explotación exitosa, es crucial verificar el estado de las protecciones modernas del OS (Android/iOS).

*   **PAC (Pointer Authentication Codes):** (iOS/ARMv8.3+) Firma punteros para prevenir exploits de corrupción de memoria (ROP/JOP). Verificar soporte de hardware.
*   **BlastDoor:** (iOS) Sandbox estricto para parsing de mensajes iMessage, escrito en Swift (memory-safe).
*   **SELinux (Security-Enhanced Linux):** (Android) Control de acceso obligatorio. Debe estar en modo `Enforcing`.
*   **Sandboxing:** Aislamiento de procesos. Verificar que ninguna app tenga permisos excesivos (`root` o `system`).

### Implementación Defensiva (Python Automation)
Script de auditoría para dispositivos Android (vía ADB) que verifica configuraciones post-incidente o preventivas.

```python
import subprocess
import re

class DeviceAuditor:
    def __init__(self):
        self.adb_path = "adb" # Asume adb en PATH

    def run_command(self, cmd):
        try:
            result = subprocess.run(f"{self.adb_path} shell {cmd}", shell=True, capture_output=True, text=True)
            return result.stdout.strip()
        except Exception as e:
            return f"Error: {e}"

    def check_selinux(self):
        print("[*] Verificando estado SELinux...")
        status = self.run_command("getenforce")
        if "Enforcing" in status:
            print("   [PASS] SELinux está en modo Enforcing.")
        else:
            print(f"   [FAIL] ALERTA: SELinux NO está en Enforcing ({status}). Posible compromiso.")

    def check_root_access(self):
        print("[*] Buscando binarios de root (su)...")
        # Búsqueda común de binarios su
        paths = ["/system/bin/su", "/system/xbin/su", "/sbin/su", "/vendor/bin/su"]
        detected = False
        for path in paths:
            res = self.run_command(f"ls {path}")
            if "No such file" not in res and res != "":
                print(f"   [FAIL] Binario 'su' encontrado en {path}")
                detected = True
        if not detected:
            print("   [PASS] No se detectaron binarios 'su' estándar.")

    def check_suspicious_packages(self):
        print("[*] Listando paquetes con permisos peligrosos (ej. INSTALL_PACKAGES)...")
        # Esto requiere parsing más complejo, ejemplo simplificado:
        output = self.run_command("pm list packages -f")
        # Análisis heurístico de nombres extraños o fuera de /system/app para servicios críticos
        if "com.spyware.test" in output: # Ejemplo
            print("   [FAIL] Paquete conocido malicioso detectado.")

    def audit(self):
        print("--- Iniciando Auditoría de Seguridad del Dispositivo ---")
        self.check_selinux()
        self.check_root_access()
        self.check_suspicious_packages()
        print("--- Auditoría Finalizada ---")

if __name__ == "__main__":
    auditor = DeviceAuditor()
    auditor.audit()
```

---

## Fase 3: Detección de Backdoors y C2 (Traffic Analysis)

### Teoría de Detección C2
Una vez implantado, el malware debe comunicarse ("phone home").
*   **Beacons:** Comunicaciones periódicas (ej. cada 60s +jitter) para pedir comandos.
*   **Protocolos Atípicos:** Uso de puertos altos (>1024) para HTTP/S, o tráfico encriptado personalizado sobre TCP/UDP raw.
*   **DGA (Domain Generation Algorithms):** Dominios aleatorios generados dinámicamente.

### Implementación Defensiva (Python Log Analyzer)
Analizador de logs de conexión (formato compatible con Zeek o Firewalls estándar) para detectar periodiciad (beacons).

```python
import pandas as pd
import numpy as np

def detect_c2_beacons(log_file_csv):
    """
    Analiza logs de red buscando patrones de comunicación periódica (Beacons).
    """
    print(f"[*] Analizando {log_file_csv} en busca de C2 Beacons...")
    
    # Cargar datos (Simulación de estructura de log: timestamp, src_ip, dst_ip, dst_port)
    try:
        df = pd.read_csv(log_file_csv)
        df['timestamp'] = pd.to_datetime(df['timestamp'])
    except Exception as e:
        print("Error cargando logs. Asegúrese del formato CSV.")
        return

    # Agrupar por destino para ver frecuencia
    connections = df.groupby(['dst_ip', 'dst_port'])

    for name, group in connections:
        dst_ip, dst_port = name
        if len(group) < 10:
            continue # Ignorar conexiones esporádicas

        # Calcular diferencias de tiempo entre conexiones (deltas)
        group = group.sort_values('timestamp')
        deltas = group['timestamp'].diff().dropna().dt.total_seconds()

        # Calcular varianza/desviación estándar de los intervalos
        std_dev = deltas.std()
        mean_interval = deltas.mean()

        # Heurística: Si la desviación estándar es muy baja, es un beacon automatizado.
        # Un humano no navega cada exactamente 60.0 segundos.
        # Jitter: El malware avanzado añade ruido aleatorio.
        
        if std_dev < 5.0 and mean_interval > 10: # Umbral de ejemplo
            print(f"[ALERTA C2] Posible Beacon detectado hacia {dst_ip}:{dst_port}")
            print(f"   Intervalo Promedio: {mean_interval:.2f}s | StdDev: {std_dev:.2f}s")
            print(f"   Total Conexiones: {len(group)}")

if __name__ == "__main__":
    # Crear un CSV dummy para probar si no existe
    # data = {'timestamp': [...], 'src_ip': [...], 'dst_ip': [...], 'dst_port': [...]}
    print("Script listo para ingerir logs CSV exportados de SIEM/Firewall.")
```

---

## Fase 4: Análisis Forense de Persistencia Profunda (Memory Forensics)

### Teoría de Implantes en Kernel
Amenazas de nivel estatal comprometen el Kernel para ocultar procesos (`hidepid`), manipular tablas de llamadas al sistema (Syscall Hooking) y sobrevivir reinicios.
*   **PsList vs PsScan:** La lista de procesos activa (`PsList` - lo que el OS "cree" que corre) discrepa de la exploración de estructuras de procesos en memoria física (`PsScan`). La diferencia revela procesos ocultos (DKOM - Direct Kernel Object Manipulation).

### Implementación Defensiva (Volatility 3 Plugin Logic)
Volatility 3 es el estándar de facto. A continuación, la lógica para un plugin personalizado o script externo que compare resultados de Volatility para detectar discrepancias.

```python
# Este script conceptual orquesta Volatility 3 para automatizar la detección de procesos ocultos.
# Asume que volatility3 está instalado y accesible como librería o CLI.

import os
import json

def run_volatility_plugin(dump_path, plugin_name):
    """
    Ejecuta un plugin de Volatility 3 y retorna salida JSON.
    """
    # Comando simulado: vol -f image.mem -r json windows.pslist
    # Para Android (Linux): linux.pslist, linux.psscan
    cmd = f"vol -f {dump_path} -r json linux.{plugin_name}"
    print(f"[*] Ejecutando {plugin_name}...")
    stream = os.popen(cmd)
    output = stream.read()
    try:
        return json.loads(output)
    except:
        return []

def compare_process_lists(dump_path):
    """
    Compara PsList (lista enlazada del kernel) con PsScan (búsqueda de firmas en memoria).
    """
    print(f"[*] Iniciando Análisis Cross-View en {dump_path}")
    
    # 1. Obtener lista "oficial"
    pslist_data = run_volatility_plugin(dump_path, "pslist")
    pslist_pids = {proc['PID'] for proc in pslist_data}

    # 2. Obtener lista "escaneada" (encuentra procesos desvinculados)
    psscan_data = run_volatility_plugin(dump_path, "psscan")
    psscan_pids = {proc['PID'] for proc in psscan_data}

    # 3. Detectar discrepancias (Ocultos)
    hidden_pids = psscan_pids - pslist_pids

    if hidden_pids:
        print(f"[CRITICAL] {len(hidden_pids)} Procesos Ocultos Detectados (DKOM)!")
        for pid in hidden_pids:
            # Buscar detalles del proceso oculto en psscan_data
            details = next((p for p in psscan_data if p['PID'] == pid), None)
            print(f"   -> PID Oculto: {pid} | Nombre: {details.get('COMM', 'Unknown')}")
            print("      Este proceso existe en memoria pero fue eliminado de la lista de tareas del OS.")
    else:
        print("[PASS] No se detectaron discrepancias obvias entre PsList y PsScan.")

if __name__ == "__main__":
    # dump_path = "/evidence/compromised_device.mem"
    print("Este script requiere un volcado de memoria RAM física del dispositivo o VM.")
    # compare_process_lists("sample.mem")
```

---

## Recomendaciones Finales

1.  **Aislamiento Inmediato:** Ante detección de IoC en Fase 1 (Red), el dispositivo debe ser aislado en una Jaula de Faraday para evitar comandos de "Autodestrucción" remotos antes de la extracción forense.
2.  **Reinicios Periódicos:** Para implantes no persistentes, el reinicio limpia la memoria. Para persistentes, fuerza al malware a re-inyectarse, generando ruido detectable en logs (Fase 2/3).
3.  **Actualización de Cadena de Confianza:** Validar firmas criptográficas de actualizaciones OTA.

**Documento generado por:** Sistema Experto de Defensa Antigravity.
