# MDS-Suite: Manual de Operaciones de Campo (v1.0)

**Sistema de Defensa SIGINT Móvil**
**Clasificación:** CONFIDENCIAL / OPERATIVO

Este manual guía a los oficiales de inteligencia en el despliegue y uso de la suite MDS para la detección y mitigación de amenazas APT en dispositivos móviles.

---

## 1. Prerrequisitos del Entorno

Antes de iniciar operaciones, asegúrese de tener configurado lo siguiente en la estación táctica (Laptop):

*   **Python:** 3.10 o superior (Verificar con `python --version`).
*   **Drivers ADB:** Instalados y en el PATH del sistema (Verificar con `adb devices`).
*   **Librerías Dependientes:**
    ```powershell
    pip install pandas numpy scapy
    ```
*   **Volatility 3 (Opcional):** Para forense de memoria profundo. Asegurarse que `vol` o `vol.py` es accesible.

---

## 2. Iniciar una Operación (Gestión de Casos)

Cada análisis se agrupa en un "Caso" para mantener la cadena de custodia de la evidencia.

**Comando:**
```powershell
# Iniciar una nueva operación (crea carpeta evidence/CASE_{FECHA})
python main_defense.py audit

# O especificar un nombre de caso personalizado
python main_defense.py audit --case-id OP_PEGASUS_01
```

> **Nota:** Todos los logs y reportes generados se guardarán automáticamente en `evidence/OP_PEGASUS_01/`.

---

## 3. Módulos Operativos

### A. Módulo de Red (Interceptación SIGINT)
**Uso:** Detección de ataques Zero-Click vía SMS/WAP Push en tiempo real o análisis post-mortem.

*   **Modo Monitor (En vivo):**
    ```powershell
    # Escucha en la interfaz WiFi/Ethernet (idealmente un TAP GSM)
    python main_defense.py network -i Wi-Fi
    ```
*   **Modo Forense (Archivo PCAP):**
    ```powershell
    # Analiza una captura previa
    python main_defense.py network -f captura_interceptada.pcap
    ```
    *Busca firmas de exploits conocidos (Pegasus PDU) y dominios Push maliciosos.*

### B. Módulo de Auditoría (Hardening & Forensics)
**Uso:** Análisis físico del dispositivo. Requiere conexión USB y Depuración USB activada.

*   **Ejecución:**
    ```powershell
    python main_defense.py audit --case-id TARGET_VIP_01
    ```
*   **Qué hace:**
    1.  Verifica integridad de arranque (`dm-verity`).
    2.  Busca particiones del sistema modificadas (Montajes RW).
    3.  Escanea apps buscando permisos peligrosos (SMS + Micrófono).
    4.  **Extracción Automática:** Descarga `logcat` y `dumpsys` a la carpeta del caso.

### C. Módulo C2 Hunter (Análisis de Tráfico)
**Uso:** Detección de "Beacons" (llamadas a casa) del malware.

1.  Obtenga logs de su Firewall o Router en formato CSV.
2.  **Ejecución:**
    ```powershell
    python main_defense.py c2 logs_firewall.csv
    ```
3.  **Resultado:** Genera `c2_threat_report.json` con las IPs sospechosas que muestran comportamiento robótico (Jitter bajo).

### D. Módulo Forense de Memoria (Deep Dive)
**Uso:** Búsqueda de Rootkits/Implantes ocultos en RAM. (Requiere volcado de memoria previo, ej. con LiME).

*   **Ejecución:**
    ```powershell
    python main_defense.py forensics imagen_ram.mem --check dkom
    ```
    *Compara la lista de procesos visibles vs. la real para encontrar implantes ocultos.*

---

## 4. Flujo de Trabajo Típico (SOP)

1.  **Aislamiento:** Colocar dispositivo en Jaula Faraday.
2.  **Conexión:** Conectar vía USB a la estación táctica.
3.  **Auditoría Rápida:**
    `python main_defense.py audit --case-id INCIDENTE_X` -> Revisar si hay binarios `su` o particiones rotas.
4.  **Análisis de Red:**
    Si se detectó tráfico extraño, exportar logs del router y correr:
    `python main_defense.py c2 logs.csv`
5.  **Reporte:**
    Revisar la carpeta `evidence/INCIDENTE_X/` y compilar el informe final.

---
**Fin del Manual**
