# Documento Maestro de Proyecto: Suite de Defensa SIGINT Móvil (MDS-Suite)

**Estado:** Planificación / Desarrollo Inicial
**Clasificación:** Confidencial / Defensa

---

## 1. Concepto General
La **Suite de Defensa SIGINT Móvil (MDS-Suite)** es un conjunto integrado de herramientas de software diseñadas para la detección, contención y análisis forense de Amenazas Persistentes Avanzadas (APT) dirigidas a dispositivos móviles de funcionarios de alto nivel.

El sistema opera bajo la premisa de "Asunción de Compromiso", buscando proactivamente indicadores de ataque en cuatro capas:
1.  **Capa de Red (SIGINT):** Intercepción de vectores de entrada (SMS binarios, Zero-Click).
2.  **Capa de Dispositivo (Hardening):** Auditoría de configuraciones de seguridad y estado del OS.
3.  **Capa de Tráfico (C2 Detection):** Análisis de telemetría de red para identificar "Phone Home".
4.  **Capa de Memoria (Deep Forensics):** Búsqueda de implantes en kernel y userland.

---

## 2. Flujograma de Operación

```mermaid
graph TD
    subgraph "Fase 1: Detección Temprana (Red)"
        A[Monitor GSM/LTE] -->|Captura PDU/Paquetes| B(Módulo NetSentinel)
        B -->|Firma Detectada| C{Alerta Zero-Click?}
        C -- Sí --> D[Aislamiento Inmediato]
    end

    subgraph "Fase 2: Auditoría y Contención (Dispositivo)"
        D --> E[Conexión Física ADB/UART]
        E --> F(Módulo DeviceAuditor)
        F -->|Verificar| G[Estado SELinux / Root]
    end

    subgraph "Fase 3: Análisis de Compromiso (Tráfico C2)"
        E --> H[Extracción Logs de Red]
        H --> I(Módulo C2Hunter)
        I -->|Heurística| J[Detección de Beacons/Jitter]
    end

    subgraph "Fase 4: Forense Profundo (Memoria)"
        J --> K[Volcado de RAM Física]
        K --> L(Módulo MemForensics - Volatility)
        L --> M[Detección DKOM / Hidden Procs]
    end

    M --> N[Informe de Inteligencia de Amenazas]
```

---

## 3. Dependencias Tecnológicas

### Entorno Base
*   **Lenguaje:** Python 3.10+
*   **SO Host:** Linux Hardened (ej. Debian/Kali con parches GRSEC) o Windows (Air-gapped).

### Librerías Críticas
| Librería | Versión Min. | Propósito |
| :--- | :--- | :--- |
| `scapy` | 2.5.0 | Manipulación y análisis de paquetes de red (GSM/IP). |
| `pandas` | 2.0.0 | Procesamiento de grandes volúmenes de logs de tráfico. |
| `numpy` | 1.24.0 | Cálculos estadísticos para detección de Jitter/Beacons. |
| `volatility3` | 2.4.0 | Framework de análisis forense de memoria. |
| `adb-shell` | 0.4.0 | Comunicación pura Python con demonio ADB. |

### Herramientas Externas
*   **ADB (Android Debug Bridge):** Platform Tools r34+.
*   **WireShark / TShark:** Para captura inicial de trazas.
*   **LiME (Linux Memory Extractor):** Para adquisición de RAM en Android.

---

## 4. Reglamento de Desarrollo

1.  **Seguridad por Diseño:**
    *   Todo el código de análisis debe ejecutarse en entornos **aislados (Sandbox/Air-gapped)**.
    *   Jamás enviar muestras de malware a servicios en la nube (ej. VirusTotal) sin anonimización previa.

2.  **Estilo de Código:**
    *   Adherencia estricta a **PEP 8**.
    *   Uso obligatorio de **Type Hinting** en todas las firmas de función.
    *   Documentación de código mediante Docstrings (Google Style).

3.  **Manejo de Errores:**
    *   El software no debe fallar silenciosamente. Todo error crítico debe registrarse en log local persistente.
    *   Nunca exponer stack traces en interfaces de usuario final.

---

## 5. Módulos de Software

El sistema se divide en 4 módulos independientes orquestados por un script principal (`main_defense.py`).

1.  **`net_sentinel`**: Monitor de integridad de red y detección de exploits OTA.
2.  **`device_auditor`**: Auditor de configuración y estado de seguridad del dispositivo.
3.  **`c2_hunter`**: Analizador estadístico de tráfico para hallar canales encubiertos.
4.  **`mem_forensics`**: Wrapper de automatización para Volatility 3.

---

## 6. Componentes Internos y Funciones

### Módulo: `net_sentinel`
*   **Componente:** `PacketInspector`
    *   **Función:** `analyze_packet(packet)`: Procesa raw bytes buscando firmas PDU maliciosas.
    *   **Función:** `check_wap_push_integrity(payload)`: Valida encabezados WAP y URLs embebidas.
    *   **Función:** `detect_binary_sms_header(header)`: Identifica flags TP-UDHI sospechosos.

### Módulo: `device_auditor`
*   **Componente:** `ADBInterface`
    *   **Función:** `connect_device(serial)`: Establece conexión segura ADB.
    *   **Función:** `run_shell_command(cmd)`: Ejecuta comandos en el dispositivo y sanitiza la salida.
*   **Componente:** `SecurityAuditor`
    *   **Función:** `audit_selinux_status()`: Verifica `getenforce` == Enforcing.
    *   **Función:** `scan_su_binaries()`: Busca binarios `su` en `$PATH` y particiones de sistema.
    *   **Función:** `check_dangerous_permissions()`: Lista apps con permisos críticos (SMS, Location, Mic) fuera de la whitelist.

### Módulo: `c2_hunter`
*   **Componente:** `LogIngester`
    *   **Función:** `load_csv_logs(filepath)`: Normaliza logs de diferentes fuentes (Firewall, PCAP export).
*   **Componente:** `BeaconDetector`
    *   **Función:** `calculate_connection_deltas(timestamps)`: Obtiene diferenciales de tiempo entre conexiones al mismo destino.
    *   **Función:** `analyze_jitter_variance(deltas)`: Aplica heurística estadística (StdDev) para detectar automatización.

### Módulo: `mem_forensics`
*   **Componente:** `VolatilityOrchestrator`
    *   **Función:** `run_plugin(plugin_name, image_path)`: Ejecuta plugins de Volatility (linux.pslist, linux.psscan) y parsea salida JSON.
*   **Componente:** `CrossViewAnalyzer`
    *   **Función:** `compare_process_lists(pslist, psscan)`: Realiza diff de conjuntos de PIDs para hallar ocultos (DKOM).
    *   **Función:** `detect_kernel_hooks()`: (Avanzado) Compara tabla syscalls vs copia limpia conocida.

---

## 7. Plan de Desarrollo (Roadmap)

1.  **Fase Alpha:** Implementar scripts sueltos (ya realizado en prototipo).
2.  **Fase Beta:** Unificar en estructura de paquetes Python (`mds_suite/`) y crear CLI unificado.
3.  **Fase RC:** Integrar capacidades de adquisición de memoria remota (LiME over ADB).

**Fin del Documento**
