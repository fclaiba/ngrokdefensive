# Roadmap Integral de Desarrollo: MDS-Suite (v1.1)

**Estado Actual:** Integrado (100% Defensivo)
**Objetivo:** Suite Híbrida (Defensa + Validación Red Team)

Este documento detalla el plan de trabajo secuencial para completar la lógica interna de cada módulo de la suite.

---

## 1. Módulo SIGINT (Red) - `net_sentinel.py`
**Estado Actual: 100%** (Finalizado)
**Objetivo: 100%** (Detección Real de Exploits SMS/PDU)

- [x] **Fase 1.1: Integración Scapy GSM**
- [x] **Fase 1.2: Motor de Firmas PDU**
- [x] **Fase 1.3: Análisis de WAP Push**

## 2. Módulo Auditoría (ADB) - `device_auditor.py`
**Estado Actual: 100%** (Finalizado)
**Objetivo: 100%** (Auditoría Forense Profunda)

- [x] **Fase 2.1: Expansión de Chequeos de Sistema**
- [x] **Fase 2.2: Análisis de Aplicaciones**
- [x] **Fase 2.3: Extracción de Artefactos**

## 3. Módulo C2 (Tráfico) - `c2_hunter.py`
**Estado Actual: 100%** (Finalizado)
**Objetivo: 100%** (Detección Estadística de Beacons)

- [x] **Fase 3.1: Ingestión de Datos Real**
- [x] **Fase 3.2: Algoritmos de Detección**
- [x] **Fase 3.3: Reporte Automatizado**

## 4. Módulo Forense (Memoria) - `mem_forensics.py`
**Estado Actual: 100%** (Finalizado)
**Objetivo: 100%** (Orquestación de Volatility 3)

- [x] **Fase 4.1: Integración con CLI Volatility 3**
- [x] **Fase 4.2: Análisis Cross-View (DKOM)**
- [x] **Fase 4.3: Detección de Hooks**

## 5. Integración y CLI Final
**Estado Actual: 100%** (Finalizado)
**Objetivo: 100%**

- [x] Implementar gestión de Casos (Carpetas Evidence)
- [x] Unificar argumentos y salidas de módulos

## 6. Módulo Red Team (Validación de Defensa) - `red_team.py`
**Estado Actual: 100%** (Finalizado)
**Objetivo: 100%** (Generación de IoC Simulados)

- [x] **Fase 6.1: Generador de Tráfico Hostil Simulado**
    - Crear paquetes UDP/TCP locales con firmas PDU maliciosas (sin payload dañino) para probar `net_sentinel`.
- [x] **Fase 6.2: Simulador de Anomalías en Dispositivo**
    - Crear archivos temporales "cebo" con permisos inseguros o nombres sospechosos para probar `device_auditor`.
- [x] **Fase 6.3: Integración Ofensiva**
    - Añadir modo `verify-defense` al CLI principal (comando `verify`).
