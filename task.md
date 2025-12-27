# Tareas del Proyecto SIGINT - Roadmap Integral

- [x] Crear Documento de Arquitectura del Proyecto (`sigint_project_master_doc.md`) <!-- id: 0 -->
- [x] Implementar Estructura de Código (Skeleton) <!-- id: 5 -->
    - [x] Crear directorio `mds_suite` <!-- id: 6 -->
    - [x] Implementar `net_sentinel.py` (Network SIGINT) <!-- id: 7 -->
    - [x] Implementar `device_auditor.py` (Hardening) <!-- id: 8 -->
    - [x] Implementar `c2_hunter.py` (Traffic Analysis) <!-- id: 9 -->
    - [x] Implementar `mem_forensics.py` (Volatility Wrapper) <!-- id: 10 -->
    - [x] Implementar `main_defense.py` (Entry Point) <!-- id: 11 -->

## Fase 1: Desarrollo de Módulos (En Curso)

- [x] **Módulo Auditoría (ADB): Expansión** (`device_auditor.py`) <!-- id: 12 -->
    - [x] Implementar verificación de partición `/system` (dm-verity) <!-- id: 13 -->
    - [x] Implementar detección de montajes RW extraños <!-- id: 14 -->
    - [x] Implementar escaneo de permisos peligrosos en apps de usuario <!-- id: 15 -->

- [x] **Módulo C2 (Tráfico): Implementación** (`c2_hunter.py`) <!-- id: 16 -->
    - [x] Implementar parser de logs (Mock/CSV) <!-- id: 17 -->
    - [x] Implementar cálculo de Delta-T y análisis de Jitter <!-- id: 18 -->

- [x] **Módulo SIGINT (Red): Lógica** (`net_sentinel.py`) <!-- id: 19 -->
    - [x] Implementar decodificación simulada de PDU <!-- id: 20 -->
    - [x] Implementar detección de WAP Push URLs <!-- id: 21 -->

- [x] **Módulo Forense (Memoria): Integración** (`mem_forensics.py`) <!-- id: 22 -->
    - [x] Implementar wrapper para `vol.py` cross-platform <!-- id: 23 -->

## Fase 2: Integración Final (Completado)

- [x] **Integración y CLI Final** (`main_defense.py`) <!-- id: 24 -->
    - [x] Implementar gestión de Casos (Carpetas Evidence) <!-- id: 25 -->
    - [x] Unificar argumentos y salidas de módulos <!-- id: 26 -->

## Fase 3: Validación Red Team (Completado)

- [x] **Módulo Red Team (Simulación)** (`red_team.py`) <!-- id: 27 -->
    - [x] Implementar Escáner de Puertos (Recon) <!-- id: 28 -->
    - [x] Implementar Simulación de C2/Beaconing <!-- id: 29 -->
    - [x] Implementar Stress Test (Flood) <!-- id: 30 -->
    - [x] Integrar modo `verify` en CLI <!-- id: 31 -->
