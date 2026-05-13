# OCS OT Snort 3 Rules Pack

Paquete defensivo de reglas Snort 3 para detección en redes OT/ICS. Cubre Modbus TCP, DNP3, CIP/ENIP, IEC 60870-5-104, MMS/IEC 61850, S7CommPlus y heurísticas transversales de escaneo/acceso a servicios industriales.

> Estado: paquete inicial. Debe validarse con la versión exacta de Snort 3 desplegada en el entorno antes de producción.

## Objetivos

- Detectar comandos industriales de alto impacto: escrituras, reinicios, operaciones directas y consignas.
- Detectar reconocimiento OT: identificación de dispositivos, enumeración de objetos y escaneo de puertos industriales.
- Generar una base versionable para GitHub con documentación, tuning, pruebas y CI.
- Facilitar integración con SIEM/SOAR mediante `sid`, `classtype`, `priority` y `metadata`.

## Estructura del repositorio

```text
ocs-ot-snort3-rules/
├── rules/                         # Reglas Snort 3 por familia OT
│   ├── ocs_ot_modbus.rules
│   ├── ocs_ot_dnp3.rules
│   ├── ocs_ot_cip_enip.rules
│   ├── ocs_ot_iec104_mms_s7.rules
│   └── ocs_ot_cross_protocol.rules
├── lua/                           # Ejemplos de inspectores, wizard, binder e includes IPS
│   ├── ocs_ot_inspectors.lua
│   └── ocs_ot_ips_include.lua
├── docs/
│   ├── rule_explanations.md       # Explicación regla por regla
│   ├── deployment_guide.md        # Instalación y operación
│   ├── tuning_guide.md            # Reducción de falsos positivos
│   ├── sid_registry.md            # Registro de SIDs locales
│   └── detection_model.md         # Modelo de detección y zonas OT
├── scripts/
│   └── validate_rules.sh          # Validación local con Snort
├── tests/
│   └── README.md                  # Cómo añadir pcaps de prueba
├── examples/pcaps/
│   └── .gitkeep                   # Directorio para muestras internas no públicas
├── .github/
│   ├── workflows/snort-validate.yml
│   └── ISSUE_TEMPLATE/
│       ├── false_positive.md
│       └── new_rule.md
├── CHANGELOG.md
├── CONTRIBUTING.md
├── LICENSE
└── README.md
```

## Instalación rápida

1. Copia las reglas en el directorio de reglas de Snort, por ejemplo:

```bash
sudo mkdir -p /opt/snort/rules
sudo cp rules/*.rules /opt/snort/rules/
```

2. Fusiona `lua/ocs_ot_inspectors.lua` en tu `snort.lua` o carga los bloques equivalentes en tu configuración.

3. Incluye reglas individualmente con `-R` durante pruebas:

```bash
snort -c /etc/snort/snort.lua -T -R /opt/snort/rules/ocs_ot_modbus.rules
```

4. Para pruebas contra pcap:

```bash
snort -q -c /etc/snort/snort.lua -r traffic.pcap -R /opt/snort/rules/ocs_ot_modbus.rules -A alert_fast
```

## Regla de oro de despliegue

Primero alerta. Después bloqueo selectivo. En OT, una regla técnicamente correcta puede interrumpir operación si se convierte a `drop` o `block` sin línea base, inventario y aprobación de ingeniería.

## Documentación principal

- [`docs/rule_explanations.md`](docs/rule_explanations.md): qué hace cada regla, lógica, falsos positivos, tuning y respuesta SOC.
- [`docs/deployment_guide.md`](docs/deployment_guide.md): cómo desplegar, validar y operar el paquete.
- [`docs/tuning_guide.md`](docs/tuning_guide.md): cómo adaptar el paquete a una planta real.
- [`docs/sid_registry.md`](docs/sid_registry.md): mapa de SIDs.
- [`docs/detection_model.md`](docs/detection_model.md): modelo conceptual de detección.

## Compatibilidad

El paquete está orientado a Snort 3 y a sus inspectores/protocol options industriales. Algunos nombres simbólicos de opciones o funciones pueden variar según versión de Snort 3. Si una regla no valida, ejecutar:

```bash
snort --help-module modbus
snort --help-module dnp3
snort --help-module cip
snort --help-module iec104
snort --help-module mms
snort --help-module s7commplus
```

Después, ajustar el nombre simbólico o sustituirlo por el código numérico soportado por esa versión.
