# Guía de despliegue

## 1. Requisitos

- Snort 3 instalado y validado con `snort -V`.
- DAQ configurado para modo pasivo o inline.
- Variables de red definidas: `$HOME_NET`, `$EXTERNAL_NET` y, preferiblemente, variables específicas OT.
- Inventario mínimo de maestros, HMIs, SCADA, estaciones de ingeniería, PLCs, RTUs, IEDs y gateways.

## 2. Activar inspectores OT

Revisar `lua/ocs_ot_inspectors.lua`. El fichero incluye inspectores para Modbus, DNP3, CIP, IEC104, MMS y S7CommPlus, además de `wizard` y `binder` para asociar puertos/servicios a inspectores.

Recomendación: fusionar el contenido en `snort.lua` principal en vez de cargarlo sin revisión.

## 3. Validación sintáctica

Validar cada familia por separado:

```bash
./scripts/validate_rules.sh /etc/snort/snort.lua rules/ocs_ot_modbus.rules
./scripts/validate_rules.sh /etc/snort/snort.lua rules/ocs_ot_dnp3.rules
./scripts/validate_rules.sh /etc/snort/snort.lua rules/ocs_ot_cip_enip.rules
./scripts/validate_rules.sh /etc/snort/snort.lua rules/ocs_ot_iec104_mms_s7.rules
./scripts/validate_rules.sh /etc/snort/snort.lua rules/ocs_ot_cross_protocol.rules
```

Si falla una opción, consultar módulos con `snort --help-module <modulo>` y ajustar la sintaxis a la versión instalada.

## 4. Prueba con tráfico histórico

Ejecutar contra pcaps representativos:

```bash
snort -q -c /etc/snort/snort.lua -r examples/pcaps/planta_linea_base.pcap -R rules/ocs_ot_modbus.rules -A alert_json --lua "alert_json = {fields = 'timestamp pkt_num proto service src_ap dst_ap rule action msg class'}"
```

Medir:

- Eventos por regla.
- Eventos por origen.
- Eventos por activo crítico.
- Eventos fuera de ventanas de mantenimiento.
- Reglas con ruido permanente.

## 5. Paso a producción pasiva

Fase recomendada: 7-14 días en modo `alert`.

Durante esta fase:

- Crear allowlists de maestros y estaciones de ingeniería.
- Identificar funciones industriales usadas normalmente por cada activo.
- Separar comportamiento normal, mantenimiento y anomalías reales.
- Documentar excepciones en `docs/tuning_guide.md` o en un fichero interno no público.

## 6. Candidatas a bloqueo

Solo tras línea base y aprobación operacional:

- Modbus: `write_multiple_registers`, `mask_write_register`, broadcast unit ID 0.
- DNP3: `cold_restart`, `warm_restart`, `direct_operate_nr`.
- CIP: `Reset`, `SetAttributeAll`.
- IEC104: `C_SC_NA_1`, `C_DC_NA_1`, `C_SE_NA_1` desde origen no maestro.
- MMS: `write` desde origen no autorizado.

## 7. Operación SOC

Campos mínimos a enviar al SIEM:

- timestamp
- src/dst IP y puerto
- sid/rev
- msg
- classtype
- priority
- metadata
- service/protocol

Playbook mínimo:

1. Confirmar si el origen está inventariado.
2. Confirmar si el destino es activo crítico.
3. Revisar ventana de mantenimiento.
4. Buscar actividad previa: discovery, register session, select, get_name_list.
5. Buscar actividad posterior: error, reinicio, pérdida de comunicación, cambio de proceso.
6. Escalar a ingeniería si hay comandos de control o escritura.
