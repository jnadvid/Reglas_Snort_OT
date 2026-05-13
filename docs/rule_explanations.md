# Explicación detallada de reglas OCS OT Snort 3

## Criterios generales del paquete

Este paquete está diseñado para defensa en redes OT/ICS. Las reglas no buscan explotar dispositivos ni describir procedimientos ofensivos. Detectan señales de riesgo operacional: comandos de escritura, reinicios, operaciones de control, enumeración de dispositivos, accesos desde zonas no esperadas, ráfagas de tráfico y errores de controlador.

Todas las reglas usan SIDs locales en el rango `9001000-9001599`. En producción se recomienda ajustar cabeceras `any any -> any puerto` a variables reales de segmentación, por ejemplo `$OT_ENGINEERING`, `$OT_SUPERVISION`, `$OT_CONTROL`, `$IT_NET` y `$VENDOR_REMOTE`.

## Leyenda de severidad

| Prioridad | Interpretación | Acción recomendada |
|---:|---|---|
| 1 | Alto impacto potencial: escritura, reinicio, comando de control o acceso OT desde zona no autorizada | Revisar inmediatamente; candidata a bloqueo tras línea base |
| 2 | Reconocimiento, anomalía relevante o comportamiento que puede preceder impacto | Correlacionar con inventario, usuario y ventana de mantenimiento |
| 3 | Contexto operativo o evento de bajo impacto aislado | Usar para línea base, hunting y enriquecimiento |

## Modbus TCP: `rules/ocs_ot_modbus.rules`

### SID 9001001 - MODBUS write single coil command observed

**Qué detecta:** uso de `write_single_coil` hacia puerto TCP/502.

**Por qué importa:** una bobina suele representar salidas digitales o estados discretos. Un cambio no autorizado puede alterar actuadores, enclavamientos o señales lógicas.

**Lógica Snort:** tráfico TCP establecido hacia servidor Modbus; opción `modbus_func:write_single_coil`.

**Falsos positivos esperables:** HMI, SCADA o estación de ingeniería realizando operación legítima.

**Tuning recomendado:** limitar origen a `!$OT_ENGINEERING` o a subredes no autorizadas. En plantas donde las HMI escriben coils, convertirla en regla de política por origen/destino.

**Respuesta SOC:** validar origen, activo destino, usuario asociado, ventana de mantenimiento y valor escrito si está disponible en logs del PLC/SCADA.

### SID 9001002 - MODBUS write single register command observed

**Qué detecta:** escritura de un registro único Modbus.

**Por qué importa:** los registros pueden contener consignas, parámetros de proceso o configuración.

**Lógica Snort:** `modbus_func:write_single_register` en sesión establecida hacia puerto 502.

**Falsos positivos:** cambios legítimos de setpoint desde HMI o ingeniería.

**Tuning:** permitir maestros Modbus autorizados; alertar si el origen es IT, VPN, Wi-Fi, servidor no industrial o activo desconocido.

**Respuesta SOC:** comprobar si hubo cambio de consigna y si coincide con procedimiento operativo.

### SID 9001003 - MODBUS write multiple coils command observed

**Qué detecta:** escritura múltiple de bobinas.

**Por qué importa:** impacto más amplio que una escritura puntual; puede modificar múltiples salidas en una única transacción.

**Lógica Snort:** `modbus_func:write_multiple_coils`.

**Falsos positivos:** operaciones legítimas de batch o mantenimiento.

**Tuning:** priorizar alertas cuando el origen no sea maestro Modbus o cuando ocurra fuera de ventana autorizada.

**Respuesta SOC:** revisar si el patrón coincide con parada, arranque o cambio masivo de estado.

### SID 9001004 - MODBUS write multiple registers command observed

**Qué detecta:** escritura múltiple de registros.

**Por qué importa:** puede alterar bloques de parámetros, recetas o consignas de control.

**Lógica Snort:** `modbus_func:write_multiple_registers`.

**Falsos positivos:** carga de receta, puesta en marcha o mantenimiento programado.

**Tuning:** candidata a bloqueo si procede desde redes IT o desde cualquier origen no maestro.

**Respuesta SOC:** extraer pcap, identificar rango de registros, validar con ingeniería de planta.

### SID 9001005 - MODBUS mask write register command observed

**Qué detecta:** función de máscara de escritura sobre registro.

**Por qué importa:** permite modificar bits concretos sin sobrescribir todo el registro; puede ocultar cambios sutiles en estados o flags.

**Lógica Snort:** `modbus_func:mask_write_register`.

**Falsos positivos:** raros en muchas instalaciones; puede usarse por aplicaciones especializadas.

**Tuning:** alta criticidad por defecto; permitir solo si existe caso operacional documentado.

**Respuesta SOC:** revisar bit afectado y correlacionar con alarmas de proceso.

### SID 9001006 - MODBUS read/write multiple registers command observed

**Qué detecta:** función combinada de lectura y escritura de múltiples registros.

**Por qué importa:** combina obtención de estado con modificación en una sola operación, útil para cambios coordinados.

**Lógica Snort:** `modbus_func:write_and_read_multiple_registers`.

**Falsos positivos:** integraciones SCADA avanzadas.

**Tuning:** restringir por maestros autorizados y activos que realmente usen esta función.

**Respuesta SOC:** comparar con línea base de funciones Modbus por activo.

### SID 9001007 - MODBUS diagnostics function observed

**Qué detecta:** uso de función Modbus de diagnóstico.

**Por qué importa:** puede revelar estado del dispositivo, contadores o capacidades; también puede preceder acciones de impacto.

**Lógica Snort:** `modbus_func:diagnostics`.

**Falsos positivos:** herramientas de mantenimiento y pruebas.

**Tuning:** mantener en prioridad 2; elevar a prioridad 1 si el origen es externo, IT o no inventariado.

**Respuesta SOC:** confirmar si corresponde a mantenimiento y revisar acciones posteriores del mismo origen.

### SID 9001008 - MODBUS read device identification attempt

**Qué detecta:** lectura de identificación de dispositivo.

**Por qué importa:** expone fabricante, modelo, versión o información útil para fingerprinting.

**Lógica Snort:** `modbus_func:read_device_identification`.

**Falsos positivos:** inventario OT, herramientas de asset discovery autorizadas.

**Tuning:** permitir sensores de inventario y bloquear o alertar alto para redes no autorizadas.

**Respuesta SOC:** revisar si tras la enumeración aparecen escrituras o conexiones a otros protocolos OT.

### SID 9001009 - MODBUS write command to broadcast unit id 0

**Qué detecta:** escritura múltiple a `modbus_unit:0`, unidad de broadcast en muchos entornos Modbus.

**Por qué importa:** un comando broadcast puede afectar múltiples dispositivos o esclavos aguas abajo.

**Lógica Snort:** `modbus_unit:0` junto con `write_multiple_registers`.

**Falsos positivos:** poco frecuentes; algunos gateways usan unidad 0 de forma específica.

**Tuning:** revisar arquitectura antes de bloquear. Si no se usa Unit ID 0, convertir a `drop`/`block` tras pruebas.

**Respuesta SOC:** escalar inmediatamente a operación OT; comprobar cambios simultáneos en varios dispositivos.

### SID 9001010 - MODBUS high-rate write behavior from one source

**Qué detecta:** cinco escrituras múltiples de registros desde el mismo origen en diez segundos.

**Por qué importa:** puede indicar automatización no autorizada, error de integración, DoS lógico o manipulación rápida de proceso.

**Lógica Snort:** `modbus_func:write_multiple_registers` con `detection_filter:track by_src,count 5,seconds 10`.

**Falsos positivos:** sistemas de control que escriben bloques de receta rápidamente.

**Tuning:** ajustar `count` y `seconds` por planta. En redes lentas, bajar umbral; en batch industrial, subirlo.

**Respuesta SOC:** identificar si la ráfaga coincide con operación legítima; si no, aislar origen o bloquear sesión.

## DNP3: `rules/ocs_ot_dnp3.rules`

### SID 9001101 - DNP3 operate function observed

**Qué detecta:** comando `operate` hacia outstation DNP3.

**Por qué importa:** ejecuta operaciones de control sobre activos de campo.

**Lógica Snort:** `dnp3_func:operate` en sesión TCP/20000 hacia servidor.

**Falsos positivos:** maestro DNP3 realizando control legítimo.

**Tuning:** permitir solo maestros DNP3; alertar si aparece desde ingeniería, IT o proveedor remoto sin autorización.

**Respuesta SOC:** validar punto de control, operador y secuencia previa `select`.

### SID 9001102 - DNP3 direct operate function observed

**Qué detecta:** `direct_operate` sin patrón select-before-operate tradicional.

**Por qué importa:** puede ejecutar acciones directas con menor fricción operativa.

**Lógica Snort:** `dnp3_func:direct_operate`.

**Falsos positivos:** algunas arquitecturas usan direct operate por diseño.

**Tuning:** alta prioridad salvo que esté documentado por activo.

**Respuesta SOC:** revisar si el origen está autorizado y si hubo cambios físicos o alarmas.

### SID 9001103 - DNP3 direct operate no response function observed

**Qué detecta:** `direct_operate_nr`, operación directa sin respuesta.

**Por qué importa:** reduce visibilidad de confirmación a nivel de protocolo y puede dificultar trazabilidad.

**Lógica Snort:** `dnp3_func:direct_operate_nr`.

**Falsos positivos:** uso legítimo en enlaces específicos.

**Tuning:** considerar candidata a bloqueo en segmentos donde no se use.

**Respuesta SOC:** correlacionar con telemetría de proceso y logs del maestro.

### SID 9001104 - DNP3 select-before-operate activity observed

**Qué detecta:** comando `select`, primera fase de select-before-operate.

**Por qué importa:** puede ser precursor inmediato de una operación de control.

**Lógica Snort:** `dnp3_func:select`.

**Falsos positivos:** actividad normal de maestros.

**Tuning:** mantener como alerta contextual si procede de maestro; elevar si procede de origen no maestro.

**Respuesta SOC:** buscar `operate` posterior desde el mismo origen.

### SID 9001105 - DNP3 cold restart command observed

**Qué detecta:** reinicio frío de outstation.

**Por qué importa:** puede causar indisponibilidad o pérdida temporal de control/telemetría.

**Lógica Snort:** `dnp3_func:cold_restart`.

**Falsos positivos:** mantenimiento planificado.

**Tuning:** candidata fuerte a bloqueo fuera de ventanas de mantenimiento.

**Respuesta SOC:** escalar a operación; verificar continuidad del proceso y estado del equipo.

### SID 9001106 - DNP3 warm restart command observed

**Qué detecta:** reinicio caliente de outstation.

**Por qué importa:** menos disruptivo que cold restart, pero sigue afectando disponibilidad.

**Lógica Snort:** `dnp3_func:warm_restart`.

**Falsos positivos:** mantenimiento o recuperación legítima.

**Tuning:** bloquear si no existe uso documentado.

**Respuesta SOC:** revisar si aparece tras una enumeración o fallo de autenticación.

### SID 9001107 - DNP3 write function observed

**Qué detecta:** función `write` DNP3.

**Por qué importa:** puede modificar parámetros o estados en dispositivos de campo.

**Lógica Snort:** `dnp3_func:write`.

**Falsos positivos:** configuración legítima por maestro o ingeniería.

**Tuning:** permitir por activo y ventana; alertar por defecto.

**Respuesta SOC:** determinar objeto/grupo DNP3 si el pcap lo permite.

### SID 9001108 - DNP3 device indicator anomaly observed

**Qué detecta:** indicadores anómalos devueltos por outstation: `config_corrupt`, `event_buffer_overflow`, `need_time`.

**Por qué importa:** puede evidenciar degradación, pérdida de sincronía o problemas de integridad/configuración.

**Lógica Snort:** `flow:to_client` con `dnp3_ind`.

**Falsos positivos:** fallos reales no maliciosos del dispositivo.

**Tuning:** usar para salud OT y hunting; correlacionar con reinicios, cambios y pérdida de eventos.

**Respuesta SOC:** abrir incidencia operativa si se repite o afecta activos críticos.

## CIP/ENIP: `rules/ocs_ot_cip_enip.rules`

### SID 9001201 - ENIP ListIdentity discovery attempt

**Qué detecta:** comando EtherNet/IP `ListIdentity`.

**Por qué importa:** permite descubrir dispositivos, fabricante, producto y capacidades.

**Lógica Snort:** `enip_req` y `enip_command:99` hacia TCP/44818.

**Falsos positivos:** inventario OT, herramientas Rockwell/industrial discovery.

**Tuning:** permitir sensores de inventario; alertar alto desde IT, VPN o equipos no inventariados.

**Respuesta SOC:** buscar conexiones CIP posteriores desde el mismo origen.

### SID 9001202 - ENIP RegisterSession observed

**Qué detecta:** registro de sesión ENIP.

**Por qué importa:** es paso normal previo a comunicaciones CIP; por sí solo es contextual.

**Lógica Snort:** `enip_req` y `enip_command:101`.

**Falsos positivos:** muy común en comunicaciones legítimas.

**Tuning:** usar como telemetría para nuevos orígenes; no bloquear salvo políticas muy cerradas.

**Respuesta SOC:** correlacionar con `Reset`, `SetAttribute` o errores del controlador.

### SID 9001203 - CIP Reset service request observed

**Qué detecta:** servicio CIP `Reset`.

**Por qué importa:** puede reiniciar módulos o controladores, afectando disponibilidad.

**Lógica Snort:** `cip_req` y `cip_service:5`.

**Falsos positivos:** mantenimiento o cambios planificados.

**Tuning:** candidata a bloqueo fuera de estación de ingeniería autorizada.

**Respuesta SOC:** validar si el dispositivo destino cambió de estado o reinició comunicaciones.

### SID 9001204 - CIP SetAttributeSingle write request observed

**Qué detecta:** escritura de un atributo CIP individual.

**Por qué importa:** puede cambiar parámetros de objeto, configuración o comportamiento.

**Lógica Snort:** `cip_req` y `cip_service:16`.

**Falsos positivos:** software de ingeniería o HMI especializada.

**Tuning:** permitir estaciones de ingeniería; alertar desde cualquier otro origen.

**Respuesta SOC:** identificar clase/instancia/atributo si se puede extraer del pcap.

### SID 9001205 - CIP SetAttributeAll bulk write request observed

**Qué detecta:** escritura masiva de atributos CIP.

**Por qué importa:** más impacto potencial que `SetAttributeSingle` por modificar conjuntos de configuración.

**Lógica Snort:** `cip_req` y `cip_service:2`.

**Falsos positivos:** carga de configuración legítima.

**Tuning:** bloquear en redes donde no se realicen cambios de configuración desde tráfico monitorizado.

**Respuesta SOC:** escalar a ingeniería de control y preservar pcap.

### SID 9001206 - CIP non-zero response status from controller

**Qué detecta:** respuesta CIP con estado distinto de cero.

**Por qué importa:** indica error, rechazo, objeto no disponible o intento incorrecto; útil para detectar exploración o fallos de automatización.

**Lógica Snort:** `cip_rsp` y `cip_status:!0` en dirección servidor-cliente.

**Falsos positivos:** errores operativos normales o herramientas mal configuradas.

**Tuning:** mantener como anomalía; elevar si hay múltiples errores por origen.

**Respuesta SOC:** correlacionar con `ListIdentity`, `RegisterSession`, `SetAttribute` y actividad de ingeniería.

## IEC 60870-5-104, MMS y S7CommPlus: `rules/ocs_ot_iec104_mms_s7.rules`

### SID 9001301 - IEC104 unnumbered control function observed

**Qué detecta:** tramas IEC104 APCI tipo U.

**Por qué importa:** tramas de control como inicio/parada/test pueden afectar el estado de la comunicación.

**Lógica Snort:** `iec104_apci_type:U` hacia TCP/2404.

**Falsos positivos:** establecimiento o mantenimiento normal de sesión IEC104.

**Tuning:** usar como contexto; alertar alto si procede de origen no maestro.

**Respuesta SOC:** revisar frecuencia, origen y cambios de disponibilidad de RTU.

### SID 9001302 - IEC104 single command observed

**Qué detecta:** ASDU `C_SC_NA_1`, comando simple.

**Por qué importa:** puede activar/desactivar puntos digitales.

**Lógica Snort:** `iec104_apci_type:I` y `iec104_asdu_func:C_SC_NA_1`.

**Falsos positivos:** operación legítima por centro de control.

**Tuning:** permitir únicamente maestro IEC104; bloquear otros orígenes tras pruebas.

**Respuesta SOC:** verificar punto mandado y confirmación de ejecución.

### SID 9001303 - IEC104 double command observed

**Qué detecta:** ASDU `C_DC_NA_1`, comando doble.

**Por qué importa:** frecuente en maniobras críticas de equipos eléctricos, interruptores o estados dobles.

**Lógica Snort:** `iec104_asdu_func:C_DC_NA_1`.

**Falsos positivos:** telecontrol legítimo.

**Tuning:** alta criticidad; permitir solo rutas de control autorizadas.

**Respuesta SOC:** escalar si aparece fuera de procedimiento o desde activo no maestro.

### SID 9001304 - IEC104 set point normalized command observed

**Qué detecta:** ASDU `C_SE_NA_1`, consigna normalizada.

**Por qué importa:** modifica setpoints o valores analógicos de control.

**Lógica Snort:** `iec104_asdu_func:C_SE_NA_1`.

**Falsos positivos:** ajuste legítimo de consignas.

**Tuning:** correlacionar con operador, ventana y variable de proceso.

**Respuesta SOC:** confirmar cambio de setpoint y revisar impacto en proceso.

### SID 9001305 - IEC104 interrogation command observed

**Qué detecta:** ASDU `C_IC_NA_1`, interrogación general.

**Por qué importa:** usada para obtener estado del sistema; puede formar parte de reconocimiento.

**Lógica Snort:** `iec104_asdu_func:C_IC_NA_1`.

**Falsos positivos:** muy común al iniciar sesión o resincronizar.

**Tuning:** alertar por nuevos orígenes o tasa anómala; no bloquear por defecto.

**Respuesta SOC:** revisar si precede a comandos de control.

### SID 9001401 - MMS GetNameList enumeration attempt

**Qué detecta:** servicio MMS `get_name_list`.

**Por qué importa:** enumera objetos/nombres en entornos MMS/IEC 61850.

**Lógica Snort:** `mms_func:get_name_list` hacia TCP/102.

**Falsos positivos:** ingeniería, clientes MMS legítimos, herramientas de inventario.

**Tuning:** permitir clientes IEC 61850 conocidos.

**Respuesta SOC:** correlacionar con `mms_func:write` o cambios de configuración.

### SID 9001402 - MMS write service observed

**Qué detecta:** servicio MMS `write`.

**Por qué importa:** puede modificar datos o atributos expuestos por equipos IEC 61850/MMS.

**Lógica Snort:** `mms_func:write`.

**Falsos positivos:** operación o pruebas autorizadas.

**Tuning:** candidata a bloqueo fuera de estaciones autorizadas.

**Respuesta SOC:** identificar objeto escrito y validar con ingeniería eléctrica/automatización.

### SID 9001403 - MMS initiate request observed

**Qué detecta:** inicio de asociación/sesión MMS mediante patrón ASN.1 básico en `mms_data`.

**Por qué importa:** contextualiza nuevas sesiones MMS y posibles fases iniciales de enumeración.

**Lógica Snort:** `mms_data; content:"|A8|",depth 1`.

**Falsos positivos:** conexiones legítimas de clientes MMS.

**Tuning:** usar para línea base de clientes; no bloquear.

**Respuesta SOC:** revisar nuevos orígenes y actividad posterior.

### SID 9001451 - S7CommPlus explore function observed

**Qué detecta:** función de exploración en S7CommPlus.

**Por qué importa:** puede revelar estructura, objetos o capacidades de PLC Siemens modernos.

**Lógica Snort:** regla de servicio `alert s7commplus` con `s7commplus_func:explore`.

**Falsos positivos:** TIA Portal o ingeniería Siemens legítima.

**Tuning:** permitir estaciones de ingeniería; alertar desde cualquier otro activo.

**Respuesta SOC:** revisar si aparece antes de cambios de programa, transferencia o errores.

### SID 9001452 - S7CommPlus request opcode observed

**Qué detecta:** opcode de solicitud S7CommPlus.

**Por qué importa:** telemetría amplia de solicitudes; útil para línea base cuando se carece de visibilidad profunda.

**Lógica Snort:** `s7commplus_opcode:request`.

**Falsos positivos:** tráfico normal S7CommPlus.

**Tuning:** puede generar volumen. Activar en modo hunting o con restricciones de origen/destino.

**Respuesta SOC:** usar para identificar nuevos clientes o sesiones inesperadas.

## Heurísticas transversales: `rules/ocs_ot_cross_protocol.rules`

### SID 9001501 - multi-protocol TCP SYN burst against industrial services

**Qué detecta:** ráfaga de SYN hacia puertos industriales comunes `[102,502,2404,44818,20000]`.

**Por qué importa:** indica escaneo, descubrimiento, propagación o automatización no autorizada.

**Lógica Snort:** `flags:S`, `flow:stateless`, `detection_filter:track by_src,count 20,seconds 10`.

**Falsos positivos:** herramientas de inventario OT o escaneos autorizados.

**Tuning:** excluir sensores autorizados; ajustar umbral según tamaño de red.

**Respuesta SOC:** identificar origen, alcance de destinos y puertos tocados.

### SID 9001502 - industrial protocol access from external source to industrial service

**Qué detecta:** SYN desde `$EXTERNAL_NET` a `$HOME_NET` en servicios OT críticos.

**Por qué importa:** acceso directo desde zonas externas a OT suele violar segmentación.

**Lógica Snort:** cabecera con variables de red, `flags:S`, `ip_proto:tcp`.

**Falsos positivos:** variables mal definidas, NAT, túneles o proveedores autorizados.

**Tuning:** definir correctamente `$HOME_NET` y `$EXTERNAL_NET`. Añadir listas de proveedores si aplica.

**Respuesta SOC:** validar ruta, firewall, activo origen y si existe ticket de acceso remoto.

### SID 9001503 - Modbus payload on non-standard or unexpected session volume

**Qué detecta:** payload Modbus hacia puerto 502 con tamaño superior a 240 bytes.

**Por qué importa:** puede indicar solicitudes anómalas, escritura amplia, fuzzing o uso fuera de línea base.

**Lógica Snort:** `dsize:>240` en sesión establecida hacia puerto 502.

**Falsos positivos:** funciones legítimas con payload grande en algunos gateways.

**Tuning:** ajustar umbral por activo; convertir en regla por destino si ciertos PLC no deben recibir tramas grandes.

**Respuesta SOC:** conservar paquete y revisar función Modbus asociada.

### SID 9001504 - industrial service connection using unusual privileged source port

**Qué detecta:** conexión hacia servicios OT usando puerto origen privilegiado `:1023`.

**Por qué importa:** clientes industriales modernos suelen usar puertos efímeros altos; puertos privilegiados pueden indicar software específico, spoofing o tráfico anómalo.

**Lógica Snort:** cabecera `any :1023 -> any [102,502,2404,44818,20000]`, `flags:S`.

**Falsos positivos:** sistemas embebidos antiguos o herramientas específicas.

**Tuning:** línea base por activo; no bloquear sin validar.

**Respuesta SOC:** inventariar cliente y comprobar si el comportamiento es estable.
