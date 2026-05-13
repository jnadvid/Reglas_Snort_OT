# Guía de tuning

## Zonas recomendadas

```snort
var OT_CONTROL [10.10.20.0/24,10.10.21.0/24]
var OT_SUPERVISION [10.10.10.0/24]
var OT_ENGINEERING [10.10.30.0/24]
var IT_NET [10.0.0.0/8]
var VENDOR_REMOTE [172.16.50.0/24]
```

## Transformación de cabeceras

Regla genérica entregada:

```snort
alert tcp any any -> any 502 (...)
```

Versión de producción:

```snort
alert tcp !$OT_ENGINEERING any -> $OT_CONTROL 502 (...)
```

## Estrategia por tipo de regla

| Tipo | Ejemplos | Acción |
|---|---|---|
| Discovery | ListIdentity, Read Device Identification, GetNameList, IEC104 interrogation | Alertar y correlacionar |
| Escritura | Modbus write, MMS write, CIP SetAttribute, IEC104 setpoint | Alta prioridad; posible bloqueo por origen |
| Reinicio/DoS lógico | DNP3 restart, CIP Reset, ráfagas de escritura | Alta prioridad; candidata a bloqueo |
| Salud/error | CIP non-zero status, DNP3 indicators | Correlación y mantenimiento |
| Escaneo | SYN burst multi-protocolo | Investigar origen y alcance |

## Reglas ruidosas por diseño

- `9001202 ENIP RegisterSession`: normal en redes CIP.
- `9001301 IEC104 U-frame`: normal durante control de sesión.
- `9001305 IEC104 interrogation`: común al inicio o resincronización.
- `9001452 S7CommPlus request opcode`: muy amplia; usar en hunting.

## Reglas críticas por diseño

- `9001009 Modbus broadcast write`.
- `9001105/9001106 DNP3 restart`.
- `9001203 CIP Reset`.
- `9001302/9001303 IEC104 commands`.
- `9001402 MMS write`.

## Ajuste de `detection_filter`

Valores entregados:

```snort
detection_filter:track by_src,count 5,seconds 10;
detection_filter:track by_src,count 20,seconds 10;
```

Ajuste recomendado:

- Planta pequeña: bajar `count` para ver escaneos lentos.
- Planta grande: subir `count` para reducir ruido.
- Sensores de inventario: excluir por cabecera o suppress en SIEM.

## Gestión de falsos positivos

No eliminar reglas críticas sin documentar. Preferir:

1. restringir cabecera por zona;
2. crear allowlist por origen;
3. ajustar umbral;
4. bajar prioridad;
5. como última opción, desactivar regla.
