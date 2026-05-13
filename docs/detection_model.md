# Modelo de detección OT

## Hipótesis cubiertas

1. Un origen no autorizado intenta descubrir activos industriales.
2. Una estación comprometida emite comandos de escritura o control.
3. Un atacante o herramienta defectuosa reinicia dispositivos o provoca degradación.
4. Un sensor observa errores de controlador tras intentos de interacción no válidos.
5. Un actor cruza zonas y accede a puertos industriales desde redes no permitidas.

## Protocolos y puertos base

| Protocolo | Puerto habitual | Activos típicos |
|---|---:|---|
| Modbus TCP | 502 | PLC, RTU, gateways |
| DNP3 TCP | 20000 | Outstations, RTU, telecontrol |
| EtherNet/IP / CIP | 44818/TCP, 22222/UDP | PLC, I/O, variadores |
| IEC 60870-5-104 | 2404 | RTU, centros de control |
| MMS / IEC 61850 | 102 | IED, relés, subestaciones |
| S7CommPlus | detectado por servicio | PLC Siemens modernos |

## Matriz de intenciones

| Intención | Señales | Reglas |
|---|---|---|
| Discovery | identificación, enumeración, interrogación, SYN burst | 9001008, 9001201, 9001305, 9001401, 9001451, 9001501 |
| Manipulación | escrituras, setpoints, comandos | 9001001-9001006, 9001101-9001104, 9001204-9001205, 9001302-9001304, 9001402 |
| Indisponibilidad | reinicios, reset, ráfagas | 9001010, 9001105-9001106, 9001203 |
| Anomalía/diagnóstico | indicadores de error, estados no cero | 9001007, 9001108, 9001206, 9001503 |
| Violación de segmentación | acceso externo, puertos fuente inusuales | 9001502, 9001504 |

## Correlaciones recomendadas

- Discovery seguido de escritura en menos de 15 minutos.
- RegisterSession seguido de CIP Reset o SetAttribute.
- DNP3 select seguido de operate desde origen no maestro.
- IEC104 interrogation seguido de command desde origen no maestro.
- Varios protocolos OT tocados por el mismo origen.
- Indicadores de error posteriores a comandos no autorizados.
