# Registro de SIDs

| SID | Fichero | Protocolo | Descripción | Prioridad |
|---:|---|---|---|---:|
| 9001001 | ocs_ot_modbus.rules | Modbus | Write single coil | 2 |
| 9001002 | ocs_ot_modbus.rules | Modbus | Write single register | 2 |
| 9001003 | ocs_ot_modbus.rules | Modbus | Write multiple coils | 1 |
| 9001004 | ocs_ot_modbus.rules | Modbus | Write multiple registers | 1 |
| 9001005 | ocs_ot_modbus.rules | Modbus | Mask write register | 1 |
| 9001006 | ocs_ot_modbus.rules | Modbus | Read/write multiple registers | 1 |
| 9001007 | ocs_ot_modbus.rules | Modbus | Diagnostics | 2 |
| 9001008 | ocs_ot_modbus.rules | Modbus | Read device identification | 2 |
| 9001009 | ocs_ot_modbus.rules | Modbus | Broadcast write to unit 0 | 1 |
| 9001010 | ocs_ot_modbus.rules | Modbus | High-rate write behavior | 1 |
| 9001101 | ocs_ot_dnp3.rules | DNP3 | Operate | 1 |
| 9001102 | ocs_ot_dnp3.rules | DNP3 | Direct operate | 1 |
| 9001103 | ocs_ot_dnp3.rules | DNP3 | Direct operate no response | 1 |
| 9001104 | ocs_ot_dnp3.rules | DNP3 | Select-before-operate | 1 |
| 9001105 | ocs_ot_dnp3.rules | DNP3 | Cold restart | 1 |
| 9001106 | ocs_ot_dnp3.rules | DNP3 | Warm restart | 1 |
| 9001107 | ocs_ot_dnp3.rules | DNP3 | Write | 2 |
| 9001108 | ocs_ot_dnp3.rules | DNP3 | Device indicator anomaly | 2 |
| 9001201 | ocs_ot_cip_enip.rules | ENIP | ListIdentity | 2 |
| 9001202 | ocs_ot_cip_enip.rules | ENIP | RegisterSession | 3 |
| 9001203 | ocs_ot_cip_enip.rules | CIP | Reset service | 1 |
| 9001204 | ocs_ot_cip_enip.rules | CIP | SetAttributeSingle | 2 |
| 9001205 | ocs_ot_cip_enip.rules | CIP | SetAttributeAll | 1 |
| 9001206 | ocs_ot_cip_enip.rules | CIP | Non-zero response status | 2 |
| 9001301 | ocs_ot_iec104_mms_s7.rules | IEC104 | U-frame control | 2 |
| 9001302 | ocs_ot_iec104_mms_s7.rules | IEC104 | Single command | 1 |
| 9001303 | ocs_ot_iec104_mms_s7.rules | IEC104 | Double command | 1 |
| 9001304 | ocs_ot_iec104_mms_s7.rules | IEC104 | Setpoint normalized command | 1 |
| 9001305 | ocs_ot_iec104_mms_s7.rules | IEC104 | Interrogation command | 2 |
| 9001401 | ocs_ot_iec104_mms_s7.rules | MMS | GetNameList | 2 |
| 9001402 | ocs_ot_iec104_mms_s7.rules | MMS | Write | 1 |
| 9001403 | ocs_ot_iec104_mms_s7.rules | MMS | Initiate request | 3 |
| 9001451 | ocs_ot_iec104_mms_s7.rules | S7CommPlus | Explore | 2 |
| 9001452 | ocs_ot_iec104_mms_s7.rules | S7CommPlus | Request opcode | 3 |
| 9001501 | ocs_ot_cross_protocol.rules | Cross-protocol | SYN burst against OT services | 2 |
| 9001502 | ocs_ot_cross_protocol.rules | Cross-protocol | External access to OT services | 1 |
| 9001503 | ocs_ot_cross_protocol.rules | Modbus | Large Modbus payload | 2 |
| 9001504 | ocs_ot_cross_protocol.rules | Cross-protocol | Privileged source port to OT service | 3 |
