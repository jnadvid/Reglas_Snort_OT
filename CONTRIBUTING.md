# Contribución

## Convenciones de reglas

- Usar SIDs locales del rango reservado para este paquete.
- Incrementar `rev` en cada modificación funcional.
- Mantener `msg` claro y orientado a SOC.
- Incluir `classtype`, `priority` y `metadata`.
- Añadir explicación de la regla en `docs/rule_explanations.md`.
- Añadir entrada en `docs/sid_registry.md`.
- Validar con `snort -T` antes de abrir PR.

## Flujo de PR

1. Crear rama: `feature/protocolo-sid-descripcion`.
2. Añadir regla y documentación.
3. Ejecutar validación local.
4. Adjuntar pcap sintético o evidencia controlada si existe.
5. Documentar falsos positivos esperados.

## Requisitos de aceptación

- La regla compila en Snort 3 objetivo.
- Tiene tuning documentado.
- No duplica una regla existente.
- No contiene datos sensibles de clientes.
