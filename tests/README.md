# Pruebas

Coloca pcaps controlados en `examples/pcaps/` o usa rutas locales fuera del repositorio si contienen datos sensibles.

Ejemplo:

```bash
snort -q -c /etc/snort/snort.lua -r examples/pcaps/modbus_write.pcap -R rules/ocs_ot_modbus.rules -A alert_talos
```

No subir pcaps de clientes ni capturas con información sensible.
