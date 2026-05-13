-- OCS OT rules include block for Snort 3
-- Put this inside your ips.rules block or include these files from your main snort.lua.
ips = ips or { }
ips.rules = [[
include /opt/snort/rules/ocs_ot_modbus.rules
include /opt/snort/rules/ocs_ot_dnp3.rules
include /opt/snort/rules/ocs_ot_cip_enip.rules
include /opt/snort/rules/ocs_ot_iec104_mms_s7.rules
include /opt/snort/rules/ocs_ot_cross_protocol.rules
]]
