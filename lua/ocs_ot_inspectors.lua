-- OCS OT Snort 3 inspector/binder example
-- Merge into snort.lua or load as a tweak. Adjust nets and ports to your environment.

-- Common industrial service inspectors
modbus = { }
dnp3 = { }
cpy = nil
cip = { }
iec104 = { }
mms = { }
s7commplus = { }

-- Wizard curses help Snort detect MMS and S7CommPlus services.
wizard = { curses = {'mms', 's7commplus'} }

-- Binder entries for common OT protocols.
binder =
{
    { when = { proto = 'tcp', ports = '502', role = 'server' }, use = { type = 'modbus' } },
    { when = { proto = 'tcp', ports = '20000', role = 'server' }, use = { type = 'dnp3' } },
    { when = { proto = 'tcp', ports = '44818', role = 'server' }, use = { type = 'cip' } },
    { when = { proto = 'udp', ports = '22222', role = 'server' }, use = { type = 'cip' } },
    { when = { proto = 'tcp', ports = '2404', role = 'server' }, use = { type = 'iec104' } },
    { when = { service = 'mms' }, use = { type = 'mms' } },
    { when = { service = 's7commplus' }, use = { type = 's7commplus' } },
    { use = { type = 'wizard' } }
}
