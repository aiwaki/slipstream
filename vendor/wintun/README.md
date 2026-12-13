# Wintun Source Record

Slipstream does not build or sign a Windows kernel driver. This directory pins
the official Wintun 0.14.1 package that is being evaluated for the Windows
packet-adapter boundary.

No Wintun binary is vendored here. The [System Preview packager](../../scripts/windows-preview/build_system.py)
checks the exact archive recorded in `SOURCE.json`, the native DLL and the
license. It includes the original archive, unmodified `wintun.dll` and
`LICENSE.txt` alongside the foreground executable. The executable verifies
the package and Authenticode signer before activation. Only the permitted
Wintun API may be used.

The [foreground preview](../../crates/slipstream-windows-adapter/README.md#system-preview)
can create temporary public IPv4 routes on explicit administrator request.
It is separate from the service host, the disposable fixtures below and
production release qualification.

The source record is not permission to activate a production TUN adapter. A
feature-gated disposable-CI fixture may load only the already-admitted DLL,
create one uniquely named test adapter, start and end the minimum-size Wintun
session, and prove that closing its creation handle removes that exact adapter.
A separate disposable fixture terminates only an exact child-process handle
while its unique adapter and session remain live, then requires bounded absence
of that exact name. Neither fixture configures an address or route, deletes the
Wintun driver, inspects or changes DNS/proxy/PAC/VPN state, or enters the
production service host. Runtime route installation, packet-stack integration,
loop avoidance, activation/removal safety, and coexistence qualification remain
separate reviewed gates.
