# Native app web servers through Cloud

A native app can expose its own HTTP server to an authenticated Wendy operator.
Start the server on IPv4 loopback or all IPv4 interfaces, then register its port:

```c
#include "wendy_app_forward.h"

// After the app's HTTP server starts successfully:
if (!wendy_app_forward_register(8080)) {
    // Stop the server or report that forwarding could not be enabled.
}

// Before stopping or replacing that server:
wendy_app_forward_unregister(8080);
```

The header is exported by `wendy_com` (also available through
`wendy_native_api`). Registration lasts until the app unregisters it or the
device reboots. Unregistering closes existing forwarded connections. Up to four
ports can be registered; WendyCom port 5054 and mesh ingress 43022 are refused.
No ports are registered by default. This API does not publish WASM listeners
automatically or create a viewer: the native app supplies the page and data.

With compatible CLI and Lite firmware, an online enrolled board is reachable:

```sh
wendy cloud tunnel 8080:8080 --device my-lite-board
```

Open `http://127.0.0.1:8080` and keep the command running. Forwarding supports
TCP, including HTTP streaming and protocol upgrades, with four active
connections across the device. It uses the existing authenticated WendyCom
Cloud relay; no WendyOS gateway is needed. The command never updates firmware.

The socket backend is shared with Wendy Net app streams: `wendy_net_common`
provides the existing numeric-address connection, nonblocking I/O, and TCP
half-close operations. WendyCom adds its bounded wire protocol and native-port
admission; it does not start a second mesh or TLS stack. Native registration is
separate from the existing WASM guest listener registry because these servers
are owned by the native app, not by a WASM guest.

## Local verification

```sh
cmake -S components/wendy_com/tests -B /tmp/lite-com-tests
cmake --build /tmp/lite-com-tests
ctest --test-dir /tmp/lite-com-tests --output-on-failure
```

In the companion WendyOS checkout's `go` directory, set
`LITE_APP_FORWARD_FIXTURE=/tmp/lite-com-tests/app_forward_fixture` and run
`go test -race ./internal/cli/liteclient -run TestAppForward` to test the Go
client against this C implementation and a real local HTTP server. This checks
protocol interoperability; it does not claim ESP32 or real Cloud validation.
