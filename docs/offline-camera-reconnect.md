# Offline camera reconnects

A camera can answer pings after a Wi-Fi outage and still refuse a new SensorLink session. On an enrolled ESP32-S3 camera, the firmware console showed this sequence during a direct LAN reconnect:

```text
TLS peer failed at DNS (timestamp.sigstore.dev:443, ...)
accepted identity failed at trusted clock: ...
PKI LAN authentication failed
```

When the firmware needs fresh signed time to validate a direct LAN connection, it contacts the timestamp authority selected at enrollment. An existing stream can hide this dependency until the receiver reconnects. A TCP reset alone has several possible causes. Correlate the receiver's retry with the camera console before attributing an outage to signed time.

## Camera access over Wendy Net today

An enrolled camera with Wendy Net participation and a verified route to the receiver can serve its camera channel over an authenticated mesh connection while the public timestamp service is unreachable. The receiver must already have a usable operator identity for the tenant. Inspect the discovered `mesh://` selector and the camera's published channels:

```sh
wendy discover --type mesh --timeout 5s --json
wendy device camera list --device "$CAMERA_MESH_SELECTOR"
wendy device camera view --device "$CAMERA_MESH_SELECTOR" --id "$CAMERA_CHANNEL"
```

The USB connection used for diagnosis may stay physically connected. Select the mesh URI to exercise network authentication. See [Wendy Net clock and announcement lifetime](wendy-net.md#clock-and-announcement-lifetime) for the mesh trust model.

## Proposed gateway behavior

For a gateway that must operate with no public timestamp service, support selecting the authenticated Wendy Net route for a saved SensorLink pairing. Persist the source principal, channel allowlist and chosen transport. On reconnect, resolve a current route to that principal, verify the endpoint identity and subscribe only to the saved channel. Reuse the same published camera binding so the application reading it can keep its existing configuration. If the route expires or the peer fails authentication, close the source and retry. This needs a gateway integration test with a device identity and its sensor-only permissions. An operator CLI session exercises a different role.

## Deployments that require direct LAN

Provision a site-local HTTPS RFC 3161 timestamp service reachable on the camera LAN, with an accurate clock and a dedicated timestamp-signing identity. Supply its URL and the approved signing and HTTPS trust bundles during [device enrollment](cloud-enrollment.md#enroll). The HTTPS bundle must still trust the deployment's existing services. A DNS alias alone cannot make a different signer trusted.

For an existing board enrolled against a public authority, migrating that trust in place is a separate change. A proposed provisioning operation should require deployment authorization, validate the new endpoint and a fresh signed response before committing, preserve the enrolled identity and rollback floor, and leave the previous working configuration recoverable on power loss. A local signer and migrated direct LAN pairing have yet to be hardware-qualified here.

## Reconnect check

With the camera on the network under test, run the following from this repository. Use Python 3, FFmpeg and a Wendy CLI with mesh camera support. Confirm independently that the camera cannot reach its configured public timestamp authority during an offline test.

```sh
python3 tests/hardware/camera_reconnect.py --device "$CAMERA_MESH_SELECTOR" --channel "$CAMERA_CHANNEL"
```

The check opens two successive CLI subscriptions and closes each before opening the next. Each must deliver six decodable frames with at least two different pixel hashes. The second must contain an image absent from the first. Images remain in process memory. This exercises application-session reconnect on the running board. Gateway recovery after a radio disconnect and first connection after a cold boot need separate tests. For direct LAN qualification, repeat the same check with the enrolled LAN selector and the site-local authority, then verify changing images through the gateway's normal application endpoint.
