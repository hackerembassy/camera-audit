# Frigate camera access audit

`camera-audit` records who accesses Frigate and which clients consume its bundled go2rtc streams. It also publishes state-only Home Assistant MQTT sensors so people in camera-equipped rooms can be warned when an unexpected viewer connects.

## What it observes

- Authenticated Frigate activity from the trusted Authentik username header. A rolling session retains its original start time and updates `last_seen_at` on every request.
- MSE and jsmpeg WebSocket lifetimes at the Frigate gateway.
- WebRTC signaling correlated with go2rtc consumer sessions.
- go2rtc's current consumer inventory from `/api/streams`; `/api/streams.dot`, the source for `/net.html`, is credential-sanitized and rendered on the audit dashboard with go2rtc's vis-network approach.
- Frigate and Home Assistant `latest.jpg` refreshes as renewable 75-second live-view leases. Repeated smart-streaming frames become one audit session rather than one row per image.
- Historical recording playback through Frigate's timestamp, hour, event, and review VOD/clip routes as renewable `recording_playback` sessions. The camera is recorded when it is present in the URL; event and review IDs are retained in the event details when Frigate's URL does not expose the camera.
- Recording export requests, including one `recording_export_requested` event per item in a batch. Camera, time range, and the explicitly assigned export friendly name are retained; case descriptions, custom FFmpeg arguments, and opaque client IDs are not logged. Request bodies are inspected up to 1 MiB and restored byte-for-byte before proxying.
- Completed export MP4 and export-case ZIP downloads as `recording_export_download`, plus direct `/recordings/...` MP4 access as `recording_download`. For Frigate-standard MP4 names, the camera is inferred from the filename and the friendly name is resolved through Frigate's authenticated export metadata API. Lookups are cached for five minutes, and failure never blocks the download. Repeated range requests for the same resource renew one audit lease.
- Downloads of the audit CSV itself as `audit_export_download`, including an optional camera scope.
- Birdseye as a `birdseye_live` composite view. The gateway observes Frigate's proxied `/ws` `birdseye_layout` messages and activates only the room sensors for cameras currently present in the composite.

Viewing leases, identity correlation, and recording notifications begin only after a successful upstream response (including WebSocket upgrades). Rejected requests and upstream connection failures are retained as closed `*_failed` events with an HTTP status in their details; they do not activate privacy alerts or Telegram notifications. HEAD requests do not create viewing leases. A successful download response indicates accepted access, not proof that every byte reached the client.

Historical recording playback, export creation, and downloads are audited but do not activate privacy alerts. Recording start/end Unix values are rendered as compact, minute-level local ranges in the dashboard and Telegram; raw stored values and history JSON remain unchanged. Review thumbnails and event snapshots remain non-alerting.

Optional Telegram notifications cover recording playback, export requests, export downloads, direct recording downloads, and prolonged MQTT outages. The first recording action sends a formatted message immediately. Further recording actions during the configurable window edit and extend that message; segment refreshes only renew an existing playback lease. An MQTT outage lasting at least one minute sends one standalone warning and re-arms only after MQTT reconnects.

## Identity limits

Frigate browser requests passing through Authentik have an exact username. WebRTC media bypasses the HTTP gateway after signaling, so its go2rtc session is marked `correlated`. Signaling and media may arrive through different Home Assistant or container-network addresses; the daemon may correlate them by camera and an exact, unambiguous browser user agent. An interactive browser with no forwarded username is recorded as an inferred `Browser viewer`, not as a backend service, but the daemon does not invent an individual identity. The standard Home Assistant Frigate integration itself calls Frigate using shared backend credentials and is still recorded as the `Home Assistant` service.

## Screenshots

![Dashboard web page "live" showing a list of cameras with their status, either clear or viewed now](https://github.com/hackerembassy/camera-audit/blob/main/docs/live.png?raw=true)

![Dashboard web page showing a list of CCTV recording playback events with timestamps, camera name, time period and actor username](https://github.com/hackerembassy/camera-audit/blob/main/docs/history.png?raw=true)

![Home Assistant screenshot with a list of cameras mirroring the live camera status dashboard](https://github.com/hackerembassy/camera-audit/blob/main/docs/hass.png)

![Telegram audit message with a summary of recent CCTV recordings playback events. Contains multiple timestamps including accessed recordings time range, camera names and a username of the actor](https://github.com/hackerembassy/camera-audit/blob/main/docs/telegram.png?raw=true)

## Deployment

1. Copy `config.example.yaml` to `config.yaml` and replace networks, camera names, and exclusion rules.
2. Add the service from `compose.example.yaml` to the Docker network that contains Frigate. See example for full compose at `compose.with-frigate.example.yaml`.
   The audit container connects directly to the bundled go2rtc API at `http://frigate:1984`; no host port publication is needed when both containers share a Docker network.
3. Protect the go2rtc API with HTTP Basic authentication. For bundled go2rtc, add this under Frigate's top-level `go2rtc` configuration, using secrets appropriate to your deployment:

   ```yaml
   go2rtc:
     api:
       username: camera-audit
       password: a-long-random-secret
   ```

   Set the same values in `CAMERA_AUDIT_GO2RTC_USERNAME` and `CAMERA_AUDIT_GO2RTC_PASSWORD`. The daemon authenticates both `/api/streams` and `/api/streams.dot`; credentials are not stored in SQLite or emitted in logs. Leave go2rtc's `local_auth` at its default `false` for bundled Frigate: Frigate's own health check and nginx proxy call go2rtc over loopback without credentials, while a separate audit container is still authenticated because it is not a loopback client.
4. Change the Authentik proxy provider upstream from Frigate to `http://camera-audit:8080`.
5. Ensure Authentik sends both username and group/role headers, and set `trusted_proxies` to the actual outpost/proxy CIDR. Requests from other networks cannot use identity headers or access `/audit/`. Configure Frigate's `proxy.header_map`, `role_map`, and separator to translate those headers into `remote-user` and `remote-role`.
6. Set `frigate_url: https://frigate:8971` when Frigate's default TLS is enabled. Port 8971 is required for Frigate to enforce admin, viewer, and camera-limited custom roles; port 5000 deliberately ignores those roles and grants anonymous admin-equivalent access. For Frigate's generated self-signed certificate, explicitly enable `frigate_tls_insecure_skip_verify` only on the private Docker network. Prefer a valid certificate, optionally using `frigate_tls_ca_file` and `frigate_tls_server_name`.
7. Set `proxy.auth_secret` in Frigate and provide the same value as `CAMERA_AUDIT_FRIGATE_PROXY_SECRET` so Frigate accepts mapped identity headers only from this gateway.
8. To expose constrained Frigate access to Home Assistant, enable `home_assistant_ingress` and create a dedicated virtual host on your TLS reverse proxy. Route that host directly to camera-audit's machine ingress, not to the Authentik outpost. The compose examples default to `127.0.0.1:18080`; when the TLS proxy is on another host, set `CAMERA_AUDIT_HA_BIND_ADDRESS` to camera-audit's private or VPN interface address and allow TCP port `18080` from only the reverse-proxy host in the camera-audit host firewall. Prefer a WireGuard/Tailscale address or TLS re-encryption when that backend crosses an untrusted network. If the TLS proxy is another container on the same host, attach it to the same Docker network and route directly to `http://camera-audit:8080` instead. Allowlist Home Assistant's exact IP at the TLS proxy and camera-audit. Enter the dedicated URL and configured ingress username/password in the stock Frigate integration. Disable its Media Browser and notification proxy options. The gateway proxies configuration, statistics, current snapshots, and live signaling; it returns empty event/review/recording lists and blocks historical media and HTTP mutations. Its RTSP sessions on port 8554 are still discovered through go2rtc and that port must be restricted separately.
9. Keep Frigate ports 5000, 8971, and go2rtc port 1984 off the host network. Port 1984 must be reachable from the audit container, but should not be published to an untrusted LAN because the go2rtc API is powerful. Restrict RTSP 8554 to known service networks; expose WebRTC 8555 only where required.
10. Import `home-assistant/privacy-alert-blueprint.yaml`, select each camera's discovered binary sensor, and configure the speaker/light/notification action for its room.

The live overview is at `/audit/`; it updates current consumers, privacy state, active users, and the sanitized go2rtc connection graph every five seconds while visible. Historical Frigate, recording, and go2rtc activity lives separately at `/audit/history`, with sticky section navigation, independent older/newer pagination for each table, manual refresh, and a slower 30-second automatic refresh. Both pages are available to any user authenticated by Authentik. Current consumers are ordered by their locally observed connection start, then deterministic camera/connection tie-breakers, because go2rtc does not expose a connection-start timestamp. The separate history tables prevent reconnect churn and recording segment requests from crowding other activity out of view. Active history rows say `live`; the current-consumer table still shows the exact most recent successful observation from memory. Retention preserves open sessions until they close. SQLite automatically normalizes older timestamps to fixed-width UTC values on startup so ordering preserves subsecond precision. SQLite checkpoints all open streams in one transaction every five minutes and writes their final observation again at disconnect or graceful shutdown. Unknown and unsuppressed go2rtc rows include their user agent to help classify them. History APIs are ordered by `last_seen_at` and use opaque cursor tokens exposed in `X-Next-Cursor` and the standard `Link` response header. The CSV export contains all matching events by default; `type`, `camera`, `limit`, and `cursor` request the same bounded pages as JSON history. Set `timezone` to an IANA name such as `Asia/Yerevan` to render display-oriented API data and CSV timestamps in local time with an explicit UTC offset. SQLite and the raw current/history JSON APIs remain UTC. The timezone database is embedded in the binary, so this also works in the distroless container. Health endpoints are `/healthz` and `/readyz`.

The daemon strips Authentik/forward-auth identity headers and forwarded client addresses from any request that does not originate in `trusted_proxies`. Authentik itself must also overwrite, rather than append to, identity headers received from browsers.

### Constrained Home Assistant ingress

The stock Frigate integration does not use HTTP Basic authentication. Its username/password fields call `POST /api/login`, read the `frigate_token` cookie, and use that value as a Bearer token. The optional Home Assistant ingress implements that protocol locally so Frigate's proxy authentication can remain enabled for browser users.

This is a second route to the same `camera-audit` listener, not a second Authentik application. The human hostname follows `browser -> Authentik outpost -> camera-audit`, while the machine hostname follows `Home Assistant -> TLS reverse proxy -> camera-audit`. The compose examples publish port `18080` on loopback by default. For a reverse proxy on another host, set `CAMERA_AUDIT_HA_BIND_ADDRESS` to a private or VPN interface—not `0.0.0.0`—and restrict that port to the proxy host with a firewall. The reverse proxy must overwrite `X-Forwarded-For` with Home Assistant's source address; list the proxy host under `home_assistant_ingress.trusted_proxies` and Home Assistant under `home_assistant_ingress.allowed_clients`.

Requests are accepted only on the configured hostname and from an allowed client address, either directly or through a separately trusted ingress proxy. The ingress proxy must overwrite rather than append client-supplied `X-Forwarded-For`. A valid token is also required. Before proxying, camera-audit removes all caller-supplied identity, forwarding, cookie, authorization, and proxy-secret headers and injects the fixed Home Assistant user, role, and daemon-owned Frigate proxy secret.

Home Assistant can read `/api/config`, `/api/stats`, `/api/version`, current `latest.jpg` images, PTZ metadata, and the supported MSE/jsmpeg/WebRTC signaling routes. Event, review, and recording collection endpoints return an empty JSON list so the integration and companion card show no history. Individual events, snapshots, clips, VOD, recordings, and exports are hidden; HTTP mutations are forbidden. Configure Frigate's `proxy.header_map` for the ingress headers and assign `upstream_role` to a read-only custom role containing only the intended cameras.

All proxied viewing is intentionally audited as the shared `Home Assistant` service because the integration does not forward the initiating HA user. Camera enablement, detection, motion, recording, snapshot, and PTZ controls use MQTT directly and therefore remain in Home Assistant's own permission, context, recorder, and logbook boundary. The stock integration also republishes live Frigate event/review MQTT messages to HA clients; the HTTP history restriction cannot suppress that separate path.

### Birdseye layout

Frigate's `/live/jsmpeg/birdseye` or go2rtc request identifies the viewer and the composite stream. Its separate `/ws` control channel publishes `birdseye_layout` JSON keyed by the physical cameras currently rendered. The gateway relays all WebSocket messages unchanged, inspects only server-to-client text messages with that exact topic, and does not persist or log unrelated payloads.

`birdseye_cameras` is optional fallback data. It is used only while no active proxied control WebSocket has supplied a layout—for example with an older Frigate version or a direct RTSP Birdseye client that never opens Frigate's control socket. Leave it empty when all Birdseye viewing goes through the Frigate UI. The current layout and whether it came from `websocket`, `fallback`, or is `unavailable` are exposed by `/audit/api/v1/current`.

## Exclusions

Rules are evaluated in order and can match stream glob, remote CIDR, protocol, and user-agent regular expression. An excluded connection is still written to history with the matching rule, but it does not activate MQTT privacy state. Producers such as camera and doorbell sources are never counted because only go2rtc `consumers` are audited. When no rule matches, a go2rtc NUT input pipe is classified as an internal FFmpeg service when the inventory has a matching producer source or an unopened producer's configured URL; the producer can use any output transport. The supported `audio=auto` rewrites and aliases with the same consumer ID are recognized. If a plausible pipe has no matching producer, it remains an unknown audit event and privacy waits up to 10 seconds for evidence. It alerts at expiry, or when it disappears unconfirmed; the existing privacy clear delay applies after a short-lived alert. Polling interruptions do not reset the deadline, and intervals on either side of an outage remain separate. A pipe confirmed during its verification window updates the corresponding pending history to identify the internal service. Other unknown consumers alert immediately.

The graph keeps the connection topology and labels but removes all node tooltips, because go2rtc includes source URLs and other potentially secret values in them. Unexpected DOT formats are rejected rather than exposed. If fetching or sanitizing fails, the graph is cleared and the graph endpoint reports unavailable until it recovers.

Home Assistant is not excluded by default: viewing through HA should warn the room even though the individual HA user cannot be identified.

## MQTT behavior

For each observed camera, MQTT Discovery creates an occupancy-class binary sensor named `<camera> external viewer active`. Only `ON`, `OFF`, and availability are published—never usernames, IP addresses, or counts. State turns on immediately, except for the bounded FFmpeg startup check described above, and clears after 30 uninterrupted seconds without an unsuppressed viewer. The blueprint triggers only on a real `off` to `on` transition.

Set `stream_cameras` to map each go2rtc stream to its physical Frigate camera or cameras. For example, if Frigate's `cameras.doorbell.live.streams` lists `doorbell` and `doorbell_sub`, configure:

```yaml
stream_cameras:
  doorbell: [doorbell]
  doorbell_sub: [doorbell]
  shared_entrance: [front_door, driveway]
```

This mapping is explicit and is not fetched from Frigate; keep it in sync with Frigate's configuration and restart the daemon after changes. Unmapped streams retain their own privacy sensors. Activity on any mapped stream turns on all its physical camera sensors, and a sensor remains on until all mapped activity clears. Birdseye's camera layout already contains physical camera names and is not remapped. Audit sessions and history retain their original stream names. Existing Home Assistant automations that use substream sensors should be updated to use the mapped physical camera sensor.

Viewer states are retained so Home Assistant recovers promptly after its own restart. An ordered background worker delivers MQTT updates and reconciles reconnect replay with the latest state; broker delays do not block consumer polling. On every daemon MQTT connection, `camera-audit` subscribes to `<topic_prefix>/+/viewer`, clears retained `ON` values that are not active in the current process, and then republishes current state. A graceful shutdown also publishes `OFF` for every known camera before marking the device offline. The MQTT account therefore needs subscribe permission for `<topic_prefix>/+/viewer` in addition to its existing publish permissions. A genuinely active viewer may briefly transition through `OFF` during a full daemon restart and is restored to `ON` by the first go2rtc poll.

Camera topic and discovery IDs combine a readable slug with a stable hash, so
names that slug identically (or contain only non-ASCII characters) remain
distinct. On upgrade, the daemon removes retained discovery entries created by
the older plain-slug format. If the broker is unavailable at startup, auditing
and proxying still start while the MQTT client reconnects in the background.

## Telegram recording summaries

Create a bot with BotFather, add it to the target chat, and configure `telegram.enabled`, `bot_token`, `chat_id`, and `batch_window`. Keep the token in `CAMERA_AUDIT_TELEGRAM_BOT_TOKEN` rather than committing it. A five-minute window is the default. The first recording action sends an HTML-formatted message immediately; each later action within that window edits the same message. Entries identify playback, export requests, export downloads, and direct recording downloads, grouping identical actor, camera, detail, protocol, and action combinations. Delivery failures are logged and retried on the next update and at window close; graceful shutdown makes one final update attempt.

The same Telegram configuration also monitors MQTT health. If the broker is unavailable for one continuous minute, the daemon sends one standalone warning containing the connection error and continues reconnecting in the background. Short disconnects do not alert, repeated reconnect attempts do not produce more messages, and a successful connection re-arms the warning for a future outage.

## Local development

For a maintainer-oriented tour of the packages, request flows, state machines,
storage model, and extension points, see [Codebase architecture](docs/architecture.md).

```sh
go test ./...
go vet ./...
go run ./cmd/camera-audit -config config.yaml
```
