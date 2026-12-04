# WS-H handoff (privileged sensor, items 62 to 75)

Branch `v2/ws-h-sensor`. Read `docs/SENSOR.md` first.

## Done
- Engine side: protocol, client, authority, simulator, ATT&CK rules (earlier commit c9e1c2b); `SensorManager` with fail-closed device actions; config under `sensor.*` with weakening rules; migration block `sensor_*`; controls, ransomware, posture, mail, investigate, privileged-mode logic; read-only routes; tests `tests/sensor-*.test.ts` and one in `tests/api-v2.test.ts`.
- Native sources in `sensor/` (not compiled), authority parity fixtures (`scripts/gen-sensor-parity.ts`).
- Docs: `docs/SENSOR.md`, decisions WSH-1 to WSH-17, manual checks WS-H-1 to WS-H-37, changelog.

## Next steps for a successor
1. Done (WSH-22): `Engine.refreshSensor()` starts the channel from the fleet enrolment, the stored privileged bundle and the signed consent record. Still manual: the native installer must pin the sensor key in `<data>/sensor/install-keys.json`. Wire `handleFleetCommand` to the command poller and `canaryDns` to WS-G's canary matcher.
2. Screens (UI half of items 62 to 75) and the fleet REST handlers; feed sync for vulnerabilities.
3. On a machine with toolchains run the manual checks; fix what the compiler finds in `sensor/` (it was never compiled).

## Open problems
- `sensor/windows/driver` has no vcxproj or INF yet; `sensor/macos` has no Xcode project; the Windows and macOS backends are skeletons around the documented API calls.
- Mail scorer and health weights are heuristics validated on synthetic data only.
