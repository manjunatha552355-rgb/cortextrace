// Sensor telemetry -> engine events (C-31): each SensorEvent kind becomes a `sensor_event` payload of that subtype,
// `usb` becomes `removable_media`. Endpoint rules (attack-map.ts) run here, before the event is stored, and set the
// severity, ATT&CK ids and rule labels; the engine raises alerts for HIGH and CRITICAL hits.
import { severityRank, type EventInput, type Severity, type Source } from '../core/schema.ts';
import { matchEndpointRules, type EndpointRule } from './attack-map.ts';
import type { SensorEventFrame, TelemetryKind } from './types.ts';

const SOURCE: Record<TelemetryKind, Source> = {
  process_start: 'process', process_exit: 'process', image_load: 'process', privilege_change: 'process', script_activity: 'process', app_control: 'process',
  file_activity: 'filesystem', ransomware_signal: 'filesystem', registry_change: 'config',
  network_connect: 'network', dns_query: 'network', dlp: 'engine', posture_check: 'engine', extension_change: 'engine', usb: 'engine', quarantine_record: 'engine', mail_verdict: 'engine', extension_record: 'engine',
};

/** Baseline severity of a telemetry body before rules run. */
function baseSeverity(kind: TelemetryKind, b: Record<string, unknown>): Severity {
  if (kind === 'ransomware_signal') return 'CRITICAL';
  if (kind === 'app_control' && b.action === 'blocked') return 'MEDIUM';
  if (kind === 'dlp' && (b.action === 'block' || b.action === 'warn')) return 'MEDIUM';
  if (kind === 'usb' && b.action === 'blocked') return 'LOW';
  if (kind === 'posture_check' && b.status === 'fail') return 'LOW';
  return 'INFO';
}

export const telemetryKind = (ev: SensorEventFrame): TelemetryKind =>
  (Object.keys(ev) as (keyof SensorEventFrame)[]).find((k) => k !== 'event_id' && k !== 'observed_at_ms' && ev[k] !== undefined) as TelemetryKind;

export function toEngineEvent(ev: SensorEventFrame, rules?: readonly EndpointRule[]): EventInput & { hits: EndpointRule[] } {
  const kind = telemetryKind(ev);
  const body = ev[kind] as unknown as Record<string, unknown>;
  const hits = matchEndpointRules(kind, body, rules);
  let severity = baseSeverity(kind, body);
  for (const h of hits) if (severityRank(h.severity) > severityRank(severity)) severity = h.severity;
  const pid = typeof body.pid === 'number' ? body.pid : null;
  return {
    // the sensor's id is namespaced so a sensor cannot collide with or overwrite an engine event
    event_id: `sensor:${ev.event_id}`.slice(0, 128), timestamp: ev.observed_at_ms,
    event_type: kind === 'usb' ? 'removable_media' : 'sensor_event', source: SOURCE[kind], agent_type: 'device', agent_id: 'device',
    process_id: pid, parent_process_id: typeof body.ppid === 'number' ? body.ppid : null, severity,
    payload: kind === 'usb' ? { ...body } : { subtype: kind, ...body },
    attack: [...new Set(hits.flatMap((h) => h.attack))], security_labels: hits.map((h) => h.id), hits,
  };
}
