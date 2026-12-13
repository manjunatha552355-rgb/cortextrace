// Frozen contracts for the v2 workstreams (docs/V2_CONTRACTS.md). Import from here.
// Changing anything re-exported here needs a logged decision in docs/V2_DECISIONS.md (section Contracts).
import { z } from 'zod';
import * as fleet from './fleet.ts';
import * as connectors from './connectors.ts';
import { SENSOR_MIRRORS } from './sensor.ts';
import { eventSchema, auditInputSchema, PAYLOAD_SCHEMAS, DETECTION_DETAIL_SCHEMAS } from '../core/schema.ts';
import { actionRequestSchema } from '../gate/action.ts';
import { gatePolicySchema } from '../gate/policy.ts';
import { gateResultSchema } from './gate.ts';
import { policyBundleSchema, signedEnvelopeSchema } from './policy.ts';

// 1. event schema v2 (+ audit entries)
export * from '../core/schema.ts';
// 2. ActionRequest and gate decision API, SDK guard()
export * from './gate.ts';
// 3. policy YAML v2 and signed bundles
export * from './policy.ts';
// 4. storage interfaces (local adapters in src/storage/adapters.ts and src/storage/blobs.ts)
export * from './storage.ts';
// 5. fleet server API (OpenAPI in ./fleet-openapi.ts, gRPC in proto/cortextrace/fleet/v1)
export * from './fleet.ts';
export { FLEET_OPENAPI } from './fleet-openapi.ts';
// 6. connector interfaces (vault, SIEM/OCSF, IdP, MDM, ticketing/chat, mail)
export * from './connectors.ts';
// 7. UI library and tokens: src/renderer/ui/ (React; not re-exported here so server code stays React-free)
// 8. sensor <-> engine protocol (wire format in proto/cortextrace/sensor/v1)
export * from './sensor.ts';

const zodExports = (prefix: string, mod: Record<string, unknown>) =>
  Object.fromEntries(Object.entries(mod).filter(([, v]) => v instanceof z.ZodType).map(([k, v]) => [`${prefix}.${k}`, v as z.ZodType]));

/** Every frozen zod schema, by name. tests/contracts/frozen.test.ts pins a digest of each one's JSON Schema. */
export const FROZEN_SCHEMAS: Record<string, z.ZodType> = {
  event: eventSchema,
  audit_input: auditInputSchema,
  ...Object.fromEntries(Object.entries(PAYLOAD_SCHEMAS).map(([k, v]) => [`payload.${k}`, v])),
  ...Object.fromEntries(Object.entries(DETECTION_DETAIL_SCHEMAS).map(([k, v]) => [`detection.${k}`, v])),
  action_request: actionRequestSchema,
  gate_result: gateResultSchema,
  gate_policy: gatePolicySchema,
  policy_bundle: policyBundleSchema,
  signed_envelope: signedEnvelopeSchema,
  ...zodExports('fleet', fleet),
  ...zodExports('connectors', connectors),
  ...Object.fromEntries(Object.entries(SENSOR_MIRRORS).map(([k, v]) => [`sensor.${k}`, v])),
};
