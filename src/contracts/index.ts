// Frozen contracts for the v2 workstreams (docs/V2_CONTRACTS.md). Import from here.
// Changing anything re-exported here needs a logged decision in docs/V2_DECISIONS.md (section Contracts).
import type { z } from 'zod';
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
};
