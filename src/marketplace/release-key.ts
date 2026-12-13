// The CorteXtrace project release key for marketplace rule packs (item 36, decision WSI-2 and WSI-21).
//
// PLACEHOLDER: no project release key exists yet. The owner must generate one offline and paste ONLY its public half
// here (docs/V2_MANUAL_CHECKS.md, "Pin the project release key"). Until then nothing is pinned in the app and only keys an
// admin pins in `marketplace.trusted_keys` are trusted. No private key is, or may ever be, stored in this repository.
import type { PublicKeyRef } from '../core/signed-docs.ts';
import { keyIdOf } from '../core/signed-docs.ts';

/** Replace `null` with `{ key_id, public_key }` printed by `npm run pack:tool -- keygen` (public key only). */
export const RELEASE_PUBLISHER_KEY: PublicKeyRef | null = null;

let testKey: PublicKeyRef | null = null;

/**
 * Test-only stand-in for the release key, so the "pinned" path is exercised without a real key. Refused outside a test
 * run (node --test sets NODE_TEST_CONTEXT), so a shipped build can never trust a test key. Pass null to clear.
 */
export function setTestReleaseKey(k: PublicKeyRef | null) {
  if (k && !process.env.NODE_TEST_CONTEXT && process.env.NODE_ENV !== 'test') throw new Error('a test release key can only be set inside a test run');
  testKey = k;
}

/** The keys compiled into the app: the real release key (once pinned) and, in tests only, the stand-in. A key whose id does not match its bytes is dropped. */
export function pinnedPublisherKeys(): PublicKeyRef[] {
  return [RELEASE_PUBLISHER_KEY, testKey].filter((k): k is PublicKeyRef => !!k && keyIdOf(k.public_key) === k.key_id);
}
