// Minimal Reflect metadata polyfill for tsyringe (a dependency of @peculiar/x509). tsyringe only checks that
// Reflect.getMetadata exists and stores constructor parameter types; @peculiar/x509 registers its providers with explicit
// tokens, so a WeakMap store is enough. Avoids bundling reflect-metadata (WSA decision log).
const store = new WeakMap<object, Map<unknown, unknown>>();
const R = Reflect as unknown as Record<string, unknown>;
if (typeof R.getMetadata !== 'function') {
  const own = (target: object, key: unknown) => store.get(target)?.get(key);
  R.defineMetadata = (key: unknown, value: unknown, target: object) => { if (!store.has(target)) store.set(target, new Map()); store.get(target)!.set(key, value); };
  R.getOwnMetadata = (key: unknown, target: object) => own(target, key);
  R.getMetadata = (key: unknown, target: object) => {
    for (let t: object | null = target; t; t = Object.getPrototypeOf(t)) { const v = own(t, key); if (v !== undefined) return v; }
    return undefined;
  };
}
export {};
