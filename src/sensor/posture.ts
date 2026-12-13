// Device posture (items 63, 64, 72, 73): compliance checks, health score, vulnerability matching and browser extension
// risk. Pure functions over facts the sensor (or the user-level engine, with "unknown" for what needs admin rights)
// collects. Checks are read-only; nothing here changes a device.
import type { Os } from './attack-map.ts';

// ---------- 64. compliance checks ----------
export type CheckStatus = 'pass' | 'fail' | 'unknown';
export interface Facts {
  disk_encryption?: boolean | null; firewall?: boolean | null; screen_lock_seconds?: number | null; password_policy_ok?: boolean | null;
  os_patch_age_days?: number | null; auto_updates?: boolean | null; secure_boot?: boolean | null; sip_or_gatekeeper?: boolean | null;
  antivirus_active?: boolean | null; local_admins?: number | null;
}
export interface CheckConfig { patch_max_age_days: number; enabled: readonly string[]; max_local_admins?: number; max_screen_lock_s?: number }
export interface CheckResult { check_id: string; status: CheckStatus; evidence: string }
interface CheckDef { id: string; title: string; os: readonly Os[]; fix: string; eval: (f: Facts, c: CheckConfig) => { status: CheckStatus; evidence: string } }
const flag = (v: boolean | null | undefined, ok: string, bad: string) => (v == null ? { status: 'unknown' as const, evidence: 'could not be read (needs administrator rights or the sensor)' } : v ? { status: 'pass' as const, evidence: ok } : { status: 'fail' as const, evidence: bad });

/** CIS Benchmark Level 1 aligned where practical. */
export const CHECKS: readonly CheckDef[] = [
  { id: 'disk_encryption', title: 'Disk encryption', os: ['windows', 'macos', 'linux'], fix: 'Turn on BitLocker, FileVault or LUKS.', eval: (f) => flag(f.disk_encryption, 'system disk is encrypted', 'system disk is not encrypted') },
  { id: 'firewall', title: 'Firewall on', os: ['windows', 'macos', 'linux'], fix: 'Enable the operating system firewall.', eval: (f) => flag(f.firewall, 'firewall is on', 'firewall is off') },
  { id: 'screen_lock', title: 'Screen lock', os: ['windows', 'macos', 'linux'], fix: 'Lock the screen after at most 5 minutes idle.',
    eval: (f, c) => (f.screen_lock_seconds == null ? flag(null, '', '') : f.screen_lock_seconds > 0 && f.screen_lock_seconds <= (c.max_screen_lock_s ?? 300) ? { status: 'pass', evidence: `locks after ${f.screen_lock_seconds}s` } : { status: 'fail', evidence: f.screen_lock_seconds === 0 ? 'screen never locks' : `locks after ${f.screen_lock_seconds}s` }) },
  { id: 'password_policy', title: 'Password policy', os: ['windows', 'macos', 'linux'], fix: 'Require a password of at least 12 characters.', eval: (f) => flag(f.password_policy_ok, 'password policy meets the baseline', 'password policy is weaker than the baseline') },
  { id: 'os_updates_current', title: 'Operating system updates current', os: ['windows', 'macos', 'linux'], fix: 'Install pending operating system updates.',
    eval: (f, c) => (f.os_patch_age_days == null ? flag(null, '', '') : f.os_patch_age_days <= c.patch_max_age_days ? { status: 'pass', evidence: `last patch ${f.os_patch_age_days} days ago` } : { status: 'fail', evidence: `last patch ${f.os_patch_age_days} days ago (limit ${c.patch_max_age_days})` }) },
  { id: 'auto_updates', title: 'Automatic updates on', os: ['windows', 'macos', 'linux'], fix: 'Turn on automatic updates.', eval: (f) => flag(f.auto_updates, 'automatic updates are on', 'automatic updates are off') },
  { id: 'secure_boot', title: 'Secure boot', os: ['windows', 'linux'], fix: 'Enable Secure Boot in firmware settings.', eval: (f) => flag(f.secure_boot, 'secure boot is on', 'secure boot is off') },
  { id: 'platform_integrity', title: 'System Integrity Protection and Gatekeeper', os: ['macos'], fix: 'Re-enable SIP in recovery mode and Gatekeeper in Privacy and Security.', eval: (f) => flag(f.sip_or_gatekeeper, 'SIP and Gatekeeper are on', 'SIP or Gatekeeper is off') },
  { id: 'antivirus', title: 'Antivirus active', os: ['windows', 'macos', 'linux'], fix: 'Turn on Microsoft Defender or another antivirus.', eval: (f) => flag(f.antivirus_active, 'an antivirus product is active', 'no active antivirus product') },
  { id: 'local_admins', title: 'Local administrator accounts', os: ['windows', 'macos', 'linux'], fix: 'Remove local administrator rights that are not needed.',
    eval: (f, c) => (f.local_admins == null ? flag(null, '', '') : f.local_admins <= (c.max_local_admins ?? 2) ? { status: 'pass', evidence: `${f.local_admins} local administrators` } : { status: 'fail', evidence: `${f.local_admins} local administrators (limit ${c.max_local_admins ?? 2})` }) },
];

/** Runs the enabled checks that apply to `os`. User-level mode (`privileged` false) reports unreadable facts as unknown, never as a pass. */
export function evaluateChecks(os: Os, facts: Facts, cfg: CheckConfig): (CheckResult & { title: string; fix: string })[] {
  return CHECKS.filter((c) => c.os.includes(os) && (!cfg.enabled.length || cfg.enabled.includes(c.id)))
    .map((c) => ({ check_id: c.id, title: c.title, fix: c.fix, ...c.eval(facts, cfg) }));
}

// ---------- 72. vulnerability matching ----------
export interface Software { name: string; version: string | null; ecosystem?: string; kind?: 'app' | 'agent_extension' | 'mcp_package' | 'model_runtime' | 'package'; internet_facing?: boolean; privileged?: boolean }
export interface Advisory { cve_id: string; name: string; ecosystem?: string; /** [introduced, fixed): fixed null = no fix yet */ ranges: { introduced: string; /** the start is exclusive (NVD versionStartExcluding): the introduced version itself is not affected */ introduced_exclusive?: boolean; fixed: string | null; /** inclusive end of the affected range, when the source gives one instead of a fix */ last_affected?: string | null }[]; cvss: number; epss: number; kev: boolean;
  /** the product mapping was guessed (vendor not known): matches are `possible`, never `confirmed` */ inferred?: boolean }
export interface VulnFinding { cve_id: string; software: string; version: string | null; cvss: number; epss: number; kev: boolean; confidence: 'confirmed' | 'possible'; priority: number; badges: ('Exploited' | 'Critical')[]; fixed_version: string | null; remediation: string; status: 'open' }

const nums = (v: string) => (/^v?\d+(\.\d+)*([-+].*)?$/.test(v.trim()) ? v.trim().replace(/^v/, '').split(/[-+]/)[0]!.split('.').map(Number) : null);
/** numeric dotted-version compare; null when either side is not a plain dotted version */
export function cmpVersion(a: string, b: string): number | null {
  const x = nums(a), y = nums(b);
  if (!x || !y) return null;
  for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (x[i] ?? 0) - (y[i] ?? 0); if (d) return d < 0 ? -1 : 1; }
  return 0;
}

/**
 * Matches software against advisories. An imprecise version string (empty, "latest", "2024a") yields a `possible`
 * match with lower confidence instead of a confirmed one. Priority: exploited in the wild first, then CVSS, EPSS, exposure.
 */
export function matchVulns(inv: readonly Software[], adv: readonly Advisory[]): VulnFinding[] {
  const out: VulnFinding[] = [];
  for (const s of inv) {
    for (const a of adv) {
      if (a.name.toLowerCase() !== s.name.toLowerCase() || (a.ecosystem && s.ecosystem && a.ecosystem !== s.ecosystem)) continue;
      const hits = a.ranges.map((r) => {
        if (!s.version || !nums(s.version)) return { match: true, confidence: 'possible' as const, fixed: r.fixed };
        const lo = cmpVersion(s.version, r.introduced);
        const aboveStart = lo !== null && (r.introduced_exclusive ? lo > 0 : lo >= 0);
        const hi = r.last_affected != null ? cmpVersion(s.version, r.last_affected) : r.fixed === null ? -1 : cmpVersion(s.version, r.fixed);
        const inRange = aboveStart && hi !== null && (r.last_affected != null ? hi <= 0 : hi < 0);
        return { match: inRange, confidence: (a.inferred ? 'possible' : 'confirmed') as 'confirmed' | 'possible', fixed: r.fixed };
      }).find((h) => h.match);
      if (!hits) continue;
      const exposure = (s.internet_facing ? 15 : 0) + (s.privileged ? 10 : 0);
      out.push({
        cve_id: a.cve_id, software: s.name, version: s.version, cvss: a.cvss, epss: a.epss, kev: a.kev, confidence: hits.confidence,
        priority: Math.round((a.kev ? 100 : 0) + a.cvss * 5 + a.epss * 30 + exposure) * (hits.confidence === 'possible' ? 0.6 : 1),
        badges: [...(a.kev ? ['Exploited' as const] : []), ...(a.cvss >= 9 ? ['Critical' as const] : [])],
        fixed_version: hits.fixed, remediation: hits.fixed ? `Update ${s.name} to ${hits.fixed} or later.` : `No fixed version of ${s.name} is published; remove it or restrict its use.`, status: 'open',
      });
    }
  }
  return out.sort((a, b) => b.priority - a.priority || a.cve_id.localeCompare(b.cve_id));
}

// ---------- 73. browser extensions ----------
export interface Extension { browser: 'chrome' | 'edge' | 'brave' | 'firefox' | 'safari'; ext_id: string; name: string; version: string; permissions: string[]; install_source: 'store' | 'sideload' | 'policy' | 'unknown'; publisher_verified: boolean; recent_owner_change: boolean; threat_intel_hit: boolean; sends_page_content_to_ai: boolean }
const HOST_ALL = /^(<all_urls>|\*:\/\/\*\/\*|https?:\/\/\*\/\*)$/;
/** 0 to 100, from permissions, publisher, store presence, ownership change, threat intel and AI capability. */
export function scoreExtension(e: Extension): { score: number; level: 'low' | 'medium' | 'high'; reasons: string[] } {
  const reasons: string[] = []; let s = 0;
  const add = (n: number, why: string) => { s += n; reasons.push(why); };
  const p = new Set(e.permissions);
  if ([...p].some((x) => HOST_ALL.test(x))) add(25, 'can read and change every website');
  if (p.has('cookies')) add(15, 'can read cookies');
  if (p.has('clipboardRead') || p.has('clipboardWrite')) add(10, 'can use the clipboard');
  if (p.has('webRequest') || p.has('webRequestBlocking') || p.has('declarativeNetRequest')) add(10, 'can see or change network requests');
  if (e.install_source === 'sideload') add(15, 'installed outside the store');
  if (!e.publisher_verified) add(5, 'publisher is not verified');
  if (e.recent_owner_change) add(15, 'changed owner recently');
  if (e.sends_page_content_to_ai) add(15, 'sends page content to an AI service');
  if (e.threat_intel_hit) add(60, 'listed in threat intelligence');
  s = Math.min(100, s);
  return { score: s, level: s >= 60 ? 'high' : s >= 30 ? 'medium' : 'low', reasons };
}

/** Browser enterprise policy documents that enforce a block or allow list (Chrome and Edge ExtensionSettings, Firefox policies.json). */
export function extensionPolicies(o: { blocked: readonly string[]; allowed: readonly string[]; mode: 'audit' | 'block'; allowOnly?: boolean }) {
  if (o.mode === 'audit') return { chrome: null, firefox: null };
  const settings: Record<string, { installation_mode: string }> = {};
  if (o.allowOnly) settings['*'] = { installation_mode: 'blocked' };
  for (const id of o.blocked) settings[id] = { installation_mode: 'blocked' };
  for (const id of o.allowed) if (!o.blocked.includes(id)) settings[id] = { installation_mode: 'allowed' };
  return {
    chrome: { ExtensionSettings: settings, ExtensionInstallBlocklist: o.allowOnly ? ['*', ...o.blocked] : [...o.blocked] },
    firefox: { policies: { ExtensionSettings: settings } },
  };
}

// ---------- 63. health ----------
export type Health = 'Healthy' | 'Needs attention' | 'At risk';
export interface HealthInput { checks: readonly CheckResult[]; vulns: readonly Pick<VulnFinding, 'kev' | 'cvss' | 'confidence'>[]; extensions: readonly { level: 'low' | 'medium' | 'high' }[]; protection_ok: boolean; sensor_degraded?: boolean }
/** Score 0 to 100 from items 64, 72, 73 and protection status (item 31). Capped, additive, every deduction listed as a factor. */
export function healthScore(i: HealthInput): { score: number; label: Health; factors: { factor: string; points: number }[] } {
  const factors: { factor: string; points: number }[] = [];
  const take = (factor: string, points: number) => { if (points > 0) factors.push({ factor, points }); };
  take('failed compliance checks', Math.min(40, i.checks.filter((c) => c.status === 'fail').length * 8));
  take('exploited vulnerabilities', Math.min(40, i.vulns.filter((v) => v.kev && v.confidence === 'confirmed').length * 20));
  take('critical vulnerabilities', Math.min(20, i.vulns.filter((v) => !v.kev && v.cvss >= 9 && v.confidence === 'confirmed').length * 10));
  take('high-risk browser extensions', Math.min(15, i.extensions.filter((x) => x.level === 'high').length * 5));
  take('protection disabled', i.protection_ok ? 0 : 30);
  take('sensor degraded', i.sensor_degraded ? 10 : 0);
  const score = Math.max(0, 100 - factors.reduce((a, f) => a + f.points, 0));
  return { score, label: score >= 80 ? 'Healthy' : score >= 50 ? 'Needs attention' : 'At risk', factors };
}

export const isStale = (lastSeen: number, now: number, staleAfterDays: number) => now - lastSeen > staleAfterDays * 86_400_000;
/** Reinstalled or renamed devices are the same device when the hardware serial hash matches (enrolment history is the server's tie-break). */
export const sameDevice = (a: { hardware_serial_sha256: string | null }, b: { hardware_serial_sha256: string | null }) => !!a.hardware_serial_sha256 && a.hardware_serial_sha256 === b.hardware_serial_sha256;
