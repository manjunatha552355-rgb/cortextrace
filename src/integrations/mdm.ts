// Item 49: device management rollout. MDM connectors (Intune via Graph, Jamf Pro, Kandji) read device inventory and
// compliance, and deploy the agent. Deployment scripts (Windows, macOS, Linux, Ansible, Puppet) install the package and leave two
// files: managed.json (server address, locked settings) and the enrolment token. The app reads them at its next start, joins the
// fleet and empties the token file. Our installers take no properties of their own, so nothing is passed to them.
import type { DatabaseSync } from 'node:sqlite';
import { mdmConfigSchema, type DeployPackage, type MdmConfig, type MdmConnector, type MdmDevice, type TestResult } from '../contracts/connectors.ts';
import type { Page } from '../contracts/storage.ts';
import { ConnectorError, json, probe, request, entraToken, TokenCache, type CredentialResolver, type Fetch } from './net.ts';
import type { ConnectorRow, ConnectorStore } from './connectors.ts';

export interface MdmDeps { fetch: Fetch; credentials: CredentialResolver }
const OS = { windows: 'windows', mac: 'macos', macos: 'macos', 'mac os x': 'macos', macmini: 'macos', ios: 'ios', ipados: 'ios', android: 'android', linux: 'linux', chromeos: 'chromeos' } as const;
const osOf = (s: unknown): MdmDevice['os'] => { const k = String(s ?? '').toLowerCase(); return (Object.entries(OS).find(([n]) => k.includes(n))?.[1] ?? 'linux') as MdmDevice['os']; };
const ms = (v: unknown) => { const t = Date.parse(String(v ?? '')); return Number.isFinite(t) ? t : null; };
const GRAPH = 'https://graph.microsoft.com/v1.0';

class Intune implements MdmConnector {
  readonly type = 'intune' as const;
  private c: Extract<MdmConfig, { type: 'intune' }>; private d: MdmDeps; private token;
  constructor(c: Extract<MdmConfig, { type: 'intune' }>, d: MdmDeps) { this.c = c; this.d = d; this.token = entraToken(d.fetch, c.tenant_id, c.client_id, () => d.credentials(c.credential_ref), 'https://graph.microsoft.com/.default'); }
  private async h() { return { authorization: `Bearer ${await this.token.get()}`, 'content-type': 'application/json' }; }
  test(): Promise<TestResult> { return probe(async () => { await json(this.d.fetch, `${GRAPH}/deviceManagement/managedDevices?$top=1&$select=id`, { headers: await this.h() }); return 'Intune managed devices readable'; }); }
  async listDevices(cursor?: string | null): Promise<Page<MdmDevice>> {
    const r = await json(this.d.fetch, cursor ?? `${GRAPH}/deviceManagement/managedDevices?$top=200&$select=id,serialNumber,deviceName,operatingSystem,osVersion,userPrincipalName,complianceState,lastSyncDateTime,managementState`, { headers: await this.h() });
    return { items: (r.value ?? []).map((x: any): MdmDevice => ({ mdm_id: String(x.id), serial: x.serialNumber ? String(x.serialNumber) : null, hostname: String(x.deviceName ?? x.id).slice(0, 255), os: osOf(x.operatingSystem), os_version: String(x.osVersion ?? '').slice(0, 64), owner_email: x.userPrincipalName?.includes('@') ? String(x.userPrincipalName).toLowerCase() : null, compliant: x.complianceState === 'compliant' ? true : x.complianceState === 'noncompliant' ? false : null, managed: x.managementState !== 'retirePending', last_check_in: ms(x.lastSyncDateTime) })), next_cursor: r['@odata.nextLink'] ?? null };
  }
  /** Deploys through a platform script (downloads, verifies the SHA-256, installs silently with the managed properties) assigned to the target groups. */
  async deployPackage(p: DeployPackage) {
    if (!this.c.write_scopes) throw new ConnectorError('this connector is read-only (write_scopes is off)', false);
    if (p.os !== 'windows') throw new ConnectorError('Intune deployment here covers Windows; use the macOS profile and package from the Deploy screen', false);
    const script = await this.d.credentials(p.enrolment_token_ref).then((tok) => windowsInstallScript(p, tok));
    const s = await json(this.d.fetch, 'https://graph.microsoft.com/beta/deviceManagement/deviceManagementScripts', { method: 'POST', headers: await this.h(), body: JSON.stringify({ '@odata.type': '#microsoft.graph.deviceManagementScript', displayName: 'Cortextrace agent install', runAsAccount: 'system', enforceSignatureCheck: false, fileName: 'install-cortextrace.ps1', scriptContent: Buffer.from(script).toString('base64') }) });
    await request(this.d.fetch, `https://graph.microsoft.com/beta/deviceManagement/deviceManagementScripts/${encodeURIComponent(s.id)}/assign`, { method: 'POST', headers: await this.h(), body: JSON.stringify({ deviceManagementScriptGroupAssignments: p.target_groups.map((g) => ({ '@odata.type': '#microsoft.graph.deviceManagementScriptGroupAssignment', targetGroupId: g })) }) });
    return { deployment_id: String(s.id) };
  }
  async wipe(id: string) { this.needWrite(); await request(this.d.fetch, `${GRAPH}/deviceManagement/managedDevices/${encodeURIComponent(id)}/wipe`, { method: 'POST', headers: await this.h(), body: JSON.stringify({ keepEnrollmentData: false, keepUserData: false }) }); return { action_id: `wipe:${id}` }; }
  async lock(id: string) { this.needWrite(); await request(this.d.fetch, `${GRAPH}/deviceManagement/managedDevices/${encodeURIComponent(id)}/remoteLock`, { method: 'POST', headers: await this.h() }); return { action_id: `lock:${id}` }; }
  private needWrite() { if (!this.c.write_scopes) throw new ConnectorError('this connector is read-only (write_scopes is off)', false); }
}

class Jamf implements MdmConnector {
  readonly type = 'jamf' as const;
  private c: Extract<MdmConfig, { type: 'jamf' }>; private d: MdmDeps; private token;
  constructor(c: Extract<MdmConfig, { type: 'jamf' }>, d: MdmDeps) {
    this.c = c; this.d = d;
    this.token = new TokenCache(async () => json(d.fetch, new URL('/api/oauth/token', c.url).toString(), { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'client_credentials', client_id: c.client_id, client_secret: await d.credentials(c.credential_ref) }).toString() }));
  }
  private u(p: string) { return new URL(p, this.c.url).toString(); }
  private async h() { return { authorization: `Bearer ${await this.token.get()}`, 'content-type': 'application/json' }; }
  test(): Promise<TestResult> { return probe(async () => { await json(this.d.fetch, this.u('/api/v1/computers-inventory?page-size=1&section=GENERAL'), { headers: await this.h() }); return 'Jamf Pro inventory readable'; }); }
  async listDevices(cursor?: string | null): Promise<Page<MdmDevice>> {
    const page = Number(cursor ?? 0);
    const r = await json(this.d.fetch, this.u(`/api/v1/computers-inventory?page=${page}&page-size=200&section=GENERAL&section=HARDWARE&section=OPERATING_SYSTEM&section=USER_AND_LOCATION`), { headers: await this.h() });
    const items = (r.results ?? []).map((x: any): MdmDevice => ({ mdm_id: String(x.id), serial: x.hardware?.serialNumber ? String(x.hardware.serialNumber) : null, hostname: String(x.general?.name ?? x.id).slice(0, 255), os: 'macos', os_version: String(x.operatingSystem?.version ?? '').slice(0, 64), owner_email: x.userAndLocation?.email?.includes('@') ? String(x.userAndLocation.email).toLowerCase() : null, compliant: null, managed: x.general?.remoteManagement?.managed !== false, last_check_in: ms(x.general?.lastContactTime) }));
    return { items, next_cursor: (page + 1) * 200 < Number(r.totalCount ?? 0) ? String(page + 1) : null };
  }
  async deployPackage(p: DeployPackage) {
    if (!this.c.write_scopes) throw new ConnectorError('this connector is read-only (write_scopes is off)', false);
    if (p.os !== 'macos') throw new ConnectorError('Jamf deployment covers macOS', false);
    const tok = await this.d.credentials(p.enrolment_token_ref);
    const s = await json(this.d.fetch, this.u('/api/v1/scripts'), { method: 'POST', headers: await this.h(), body: JSON.stringify({ name: 'Cortextrace agent install', scriptContents: macInstallScript(p, tok), priority: 'AFTER', categoryId: '-1' }) });
    return { deployment_id: String(s.id) };
  }
  private async cmd(id: string, type: string) { if (!this.c.write_scopes) throw new ConnectorError('this connector is read-only (write_scopes is off)', false); await request(this.d.fetch, this.u('/api/v2/mdm/commands'), { method: 'POST', headers: await this.h(), body: JSON.stringify({ clientData: [{ managementId: id }], commandData: { commandType: type } }) }); return { action_id: `${type}:${id}` }; }
  wipe(id: string) { return this.cmd(id, 'ERASE_DEVICE'); }
  lock(id: string) { return this.cmd(id, 'DEVICE_LOCK'); }
}

class Kandji implements MdmConnector {
  readonly type = 'kandji' as const;
  private c: Extract<MdmConfig, { type: 'kandji' }>; private d: MdmDeps;
  constructor(c: Extract<MdmConfig, { type: 'kandji' }>, d: MdmDeps) { this.c = c; this.d = d; }
  private u(p: string) { return new URL(p, this.c.api_url).toString(); }
  private async h() { return { authorization: `Bearer ${await this.d.credentials(this.c.credential_ref)}`, 'content-type': 'application/json' }; }
  test(): Promise<TestResult> { return probe(async () => { await json(this.d.fetch, this.u('/api/v1/devices?limit=1'), { headers: await this.h() }); return 'Kandji devices readable'; }); }
  async listDevices(cursor?: string | null): Promise<Page<MdmDevice>> {
    const off = Number(cursor ?? 0);
    const r = await json<any[]>(this.d.fetch, this.u(`/api/v1/devices?limit=300&offset=${off}`), { headers: await this.h() });
    return { items: r.map((x: any): MdmDevice => ({ mdm_id: String(x.device_id), serial: x.serial_number ? String(x.serial_number) : null, hostname: String(x.device_name ?? x.device_id).slice(0, 255), os: osOf(x.platform), os_version: String(x.os_version ?? '').slice(0, 64), owner_email: x.user?.email?.includes('@') ? String(x.user.email).toLowerCase() : null, compliant: typeof x.blueprint_compliant === 'boolean' ? x.blueprint_compliant : null, managed: x.mdm_enabled !== false, last_check_in: ms(x.last_check_in) })), next_cursor: r.length === 300 ? String(off + 300) : null };
  }
  async deployPackage(): Promise<{ deployment_id: string }> { throw new ConnectorError('Kandji Library items are created in the Kandji console; download the generated package and profile from the Deploy screen', false); }
  private async act(id: string, a: string) { if (!this.c.write_scopes) throw new ConnectorError('this connector is read-only (write_scopes is off)', false); await request(this.d.fetch, this.u(`/api/v1/devices/${encodeURIComponent(id)}/action/${a}`), { method: 'POST', headers: await this.h(), body: '{}' }); return { action_id: `${a}:${id}` }; }
  wipe(id: string) { return this.act(id, 'erase'); }
  lock(id: string) { return this.act(id, 'lock'); }
}

export function createMdm(config: unknown, d: MdmDeps): MdmConnector {
  const c = mdmConfigSchema.parse(config);
  return c.type === 'intune' ? new Intune(c, d) : c.type === 'jamf' ? new Jamf(c, d) : new Kandji(c, d);
}

// ---------- templates ----------
const ps = (s: string) => `'${s.replace(/'/g, "''")}'`;
const sh = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
interface Managed { server_url: string; token: string; ca_sha256?: string }
const managedJson = (m: Managed, tokenFile: string) => JSON.stringify({ fleet: { server_url: m.server_url, enrolment_token_file: tokenFile, ...(m.ca_sha256 ? { ca_sha256: m.ca_sha256.replace(/[^0-9a-f]/gi, '').toLowerCase() } : {}) } });
/** What a person without administrator rights may do with the token file: the app runs as them and empties it after use. The folder itself stays read-only to them. */
function windowsManaged(m: Managed): string {
  return `$d = Join-Path $env:ProgramData 'Cortextrace'
New-Item -ItemType Directory -Force $d | Out-Null
icacls $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
[IO.File]::WriteAllText("$d\\managed.json", ${ps(managedJson(m, 'C:\\ProgramData\\Cortextrace\\enrol-token'))})
[IO.File]::WriteAllText("$d\\enrol-token", ${ps(m.token)})
icacls "$d\\enrol-token" /grant '*S-1-5-32-545:M' | Out-Null
New-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run' -Name Cortextrace -Value ('"{0}" --hidden' -f (Join-Path $env:ProgramFiles 'Cortextrace\\Cortextrace.exe')) -Force | Out-Null
`;
}
function unixManaged(m: Managed, dir: string): string {
  return `install -d -m 755 ${sh(dir)}
printf '%s' ${sh(managedJson(m, `${dir}/enrol-token`))} > ${sh(`${dir}/managed.json`)}
chmod 644 ${sh(`${dir}/managed.json`)}
printf '%s' ${sh(m.token)} > ${sh(`${dir}/enrol-token`)}
chmod 666 ${sh(`${dir}/enrol-token`)}
`;
}
const MAC_DIR = '/Library/Application Support/Cortextrace', LINUX_DIR = '/etc/cortextrace';
const macAutostart = `cat > /Library/LaunchAgents/dev.cortextrace.desktop.plist <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>dev.cortextrace.desktop</string><key>RunAtLoad</key><true/><key>ProgramArguments</key><array><string>/Applications/Cortextrace.app/Contents/MacOS/Cortextrace</string><string>--hidden</string></array></dict></plist>
EOF
`;
const linuxAutostart = '[Desktop Entry]\nType=Application\nName=Cortextrace\nExec=cortextrace --hidden\n';

const of = (p: DeployPackage, token: string): Managed => ({ server_url: p.settings.SERVER_URL ?? '', token, ca_sha256: p.settings.CA_FINGERPRINT });
/** Runs as SYSTEM (the MSI installs for the computer). */
export function windowsInstallScript(p: DeployPackage, token: string): string {
  return `$ErrorActionPreference = 'Stop'
$f = Join-Path $env:TEMP 'cortextrace.msi'
Invoke-WebRequest -UseBasicParsing -Uri ${ps(p.package_url)} -OutFile $f
if ((Get-FileHash $f -Algorithm SHA256).Hash.ToLower() -ne '${p.package_sha256}') { throw 'package hash mismatch' }
${windowsManaged(of(p, token))}$r = Start-Process msiexec.exe -ArgumentList '/i',$f,'/qn','/norestart' -Wait -PassThru
if ($r.ExitCode -notin 0, 3010) { throw "msiexec failed: $($r.ExitCode)" }
`;
}
/** Runs as root. */
export function macInstallScript(p: DeployPackage, token: string): string {
  return `#!/bin/bash
set -euo pipefail
f=$(mktemp /tmp/cortextrace.XXXXXX.pkg)
curl -fsSL ${sh(p.package_url)} -o "$f"
[ "$(shasum -a 256 "$f" | cut -d' ' -f1)" = '${p.package_sha256}' ] || { echo 'package hash mismatch'; exit 1; }
${unixManaged(of(p, token), MAC_DIR)}${macAutostart}installer -pkg "$f" -target /
`;
}

export interface TemplateInput { server_url: string; mode: 'personal' | 'managed'; enrol_token?: string; team_id?: string; package_url?: string; /** fingerprint of the server's own root certificate; leave out when its certificate is publicly trusted */ ca_sha256?: string }
const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
/** Keys of managed.json this deployment sets; any other setting may be added and is then locked on the device. */
export const MANAGED_KEYS = { server: 'fleet.server_url', token: 'fleet.enrolment_token_file (emptied after enrolment)', certificate: 'fleet.ca_sha256' } as const;

export function deployPackages(i: TemplateInput) {
  if (!/^https:\/\/[^\s'"<>`$\\]+$/.test(i.server_url)) throw new Error('server_url must be an https URL'); // it goes into scripts run as administrator
  const tok = i.enrol_token ?? '<ENROLMENT_TOKEN>';
  const url = i.package_url ?? `${i.server_url.replace(/\/$/, '')}/download`;
  const team = i.team_id ?? 'TEAMID0000';
  // personal: the app alone, not connected to a fleet
  const m: Managed | null = i.mode === 'managed' ? { server_url: i.server_url, token: tok, ca_sha256: i.ca_sha256 || undefined } : null;
  const mobileconfig = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
 <key>PayloadType</key><string>Configuration</string><key>PayloadVersion</key><integer>1</integer><key>PayloadIdentifier</key><string>io.cortextrace.agent.profile</string>
 <key>PayloadUUID</key><string>7E1A6B0A-3C5D-4E0F-9D2B-0C0F4A7A1001</string><key>PayloadDisplayName</key><string>Cortextrace</string><key>PayloadScope</key><string>System</string>
 <key>PayloadContent</key><array>
  <dict><key>PayloadType</key><string>com.apple.system-extension-policy</string><key>PayloadVersion</key><integer>1</integer><key>PayloadIdentifier</key><string>io.cortextrace.agent.sysext</string><key>PayloadUUID</key><string>7E1A6B0A-3C5D-4E0F-9D2B-0C0F4A7A1003</string>
   <key>AllowedSystemExtensions</key><dict><key>${team}</key><array><string>io.cortextrace.agent.endpoint-security</string><string>io.cortextrace.agent.network</string></array></dict><key>AllowedSystemExtensionTypes</key><dict><key>${team}</key><array><string>EndpointSecurityExtension</string><string>NetworkExtension</string></array></dict></dict>
  <dict><key>PayloadType</key><string>com.apple.webcontent-filter</string><key>PayloadVersion</key><integer>1</integer><key>PayloadIdentifier</key><string>io.cortextrace.agent.netext</string><key>PayloadUUID</key><string>7E1A6B0A-3C5D-4E0F-9D2B-0C0F4A7A1004</string>
   <key>FilterType</key><string>Plugin</string><key>PluginBundleID</key><string>io.cortextrace.agent</string><key>FilterSockets</key><true/><key>FilterPackets</key><false/></dict>
  <dict><key>PayloadType</key><string>com.apple.TCC.configuration-profile-policy</string><key>PayloadVersion</key><integer>1</integer><key>PayloadIdentifier</key><string>io.cortextrace.agent.pppc</string><key>PayloadUUID</key><string>7E1A6B0A-3C5D-4E0F-9D2B-0C0F4A7A1005</string>
   <key>Services</key><dict><key>SystemPolicyAllFiles</key><array><dict><key>Identifier</key><string>io.cortextrace.agent</string><key>IdentifierType</key><string>bundleID</string><key>CodeRequirement</key><string>identifier "io.cortextrace.agent" and anchor apple generic and certificate leaf[subject.OU] = "${team}"</string><key>Allowed</key><true/></dict></array></dict></dict>
 </array></dict></plist>
`;
  const json = m && managedJson(m, `${LINUX_DIR}/enrol-token`);
  const win = `# install-cortextrace.ps1, run as administrator or SYSTEM next to cortextrace.msi\n$ErrorActionPreference = 'Stop'\n${m ? windowsManaged(m) : ''}$r = Start-Process msiexec.exe -ArgumentList '/i',('"{0}"' -f (Join-Path $PSScriptRoot 'cortextrace.msi')),'/qn','/norestart' -Wait -PassThru\nexit $r.ExitCode\n`;
  const linux = (install: string) => `${m ? `${unixManaged(m, LINUX_DIR)}printf '%b' ${sh(linuxAutostart.replaceAll('\n', '\\n'))} > /etc/xdg/autostart/cortextrace.desktop\n` : ''}${install}\n`;
  return {
    managed_keys: MANAGED_KEYS,
    windows: { msi_command: win, intune: { install: 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File install-cortextrace.ps1', uninstall: 'msiexec /x {PRODUCT-CODE} /qn', detection: 'File: %ProgramFiles%\\Cortextrace\\Cortextrace.exe exists' }, sccm_workspace_one: 'Same script as the install program, run for the system.' },
    macos: { mobileconfig, pkg_install: `${m ? `${unixManaged(m, MAC_DIR)}${macAutostart}` : ''}installer -pkg cortextrace.pkg -target /\n`, jamf: ['Upload cortextrace.pkg to Settings > Packages.', 'Upload the configuration profile (Computers > Configuration Profiles) scoped to the target group.', 'Add the lines above the installer command as a script that runs before the package.', 'Create a policy with both, trigger Enrollment Complete + Recurring Check-in, scope to the same group.'], kandji: ['Library > Add New > Custom App: upload cortextrace.pkg, run at enrolment, with the lines above the installer command as its preinstall script.', 'Library > Add New > Custom Profile: upload the mobileconfig.', 'Assign both to the Blueprint.'] },
    linux: { deb: linux('apt-get install -y ./cortextrace.deb'), rpm: linux('rpm -i cortextrace.rpm'), managed_config: json ?? '{}',
      ansible: `${json ? `- name: Cortextrace settings folder
  ansible.builtin.file: { path: ${LINUX_DIR}, state: directory, mode: "0755" }
- name: Cortextrace fleet settings
  ansible.builtin.copy: { dest: ${LINUX_DIR}/managed.json, mode: "0644", content: ${sh(json)} }
- name: Cortextrace enrolment token (the app empties it after use)
  ansible.builtin.copy: { dest: ${LINUX_DIR}/enrol-token, mode: "0666", force: false, content: "{{ cortextrace_enrol_token }}" }
  no_log: true
` : ''}- name: Install Cortextrace
  ansible.builtin.apt: { deb: "${url}/cortextrace.deb" }
`,
      puppet: `${json ? `file { '${LINUX_DIR}': ensure => directory, mode => '0755' }
file { '${LINUX_DIR}/managed.json': content => '${json}', mode => '0644' }
file { '${LINUX_DIR}/enrol-token': content => $cortextrace_enrol_token, mode => '0666', replace => false, show_diff => false }
` : ''}package { 'cortextrace': ensure => installed, provider => 'dpkg', source => '${url}/cortextrace.deb' }
` },
    chromeos: 'Extension only: force-install the browser extension through Google Admin console (Devices > Chrome > Apps and extensions).',
    token_note: 'Replace <ENROLMENT_TOKEN> with a multi-use token (device cap and expiry) minted on the fleet server, one per deployment wave. On a computer with several users only the first one enrols with it.',
    approvals_checklist: ['System extension approval', 'Network extension approval', 'Full disk access (privileged mode only)'],
  };
}

// ---------- service ----------
export interface MdmHost { db: () => DatabaseSync; store: ConnectorStore; deps: () => MdmDeps; now: () => number; stopped: () => boolean }
export class MdmService {
  private h: MdmHost;
  constructor(h: MdmHost) { this.h = h; }
  client(row: ConnectorRow) { return createMdm(row.config, this.h.deps()); }
  async test(id: string): Promise<TestResult> {
    const row = this.h.store.get(id);
    if (!row || row.kind !== 'mdm') return { ok: false, detail: 'MDM connector not found' };
    try { return await this.client(row).test(); } catch (e) { return { ok: false, detail: (e as Error).message }; }
  }
  /** Reads devices into wse_mdm_devices; a device enrolled twice (two MDMs, or MDM plus manual) is one row by hardware serial. */
  async sync(id: string): Promise<{ devices: number; error: string | null }> {
    const row = this.h.store.get(id);
    if (!row || row.kind !== 'mdm' || !row.enabled) return { devices: 0, error: 'not enabled' };
    let n = 0;
    try {
      const c = this.client(row); let cursor: string | null = null;
      const up = this.h.db().prepare(`INSERT INTO wse_mdm_devices (device_key,connector_id,mdm_id,serial,hostname,os,os_version,owner_email,compliant,managed,last_check_in,synced_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(device_key) DO UPDATE SET connector_id = CASE WHEN COALESCE(excluded.last_check_in,0) >= COALESCE(wse_mdm_devices.last_check_in,0) THEN excluded.connector_id ELSE wse_mdm_devices.connector_id END,
          mdm_id = CASE WHEN COALESCE(excluded.last_check_in,0) >= COALESCE(wse_mdm_devices.last_check_in,0) THEN excluded.mdm_id ELSE wse_mdm_devices.mdm_id END,
          hostname=excluded.hostname, os_version=excluded.os_version, owner_email=COALESCE(excluded.owner_email, wse_mdm_devices.owner_email), compliant=COALESCE(excluded.compliant, wse_mdm_devices.compliant), managed=excluded.managed,
          last_check_in=MAX(COALESCE(excluded.last_check_in,0), COALESCE(wse_mdm_devices.last_check_in,0)), synced_at=excluded.synced_at`);
      for (let i = 0; i < 200 && !this.h.stopped(); i++) {
        const page = await c.listDevices(cursor);
        for (const d of page.items) { up.run(d.serial ? `sn:${d.serial.toLowerCase()}` : `${id}:${d.mdm_id}`, id, d.mdm_id, d.serial, d.hostname, d.os, d.os_version, d.owner_email, d.compliant == null ? null : d.compliant ? 1 : 0, d.managed ? 1 : 0, d.last_check_in, this.h.now()); n++; }
        cursor = page.next_cursor; if (!cursor) break;
      }
      this.h.store.setStatus(id, 'ok', null, { at: this.h.now() });
      return { devices: n, error: null };
    } catch (e) { this.h.store.setStatus(id, 'failing', (e as Error).message); return { devices: n, error: (e as Error).message }; }
  }
  async syncAll() { for (const c of this.h.store.list('mdm')) { if (this.h.stopped()) return; if (c.enabled) await this.sync(c.id); } }
  devices() { return (this.h.db().prepare('SELECT * FROM wse_mdm_devices ORDER BY hostname LIMIT 5000').all() as any[]).map((r) => ({ ...r, compliant: r.compliant == null ? null : !!r.compliant, managed: !!r.managed })); }
  /** Deployment through the connector (write scope, admin and audit are enforced by the caller). */
  async deploy(id: string, p: DeployPackage) {
    const row = this.h.store.get(id);
    if (!row || row.kind !== 'mdm') throw new Error('MDM connector not found');
    return this.client(row).deployPackage(p);
  }
}
