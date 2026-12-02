# Community rule marketplace (v2, item 36)

People publish detection rules, gate policy templates, compliance mappings, MCP server reputation entries and egress allowlist templates as **signed rule packs**. CorteXtrace installs them as data, after verifying a signature against keys you pinned, into dry-run first.

## Safety model

| Threat | What stops it |
|---|---|
| Unsigned or edited pack | Loaded only if the envelope signature (Ed25519 over `cortextrace/rule_pack/v1` + canonical JSON payload) verifies against a trusted key and the payload hash matches. Anything else is refused and nothing changes (fail closed). |
| Pack signed by a key nobody chose | The key named in the file must equal a key pinned in `marketplace.trusted_keys` (or built into the app). A file never vouches for its own key. |
| Publisher key swap or takeover | The first install of a `pack_id` records its key; later versions must be signed by the same key. |
| Downgrade or replay of an old version | A high-water mark per pack id survives uninstall; an older version is refused. Same version with different content is refused. An index older than the one seen is refused (rollback). |
| Revoked (harmful or broken) pack | The signed index lists `revoked` versions. A revoked pack is disabled everywhere (gate policies set to `disabled`, detection rules disabled, mappings dropped), a HIGH alert is raised and audited, and it cannot be reinstalled. Revocation only applies to packs signed by the same key as the index. |
| Executable content | Packs are data: gate-policy YAML, Sigma-like rules and compliance mappings. YAML alias count is capped, regexes must pass the RE2-subset check, nothing is evaluated as code. |
| A pack weakening protection | Installed policies are namespaced `mp.<pack>.<item>` so they cannot overwrite your own. Gate policies may only `ask` or `deny` (never `allow`). They install in dry-run (`observe` for detection rules). An update that narrows or removes an enforced rule, changes an active detection rule, or drops enforced items needs the admin role and a reason (the same `checkChange` path as every weakening), and is refused outright for auto-update. |
| Malicious index URL | A pack URL must be https and on the same origin as the index (or relative). Only `https` sources are fetched (loopback http is allowed for local mirrors). Size and time limits apply. |
| Broken or lying rules | Every rule must carry positive and negative examples; install runs them and refuses the pack if any behaves differently from what it declares. |

Installing, promoting and removing need the `policy_admin` (or admin) role and are audited (`marketplace.pack_installed`, `_updated`, `_removed`, `_revoked`).

No telemetry is collected. "Hit statistics" are computed locally from your own detections and gate decisions; ratings and download counts shown in the catalog are values the publisher or your mirror put in the signed index.

## Using it

1. **Pin a publisher key** (Marketplace, Trusted publisher keys, or `marketplace.trusted_keys`). This is a weakening change: admin role and a reason. Confirm the fingerprint with the publisher over another channel. The build ships no pinned project key until release (`PINNED_PUBLISHER_KEYS` in `src/marketplace/service.ts`); see V2_MANUAL_CHECKS.md.
2. **Set a source**: `marketplace.source_url`, an https URL or local path of a signed index. Nothing is fetched until you set it. Enterprises can mirror `cortextrace/community-content` internally and sign their own index.
3. **Refresh the index**, browse (category, search), open an item to see its rule logic and examples, **Install to dry-run**. Gate policies run in `dry_run` (decisions recorded as would-be, nothing blocked); detection rules run in `observe`.
4. **Promote** after reviewing the dry-run results. Promotion is a separate, audited step.
5. Updates show as notices. `marketplace.auto_update` is off by default and turning it on is a weakening change; even then an update that would weaken anything is skipped and left for a person.

## Pack format

A signed file is `{ "format": "cortextrace-rule-pack/1", "publisher_key": {key_id, public_key}, "envelope": {...} }`. The envelope payload is a canonical-JSON `RulePack`:

```json
{ "apiVersion": "cortextrace.io/v2", "kind": "RulePack", "pack_id": "acme-pack", "version": "1.0.0", "name": "...", "publisher": "...",
  "license": "Apache-2.0", "created_at": 0,
  "items": [ { "id": "gate-rm", "type": "gate_policy|detection_rule|compliance_mapping|mcp_reputation|egress_template", "name": "...", "content": "<YAML>",
               "tests": { "positive": [ ... ], "negative": [ ... ] } } ] }
```

- `gate_policy`: a v2 `Policy` document; examples are ActionRequests.
- `mcp_reputation`: `server`, `verdict` (`malicious` or `suspicious` only) and `reason`. It compiles to a gate policy on `mcp_call` actions for that server (`malicious` denies, `suspicious` asks), installs in `dry_run` and is promoted like any gate policy. A good-reputation verdict is not expressible, because that would be an allow. Examples are ActionRequests.
- `egress_template`: `agent` (an agent type or `*`) and `hosts`, a list of `host[:port]` (`"*.example.com"` needs quotes in YAML; no bare `*`, top-level wildcard or IP). It installs inert. Promotion needs the admin role and a reason (it allows destinations), then adds `template` egress rules for that agent; uninstall, revocation, or an update that allows anything new removes them again (a widened update returns to dry-run). Examples are `{host, port, agent_type}` objects.
- `detection_rule`: a Sigma-like rule: `logsource.category` is the event type, selections map `field|modifier` (`contains`, `startswith`, `endswith`, `re`, or none) to values, and `condition` is one selection or `a and b`. Examples are events.
- `compliance_mapping`: a `ComplianceMapping` (see [COMPLIANCE.md](COMPLIANCE.md)); it must not replace a built-in framework.
- Licences accepted: Apache-2.0 or DRL-1.1. Size cap 1 MB. Compliance mappings, adapters and egress/MCP reputation templates beyond these three types are not part of this version (see the decisions log).

### Authoring and CI

```
npm run pack:tool -- keygen <dir>                       # publisher key (keep the PEM private)
npm run pack:tool -- validate pack.json                 # CI: schema, regex safety, all examples
npm run pack:tool -- sign pack.json key.pem pack.signed.json
npm run pack:tool -- index index.json key.pem index.signed.json
npm run pack:tool -- verify pack.signed.json publisher.pub.json
```

`validate` and `sign` exit 1 on any problem, so a malformed submission fails CI. `community-content/` in this repository is a worked example (an unsigned pack source). The two-maintainer review rule is repository policy for `cortextrace/community-content`, enforced by branch protection there, not by this app.

## API, CLI, IPC

Read: `GET /api/v2/marketplace/items`, `/items/{id}`. Control (socket only): `POST /api/v2/control/marketplace/refresh`, `/items/{pack-id}/install` (index or `pack_file`), `/items/{item-id}/promote`, `/items/{pack-id}/uninstall`. CLI: `cortextrace pack refresh|install|promote|uninstall`.
