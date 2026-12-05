# n8n-nodes-breachspider

<p align="center"><img src="https://raw.githubusercontent.com/Citedrelevance/n8n-nodes-breachspider/main/assets/breachspider-logo-800w.jpg" alt="BreachSpider logo" width="400" height="225"></p>

This is an n8n community node. It lets you use [BreachSpider](https://breachspider.com) in your n8n workflows.

BreachSpider matches industrial (ICS/OT) and IT devices to the CVEs that affect their **exact firmware version**. It reads
vendor CSAF advisories, CISA ICS advisories and NVD, and returns each finding with its source and the vendor's fix or
mitigation.

[n8n](https://n8n.io/) is a [fair-code licensed](https://docs.n8n.io/reference/license/) workflow automation platform.

[Installation](#installation)
[Operations](#operations)
[Credentials](#credentials)
[Compatibility](#compatibility)
[Usage](#usage)
[Resources](#resources)
[Version history](#version-history)

## Installation

Follow the [installation guide](https://docs.n8n.io/integrations/community-nodes/installation/) in the n8n community
nodes documentation. The package name is `n8n-nodes-breachspider`.

## Operations

**Device**

- **Check**: send vendor, product and version as your inventory writes them (an order number also works; no CPE
  needed). Returns one item per device with an `assessment`:
  - `affected`: at least one CVE is confirmed for this exact version;
  - `needs_review`: the device could not be checked completely (not resolved, matched only as a family, or the version
    could not be compared). This is **not** a clean result;
  - `no_confirmed_cves`: no CVE is confirmed for this version. This is not a statement that the device is secure.

  Each CVE carries its applicability, reason, CVSS, EPSS, CISA known-exploited flag, the fix (vendor-stated or derived,
  with the advisory id) and vendor advisory links. Turn off **Simplify** for the full API result. Options: confirmed
  only, known exploited only.
- **Check for Changes**: re-check a device by the `result_hash` (and optional `status_hash`) of an earlier check. Says
  whether its findings or status (known-exploited, lifecycle, firmware) changed. Much cheaper than a full check.

**CVE**

- **Get**: one CVE with scores, known-exploited status, affected vendors and products, and references.

The node can also be used as a tool by n8n AI agents.

## Credentials

Create a **BreachSpider API** credential with your API key (starts with `bs_live_`). Get a key, including a free
14-day trial key, at https://breachspider.com/developers. The key is sent as a Bearer token to
`https://breachspider.com/api` only.

## Free trial and plans

[Start a free 14-day trial](https://breachspider.com/developers/start?from=github-n8n): 750 device checks, no card needed.
Monthly plans cover every integration: [see plans and pricing](https://breachspider.com/developers/pricing).

## Compatibility

Built with `@n8n/node-cli` 0.58 against `n8n-workflow` 2.49. Requires n8n 2.46.1 or later (uses `toPathSegment`).

## Usage

- Check each row of an asset inventory: read the inventory (spreadsheet, CMDB, database), map vendor, product and
  version into **Device > Check**, then route `assessment = affected` to a ticket or alert.
- Keep `result_hash` and `status_hash` from each check, and run **Check for Changes** on a schedule to be told only when
  something changes.
- Use a neutral **Asset ID** (for example `PLC-01`). Never send host names, IP or MAC addresses or serial numbers.

## Resources

- [n8n community nodes documentation](https://docs.n8n.io/integrations/#community-nodes)
- [BreachSpider API documentation](https://breachspider.com/docs/api/overview/)
- [BreachSpider OpenAPI description](https://breachspider.com/openapi.json)
- [Support](https://breachspider.com/support)

## Version history

- 0.1.0: first release (Device: Check, Check for Changes; CVE: Get).
