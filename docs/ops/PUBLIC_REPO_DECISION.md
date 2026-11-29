# Public Repo Decision

**Decision date:** 2026-07-08
**Decision:** Refresh `MindLink-ApS/BitSov-bitsov` as the public protocol repo
from a fresh allowlisted export. Earlier development history stays private.

## Repositories

### Public

- `MindLink-ApS/BitSov-bitsov` — open protocol, reference node, API/CLI, tests,
  and public protocol docs. After debut this is the canonical public protocol
  development repo, not a stale downstream showroom. The post-merge refresh
  removes `frontend/` from this protocol tree.
- The reference desktop app/client will be published later as its own public
  repository; it is not yet published. It consumes the public node API and
  must remain optional.
- `BitSov/bitsov-rfcs` — optional later split for ADR/RFC governance.
- `BitSov/bitsov.dev` — optional public docs site generated from scrubbed docs.

The repo-name decision is closed by D1/D2 in
`docs/ops/LAUNCH_DECISION_REGISTER.md`: no fresh `bitsov-core` repo for the
developer debut. Website metadata, release URLs, and public copy must point to
`MindLink-ApS/BitSov-bitsov` for protocol, and to the app repository for the
reference app once it is published under the launch gates.

### Private

Operational, deployment, distribution and business code lives in private
MindLink repositories. See [OPEN_CORE_BOUNDARY.md](OPEN_CORE_BOUNDARY.md) for
the public boundary.

## Immediate Public Exclusions

- `konsensus.db` and all runtime databases
- private strategy drafts
- long-form legal/operator charters with subpoena, warrant-canary, or product
  comparison claims until reviewed as public copy
- internal working notes, raw session state, and private roadmaps
- operations, automation and cloud scripts
- live deploy inventories under `deploy/`
- app-store signing, APNS/FCM, customer profile registries
- any GCP project IDs, secret names, Slack/PagerDuty hooks, node IDs, IPs,
  balances, channel IDs, txids, or customer names

## Gate

No public flip until:

- full tree and history secret scan have clean reports
- branch protections, CODEOWNERS, CONTRIBUTING, SECURITY, and release policy are
  in place
- the first public release artifact has checksums and signatures
- README/docs no longer describe managed keys, custodial LNbits, or Tier-3 cloud
  hosting as an available path
