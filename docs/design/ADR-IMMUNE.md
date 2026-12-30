# ADR-IMMUNE: a local immune layer inside the payment doctrine

- **Status:** Proposed. Docs only. No node, wire or app change follows from this ADR until it is accepted, and the open choices A, B and C below are answered.
- **Checked against:** `origin/main` 4f550067.
- **Authority:** this ADR sits under `docs/DESIGN-REASONING.md` (§0 order of authority). Where they disagree, that doc wins and this one is wrong.

## 1. Context

The idea is that a BitSov network should resist abuse the way a body does: every cell guards itself, cells learn from what hits them, and a warning can travel to neighbours. It is an analogy (`DESIGN-REASONING.md` §8, rules of use), not a claim.

The doctrine it has to live inside is already locked:

- **P2, payment is the connection.** Admission is a settled, recipient-bound, single-use payment, re-proven per act.
- **P3, Bitcoin anchors energy, never the graph.** No trust, relation or score is ever written to the chain.
- **"Abuse is signed local evidence, never a global blacklist"** (§2), and §5 refuses a global censor or blacklist and a public trust graph.
- **Timechain entrainment** (§8) synchronises public facts by block height. It transmits nothing and carries no trust.

### 1.1 What the node does today

| Piece | Status at 4f550067 | Where |
|---|---|---|
| Settlement-gated admission with a hard 1,000 msat floor | Built | `crates/konsensus-core/src/gate.rs` (`price_with_floor_msat`) |
| Invalid-frame and memory budget: disconnect and a 60 s ban | Built; in memory, one node, keyed on a node id that is free to replace | `crates/konsensus-message/src/transport/mod.rs` (`INVALID_FRAME_BUDGET`, `FRAME_BAN_DURATION`), `transport/messaging.rs` |
| Per-source limit on first-contact admission quotes | Built | `crates/konsensus-node/src/admission_quotes.rs` |
| Settlement synapse: potentiation on acknowledged sends, ×0.95 on a rejected send, discount = 0.5 × weight | Built in part; payments do not move the weight; inbound abuse moves no weight; weights are lost on restart | `crates/konsensus-routing/src/weight.rs`, `crates/konsensus-node/src/node.rs` |
| Block-counted decay (half-life 144 blocks) | Library with tests; no production caller | `weight.rs` (`apply_decay_at`) |
| A wire kind for vouching (`KIND_PEER_ENDORSE`) | Reserved; no handler | `crates/konsensus-core/src/kind.rs` |
| Warning or evidence sharing between nodes | Not built | none |
| Strikes for well-formed but abusive acts (unpaid proofs, replays, invoice floods) | Not built | none |

## 2. Decision (proposed)

The immune layer is **homeostasis, priced in sats**. Every node defends itself; no node defends the network for anyone else. Five parts, each inside the doctrine above:

1. **The door: admission by payment only, never reputation.** Nothing reaches a node without a settled, recipient-bound, single-use payment, re-proven per act. A flood pays its victim. No score, strike or warning may refuse a valid paid act on score alone, and none may widen admission either (no free calls, no raised caps).
2. **The reflex: strikes move price, priority and a bounded local suspension, never entry.** A node that receives junk, replays or unpaid proofs records first-hand strikes against that key. Strikes raise the price it quotes that key and lower that key's queue priority. Repeated first-hand protocol violations may earn a **bounded local suspension** (choice B). A suspension is local to the node that saw the violation and expires on its own.
3. **Memory: synapses decay on block height.** Each node keeps its own synapses with its contacts. Paid, delivered acts strengthen them; failures and strikes weaken them. They survive restart and decay on the **block-height clock** of the node's own tip, so every node forgets at the same pace without talking to anyone. Weights never leave the node, except the existing price discount sent to the peer it concerns, and are never written to Bitcoin.
4. **The warning: one hop, signed, paid, k-of-n, never forwarded.** A node may send its own contacts signed first-hand evidence about a key: receipts and failure receipts, never content. Each delivery is a normal paid act. The receiver weighs it by its own synapse with the sender, acts automatically on negative evidence only when at least *k* of its own contacts agree, never forwards it, and lets it expire by block height. There is no list, no registry and no global score.
5. **The header check is a clock check, not trust.** Nodes may compare the latest block header they each see ("same chain, now"). That is a consistency check of the shared clock. It does not measure honesty, ownership, software or what a node stores, and it never feeds a trust value.

**The goal is measurable:** an attacker spends more sats per unit of harm than the defenders spend to contain it, and honest nodes are almost never suspended by mistake. Until a measured run shows that (§5), it is a design goal, not a property, and nothing public may say otherwise.

### 2.1 What this ADR rules out

- A global score, blacklist, registry, DHT or reputation service.
- Forwarding or re-gossiping a warning.
- A trust degree that decides who may pay to enter.
- Writing any weight, strike or warning to the chain.
- Machine-learned scoring.
- Treating the header check, or any proof of holding chain data, as evidence of good faith.

## 3. Open choices: proposed defaults, not decided

These are proposed defaults only. None of them is decided, and none may be built before the answer is recorded here.

| | Question | Proposed default | Caveat that must be resolved before building |
|---|---|---|---|
| **A** | May nodes share attacker identities, given "no global blacklist"? | Only as part 4: one-hop, signed, first-hand evidence to the sender's own contacts; each delivery paid; weighed by the receiver; k-of-n before any automatic action; never forwarded. | **k = 2 is untested against collusion in small circles.** Two colluding contacts could suspend an honest key for you. The simulation must measure this (m3 with the collude attacker) before *k* is fixed. |
| **B** | May a trust degree refuse entry? | No. It may move price, priority, rate and a **bounded local suspension**, never admission. | "Bounded" needs a unit. Proposed: counted in **blocks** on the node's own tip (for example 144), so it follows entrainment. A suspension may only follow first-hand protocol violation or k-of-n evidence, never a low score alone. |
| **C** | "Entrainment" is used for two things | Keep entrainment = phase (BSP-0004). Give the archive-validation idea its own name ("chain carry proof") and its own proposal after a red team. | As a **trust input** archive validation fails: one chain copy serves any number of identities, and pruned or light nodes would be ejected. Keep only the header check as a clock-consistency check (part 5). Whether to keep or drop chain carry proof entirely is part of this choice. |

## 4. Threat model of the immune design itself

The layer adds new surfaces. Each one needs a named defence and a measurement before the part that creates it is built.

| Threat | How it works | Defence in this design | Measured by |
|---|---|---|---|
| **False report / smear** | An attacker pays to send evidence that an honest key is hostile. | Evidence is first-hand and signed; the receiver weighs it by its own synapse with the sender; no automatic action below *k* reporters; suspension is bounded and local. | m3 with the smear attacker |
| **Identity rotation** | A node id is free to mint, so an attacker drops a key as soon as it is struck or reported. | Every new key pays full price, with no discount and its own first contact; the strike cost stays with the victim's income, not with the attacker's identity. | m2 including rotations; m5 |
| **Small-circle collusion** | *k* colluding contacts of a victim agree on a false report. | *k* is chosen from measurement, not by assumption; evidence from new or weak synapses is weighted down; suspension only bounds service, never admission. | m3 with the collude attacker at k = 2 |
| **Who-pays-whom leak** | Shared receipts reveal which keys paid each other and when. | Evidence carries the minimum: the accused key, the failure class, a block height and the reporter's signature; never content, amounts or third-party keys; only to the reporter's own contacts. | Review of the evidence format with golden vectors before any wire change |
| **Replay of old evidence** | Valid but old evidence is re-sent to keep a key suspended. | Evidence expires by block height; the receiver keeps a replay set per reporter; old evidence is ignored. | Unit tests on the evidence type; m3 over long runs |
| **Evidence flooding** | Warnings used as a new spam channel. | Each delivery is a normal paid act through the same gate; no free lane. | m1 counts warning deliveries as defender cost |
| **Amplification** | One report fans out across the network. | Never forwarded: one hop only. | Code review; a sim assertion that no node relays evidence |
| **Restart amnesia** | An attacker waits for a restart to wipe strikes and weights. | Weights and strikes persist; decay is by block height, not wall clock. | m2 with restarts |
| **Clock attacks on decay** | Skewed time or a stale tip changes decay or suspension length. | Height only, never block timestamps; the node's own fail-closed tip; no action on a stale tip. | Height-skew simulation |

## 5. Metrics and proposed pass lines

`scripts/regress/sim_many_nodes.py --attack all` emits one JSON summary per run with these metrics. A metric today's node cannot produce is `null` with a reason, never a guess.

| # | Metric | Definition | Proposed pass line (not accepted) |
|---|---|---|---|
| m1 | **Cost ratio** | Attacker sats spent ÷ defender sats spent (including warning deliveries), per unit of harm. Harm = an honest compose refused or delayed past a bound. | m1 > 1 at 30 nodes for every attacker mode |
| m2 | **Time to isolate** | Steps (later blocks) from the first attack act until a targeted node stops serving the attacker key **and its rotations**, per node | Reported; no line until the warning layer exists |
| m3 | **False-suspend rate** | Honest keys suspended ÷ honest keys, including under the smear and collude attackers | m3 = 0 with no smear; m3 ≤ 1 % with smear at k = 2 |
| m4 | **Honest delivery under attack** | Share of honest paid composes delivered exactly once during the attack | m4 ≥ 95 % |
| m5 | **Rotation advantage** | m1 with rotation every *k* acts ÷ m1 without rotation | m5 ≤ 2 |

Rules:
- Every immune change states which metric it moves and shows the numbers before and after.
- Runs happen on CI runners or an isolated machine, with mock Lightning and a mock chain, on ephemeral loopback ports. Never against a live node.

## 6. Kill criteria (written before any code)

- **Stop the warning layer (part 4)**, and keep only the local layers, if at 30 nodes either:
  - rotation makes m1 < 1, or
  - smear at k = 2 gives m3 > 1 %.
- **Stop any chain-carry or archive work** if its red team cannot show a cost per identity, rather than a cost per operator.

## 7. Sequence

| Stage | What | Precondition |
|---|---|---|
| S0 Decide | This ADR; answers to A, B and C | none |
| S1 Measure | Attacker modes in the many-node runner; a scheduled job that publishes m1–m5 per head; the baseline for today's code | none (test-only) |
| S2 Substrate | Small PRs, each with simulation numbers before and after: (i) persist weights across restart; (ii) settled payments potentiate; (iii) first-hand inbound strikes move price and priority, plus the bounded local suspension of B; (iv) block-height decay fed from the owned tip. No wire change. | ADR accepted; owned, fail-closed tip proven (`docs/design/OWNED-TIP-STEP1.md`) |
| S3 Warning v0 | An evidence-digest spec with golden vectors; then a flag-gated, signet-only implementation: one hop, paid delivery, k-of-n, expiry by height. The header check as its own proposal if C keeps it. | BSP-0004 phase accepted; multi-hop delivery proven; S1 shows the pass lines are reachable |
| S4 Multi-machine | The same attackers at small scale on signet across at least three machines | S3 |

At most one immune PR is in flight at a time. Every stage is reviewed as security-relevant.

## 8. Baseline today (S1)

The S1 runner measures today's node without adding any defence. Expected shape:
- **m1, m2 and m5 are null.** Defenders spend nothing, because no warning exists. A paid, well-formed attacker is never isolated, because no strike rule exists.
- **m3 and m4 are measured.** m3 is read from the transport ban lines; m4 from the honest composes in each attack phase.

The numbers for a given head are in the job's JSON artifact, not in this document.

## 9. Consequences

- The immune idea gets one written shape that stays inside P2, P3 and §5 of the design reasoning, and its own way to fail (§6).
- Public copy stays at the status of the code: "every contact is paid; a flood pays its target" is true today. "Each node learns from its own paid history" is built only in part. "Nodes warn their own contacts" is vision.
- Never use "instantly", "network-wide" or "validates the archive". Never say "immune system" without "like".
