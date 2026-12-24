# Move to a new node: close and send home

> **Do not run `konsensus move-home` with an open channel (v0.3.0-rc10 up to now).**
> It cannot close a channel: every pass ends with `Close pending/error: ... invalid digit found in string`.
> After you type the confirmation, the node also refuses to start (`move-home migration journal exists`).
> No money is sent by this fault, but the box can neither leave nor start.
>
> - **To leave now:** keep both boxes online and close each channel through the owner API
>   (`POST /api/v1/payments/close-channel`), wait until the close has confirmed, then send with
>   `POST /api/v1/payments/send-onchain`. `move-home` itself works once no channel and no unfinished close is left.
> - **Already stuck?** Do not delete the journal and do not restore an old copy of the folder. Run the same
>   `move-home` command again and leave it running, so that your side is online (its own close still fails).
>   Then ask the other side of each channel to close it from their node. If your side is offline when they
>   close, it can become a one-sided close, and money can be locked for up to about two weeks.
>
> A fix is being prepared.

`konsensus move-home` migrates funds from a healthy embedded LDK node using its
**current, original live state**. It does not import SCBs or repair a lost disk.
Static channel backup restore is disabled, including preview: the pinned LDK
cannot safely start historical channel state. A stale commitment can lose the
whole channel. There is no override flag or production feature to unlock it.

## Before starting

Create a receiving address on the destination wallet/node, verify it there, and
keep its recovery material. The address must match the source Bitcoin network.
Stop the source's normal `konsensus` service and disable automatic restart while
migrating. Run the command as the node owner on its local console (an SSH session
with a controlling terminal also works). The existing state-generation lock
prevents concurrent normal startup or two maintenance processes.

This command has no HTTP endpoint. Pairing tokens, device keys and budget grants
cannot authorize it. It uses `/dev/tty` for explicit owner consent; piping `yes`
or passing an API token does not authorize a send. For an encrypted seed it
prompts for the password, or accepts the existing `--password-fd N` mechanism.
No new mnemonic is created or copied. Never point it at an old directory copy.

## A box that an earlier version locked

In every release from v0.3.0-rc10 to v0.3.0-rc28 this command could not close a
channel. Each pass printed `Close pending/error: UserChannelId(…): invalid digit
found in string`, with the partner online or offline and with `--force-close`.
Nothing was closed and nothing was sent, but the box had written
`ldk/move-home.json`, and `konsensus start` refused from then on. The money is
where it was. Never delete the journal and never go back to an older copy.

1. Install a version with this fix, on the same box, over the same data.
2. Decide. To **stay** with this box, take the move back:

   ```sh
   konsensus move-home --config /path/to/konsensus.toml --cancel
   ```

   Type `CANCEL MOVE HOME`. Then `konsensus start` works as before.
3. To **leave**, run the same `move-home … --confirm` command as the first time,
   with the same destination and fee rate. It now closes the channels. If you no
   longer know them, any other destination is refused with a message that names
   the first one. To choose a new address, cancel (step 2) and begin again.
4. If a partner stays away, add `--force-close` as described below.

`--cancel` is refused once a close was asked for or a send was approved, also if
the box lost power at that moment and cannot know whether the partner heard it.
Then the only way is forward: run the command with `--confirm` until it reports
that the move is complete. A partner that is offline was not asked, so waiting
for one does not take the way back away. The old journal is kept beside the
store as `move-home.cancelled-….json`.

## Preview and begin

```sh
konsensus move-home --config /path/to/konsensus.toml \
  --destination ADDRESS_FROM_NEW_NODE --fee-rate 2
```

The default is preview. It starts and synchronizes the current live LDK node,
which can process existing protocol obligations; it does not request migration
closes or destination sweeps. The preview lists channels/peers, wallet balances,
anchor reserves, pending claims and unrelated local spend reservations, an approximate cooperative-close fee range
from LDK's current fee estimates, and the selected sweep rate in sat/vB.
The closing range assumes 200 vB per outbound channel and includes the configured
force-close avoidance allowance. It is an estimate, not a cap: peer negotiation,
actual transaction size and fee changes affect it. The reported Lightning value
is an estimate, excludes some commitment fees, and can change with HTLC outcomes.
Do not add pending sweep values to wallet values; they can overlap during sync.

```sh
konsensus move-home --config /path/to/konsensus.toml \
  --destination ADDRESS_FROM_NEW_NODE --fee-rate 2 --confirm
```

Type the exact `MOVE HOME ADDRESS` line on the controlling console. This records
the plan in `<mnemonic-parent>/ldk/move-home.json`, then requests cooperative
closure of all current channels. New inbound channels/payments are refused in
maintenance mode, and no app/API service or automatic liquidity client is started.
LDK can still fulfill existing channel/chain obligations.

The command reports pending closes, errors, HTLC resolutions, confirmation
requirements and CSV delays. A channel disappearing from the open-channel list
is **not** evidence its funds are available. It retains all wallet funds until
there are no open channels, Lightning claims, pending LDK sweeps or anchor
reserves. The journal also makes ordinary `konsensus start` refuse this store.

Even after a closing output's sweep confirms, LDK may retain it as
`AwaitingThresholdConfirmations` until `PRUNE_DELAY_BLOCKS` confirmations.
Migration waits for that pending sweep to be pruned before offering the final
destination sweep. The pinned horizon is 4,038 blocks (roughly four weeks at
ten minutes per block); the regtest mines this horizon when it encounters that
state. Keep the current live store and journal and allow chain synchronization
to continue; a confirmed close alone does not end this wait.

When funds are spendable, it previews the **exact** destination amount, mining
fee, and transaction ID. Type the separate `SEND … FEE … TO …` line to approve
that sweep. There is exactly one output, to the given address; no change output.
A changed wallet requires another preview. An address belonging to the source
wallet is rejected. The sweep rate is fixed in the plan (1–10000 sat/vB).

Fees for channel closes and LDK's intermediate claims are ordinary Bitcoin
mining fees; those intermediate claim outputs go to the source wallet before
its final drain. The only external migration recipient is your address.

## Unresponsive peers: explicit force-close

Prefer a cooperative close first. If a peer stays disconnected or stays connected
but stalls closing negotiation, stop the maintenance command with Ctrl-C and
resume with the same plan plus:

```sh
konsensus move-home --config /path/to/konsensus.toml \
  --destination ADDRESS_FROM_NEW_NODE --fee-rate 2 --confirm \
  --force-close USER_CHANNEL_ID --confirm-force-close
```

Use the plain number shown as `id` in the channel preview (the owner API calls
it `user_channel_id`); repeat
`--force-close` to name several channels. The command additionally requires the
exact `FORCE CLOSE …` line on the console. It refuses unknown channels. This
separate consent permits force-close regardless of connection state or whether
a cooperative request succeeded; disconnected peers cannot accept that request.
Successful cooperative requests are recorded, and channels already shutting
down are left to negotiate without repeated close requests or journal writes.
There is no automatic fee-negotiation timeout escalation. A narrow patch to the exact
pinned Lightning 0.2.2 enables this policy before every maintenance startup
(see `vendor/lightning/BITSOV-PATCH.md`). A connected but stalled peer remains
pending until it finishes negotiation or the owner explicitly authorizes force-close.

Force-close uses current live state and can cost more, require a CSV delay, and
leave HTLCs unresolved for much longer. Existing LDK protocol behavior can still
close a channel on peer/protocol failure; the flag controls owner-requested
force-closes, not Lightning protocol obligations.

## Restart, status and completion

Ctrl-C pauses the console job and stops LDK cleanly. Restart the same command
with the same config, destination and fee rate. Without `--confirm` it only
previews current state. With it, repeat the owner confirmation to continue;
previously recorded force authorization and sweep consent survive a restart.
Each new sweep still requires its own exact-amount confirmation.

Signed sweep bytes and consent are fsynced before any broadcast. On a crash or
unknown broadcast result, resume rebroadcasts **that same transaction**, never
a replacement send to a different address. Zero confirmations means locally
queued, mempool/unconfirmed, or unknown; it is not a claim of chain acceptance.
If a sweep input is missing or spent by a conflicting/replacement transaction,
replay stops with the sweep ID and an error instead of reporting zero confirmations
forever. Keep the journal and live store, synchronize the chain view, and investigate
the sweep and its input transactions. Resume only after resolving the cause; this
command does not automatically replace the approved sweep or clear its reservation.
Completion requires a successful chain sync, no remaining channels/claims/sweeps/
wallet balance, and at least six confirmations for every migration sweep.

If the backend is offline, fees exceed available funds/dust, a previous unrelated
local spend remains reserved, or journal persistence fails, the operation stops
with the error and retains its journal. Resolve the cause and resume. There is
no automatic RBF/fee increase, journal reset, destination change, or reservation
abandonment. Investigate unrelated reservations before beginning migration.
Do not delete or edit the journal to bypass a refusal. Keep the original live
store and seed after completion for reorgs or late payments; rerunning the same
plan can sweep newly arrived funds after a fresh amount/fee confirmation.
The source's normal service remains locked after completion. Use a fresh node
identity and receiving wallet for the new node.

Whitelist/relationship recovery remains a separate explicit command:
`konsensus whitelist restore --config … --from whitelist-latest.aes`.
SCB restore no longer auto-applies this sidecar.

## Tests

```sh
cargo test -p konsensus-lightning --test move_home --test scb_restore_locked
cargo test -p konsensus-node --bin konsensus move_home
cargo test -p konsensus-node --bin konsensus scb_restore
cargo test -p konsensus-lightning --test move_home_regtest --no-run
BITCOIND_EXE=/path/to/bitcoind cargo test -p konsensus-lightning \
  --test move_home_regtest -- --ignored --nocapture
```

`scripts/regress/move_home_regtest.sh` runs both ignored regtests; the nightly
regtest workflow does the same. The second one starts from the journal of a box
that an earlier version locked, with its partner gone, and gets the money back.
The first one creates and advances a real channel, asserts the historical
restore entry point cannot write/start/broadcast, closes using current state,
restarts during cooperative negotiation and after durable sweep consent but before broadcast, and verifies the
single destination output and confirmed completion. It needs Bitcoin Core;
the default tests do not download or run it.
