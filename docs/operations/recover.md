# Owner-console recovery after disk loss

> **Note:** `konsensus move-home` cannot close an open channel in v0.3.0-rc10 up to and including v0.3.0-rc27.
> Use a later release; see [move-home](move-home.md).

`konsensus recover` is for a lost or wiped node. If its current live disk still
works, use `move-home`. Keep the old node disabled throughout recovery. Choose
between move-home, recover, and rebind-instance in
[restore paths](restore-paths.md).

1. Run `konsensus restore --dir NEW_DIRECTORY --tier full` and enter the recovery
   words. The directory must be empty. Restore writes an open `ldk/recover.json`
   before writing the identity/config; normal startup is fenced.
2. Set the original Bitcoin network, chain source, and hub(s) in the new config.
   A hub here is every box this one had a channel with, a friend's box too:
   recovery needs its Lightning key and address. To put this box back into use,
   also enable `lightning.liquidity` and select a hub for the final LSPS2 test.
   Without a selected hub the channel money still comes home; then
   [send everything out](#leave-without-a-hub).
3. Preview with `konsensus recover --config NEW_DIRECTORY/konsensus.toml`.
   Optionally add `--backup /path/to/scb-latest.aes`. This reads an encrypted SCB
   as a metadata index only; a copied live directory is never a recovery store.
   A stale index can omit channels opened after that snapshot. Omit `--backup`
   to scan all 2,000 scripts when the channel inventory is uncertain.
4. Add `--confirm` and type `OLD NODE IS GONE`, then `RECOVER FROM HUB CLOSE` on
   `/dev/tty`. Recovery starts an empty LDK session and connects to the hub(s).
   The hub must publish its latest commitment. No backup manager, monitor,
   monitor update, or historical commitment is loaded into this session.
5. Review each exact sweep txid, amount, fee and destination. Type the displayed
   `SEND … FEE … TO …` challenge. The default destination is the restored seed's
   first BIP84 wallet address; `--destination` selects another address on the same
   network. `--fee-rate` is sat/vB. The exact signed sweep is durably saved before
   broadcasting. Inputs must be confirmed, still unspent, and mature for CSV-1.
6. Wait for six confirmations. Identity, chain readiness and the recovered
   on-chain wallet balance are checked. Normal start remains fenced.
7. The separate verification phase creates the **canonical new live store**,
   enables only the selected LSPS2 hub, and presents a fresh-channel funding
   invoice. Before paying it, the new store must see at least 25,000 sats of
   available on-chain anchor reserve, or you must opt in to the selected hub's
   reserve waiver. The default is `trust_no_reserve = false`; an external sweep
   destination or a recovered balance below 25,000 sats may leave no reserve.
   Coins that these words owned before are looked up first and count here; see
   [old on-chain money](#old-on-chain-money).

   For the config route, set `trust_no_reserve = true` in the existing
   `[[lightning.liquidity.providers]]` entry whose `node_id` matches
   `lightning.liquidity.selected_provider`, keeping
   `lightning.liquidity.enabled = true`. Do this before recovery, or Ctrl-C,
   edit `NEW_DIRECTORY/konsensus.toml`, and resume
   `konsensus recover --config NEW_DIRECTORY/konsensus.toml --confirm` with the
   same backup/destination/fee and other plan options. Keep the same selected
   hub and new live store. There is no equivalent `recover` CLI flag or live
   config reload. The waiver requires an inbound anchor channel whose **full
   funding amount is at most 200,000 sats**; arrange this with the hub operator.
   The invoice amount does not control that capacity. Trusting the hub means
   trusting it to confirm closes for these small starter channels.
   `recover` exposes no on-chain funding-address command/API for this store.
   Without visible reserve or a qualifying waiver, recovery and normal startup
   stay fenced. See [the full config example](../v2/RECOVERY.md#4-verify-a-fresh-channel-before-normal-startup).

   Pay the invoice from another wallet. The default gross amount is 20,000 sats,
   with a 2,000-sat fee cap; use `--self-test-funding-sats` and
   `--self-test-max-fee-sats` to change these bounds. The exact quote needs typed
   consent. These funds are not taken from the on-chain sweep. After it settles,
   separately authorize the 1-sat hub test (zero routing-fee budget). Only a
   successful payment and a fresh six-confirmation recheck close the journal.
   The hub may refuse fresh liquidity until its old closing monitor is archived
   and its own sweep completes. Keep the journal open and resume later; this
   command never bypasses the hub's capital limits. An unpaid invoice can be
   replaced after expiry with fresh typed consent. Confirm failure in the paying
   wallet first: an in-flight payment can settle after expiry. Earlier invoices
   remain tracked, including after a restart.
8. Run normal `konsensus start` with the same config. It retains the newly created
   Lightning channel. The journal records closing/sweep txids and the self-test.

Interruption or any error retains the journal. Resume the same command with the
same seed, network, destination, fee rate and backup. Once verification begins,
retain that **new live store**, including `RECOVERY_STORE`; do not replace it with
a snapshot. Failed self-test payments require typed retry consent. No API token,
paired device, piped input or `--yes` flag can authorize recovery.

Core uses `scantxoutset` plus mempool-aware `gettxout`; Electrum batches script
queries; Esplora uses the configured endpoints and authentication. A seed-only
scan uses all 2,000 v2 scripts and can be expensive on Esplora. A changing chain
view or an unavailable/pruned historical transaction leaves the journal open.
Core without txindex can inspect the last 288 retained blocks for a close/sweep;
older transaction evidence requires an indexed/archive source. A zero-balance
indexed channel is resolved only from an authenticated, six-confirmation funding
spend, never from the absence of a recoverable output. Authenticated closing
transaction IDs are journaled and rechecked on resume, including long pauses.

Recovery relies on an honest reachable hub. In-flight HTLCs and legacy v1 payment
keys are not recovered. No-backup scanning cannot prove how many old channels
exist; retain the seed for late closes. The host-binding fence detects restored
copies on another host or volume; it does not prove freshness of a same-host disk
image rollback. Never start a historical copied directory.

## Old on-chain money

A new wallet starts at the block of the day it is made. With Bitcoin Core as
source a restored box therefore used to show 0 while its coins were there. Now
`recover` asks Core for its list of all unspent coins (`scantxoutset`) and puts
the ones of these words into the new wallet, with their transactions. The list
has no age limit, so there is no wallet birthday to know or to guess. On a real
network Core probably needs some minutes for it, on a small computer up to half
an hour; that is an estimate, not measured. `recover` says what it found and how
long it took. Past payments that are already spent do not come back into the
history.

Blocks that arrive while Core reads do not disturb this. The list is taken for
the block it names, and the blocks after it are read one by one: new coins are
added, spent ones taken away. A reorganisation below that block starts the
reading again. The search for channel money works the same way.

It looks at the first 1,000 receive and 1,000 change addresses, and at more
while the upper half of them is in use.

The list does not show an address that was used and is empty again. So the new
receive addresses of the box begin 200 after the last one with a coin. Only a
box that gave out more than 200 addresses after that one can still repeat an old
address. Change can go to an emptied old change address; nobody is ever given
one of those.

A **pruned** Core keeps the list whole, but not the old blocks that the wallet
needs to use a coin. If such a block is gone, `recover` stops, names the amount
and says that the money is not gone. It never goes on with a smaller sum. Then
either send the money out as described below, which needs no old blocks, or
connect a Core with all blocks, or an Electrum server, and run it again.

With Electrum or Esplora the wallet reads its history by address, as before.

## Leave without a hub

The last test needs a hub that opens a new channel. Where there is none, and on
mainnet there is none today, the box stays closed, but no on-chain money has to
stay in it:

```sh
konsensus recover --config NEW_DIRECTORY/konsensus.toml \
  --confirm --send-everything-to ADDRESS_OF_YOUR_OWN_WALLET --fee-rate 5
```

1. Let the partners close the channels first (steps 3 to 6). It is not required:
   this works at any time, and can be repeated for money that comes later.
2. Type `OLD NODE IS GONE`. The command looks for all on-chain coins of the
   words: the old ones, the ones that recovery swept to this box, and money of
   closed channels that nobody has swept yet.
3. Read the amount, the address and the fee, and type the line it shows. Money
   of closed channels goes in a transaction of its own, with a line of its own.
   Exactly what you approved is written to disk before it is sent.
4. Leave it running until it has 6 confirmations and says how much is left.

A channel that a partner has not closed yet is not on-chain and is not in these
sums. Its money still comes home with steps 3 to 6.

The command opens no old channel state: the coins are found and signed without
Lightning. If the last test had begun, it looks whether that opened a channel in
the *new* store, and refuses if one is there. An address of another network and
an address of this box are refused.

Interrupted at any point, the same command sends the same transactions again,
never new ones for the same coins, also if another address or fee rate is given
the second time: the approved ones go first. The fee rate is fixed once
approved. If fees rise and a transaction waits, nothing is lost; run the command
again later, or raise the fee from the receiving wallet (child pays for parent).
`--fee-rate` is the rate of these sends only. Coins worth less than their own
fee stay, and are named.

Afterwards this box cannot be put back into use. To use the words again, restore
them into a new directory.

## Local regression drill

No binaries are downloaded by the test:

```sh
cargo build -p konsensus-node
BITCOIND_EXE=/path/to/bitcoind cargo test -p konsensus-lightning \
  --test recover_regtest -- --ignored --nocapture
```

`KONSENSUS_EXE` can select a different freshly built CLI. The test advances H/B
state after a snapshot, wipes B, runs both backup-index and seed-only recovery,
records every recovering-B broadcast, checks the exact latest H commitment and
balance minus fees, invokes normal CLI startup against a changed-host snapshot,
and tests a new LSPS2 channel and 1-sat return payment with an external payer.
The fixture supplies a deterministic 2 sat/vB fee estimate because an empty
regtest chain has no estimator history; all chain data and transactions use
bitcoind. It mines the hub's real monitor archival delay before requesting fresh
liquidity, so the complete drill takes several minutes.
