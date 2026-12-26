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
   One that is away does not hold back the others; it is tried again at every pass.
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
same seed, network, destination and backup. The fee rate may be another one until a
sweep is approved. If the chain source refuses an approved one, run the command again
with a higher rate: it offers the same coins to the same address, with a new line to
type, and only one of the two transactions can ever arrive. Once verification begins,
retain that **new live store**, including `RECOVERY_STORE`; do not replace it with
a snapshot. Failed self-test payments require typed retry consent. No API token,
paired device, piped input or `--yes` flag can authorize recovery.

Core uses `scantxoutset` plus mempool-aware `gettxout`, and reads its mempool
for closes that are in no block yet; Electrum batches script
queries; Esplora uses the configured endpoints and authentication. A seed-only
scan uses all 2,000 v2 scripts and can be expensive on Esplora. A changing chain
view or an unavailable/pruned historical transaction leaves the journal open.
Core without txindex reads a close or sweep of any age from its block while its
output is unspent. Once that is spent, or for a close that paid this box nothing,
it can inspect only recent retained blocks: 288 for a transaction, 4,320 (about a
month) for the close of a backup channel. Older evidence requires an
indexed/archive source, and Core's transaction index does not list closes. Such a
box is not put back into use; its money still leaves with `--send-everything-to`. A zero-balance
indexed channel is resolved only from an authenticated, six-confirmation funding
spend, never from the absence of a recoverable output. Authenticated closing
transaction IDs are journaled and rechecked on resume, including long pauses.

After a restore from the recovery words, neither the box's own record of the invoices
it paid nor the wallet's memory of its payments exists: do not pay an invoice again that
the lost box may have paid.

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

With Electrum or Esplora the wallet reads the history of its addresses. A box
gives out a new address at every request, so many in a row can be unused. The
first reading of a recovered wallet goes on past 1,000 unused addresses, not 20
as in a new one. On Esplora that is one request for each address. If the look at
the start had to go further to find all coins, the wallet looks as far.
It comes also if the box was first connected to another source, or was recovered
by a release that looked past 20 only: then once, at the first sync after the
update. While it runs, `recover` says every minute how far it is. An amount
smaller than the one said at the start is never shown as the truth: `recover`
reads all addresses once more, and stops there and says so if some is still
missing. When a public Esplora server wants a pause, `recover` waits and goes on where
it was, for up to twelve hours. Stopped with Ctrl-C, the reading begins again. A
Bitcoin Core or an Electrum server of your own is much faster, and
`--send-everything-to` does not need this reading.

Whatever the source, `recover --confirm` begins by saying how much on-chain
money the words own, before anything about channels.

## Channels that close later

The words do not say how many channels the old box had. A partner closes when it
meets this box, and one may come back after weeks. So a recovery from words
alone never says that it is complete, only that it has collected what has closed
so far. Run the same `recover … --confirm` again later, with the box stopped. It
looks for closes at every run, also after it has said `Recovered` and the box is
in use, and sends that money to the same destination as before. Give each
partner in the config a chance to meet the box. A backup index (`--backup`)
names the channels of its date and waits for all of them.

The age of a close does not matter. An output that is still unspent says in
which block it is, and `recover` reads that block. If a pruned Core no longer has
it, Core's list of unspent coins is enough: the close, and a sweep sent before,
are still counted. Only with a backup file the block is needed, to tell which
channel closed; then `recover` stops with the amount and says what helps.

A close that is found but in no block yet is said with its amount. It does not
hold back what other partners have closed.

## What the words cannot bring back

- **A close that the old box made by itself, one-sided,** if it stopped before
  that money was back in its wallet. The keys are only in that box's own latest
  data, not in the words and not in a backup file. The money comes back if that
  box runs again with that data, and otherwise never.
- Payments that were under way when the box was lost.
- The 330-sat anchor output of each closed channel. Its key is also only in the
  old data, and at most fee rates it costs more than it is worth.

If nothing at all is found, compare the Lightning key that `recover` prints with
the one of the old box. Other words, another network, or a missing passphrase
(`[identity] passphrase`) look exactly like an empty wallet.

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
sums. To bring it home, run `konsensus recover --confirm` with that partner in the
config, without `--send-everything-to`. It meets the partners with an empty session,
and they close. This also works after money was sent out, and after the last test
began. If the hub of that test is gone and nothing was sent out yet, first set
`enabled = false` in `[lightning.liquidity]`: then the other partners are met, and
the hub of the test is left out, so that its channel stays. Then send the money out
as above.

The command opens no old channel state: the coins are found and signed without
Lightning. If the last test opened a channel in the *new* store, that store is
looked at in every run:

- **Still open.** It says how much is in it. With the hub, finish the recovery and
  leave with `konsensus move-home`. If the hub is gone, type `LEAVE … SATS IN THE
  CHANNEL` and the rest goes out without it. The sats come to the words when the hub
  closes it, and the same command finds them. If the hub never does, they stay.
- **Still open, with a payment under way.** Then this box closes the channel itself
  when the payment has run out, usually within about a day, but only while it runs.
  The command names the block and the date and does not ask you to leave that money.
  Run it again then.
- **Closed.** This box closes a channel by itself if the hub stays away while a
  payment is under way. That money can be claimed with this store only, not with the
  words. The command never asks you to leave it. It says how many blocks are left,
  with a date, and sends the other money meanwhile. Run the same command again then,
  and **keep the directory until it has said that this money was sent too**.

Only a coin of this box can pay the fee of a close that this box itself makes. So
while that can still happen, the command keeps 25,000 sats here, or more when fees
are high or payments in the channel must be claimed: one coin of one to two times that
size, or change of the send, also of a send of channel money. It says before each line
that you type how much really stays, and if that is too little, the amount, the address
and the last block for a deposit. Coins of an approved send that the chain source does
not take now are not in that sum: it can still take them, and the command says what
would stay then. What stays goes out with the same command once the close is in a
block. If the hub is gone for good and you want it at once, `konsensus restore` the
words into a new directory and run the command there; this box can then not pay for a
close any more.

If the box is closing and has no such coin, the close goes out with the little fee it
has itself, and may wait. The transaction that claims a payment after it is not sent at
all without a coin. The command says which it is, and names an amount and an address of
this box: send that with a high fee and wait for one confirmation. A running command goes
on by itself then; otherwise run it again. If the hub can take a payment of that channel
from some block on, the command names that block each time. A coin that is on its way
already counts only if this box can see that its fee is high enough for one of the next
blocks. With Bitcoin Core as source it cannot see the fee of a deposit, and says so. If
the fee is more than what it brings back, that is said too. The address is always the
wallet's first one. While a close is in no block, the command looks at that store again and again,
because its fee can only be raised while it runs.

If the hub closes the channel while the command runs, the store collects that money
itself and the command sends it out after that, with a line of its own to type.

An address of another network and an address of this box are refused.

Each approved transaction is sent as soon as it is approved, and has its own
line: arrived, on its way, not sent and why, or not known. If the chain source
refuses one, for example because its fee is too low for now, the other is still
followed to its end, and the refused one is tried again. Coins that another copy
of the words has spent are reported as such and never counted as arrived. If only
some coins of an approved transaction were spent by another one, or if this box itself
paid for its close with one, it can not arrive as long as that other one stands. The
command says so and offers what is left anew. Once you approve that, the old one is
never sent again. A send that the chain source refuses does not lock its coins against
the fee of a close, which cannot wait.

Interrupted at any point, the same command sends the same transactions again,
never new ones for the same coins, also if another address or fee rate is given
the second time: the approved ones go first. The fee rate is fixed once
approved, with one exception. If the chain source refuses an approved transaction,
nothing is lost, and other money is not held back. Run the command again later, or
with the same address and a higher `--fee-rate`: then it offers the same coins with a
higher fee and a new line to type. Both versions spend the same coins, so only one can
ever arrive, and the command follows whichever does. Once a node holds the
transaction, raise the fee from the receiving wallet instead (child pays for parent).
Before you type anything, Bitcoin Core is asked whether it would take the transaction,
and an Electrum server for its lowest rate; if not, nothing is approved. An Esplora
server cannot be asked, and says no only afterwards.
More than 1,000 coins do not fit in one transaction. Then the largest go first,
and the preview names the number and sum of the others. They are offered after the
first have arrived, or at the next run.

`--fee-rate` is the rate of these sends only. It can be at most the box's ceiling for
on-chain fees, 300 sat/vB unless `max_onchain_fee_rate_sat_per_vb` says otherwise. Coins worth less than their own
fee stay, and are named.

Afterwards this box cannot be put back into use, and these words do not start
another one: a recovery ends only after it brought channel money home, and here
everything is home already. Make a new box with new words (`konsensus init`).
If a partner still holds a channel with these words, bring it home from this same
directory: `konsensus recover --confirm` with that partner in the config, while the
partner is online. A partner that was not reached is named at the end of the run.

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
