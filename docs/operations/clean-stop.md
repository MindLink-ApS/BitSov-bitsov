# Stop the node cleanly

Always stop BitSov with a signal it can handle, give it time to finish, and
keep home boxes on a UPS. Three rules:

1. **Stop with SIGINT or SIGTERM.** Ctrl-C in the terminal, `systemctl stop`,
   `launchctl bootout`/`kill -TERM`, `docker stop` and the Umbrel app stop all
   send one of these. Never use `kill -9` (SIGKILL), `docker kill`, a forced
   power-off or pulling the plug while the node is running.
2. **Allow at least 30 seconds for the stop.** The node gives Lightning 15
   seconds, cleanup 10 seconds, and enforces a 30-second deadline of its own.
   A service manager that kills the process sooner turns a clean stop into a
   hard kill. The shipped units use 45 seconds; do not lower them below 30.
3. **Put a home box on a UPS** (an uninterruptible power supply), so a short
   power cut does not stop the node at all, and a long one leaves time for a
   clean shutdown.

## Why

A Lightning payment ends with the node writing two records: the channel's
latest state, then the node's own summary of all its channels. In a window of a
few milliseconds right after a payment, the first is written and the second is
not yet. A clean stop writes the summary before exiting. A hard kill in that
window leaves the two out of step, and on the next start the node cannot safely
continue the channel, so it closes it on-chain (a force-close). No funds are
lost: they come back to the on-chain wallet after the channel's time-lock
expires (on home-node defaults up to 2016 blocks, about two weeks), less the
on-chain fees for the close and the sweep. The channel is gone, and the funds
are locked until then. In regtest tests, a clean stop at that exact point never
force-closed a channel, and a hard kill at the same point always did. Power
loss has not been tested and may behave like a hard kill.

## Service stop timeouts

| Service manager | Setting | Default | Use |
| --- | --- | --- | --- |
| systemd | `TimeoutStopSec=` | 90 s (distribution dependent) | `45` (as in [bitsov.service](bitsov.service) and [konsensus.service](konsensus.service)) |
| launchd (macOS) | `ExitTimeOut` in the plist | 20 s | `45` |
| Docker | `docker stop -t` / `--stop-timeout` | 10 s | `45` |
| Docker Compose, Umbrel apps | `stop_grace_period:` | 10 s | `45s` |

The Docker and launchd defaults are **too short**: they send SIGKILL before the
node's own 30-second deadline.

**systemd.** Keep `TimeoutStopSec=45` and the default `KillSignal=SIGTERM`.
Check the running value:

```sh
systemctl show bitsov.service -p TimeoutStopUSec -p KillSignal
```

**launchd.** In the job's plist:

```xml
<key>ExitTimeOut</key>
<integer>45</integer>
```

Stop the job with `launchctl bootout` (or `launchctl kill SIGTERM`), not
`launchctl kill SIGKILL`.

**Docker and Compose.** Make sure the node is the container's main process (or
that the init forwards SIGTERM to it), then set:

```yaml
services:
  bitsov:
    stop_signal: SIGTERM
    stop_grace_period: 45s
```

For a plain container, use `docker run --stop-timeout 45 ...` or
`docker stop -t 45 <container>`. On Umbrel, the app's `docker-compose.yml`
takes the same `stop_grace_period`.

## Check a stop

After stopping, the node log shows `initiating graceful shutdown`, then
`Lightning provider shut down cleanly` and `konsensus node stopped`, and the
process exited on its own rather than being killed. With systemd:

```sh
sudo journalctl -u bitsov.service -n 20 --no-pager
```

A line saying the stop timed out and the process was killed (`State
'stop-sigterm' timed out. Killing.`) means the timeout is too short or the box
is overloaded; raise the timeout before the next stop.

## Power and reboots

- A UPS sized for a small box (a Raspberry Pi, a mini PC) is inexpensive and
  covers most short cuts. If it can signal the host (USB or network), let it
  trigger a normal OS shutdown, which stops the service cleanly.
- Reboot with `sudo systemctl reboot` or `sudo reboot`, which stops services
  first. Do not cut power to "restart" a box.
- Stop the node before unplugging storage or moving the box.
