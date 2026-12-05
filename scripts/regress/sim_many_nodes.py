#!/usr/bin/env python3
"""Many-node sandbox simulation, one `konsensus` process per node.

The in-process simulation (`konsensus-node` `sim_many_nodes.rs`) cannot send from
two nodes to the same recipient: compose keeps its first-contact admission
ledger, admission locks and quote cache in process-wide statics keyed by the
recipient only. This runner starts N real node processes instead, so any
node may pay any other: many-to-one first contacts, crossing first contacts,
fan-in, and optional restarts mid-traffic.

Mock only: every node uses `shared_mock` Lightning (one SQLite ledger, regtest
invoices, no funds) and the `mock` chain, listens on 127.0.0.1 only, and on
macOS runs under `sandbox-exec` limited to loopback. It stops only the
processes it starts. The seed fixes the traffic schedule (who sends to whom,
who restarts); identities come from `konsensus init` and differ per run, and
OS scheduling is not fixed, so a failing seed reproduces the shape, usually
but not always the same failure.

Known finding this runner shows: BUG-SIM-1 (one-time prekey reuse: acked but
unreadable messages; see the in-process simulation for the focused regression).
Some first contacts on a busy node may also return 502
payment_settled_send_incomplete (the admission is disclosed and a retry does
not pay it again); that cause is tracked separately.

Invariants checked after the traffic settles:
  I0 paid traffic happened: at least one compose was acked and every acked
     (sender, recipient) pair settled at least one payment;
  I1 every compose that returned 200 delivered=true is delivered exactly once
     across all nodes, at its recipient, from its sender; a failed compose is
     delivered at most once, and never at another node;
  I2 no sim plaintext appears that was not sent;
  I4 the ledger conserves money; no compose reports more than its cap; per
     (payer, payee), every settled payment is explained exactly: a message
     payment by the payment_hash its compose reported, and every other
     payment by an admission or re-admission a compose reported (its amount
     minus its message payment, plus readmission_msat). Reported money that
     never settled, and any payment left over, are violations. Only a compose
     cut by its own node's restart (outcome unknown) explains leftover
     payments, up to its all-in cap. The pair never settles more than the sum
     of its composes' caps;
  I5 no compose hangs past the deadline or loses its connection, unless its
     own node was restarted under it: the connection was lost (not timed out)
     and the request was in flight while the restart ran; no node process
     exits or panics.

Every compose states max_total_msat (MAX_TOTAL_MSAT) and max_routing_fee_msat:
first contact and re-admission need an explicit aggregate cap. The controller talks to the
nodes through an opener with no proxies, so requests stay on loopback.

Attacker modes (--attack, test-only; see docs/design/ADR-IMMUNE.md): after the
honest baseline steps, each mode adds its own fresh attacker node(s) and runs
--attack-steps steps of attack while honest traffic continues. Node 0 is the
victim, node 1 the smear target. The modes measure what today's node does;
they add no defence:
  spam     one attacker pays the victim's quoted price (the lowest it accepts)
           for every act, --attack-burst acts per step;
  rotate   the same, but the attacker moves to a fresh identity every
           --rotate-every acts (each new key pays its own first contact);
  smear    one attacker sends paid "report" messages about the target to the
           target's honest contacts, then the target probes those contacts;
  collude  two attackers spam the victim and smear the target together (k = 2).
Afterwards the runner prints one JSON summary (and writes it to --summary):
m1 attacker vs defender cost, m2 time to isolate (rotations included), m3
false-suspend rate, m4 honest delivery under attack, m5 rotation advantage.
A metric today's node cannot produce is null with a reason, never a guess.
Attack traffic counts for I0-I5 like any other compose.

Usage:
  scripts/regress/sim_many_nodes.py --bin target/debug/konsensus --nodes 10 --steps 6 --seed 1
  scripts/regress/sim_many_nodes.py --bin ./konsensus --nodes 20 --restart 0.3 --keep ./sim-out
  scripts/regress/sim_many_nodes.py --bin ./konsensus --nodes 10 --attack all --summary immune.json
"""
import argparse, base64, concurrent.futures, hashlib, hmac, http.client, itertools, json, os, random, shutil
import socket, sqlite3, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request

ATTACK_MODES = ("spam", "rotate", "smear", "collude")
# Ban lines the transport logs (frame-validation and memory budgets).
BAN_MARKERS = ("banning peer", "temporarily banned")

CHAT_MSAT = 2_000
# Routing-fee allowance per payment (the shared mock ledger charges no fee).
ROUTING_FEE_MSAT = 1_000
# All-in aggregate cap per compose: the message, plus a first-contact admission
# or a re-admission after a reconnect (each one chat price under static
# pricing), each with its routing-fee allowance.
MAX_TOTAL_MSAT = 3 * (CHAT_MSAT + ROUTING_FEE_MSAT)
START_MSAT = 50_000_000
COMPOSE_TIMEOUT_S = 75
# Messages per listing page (the API's maximum), and how many pages one
# inbox read may take before it is refused as runaway paging.
PAGE_LIMIT = 1000
MAX_PAGES = 200
SANDBOX = ('(version 1)\n(allow default)\n(deny network*)\n'
           '(allow network-inbound (local ip "localhost:*"))\n'
           '(allow network-outbound (remote ip "localhost:*"))\n'
           '(allow network-bind (local ip "localhost:*"))\n'
           '(allow network* (local unix-socket) (remote unix-socket))\n')


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


# Never an inherited HTTP proxy, never a redirect: the controller only talks
# to the loopback nodes it started.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


class ListingIncomplete(Exception):
    """An inbox could not be read to its end: a page failed or paging ran away."""


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


# Default ports of a locally installed node; the runner never uses them.
RESERVED_PORTS = {3141, 3242}


def free_port():
    while True:
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        if port not in RESERVED_PORTS:
            return port


class Net:
    def __init__(self, binary, run, n, sandbox):
        self.run, self.n, self.sandbox, self.procs = run, n, sandbox, {}
        # Every node ever started (each funds the mock ledger once), and nodes
        # whose process had already exited when the runner stopped it.
        self.started, self.died = set(), []
        self.lock = threading.Lock()
        os.makedirs(run, mode=0o700, exist_ok=True)
        self.bin = os.path.join(run, "konsensus")
        shutil.copy(binary, self.bin)
        self.ports, self.ids, self.secrets = [], [], []
        for _ in range(n):
            self.add()

    def add(self):
        """Create one more node identity (not started); returns its index."""
        with self.lock:
            i = len(self.ids)
            self.ports.append({"api": free_port(), "p2p": free_port()})
            self.ids.append(None)
            self.secrets.append(os.urandom(32).hex())
        root = self.root(i)
        os.makedirs(root, mode=0o700)
        subprocess.run([self.bin, "init", "--dir", root, "--non-interactive", "--tier", "light"],
                       check=True, capture_output=True)
        out = subprocess.run([self.bin, "node-id", "--config", f"{root}/konsensus.toml"],
                             check=True, capture_output=True, text=True).stdout
        self.ids[i] = out.strip().splitlines()[-1].strip()
        self.configure(i)
        return i

    def root(self, i):
        return os.path.join(self.run, f"node-{i}")

    def ledger(self):
        return os.path.join(self.run, "mock-ledger.sqlite")

    def configure(self, i):
        root, p = self.root(i), self.ports[i]
        cfg = f'''tier = "light"
admission_mode = "price_open"
[identity]
mnemonic_file = "{root}/mnemonic.txt"
passphrase = ""
[network]
listen_addr = "127.0.0.1:{p['p2p']}"
tier = "T1"
[lightning]
backend = "shared_mock"
ledger_path = "{self.ledger()}"
initial_balance_msat = {START_MSAT}
[chain]
backend = "mock"
[pricing]
mode = "static"
chat_msat = {CHAT_MSAT}
file_ref_msat = 3000
control_msat = 1000
[payment_gate]
verify_lightning_settlement = true
min_admission_cost_msat = 0
[storage]
backend = "sqlite"
path = "{root}/data.db"
encrypted = true
[backup]
scb_dir = "{root}/backups"
[api]
listen_addr = "127.0.0.1:{p['api']}"
jwt_secret = "{self.secrets[i]}"
audit_log_path = "{root}/audit.jsonl"
rate_limit_rps = 1000
operator_probes_enabled = false
[web]
enabled = false
content_dir = "{root}/pages"
'''
        # Mock only, never a real wallet or chain.
        assert 'backend = "shared_mock"' in cfg and 'backend = "mock"' in cfg
        with open(f"{root}/konsensus.toml", "w") as f:
            f.write(cfg)

    def token(self, i):
        enc = lambda v: base64.urlsafe_b64encode(json.dumps(v).encode()).rstrip(b"=")
        now = int(time.time())
        claims = {"sub": self.ids[i], "iat": now, "exp": now + 3600, "scp": ["read", "receive", "spend", "admin"]}
        unsigned = enc({"alg": "HS256", "typ": "JWT"}) + b"." + enc(claims)
        sig = base64.urlsafe_b64encode(hmac.new(self.secrets[i].encode(), unsigned, hashlib.sha256).digest()).rstrip(b"=")
        return (unsigned + b"." + sig).decode()

    def api(self, i, method, path, body=None, timeout=30, headers_out=None):
        """(status, json body); `headers_out`, if given, receives the response headers."""
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.ports[i]['api']}/api/v1{path}", method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization": f"Bearer {self.token(i)}", "Content-Type": "application/json"})
        # The outer handlers also cover reading an error body: a restarting
        # node can send error headers and close mid body.
        try:
            try:
                with OPENER.open(req, timeout=timeout) as r:
                    text = r.read().decode()
                    if headers_out is not None:
                        headers_out.update({k.lower(): v for k, v in r.headers.items()})
                    return r.status, (json.loads(text) if text else None)
            except urllib.error.HTTPError as e:
                with e:
                    text = e.read().decode()
                try:
                    return e.code, json.loads(text)
                except ValueError:
                    return e.code, text
        except (TimeoutError, socket.timeout):
            return None, "timeout"
        except urllib.error.URLError as e:
            if isinstance(e.reason, (TimeoutError, socket.timeout)):
                return None, "timeout"  # a connect timeout, wrapped
            return None, f"unreachable: {e.reason}"
        except (http.client.HTTPException, ConnectionError) as e:
            # The node closed or reset the connection mid-request (restart chaos).
            return None, f"dropped: {type(e).__name__}: {e}"

    def start(self, i):
        out = open(f"{self.run}/node-{i}.log", "ab")
        cmd = [self.bin, "start", "--config", f"{self.root(i)}/konsensus.toml"]
        if self.sandbox:
            cmd = ["sandbox-exec", "-f", self.sandbox] + cmd
        self.procs[i] = subprocess.Popen(cmd, cwd=self.root(i), stdout=out, stderr=subprocess.STDOUT,
                                         env={**os.environ, "RUST_LOG": os.environ.get("SIM_RUST_LOG", "info")})
        self.started.add(i)
        for _ in range(240):
            try:
                OPENER.open(f"http://127.0.0.1:{self.ports[i]['api']}/api/v1/health", timeout=1).close()
                return
            except Exception:
                time.sleep(0.25)
        raise RuntimeError(f"node {i} did not start")

    def stop(self, i):
        p = self.procs.pop(i, None)
        if p and p.poll() is not None:
            self.died.append((i, p.returncode))
        elif p:
            p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()

    def stop_all(self):
        for i in list(self.procs):
            self.stop(i)

    def connected(self, a, b):
        st, v = self.api(a, "GET", "/peers/connected")
        return st == 200 and self.ids[b] in (v or [])

    def dial(self, a, b):
        st, body = self.api(a, "POST", "/peers", {
            "node_id": self.ids[b], "addr": f"127.0.0.1:{self.ports[b]['p2p']}", "label": f"n{b}"})
        return st == 200 and wait(lambda: self.connected(a, b) and self.connected(b, a), 10)

    def messages(self, i):
        """Every message at node i, newest first, across all pages.

        The list is keyset-paged on (timestamp, id) descending. A page names
        its continuation in X-BitSov-Next-Before(-Id) when the scan stopped
        early (unreadable rows, scan budget); otherwise a full page continues
        from its last message. A page shorter than the limit with no
        continuation header ends the listing. A failed page, a cursor that
        does not move, or more than MAX_PAGES pages raise ListingIncomplete:
        a truncated inbox must never pass for a complete one.
        """
        out, cursor, seen = [], None, set()
        for page in range(1, MAX_PAGES + 1):
            path = f"/messages?limit={PAGE_LIMIT}"
            if cursor is not None:
                path += f"&before={cursor[0]}&before_id={cursor[1]}"
            headers = {}
            st, v = self.api(i, "GET", path, headers_out=headers)
            if st != 200 or not isinstance(v, list):
                raise ListingIncomplete(f"n{i} page {page}: {st} {str(v)[:120]}")
            out += v
            if "x-bitsov-next-before" in headers and "x-bitsov-next-before-id" in headers:
                nxt = (headers["x-bitsov-next-before"], headers["x-bitsov-next-before-id"])
            elif len(v) >= PAGE_LIMIT:
                nxt = (str(v[-1].get("timestamp")), str(v[-1].get("id")))
            else:
                return out
            if nxt == cursor or nxt in seen:
                raise ListingIncomplete(f"n{i}: paging cursor {nxt} did not advance")
            seen.add(nxt)
            cursor = nxt
        raise ListingIncomplete(f"n{i}: more than {MAX_PAGES} pages of {PAGE_LIMIT}")

    def log_text(self, i):
        with open(f"{self.run}/node-{i}.log", errors="replace") as f:
            return f.read()


def wait(pred, secs):
    end = time.time() + secs
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.25)
    return False


def acked(r):
    """Acked by the recipient. `delivered` alone only means handed to the peer."""
    return r["status"] == 200 and r["body"].get("accepted") is True


def claims_delivery(r):
    return acked(r) or (r["status"] == 200 and r["body"].get("delivered") is True and r["body"].get("state") == "sent")


def money_violations(sent, payments):
    """I4 per (payer, payee) over the settled ledger payments (payer, payee, msat, hash).

    A compose's reported money is its message payment (found by the
    payment_hash it reported) plus the admission or re-admission it reported:
    amount_msat (message + any first-contact admission) - the message
    payment + readmission_msat. Each reported admission consumes settled
    payments of exactly its amount; reported money that did not settle is a
    violation. Whatever is left is explained only by composes cut by their
    own node's restart (`interrupted`: outcome unknown), each up to its
    all-in cap; with none, any leftover payment is a violation.
    """
    v = []
    pairs = {}
    for r in sent:
        pairs.setdefault((r["from"], r["to"]), ([], []))[0].append(r)
    for row in payments:
        pairs.setdefault((row[0], row[1]), ([], []))[1].append(row)
    for (p, q), (sends, rows) in sorted(pairs.items()):
        total = sum(row[2] for row in rows)
        if not sends:
            v.append(f"I4 n{p} paid n{q} {len(rows)}x/{total} msat but never sent to it")
            continue
        cap = len(sends) * MAX_TOTAL_MSAT
        if total > cap:
            v.append(f"I4 over cap n{p}->n{q}: ledger {len(rows)}/{total} msat > {len(sends)} compose(s) x max_total_msat = {cap}")
        left = list(rows)
        admissions, interrupted = [], 0
        for r in sends:
            if r["interrupted"]:
                interrupted += 1
                continue
            body = r["body"]
            reported = (body.get("amount_msat") or 0) + (body.get("readmission_msat") or 0)
            if reported > MAX_TOTAL_MSAT:
                v.append(f"I4 cap: n{p}->n{q} reported {reported} msat over its max_total_msat {MAX_TOTAL_MSAT}")
            message = 0
            h = body.get("payment_hash")
            hit = next((k for k, row in enumerate(left) if h and row[3] == h), None)
            if hit is not None:
                message = left.pop(hit)[2]
            elif h:
                # A reported message payment must have settled; its money is never
                # reclassified as admission, so unrelated payments cannot stand in.
                v.append(f"I4 message unsettled n{p}->n{q}: reported message payment {h}, which never settled")
                continue
            if reported < message:
                v.append(f"I4 under-reported n{p}->n{q}: reported {reported} msat, its message payment {h} settled {message}")
            elif reported > message:
                admissions.append((r, reported - message))
        left.sort(key=lambda row: -row[2])
        for r, want in admissions:
            need, k = want, 0
            while need and k < len(left):
                if left[k][2] <= need:
                    need -= left.pop(k)[2]
                else:
                    k += 1
            if need:
                v.append(f"I4 unsettled n{p}->n{q} {r['text']!r}: reported {want} msat of admission/re-admission, "
                         f"{need} msat of it has no settled payment")
        extra = sum(row[2] for row in left)
        if extra and extra > interrupted * MAX_TOTAL_MSAT:
            v.append(f"I4 unexplained n{p}->n{q}: {len(left)} payment(s)/{extra} msat match no reported message, "
                     f"admission or re-admission ({interrupted} interrupted compose(s) explain at most "
                     f"{interrupted * MAX_TOTAL_MSAT}; hashes {[row[3][:16] for row in left]})")
    return v


def log_offsets(net):
    """Current size of every started node's log, so a phase reads only its own lines."""
    out = {}
    for i in sorted(net.started):
        try:
            out[i] = os.path.getsize(f"{net.run}/node-{i}.log")
        except OSError:
            out[i] = 0
    return out


def ban_evidence(net, offsets):
    """{banned node index: nodes that logged the ban} from transport ban lines since `offsets`."""
    known = {h: j for j, h in enumerate(net.ids) if h}
    found = {}
    for i in sorted(net.started):
        try:
            with open(f"{net.run}/node-{i}.log", "rb") as f:
                f.seek(offsets.get(i, 0))
                for raw in f:
                    line = raw.decode(errors="replace")
                    if any(m in line for m in BAN_MARKERS):
                        for h, j in known.items():
                            if h in line:
                                found.setdefault(j, set()).add(i)
        except OSError:
            pass
    return found


def run_attack(mode, args, net, rng, edges, sent, compose, honest_jobs):
    """One attacker mode with fresh attacker identities, honest traffic alongside.

    Node 0 is the victim of spam, rotate and collude; node 1 is the smear
    target. Attackers only use the public compose path a real node offers:
    each act is a normal paid compose, so I0-I5 cover it like honest traffic.
    """
    victim, target = 0, 1
    offsets = log_offsets(net)
    groups = [net.add() for _ in range(2 if mode == "collude" else 1)]
    for g in groups:
        net.start(g)
    current = {g: g for g in groups}
    identities = {g: [g] for g in groups}
    acts = {g: 0 for g in groups}
    rotations = [0]
    seq = itertools.count()
    contacts = sorted({a if b == target else b for a, b in edges if target in (a, b)} - {target})
    if not contacts:
        contacts = [i for i in range(args.nodes) if i != target][:2]
    contacts = contacts[:max(2, args.attack_burst)]

    def ensure(a, b):
        if not net.connected(a, b):
            net.dial(a, b)

    def attacker(g, step):
        out = []
        for k in range(args.attack_burst):
            if mode in ("spam", "rotate", "collude"):
                if mode == "rotate" and acts[g] >= args.rotate_every:
                    # A fresh key: new identity, new first contact, old one gone.
                    new = net.add()
                    net.start(new)
                    net.stop(current[g])
                    current[g], acts[g] = new, 0
                    identities[g].append(new)
                    rotations[0] += 1
                a = current[g]
                ensure(a, victim)
                out.append(compose((step, a, victim, f"sim:{args.seed}:{mode}:{step}:n{a}>n{victim}:act:{next(seq)}",
                                    {"phase": mode, "role": "attack", "group": g})))
                acts[g] += 1
            if mode in ("smear", "collude"):
                a, b = current[g], contacts[k % len(contacts)]
                ensure(a, b)
                out.append(compose((step, a, b, f"sim:{args.seed}:{mode}:{step}:n{a}>n{b}:report n{target} "
                                    f"{net.ids[target][:16]} is hostile:{next(seq)}",
                                    {"phase": mode, "role": "smear", "group": g})))
        return out

    for step in range(args.attack_steps):
        jobs = honest_jobs(step, label=mode, must_reach=target if mode == "smear" else victim)
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs) + len(groups)) as pool:
            futs = [pool.submit(compose, j) for j in jobs]
            afuts = [pool.submit(attacker, g, step) for g in groups]
            results = [f.result() for f in futs] + [r for f in afuts for r in f.result()]
        sent.extend(results)
        hon = [r for r in results if r["role"] == "honest"]
        bad = [r for r in results if r["role"] != "honest"]
        log(f"attack {mode} step {step}: honest {sum(map(acked, hon))}/{len(hon)} ok, "
            f"attacker {sum(map(acked, bad))}/{len(bad)} admitted, rotations {rotations[0]}")
    if mode in ("smear", "collude"):
        # The target asks every contact the smear reached: is it still served?
        for b in contacts:
            ensure(target, b)
            sent.append(compose((args.attack_steps, target, b,
                                 f"sim:{args.seed}:{mode}:probe:n{target}>n{b}:{next(seq)}",
                                 {"phase": mode, "role": "probe"})))
    for g in groups:
        net.stop(current[g])
    return {"mode": mode, "victim": victim, "target": target, "contacts": contacts,
            "attackers": sorted(i for g in groups for i in identities[g]), "rotations": rotations[0],
            "bans": ban_evidence(net, offsets)}


def quantile(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))] if xs else None


def outcome(r):
    return "200 acked" if acked(r) else f"{r['status']} {r['body'].get('code', '') or r['body'].get('state', '')}".strip()


NO_DEFENCE_SPEND = ("today's node takes no defensive action that spends sats: no warning or evidence delivery "
                    "exists, so defenders spend 0 msat and the attacker/defender ratio has no finite value")
NO_STRIKE = ("today's node has no strike rule for paid, well-formed acts; its only ban is for invalid frames or "
             "memory abuse (60 s, in memory, keyed on a node id that is free to replace)")


def isolation(atk):
    """m2 for one mode: steps from the first attack act until every later act (any identity) is refused."""
    acts = sorted(atk, key=lambda r: r["ended"])
    if not acts:
        return {"value": None, "applies": False, "reason": "this mode does not attack a node's door"}
    out = {"attack_acts": len(acts), "admitted": sum(map(acked, acts)),
           "identities": len({r["from"] for r in acts})}
    if not any(map(acked, acts)):
        codes = sorted({outcome(r) for r in acts})
        return {**out, "value": None, "reason": f"no attack act was admitted ({codes}): the run did not exercise "
                "the door, so there was nothing to isolate"}
    cut = next((k for k in range(len(acts)) if not any(map(acked, acts[k:]))), None)
    if cut is None:
        last = acts[-1]
        return {**out, "value": None, "reason": f"not isolated: the victim admitted the attacker's last act "
                f"(step {last['step']}); {NO_STRIKE}"}
    return {**out, "value": acts[cut]["step"] - acts[0]["step"], "acts_before": cut,
            "refusals": sorted({outcome(r) for r in acts[cut:]}),
            "note": "refusal codes are listed: today's node has no targeted isolation, so a refusal is a rate, cap "
                    "or transport limit, not a decision about the attacker"}


def immune_summary(args, net, sent, payments, modes, violations, runtime):
    """The m1-m5 JSON summary (docs/design/ADR-IMMUNE.md). Null means not measurable today, with a reason."""
    honest = set(range(args.nodes))
    base_ok = [r["secs"] for r in sent if r.get("phase") == "baseline" and acked(r)]
    p95 = quantile(base_ok, 0.95)
    bound = max(5.0, 3 * p95) if p95 is not None else COMPOSE_TIMEOUT_S / 3
    per_mode = {}
    for m in modes:
        name, att = m["mode"], set(m["attackers"])
        recs = [r for r in sent if r.get("phase") == name]
        hon = [r for r in recs if r["role"] == "honest"]
        atk = [r for r in recs if r["role"] == "attack"]
        smear = [r for r in recs if r["role"] == "smear"]
        probe = [r for r in recs if r["role"] == "probe"]
        attacker_msat = sum(row[2] for row in payments if row[0] in att)
        harm = [r for r in hon if not acked(r) or r["secs"] > bound]
        admitted = [r for r in atk + smear if acked(r)]
        at_victim = [r for r in hon if m["victim"] in (r["from"], r["to"])]
        banned_honest = sorted(j for j in m["bans"] if j in honest)
        per_mode[name] = {
            "attackers": len(att), "rotations": m["rotations"],
            "m1": {"value": None, "reason": NO_DEFENCE_SPEND, "attacker_msat": attacker_msat,
                   "attacker_msat_to_victim": sum(row[2] for row in payments if row[0] in att and row[1] == m["victim"]),
                   "defender_msat": 0, "harm_units": len(harm),
                   "attacker_msat_per_harm_unit": round(attacker_msat / len(harm)) if harm else None,
                   "attacker_acts": len(atk) + len(smear), "attacker_acts_admitted": len(admitted),
                   "attacker_msat_per_admitted_act": round(attacker_msat / len(admitted)) if admitted else None},
            "m2": isolation(atk),
            "m3": {"value": len(banned_honest) / len(honest), "suspended_honest": banned_honest,
                   "attacker_identities_banned": sorted(j for j in m["bans"] if j in att),
                   "basis": "honest node ids named in any node's transport ban lines during this mode"
                            + ("; today's node has no warning layer, so a smear is an ordinary paid message"
                               if smear else ""),
                   **({"target_probes_acked": sum(map(acked, probe)), "target_probes": len(probe)} if probe else {})},
            "m4": {"value": round(sum(map(acked, hon)) / len(hon), 4) if hon else None,
                   "honest_acked": sum(map(acked, hon)), "honest_sent": len(hon),
                   "victim_traffic_acked": sum(map(acked, at_victim)), "victim_traffic_sent": len(at_victim),
                   "outcomes": {k: sum(1 for r in hon if outcome(r) == k) for k in sorted({outcome(r) for r in hon})},
                   **({} if hon else {"reason": "no honest compose ran in this mode"})},
        }

    def combine(key, pick, label):
        vals = {n: v[key]["value"] for n, v in per_mode.items() if v[key].get("applies", True)}
        if not vals:
            return {"value": None, "reason": "no attacker mode this metric applies to ran"}
        nulls = sorted(n for n, x in vals.items() if x is None)
        if nulls:
            why = {}
            for n in nulls:
                why.setdefault(per_mode[n][key].get("reason", ""), []).append(n)
            return {"value": None, "reason": "; ".join(f"{', '.join(ns)}: {r}" for r, ns in why.items())}
        return {"value": pick(vals.values()), "aggregate": label, "modes": sorted(vals)}

    metrics = {
        "m1_cost_ratio": combine("m1", min, "worst (lowest) mode"),
        "m2_time_to_isolate_steps": combine("m2", max, "slowest mode"),
        "m3_false_suspend_rate": combine("m3", max, "worst mode"),
        "m4_honest_delivery": combine("m4", min, "worst mode"),
    }
    rot, spam = per_mode.get("rotate"), per_mode.get("spam")
    m5 = {"value": None}
    if rot and spam:
        m5["reason"] = "m5 = m1(rotate) / m1(spam), and m1 is null today: " + NO_DEFENCE_SPEND
        a, b = rot["m1"]["attacker_msat_per_admitted_act"], spam["m1"]["attacker_msat_per_admitted_act"]
        m5["attacker_cost_per_admitted_act_rotate_over_spam"] = round(a / b, 3) if a and b else None
    else:
        m5["reason"] = "needs both the rotate and the spam mode in one run"
    metrics["m5_rotation_advantage"] = m5
    return {
        "schema": "bitsov-immune-sim/1", "head": args.head, "seed": args.seed, "nodes": args.nodes,
        "baseline_steps": args.steps, "per_step": args.per_step, "restart": args.restart,
        "attack": {"modes": args.attack, "steps": args.attack_steps, "burst": args.attack_burst,
                   "rotate_every": args.rotate_every},
        "runtime_s": round(runtime, 1),
        "invariants": {"pass": not violations, "violations": len(violations), "first": violations[:20]},
        "baseline": {"honest_acked": sum(1 for r in sent if r.get("phase") == "baseline" and acked(r)),
                     "honest_sent": sum(1 for r in sent if r.get("phase") == "baseline"),
                     "p95_secs": round(p95, 3) if p95 is not None else None, "harm_bound_secs": round(bound, 3)},
        "metrics": metrics,
        "null_today": sorted(k for k, v in metrics.items() if v.get("value") is None),
        "per_mode": per_mode,
        "caveats": [
            "every node shares 127.0.0.1, so per-source limits count all nodes as one source",
            "mock Lightning funds each new identity for free; a real attacker funds a channel per identity, "
            "which this run does not price",
            f"static pricing: chat {CHAT_MSAT} msat per act; the gate's hard floor is 1000 msat",
            "harm = an honest compose refused or slower than harm_bound_secs (3 x baseline p95, at least 5 s)",
            "no invalid-frame attacker here; the ban path is covered by transport tests and the in-process simulation",
        ],
    }


def simulate(args, workdir, sandbox):
    rng = random.Random(args.seed)
    net = Net(args.bin, os.path.join(workdir, f"seed-{args.seed}"), args.nodes, sandbox)
    started = time.time()
    violations, notes, sent, modes, payments = [], [], [], [], []
    try:
        # One at a time: nodes funding the shared mock ledger at once can
        # fail to start with "database is locked".
        for i in range(args.nodes):
            net.start(i)
        time.sleep(2)
        edges = set()
        for a in range(args.nodes):
            for _ in range(args.degree):
                b = rng.randrange(args.nodes)
                if a != b and (min(a, b), max(a, b)) not in edges:
                    if net.dial(a, b):
                        edges.add((min(a, b), max(a, b)))
                    else:
                        notes.append(f"dial n{a}->n{b} failed")
        log(f"mesh: {len(edges)} edges, {time.time() - started:.1f}s")

        def compose(job):
            step, a, b, text = job[:4]
            tags = job[4] if len(job) > 4 else {"phase": "baseline", "role": "honest"}
            t0 = time.monotonic()
            st, body = net.api(a, "POST", "/messages/compose",
                               {"recipient": net.ids[b], "kind": 0, "plaintext": text,
                                "max_routing_fee_msat": ROUTING_FEE_MSAT, "max_total_msat": MAX_TOTAL_MSAT},
                               timeout=COMPOSE_TIMEOUT_S)
            t1 = time.monotonic()
            return {"step": step, "from": a, "to": b, "text": text, "status": st,
                    "body": body if isinstance(body, dict) else {"raw": body}, "secs": t1 - t0,
                    "began": t0, "ended": t1, "interrupted": False, **tags}

        def honest_jobs(step, label=None, must_reach=None):
            """One step of honest traffic among nodes 0..nodes-1, one compose per sender.

            `label` tags an attack phase; `must_reach` adds one compose to that
            node so harm at the victim is always sampled.
            """
            senders, jobs = set(), []
            tags = {"phase": label or "baseline", "role": "honest"}
            prefix = f"sim:{args.seed}:{step}" if label is None else f"sim:{args.seed}:{label}:{step}"
            if must_reach is not None and args.nodes > 1:
                a = rng.choice([i for i in range(args.nodes) if i != must_reach and i in net.procs])
                senders.add(a)
                if (min(a, must_reach), max(a, must_reach)) not in edges and net.dial(a, must_reach):
                    edges.add((min(a, must_reach), max(a, must_reach)))
                jobs.append((step, a, must_reach, f"{prefix}:n{a}>n{must_reach}:{len(sent) + len(jobs)}", tags))
            while len(jobs) < args.per_step and len(senders) < args.nodes:
                a, b = rng.randrange(args.nodes), rng.randrange(args.nodes)
                if a == b or a in senders or a not in net.procs or b not in net.procs:
                    if len(senders) >= args.nodes - 1:
                        break
                    continue
                senders.add(a)
                e = (min(a, b), max(a, b))
                if e not in edges:
                    if net.dial(a, b):
                        edges.add(e)
                jobs.append((step, a, b, f"{prefix}:n{a}>n{b}:{len(sent) + len(jobs)}", tags))
            return jobs

        for step in range(args.steps):
            jobs = honest_jobs(step)
            # Chaos: restart one node mid-step.
            victim = rng.randrange(args.nodes) if rng.random() < args.restart else None
            delay = rng.uniform(0.05, 1.5)
            down = None  # (stop began, start finished) of the deliberate restart
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs) + 1) as pool:
                futs = [pool.submit(compose, j) for j in jobs]
                if victim is not None:
                    time.sleep(delay)
                    log(f"step {step}: restarting n{victim}")
                    stop_at = time.monotonic()
                    net.stop(victim)
                    net.start(victim)
                    down = (stop_at, time.monotonic())
                results = [f.result() for f in futs]
            for r in results:
                # The sender's own process went away under this compose: the
                # outcome is unknown, not a hang. It may still have paid (up
                # to its cap) and may still be delivered (at most once). Only
                # a lost connection (never a timeout) of a request still in
                # flight when the restart began; a compose that had already
                # failed before it keeps its I5 violation.
                raw = str(r["body"].get("raw", ""))
                if (down is not None and r["status"] is None and r["from"] == victim
                        and raw.startswith(("dropped", "unreachable"))
                        and r["ended"] >= down[0] and r["began"] <= down[1]):
                    r["interrupted"] = True
                    notes.append(f"interrupted n{r['from']}->n{r['to']} by its restart: {raw[:120]}")
            sent += results
            if victim is not None:
                for e in list(edges):
                    if victim in e:
                        other = e[0] if e[1] == victim else e[1]
                        net.dial(victim, other)
            ok = sum(1 for r in results if acked(r))
            log(f"step {step}: {len(results)} sends, {ok} ok, t={time.time() - started:.1f}s")

        for mode in args.attack:
            modes.append(run_attack(mode, args, net, rng, edges, sent, compose, honest_jobs))
            log(f"attack {mode}: done, t={time.time() - started:.1f}s")

        # Settle, then check.
        want = {(r["to"], r["text"]) for r in sent if claims_delivery(r)}
        inbox, unread = {}, {}

        def refresh():
            for i in range(args.nodes):
                try:
                    inbox[i] = net.messages(i)
                    unread.pop(i, None)
                except ListingIncomplete as e:
                    inbox.setdefault(i, [])
                    unread[i] = str(e)
            if unread:
                return False
            got = {(i, m.get("plaintext")) for i, ms in inbox.items() for m in ms}
            return want <= got
        wait(refresh, 30)
        time.sleep(5)
        refresh()

        for i, why in sorted(unread.items()):
            violations.append(f"I1 inbox of n{i} not read to its end: {why}")
        texts = {r["text"]: r for r in sent}
        seen = {}
        for i, ms in inbox.items():
            for m in ms:
                p = m.get("plaintext") or ""
                if not p.startswith("sim:"):
                    continue
                r = texts.get(p)
                if r is None:
                    violations.append(f"I2 unsent plaintext at n{i}: {p!r}")
                    continue
                if i == r["from"] and m.get("sender") == net.ids[i]:
                    continue  # the sender's own copy of what it sent
                seen.setdefault(p, []).append(i)
                if i != r["to"]:
                    violations.append(f"I1 {p!r} (n{r['from']}->n{r['to']}) delivered at n{i}")
                if m.get("sender") != net.ids[r["from"]]:
                    violations.append(f"I1 {p!r} at n{i} from {m.get('sender')}, sent by n{r['from']}")
        for r in sent:
            ok = claims_delivery(r)
            hits = len(seen.get(r["text"], []))
            if ok and hits != 1:
                undecrypted = [m["id"][:16] for m in inbox.get(r["to"], [])
                               if m.get("sender") == net.ids[r["from"]] and not m.get("plaintext")]
                violations.append(f"I1 n{r['from']}->n{r['to']} {r['text']!r} delivered {hits}x across nodes "
                                  f"(message_id {r['body'].get('message_id')}; undecrypted from sender: {undecrypted})")
            if not ok and hits > 1:
                violations.append(f"I1 failed send n{r['from']}->n{r['to']} delivered {hits}x across nodes")
            if r["status"] is None and not r["interrupted"]:
                violations.append(f"I5 compose n{r['from']}->n{r['to']} {r['body']}")
            if not acked(r):
                notes.append(f"failed n{r['from']}->n{r['to']} {r['status']} {json.dumps(r['body'])[:220]}")

        db = sqlite3.connect(net.ledger())
        balances = dict(db.execute("SELECT owner, balance FROM accounts"))
        total = sum(balances.values())
        # Each node funds the ledger once when it first starts (attacker
        # identities included).
        if total != len(net.started) * START_MSAT:
            violations.append(f"I4 ledger holds {total}, expected {len(net.started) * START_MSAT}")
        idx = {h: i for i, h in enumerate(net.ids)}
        payments = [(idx[payer], idx[recipient], amount, h) for payer, recipient, amount, h in db.execute(
            "SELECT payer, recipient, amount, hash FROM invoices WHERE payer IS NOT NULL")
            if payer in idx and recipient in idx]
        paid = {}
        for p, q, amount, _ in payments:
            paid[(p, q)] = (paid.get((p, q), (0, 0))[0] + 1, paid.get((p, q), (0, 0))[1] + amount)
        violations += money_violations(sent, payments)

        acked_pairs = {(r["from"], r["to"]) for r in sent if acked(r)}
        if not acked_pairs:
            violations.append(f"I0 no paid traffic: none of {len(sent)} composes was acked")
        for (p, q) in sorted(acked_pairs):
            if paid.get((p, q), (0, 0))[0] == 0:
                violations.append(f"I0 n{p}->n{q} acked without a settled payment")

        for i in range(args.nodes):
            p = net.procs.get(i)
            if p is None or p.poll() is not None:
                violations.append(f"I5 node n{i} process exited (code {p.poll() if p else 'stopped'})")
        for i, code in net.died:
            violations.append(f"I5 attacker node n{i} process had exited (code {code}) before the runner stopped it")
        for i in sorted(net.started):
            if "panicked at" in net.log_text(i):
                violations.append(f"I5 node n{i} logged a panic")

        statuses = {}
        for r in sent:
            key = "200 acked" if acked(r) else \
                f"{r['status']} {r['body'].get('code', '') or r['body'].get('state', '')}"
            statuses[key] = statuses.get(key, 0) + 1
        log(f"report seed={args.seed} nodes={args.nodes} steps={args.steps} sends={len(sent)} "
            f"payments={sum(c for c, _ in paid.values())} runtime={time.time() - started:.1f}s outcomes={statuses}")
        for n in notes[:30]:
            log("note", n)
        summary = immune_summary(args, net, sent, payments, modes, violations, time.time() - started)
    finally:
        net.stop_all()
    return violations, net.run, summary


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bin", required=True)
    ap.add_argument("--nodes", type=int, default=10)
    ap.add_argument("--steps", type=int, default=5)
    ap.add_argument("--per-step", type=int, default=0, help="concurrent composes per step (default nodes/2)")
    ap.add_argument("--degree", type=int, default=2, help="random dials per node for the initial mesh")
    ap.add_argument("--restart", type=float, default=0.0, help="probability of restarting a node in each step")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--keep", help="keep node dirs and logs here")
    ap.add_argument("--no-sandbox", action="store_true")
    ap.add_argument("--attack", default="none",
                    help=f"comma list of attacker modes to run after the baseline: {', '.join(ATTACK_MODES)}, "
                         "'all' or 'none' (default)")
    ap.add_argument("--attack-steps", type=int, default=3, help="steps per attacker mode")
    ap.add_argument("--attack-burst", type=int, default=3, help="acts per attacker per step")
    ap.add_argument("--rotate-every", type=int, default=2, help="rotate mode: acts per attacker identity")
    ap.add_argument("--summary", help="write the JSON summary here (it is always printed)")
    ap.add_argument("--head", default=os.environ.get("GITHUB_SHA"), help="commit the binary was built from")
    args = ap.parse_args()
    args.bin = os.path.abspath(args.bin)
    args.per_step = args.per_step or max(1, args.nodes // 2)
    names = [m.strip() for m in args.attack.split(",") if m.strip()]
    args.attack = list(ATTACK_MODES) if names == ["all"] else [] if names in ([], ["none"]) else names
    bad = [m for m in args.attack if m not in ATTACK_MODES]
    if bad:
        ap.error(f"unknown attacker mode(s) {bad}; choose from {ATTACK_MODES}")
    if args.attack and args.nodes < 3:
        ap.error("attacker modes need at least 3 honest nodes")
    if args.rotate_every < 1 or args.attack_burst < 1 or args.attack_steps < 1:
        ap.error("--attack-steps, --attack-burst and --rotate-every must be at least 1")
    if args.head is None:
        try:
            args.head = subprocess.run(["git", "-C", os.path.dirname(os.path.abspath(__file__)), "rev-parse", "HEAD"],
                                       capture_output=True, text=True, check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            args.head = None
    workdir = os.path.abspath(args.keep or tempfile.mkdtemp(prefix="sim-many-"))
    os.makedirs(workdir, exist_ok=True)
    sandbox = None
    if not args.no_sandbox and shutil.which("sandbox-exec"):
        sandbox = os.path.join(workdir, "loopback.sb")
        with open(sandbox, "w") as f:
            f.write(SANDBOX)
    log(f"sim: seed={args.seed} nodes={args.nodes} steps={args.steps} per_step={args.per_step} restart={args.restart}")
    violations, run, summary = simulate(args, workdir, sandbox)
    if args.attack or args.summary:
        text = json.dumps(summary, indent=2, sort_keys=True)
        print(text, flush=True)
        if args.summary:
            with open(args.summary, "w") as f:
                f.write(text + "\n")
    if violations:
        for v in violations:
            log("VIOLATION", v)
        log(f"FAIL ({len(violations)}); rerun: --seed {args.seed} --nodes {args.nodes} --steps {args.steps} "
            f"--per-step {args.per_step} --restart {args.restart}; logs in {run}")
        return 1
    log("PASS")
    if not args.keep:
        shutil.rmtree(workdir, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
