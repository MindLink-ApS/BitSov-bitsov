//! genome #72: every dangerous route must DEMAND its scope, not merely have one.
//!
//! A partial migration is worse than none, because it looks finished. The first pass of
//! this work missed `send_onchain`, `open_channel` and `close_channel` purely because
//! their parameter is named `_user` rather than `_auth` — three spend routes left
//! unenforced while the change appeared complete. This test reads the handler sources
//! and fails if a listed handler still takes a bare `AuthUser`, so that gap is caught if
//! it reopens in the same shape.
//!
//! These guards are source-text heuristics, not proofs. Each one matches the specific
//! shape of a defect that has already happened, and was checked by reverting its fix. A
//! route that goes wrong in a different shape can pass all of them; the behavioural
//! tests are the substantive evidence of what a token may and may not do.

use std::path::{Path, PathBuf};

const SPEND: &[&str] = &[
    "pay_invoice",
    "accept_liquidity",
    "keysend",
    "send_onchain",
    "open_channel",
    "close_channel",
    "send_file",
    "send_message",
    "compose_message",
    "fetch",
    "buy",
];

/// Key material and identity replacement — what loopback presence must never reach.
// `restore_identity` was removed from the HTTP handlers by #76: replacing a live
// identity is executed only over the owner control socket, so there is no
// handler left to enforce a scope on.
const IDENTITY: &[&str] = &["reveal_mnemonic", "verify_mnemonic"];

const ADMIN: &[&str] = &[
    "import_peers",
    "export_bundle",
    "connect_peer",
    "publish_gossip",
    "write_page",
    "publish_offer",
    "delete_page",
];

fn handlers_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/handlers")
}

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// Every `.rs` file in the crate, not just `src/handlers`.
///
/// The first version of this guard walked only `src/handlers`, which made
/// `src/ws.rs` structurally invisible to it: that endpoint authenticates itself
/// rather than using an extractor, so it was silently exempt from the whole
/// authorization migration while every coverage test stayed green.
fn all_sources() -> Vec<(String, String)> {
    walk_rs(&src_dir())
}

fn walk_rs(root: &Path) -> Vec<(String, String)> {
    fn walk(dir: &Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).expect("read handlers dir").flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push((
                    path.display().to_string(),
                    std::fs::read_to_string(&path).expect("read handler"),
                ));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    assert!(!out.is_empty(), "no sources found under {}", root.display());
    out
}

fn handler_sources() -> Vec<(String, String)> {
    walk_rs(&handlers_dir())
}

/// `fn name(...)` through to the end of its body, by brace balance.
fn function_body(src: &str, at: usize) -> String {
    let rest = &src[at..];
    let Some(open) = rest.find('{') else {
        return rest.to_string();
    };
    let mut depth = 0usize;
    for (i, c) in rest[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return rest[..open + i + 1].to_string();
                }
            }
            _ => {}
        }
    }
    rest.to_string()
}

/// `fn name(` up to the closing paren of the parameter list.
fn signature_of(src: &str, name: &str) -> Option<String> {
    let idx = src.find(&format!("fn {name}("))?;
    let rest = &src[idx..];
    let end = rest.find(") ->").or_else(|| rest.find(") {"))?;
    Some(rest[..end].to_string())
}

fn assert_scoped(handlers: &[&str], scope: &str) {
    let sources = handler_sources();
    let mut bad = Vec::new();
    for h in handlers {
        match sources
            .iter()
            .find_map(|(f, src)| signature_of(src, h).map(|sig| (f.clone(), sig)))
        {
            None => bad.push(format!("{h}: handler not found (renamed or removed?)")),
            Some((file, sig)) => {
                // G1: `MeteredSpend` demands `spend` and also debits a paired
                // caller's budget grant, so it satisfies a spend requirement.
                let metered = scope == "Spend" && sig.contains(": MeteredSpend");
                if !sig.contains(&format!("ScopedAuth<{scope}>")) && !metered {
                    bad.push(format!(
                        "{h} in {file} does not demand ScopedAuth<{scope}>: {}",
                        sig.split_whitespace().collect::<Vec<_>>().join(" ")
                    ));
                }
            }
        }
    }
    assert!(
        bad.is_empty(),
        "routes missing {scope} enforcement:\n  {}",
        bad.join("\n  ")
    );
}

#[test]
fn every_spend_route_demands_spend_scope() {
    assert_scoped(SPEND, "Spend");
}

#[test]
fn every_identity_route_demands_identity_scope() {
    assert_scoped(IDENTITY, "Identity");
}

#[test]
fn representative_admin_routes_demand_admin_scope() {
    assert_scoped(ADMIN, "Admin");
}

/// The broadest guard, for the shape that opened this hole.
///
/// The per-scope lists above are hand-written, so they only prove what someone remembered
/// to list. Twice during this ticket that was not enough: a first pass missed three spend
/// routes whose parameter was named `_user`, and a second pass missed every handler
/// declared `pub(super) async fn` — 45 authenticated handlers were still accepting *any*
/// valid token, including a loopback one, while the lists above were green.
///
/// A bare `AuthUser` extractor performs authentication but no authorization. This test
/// admits no allowlist: any handler parameter of the literal shape `: AuthUser,` fails it.
/// It does not see a route that authenticates some other way (that is how `/ws` escaped
/// the first pass), so it is a net for this shape, not proof that no route is unscoped.
#[test]
fn no_handler_accepts_an_unscoped_token() {
    let mut bad = Vec::new();
    for (file, src) in all_sources() {
        // `auth.rs` defines both `AuthUser` and the `ScopedAuth` that wraps it, so its own
        // field declarations are not handler extractors.
        if file.ends_with("src/auth.rs") {
            continue;
        }
        for (n, line) in src.lines().enumerate() {
            let t = line.trim();
            // An extractor parameter, e.g. `_auth: AuthUser,`. A `pub` prefix makes it a
            // struct field instead, and `//` a comment.
            if t.ends_with(": AuthUser,") && !t.starts_with("//") && !t.starts_with("pub ") {
                bad.push(format!("{file}:{}: {t}", n + 1));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "{} handler(s) still take a bare AuthUser, which authenticates but does not \
         authorize — a loopback token would be accepted:\n  {}",
        bad.len(),
        bad.join("\n  ")
    );
}

/// The issuance constraint itself. Both issuers previously called one shared
/// `create_token`, so a change made for the loopback path would silently have altered
/// the key-proof path too.
#[test]
fn issuers_name_their_own_scopes() {
    let src = std::fs::read_to_string(handlers_dir().join("auth_routes.rs"))
        .expect("read auth_routes.rs");

    let local = function_text(&src, "issue_local_token");
    assert!(
        local.contains("Scope::loopback_only()"),
        "/auth/local must mint only the loopback scope set"
    );
    assert!(
        !local.contains("Scope::all()"),
        "/auth/local must never mint full authority"
    );

    let key_proof = function_text(&src, "issue_token");
    assert!(
        key_proof.contains("Scope::all()"),
        "the key-proof path must keep full authority explicitly"
    );
}

fn function_text(src: &str, name: &str) -> String {
    let start = src
        .find(&format!("fn {name}("))
        .unwrap_or_else(|| panic!("{name} not found"));
    let rest = &src[start..];
    let end = rest[1..]
        .find("\nasync fn ")
        .map(|i| i + 1)
        .unwrap_or(rest.len());
    rest[..end].to_string()
}

/// Generalizes the calendar defect rather than listing its three handlers.
///
/// `create_event`, `update_event` and `create_rsvp` required only `admin` while calling
/// `create_payment_proof`, which at a nonzero price dispatches a keysend or an invoice
/// payment. An admin-without-spend token therefore passed authorization for an operation
/// that moves value. The list-driven spend check did not name those handlers, so it saw
/// nothing.
///
/// The rule is stated over the source, not as a list: a function that calls the payment
/// helper must demand `spend`. It recognises a direct call and the signature shape; it does
/// not follow calls, so a payment reached through one more layer of indirection would pass.
#[test]
fn every_function_that_can_pay_demands_spend() {
    let mut bad = Vec::new();
    for (file, src) in all_sources() {
        let mut from = 0;
        while let Some(rel) = src[from..].find("async fn ") {
            let at = from + rel;
            let body = function_body(&src, at);
            from = at + body.len().max(1);

            if !body.contains("create_payment_proof(") {
                continue;
            }
            let name = body
                .trim_start_matches("async fn ")
                .split('(')
                .next()
                .unwrap_or("<unknown>")
                .trim()
                .to_string();
            // Only the signature, so a `Spend` mentioned deep in the body cannot satisfy it.
            let sig = body.split_once(") ->").map(|(s, _)| s).unwrap_or(&body);
            // Route handlers take axum extractors, so they receive `State<Arc<AppState>>`.
            // Internal machinery (the payment helper itself, the per-member room fanout)
            // takes `&AppState` and is only reachable through a handler that IS checked
            // here. Excluding by shape rather than by filename keeps the rest of each
            // module covered — `compose.rs` also holds the paid message handlers.
            if !sig.contains("State<Arc<AppState>>") {
                continue;
            }
            if !sig.contains("ScopedAuth<Spend>") && !sig.contains(": MeteredSpend") {
                bad.push(format!("{file}: {name}"));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "{} function(s) can dispatch a payment without demanding the spend scope:\n  {}",
        bad.len(),
        bad.join("\n  ")
    );
}

/// Any endpoint that validates a token itself, instead of going through `ScopedAuth`, must
/// also authorize it. `src/ws.rs` did the first and not the second: a token the REST routes
/// refused was upgraded and subscribed to plaintext message broadcasts. The check looks for
/// `Scope::` and a binding check anywhere in the file, not for a check on the actual path.
#[test]
fn self_authenticating_endpoints_also_check_scope() {
    let mut bad = Vec::new();
    for (file, src) in all_sources() {
        if file.ends_with("auth.rs") || !src.contains("validate_token(") {
            continue;
        }
        if !src.contains("Scope::")
            || !(src.contains("verify_token_binding(")
                || src.contains("check_pairing_binding(")
                || src.contains("authorize_claims("))
        {
            bad.push(file);
        }
    }
    assert!(
        bad.is_empty(),
        "{} file(s) validate a token without checking scopes and pairing bindings:\n  {}",
        bad.len(),
        bad.join("\n  ")
    );
}

/// G1: a handler that takes `MeteredSpend` and can move value must debit the
/// budget grant **before** its first payment call. Taking the extractor is not
/// enough — a paired caller would then spend unmetered.
#[test]
fn every_metered_handler_debits_before_it_pays() {
    const PAYS: &[&str] = &["create_payment_proof(", "create_metered_payment_proof(", ".pay_invoice(", ".keysend("];
    let mut bad = Vec::new();
    let mut seen = 0;
    for (file, src) in all_sources() {
        let mut from = 0;
        while let Some(rel) = src[from..].find("async fn ") {
            let at = from + rel;
            let body = function_body(&src, at);
            from = at + body.len().max(1);
            let sig = body.split_once(") ->").map(|(s, _)| s).unwrap_or(&body);
            if !sig.contains(": MeteredSpend") {
                continue;
            }
            seen += 1;
            let Some(first_pay) = PAYS.iter().filter_map(|p| body.find(p)).min() else {
                continue;
            };
            let name = body
                .trim_start_matches("async fn ")
                .split('(')
                .next()
                .unwrap_or("<unknown>")
                .trim()
                .to_string();
            match [".debit(", ".debit_operation("].iter().filter_map(|call| body.find(call)).min() {
                Some(debit) if debit < first_pay => {}
                _ => bad.push(format!("{file}: {name}")),
            }
        }
    }
    assert!(seen >= 5, "expected the metered paid handlers, found {seen}");
    assert!(
        bad.is_empty(),
        "{} metered handler(s) can pay without debiting the grant first:\n  {}",
        bad.len(),
        bad.join("\n  ")
    );
}

/// G1: `ScopedAuth<Spend>` must keep refusing paired callers, whose `spend`
/// is a budget grant that only metered routes debit.
#[test]
fn unmetered_spend_routes_refuse_paired_callers() {
    let src = std::fs::read_to_string(src_dir().join("auth.rs")).expect("read auth.rs");
    assert!(
        src.contains("S::SCOPE == Scope::Spend && user.pairing.is_some()"),
        "ScopedAuth<Spend> no longer refuses paired callers"
    );
    let metered = std::fs::read_to_string(src_dir().join("metered.rs")).expect("read metered.rs");
    assert!(metered.contains("user.has(Scope::Spend)"), "MeteredSpend must demand spend");
}

/// `front_door` must reach exactly one handler: publishing the node's own
/// front-door card. A second use would widen what an owner grants when they
/// allow the app to publish its card.
#[test]
fn front_door_scope_reaches_only_the_front_door_publish_route() {
    let mut uses = Vec::new();
    let pairing = std::fs::read_to_string(src_dir().join("pairing.rs")).expect("read pairing.rs");
    for (file, src) in all_sources() {
        if file.ends_with("src/auth.rs") {
            continue;
        }
        // The store's own test modules may name the scope to set up a grant;
        // they are compiled only under cfg(test), so they cannot widen what
        // the node reaches. Only files pairing.rs declares that way are
        // skipped; anything else named like a test module is still scanned.
        if is_cfg_test_pairing_module(&pairing, &file) {
            continue;
        }
        for (n, line) in src.lines().enumerate() {
            if line.contains("ScopedAuth<FrontDoorWrite>") || line.contains("Scope::FrontDoor") && !line.trim_start().starts_with("//") {
                uses.push(format!("{file}:{}: {}", n + 1, line.trim()));
            }
        }
    }
    let handlers: Vec<_> = uses.iter().filter(|u| u.contains("ScopedAuth<FrontDoorWrite>")).collect();
    assert_eq!(handlers.len(), 1, "exactly one handler may accept front_door: {handlers:#?}");
    assert!(handlers[0].contains("handlers/front_door.rs"), "{handlers:#?}");
    let sig = signature_of(
        &std::fs::read_to_string(handlers_dir().join("front_door.rs")).unwrap(),
        "put_front_door",
    )
    .expect("put_front_door");
    assert!(sig.contains("ScopedAuth<FrontDoorWrite>"), "{sig}");
    // Elsewhere the scope appears only where grants are stored and checked.
    for u in uses.iter().filter(|u| !u.contains("ScopedAuth<FrontDoorWrite>")) {
        assert!(u.contains("src/pairing.rs") || u.contains("src/control.rs"), "unexpected front_door use: {u}");
    }
}

/// Whether `file` is a store test module (`src/pairing/<name>_tests.rs`) that
/// pairing.rs declares behind a `#[cfg(...test...)]` attribute.
fn is_cfg_test_pairing_module(pairing: &str, file: &str) -> bool {
    let Some(name) = file.rsplit_once("src/pairing/").map(|(_, n)| n) else { return false };
    if name.contains('/') || !name.ends_with("_tests.rs") {
        return false;
    }
    let stem = name.trim_end_matches(".rs");
    let lines: Vec<&str> = pairing.lines().map(str::trim).collect();
    lines.iter().enumerate().any(|(i, line)| {
        let declares = *line == format!("mod {stem};") || *line == format!("#[path = \"pairing/{name}\"]");
        declares
            && lines[i.saturating_sub(2)..i]
                .iter()
                .any(|attr| test_only_cfg(attr))
    })
}

/// Whether `attr` compiles its item only in test builds: exactly
/// `#[cfg(test)]`, or `#[cfg(all(...))]` with `test` as one of its terms and
/// no `any(`, `not(` or feature term, any of which could admit a non-test build.
fn test_only_cfg(attr: &str) -> bool {
    if attr == "#[cfg(test)]" {
        return true;
    }
    let Some(inner) = attr.strip_prefix("#[cfg(all(").and_then(|r| r.strip_suffix("))]")) else { return false };
    if inner.contains('(') || inner.contains('=') {
        return false;
    }
    inner.split(',').map(str::trim).any(|term| term == "test")
}

#[test]
fn only_cfg_test_store_modules_are_exempt_from_the_front_door_scan() {
    assert!(test_only_cfg("#[cfg(test)]"));
    assert!(test_only_cfg("#[cfg(all(test, unix))]"));
    for wider in [
        "#[cfg(not(test))]",
        "#[cfg(any(test, feature = \"x\"))]",
        "#[cfg(feature = \"testing\")]",
        "#[cfg(all(feature = \"test\", unix))]",
        "#[cfg(all(testing, unix))]",
        "#[cfg(all(unix, any(test, feature = \"x\")))]",
        "#[cfg(unix)]",
    ] {
        assert!(!test_only_cfg(wider), "{wider} can build outside tests");
    }
    let pairing = std::fs::read_to_string(src_dir().join("pairing.rs")).expect("read pairing.rs");
    assert!(is_cfg_test_pairing_module(&pairing, "crates/konsensus-api/src/pairing/headless_tests.rs"));
    assert!(is_cfg_test_pairing_module(&pairing, "crates/konsensus-api/src/pairing/allowance_tests.rs"));
    // Production files of the store, and look-alikes, are still scanned.
    assert!(!is_cfg_test_pairing_module(&pairing, "crates/konsensus-api/src/pairing/allowance.rs"));
    assert!(!is_cfg_test_pairing_module(&pairing, "crates/konsensus-api/src/pairing/not_declared_tests.rs"));
    assert!(!is_cfg_test_pairing_module(&pairing, "crates/konsensus-api/src/handlers/front_door_tests.rs"));
    assert!(!is_cfg_test_pairing_module("mod sneaky_tests;", "crates/konsensus-api/src/pairing/sneaky_tests.rs"));
    assert!(!is_cfg_test_pairing_module("#[cfg(not(test))]\nmod sneaky_tests;", "crates/konsensus-api/src/pairing/sneaky_tests.rs"));
    assert!(!is_cfg_test_pairing_module("#[cfg(feature = \"testing\")]\nmod sneaky_tests;", "crates/konsensus-api/src/pairing/sneaky_tests.rs"));
}

/// P1-B: `read` routes with side effects (a dial, a quote, a ledger write, an
/// approval, a relation intent). Each must take the `NotAgent` guard, so an
/// agent-kind pairing is refused there once pairings have kinds. `(file under
/// src/handlers, handler)`: several handler names repeat across files.
/// The same routes are named by `SIDE_EFFECT_READ_ROUTES` in
/// `scope_enforcement_tests.rs`.
const SIDE_EFFECT_READ_HANDLERS: &[(&str, &str)] = &[
    ("front_door.rs", "open_front_door"),
    ("introduction.rs", "open_introduction"),
    ("messages/compose.rs", "first_contact_quote"),
    ("browse.rs", "quote"),
    ("sponsor.rs", "reconcile"),
    ("pairing_routes.rs", "elevation_request"),
    ("pairing_routes.rs", "replacement_request"),
    ("owner_approval_routes.rs", "request"),
    ("owner_approval_routes.rs", "approve"),
    ("owner_device_routes.rs", "ticket_challenge"),
    ("owner_device_routes.rs", "mint_ticket"),
    ("owner_device_routes.rs", "delegate"),
    ("owner_device_routes.rs", "second_approve"),
    ("owner_device_routes.rs", "second_reject"),
    ("owner_device_routes.rs", "relation_intent"),
    ("device_routes.rs", "delegate_device_key"),
    ("device_routes.rs", "relation_intent"),
    ("device_routes.rs", "cancel_elevation"),
    ("device_routes.rs", "revoke_own_device_key"),
];

/// Non-GET `read` handlers with no side effect: they check a signature over
/// the request body and store nothing (design P1-B), so they stay open.
const STATELESS_READ_POSTS: &[&str] = &["verify_front_door", "verify_introduction"];

/// Whether a handler signature demands plain `read`, in either spelling.
fn demands_plain_read(sig: &str) -> bool {
    sig.contains("ScopedAuth<Read>") || sig.contains("scoped::Read>")
}

/// Every `async fn` in `src` with its parameter list: `(name, signature)`.
fn async_fns(src: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(rel) = src[from..].find("async fn ") {
        let at = from + rel;
        from = at + "async fn ".len();
        let rest = &src[at..];
        let name: String = rest["async fn ".len()..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        // The parameter list ends at the first `) ->` or `) {`, whichever is first.
        let end = [rest.find(") ->"), rest.find(") {")]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(rest.len());
        out.push((name, rest[..end].to_string()));
    }
    out
}

/// Handler name (last path segment) → HTTP methods it is registered under,
/// read from every `get(..)` / `post(..)` / `put(..)` / `delete(..)` /
/// `patch(..)` call whose argument is a bare path, in files that build routes.
fn registered_methods() -> std::collections::BTreeMap<String, std::collections::BTreeSet<&'static str>> {
    let mut out: std::collections::BTreeMap<String, std::collections::BTreeSet<&'static str>> =
        Default::default();
    for (_, src) in all_sources() {
        if !src.contains(".route(") {
            continue;
        }
        for method in ["get", "post", "put", "delete", "patch"] {
            let needle = format!("{method}(");
            let mut from = 0;
            while let Some(rel) = src[from..].find(&needle) {
                let at = from + rel;
                from = at + needle.len();
                // Only a call named exactly `method`: `routing::post(` and
                // `.post(` qualify, `repost(` or `get_x(` do not.
                let before = src[..at].chars().next_back();
                if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                    continue;
                }
                let arg: String = src[from..]
                    .chars()
                    .take_while(|c| !matches!(c, ')' | '(' | ','))
                    .collect();
                let arg = arg.trim();
                if arg.is_empty()
                    || !arg.chars().all(|c| c.is_alphanumeric() || c == '_' || c == ':')
                {
                    continue;
                }
                let name = arg.rsplit("::").next().unwrap_or(arg).to_string();
                let method: &'static str = match method {
                    "get" => "GET",
                    "post" => "POST",
                    "put" => "PUT",
                    "delete" => "DELETE",
                    _ => "PATCH",
                };
                out.entry(name).or_default().insert(method);
            }
        }
    }
    out
}

/// P1-B pin: every listed side-effect handler takes the `NotAgent` guard
/// next to its scope extractor.
#[test]
fn every_side_effect_read_handler_takes_the_not_agent_guard() {
    let mut bad = Vec::new();
    for (file, name) in SIDE_EFFECT_READ_HANDLERS {
        let path = handlers_dir().join(file);
        let src = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        match async_fns(&src).into_iter().find(|(n, _)| n == name) {
            None => bad.push(format!("{file}: {name}: handler not found (renamed or removed?)")),
            Some((_, sig)) => {
                if !sig.contains("NotAgent") {
                    bad.push(format!("{file}: {name} does not take NotAgent"));
                }
                if !demands_plain_read(&sig) {
                    bad.push(format!("{file}: {name} no longer demands read; update the list"));
                }
            }
        }
    }
    assert!(bad.is_empty(), "side-effect read handlers without the agent guard:\n  {}", bad.join("\n  "));
}

/// P1-B net: a `ScopedAuth<Read>` handler registered under any method other
/// than GET is presumed to have a side effect, so it must be in
/// `SIDE_EFFECT_READ_HANDLERS` (and guarded), or be one of the stateless
/// verifies. A heuristic over route registration text; it does not see a GET
/// that has side effects, which the hand-written list covers.
#[test]
fn every_non_get_read_handler_is_a_listed_side_effect_route() {
    let methods = registered_methods();
    assert!(
        methods.get("open_front_door").is_some_and(|m| m.contains("POST")),
        "route scan found no POST open_front_door; the scan is broken: {methods:?}"
    );
    let mut bad = Vec::new();
    let mut seen = 0;
    for (file, src) in handler_sources() {
        for (name, sig) in async_fns(&src) {
            if !demands_plain_read(&sig) || !sig.contains("State<") {
                continue;
            }
            let Some(registered) = methods.get(&name) else { continue };
            if registered.iter().all(|m| *m == "GET") {
                continue;
            }
            seen += 1;
            let listed = SIDE_EFFECT_READ_HANDLERS
                .iter()
                .any(|(f, n)| *n == name && file.ends_with(&format!("src/handlers/{f}")));
            if !listed && !STATELESS_READ_POSTS.contains(&name.as_str()) {
                bad.push(format!("{file}: {name} ({registered:?})"));
            }
        }
    }
    assert!(seen >= 10, "expected the non-GET read handlers, found {seen}");
    assert!(
        bad.is_empty(),
        "{} non-GET read handler(s) not in the side-effect list:\n  {}",
        bad.len(),
        bad.join("\n  ")
    );
}

/// The narrow read markers and the side-effect guard exist with the wire
/// words the design names.
#[test]
fn narrow_read_scopes_and_the_agent_guard_are_declared() {
    let src = std::fs::read_to_string(src_dir().join("auth.rs")).expect("read auth.rs");
    for needle in [
        "#[serde(rename = \"wallet_read\")]",
        "#[serde(rename = \"messages_read\")]",
        // The two narrow-read markers: their scope, and admin as the only widening.
        "pub struct WalletRead;",
        "const SCOPE: Scope = Scope::WalletRead;",
        "user.has(Scope::WalletRead) || user.has(Scope::Admin)",
        "pub struct MessagesRead;",
        "const SCOPE: Scope = Scope::MessagesRead;",
        "user.has(Scope::MessagesRead) || user.has(Scope::Admin)",
        "pub struct NotAgent;",
        "pub fn expand_legacy_read(",
    ] {
        assert!(src.contains(needle), "auth.rs is missing `{needle}`");
    }
    // One expansion: no other source re-implements it.
    for (file, src) in all_sources() {
        if file.ends_with("src/auth.rs") {
            continue;
        }
        assert!(!src.contains("fn expand_legacy_read("), "{file} defines a second read expansion");
    }
}

/// §3.1: pairing creation takes its scopes from `default_pairing_scopes` or
/// `bootstrap_pairing_scopes` only. A scope list written out by hand (as
/// `create_remote_pairing_locked` and `complete_second_locked` once had)
/// misses the next scope added to the defaults. Outside those two functions,
/// no `vec![…]` in the pairing creation sources may name `Scope::Read`.
#[test]
fn pairing_creation_takes_scopes_from_the_shared_functions() {
    for file in ["src/pairing.rs", "src/pairing/second_device.rs"] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(file);
        let mut src = std::fs::read_to_string(&path).expect("read pairing source");
        for allowed in ["default_pairing_scopes", "bootstrap_pairing_scopes"] {
            let Some(at) = src.find(&format!("pub fn {allowed}(")) else {
                assert!(file != "src/pairing.rs", "{file}: `{allowed}` not found (renamed?)");
                continue;
            };
            let body = function_body(&src, at);
            src = src.replacen(&body, "", 1);
        }
        let flat: String = src.chars().filter(|c| !c.is_whitespace()).collect();
        let hand_written: Vec<&str> = flat
            .match_indices("vec![")
            .map(|(at, _)| {
                let rest = &flat[at..];
                &rest[..rest.find(']').map_or(rest.len(), |end| end + 1)]
            })
            .filter(|list| list.contains("Scope::Read,") || list.contains("Scope::Read]"))
            .collect();
        assert!(
            hand_written.is_empty(),
            "{file} writes a pairing scope list by hand; use default_pairing_scopes(): {hand_written:?}"
        );
    }
}
