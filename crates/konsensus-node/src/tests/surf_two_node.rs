//! Mesh surf v0 end to end (docs/design/MESH-SURF-V0.md): two real nodes over
//! loopback Noise and the shared mock Lightning ledger. The owner serves one
//! static bundle from `data_dir/surf` to its contacts; the reader fetches it
//! through the real `POST /api/v1/browse/fetch` route. One fetch pays the owner
//! once and returns every page. Every refusal (not a contact, oversize) happens
//! before anything is paid, and an unpaid request gets nothing back.

use super::*;

use konsensus_core::payloads::content::{SurfBundle, SURF_BUNDLE_PATH};

const PAGE_MSAT: u64 = 1_000;

fn sorted(mut msat: Vec<u64>) -> Vec<u64> {
    msat.sort_unstable();
    msat
}

impl Node {
    async fn surf(&self, owner: &NodeId) -> (StatusCode, serde_json::Value) {
        self.post(
            "/api/v1/browse/fetch",
            serde_json::json!({"node_id": owner.to_hex(), "path": SURF_BUNDLE_PATH}),
        )
        .await
    }

    async fn surf_quote(&self, owner: &NodeId) -> (StatusCode, serde_json::Value) {
        self.post(
            "/api/v1/browse/quote",
            serde_json::json!({"node_id": owner.to_hex(), "path": SURF_BUNDLE_PATH}),
        )
        .await
    }

    /// The owner lists `peer` as a contact, through the real peers route.
    async fn add_contact(&self, peer: &Node) {
        let (status, body) = self
            .post(
                "/api/v1/peers",
                serde_json::json!({ "node_id": peer.id.to_hex(), "addr": peer.addr(), "auto_connect": false }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    fn write_surf(&self, name: &str, body: &str) {
        let dir = self.data_dir.join("surf");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(name), body).unwrap();
    }

    async fn received(&self) -> Vec<u64> {
        let mut got: Vec<_> = self
            .wallet
            .list_payments(100)
            .await
            .unwrap()
            .into_iter()
            .filter(|p| p.direction == PaymentDirection::Incoming)
            .map(|p| p.amount_msat)
            .collect();
        got.sort_unstable();
        got
    }
}

/// Knock (paid first contact), so the reader holds a session with the owner.
async fn knocked() -> Pair {
    let mut net = pair(
        Shape::CardOnly,
        Order::PayerLower,
        Wallet::Plain,
        Wallet::Plain,
    )
    .await;
    let owner = net.payee.id;
    let (status, body) = net.payer.compose(&owner, "hello").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("hello").await;
    net
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn surf_contact_pays_once_and_gets_every_page() {
    let net = knocked().await;
    let owner = net.payee.id;
    net.payee.add_contact(&net.payer).await;
    net.payee
        .write_surf("index.md", "# Carol\n\nSee [about](/about.md).");
    net.payee.write_surf("about.txt", "Plain words about Carol.");
    let before = net.payer.paid_out().await;

    let (status, quote) = net.payer.surf_quote(&owner).await;
    assert_eq!(status, StatusCode::OK, "{quote}");
    assert_eq!(
        (quote["status"].as_str(), quote["amount_msat"].as_u64()),
        (Some("Ok"), Some(PAGE_MSAT)),
        "{quote}"
    );

    let (status, body) = net.payer.surf(&owner).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (body["status"].as_str(), body["amount_msat"].as_u64()),
        (Some("Ok"), Some(PAGE_MSAT)),
        "{body}"
    );
    assert_eq!(body["content_type"], "application/json");
    let bundle = SurfBundle::parse(body["body"].as_str().unwrap()).unwrap();
    assert_eq!(bundle.title, "Carol");
    assert_eq!(
        bundle.pages.iter().map(|p| p.path.as_str()).collect::<Vec<_>>(),
        ["/index.md", "/about.txt"],
        "index first, then the rest by name"
    );
    assert_eq!(
        bundle.page("/about.txt").unwrap().body,
        "Plain words about Carol."
    );

    let mut paid = before.clone();
    paid.push(PAGE_MSAT);
    assert_eq!(
        sorted(net.payer.paid_out().await),
        sorted(paid.clone()),
        "one fetch, one payment, every page"
    );
    assert_eq!(
        net.payee.received().await,
        sorted(paid),
        "the owner got exactly what the reader paid"
    );
    net.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn surf_refuses_a_reader_who_is_not_a_contact_before_paying() {
    // The reader paid admission (Knock), so its connection is privileged on
    // the owner's node, but the owner never listed it as a contact.
    let net = knocked().await;
    let owner = net.payee.id;
    net.payee.write_surf("index.md", "# Carol");
    let paid_before = net.payer.paid_out().await;
    let received_before = net.payee.received().await;

    let (status, quote) = net.payer.surf_quote(&owner).await;
    assert_eq!(status, StatusCode::OK, "{quote}");
    assert_eq!(quote["status"], "Forbidden", "{quote}");
    assert!(quote["amount_msat"].is_null(), "{quote}");

    let (status, body) = net.payer.surf(&owner).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason"], "surf_contacts_only", "{body}");

    assert_eq!(net.payer.paid_out().await, paid_before, "nothing paid");
    assert_eq!(net.payee.received().await, received_before);
    net.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn surf_refuses_an_oversize_bundle_before_paying() {
    let net = knocked().await;
    let owner = net.payee.id;
    net.payee.add_contact(&net.payer).await;
    // Each page is under the per-page cap; together they are over the bundle cap.
    net.payee.write_surf("index.md", &"a".repeat(200 * 1024));
    net.payee.write_surf("more.md", &"b".repeat(100 * 1024));
    let paid_before = net.payer.paid_out().await;

    let (status, quote) = net.payer.surf_quote(&owner).await;
    assert_eq!(status, StatusCode::OK, "{quote}");
    assert_eq!(quote["status"], "PayloadTooLarge", "{quote}");
    assert!(quote["amount_msat"].is_null(), "{quote}");

    let (status, body) = net.payer.surf(&owner).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "surf_too_large", "{body}");
    assert_eq!(net.payer.paid_out().await, paid_before, "nothing paid");
    net.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn surf_off_or_empty_is_not_found_before_paying() {
    let net = knocked().await;
    let owner = net.payee.id;
    net.payee.add_contact(&net.payer).await;
    // A bundle needs an index page.
    net.payee.write_surf("about.md", "no index here");
    let paid_before = net.payer.paid_out().await;
    let (status, body) = net.payer.surf(&owner).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["reason"], "porch_not_found", "{body}");
    assert_eq!(net.payer.paid_out().await, paid_before);
    net.stop();
}

/// A kind-500 request for the bundle that carries a proof over a made-up
/// preimage: it never paid anything.
fn unpaid_surf_request(from: &Node, to: &NodeId) -> konsensus_core::UkmEnvelope {
    use sha2::{Digest, Sha256};
    let preimage = [91u8; 32];
    let hash: [u8; 32] = Sha256::digest(preimage).into();
    let request = serde_json::json!({
        "request_id": "unpaid-surf",
        "path": SURF_BUNDLE_PATH,
        "method": "GET",
    })
    .to_string();
    let mut envelope = konsensus_core::UkmEnvelopeBuilder::new(
        konsensus_core::kind::KIND_PAGE_REQUEST,
        from.id,
        konsensus_core::types::Recipient::Node(*to),
        request.into_bytes(),
        konsensus_core::PaymentProof::new(hash, preimage, 0),
    )
    .build();
    envelope.signature =
        konsensus_core::Signature::from_ed25519(&from.identity.sign(&envelope.signable_bytes()));
    envelope
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unpaid_surf_request_gets_nothing() {
    let mut net = knocked().await;
    let (reader, owner) = (net.payer.id, net.payee.id);
    net.payee.add_contact(&net.payer).await;
    net.payee.write_surf("index.md", "# Carol");
    let received_before = net.payee.received().await;

    while net.payer.delivered.try_recv().is_ok() {}
    let mark = log_mark();
    let unpaid = unpaid_surf_request(&net.payer, &owner);
    net.payer.transport.send(&owner, &unpaid).await.unwrap();
    wait_until(
        "the owner's gate refused the unpaid request",
        Duration::from_secs(5),
        || async {
            !logged_since(
                mark,
                &[
                    "payment gate REJECTED incoming message",
                    &format!("sender={reader}"),
                ],
            )
            .is_empty()
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        logged_since(mark, &["handled page request"]).is_empty(),
        "an unpaid request never reaches the page handler"
    );
    assert!(
        net.payer.delivered.try_recv().is_err(),
        "no reply, no page"
    );
    assert_eq!(net.payee.received().await, received_before);

    // Control: the same reader, paying, gets the bundle (the handler runs in order).
    let (status, body) = net.payer.surf(&owner).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "Ok", "{body}");
    net.stop();
}
