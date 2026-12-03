//! Catalogue v0 end to end (docs/design/CATALOGUE-V0.md): two real nodes over
//! loopback Noise. A seller that publishes sends its signed list to a settled
//! contact when they connect; the contact lists it in `GET /api/v1/catalogue`.
//! An unpaid stranger's list, an unsigned entry, an entry with a closed
//! licence and an entry signed by someone else are all refused.

use super::*;

use konsensus_core::catalogue::{
    CatalogueEntry, CatalogueSettings, EntryFields, Price, PriceUnit,
};
use konsensus_message::wire::Frame;

fn fields(id: &str, licence: &str) -> EntryFields {
    EntryFields {
        id: id.into(),
        name: "Voice notes".into(),
        summary: "Leave a voice note on my node.".into(),
        source_url: "https://example.org/voice-notes".into(),
        licence: licence.into(),
        service: "messages".into(),
        price: Price { unit: PriceUnit::Message, msat: 2_000 },
    }
}

fn entry(identity: &NodeIdentity, id: &str) -> CatalogueEntry {
    CatalogueEntry::issue(identity, "regtest", fields(id, "MIT")).unwrap()
}

impl Node {
    fn open_catalogue(&self, publish: bool, own: Vec<CatalogueEntry>) {
        self.catalogue.configure(CatalogueSettings {
            network: Some("regtest".into()),
            publish,
            own,
            own_id: Some(self.id),
            ..Default::default()
        });
    }

    async fn catalogue_api(&self) -> serde_json::Value {
        let request = Request::builder()
            .method("GET")
            .uri("/api/v1/catalogue")
            .header("authorization", &self.auth)
            .body(Body::empty())
            .unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    async fn contact_entries(&self) -> Vec<serde_json::Value> {
        self.catalogue_api().await["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["own"] == false)
            .cloned()
            .collect()
    }
}

/// Two nodes that list each other (settled contacts), not yet connected.
async fn contacts() -> (Node, Node, tempfile::TempDir) {
    let (a_id, b_id) = identities(Order::PayerHigher);
    let (a, b) = (*a_id.node_id(), *b_id.node_id());
    let ledger = tempfile::tempdir().unwrap();
    let path = ledger.path().join("ledger.db");
    let seller = start_node(NodeSpec {
        identity: a_id, whitelist: vec![b], ledger: &path, name: "seller",
        balance_msat: 0, wallet: Wallet::Plain, peer: None, data_dir: None, session_store: None,
    })
    .await;
    let buyer = start_node(NodeSpec {
        identity: b_id, whitelist: vec![a], ledger: &path, name: "buyer",
        balance_msat: 0, wallet: Wallet::Plain, peer: None, data_dir: None, session_store: None,
    })
    .await;
    (seller, buyer, ledger)
}

async fn connect(from: &Node, to: &Node) {
    from.transport.connect(&to.id, &to.addr()).await.unwrap();
    wait_until("both sides see the connection", Duration::from_secs(5), || async {
        from.transport.is_connected(&to.id).await && to.transport.is_connected(&from.id).await
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_published_entry_reaches_a_settled_contact() {
    let (seller, buyer, _ledger) = contacts().await;
    seller.open_catalogue(true, vec![entry(&seller.identity, "voice-notes")]);
    buyer.open_catalogue(false, vec![]);
    connect(&seller, &buyer).await;

    wait_until("the buyer lists the seller's entry", Duration::from_secs(10), || async {
        buyer.contact_entries().await.len() == 1
    })
    .await;
    let body = buyer.catalogue_api().await;
    let listed = &buyer.contact_entries().await[0];
    assert_eq!(listed["id"], "voice-notes");
    assert_eq!(listed["seller"], seller.id.to_hex());
    assert_eq!(listed["licence"], "MIT");
    assert_eq!(listed["price"], serde_json::json!({"unit": "message", "msat": 2_000}));
    assert_eq!(listed["outside"], true);
    assert_eq!(body["outside_sellers"], 1);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["publishing"], false);
    // The buyer does not publish, so the seller holds nothing in return.
    assert!(seller.contact_entries().await.is_empty());
    seller.stop();
    buyer.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_sent_while_publishing_is_off() {
    let (seller, buyer, _ledger) = contacts().await;
    seller.open_catalogue(false, vec![entry(&seller.identity, "voice-notes")]);
    buyer.open_catalogue(false, vec![]);
    connect(&seller, &buyer).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(buyer.contact_entries().await.is_empty());
    seller.stop();
    buyer.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_contact_keeps_only_signed_open_source_entries_from_their_sender() {
    let (seller, buyer, _ledger) = contacts().await;
    seller.open_catalogue(false, vec![]);
    buyer.open_catalogue(false, vec![]);
    connect(&seller, &buyer).await;

    let mut unsigned = entry(&seller.identity, "unsigned");
    unsigned.sig.clear();
    // Signed by the seller, but with a source-available licence: a seller
    // running other code can sign it, the receiver still refuses it.
    let mut closed = entry(&seller.identity, "closed");
    closed.licence = "BUSL-1.1".into();
    let digest = {
        let mut buf = konsensus_core::catalogue::DOMAIN_V1.to_vec();
        buf.extend_from_slice(&closed.canonical_json().unwrap());
        *blake3::hash(&buf).as_bytes()
    };
    closed.sig = hex::encode(seller.identity.sign(&digest).to_bytes());
    let someone_else = entry(&NodeIdentity::generate().unwrap().1, "not-mine");
    let good = entry(&seller.identity, "good");
    let entries = [unsigned, closed, someone_else, good]
        .iter()
        .map(|e| e.to_json().unwrap())
        .collect();
    seller
        .transport
        .send_frame(&buyer.id, &Frame::CatalogueEntries { entries })
        .await
        .unwrap();

    wait_until("the buyer keeps the good entry", Duration::from_secs(10), || async {
        !buyer.contact_entries().await.is_empty()
    })
    .await;
    let ids: Vec<String> = buyer
        .contact_entries()
        .await
        .iter()
        .map(|e| e["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids, ["good"]);
    seller.stop();
    buyer.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unpaid_strangers_list_is_refused_and_counted() {
    let (_, buyer_id) = identities(Order::PayerHigher);
    let ledger = tempfile::tempdir().unwrap();
    let buyer = start_node(NodeSpec {
        identity: buyer_id, whitelist: vec![], ledger: &ledger.path().join("ledger.db"),
        name: "buyer", balance_msat: 0, wallet: Wallet::Plain, peer: None, data_dir: None,
        session_store: None,
    })
    .await;
    buyer.open_catalogue(false, vec![]);
    let (stranger_id, stranger) = stranger();
    stranger.connect(&buyer.id, &buyer.addr()).await.unwrap();
    wait_until("the buyer sees the stranger", Duration::from_secs(5), || async {
        buyer.transport.is_connected(stranger_id.node_id()).await
    })
    .await;
    let before = buyer.refused();
    let entries = vec![entry(&stranger_id, "free-lunch").to_json().unwrap()];
    stranger
        .send_frame(&buyer.id, &Frame::CatalogueEntries { entries })
        .await
        .unwrap();
    wait_until("the buyer refused the list", Duration::from_secs(5), || async {
        refused_delta(&before, &buyer.refused(), PrePaymentReason::CatalogueBeforePayment) == 1
    })
    .await;
    assert!(buyer.contact_entries().await.is_empty());
    stranger.shutdown();
    buyer.stop();
}
