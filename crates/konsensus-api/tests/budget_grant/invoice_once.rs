//! One invoice, one payment, for messages and admissions too: a contact names
//! the invoice, so it can name one the box has paid before, for whatever.
use super::*;
use std::sync::Mutex;

/// What the wallet still knows of the first payment when the second is asked for.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Wallets {
    Knows,
    Forgot,
}
const EITHER: [Wallets; 2] = [Wallets::Knows, Wallets::Forgot];

/// The rows that list the invoices from before there were claims.
const LIST: [&str; 2] = ["invoices:read-from-before", "invoices-read-from-before.json"];

/// A sealed store, as a box has one, and a way past the seal.
async fn sealed() -> (Arc<dyn konsensus_storage::Storage>, sqlx::SqlitePool) {
    let sqlite = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
    let pool = sqlite.pool().clone();
    (Arc::new(konsensus_storage::EncryptedStorage::new(sqlite, &[7; 32])), pool)
}

async fn damage(pool: &sqlx::SqlitePool, id: &str, field: &str) {
    let value = if field == "last_error" { "CAST(X'FF' AS TEXT)" } else { "X'00'" };
    let changed = sqlx::query(&format!("UPDATE channel_open_operations SET {field} = {value} WHERE operation_id = ?"))
        .bind(id).execute(pool).await.unwrap().rows_affected();
    assert_eq!(changed, 1, "{id}");
}

/// The first page of `kind` that holds `text` is overwritten, as a bad place on a disk
/// does it: 13 is a page of rows, 10 one of an index.
async fn spoil(path: &std::path::Path, pool: sqlx::SqlitePool, kind: u8, text: &str) -> konsensus_storage::SqliteStorage {
    sqlx::query("VACUUM").execute(&pool).await.unwrap();
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(&pool).await.unwrap();
    pool.close().await;
    let mut bytes = std::fs::read(path).unwrap();
    let holds = |page: &[u8]| page.windows(text.len()).any(|w| w == text.as_bytes());
    let page = bytes.chunks_mut(4_096).find(|page| page[0] == kind && holds(page));
    page.unwrap()[..100].fill(0);
    std::fs::write(path, bytes).unwrap();
    konsensus_storage::SqliteStorage::open(path.to_str().unwrap()).await.unwrap()
}

/// Every row of the ledger that is there now lies far from those that come later.
async fn fill_the_ledger(pool: &sqlx::SqlitePool) {
    for n in 0..40 {
        for id in [format!("later:{n:0400}"), format!("quite:{n:0400}")] {
            sqlx::query("INSERT INTO channel_open_operations VALUES (?, '', 'pending', zeroblob(1000), NULL, NULL, 1, 1)")
                .bind(id).execute(pool).await.unwrap();
        }
    }
}

struct Names {
    fx: Fx,
    /// The invoice every contact asks for from now on, once there is one.
    invoice: Arc<Mutex<Option<String>>>,
    stranger: NodeId,
}

fn answer(peer: NodeId, bolt11: String) -> Option<konsensus_api::state::InvoiceResponseData> {
    let invoice: lightning_invoice::Bolt11Invoice = bolt11.parse().unwrap();
    let payment_hash = invoice.payment_hash().to_string();
    Some(konsensus_api::state::InvoiceResponseData { payee_binding: None, recipient: peer, bolt11, payment_hash })
}

impl Names {
    async fn new() -> Self {
        Self::on(Arc::new(MemStorage::new())).await
    }

    async fn on(storage: Arc<dyn konsensus_storage::Storage>) -> Self {
        let mut fx = fixture().await;
        fx.state.peer_ln_pubkeys.lock().await.clear();
        let stranger = *konsensus_core::identity::NodeIdentity::generate().unwrap().1.node_id();
        let invoice = Arc::new(Mutex::new(None));
        fx.state = Arc::new(AppState { storage, ..(*fx.state).clone() });
        let mut this = Self { fx, invoice, stranger };
        this.connect(this.fx.peer);
        this
    }

    /// `peer` is connected, and names the invoice that is set, or a new one.
    fn connect(&mut self, peer: NodeId) {
        let named = self.invoice.clone();
        let transport = ConnectedStubTransport::answering(vec![peer], &self.fx.state).with_invoice_responder(move |id, amount| {
            let mut named = named.lock().unwrap();
            let described = format!("konsensus:{id}:message=1000");
            let bolt11 = named.get_or_insert_with(|| create_test_bolt11_for(amount, rand::random(), &described, 55));
            answer(peer, bolt11.clone())
        });
        self.fx.state = Arc::new(AppState { transport: Arc::new(transport), ..(*self.fx.state).clone() });
    }

    fn owner(&self) -> String {
        konsensus_api::auth::create_token(&self.fx.state.identity.node_id().to_hex(), &self.fx.state.jwt_secret, Scope::all()).unwrap()
    }

    async fn send(&self, to: &NodeId, id: &str) -> (StatusCode, Value) {
        let body = json!({"recipient": to.to_hex(), "kind": 0, "plaintext": "hello", "operation_id": id, "max_total_msat": 9_000, "wait_ack_ms": 0});
        self.fx.call("POST", "/api/v1/messages/compose", Some(body), Some(&self.owner())).await
    }

    fn me(&self) -> String {
        self.fx.state.identity.node_id().to_hex()
    }

    /// The same box with another store, started again.
    async fn go_on_with(&mut self, storage: impl konsensus_storage::Storage + 'static) {
        self.fx.state = Arc::new(AppState { storage: Arc::new(storage), ..(*self.fx.state).clone() });
        self.start_again(true).await;
    }

    async fn message(&self, id: &str) -> (StatusCode, Value) {
        self.send(&self.fx.peer, id).await
    }

    async fn pay(&self, request_id: &str) -> (StatusCode, Value) {
        let body = json!({"request_id": request_id, "bolt11": self.invoice.lock().unwrap().clone().unwrap()});
        self.fx.call("POST", "/api/v1/payments/pay", Some(body), Some(&self.owner())).await
    }

    /// What a message and a direct payment are told, both refused by damaged records
    /// and with the way to the repair.
    async fn refused_as_damaged(&self) -> [String; 2] {
        [self.message(&id()).await.1, self.pay("next").await.1].map(|body| {
            assert_eq!(body["reason"], "payment_records_unreadable", "{body}");
            let said = body["error"].as_str().unwrap().to_owned();
            assert!(said.contains("docs/v2/OWNER-APPROVALS.md"), "{body}");
            said
        })
    }

    /// Name a new invoice from now on.
    fn next_invoice(&self) {
        *self.invoice.lock().unwrap() = Some(create_test_bolt11(1_000));
    }

    fn hash(&self) -> String {
        let named = self.invoice.lock().unwrap().clone().unwrap();
        named.parse::<lightning_invoice::Bolt11Invoice>().unwrap().payment_hash().to_string()
    }

    /// As after a start; `claimed`: whether the first payment was made by a box
    /// that already claimed its invoices.
    async fn start_again(&mut self, claimed: bool) {
        if !claimed {
            let key = format!("invoice:{}", self.hash());
            self.fx.state.storage.delete_pending_channel_open_operation(&key).await.unwrap();
        }
        self.fx.state = Arc::new(AppState { message_runtime: Default::default(), ..(*self.fx.state).clone() });
    }

    /// As a box that never read all of its records.
    async fn forget_the_list(&self) {
        self.fx.state.storage.delete_pending_channel_open_operation(LIST[0]).await.unwrap();
        self.forget_file();
    }

    fn forget_file(&self) {
        let _ = std::fs::remove_file(self.fx.tmp.path().join(LIST[1]));
    }

    async fn refused(&self, to: &NodeId, reason: &str, said: &str) {
        let before = self.fx.wallet.money();
        let (status, body) = self.send(to, &id()).await;
        assert_eq!(self.fx.wallet.money(), before, "{said}: paid again: {body}");
        assert_eq!((status, &body["code"], &body["reason"]), (StatusCode::BAD_REQUEST, &json!("not_dispatched"), &json!(reason)), "{said}: {body}");
    }
}

fn id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// A paid message, then the same invoice for the next one. A retry of the first
/// is still told what became of it.
#[tokio::test]
async fn a_settled_messages_invoice_pays_for_no_other_message() {
    for wallet in EITHER {
        let mut names = Names::new().await;
        let first = id();
        let (status, sent) = names.message(&first).await;
        assert_eq!(status, StatusCode::OK, "{sent}");
        assert_eq!(names.fx.wallet.money(), 1);
        if wallet == Wallets::Forgot {
            names.fx.wallet.outgoing.lock().unwrap().clear();
        }
        names.refused(&names.fx.peer, "payment_already_made", &format!("{wallet:?}")).await;
        for claimed in [true, false] {
            names.start_again(claimed).await;
            names.refused(&names.fx.peer, "payment_already_made", &format!("{wallet:?}, claimed: {claimed}, started again")).await;
            let (status, again) = names.message(&first).await;
            assert_eq!((status, &again["message_id"]), (StatusCode::OK, &sent["message_id"]), "the retry: {again}");
        }
        assert_eq!(names.fx.wallet.money(), 1);
        // A new invoice is paid.
        *names.invoice.lock().unwrap() = None;
        let (status, body) = names.message(&id()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

/// A message whose payment has no answer: the same.
#[tokio::test]
async fn an_unanswered_messages_invoice_pays_for_no_other_message() {
    for wallet in EITHER {
        let mut names = Names::new().await;
        names.fx.wallet.set(UNKNOWN);
        let first = id();
        names.message(&first).await;
        assert_eq!(names.fx.wallet.money(), 1);
        let reason = if wallet == Wallets::Knows { "payment_unresolved" } else { "payment_invoice_used" };
        if wallet == Wallets::Forgot {
            names.fx.wallet.outgoing.lock().unwrap().clear();
        }
        names.refused(&names.fx.peer, reason, &format!("{wallet:?}")).await;
        for claimed in [true, false] {
            names.start_again(claimed).await;
            names.refused(&names.fx.peer, reason, &format!("{wallet:?}, claimed: {claimed}, started again")).await;
            names.message(&first).await;
        }
        assert_eq!(names.fx.wallet.money(), 1);
    }
}

/// An admission without an answer, then the same invoice for a message, by
/// another contact: seen in the journal, whatever the wallet says.
#[tokio::test]
async fn an_unanswered_admissions_invoice_pays_for_no_message() {
    for wallet in EITHER {
        let mut names = Names::new().await;
        names.connect(names.stranger);
        names.fx.wallet.set(UNKNOWN);
        let (_, body) = names.send(&names.stranger, &id()).await;
        assert_eq!(names.fx.wallet.money(), 1, "{body}");
        let reason = if wallet == Wallets::Knows { "payment_unresolved" } else { "payment_invoice_used" };
        if wallet == Wallets::Forgot {
            names.fx.wallet.outgoing.lock().unwrap().clear();
        }
        names.connect(names.fx.peer);
        names.refused(&names.fx.peer, reason, &format!("{wallet:?}")).await;
        for claimed in [true, false] {
            names.start_again(claimed).await;
            names.refused(&names.fx.peer, reason, &format!("{wallet:?}, claimed: {claimed}, started again")).await;
        }
    }
}

/// A settled admission, then the same invoice for the message it was paid for,
/// in the same send, and for one to another contact.
#[tokio::test]
async fn a_settled_admissions_invoice_pays_for_no_message() {
    for wallet in EITHER {
        let mut names = Names::new().await;
        let identity = konsensus_core::identity::NodeIdentity::generate().unwrap().1;
        let peer = *identity.node_id();
        let asked = Arc::new(AtomicUsize::new(0));
        let (named, count, paying) = (names.invoice.clone(), asked.clone(), names.fx.wallet.clone());
        let (sessions, handshake) = (names.fx.state.session_manager.clone(), Mutex::new(Some(identity)));
        let transport = ConnectedStubTransport::answering(vec![peer], &names.fx.state).with_invoice_responder(move |id, amount| {
            if count.fetch_add(1, Ordering::SeqCst) == 0 {
                *named.lock().unwrap() =
                    Some(create_test_bolt11_for(amount, rand::random(), &format!("konsensus:{id}:message=1000"), 55));
                let (identity, sessions, paying) = (handshake.lock().unwrap().take().unwrap(), sessions.clone(), paying.clone());
                tokio::spawn(async move {
                    while paying.money() == 0 {
                        tokio::task::yield_now().await;
                    }
                    let theirs = konsensus_crypto::SessionManager::new(Arc::new(identity));
                    sessions.initiate_session(&peer, &theirs.prekey_bundle().await).await.unwrap();
                });
            } else if wallet == Wallets::Forgot {
                paying.outgoing.lock().unwrap().clear();
            }
            answer(peer, named.lock().unwrap().clone().unwrap())
        });
        names.fx.state = Arc::new(AppState { transport: Arc::new(transport), ..(*names.fx.state).clone() });
        let (status, body) = names.send(&peer, &id()).await;
        assert_eq!(asked.load(Ordering::SeqCst), 2, "{wallet:?}: the message was asked for too: {body}");
        assert_eq!(names.fx.wallet.money(), 1, "{wallet:?}: the admission alone: {body}");
        assert!(!status.is_success(), "{wallet:?}: {body}");
        assert_eq!(body["amount_msat"], 1_000, "{wallet:?}: the admission was paid: {body}");
        names.connect(names.fx.peer);
        for claimed in [true, false] {
            names.start_again(claimed).await;
            let (_, body) = names.message(&id()).await;
            assert!(["payment_already_made", "payment_invoice_used"].contains(&body["reason"].as_str().unwrap_or("")), "{wallet:?}, claimed: {claimed}: {body}");
            assert_eq!(names.fx.wallet.money(), 1, "{wallet:?}, claimed: {claimed}: {body}");
        }
    }
}

/// The other way round: a paid message's invoice admits nobody.
#[tokio::test]
async fn a_messages_invoice_pays_for_no_admission() {
    for wallet in EITHER {
        let mut names = Names::new().await;
        let preimage: [u8; 32] = rand::random();
        *names.invoice.lock().unwrap() = Some(create_test_bolt11_for(1_000, preimage, "hello", 55));
        let (status, body) = names.message(&id()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        if wallet == Wallets::Forgot {
            names.fx.wallet.outgoing.lock().unwrap().clear();
        }
        let stranger = names.stranger;
        let transport = ConnectedStubTransport::answering(vec![stranger], &names.fx.state).with_invoice_responder(move |id, amount| {
            answer(stranger, create_test_bolt11_for(amount, preimage, &format!("konsensus:{id}:message=1000"), 55))
        });
        names.fx.state = Arc::new(AppState { transport: Arc::new(transport), ..(*names.fx.state).clone() });
        for claimed in [true, false] {
            names.start_again(claimed).await;
            names.refused(&stranger, "payment_already_made", &format!("{wallet:?}, claimed: {claimed}")).await;
        }
        // Nothing of the refused admission stands in the way of a real one.
        names.connect(stranger);
        *names.invoice.lock().unwrap() = None;
        let (_, body) = names.send(&stranger, &id()).await;
        assert_eq!(names.fx.wallet.money(), 2, "{body}");
    }
}

/// What was proven not to be sent claims nothing: the same invoice is paid when
/// the wallet can.
#[tokio::test]
async fn an_invoice_that_was_not_sent_can_be_paid_later() {
    let names = Names::new().await;
    names.fx.wallet.set(NOT_DISPATCHED);
    let (status, body) = names.message(&id()).await;
    assert_eq!((status, &body["code"]), (StatusCode::BAD_REQUEST, &json!("not_dispatched")), "{body}");
    names.fx.wallet.outgoing.lock().unwrap().clear();
    names.fx.wallet.set(SETTLE);
    let (status, body) = names.message(&id()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Two contacts name one invoice at the same moment: one payment.
#[tokio::test]
async fn one_invoice_for_two_messages_at_once_is_sent_once() {
    let names = Names::new().await;
    let (a, b, c) = (id(), id(), id());
    let answers = tokio::join!(names.message(&a), names.message(&b), names.message(&c));
    assert_eq!(names.fx.wallet.money(), 1, "{answers:?}");
}

/// Messages and payments by hand for one invoice at the same instant, on the
/// store a box has: exactly one goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_the_same_instant_exactly_one_goes_on() {
    let dir = tempfile::tempdir().unwrap();
    let db = konsensus_storage::SqliteStorage::open(dir.path().join("box.db").to_str().unwrap()).await.unwrap();
    let names = Arc::new(Names::on(Arc::new(db)).await);
    for round in 1..=10 {
        names.next_invoice();
        let start = Arc::new(tokio::sync::Barrier::new(6));
        let payers: Vec<_> = (0..6)
            .map(|n| {
                let (names, start) = (names.clone(), start.clone());
                tokio::spawn(async move {
                    start.wait().await;
                    if n % 2 == 0 { names.message(&id()).await } else { names.pay(&id()).await }
                })
            })
            .collect();
        let mut paid = 0;
        for payer in payers {
            let (status, body) = payer.await.unwrap();
            paid += usize::from(status == StatusCode::OK);
            assert!(status == StatusCode::OK || body["reason"].as_str().is_some_and(|r| r.starts_with("payment_")), "{body}");
        }
        assert_eq!((paid, names.fx.wallet.money()), (1, round));
    }
}

/// The same request several times at the same instant, on the store a box has, as
/// a client sends it whose answer got lost: every one is told of the one payment,
/// none that somebody else may have paid.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_request_at_the_same_instant_is_told_of_the_one_payment() {
    let dir = tempfile::tempdir().unwrap();
    let db = konsensus_storage::SqliteStorage::open(dir.path().join("box.db").to_str().unwrap()).await.unwrap();
    let names = Arc::new(Names::on(Arc::new(db)).await);
    // Few enough for the box's limit on requests.
    for round in 1..=8 {
        names.next_invoice();
        let (start, request) = (Arc::new(tokio::sync::Barrier::new(6)), id());
        let callers: Vec<_> = (0..6)
            .map(|_| {
                let (names, start, request) = (names.clone(), start.clone(), request.clone());
                tokio::spawn(async move {
                    start.wait().await;
                    names.pay(&request).await
                })
            })
            .collect();
        for caller in callers {
            let (status, body) = caller.await.unwrap();
            assert!([StatusCode::OK, StatusCode::ACCEPTED].contains(&status), "round {round}: {status} {body}");
            assert_eq!(body["request_id"], json!(request), "{body}");
        }
        assert_eq!(names.pay(&request).await.1["status"], "settled");
        assert_eq!(names.fx.wallet.money(), round);
    }
}

/// The box stops at each point of a payment and starts again.
#[tokio::test]
async fn a_stop_at_any_point_pays_nothing_twice() {
    let claim = |names: &Names, by: &str| {
        konsensus_storage::ChannelOpenOperation::pending(format!("invoice:{}", names.hash()), String::new(), by.into())
    };
    // Claimed, and stopped before the wallet was asked. A message or an
    // admission cannot prove that: another invoice is asked for.
    for by in ["message", "admission", "sponsor"] {
        let mut names = Names::new().await;
        names.next_invoice();
        assert!(names.fx.state.storage.insert_channel_open_operation(&claim(&names, by)).await.unwrap());
        names.start_again(true).await;
        names.refused(&names.fx.peer, "payment_invoice_used", by).await;
        let (status, body) = names.pay("by-hand").await;
        assert_eq!((status, &body["reason"]), (StatusCode::CONFLICT, &json!("payment_invoice_used")), "{by}: {body}");
        assert!(body["error"].as_str().unwrap().contains("can make a new invoice"), "{by}: {body}");
        names.next_invoice();
        assert_eq!(names.message(&id()).await.0, StatusCode::OK, "{by}: the next one");
        assert_eq!(names.fx.wallet.money(), 1, "{by}");
    }
    // A payment by hand writes its row before the wallet is asked: without one
    // nothing was sent, and the invoice is paid now, once.
    let mut names = Names::new().await;
    names.next_invoice();
    assert!(names.fx.state.storage.insert_channel_open_operation(&claim(&names, "pay:owner:first")).await.unwrap());
    names.start_again(true).await;
    let (status, body) = names.pay("first").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(names.pay("second").await.1["reason"], "payment_already_made");
    assert_eq!(names.fx.wallet.money(), 1);
    // Handed to the wallet, and stopped before the answer: the wallet says.
    for (says, reason) in [(SETTLE, Some("payment_already_made")), (UNKNOWN, Some("payment_unresolved")), (FAILED, None)] {
        let mut names = Names::new().await;
        names.next_invoice();
        assert!(names.fx.state.storage.insert_channel_open_operation(&claim(&names, "message")).await.unwrap());
        names.fx.wallet.outgoing.lock().unwrap().insert(names.hash(), 1_000);
        names.start_again(true).await;
        names.fx.wallet.set(says);
        if let Some(reason) = reason {
            names.refused(&names.fx.peer, reason, "handed over").await;
            continue;
        }
        // Proven to have failed: the wallet is asked again, by one payer.
        names.message(&id()).await;
        assert_eq!(names.fx.wallet.money(), 1, "a failed payment may be tried again");
    }
}

/// A record that cannot be read may be the one: nothing is paid, by anybody, and
/// the owner is told which it is. It heals by itself, without a restart.
#[tokio::test]
async fn an_unreadable_record_stops_payments_until_it_can_be_read() {
    let names = Names::new().await;
    let peer = "ab".repeat(32);
    for (dir, file, said) in [("admission-attempts", peer.as_str(), peer.as_str()), ("sponsor", "kits.json", "sponsor/kits.json")] {
        let names = if dir == "sponsor" { &Names::new().await } else { &names };
        names.next_invoice();
        let dir = names.fx.tmp.path().join(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(file), b"half").unwrap();
        let (_, body) = names.pay("by-hand").await;
        let retried = id();
        let (_, sent) = names.message(&retried).await;
        for body in [body, sent] {
            assert_eq!(body["reason"], "payment_records_unreadable", "{body}");
            let error = body["error"].as_str().unwrap();
            for words in ["cannot read", said, "Nothing was sent", "Only if it cannot be repaired: keep a copy", "the only record", "pay one of them again"] {
                assert!(error.contains(words), "{words}: {error}");
            }
        }
        assert_eq!(names.fx.wallet.money(), 0);
        std::fs::remove_file(dir.join(file)).unwrap();
        let (status, body) = names.message(&retried).await;
        assert_eq!(status, StatusCode::OK, "the same message, tried again: {body}");
        names.next_invoice();
        assert_eq!(names.pay("by-hand").await.0, StatusCode::OK);
        assert_eq!(names.fx.wallet.money(), 2);
    }
}

/// One row of the payment ledger, of a box from before there were claims, is damaged,
/// and the wallet knows nothing. Until every row could be read once it may be of any
/// invoice: none is paid, and the row is named. Afterwards the invoices are known, and
/// only that one stays refused.
#[tokio::test]
async fn a_damaged_payment_row_is_never_passed_over() {
    const ROW: &str = "pay:owner:by-hand";
    for (wallet, field, read_before) in [
        (SETTLE, "request", false),
        (SETTLE, "result", false),
        (UNKNOWN, "request", false),
        (SETTLE, "last_error", false),
        (SETTLE, "request", true),
        (UNKNOWN, "request", true),
        (SETTLE, "last_error", true),
    ] {
        let case = format!("wallet {wallet}, {field} damaged, every row read before: {read_before}");
        let (store, pool) = sealed().await;
        let mut names = Names::on(store).await;
        names.fx.wallet.set(wallet);
        names.next_invoice();
        names.pay("by-hand").await;
        names.fx.wallet.outgoing.lock().unwrap().clear();
        names.fx.wallet.set(SETTLE);
        let first = names.invoice.lock().unwrap().clone();
        names.start_again(false).await;
        names.forget_the_list().await;
        if read_before {
            names.next_invoice();
            assert_eq!(names.message(&id()).await.0, StatusCode::OK, "{case}");
            names.start_again(true).await;
        }
        let sent = names.fx.wallet.money();
        let whole: Option<Vec<u8>> =
            sqlx::query_scalar(&format!("SELECT CAST({field} AS BLOB) FROM channel_open_operations WHERE operation_id = ?"))
                .bind(ROW).fetch_one(&pool).await.unwrap();
        damage(&pool, ROW, field).await;

        *names.invoice.lock().unwrap() = first.clone();
        let reason = if read_before { "payment_invoice_used" } else { "payment_records_unreadable" };
        for (owner, body) in [(true, names.pay("again").await.1), (false, names.message(&id()).await.1)] {
            assert_eq!(names.fx.wallet.money(), sent, "{case}: paid again: {body}");
            assert_eq!(body["reason"], reason, "{case}: {body}");
            if !read_before {
                // Its id says which app paid and under what name: for the owner only.
                let error = body["error"].as_str().unwrap();
                assert_eq!(error.contains(ROW), owner, "{case}: {error}");
                assert!(error.contains("`konsensus repair payment-records`") && !error.contains("backup"), "{case}: {error}");
            }
        }
        names.next_invoice();
        let (status, body) = names.message(&id()).await;
        if read_before {
            assert_eq!(status, StatusCode::OK, "{case}: another invoice: {body}");
            // One that the wallet did not take on is tried again: the damaged row says
            // nothing of an invoice that has a claim.
            names.next_invoice();
            names.fx.wallet.set(NOT_DISPATCHED);
            assert_ne!(names.pay("no-route").await.0, StatusCode::OK);
            names.fx.wallet.set(SETTLE);
            let (status, body) = names.pay("no-route-again").await;
            assert_eq!(status, StatusCode::OK, "{case}: tried again: {body}");
            continue;
        }
        assert_eq!(body["reason"], reason, "{case}: any may be the one: {body}");
        assert_eq!(names.fx.wallet.money(), sent, "{case}");
        // Repaired, without a restart.
        sqlx::query(&format!("UPDATE channel_open_operations SET {field} = ? WHERE operation_id = ?"))
            .bind(whole).bind(ROW).execute(&pool).await.unwrap();
        assert_eq!(names.message(&id()).await.0, StatusCode::OK, "{case}");
        *names.invoice.lock().unwrap() = first;
        let (status, body) = names.pay("again").await;
        assert_eq!(status, StatusCode::CONFLICT, "{case}: {body}");
        assert_eq!(names.fx.wallet.money(), sent + 1, "{case}");
    }
}

/// A damaged row that nobody can repair does not stop the box for good: its owner is
/// shown what is left of it and retires it. That request is still not paid again, and
/// its invoice stays used if the row still says which it was.
#[tokio::test]
async fn a_damaged_payment_row_can_be_retired_by_the_owner() {
    use konsensus_api::handlers::payments::damaged;
    const ROW: &str = "pay:owner:by-hand";
    for field in ["result", "request"] {
        let (store, pool) = sealed().await;
        let mut names = Names::on(store).await;
        names.next_invoice();
        names.pay("by-hand").await;
        names.fx.wallet.outgoing.lock().unwrap().clear();
        let first = names.invoice.lock().unwrap().clone();
        let hash = names.hash();
        names.start_again(false).await;
        names.forget_the_list().await;
        damage(&pool, ROW, field).await;
        names.next_invoice();
        assert_eq!(names.pay("next").await.1["reason"], "payment_records_unreadable", "{field}");

        let storage = names.fx.state.storage.clone();
        let rows = damaged::list(storage.as_ref(), &names.me()).await.unwrap();
        let [row] = rows.as_slice() else { panic!("{field}: {rows:?}") };
        assert_eq!((row.operation_id.as_str(), row.created_at.is_some()), (ROW, true), "{field}");
        let left = (field == "result").then_some((1_000, hash));
        assert_eq!(row.amount_msat.zip(row.payment_hash.clone()), left, "{field}");
        assert!(!damaged::retire(storage.as_ref(), &names.me(), "pay:owner:none").await.unwrap());
        assert!(damaged::retire(storage.as_ref(), &names.me(), ROW).await.unwrap(), "{field}");
        assert!(!damaged::retire(storage.as_ref(), &names.me(), ROW).await.unwrap(), "{field}: it is not damaged any more");
        let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM channel_open_operations WHERE operation_id LIKE 'retired:%:pay:owner:by-hand'")
            .fetch_one(&pool).await.unwrap();
        assert_eq!(kept, 1, "{field}: nothing is deleted");

        // Without a restart.
        let (status, body) = names.pay("next").await;
        assert_eq!((status, names.fx.wallet.money()), (StatusCode::OK, 2), "{field}: {body}");
        *names.invoice.lock().unwrap() = first;
        let (status, body) = names.pay("by-hand").await;
        assert_eq!((status, names.fx.wallet.money()), (StatusCode::CONFLICT, 2), "{field}: the same request: {body}");
        if field == "result" {
            assert_eq!(names.pay("again").await.1["reason"], "payment_invoice_used", "{field}");
            assert_eq!(names.fx.wallet.money(), 2);
        }
    }
}

/// The list of the invoices from before is kept twice, in the database and in a file
/// beside it. One of them damaged stops
/// nothing, and with both gone it is made again from the records themselves; only then
/// does a damaged record stop the box once more, until the owner retires it.
#[tokio::test]
async fn a_damaged_list_of_earlier_invoices_is_written_again() {
    for (damaged, row_too) in [(&LIST[..1], false), (&LIST[1..], false), (&LIST[..], false), (&LIST[..], true)] {
        for field in ["request", "last_error"] {
            let case = format!("{damaged:?} {field}, a payment record too: {row_too}");
            let (store, pool) = sealed().await;
            let mut names = Names::on(store).await;
            for request in ["by-hand", "other"] {
                names.fx.wallet.set(UNKNOWN);
                names.next_invoice();
                names.pay(request).await;
                names.start_again(false).await;
            }
            let old = names.invoice.lock().unwrap().clone();
            names.forget_the_list().await;
            names.fx.wallet.outgoing.lock().unwrap().clear();
            names.fx.wallet.set(SETTLE);
            names.next_invoice();
            assert_eq!(names.message(&id()).await.0, StatusCode::OK, "{case}: every record was read here");
            for kept in damaged {
                if *kept == LIST[1] {
                    let file = names.fx.tmp.path().join(kept);
                    let whole = std::fs::read_to_string(&file).unwrap();
                    // Half of it, or one letter of a payment hash.
                    let digit = whole.rfind(|c: char| c.is_ascii_hexdigit()).unwrap();
                    let other = if whole[digit..].starts_with('0') { "1" } else { "0" };
                    let changed = format!("{}{other}{}", &whole[..digit], &whole[digit + 1..]);
                    std::fs::write(file, if field == "request" { &whole[..digit] } else { &changed }).unwrap();
                } else {
                    damage(&pool, kept, field).await;
                }
            }
            if row_too {
                damage(&pool, "pay:owner:by-hand", field).await;
            }
            names.start_again(true).await;
            names.next_invoice();
            let sent = names.fx.wallet.money();
            if row_too {
                let (_, body) = names.pay("next").await;
                assert_eq!(body["reason"], "payment_records_unreadable", "{case}: {body}");
                assert!(body["error"].as_str().unwrap().contains("pay:owner:by-hand"), "{case}: {body}");
                let storage = names.fx.state.storage.clone();
                assert!(konsensus_api::handlers::payments::damaged::retire(storage.as_ref(), &names.me(), "pay:owner:by-hand").await.unwrap());
            }
            let (status, body) = names.pay("next").await;
            assert_eq!((status, names.fx.wallet.money()), (StatusCode::OK, sent + 1), "{case}: {body}");
            let row = names.fx.state.storage.get_channel_open_operation(LIST[0]).await.unwrap().unwrap();
            let hashes: Vec<String> = serde_json::from_slice(&row.request).unwrap();
            assert!(hashes.len() >= 2, "{case}: {hashes:?}");
            let file: Value = serde_json::from_slice(&std::fs::read(names.fx.tmp.path().join(LIST[1])).unwrap()).unwrap();
            assert_eq!(file["hashes"], json!(hashes), "{case}");
            *names.invoice.lock().unwrap() = old;
            assert_eq!(names.pay("again").await.1["reason"], "payment_invoice_used", "{case}");
            assert_eq!(names.fx.wallet.money(), sent + 1, "{case}");
        }
    }
}

/// The note of one paid invoice is damaged in the store. What the wallet knows of it
/// is still told, it is not paid again, and no other invoice waits for it.
#[tokio::test]
async fn a_damaged_claim_is_put_aside_and_kept() {
    for field in ["result", "last_error"] {
        let (store, pool) = sealed().await;
        let mut names = Names::on(store).await;
        names.next_invoice();
        assert_eq!(names.pay("by-hand").await.0, StatusCode::OK);
        let (hash, first) = (names.hash(), names.invoice.lock().unwrap().clone());
        damage(&pool, &format!("invoice:{hash}"), field).await;
        names.start_again(true).await;
        let (status, body) = names.fx.call("GET", &format!("/api/v1/payments/{hash}"), None, Some(&names.owner())).await;
        assert_eq!((status, &body["status"]), (StatusCode::OK, &json!("Settled")), "{field}: {body}");
        assert_eq!(names.pay("again").await.1["reason"], "payment_already_made", "{field}");
        names.fx.wallet.outgoing.lock().unwrap().clear();
        assert_eq!(names.pay("again").await.1["reason"], "payment_already_made", "{field}: its own row says so");
        names.next_invoice();
        assert_eq!(names.message(&id()).await.0, StatusCode::OK, "{field}: another invoice");
        assert_eq!(names.fx.wallet.money(), 2, "{field}: {first:?}");
        let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM channel_open_operations WHERE operation_id LIKE 'retired:%'")
            .fetch_one(&pool).await.unwrap();
        assert_eq!(kept, 1, "{field}");
    }
}

/// A paired app's message is the second try of an invoice, and its answer is lost. By
/// the blocks it ends too: its budget counts all of it as spent and holds nothing any
/// more. If the wallet learns of it after all, the message goes out.
#[tokio::test]
async fn a_message_nobody_can_tell_the_end_of_frees_its_budget() {
    let mut names = Names::new().await;
    let blocks = Arc::new(Blocks::default());
    names.fx.state = Arc::new(AppState { chain: blocks.clone(), ..(*names.fx.state).clone() });
    let token = names.fx.grant(None, GrantTerms::new(100_000)).await;
    names.next_invoice();
    names.fx.wallet.set(FAILED);
    names.pay("by-hand").await;
    names.fx.wallet.set(UNKNOWN);
    let operation = id();
    let body = json!({"recipient": names.fx.peer.to_hex(), "kind": 0, "plaintext": "hello", "operation_id": operation, "max_total_msat": 9_000, "wait_ack_ms": 0});
    let (_, sent) = names.fx.call("POST", "/api/v1/messages/compose", Some(body), Some(&token)).await;
    assert_eq!(names.fx.wallet.money(), 2, "{sent}");
    // The wallet names the first failure from now on.
    names.fx.wallet.set(FAILED);
    for (passed, over) in [(0, false), (2_015, false), (2_016, true), (2_017, true)] {
        blocks.0.store(passed, Ordering::SeqCst);
        konsensus_api::handlers::messages::reconcile_operations(&names.fx.state).await.unwrap();
        let op = names.fx.state.storage.get_outbox_operation(&operation).await.unwrap().unwrap();
        assert_eq!(op.state, "payment_unknown", "{passed} blocks");
        assert_eq!(op.last_error.as_deref().is_some_and(|e| e.contains("counts as spent")), over, "{passed} blocks: {op:?}");
        let budget = names.fx.service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
        assert_eq!(budget.pending.is_empty(), over, "{passed} blocks: {budget:?}");
        assert_eq!(budget.used_msat, 1_000, "{passed} blocks");
    }
    names.fx.wallet.set(SETTLE);
    names.fx.wallet.recover_preimage.store(true, Ordering::SeqCst);
    konsensus_api::handlers::messages::reconcile_operations(&names.fx.state).await.unwrap();
    let op = names.fx.state.storage.get_outbox_operation(&operation).await.unwrap().unwrap();
    assert_ne!(op.state, "payment_unknown", "{op:?}");
    assert_eq!(names.fx.service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap().used_msat, 1_000);
    assert_eq!(names.fx.wallet.money(), 2);
}

/// Once all files could be read, every admission and gift has a claim, and what the
/// files named is written down. So one that goes bad later stops nobody, and the
/// invoices it named are still not paid again.
#[tokio::test]
async fn a_file_that_goes_bad_later_stops_no_payment() {
    for (dir, file) in [("admission-attempts", "cd".repeat(32)), ("sponsor", "kits.json".into())] {
        let mut names = Names::new().await;
        // An admission from before there were claims.
        names.connect(names.stranger);
        names.fx.wallet.set(UNKNOWN);
        names.send(&names.stranger, &id()).await;
        assert_eq!(names.fx.wallet.money(), 1);
        let (admitted, admission) = (names.hash(), names.invoice.lock().unwrap().clone());
        names.start_again(false).await;
        names.forget_the_list().await;
        names.fx.wallet.outgoing.lock().unwrap().clear();
        names.fx.wallet.set(SETTLE);
        names.connect(names.fx.peer);
        names.next_invoice();
        assert_eq!(names.message(&id()).await.0, StatusCode::OK, "every file was read here");
        // Now the file of that admission, or another one, is damaged.
        let path = names.fx.tmp.path().join(dir);
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join(&file), b"half").unwrap();
        if dir == "admission-attempts" {
            std::fs::write(path.join(names.stranger.to_hex()), b"half").unwrap();
        }
        names.start_again(true).await;
        names.next_invoice();
        assert_eq!(names.message(&id()).await.0, StatusCode::OK, "{file}: others are paid");
        assert_eq!(names.fx.wallet.money(), 3);
        *names.invoice.lock().unwrap() = admission;
        assert_eq!(names.hash(), admitted);
        let (status, body) = names.pay("by-hand").await;
        assert_eq!((status, &body["reason"]), (StatusCode::CONFLICT, &json!("payment_invoice_used")), "{file}: {body}");
        assert_eq!(names.fx.wallet.money(), 3, "{file}: the invoice of the admission");
    }
}

/// A file, a room message and an event keep no record of their own that names
/// the invoice before it is paid. What any of them paid pays for no other, also
/// when the wallet has lost it.
#[tokio::test]
async fn an_invoice_paid_by_a_file_a_room_or_an_event_is_not_paid_again() {
    let mut names = Names::new().await;
    let (owner, peer) = (names.owner(), names.fx.peer.to_hex());
    let file = json!({"filename": "a.txt", "mime_type": "text/plain", "data_b64": "aGk="});
    let (status, file) = names.fx.call("POST", "/api/v1/files", Some(file), Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{file}");
    let file = format!("/api/v1/files/{}/send", file["file_id"].as_str().unwrap());
    let (_, room) = names.fx.call("POST", "/api/v1/rooms", Some(json!({"name": "review"})), Some(&owner)).await;
    let room = room["id"].as_str().unwrap().to_owned();
    let member = format!("/api/v1/rooms/{room}/members");
    let (status, body) = names.fx.call("POST", &member, Some(json!({"node_id": peer})), Some(&owner)).await;
    assert!(status.is_success(), "{body}");
    let sends = [
        ("file", file, json!({"recipient": peer})),
        ("room", "/api/v1/messages/compose".into(), json!({"recipient": room, "is_room": true, "kind": 100, "plaintext": "all"})),
        ("event", "/api/v1/calendar/events".into(), json!({
            "title": "Standup", "start": 1_700_000_000_000u64, "end": 1_700_003_600_000u64, "tz": "UTC", "attendees": [peer],
        })),
    ];
    for (n, (first, path, body)) in sends.iter().enumerate() {
        *names.invoice.lock().unwrap() = None;
        let (_, said) = names.fx.call("POST", path, Some(body.clone()), Some(&owner)).await;
        assert_eq!(names.fx.wallet.money(), n + 1, "{first}: {said}");
        names.fx.wallet.outgoing.lock().unwrap().clear();
        names.start_again(true).await;
        for (then, path, body) in &sends {
            let (_, said) = names.fx.call("POST", path, Some(body.clone()), Some(&owner)).await;
            assert_eq!(names.fx.wallet.money(), n + 1, "{first}, then {then}: {said}");
        }
        names.refused(&names.fx.peer, "payment_already_made", first).await;
    }
}

/// A message that is the second try of a failed invoice, and whose answer is lost,
/// takes room in the box until it can no longer be on its way. It stays unknown and
/// is not paid again.
#[tokio::test]
async fn a_message_nobody_can_tell_the_end_of_frees_the_box_when_it_is_over() {
    use super::box_total::{day_used, held, sweep, Blocks, TIP};
    let mut names = Names::new().await;
    let blocks = Blocks(Arc::new(AtomicU64::new(TIP)));
    names.fx.state = Arc::new(AppState { chain: Arc::new(blocks.clone()), ..(*names.fx.state).clone() });
    let app = names.fx.grant(None, GrantTerms::new(10_000_000)).await;
    names.next_invoice();
    names.fx.wallet.set(FAILED);
    names.pay("by-hand").await;
    names.fx.wallet.set(UNKNOWN);
    let message = json!({"recipient": names.fx.peer.to_hex(), "kind": 0, "plaintext": "hello", "operation_id": id(), "max_total_msat": 9_000, "wait_ack_ms": 0});
    names.fx.call("POST", "/api/v1/messages/compose", Some(message.clone()), Some(&app)).await;
    assert_eq!(names.fx.wallet.money(), 2);
    names.fx.wallet.set(FAILED);
    for passed in [0, 2_015] {
        blocks.0.store(TIP + passed, Ordering::SeqCst);
        sweep(&names.fx).await;
        assert!(day_used(&names.fx) >= 1_000, "{passed} blocks: {}", day_used(&names.fx));
        assert_eq!(held(&names.fx), 1, "{passed} blocks");
    }
    blocks.0.store(TIP + 2_016, Ordering::SeqCst);
    for _ in 0..2 {
        sweep(&names.fx).await;
        assert_eq!((day_used(&names.fx), held(&names.fx)), (0, 0));
    }
    names.fx.wallet.set(SETTLE);
    names.fx.wallet.outgoing.lock().unwrap().clear();
    let (_, body) = names.fx.call("POST", "/api/v1/messages/compose", Some(message), Some(&app)).await;
    assert_eq!(names.fx.wallet.money(), 2, "paid again: {body}");
}

/// The id of a payment row is damaged. Its owner can retire it by the name it is shown
/// under, and its invoice stays used where the store can still say which it was.
#[tokio::test]
async fn a_payment_row_with_a_damaged_id_can_be_retired() {
    use konsensus_api::handlers::payments::damaged;
    for is_sealed in [false, true] {
        let (store, pool) = if is_sealed {
            sealed().await
        } else {
            let sqlite = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
            let pool = sqlite.pool().clone();
            (Arc::new(sqlite) as Arc<dyn konsensus_storage::Storage>, pool)
        };
        let mut names = Names::on(store).await;
        names.next_invoice();
        names.pay("by-hand").await;
        names.fx.wallet.outgoing.lock().unwrap().clear();
        let first = names.invoice.lock().unwrap().clone();
        names.start_again(false).await;
        names.forget_the_list().await;
        sqlx::query("UPDATE channel_open_operations SET operation_id = CAST(X'7061793aff62' AS TEXT) WHERE operation_id = 'pay:owner:by-hand'")
            .execute(&pool).await.unwrap();
        names.next_invoice();
        let (_, body) = names.pay("next").await;
        assert_eq!(body["reason"], "payment_records_unreadable", "sealed: {is_sealed}: {body}");
        assert!(body["error"].as_str().unwrap().contains("hex:7061793aff62"), "{body}");
        let storage = names.fx.state.storage.clone();
        assert!(damaged::retire(storage.as_ref(), &names.me(), "hex:7061793aff62").await.unwrap(), "sealed: {is_sealed}");
        assert!(!damaged::retire(storage.as_ref(), &names.me(), "hex:7061793aff62").await.unwrap(), "sealed: {is_sealed}");
        let (status, body) = names.pay("next").await;
        assert_eq!((status, names.fx.wallet.money()), (StatusCode::OK, 2), "sealed: {is_sealed}: {body}");
        if !is_sealed {
            *names.invoice.lock().unwrap() = first;
            assert_eq!(names.pay("again").await.1["reason"], "payment_invoice_used");
            assert_eq!(names.fx.wallet.money(), 2);
        }
    }
}

/// Part of the database file itself is spoiled, as a bad place on a disk does it. The
/// box finds the rows that are whole, names those that are not, and their owner can
/// retire them although nothing can be written there. The list of the invoices from
/// before is then in the file beside the database, and with that gone too it is made
/// again from the records.
#[tokio::test]
async fn a_spoiled_part_of_the_database_does_not_stop_the_box_for_good() {
    use konsensus_api::handlers::payments::damaged;
    use konsensus_storage::Storage as _;
    for (spoiled, file_too) in [(LIST[0], false), (LIST[0], true), ("pay:owner:by-hand", true)] {
        let case = format!("{spoiled}, file gone: {file_too}");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("box.db");
        let sqlite = konsensus_storage::SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
        let pool = sqlite.pool().clone();
        let mut names = Names::on(Arc::new(sqlite)).await;
        names.next_invoice();
        names.pay("by-hand").await;
        let old = names.invoice.lock().unwrap().clone();
        names.start_again(false).await;
        names.forget_the_list().await;
        names.fx.wallet.outgoing.lock().unwrap().clear();
        names.next_invoice();
        assert_eq!(names.message(&id()).await.0, StatusCode::OK, "{case}");
        if file_too {
            names.forget_file();
        }
        if spoiled != LIST[0] {
            names.forget_the_list().await;
        }
        // Rows that came later, and then the row gets a page to itself, which is
        // overwritten. New rows go behind all of them.
        for n in 0..40 {
            let later = konsensus_storage::ChannelOpenOperation::pending(format!("later:{n}"), String::new(), vec![1; 1_000]);
            assert!(names.fx.state.storage.insert_channel_open_operation(&later).await.unwrap());
        }
        sqlx::query("UPDATE channel_open_operations SET last_error = printf('%.*c', 3800 - length(operation_id) - length(request_hash) - length(request) - ifnull(length(result), 0), 'z') WHERE operation_id = ?")
            .bind(spoiled).execute(&pool).await.unwrap();
        let sqlite = spoil(&path, pool, 13, &"z".repeat(500)).await;
        let error = sqlite.get_channel_open_operation(spoiled).await.unwrap_err();
        assert!(error.is_damaged_page(), "{case}: {error}");
        names.fx.state = Arc::new(AppState { storage: Arc::new(sqlite), ..(*names.fx.state).clone() });
        names.start_again(true).await;

        names.next_invoice();
        let sent = names.fx.wallet.money();
        if spoiled != LIST[0] {
            let (_, body) = names.pay("next").await;
            assert_eq!(body["reason"], "payment_records_unreadable", "{case}: {body}");
            assert!(body["error"].as_str().unwrap().contains(spoiled), "{case}: {body}");
            let storage = names.fx.state.storage.clone();
            let ids: Vec<_> = damaged::list(storage.as_ref(), &names.me()).await.unwrap().into_iter().map(|row| row.operation_id).collect();
            assert!(ids.iter().any(|id| id == spoiled), "{case}: {ids:?}");
            for id in ids {
                assert!(damaged::retire(storage.as_ref(), &names.me(), &id).await.unwrap(), "{case}: {id}");
            }
            assert!(damaged::list(storage.as_ref(), &names.me()).await.unwrap().is_empty(), "{case}");
        }
        let (status, body) = names.pay("next").await;
        assert_eq!((status, names.fx.wallet.money()), (StatusCode::OK, sent + 1), "{case}: {body}");
        if spoiled == LIST[0] {
            *names.invoice.lock().unwrap() = old;
            assert_eq!(names.pay("again").await.1["reason"], "payment_already_made", "{case}");
            assert_eq!(names.fx.wallet.money(), sent + 1, "{case}");
        }
    }
}

/// An invoice that was paid with a claim, and the row of that payment lost its id. No
/// row under that id does not prove then that nothing was sent: the invoice is not paid
/// again, by whomever and under whatever request, before the row is retired and after.
#[tokio::test]
async fn a_claimed_invoice_whose_row_lost_its_id_is_not_paid_again() {
    use konsensus_api::handlers::payments::damaged;
    // Not text any more, or another text, which only the seal can tell.
    for (id_now, shown, is_sealed) in [
        ("7061793aff62", "hex:7061793aff62", false),
        ("7061793aff62", "hex:7061793aff62", true),
        ("7061793a6f776e65723a62792d68616e65", "pay:owner:by-hane", true),
    ] {
        for retired in [false, true] {
            let case = format!("{shown}, sealed: {is_sealed}, retired: {retired}");
            let (store, pool) = if is_sealed {
                sealed().await
            } else {
                let sqlite = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
                let pool = sqlite.pool().clone();
                (Arc::new(sqlite) as Arc<dyn konsensus_storage::Storage>, pool)
            };
            let mut names = Names::on(store).await;
            names.next_invoice();
            assert_eq!(names.pay("by-hand").await.0, StatusCode::OK, "{case}");
            names.fx.wallet.outgoing.lock().unwrap().clear();
            sqlx::query("UPDATE channel_open_operations SET operation_id = CAST(? AS TEXT) WHERE operation_id = 'pay:owner:by-hand'")
                .bind(hex::decode(id_now).unwrap()).execute(&pool).await.unwrap();
            names.start_again(true).await;
            if retired {
                let storage = names.fx.state.storage.clone();
                assert!(damaged::retire(storage.as_ref(), &names.me(), shown).await.unwrap(), "{case}");
                assert!(damaged::list(storage.as_ref(), &names.me()).await.unwrap().is_empty(), "{case}");
            }
            for request in ["by-hand", "again"] {
                let (status, body) = names.pay(request).await;
                assert_eq!((status, names.fx.wallet.money()), (StatusCode::CONFLICT, 1), "{case}, {request}: {body}");
                assert_eq!(body["reason"], "payment_invoice_used", "{case}, {request}");
            }
            names.message(&id()).await;
            assert_eq!(names.fx.wallet.money(), 1, "{case}: by a message");
            names.next_invoice();
            assert_eq!(names.pay("next").await.0, StatusCode::OK, "{case}: another invoice");
        }
    }
}

/// The claim of a message whose answer was lost lies on a part of the disk that can be
/// neither read nor written. The message ends all the same, by the blocks, whether the
/// wallet names a failure or knows nothing, and its invoice is not paid again.
#[tokio::test]
async fn a_message_whose_claim_is_on_a_spoiled_page_ends_too() {
    for wallet in [FAILED, UNKNOWN] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("box.db");
        let sqlite = konsensus_storage::SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
        let pool = sqlite.pool().clone();
        let mut names = Names::on(Arc::new(sqlite)).await;
        let blocks = Arc::new(Blocks::default());
        names.fx.state = Arc::new(AppState { chain: blocks.clone(), ..(*names.fx.state).clone() });
        let token = names.fx.grant(None, GrantTerms::new(100_000)).await;
        names.next_invoice();
        let (hash, operation) = (names.hash(), id());
        names.fx.wallet.set(UNKNOWN);
        let body = json!({"recipient": names.fx.peer.to_hex(), "kind": 0, "plaintext": "hello", "operation_id": operation, "max_total_msat": 9_000, "wait_ack_ms": 0});
        names.fx.call("POST", "/api/v1/messages/compose", Some(body), Some(&token)).await;
        assert_eq!(names.fx.wallet.money(), 1);
        fill_the_ledger(&pool).await;
        names.go_on_with(spoil(&path, pool, 13, &format!("invoice:{hash}")).await).await;
        names.fx.wallet.outgoing.lock().unwrap().clear();
        if wallet == FAILED {
            names.fx.wallet.outgoing.lock().unwrap().insert(hash.clone(), 1_000);
        }
        names.fx.wallet.set(wallet);
        for (passed, over) in [(0, false), (2_015, false), (2_016, true), (2_017, true)] {
            blocks.0.store(passed, Ordering::SeqCst);
            konsensus_api::handlers::messages::reconcile_operations(&names.fx.state).await.unwrap();
            let op = names.fx.state.storage.get_outbox_operation(&operation).await.unwrap().unwrap();
            assert_eq!(op.last_error.as_deref().is_some_and(|e| e.contains("counts as spent")), over, "wallet {wallet}, {passed} blocks: {op:?}");
            let budget = names.fx.service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
            assert_eq!(budget.pending.is_empty(), over, "wallet {wallet}, {passed} blocks: {budget:?}");
        }
        let (_, told) = names.fx.call("GET", &format!("/api/v1/payments/{hash}"), None, Some(&names.owner())).await;
        if wallet == FAILED {
            assert_eq!(told["status"], "Unknown", "{told}");
        }
        let (_, body) = names.pay("again").await;
        assert_eq!((names.fx.wallet.money(), &body["reason"]), (1, &json!("payment_invoice_used")), "wallet {wallet}: {body}");
        names.fx.wallet.set(SETTLE);
        names.next_invoice();
        assert_eq!(names.pay("next").await.0, StatusCode::OK, "wallet {wallet}: another invoice");
    }
}

/// A box that has not read all of its records yet, and a page of them is spoiled that
/// holds no payment row: of the index over their ids, of the outbox, or of the messages.
/// With the index gone all rows can still be read. Of the others the places are named,
/// and the owner can retire them.
#[tokio::test]
async fn a_spoiled_index_or_message_does_not_stop_the_box_for_good() {
    use konsensus_api::handlers::payments::damaged;
    for table in ["index", "outbox_operations", "messages"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("box.db");
        let sqlite = konsensus_storage::SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
        let pool = sqlite.pool().clone();
        let mut names = Names::on(Arc::new(sqlite)).await;
        names.next_invoice();
        names.pay("by-hand").await;
        let old = names.invoice.lock().unwrap().clone();
        names.start_again(false).await;
        for n in 0..6 {
            names.next_invoice();
            assert_eq!(names.message(&id()).await.0, StatusCode::OK, "{table}");
            sqlx::query("INSERT INTO messages (id, kind, sender, recipient_type, recipient_id, timestamp_ms, ciphertext, payment_hash, preimage, amount_msat, signature, nonce, references_json) VALUES (?, 0, ?, 'node', 'x', 1, CAST(printf('%.*c', 3000, 'm') AS BLOB), ?, 'p', 1, 's', 'n', '[]')")
                .bind(format!("m{n}")).bind(names.me()).bind(names.hash()).execute(&pool).await.unwrap();
        }
        sqlx::query("UPDATE outbox_operations SET last_error = printf('%.*c', 2500, 'o')").execute(&pool).await.unwrap();
        names.fx.wallet.outgoing.lock().unwrap().clear();
        names.forget_the_list().await;
        fill_the_ledger(&pool).await;
        let sqlite = match table {
            "index" => spoil(&path, pool, 10, "pay:owner:by-hand").await,
            "messages" => spoil(&path, pool, 13, &"m".repeat(500)).await,
            _ => spoil(&path, pool, 13, &"o".repeat(500)).await,
        };
        names.go_on_with(sqlite).await;

        names.next_invoice();
        let sent = names.fx.wallet.money();
        let storage = names.fx.state.storage.clone();
        let rows = damaged::list(storage.as_ref(), &names.me()).await.unwrap();
        if table == "index" {
            assert!(rows.is_empty(), "{rows:?}");
        } else {
            let (_, body) = names.pay("next").await;
            assert_eq!(body["reason"], "payment_records_unreadable", "{table}: {body}");
            let [row] = rows.as_slice() else { panic!("{table}: {rows:?}") };
            assert!(row.operation_id.starts_with(&format!("rows:{table}:")), "{row:?}");
            assert!(body["error"].as_str().unwrap().contains(&row.operation_id), "{table}: {body}");
            assert!(damaged::retire(storage.as_ref(), &names.me(), &row.operation_id).await.unwrap(), "{table}");
            assert!(damaged::list(storage.as_ref(), &names.me()).await.unwrap().is_empty(), "{table}");
        }
        let (status, body) = names.message(&id()).await;
        assert_eq!((status, names.fx.wallet.money()), (StatusCode::OK, sent + 1), "{table}: {body}");
        *names.invoice.lock().unwrap() = old;
        names.refused(&names.fx.peer, "payment_already_made", table).await;
    }
}

/// The file with the list is of one box and one database. A database that was never
/// read as a whole is read, whatever the file says, and one that cannot be written does
/// not keep the list out of the database.
#[tokio::test]
async fn the_file_with_the_list_does_not_speak_for_another_database() {
    let (store, pool) = sealed().await;
    let mut names = Names::on(store).await;
    names.next_invoice();
    names.pay("by-hand").await;
    names.start_again(false).await;
    names.fx.state.storage.delete_pending_channel_open_operation(LIST[0]).await.unwrap();
    damage(&pool, "pay:owner:by-hand", "request").await;
    names.next_invoice();
    assert_eq!(names.pay("next").await.1["reason"], "payment_records_unreadable");

    let mut names = Names::new().await;
    std::fs::create_dir_all(names.fx.tmp.path().join(LIST[1]).join("in-the-way")).unwrap();
    names.next_invoice();
    assert_eq!(names.pay("by-hand").await.0, StatusCode::OK);
    names.start_again(true).await;
    assert!(names.fx.state.storage.get_channel_open_operation(LIST[0]).await.unwrap().is_some());
}

/// A paired app's message is paid and its answer is lost. Then the part of the index
/// over the ledger's ids that holds its claim is spoiled; the claim itself is whole.
/// With `more`, the ids that begin with `beside:` belong on another part of the index.
struct OpenMessage {
    names: Names,
    blocks: Arc<Blocks>,
    hash: String,
    operation: String,
    pool: sqlx::SqlitePool,
    _dir: tempfile::TempDir,
}

impl OpenMessage {
    async fn with_a_spoiled_index(more: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("box.db");
        let sqlite = konsensus_storage::SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
        let pool = sqlite.pool().clone();
        let mut names = Names::on(Arc::new(sqlite)).await;
        let blocks = Arc::new(Blocks::default());
        names.fx.state = Arc::new(AppState { chain: blocks.clone(), ..(*names.fx.state).clone() });
        let token = names.fx.grant(None, GrantTerms::new(100_000)).await;
        names.next_invoice();
        let (hash, operation) = (names.hash(), id());
        names.fx.wallet.set(UNKNOWN);
        let body = json!({"recipient": names.fx.peer.to_hex(), "kind": 0, "plaintext": "hello", "operation_id": operation, "max_total_msat": 9_000, "wait_ack_ms": 0});
        names.fx.call("POST", "/api/v1/messages/compose", Some(body), Some(&token)).await;
        assert_eq!(names.fx.wallet.money(), 1);
        fill_the_ledger(&pool).await;
        for n in 0..if more { 40 } else { 0 } {
            sqlx::query("INSERT INTO channel_open_operations VALUES (?, '', 'pending', X'00', NULL, NULL, 1, 1)")
                .bind(format!("channel:{n:0400}")).execute(&pool).await.unwrap();
        }
        let sqlite = spoil(&path, pool, 10, &format!("invoice:{hash}")).await;
        let pool = sqlite.pool().clone();
        names.go_on_with(sqlite).await;
        names.fx.wallet.outgoing.lock().unwrap().clear();
        Self { names, blocks, hash, operation, pool, _dir: dir }
    }

    async fn sweep(&self) -> (konsensus_storage::OutboxOperation, bool, u64) {
        let state = &self.names.fx.state;
        konsensus_api::handlers::messages::reconcile_operations(state).await.unwrap();
        let op = state.storage.get_outbox_operation(&self.operation).await.unwrap().unwrap();
        let budget = self.names.fx.service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
        (op, budget.pending.is_empty(), budget.used_msat)
    }

    async fn stand_ins(&self) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM channel_open_operations NOT INDEXED WHERE operation_id LIKE 'beside:%' OR operation_id LIKE 'retired:%'")
            .fetch_one(&self.pool).await.unwrap()
    }
}

/// A failure that the wallet has proven is told at once, and nothing stays held.
#[tokio::test]
async fn with_a_spoiled_index_a_failed_message_is_still_told_as_failed() {
    for more in [true, false] {
        let open = OpenMessage::with_a_spoiled_index(more).await;
        open.names.fx.wallet.outgoing.lock().unwrap().insert(open.hash.clone(), 1_000);
        open.names.fx.wallet.set(FAILED);
        let (op, free, used) = open.sweep().await;
        assert_eq!((op.state.as_str(), free, used), ("released", true, 0), "beside: elsewhere: {more}");
        assert_eq!(open.stand_ins().await, 0, "beside: elsewhere: {more}");
    }
}

/// One that the wallet knows nothing of ends by the blocks, also where a stand-in for
/// its claim would belong on the spoiled part too.
#[tokio::test]
async fn with_a_spoiled_index_a_lost_message_still_ends() {
    let open = OpenMessage::with_a_spoiled_index(false).await;
    for (passed, over) in [(0, false), (2_015, false), (2_016, true)] {
        open.blocks.0.store(passed, Ordering::SeqCst);
        let (op, free, _) = open.sweep().await;
        assert_eq!((op.last_error.as_deref().is_some_and(|e| e.contains("counts as spent")), free), (over, over), "{passed} blocks");
    }
    assert_eq!(open.stand_ins().await, 0);
}

/// A new invoice whose claim belongs on the spoiled part cannot be claimed, so it is
/// not paid. It was never paid either, and that is not what its sender is told.
#[tokio::test]
async fn with_a_spoiled_index_a_new_invoice_is_not_called_used() {
    let open = OpenMessage::with_a_spoiled_index(true).await;
    open.names.fx.wallet.set(SETTLE);
    open.names.next_invoice();
    for body in open.names.refused_as_damaged().await {
        // Every claim belongs there, so a new invoice would not help.
        assert!(body.contains("No invoice can be paid until the database is repaired"), "{body}");
        assert!(!body.contains("the recipient can make a new one"), "{body}");
    }
    assert_eq!((open.names.fx.wallet.money(), open.stand_ins().await), (1, 0));
}

/// The end of the table is spoiled, where every new row goes. The index is whole.
#[tokio::test]
async fn where_no_new_record_can_be_written_no_other_invoice_is_promised() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("box.db");
    let sqlite = konsensus_storage::SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
    let pool = sqlite.pool().clone();
    let mut names = Names::on(Arc::new(sqlite)).await;
    names.next_invoice();
    assert_eq!(names.pay("first").await.0, StatusCode::OK);
    fill_the_ledger(&pool).await;
    let sqlite = spoil(&path, pool, 13, &format!("quite:{:0400}", 39)).await;
    names.go_on_with(sqlite).await;
    names.next_invoice();
    for body in names.refused_as_damaged().await {
        assert!(body.contains("No invoice can be paid until the database is repaired"), "{body}");
        assert!(!body.contains("the recipient can make a new one"), "{body}");
    }
    assert_eq!(names.fx.wallet.money(), 1);
}

/// One small part of a large index is spoiled: the invoice whose claim belongs there is
/// refused, and it is said that others are paid, as they are. Nearer to where the box
/// tries, less is promised.
#[tokio::test]
async fn only_where_others_are_paid_is_a_new_invoice_advised() {
    for (at, said) in [
        ("200", "Other invoices can still be paid; the recipient can make a new one"),
        ("400", "A new invoice can be refused too until the database is repaired"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("box.db");
        let sqlite = konsensus_storage::SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
        let pool = sqlite.pool().clone();
        let mut names = Names::on(Arc::new(sqlite)).await;
        names.next_invoice();
        assert_eq!(names.pay("first").await.0, StatusCode::OK);
        for n in 0..4_096 {
            sqlx::query("INSERT INTO channel_open_operations VALUES (?, '', 'pending', X'00', NULL, NULL, 1, 1)")
                .bind(format!("invoice:{n:03x}{:061}", 0)).execute(&pool).await.unwrap();
        }
        let sqlite = spoil(&path, pool, 10, &format!("invoice:{at}{:061}", 0)).await;
        let pool = sqlite.pool().clone();
        names.go_on_with(sqlite).await;
        let mut there = false;
        for _ in 0..5_000 {
            names.next_invoice();
            let found = sqlx::query("SELECT 1 FROM channel_open_operations WHERE operation_id = ?")
                .bind(format!("invoice:{}", names.hash())).fetch_optional(&pool).await;
            there = found.is_err();
            if there {
                break;
            }
        }
        assert!(there, "no invoice belongs on the spoiled part");
        for body in names.refused_as_damaged().await {
            assert!(body.contains(said), "{at}: {body}");
            assert!(body.contains("konsensus repair payment-records"), "{body}");
        }
        names.next_invoice();
        assert_eq!(names.pay("other").await.0, StatusCode::OK);
        assert_eq!(names.fx.wallet.money(), 2);
    }
}

/// From now on the disk refuses every write to the database at `path`, as one does that
/// went read-only under a running box: what is open can still be read.
fn stop_writes(path: &std::path::Path) {
    use std::os::fd::{AsRawFd as _, BorrowedFd};
    use std::os::unix::fs::MetadataExt as _;
    let log = std::fs::File::open(format!("{}-wal", path.display())).unwrap();
    let is = log.metadata().map(|m| (m.dev(), m.ino())).unwrap();
    let mut stopped = 0;
    for fd in (0..4_096).filter(|fd| *fd != log.as_raw_fd()) {
        // SAFETY: only looked at, and one that is not open is an error.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            continue;
        }
        let Ok(open) = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned() else { continue };
        if std::fs::File::from(open).metadata().is_ok_and(|m| (m.dev(), m.ino()) == is) {
            // SAFETY: both are open, and this file belongs to this test alone.
            assert!(unsafe { libc::dup2(log.as_raw_fd(), fd) } >= 0);
            stopped += 1;
        }
    }
    assert!(stopped > 0);
}

/// The disk takes no writes any more, and everything can still be read. No claim can be
/// written, so no other invoice is promised.
#[tokio::test]
async fn where_the_disk_takes_no_writes_no_other_invoice_is_promised() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("box.db");
    let sqlite = konsensus_storage::SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
    let names = Names::on(Arc::new(sqlite)).await;
    names.next_invoice();
    assert_eq!(names.pay("first").await.0, StatusCode::OK);
    stop_writes(&path);
    names.next_invoice();
    let (_, body) = names.pay("next").await;
    assert_eq!(body["reason"], "payment_records_unreadable", "{body}");
    let said = body["error"].as_str().unwrap();
    assert!(said.contains("The disk may not take writes, so a new invoice can be refused too"), "{body}");
    assert!(!said.contains("the recipient can make a new one"), "{body}");
    assert_eq!(names.fx.wallet.money(), 1);
}

/// The claim of an invoice can be neither read nor replaced, or the database is busy.
/// What else is known of that payment is told first; without it nobody is sent for a new
/// invoice, because this one may be paid.
#[tokio::test]
async fn an_unreadable_claim_does_not_hide_that_the_invoice_was_paid() {
    let dir = tempfile::tempdir().unwrap();
    for (busy, first, knows, reason) in [
        (false, SETTLE, true, "payment_already_made"),
        (false, SETTLE, false, "payment_already_made"),
        (false, UNKNOWN, true, "payment_already_made"),
        (false, UNKNOWN, false, "payment_records_unreadable"),
        (true, SETTLE, false, "payment_already_made"),
        (true, UNKNOWN, true, "payment_already_made"),
        (true, UNKNOWN, false, "payment_records_unreadable"),
    ] {
        let case = format!("busy: {busy}, first: {first}, the wallet knows: {knows}");
        let storage = Arc::new(MemStorage::new());
        let names = Names::on(storage.clone()).await;
        names.next_invoice();
        names.fx.wallet.set(first);
        names.pay("first").await;
        assert_eq!(names.fx.wallet.money(), 1, "{case}");
        names.fx.wallet.set(SETTLE);
        names.fx.wallet.outgoing.lock().unwrap().clear();
        if knows {
            names.fx.wallet.outgoing.lock().unwrap().insert(names.hash(), 1_000);
        }
        for by_message in [false, true] {
            *storage.fail_claim_gets.lock().unwrap() = if busy {
                (0..40).map(|_| konsensus_storage::StorageError::Database(sqlx::Error::PoolTimedOut)).collect()
            } else {
                page_errors(&dir.path().join(format!("{}.db", id())), 40).await
            };
            let (_, body) = if by_message { names.message(&id()).await } else { names.pay("again").await };
            assert_eq!(body["reason"], reason, "{case}: {body}");
            let said = body["error"].as_str().unwrap();
            assert!(!said.contains("the recipient can make a new one"), "{case}: {body}");
            assert!(said.contains("Nothing was sent now."), "{case}: {body}");
            if reason == "payment_records_unreadable" {
                assert!(said.contains("It may already be paid: do not pay it again"), "{case}: {body}");
            }
        }
        assert_eq!(names.fx.wallet.money(), 1, "{case}");
    }
}

/// What a database says at a page it cannot read.
async fn page_errors(path: &std::path::Path, many: usize) -> Vec<konsensus_storage::StorageError> {
    use konsensus_storage::Storage as _;
    let other = konsensus_storage::SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
    let pool = other.pool().clone();
    assert!(other.insert_channel_open_operation(&konsensus_storage::ChannelOpenOperation::pending("bad".into(), "zzzz".into(), vec![])).await.unwrap());
    let other = spoil(path, pool, 13, "badzzzz").await;
    let mut errors = Vec::new();
    for _ in 0..many {
        let error = other.get_channel_open_operation("bad").await.unwrap_err();
        assert!(error.is_damaged_page(), "{error}");
        errors.push(error);
    }
    errors
}

/// A database that is only busy is not called damaged.
#[tokio::test]
async fn a_busy_database_is_not_called_damaged() {
    let storage = Arc::new(MemStorage::new());
    let names = Names::on(storage.clone()).await;
    names.next_invoice();
    storage.fail_claim_gets.lock().unwrap().push(konsensus_storage::StorageError::Database(sqlx::Error::PoolTimedOut));
    let (_, body) = names.pay("busy").await;
    assert_eq!(body["reason"], "payment_records_unreadable", "{body}");
    assert!(body["error"].as_str().unwrap().contains("tries again at the next payment"), "{body}");
    assert_eq!(names.pay("again").await.0, StatusCode::OK);
}

/// The disk fails at a claim for a moment, three reads long, and then reads it again.
/// The claim is still what it was: the failure the wallet names ends the message.
#[tokio::test]
async fn a_claim_that_can_be_read_again_is_not_replaced() {
    use konsensus_storage::Storage as _;
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(MemStorage::new());
    let names = Names::on(storage.clone()).await;
    names.next_invoice();
    names.fx.wallet.set(UNKNOWN);
    let operation = id();
    names.message(&operation).await;
    assert_eq!(names.fx.wallet.money(), 1);
    names.fx.wallet.set(FAILED);
    let errors = page_errors(&dir.path().join("other.db"), 3).await;
    *storage.fail_claim_gets.lock().unwrap() = errors;
    for _ in 0..2 {
        konsensus_api::handlers::messages::reconcile_operations(&names.fx.state).await.unwrap();
    }
    assert!(storage.fail_claim_gets.lock().unwrap().is_empty());
    let op = storage.get_outbox_operation(&operation).await.unwrap().unwrap();
    assert_eq!(op.state, "released", "{:?}", op.last_error);
}

/// Blocks, and a journal that can no longer be written from the moment the box asks for
/// the height with an admission in it.
struct JournalFails(Blocks, std::path::PathBuf);

fn journal_takes_writes(dir: &std::path::Path, yes: bool) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(if yes { 0o700 } else { 0o500 })).unwrap();
}

#[async_trait]
impl konsensus_core::traits::chain::ChainProvider for JournalFails {
    fn trust_level(&self) -> konsensus_core::traits::chain::TrustLevel {
        self.0.trust_level()
    }
    async fn get_block_height(&self) -> Result<u64, konsensus_core::traits::chain::ChainError> {
        if std::fs::read_dir(&self.1).is_ok_and(|mut files| files.next().is_some()) {
            journal_takes_writes(&self.1, false);
        }
        self.0.get_block_height().await
    }
    async fn get_block_header(&self, height: u64) -> Result<konsensus_core::traits::chain::BlockHeader, konsensus_core::traits::chain::ChainError> {
        self.0.get_block_header(height).await
    }
    async fn estimate_fee(&self, blocks: u32) -> Result<konsensus_core::traits::chain::FeeEstimate, konsensus_core::traits::chain::ChainError> {
        self.0.estimate_fee(blocks).await
    }
    async fn is_tx_confirmed(&self, tx: &str, n: u32) -> Result<bool, konsensus_core::traits::chain::ChainError> {
        self.0.is_tx_confirmed(tx, n).await
    }
    async fn is_synced(&self) -> bool {
        true
    }
}

/// The journal of an admission cannot be written a second time, so nothing is sent. As
/// long as the admission stands as perhaps sent, nobody else gets its invoice: a payment
/// of it would count as the admission.
#[tokio::test]
async fn an_admission_that_stays_open_keeps_its_invoice() {
    let mut names = Names::new().await;
    let stranger = names.stranger;
    let preimage: [u8; 32] = rand::random();
    *names.invoice.lock().unwrap() = Some(create_test_bolt11_for(1_000, preimage, "hello", 55));
    names.fx.wallet.set(FAILED);
    // The wallet goes on naming this failure, which is not the admission's.
    names.pay("first").await;
    let transport = ConnectedStubTransport::answering(vec![stranger], &names.fx.state).with_invoice_responder(move |id, amount| {
        answer(stranger, create_test_bolt11_for(amount, preimage, &format!("konsensus:{id}:message=1000"), 55))
    });
    let journal = names.fx.state.data_dir.as_ref().unwrap().join("admission-attempts");
    let chain = Arc::new(JournalFails(Blocks::default(), journal.clone()));
    names.fx.state = Arc::new(AppState { transport: Arc::new(transport), chain, ..(*names.fx.state).clone() });
    let (status, body) = names.send(&stranger, &id()).await;
    assert!(!status.is_success() && body.to_string().contains("journal"), "{body}");
    let (status, body) = names.pay("second").await;
    journal_takes_writes(&journal, true);
    assert_eq!((status, names.fx.wallet.money()), (StatusCode::CONFLICT, 1), "{body}");
    // The way on: the journal can be written again, and the contact names a new invoice.
    names.fx.state = Arc::new(AppState { chain: Arc::new(Blocks::default()), ..(*names.fx.state).clone() });
    names.fx.wallet.set(SETTLE);
    names.connect(stranger);
    *names.invoice.lock().unwrap() = None;
    let (_, body) = names.send(&stranger, &id()).await;
    assert_eq!(names.fx.wallet.money(), 2, "{body}");
}

/// The wallet refuses an invoice, and does not say whether it holds a payment of it. If
/// it knows nothing of it later, that proves nothing: the invoice is not paid.
#[tokio::test]
async fn a_refusal_without_a_status_does_not_free_the_invoice() {
    let names = Names::new().await;
    names.next_invoice();
    names.fx.wallet.set(NOT_DISPATCHED);
    names.fx.wallet.status_fails.store(true, Ordering::SeqCst);
    let (_, body) = names.pay("first").await;
    names.fx.wallet.status_fails.store(false, Ordering::SeqCst);
    names.fx.wallet.set(SETTLE);
    let before = names.fx.wallet.money();
    let (status, body) = (names.pay("second").await.0, body);
    assert_eq!((status, names.fx.wallet.money()), (StatusCode::CONFLICT, before), "{body}");
    names.next_invoice();
    assert_eq!(names.pay("third").await.0, StatusCode::OK);
}

/// The list of earlier invoices names one, and no record does any more: it may have been
/// paid. Only a failure that the wallet names frees it.
#[tokio::test]
async fn an_invoice_only_the_list_names_is_not_paid_again() {
    for wallet_says_failed in [false, true] {
        let mut names = Names::new().await;
        names.next_invoice();
        assert_eq!(names.pay("by-hand").await.0, StatusCode::OK);
        names.start_again(false).await;
        names.forget_the_list().await;
        let first = names.invoice.lock().unwrap().clone();
        names.next_invoice();
        assert_eq!(names.pay("writes-the-list").await.0, StatusCode::OK);
        *names.invoice.lock().unwrap() = first;
        let store = &names.fx.state.storage;
        let none = konsensus_storage::ChannelOpenOperation::pending("pay:owner:by-hand".into(), String::new(), Vec::new());
        assert!(store.retire_channel_open_operation("elsewhere", &none).await.unwrap());
        assert!(store.delete_pending_channel_open_operation("pay:owner:by-hand").await.unwrap());
        names.start_again(true).await;
        if wallet_says_failed {
            names.fx.wallet.set(FAILED);
        } else {
            names.fx.wallet.outgoing.lock().unwrap().clear();
        }
        let (_, body) = names.pay("again").await;
        assert_eq!(names.fx.wallet.money(), if wallet_says_failed { 3 } else { 2 }, "{body}");
        if !wallet_says_failed {
            assert_eq!(body["reason"], "payment_invoice_used", "{body}");
        }
    }
}

/// The wallet has forgotten a payment. The box has not, and does not say that there is none.
#[tokio::test]
async fn a_payment_the_wallet_forgot_is_not_called_unknown_to_the_box() {
    for (mode, said) in [(SETTLE, "Settled"), (UNKNOWN, "InFlight")] {
        for by_message in [false, true] {
            let names = Names::new().await;
            names.next_invoice();
            names.fx.wallet.set(mode);
            if by_message {
                names.message(&id()).await;
            } else {
                names.pay("by-hand").await;
            }
            names.fx.wallet.outgoing.lock().unwrap().clear();
            let path = format!("/api/v1/payments/{}", names.hash());
            let (status, body) = names.fx.call("GET", &path, None, Some(&names.owner())).await;
            assert_eq!((status, &body["status"]), (StatusCode::OK, &json!(said)), "by message: {by_message}: {body}");
        }
    }
}

/// The first letters of a row's id are damaged, so that it no longer looks like a
/// payment. It still does not prove that nothing was sent, before it is retired and after.
#[tokio::test]
async fn a_row_that_lost_the_start_of_its_id_frees_no_invoice() {
    use konsensus_api::handlers::payments::damaged;
    for is_sealed in [false, true] {
        for claimed in [true, false] {
            let case = format!("sealed: {is_sealed}, claimed: {claimed}");
            let (store, pool) = if is_sealed {
                sealed().await
            } else {
                let sqlite = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
                let pool = sqlite.pool().clone();
                (Arc::new(sqlite) as Arc<dyn konsensus_storage::Storage>, pool)
            };
            // An opened channel is no payment, whatever its id.
            let open = konsensus_storage::ChannelOpenOperation::pending("my-channel".into(), "h".into(), b"{\"amount_sats\":1}".to_vec());
            assert!(store.insert_channel_open_operation(&open).await.unwrap());
            let mut names = Names::on(store).await;
            names.next_invoice();
            assert_eq!(names.pay("by-hand").await.0, StatusCode::OK, "{case}");
            names.fx.wallet.outgoing.lock().unwrap().clear();
            names.start_again(claimed).await;
            if !claimed {
                names.forget_the_list().await;
            }
            sqlx::query("UPDATE channel_open_operations SET operation_id = 'qay:owner:by-hand' WHERE operation_id = 'pay:owner:by-hand'")
                .execute(&pool).await.unwrap();
            let (status, body) = names.pay("again").await;
            assert_eq!((status, names.fx.wallet.money()), (StatusCode::CONFLICT, 1), "{case}: {body}");
            let storage = names.fx.state.storage.clone();
            let listed = damaged::list(storage.as_ref(), &names.me()).await.unwrap();
            assert_eq!(listed.iter().map(|row| row.operation_id.as_str()).collect::<Vec<_>>(), ["qay:owner:by-hand"], "{case}");
            assert!(damaged::retire(storage.as_ref(), &names.me(), "qay:owner:by-hand").await.unwrap(), "{case}");
            assert!(damaged::list(storage.as_ref(), &names.me()).await.unwrap().is_empty(), "{case}");
            names.next_invoice();
            assert_eq!(names.pay("next").await.0, StatusCode::OK, "{case}: another invoice");
        }
    }
}
