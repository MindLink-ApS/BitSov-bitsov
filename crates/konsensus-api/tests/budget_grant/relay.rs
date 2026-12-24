//! The one-hop relay setting and who it does not touch: a paired app, and a
//! node whose Lightning network is not known to be a test network.
use super::*;
use konsensus_api::handlers::messages::RelayClient;

const OFFLINE: &str = "Recipient is offline. The message was not sent; try again when they are online.";

/// The fixture's contact is offline, on `network`; with `named`, the owner
/// named a relay for it.
async fn offline(network: Option<&str>, named: bool) -> Fx {
    let mut fx = fixture().await;
    let mut state = (*fx.state).clone();
    state.introduction.network = network.map(str::to_owned);
    state.transport = Arc::new(ConnectedStubTransport::answering(vec![], &fx.state));
    // Its own runtime, so the relay named here is this node's only.
    state.message_runtime = Default::default();
    if named {
        let relay = NodeId::from_bytes([9; 32]);
        state.message_runtime.relay_client.set(RelayClient::new(relay, [fx.peer].into())).unwrap();
    }
    fx.state = Arc::new(state);
    fx
}

async fn send(fx: &Fx, token: &str) -> (StatusCode, Value) {
    fx.call(
        "POST",
        "/api/v1/messages/compose",
        Some(json!({
            "operation_id": "00000000-0000-4000-8000-000000000001", "recipient": fx.peer.to_hex(),
            "kind": 0, "plaintext": "hello", "max_total_msat": 50_000, "wait_ack_ms": 0,
        })),
        Some(token),
    )
    .await
}

/// The setting changes nothing for a paired app: the same answer, retry
/// included, nothing paid, its budget untouched.
#[tokio::test]
async fn a_paired_app_gets_the_ordinary_answer_with_or_without_a_relay() {
    let mut answers = Vec::new();
    for named in [false, true] {
        let fx = offline(Some("regtest"), named).await;
        let token = fx.grant(None, GrantTerms::new(200_000)).await;
        let first = send(&fx, &token).await;
        let again = send(&fx, &token).await;
        assert_eq!((fx.wallet.money(), fx.used()), (0, 0), "{first:?}");
        answers.push((first, again));
    }
    assert_eq!(answers[0].0 .1["error"], OFFLINE, "{answers:?}");
    assert_eq!(answers[1], answers[0], "the relay setting changed a paired app's answer");
}

/// Mainnet, and a backend that does not say its network (LND, LNbits): neither
/// sending nor registering uses the relay, whatever the owner named.
#[tokio::test]
async fn a_node_not_known_to_be_on_a_test_network_never_uses_the_relay() {
    for network in [None, Some("bitcoin"), Some("something else")] {
        let fx = offline(network, true).await;
        let owner = auth_header(&fx.state);
        let owner = owner.trim_start_matches("Bearer ");
        let (status, body) = send(&fx, owner).await;
        assert_eq!((status, &body["error"]), (StatusCode::BAD_REQUEST, &OFFLINE.into()), "{network:?}: {body}");
        let (status, body) = fx
            .call(
                "POST",
                "/api/v1/relay/register",
                Some(json!({"operation_id": rid(), "max_total_msat": 50_000})),
                Some(owner),
            )
            .await;
        assert_eq!((status, &body["reason"]), (StatusCode::BAD_REQUEST, &"relay_not_configured".into()), "{network:?}: {body}");
        assert_eq!(fx.wallet.money(), 0, "{network:?}");
    }
}
