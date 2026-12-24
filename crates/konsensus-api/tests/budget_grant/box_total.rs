//! One total for the box, over HTTP: two paired apps, and the owner's own key.

use super::*;

/// A paired app's own reading of what the box has left.
async fn box_room(fx: &Fx, token: &str) -> Value {
    let (status, body) = fx.call("GET", "/api/v1/pair/grant", None, Some(token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["box_room"].clone()
}

fn room(ten_minutes: u64, day: u64, week: u64) -> Value {
    json!({
        "ten_minutes_remaining_msat": ten_minutes,
        "daily_remaining_msat": day,
        "weekly_remaining_msat": week,
    })
}

/// Each app has 10,000 sats of its own. The box lets 1,000 out in ten minutes,
/// whoever spends them, says which limit it is, and tells both apps what is
/// left. The owner's own key at the terminal is outside of it.
#[tokio::test]
async fn two_apps_are_told_and_held_to_one_total() {
    let fx = fixture().await;
    let (second, key) = fx.pair_another(0x42);
    let mac = fx.grant(None, GrantTerms::new(10_000_000)).await;
    let phone = fx.grant_as(&second, &key, None, GrantTerms::new(10_000_000)).await;
    let (_, status) = fx.call("GET", "/api/v1/status", None, Some(&mac)).await;
    assert!(status["api_capabilities"].as_array().unwrap().contains(&json!("box_spend_total_v1")));
    assert_eq!(box_room(&fx, &mac).await, room(1_000_000, 2_500_000, 17_500_000));

    let (status, body) = fx.keysend(&mac, OTHER_LN, 700_000).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for token in [&mac, &phone] {
        assert_eq!(box_room(&fx, token).await, room(300_000, 1_800_000, 16_800_000));
    }
    let (status, body) = fx.keysend(&phone, OTHER_LN, 300_001).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!((&body["code"], &body["reason"]), (&json!("budget_exceeded"), &json!("box_limit_10_minutes")));
    assert!(body["error"].as_str().unwrap().contains("for all its apps together"), "{body}");
    assert_eq!(fx.wallet.money(), 1, "nothing was sent");
    let (status, body) = fx.keysend(&phone, OTHER_LN, 300_000).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(box_room(&fx, &mac).await, room(0, 1_500_000, 16_500_000));
    let (_, body) = fx.keysend(&mac, OTHER_LN, 1_000).await;
    assert_eq!(body["reason"], "box_limit_10_minutes", "{body}");

    // The device list says it beside what each app has left of its own.
    let (_, list) = fx.call("GET", "/api/v1/pair", None, Some(&mac)).await;
    let row = list.as_array().unwrap().iter().find(|row| row["client_id"] == fx.client_id.as_str()).unwrap();
    assert_eq!(row["spend"]["box_room"], room(0, 1_500_000, 16_500_000), "{row}");
    assert_eq!(row["spend"]["remaining_msat"], 9_300_000, "{row}");

    // The owner's key is not an app: neither held to the total nor counted.
    let owner = auth_header(&fx.state);
    let owner = owner.trim_start_matches("Bearer ");
    let (status, body) = fx.keysend(owner, OTHER_LN, 900_000).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.wallet.money(), 3);
    assert_eq!(box_room(&fx, &mac).await, room(0, 1_500_000, 16_500_000));
}

/// A payment with a lost answer may have left: it counts for both apps. One
/// that failed is given back to the day and the week.
#[tokio::test]
async fn an_unknown_payment_counts_and_a_failed_one_does_not() {
    let fx = fixture().await;
    let app = fx.grant(None, GrantTerms::new(10_000_000)).await;
    fx.wallet.set(UNKNOWN);
    fx.keysend(&app, OTHER_LN, 200_000).await;
    fx.wallet.set(FAILED);
    fx.keysend(&app, OTHER_LN, 100_000).await;
    assert_eq!(fx.wallet.money(), 2);
    // Ten minutes count what was started, whatever became of it.
    assert_eq!(box_room(&fx, &app).await, room(700_000, 2_300_000, 17_300_000));
}
