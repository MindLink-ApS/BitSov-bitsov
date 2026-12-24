//! An outbound payment is recorded before it is sent, and its record survives a stop at each step.
//! LDK's in-memory channel managers do the sending; the wallet store and event handler are real.
use super::*;
use crate::payment::outbound::{not_in_flight, record_then_send, settle_not_in_flight, NotSent};
use bitcoin::hashes::{sha256, Hash};
use lightning::ln::channelmanager::{RecipientOnionFields, Retry};
use lightning::ln::functional_test_utils::*;
use lightning::ln::msgs::BaseMessageHandler;
use lightning::util::persist::{
	KVStoreSync, CHANNEL_MANAGER_PERSISTENCE_KEY, CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
	CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
};
use lightning::util::ser::{Readable, Writeable};
use lightning::{
	check_added_monitors, check_closed_event, expect_payment_claimed, get_local_commitment_txn,
	get_monitor, get_route_and_payment_hash, reload_node,
};

const AMOUNT_MSAT: u64 = 10_000_000;

fn payment(hash: PaymentHash) -> PaymentDetails {
	PaymentDetails::new(
		PaymentId(hash.0),
		PaymentKind::Bolt11 { hash, preimage: None, secret: Some(PaymentSecret([9; 32])) },
		Some(AMOUNT_MSAT),
		None,
		PaymentDirection::Outbound,
		PaymentStatus::Pending,
	)
}

fn status(node: &crate::Node, hash: PaymentHash) -> Option<PaymentStatus> {
	node.payment(&PaymentId(hash.0)).map(|payment| payment.status)
}

fn sent(preimage: PaymentPreimage, hash: PaymentHash) -> LdkEvent {
	LdkEvent::PaymentSent {
		payment_id: Some(PaymentId(hash.0)),
		payment_preimage: preimage,
		payment_hash: hash,
		fee_paid_msat: Some(0),
		amount_msat: Some(AMOUNT_MSAT),
		bolt12_invoice: None,
	}
}

/// What the node keeps on disk when its background processor saves the channel manager.
fn save_channel_manager(node: &crate::Node) {
	KVStoreSync::write(
		&*node.kv_store,
		CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
		CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
		CHANNEL_MANAGER_PERSISTENCE_KEY,
		node.channel_manager.encode(),
	)
	.unwrap();
}

/// Stop after the record, before the send. At the next start LDK does not know the payment: the
/// record is settled as failed and the same invoice can be paid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_before_the_send_ends_failed_and_payable_again() {
	let (_dir, builder, _log) = setup();
	let node = builder.build_with_fs_store().unwrap();
	let hash = PaymentHash([1; 32]);
	let stop = std::panic::AssertUnwindSafe(|| {
		let _ = record_then_send(&node.payment_store, &node.logger, payment(hash), || {
			assert_eq!(status(&node, hash), Some(PaymentStatus::Pending), "recorded before the send");
			panic!("the box stops here");
		});
	});
	assert!(std::panic::catch_unwind(stop).is_err());
	save_channel_manager(&node);
	drop(node);

	let node = builder.build_with_fs_store().unwrap();
	assert_eq!(status(&node, hash), Some(PaymentStatus::Pending), "the record is on disk");
	node.settle_payments_not_in_flight(&handler(&node));
	assert_eq!(status(&node, hash), Some(PaymentStatus::Failed));
	record_then_send(&node.payment_store, &node.logger, payment(hash), || Ok(())).unwrap();
	assert_eq!(status(&node, hash), Some(PaymentStatus::Pending));
}

/// Without a saved channel manager an empty list says nothing about earlier payments.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fresh_channel_manager_settles_nothing() {
	let (_dir, builder, _log) = setup();
	let node = builder.build_with_fs_store().unwrap();
	let hash = PaymentHash([2; 32]);
	record_then_send(&node.payment_store, &node.logger, payment(hash), || Ok(())).unwrap();
	drop(node);
	let node = builder.build_with_fs_store().unwrap();
	node.settle_payments_not_in_flight(&handler(&node));
	assert_eq!(status(&node, hash), Some(PaymentStatus::Pending));
}

/// Stop after the send, with a channel manager on disk from before it. The payment is under way:
/// it stays pending, never failed, and becomes succeeded when the payee takes the money.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_after_the_send_with_an_older_channel_manager_stays_pending_until_it_settles() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let persister;
	let chain_monitor;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let reloaded;
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (payer_id, payee_id) =
		(nodes[0].node.get_our_node_id(), nodes[1].node.get_our_node_id());
	let channel_id = create_announced_chan_between_nodes(&nodes, 0, 1).2;

	let (_dir, builder, _log) = setup();
	let wallet = builder.build_with_fs_store().unwrap();
	let older_manager = nodes[0].node.encode();
	let listed_before_the_send = nodes[0].node.list_recent_payments();

	let (route, hash, preimage, secret) =
		get_route_and_payment_hash!(nodes[0], nodes[1], AMOUNT_MSAT);
	record_then_send(&wallet.payment_store, &wallet.logger, payment(hash), || {
		nodes[0]
			.node
			.send_payment(
				hash,
				RecipientOnionFields::secret_only(secret),
				PaymentId(hash.0),
				route.route_params.clone().unwrap(),
				Retry::Attempts(0),
			)
			.map_err(|_| NotSent::Failed)
	})
	.unwrap();
	check_added_monitors!(nodes[0], 1);
	let mut messages = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(messages.len(), 1);
	pass_along_path(
		&nodes[0], &[&nodes[1]], AMOUNT_MSAT, hash, Some(secret), messages.remove(0), true, None,
	);

	// The box stops. Its newest monitor is on disk, its channel manager is not.
	drop(wallet);
	let commitment = get_local_commitment_txn!(nodes[0], channel_id)[0].clone();
	let monitor = get_monitor!(nodes[0], channel_id).encode();
	nodes[1].node.peer_disconnected(payer_id);
	let monitors: &[&[u8]] = &[&monitor[..]];
	reload_node!(nodes[0], &older_manager, monitors, persister, chain_monitor, reloaded);

	let wallet = builder.build_with_fs_store().unwrap();
	assert_eq!(
		not_in_flight(&wallet.payment_store, &listed_before_the_send).len(),
		1,
		"a list from before the monitors were applied would call it unsent"
	);
	// The settle step of the start, on what LDK lists after it was read.
	let candidates = not_in_flight(&wallet.payment_store, &nodes[0].node.list_recent_payments());
	assert!(candidates.is_empty());
	settle_not_in_flight(&wallet.payment_store, &wallet.logger, candidates);
	assert_eq!(status(&wallet, hash), Some(PaymentStatus::Pending));

	// LDK closes the channel of an outdated channel manager; the payee claims on chain.
	let outdated = lightning::events::ClosureReason::OutdatedChannelManager;
	check_closed_event!(nodes[0], 1, outdated, [payee_id], 100000);
	nodes[0].node.timer_tick_occurred();
	check_added_monitors!(nodes[0], 1);
	nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap().clear();
	nodes[1].node.claim_funds(preimage);
	check_added_monitors!(nodes[1], 1);
	expect_payment_claimed!(nodes[1], hash, AMOUNT_MSAT);
	mine_transaction(&nodes[1], &commitment);
	check_closed_broadcast(&nodes[1], 1, false);
	check_added_monitors!(nodes[1], 1);
	let confirmed = lightning::events::ClosureReason::CommitmentTxConfirmed;
	check_closed_event!(nodes[1], 1, confirmed, [payer_id], 100000);
	let claim = nodes[1].tx_broadcaster.txn_broadcast().pop().unwrap();
	mine_transaction(&nodes[0], &commitment);
	mine_transaction(&nodes[0], &claim);

	// The same step at a start while the end still waits in an event.
	let candidates = not_in_flight(&wallet.payment_store, &nodes[0].node.list_recent_payments());
	assert!(candidates.is_empty());
	let receive = handler(&wallet);
	for event in nodes[0].node.get_and_clear_pending_events() {
		receive.handle_event(event).await.unwrap();
	}
	settle_not_in_flight(&wallet.payment_store, &wallet.logger, candidates);
	assert_eq!(status(&wallet, hash), Some(PaymentStatus::Succeeded));
	nodes[0].node.get_and_clear_pending_msg_events();
	nodes[0].chain_monitor.added_monitors.lock().unwrap().clear();
}

/// The record of a payment that was made cannot be written once. LDK hands over the event again and
/// the record is written then, so after a stop the start finds the payment paid. LDK does not list
/// it any more: a record left pending on disk would be set to failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paid_record_that_could_not_be_written_once_is_never_failed() {
	let (dir, builder, _log) = setup();
	let node = builder.build_with_fs_store().unwrap();
	let preimage = PaymentPreimage([15; 32]);
	let hash = PaymentHash(sha256::Hash::hash(&preimage.0).to_byte_array());
	record_then_send(&node.payment_store, &node.logger, payment(hash), || Ok(())).unwrap();

	// A directory where the record's file belongs: the write fails.
	let file = dir
		.path()
		.join("fs_store")
		.join(crate::io::PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE)
		.join(crate::hex_utils::to_string(&hash.0));
	let aside = dir.path().join("aside");
	std::fs::rename(&file, &aside).unwrap();
	std::fs::create_dir_all(file.join("in the way")).unwrap();
	let events = handler(&node);
	assert!(events.handle_event(sent(preimage, hash)).await.is_err(), "LDK keeps the event");
	std::fs::remove_dir_all(&file).unwrap();
	std::fs::rename(&aside, &file).unwrap();
	events.handle_event(sent(preimage, hash)).await.unwrap();
	save_channel_manager(&node);
	drop((events, node));

	let node = builder.build_with_fs_store().unwrap();
	assert!(node.channel_manager.list_recent_payments().is_empty());
	node.settle_payments_not_in_flight(&handler(&node));
	assert_eq!(status(&node, hash), Some(PaymentStatus::Succeeded));
}

/// An end waits in an event that cannot be handled at start. Another payment that LDK does not
/// know then stays pending too, until a start at which every event was handled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_event_that_cannot_be_handled_leaves_payments_pending() {
	let (dir, builder, _log) = setup();
	let node = builder.build_with_fs_store().unwrap();
	let (waiting, unsent) = (PaymentHash([13; 32]), PaymentHash([14; 32]));
	let payee = node.node_id();
	let route = lightning::routing::router::Route {
		paths: vec![lightning::routing::router::Path {
			hops: vec![lightning::routing::router::RouteHop {
				pubkey: payee,
				node_features: lightning_types::features::NodeFeatures::empty(),
				short_channel_id: 1,
				channel_features: lightning_types::features::ChannelFeatures::empty(),
				fee_msat: AMOUNT_MSAT,
				cltv_expiry_delta: 40,
				maybe_announced_channel: false,
			}],
			blinded_tail: None,
		}],
		route_params: None,
	};
	// Taken by LDK, which then finds no such channel: the end is an event.
	record_then_send(&node.payment_store, &node.logger, payment(waiting), || {
		let onion = RecipientOnionFields::secret_only(PaymentSecret([9; 32]));
		node.channel_manager
			.send_payment_with_route(route, waiting, onion, PaymentId(waiting.0))
			.map_err(|_| NotSent::Failed)
	})
	.unwrap();
	record_then_send(&node.payment_store, &node.logger, payment(unsent), || Ok(())).unwrap();
	assert_eq!(status(&node, waiting), Some(PaymentStatus::Pending));
	save_channel_manager(&node);
	drop(node);

	let node = builder.build_with_fs_store().unwrap();
	// A directory where the event queue's file belongs: no event can be queued.
	let queue = dir.path().join("fs_store").join(crate::io::EVENT_QUEUE_PERSISTENCE_KEY);
	let _ = std::fs::remove_file(&queue);
	std::fs::create_dir_all(queue.join("in the way")).unwrap();
	node.settle_payments_not_in_flight(&handler(&node));
	assert_eq!(status(&node, unsent), Some(PaymentStatus::Pending));

	std::fs::remove_dir_all(&queue).unwrap();
	node.settle_payments_not_in_flight(&handler(&node));
	assert_eq!(status(&node, waiting), Some(PaymentStatus::Failed));
	assert_eq!(status(&node, unsent), Some(PaymentStatus::Failed));
}

/// The payment ends before the send call returns: the end is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_end_that_beats_the_send_call_is_kept() {
	let (_dir, builder, _log) = setup();
	let node = builder.build_with_fs_store().unwrap();
	let events = handler(&node);
	let preimage = PaymentPreimage([3; 32]);
	let hash = PaymentHash(sha256::Hash::hash(&preimage.0).to_byte_array());
	record_then_send(&node.payment_store, &node.logger, payment(hash), || {
		node.runtime.block_on(events.handle_event(sent(preimage, hash))).unwrap();
		Ok(())
	})
	.unwrap();
	assert_eq!(status(&node, hash), Some(PaymentStatus::Succeeded));

	let hash = PaymentHash([4; 32]);
	record_then_send(&node.payment_store, &node.logger, payment(hash), || {
		let failed = LdkEvent::PaymentFailed {
			payment_id: PaymentId(hash.0),
			payment_hash: Some(hash),
			reason: None,
		};
		node.runtime.block_on(events.handle_event(failed)).unwrap();
		Ok(())
	})
	.unwrap();
	assert_eq!(status(&node, hash), Some(PaymentStatus::Failed));
}

/// The payee settles while the box is stopped: the event replayed at start settles the record,
/// and the start rule does not touch it afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_end_replayed_at_start_is_kept() {
	let (_dir, builder, _log) = setup();
	let node = builder.build_with_fs_store().unwrap();
	let preimage = PaymentPreimage([5; 32]);
	let hash = PaymentHash(sha256::Hash::hash(&preimage.0).to_byte_array());
	record_then_send(&node.payment_store, &node.logger, payment(hash), || Ok(())).unwrap();
	drop(node);
	let node = builder.build_with_fs_store().unwrap();
	// Listed before the event is handled, settled after it, as at start.
	let candidates = not_in_flight(&node.payment_store, &[]);
	assert_eq!(candidates.len(), 1);
	handler(&node).handle_event(sent(preimage, hash)).await.unwrap();
	settle_not_in_flight(&node.payment_store, &node.logger, candidates);
	assert_eq!(status(&node, hash), Some(PaymentStatus::Succeeded));
}

#[tokio::test]
async fn nothing_is_sent_when_the_record_cannot_be_written() {
	let (dir, builder, _log) = setup();
	let node = builder.build_with_fs_store().unwrap();
	let hash = PaymentHash([6; 32]);
	// A file where the payment records' directory belongs: every write to it fails.
	let payments = dir
		.path()
		.join("fs_store")
		.join(crate::io::PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE);
	let _ = std::fs::remove_dir_all(&payments);
	std::fs::write(&payments, b"").unwrap();
	let result = record_then_send(&node.payment_store, &node.logger, payment(hash), || {
		panic!("sent without a record")
	});
	assert_eq!(result, Err(Error::PersistenceFailed));
	assert_eq!(status(&node, hash), None);
}

#[tokio::test]
async fn concurrent_sends_of_one_invoice_send_once() {
	let (_dir, builder, _log) = setup();
	let node = builder.build_with_fs_store().unwrap();
	let hash = PaymentHash([7; 32]);
	let (sends, start) = (std::sync::atomic::AtomicUsize::new(0), std::sync::Barrier::new(8));
	let results: Vec<_> = std::thread::scope(|scope| {
		let calls: Vec<_> = (0..8)
			.map(|_| {
				scope.spawn(|| {
					start.wait();
					record_then_send(&node.payment_store, &node.logger, payment(hash), || {
						sends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
						Ok(())
					})
				})
			})
			.collect();
		calls.into_iter().map(|call| call.join().unwrap()).collect()
	});
	assert_eq!(sends.into_inner(), 1);
	assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
	assert_eq!(results.iter().filter(|r| **r == Err(Error::DuplicatePayment)).count(), 7);
	assert_eq!(status(&node, hash), Some(PaymentStatus::Pending));
}

#[tokio::test]
async fn a_refused_send_leaves_the_right_record() {
	let (_dir, builder, _log) = setup();
	let node = builder.build_with_fs_store().unwrap();
	let hash = PaymentHash([8; 32]);
	let send = |answer: Result<(), NotSent>| {
		record_then_send(&node.payment_store, &node.logger, payment(hash), || answer)
	};
	let record = || node.payment(&PaymentId(hash.0));
	// Invalid with no earlier try: no record is left.
	assert_eq!(send(Err(NotSent::Invalid(Error::InvalidInvoice))), Err(Error::InvalidInvoice));
	assert_eq!(record(), None);
	assert_eq!(send(Err(NotSent::Failed)), Err(Error::PaymentSendingFailed));
	let failed = record().unwrap();
	assert_eq!(failed.status, PaymentStatus::Failed);
	// Invalid after a failed try: that try's record is back.
	assert_eq!(send(Err(NotSent::Invalid(Error::InvalidInvoice))), Err(Error::InvalidInvoice));
	assert_eq!(record(), Some(failed));
	// LDK still holds an earlier try: pending, and never settled for being unknown to LDK.
	assert_eq!(send(Err(NotSent::Duplicate)), Err(Error::DuplicatePayment));
	assert_eq!(record().unwrap().status, PaymentStatus::Pending);
	assert!(not_in_flight(&node.payment_store, &[]).is_empty());
}

/// The real send calls: no route, so LDK refuses each at once.
#[tokio::test]
async fn every_covered_send_call_records_a_refusal_and_can_be_repeated() {
	let (_dir, builder, _log) = setup();
	let node = builder.build_with_fs_store().unwrap();
	let (_payee_dir, mut payee_builder, _log) = setup();
	payee_builder.set_entropy_seed_bytes([88; 64]);
	let payee = payee_builder.build_with_fs_store().unwrap();
	let invoice = |amount_msats: Option<u64>| {
		payee
			.channel_manager
			.create_bolt11_invoice(lightning::ln::channelmanager::Bolt11InvoiceParameters {
				amount_msats,
				..Default::default()
			})
			.unwrap()
	};
	let hint = lightning::routing::router::RouteHint(vec![lightning::routing::router::RouteHintHop {
		src_node_id: node.node_id(),
		short_channel_id: 1,
		fees: lightning::routing::gossip::RoutingFees { base_msat: 0, proportional_millionths: 0 },
		cltv_expiry_delta: 40,
		htlc_minimum_msat: None,
		htlc_maximum_msat: None,
	}]);
	*node.is_running.write().unwrap() = true;
	let bolt11 = node.bolt11_payment();
	let (plain, hinted, open) = (invoice(Some(1_000)), invoice(Some(1_000)), invoice(None));
	let preimage = PaymentPreimage([12; 32]);
	let calls: Vec<([u8; 32], Box<dyn Fn() -> Result<PaymentId, Error> + '_>)> = vec![
		(plain.payment_hash().to_byte_array(), Box::new(|| bolt11.send(&plain, None))),
		(
			hinted.payment_hash().to_byte_array(),
			Box::new(|| bolt11.send_with_extra_route_hints(&hinted, None, vec![hint.clone()])),
		),
		(open.payment_hash().to_byte_array(), Box::new(|| bolt11.send_using_amount(&open, 1_000, None))),
		(
			sha256::Hash::hash(&preimage.0).to_byte_array(),
			Box::new(|| {
				node.spontaneous_payment().send_with_preimage(1_000, payee.node_id(), preimage, None)
			}),
		),
	];
	for (id, call) in &calls {
		for _ in 0..2 {
			assert_eq!(call(), Err(Error::PaymentSendingFailed), "not a duplicate the second time");
			let record = node.payment(&PaymentId(*id)).unwrap();
			assert_eq!(record.status, PaymentStatus::Failed);
			assert!(record.recorded_before_send);
		}
	}
	drop(calls);
	let open = invoice(None);
	assert_eq!(bolt11.send(&open, None), Err(Error::InvalidInvoice));
	assert_eq!(node.payment(&PaymentId(open.payment_hash().to_byte_array())), None);
	*node.is_running.write().unwrap() = false;
}

#[tokio::test]
async fn a_record_from_before_this_change_is_left_alone() {
	let (_dir, builder, _log) = setup();
	let node = builder.build_with_fs_store().unwrap();
	let old = payment(PaymentHash([10; 32]));
	node.payment_store.insert(old.clone()).unwrap();
	assert!(not_in_flight(&node.payment_store, &[]).is_empty());
	// Its bytes are the same as before, and the mark survives a write and a read.
	let marked = PaymentDetails { recorded_before_send: true, ..old.clone() };
	assert_eq!(marked.encode().len(), old.encode().len() + 3);
	for record in [old, marked] {
		assert_eq!(PaymentDetails::read(&mut &record.encode()[..]).unwrap(), record);
	}
}

/// A rebase that sends before the record turns this red.
#[test]
fn every_covered_send_is_inside_record_then_send() {
	let bolt11 = include_str!("../payment/bolt11.rs");
	let spontaneous = include_str!("../payment/spontaneous.rs");
	for (source, call, expected) in [
		(bolt11, "\t.pay_for_bolt11_invoice(", 2),
		(bolt11, "\t.send_payment(", 1),
		(spontaneous, "\t.send_spontaneous_payment(", 1),
	] {
		let calls: Vec<_> = source.match_indices(call).map(|(at, _)| at).collect();
		assert_eq!(calls.len(), expected, "{call}");
		for at in calls {
			let recorded = source[..at].rfind("record_then_send(").expect(call);
			let function = source[..at].rfind("\n\t}\n").unwrap_or(0);
			assert!(recorded > function, "{call} is not inside record_then_send");
		}
	}
	// The two left in bolt11.rs record incoming payments.
	assert_eq!(bolt11.matches("payment_store.insert(").count(), 2);
	assert_eq!(spontaneous.matches("payment_store.insert(").count(), 0);
}

/// At start the payments are settled after LDK's state was read and before anything can send or
/// handle events: the background processor, and the node counting as running.
#[test]
fn start_settles_before_events_and_new_payments() {
	let source = include_str!("../lib.rs");
	let at = |code: &str| {
		assert_eq!(source.matches(code).count(), 1, "{code}");
		source.find(code).unwrap()
	};
	let settle = at("self.settle_payments_not_in_flight(&event_handler);");
	assert!(at("let event_handler = Arc::new(EventHandler::new(") < settle);
	assert!(settle < at("self.runtime.spawn_background_processor_task("));
	assert!(settle < at("*is_running_lock = true;"));
}
