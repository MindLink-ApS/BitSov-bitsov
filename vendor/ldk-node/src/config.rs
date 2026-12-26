// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Objects for configuring the node.

use std::fmt;
use std::time::Duration;

use bitcoin::secp256k1::PublicKey;
use bitcoin::Network;
use lightning::ln::msgs::SocketAddress;
use lightning::routing::gossip::NodeAlias;
use lightning::routing::router::RouteParametersConfig;
use lightning::util::config::{
	ChannelConfig as LdkChannelConfig, MaxDustHTLCExposure as LdkMaxDustHTLCExposure, UserConfig,
};

use crate::logger::LogLevel;

// Config defaults
const DEFAULT_NETWORK: Network = Network::Bitcoin;
const DEFAULT_BDK_WALLET_SYNC_INTERVAL_SECS: u64 = 80;
const DEFAULT_LDK_WALLET_SYNC_INTERVAL_SECS: u64 = 30;
const DEFAULT_FEE_RATE_CACHE_UPDATE_INTERVAL_SECS: u64 = 60 * 10;
const DEFAULT_PROBING_LIQUIDITY_LIMIT_MULTIPLIER: u64 = 3;
const DEFAULT_ANCHOR_PER_CHANNEL_RESERVE_SATS: u64 = 25_000;

/// Maximum funding amount for an inbound channel eligible for the trusted reserve waiver.
/// Applied per channel, not to the aggregate funding from a trusted peer.
pub const MAX_TRUSTED_NO_RESERVE_INBOUND_SATS: u64 = 200_000;

/// The default log level.
pub const DEFAULT_LOG_LEVEL: LogLevel = LogLevel::Debug;

/// The default log file name.
pub const DEFAULT_LOG_FILENAME: &'static str = "ldk_node.log";

/// The default storage directory.
pub const DEFAULT_STORAGE_DIR_PATH: &str = "/tmp/ldk_node";

// The default Esplora server we're using.
pub(crate) const DEFAULT_ESPLORA_SERVER_URL: &str = "https://blockstream.info/api";

// The default Esplora client timeout we're using.
pub(crate) const DEFAULT_ESPLORA_CLIENT_TIMEOUT_SECS: u64 = 10;

// The 'stop gap' parameter used by BDK's wallet sync. This seems to configure the threshold
// number of derivation indexes after which BDK stops looking for new scripts belonging to the wallet.
pub(crate) const BDK_CLIENT_STOP_GAP: usize = 20;

// The number of concurrent requests made against the API provider.
pub(crate) const BDK_CLIENT_CONCURRENCY: usize = 4;

// The timeout after which we abandon retrying failed payments.
pub(crate) const LDK_PAYMENT_RETRY_TIMEOUT: Duration = Duration::from_secs(10);

// The interval (in block height) after which we retry archiving fully resolved channel monitors.
pub(crate) const RESOLVED_CHANNEL_MONITOR_ARCHIVAL_INTERVAL: u32 = 6;

// The time in-between peer reconnection attempts.
pub(crate) const PEER_RECONNECTION_INTERVAL: Duration = Duration::from_secs(60);

// The maximum number of accepted inbound connections handled at the same time, across all
// listening addresses. A socket accepted while this many are open is closed right away. This only
// limits the accept loop: established connections and connections we open ourselves (including
// reconnecting to persisted peers) are never affected. It is well above LDK's own limit of 250
// connected peers without a channel, leaving room for channel peers and pending handshakes.
pub(crate) const MAX_CONCURRENT_INBOUND_CONNECTIONS: usize = 512;

// The time in-between RGS sync attempts.
pub(crate) const RGS_SYNC_INTERVAL: Duration = Duration::from_secs(60 * 60);

// The time in-between external scores sync attempts.
pub(crate) const EXTERNAL_PATHFINDING_SCORES_SYNC_INTERVAL: Duration = Duration::from_secs(60 * 60);

// The time in-between node announcement broadcast attempts.
pub(crate) const NODE_ANN_BCAST_INTERVAL: Duration = Duration::from_secs(60 * 60);

// The lower limit which we apply to any configured wallet sync intervals.
pub(crate) const WALLET_SYNC_INTERVAL_MINIMUM_SECS: u64 = 10;

// The timeout after which we abort a wallet syncing operation.
pub(crate) const BDK_WALLET_SYNC_TIMEOUT_SECS: u64 = 20;

// The same for the one wide scan of a restored wallet: thousands of requests on Esplora.
// For each 1,000 addresses of the gap.
pub(crate) const RESTORED_WALLET_SCAN_TIMEOUT_SECS: u64 = 30 * 60;

// The same when the owner's console waits for nothing else: a public server lets some
// hundred requests through and then none for minutes, again and again.
pub(crate) const PATIENT_WALLET_SCAN_TIMEOUT_SECS: u64 = 12 * 60 * 60;

// The timeout after which we abort a wallet syncing operation.
pub(crate) const LDK_WALLET_SYNC_TIMEOUT_SECS: u64 = 10;

// The timeout after which we give up waiting on LDK's event handler to exit on shutdown.
pub(crate) const LDK_EVENT_HANDLER_SHUTDOWN_TIMEOUT_SECS: u64 = 30;

// The timeout after which we give up waiting on a background task to exit on shutdown.
pub(crate) const BACKGROUND_TASK_SHUTDOWN_TIMEOUT_SECS: u64 = 5;

// How long a failed `start()` waits for blocking chain syncs it started to return. Longer than
// the slowest healthy wallet sync (`BDK_WALLET_SYNC_TIMEOUT_SECS`).
pub(crate) const FAILED_START_BLOCKING_DRAIN_TIMEOUT_SECS: u64 = 30;

// The timeout after which we abort a fee rate cache update operation.
pub(crate) const FEE_RATE_CACHE_UPDATE_TIMEOUT_SECS: u64 = 5;

// The timeout after which we abort a transaction broadcast operation.
pub(crate) const TX_BROADCAST_TIMEOUT_SECS: u64 = 5;

// How long a local-spend release waits for a broadcast already in flight. It
// outlasts the Esplora and Electrum client timeouts (10 s), so a slow but
// normal call ends before the release gives up and refuses.
pub(crate) const LOCAL_SPEND_RELEASE_WAIT_SECS: u64 = DEFAULT_ESPLORA_CLIENT_TIMEOUT_SECS + 2;

// The timeout after which we abort a RGS sync operation.
pub(crate) const RGS_SYNC_TIMEOUT_SECS: u64 = 5;

/// The length in bytes of our wallets' keys seed.
pub const WALLET_KEYS_SEED_LEN: usize = 64;

// The timeout after which we abort a external scores sync operation.
pub(crate) const EXTERNAL_PATHFINDING_SCORES_SYNC_TIMEOUT_SECS: u64 = 5;

#[derive(Debug, Clone)]
/// Represents the configuration of an [`Node`] instance.
///
/// ### Defaults
///
/// | Parameter                              | Value              |
/// |----------------------------------------|--------------------|
/// | `storage_dir_path`                     | /tmp/ldk_node/     |
/// | `log_dir_path`                         | None               |
/// | `network`                              | Bitcoin            |
/// | `listening_addresses`                  | None               |
/// | `accept_forwards_to_priv_channels`     | false              |
/// | `our_to_self_delay`                    | None               |
/// | `node_alias`                           | None               |
/// | `default_cltv_expiry_delta`            | 144                |
/// | `onchain_wallet_sync_interval_secs`    | 80                 |
/// | `wallet_sync_interval_secs`            | 30                 |
/// | `fee_rate_cache_update_interval_secs`  | 600                |
/// | `trusted_peers_0conf`                  | []                 |
/// | `probing_liquidity_limit_multiplier`   | 3                  |
/// | `log_level`                            | Debug              |
/// | `anchor_channels_config`               | Some(..)           |
/// | `route_parameters`                   | None               |
///
/// See [`AnchorChannelsConfig`] and [`RouteParametersConfig`] for more information regarding their
/// respective default values.
///
/// [`Node`]: crate::Node
pub struct Config {
	/// Node-wide capacity admission. None preserves upstream admission behavior.
	pub channel_limits: Option<crate::channel_limits::ChannelLimits>,
	/// The most this node pays per vbyte when it chooses an on-chain fee itself.
	/// See [`crate::DEFAULT_MAX_FEE_RATE_SAT_PER_VB`].
	pub max_fee_rate_sat_per_vb: u64,
	/// Owner maintenance: stalled cooperative negotiation must await explicit force consent.
	pub cooperative_close_only: bool,
	/// Opt in to forwarding payments into private channels, even without a node alias.
	/// Defaults to false. This does not enable node or channel announcements.
	pub accept_forwards_to_priv_channels: bool,
	/// Blocks the counterparty must wait before claiming its `to_local` output after a
	/// unilateral close, i.e. our window to punish a revoked state. Applies to new inbound
	/// and outbound channels. `None` keeps LDK's default of 144. LDK refuses channels with
	/// values below 144, and peers on LDK defaults refuse values above 2016.
	pub our_to_self_delay: Option<u16>,
	/// Optional local disk admission check. False rejects unpaid incoming HTLCs
	/// and new inbound channels, without affecting settlement recovery or closes.
	pub work_admission: Option<WorkAdmissionCheck>,
	/// When set, new channels in either direction are refused unless the counterparty is listed.
	/// `None` leaves channel opening and acceptance unchanged. Existing channels are unaffected.
	pub channel_peer_allowlist: Option<Vec<PublicKey>>,
	/// The path where the underlying LDK and BDK persist their data.
	pub storage_dir_path: String,
	/// The used Bitcoin network.
	pub network: Network,
	/// The addresses on which the node will listen for incoming connections.
	///
	/// **Note**: We will only allow opening and accepting public channels if the `node_alias` and the
	/// `listening_addresses` are set.
	pub listening_addresses: Option<Vec<SocketAddress>>,
	/// The addresses which the node will announce to the gossip network that it accepts connections on.
	///
	/// **Note**: If unset, the [`listening_addresses`] will be used as the list of addresses to announce.
	///
	/// [`listening_addresses`]: Config::listening_addresses
	pub announcement_addresses: Option<Vec<SocketAddress>>,
	/// The node alias that will be used when broadcasting announcements to the gossip network.
	///
	/// The provided alias must be a valid UTF-8 string and no longer than 32 bytes in total.
	///
	/// **Note**: We will only allow opening and accepting public channels if the `node_alias` and the
	/// `listening_addresses` are set.
	pub node_alias: Option<NodeAlias>,
	/// A list of peers that we allow to establish zero confirmation channels to us.
	///
	/// **Note:** Allowing payments via zero-confirmation channels is potentially insecure if the
	/// funding transaction ends up never being confirmed on-chain. Zero-confirmation channels
	/// should therefore only be accepted from trusted peers.
	pub trusted_peers_0conf: Vec<PublicKey>,
	/// The liquidity factor by which we filter the outgoing channels used for sending probes.
	///
	/// Channels with available liquidity less than the required amount times this value won't be
	/// used to send pre-flight probes.
	pub probing_liquidity_limit_multiplier: u64,
	/// Configuration options pertaining to Anchor channels, i.e., channels for which the
	/// `option_anchors_zero_fee_htlc_tx` channel type is negotiated.
	///
	/// Please refer to [`AnchorChannelsConfig`] for further information on Anchor channels.
	///
	/// If set to `Some`, we'll try to open new channels with Anchors enabled, i.e., new channels
	/// will be negotiated with the `option_anchors_zero_fee_htlc_tx` channel type if supported by
	/// the counterparty. Note that this won't prevent us from opening non-Anchor channels if the
	/// counterparty doesn't support `option_anchors_zero_fee_htlc_tx`. If set to `None`, new
	/// channels will be negotiated with the legacy `option_static_remotekey` channel type only.
	///
	/// **Note:** If set to `None` *after* some Anchor channels have already been
	/// opened, no dedicated emergency on-chain reserve will be maintained for these channels,
	/// which can be dangerous if only insufficient funds are available at the time of channel
	/// closure. We *will* however still try to get the Anchor spending transactions confirmed
	/// on-chain with the funds available.
	pub anchor_channels_config: Option<AnchorChannelsConfig>,
	/// Configuration options for payment routing and pathfinding.
	///
	/// Setting the [`RouteParametersConfig`] provides flexibility to customize how payments are routed,
	/// including setting limits on routing fees, CLTV expiry, and channel utilization.
	///
	/// **Note:** If unset, default parameters will be used, and you will be able to override the
	/// parameters on a per-payment basis in the corresponding method calls.
	pub route_parameters: Option<RouteParametersConfig>,
	/// BitSov: channel config for new channels that do not pass their own, both
	/// accepted inbound channels and outbound opens without a config. `None`
	/// keeps LDK's default.
	pub default_channel_config: Option<ChannelConfig>,
	/// BitSov: the wallet is restored from its words. Its first scan on Electrum or
	/// Esplora looks past this many unused addresses instead of 20, and may take
	/// longer. A node reveals an address at each request, so far more than 20 in a
	/// row can be unused. `None` for every other wallet; no effect with bitcoind.
	pub restored_wallet_gap: Option<usize>,
	/// BitSov: coins of this wallet that its owner has promised to a transaction this
	/// store knows nothing about. A fee bump never takes one of them.
	pub locked_coins: Vec<bitcoin::OutPoint>,
}

impl Config {
	/// Whether the first scan waits while a source takes no more requests, and goes on
	/// where it was. Not on a running node, whose channels need the same sync loop.
	pub(crate) fn patient_scan(&self) -> bool {
		self.restored_wallet_gap.is_some() && self.cooperative_close_only
	}
	/// Unused addresses in a row that end the first scan, and its time limit.
	pub(crate) fn first_scan(&self) -> (usize, u64) {
		match self.restored_wallet_gap {
			Some(gap) if self.patient_scan() => (gap, PATIENT_WALLET_SCAN_TIMEOUT_SECS),
			Some(gap) => {
				let thousands = (gap as u64).div_ceil(1000).max(1);
				(gap, thousands * RESTORED_WALLET_SCAN_TIMEOUT_SECS)
			},
			None => (BDK_CLIENT_STOP_GAP, BDK_WALLET_SYNC_TIMEOUT_SECS),
		}
	}
}

/// Host-local admission callback. Must be quick, synchronous and non-panicking.
#[derive(Clone)]
pub struct WorkAdmissionCheck(std::sync::Arc<dyn Fn() -> bool + Send + Sync>);
impl WorkAdmissionCheck {
	/// Construct a check run before an incoming payment or channel is accepted.
	pub fn new(check: std::sync::Arc<dyn Fn() -> bool + Send + Sync>) -> Self {
		Self(check)
	}
	pub(crate) fn allowed(&self) -> bool {
		(self.0)()
	}
}
impl fmt::Debug for WorkAdmissionCheck {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("WorkAdmissionCheck")
	}
}

impl Default for Config {
	fn default() -> Self {
		Self {
			work_admission: None,
			channel_peer_allowlist: None,
			channel_limits: None,
			max_fee_rate_sat_per_vb: crate::DEFAULT_MAX_FEE_RATE_SAT_PER_VB,
			cooperative_close_only: false,
			accept_forwards_to_priv_channels: false,
			our_to_self_delay: None,
			storage_dir_path: DEFAULT_STORAGE_DIR_PATH.to_string(),
			network: DEFAULT_NETWORK,
			listening_addresses: None,
			announcement_addresses: None,
			trusted_peers_0conf: Vec::new(),
			probing_liquidity_limit_multiplier: DEFAULT_PROBING_LIQUIDITY_LIMIT_MULTIPLIER,
			anchor_channels_config: Some(AnchorChannelsConfig::default()),
			route_parameters: None,
			node_alias: None,
			default_channel_config: None,
			restored_wallet_gap: None,
			locked_coins: Vec::new(),
		}
	}
}

/// Configuration options pertaining to 'Anchor' channels, i.e., channels for which the
/// `option_anchors_zero_fee_htlc_tx` channel type is negotiated.
///
/// Prior to the introduction of Anchor channels, the on-chain fees paying for the transactions
/// issued on channel closure were pre-determined and locked-in at the time of the channel
/// opening. This required to estimate what fee rate would be sufficient to still have the
/// closing transactions be spendable on-chain (i.e., not be considered dust). This legacy
/// design of pre-anchor channels proved inadequate in the unpredictable, often turbulent, fee
/// markets we experience today.
///
/// In contrast, Anchor channels allow to determine an adequate fee rate *at the time of channel
/// closure*, making them much more robust in the face of fee spikes. In turn, they require to
/// maintain a reserve of on-chain funds to have the channel closure transactions confirmed
/// on-chain, at least if the channel counterparty can't be trusted to do this for us.
///
/// See [BOLT 3] for more technical details on Anchor channels.
///
///
/// ### Defaults
///
/// | Parameter                  | Value  |
/// |----------------------------|--------|
/// | `trusted_peers_no_reserve` | []     |
/// | `per_channel_reserve_sats` | 25000  |
///
///
/// [BOLT 3]: https://github.com/lightning/bolts/blob/master/03-transactions.md#htlc-timeout-and-htlc-success-transactions
#[derive(Debug, Clone)]
pub struct AnchorChannelsConfig {
	/// A list of peers that we trust to get the required channel closing transactions confirmed
	/// on-chain.
	///
	/// Only inbound channels funded with at most [`MAX_TRUSTED_NO_RESERVE_INBOUND_SATS`]
	/// qualify for the waiver. This limit is per channel, not an aggregate cap per trusted peer.
	/// Larger inbound channels and all outbound channels retain the normal reserve.
	///
	/// Close fee-bumping is skipped only while live channel details prove eligibility. A closed
	/// channel is usually no longer listed when a bump event arrives, so the skip rarely applies:
	/// missing details fail safe to local fee-bumping, even for a previously waived channel.
	/// The waiver therefore does not guarantee that local on-chain funds will never be spent
	/// on close fees.
	///
	/// **Note:** Trusting the channel counterparty to take the necessary actions to get the
	/// required Anchor spending transactions confirmed on-chain is potentially insecure
	/// as the channel may not be closed if they refuse to do so.
	pub trusted_peers_no_reserve: Vec<PublicKey>,
	/// The emergency reserve in satoshis retained in our on-chain wallet for each
	/// anchors-negotiated channel that does not qualify for the bounded inbound waiver.
	///
	/// This allows for having the required Anchor output spending and HTLC transactions confirmed
	/// when the channel is closed.
	///
	/// If the channel does not qualify for the bounded inbound waiver via
	/// [`AnchorChannelsConfig::trusted_peers_no_reserve`], we will always try to spend the Anchor
	/// outputs with *any* on-chain funds available, i.e., the total reserve value as well as any
	/// spendable funds available in the on-chain wallet. Therefore, this per-channel multiplier is
	/// really a emergency reserve that we maintain at all time to reduce reduce the risk of
	/// insufficient funds at time of a channel closure. To this end, we will refuse to open
	/// outbound or accept inbound channels if we don't have sufficient on-chain funds available to
	/// cover the additional reserve requirement.
	///
	/// **Note:** Depending on the fee market at the time of closure, this reserve amount might or
	/// might not suffice to successfully spend the Anchor output and have the HTLC transactions
	/// confirmed on-chain, i.e., you may want to adjust this value accordingly.
	pub per_channel_reserve_sats: u64,
}

impl AnchorChannelsConfig {
	/// Whether this channel qualifies for the bounded inbound reserve waiver.
	pub(crate) fn waives_reserve(
		&self,
		peer: &PublicKey,
		funding_sats: u64,
		is_outbound: bool,
	) -> bool {
		!is_outbound
			&& funding_sats <= MAX_TRUSTED_NO_RESERVE_INBOUND_SATS
			&& self.trusted_peers_no_reserve.contains(peer)
	}
}

impl Default for AnchorChannelsConfig {
	fn default() -> Self {
		Self {
			trusted_peers_no_reserve: Vec::new(),
			per_channel_reserve_sats: DEFAULT_ANCHOR_PER_CHANNEL_RESERVE_SATS,
		}
	}
}

/// Returns a [`Config`] object populated with default values.
///
/// See the documentation of [`Config`] for more information on the used defaults.
///
/// This is mostly meant for use in bindings, in Rust this is synonymous with
/// [`Config::default()`].
pub fn default_config() -> Config {
	Config::default()
}

#[derive(Debug, PartialEq)]
pub(crate) enum AnnounceError {
	MissingNodeAlias,
	MissingListeningAddresses,
	MissingAliasAndAddresses,
}

impl fmt::Display for AnnounceError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			AnnounceError::MissingNodeAlias => write!(f, "Node alias is not configured"),
			AnnounceError::MissingListeningAddresses => {
				write!(f, "Listening addresses are not configured")
			}
			AnnounceError::MissingAliasAndAddresses => {
				write!(f, "Node alias and listening addresses are not configured")
			}
		}
	}
}

pub(crate) fn may_announce_channel(config: &Config) -> Result<(), AnnounceError> {
	let has_listening_addresses =
		config.listening_addresses.as_ref().map_or(false, |addrs| !addrs.is_empty());

	match (config.node_alias.is_some(), has_listening_addresses) {
		(true, true) => Ok(()),
		(true, false) => Err(AnnounceError::MissingListeningAddresses),
		(false, true) => Err(AnnounceError::MissingNodeAlias),
		(false, false) => Err(AnnounceError::MissingAliasAndAddresses),
	}
}

pub(crate) fn default_user_config(config: &Config) -> UserConfig {
	// Initialize the default config values.
	//
	// Note that methods such as Node::open_channel and Node::open_announced_channel might override
	// some of the values set here, e.g. the ChannelHandshakeConfig, meaning these default values
	// will mostly be relevant for inbound channels.
	let mut user_config = UserConfig::default();
	user_config.channel_handshake_limits.force_announced_channel_preference = false;
	user_config.manually_accept_inbound_channels = true;
	user_config
		.channel_handshake_config
		.negotiate_anchors_zero_fee_htlc_tx = config.anchor_channels_config.is_some();
	// Capacity-changing splices have no admission hook in this LDK version.
	user_config.reject_inbound_splices = config.channel_limits.is_some();

	if may_announce_channel(config).is_err() {
		user_config.accept_forwards_to_priv_channels = false;
		user_config.channel_handshake_config.announce_for_forwarding = false;
		user_config.channel_handshake_limits.force_announced_channel_preference = true;
	}

	// BitSov: private hubs may forward without becoming announcement-capable.
	// Apply only the opt-in so an unset flag preserves upstream behavior.
	if config.accept_forwards_to_priv_channels {
		user_config.accept_forwards_to_priv_channels = true;
	}

	// BitSov: new channels start on the node's chosen channel config, so the
	// first channel_update a peer receives already carries it.
	if let Some(channel_config) = &config.default_channel_config {
		user_config.channel_config = channel_config.clone().into();
	}

	// BitSov: a box that may be locked or offline needs a longer breach window.
	if let Some(delay) = config.our_to_self_delay {
		user_config.channel_handshake_config.our_to_self_delay = delay;
	}

	user_config
}

/// Options related to background syncing the Lightning and on-chain wallets.
///
/// ### Defaults
///
/// | Parameter                              | Value              |
/// |----------------------------------------|--------------------|
/// | `onchain_wallet_sync_interval_secs`    | 80                 |
/// | `lightning_wallet_sync_interval_secs`  | 30                 |
/// | `fee_rate_cache_update_interval_secs`  | 600                |
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct BackgroundSyncConfig {
	/// The time in-between background sync attempts of the onchain wallet, in seconds.
	///
	/// **Note:** A minimum of 10 seconds is enforced when background syncing is enabled.
	pub onchain_wallet_sync_interval_secs: u64,

	/// The time in-between background sync attempts of the LDK wallet, in seconds.
	///
	/// **Note:** A minimum of 10 seconds is enforced when background syncing is enabled.
	pub lightning_wallet_sync_interval_secs: u64,

	/// The time in-between background update attempts to our fee rate cache, in seconds.
	///
	/// **Note:** A minimum of 10 seconds is enforced when background syncing is enabled.
	pub fee_rate_cache_update_interval_secs: u64,
}

impl Default for BackgroundSyncConfig {
	fn default() -> Self {
		Self {
			onchain_wallet_sync_interval_secs: DEFAULT_BDK_WALLET_SYNC_INTERVAL_SECS,
			lightning_wallet_sync_interval_secs: DEFAULT_LDK_WALLET_SYNC_INTERVAL_SECS,
			fee_rate_cache_update_interval_secs: DEFAULT_FEE_RATE_CACHE_UPDATE_INTERVAL_SECS,
		}
	}
}

/// Configuration for syncing with an Esplora backend.
///
/// Background syncing is enabled by default, using the default values specified in
/// [`BackgroundSyncConfig`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct EsploraSyncConfig {
	/// Background sync configuration.
	///
	/// If set to `None`, background syncing will be disabled. Users will need to manually
	/// sync via [`Node::sync_wallets`] for the wallets and fee rate updates.
	///
	/// [`Node::sync_wallets`]: crate::Node::sync_wallets
	pub background_sync_config: Option<BackgroundSyncConfig>,
}

impl Default for EsploraSyncConfig {
	fn default() -> Self {
		Self { background_sync_config: Some(BackgroundSyncConfig::default()) }
	}
}

/// Configuration for syncing with an Electrum backend.
///
/// Background syncing is enabled by default, using the default values specified in
/// [`BackgroundSyncConfig`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ElectrumSyncConfig {
	/// Background sync configuration.
	///
	/// If set to `None`, background syncing will be disabled. Users will need to manually
	/// sync via [`Node::sync_wallets`] for the wallets and fee rate updates.
	///
	/// [`Node::sync_wallets`]: crate::Node::sync_wallets
	pub background_sync_config: Option<BackgroundSyncConfig>,
}

impl Default for ElectrumSyncConfig {
	fn default() -> Self {
		Self { background_sync_config: Some(BackgroundSyncConfig::default()) }
	}
}

/// Configuration for syncing with Bitcoin Core backend via REST.
#[derive(Debug, Clone)]
pub struct BitcoindRestClientConfig {
	/// Host URL.
	pub rest_host: String,
	/// Host port.
	pub rest_port: u16,
}

/// Options which apply on a per-channel basis and may change at runtime or based on negotiation
/// with our counterparty.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ChannelConfig {
	/// Amount (in millionths of a satoshi) charged per satoshi for payments forwarded outbound
	/// over the channel.
	/// This may be allowed to change at runtime in a later update, however doing so must result in
	/// update messages sent to notify all nodes of our updated relay fee.
	///
	/// Please refer to [`LdkChannelConfig`] for further details.
	pub forwarding_fee_proportional_millionths: u32,
	/// Amount (in milli-satoshi) charged for payments forwarded outbound over the channel, in
	/// excess of [`ChannelConfig::forwarding_fee_proportional_millionths`].
	/// This may be allowed to change at runtime in a later update, however doing so must result in
	/// update messages sent to notify all nodes of our updated relay fee.
	///
	/// Please refer to [`LdkChannelConfig`] for further details.
	pub forwarding_fee_base_msat: u32,
	/// The difference in the CLTV value between incoming HTLCs and an outbound HTLC forwarded over
	/// the channel this config applies to.
	///
	/// Please refer to [`LdkChannelConfig`] for further details.
	pub cltv_expiry_delta: u16,
	/// Limit our total exposure to potential loss to on-chain fees on close, including in-flight
	/// HTLCs which are burned to fees as they are too small to claim on-chain and fees on
	/// commitment transaction(s) broadcasted by our counterparty in excess of our own fee estimate.
	///
	/// Please refer to [`LdkChannelConfig`] for further details.
	pub max_dust_htlc_exposure: MaxDustHTLCExposure,
	/// The additional fee we're willing to pay to avoid waiting for the counterparty's
	/// `to_self_delay` to reclaim funds.
	///
	/// Please refer to [`LdkChannelConfig`] for further details.
	pub force_close_avoidance_max_fee_satoshis: u64,
	/// If set, allows this channel's counterparty to skim an additional fee off this node's inbound
	/// HTLCs. Useful for liquidity providers to offload on-chain channel costs to end users.
	///
	/// Please refer to [`LdkChannelConfig`] for further details.
	pub accept_underpaying_htlcs: bool,
}

impl From<LdkChannelConfig> for ChannelConfig {
	fn from(value: LdkChannelConfig) -> Self {
		Self {
			forwarding_fee_proportional_millionths: value.forwarding_fee_proportional_millionths,
			forwarding_fee_base_msat: value.forwarding_fee_base_msat,
			cltv_expiry_delta: value.cltv_expiry_delta,
			max_dust_htlc_exposure: value.max_dust_htlc_exposure.into(),
			force_close_avoidance_max_fee_satoshis: value.force_close_avoidance_max_fee_satoshis,
			accept_underpaying_htlcs: value.accept_underpaying_htlcs,
		}
	}
}

impl From<ChannelConfig> for LdkChannelConfig {
	fn from(value: ChannelConfig) -> Self {
		Self {
			forwarding_fee_proportional_millionths: value.forwarding_fee_proportional_millionths,
			forwarding_fee_base_msat: value.forwarding_fee_base_msat,
			cltv_expiry_delta: value.cltv_expiry_delta,
			max_dust_htlc_exposure: value.max_dust_htlc_exposure.into(),
			force_close_avoidance_max_fee_satoshis: value.force_close_avoidance_max_fee_satoshis,
			accept_underpaying_htlcs: value.accept_underpaying_htlcs,
		}
	}
}

impl Default for ChannelConfig {
	fn default() -> Self {
		LdkChannelConfig::default().into()
	}
}

/// Options for how to set the max dust exposure allowed on a channel.
///
/// See [`LdkChannelConfig::max_dust_htlc_exposure`] for details.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MaxDustHTLCExposure {
	/// This sets a fixed limit on the total dust exposure in millisatoshis.
	///
	/// Please refer to [`LdkMaxDustHTLCExposure`] for further details.
	FixedLimit {
		/// The fixed limit, in millisatoshis.
		limit_msat: u64,
	},
	/// This sets a multiplier on the feerate to determine the maximum allowed dust exposure.
	///
	/// Please refer to [`LdkMaxDustHTLCExposure`] for further details.
	FeeRateMultiplier {
		/// The applied fee rate multiplier.
		multiplier: u64,
	},
}

impl From<LdkMaxDustHTLCExposure> for MaxDustHTLCExposure {
	fn from(value: LdkMaxDustHTLCExposure) -> Self {
		match value {
			LdkMaxDustHTLCExposure::FixedLimitMsat(limit_msat) => Self::FixedLimit { limit_msat },
			LdkMaxDustHTLCExposure::FeeRateMultiplier(multiplier) => {
				Self::FeeRateMultiplier { multiplier }
			}
		}
	}
}

impl From<MaxDustHTLCExposure> for LdkMaxDustHTLCExposure {
	fn from(value: MaxDustHTLCExposure) -> Self {
		match value {
			MaxDustHTLCExposure::FixedLimit { limit_msat } => Self::FixedLimitMsat(limit_msat),
			MaxDustHTLCExposure::FeeRateMultiplier { multiplier } => {
				Self::FeeRateMultiplier(multiplier)
			}
		}
	}
}

#[derive(Debug, Clone, Copy)]
/// The role of the node in an asynchronous payments context.
///
/// See <https://github.com/lightning/bolts/pull/1149> for more information about the async payments protocol.
pub enum AsyncPaymentsRole {
	/// Node acts a client in an async payments context. This means that if possible, it will instruct its peers to hold
	/// HTLCs for it, so that it can go offline.
	Client,
	/// Node acts as a server in an async payments context. This means that it will hold async payments HTLCs and onion
	/// messages for its peers.
	Server,
}

#[cfg(test)]
mod tests {
	use std::str::FromStr;

	use super::{may_announce_channel, AnnounceError, Config, NodeAlias, SocketAddress};

	#[test]
	fn default_channel_config_seeds_inbound_channels() {
		let stock = super::default_user_config(&Config::default()).channel_config;
		assert_eq!(stock.forwarding_fee_base_msat, 1000);
		let chosen = super::ChannelConfig {
			forwarding_fee_base_msat: 10,
			forwarding_fee_proportional_millionths: 1000,
			..Default::default()
		};
		let config =
			Config { default_channel_config: Some(chosen.clone()), ..Default::default() };
		let user = super::default_user_config(&config).channel_config;
		assert_eq!(user.forwarding_fee_base_msat, 10);
		assert_eq!(user.forwarding_fee_proportional_millionths, 1000);
		assert_eq!(user.cltv_expiry_delta, stock.cltv_expiry_delta);
	}

	#[test]
	fn private_forwarding_preserves_announcement_restrictions() {
		assert!(!Config::default().accept_forwards_to_priv_channels);
		for enabled in [false, true] {
			for listening_addresses in
				[None, Some(vec![SocketAddress::from_str("127.0.0.1:9735").unwrap()])]
			{
				let config = Config {
					accept_forwards_to_priv_channels: enabled,
					listening_addresses,
					..Default::default()
				};
				let user = super::default_user_config(&config);
				assert_eq!(user.accept_forwards_to_priv_channels, enabled);
				assert!(!user.channel_handshake_config.announce_for_forwarding);
				assert!(user.channel_handshake_limits.force_announced_channel_preference);
				assert!(config.node_alias.is_none());
				assert!(may_announce_channel(&config).is_err());
			}
		}
	}

	#[test]
	fn bitsov_our_to_self_delay_is_opt_in() {
		use lightning::ln::channelmanager::BREAKDOWN_TIMEOUT;

		assert_eq!(Config::default().our_to_self_delay, None);
		let unset = super::default_user_config(&Config::default());
		assert_eq!(unset.channel_handshake_config.our_to_self_delay, BREAKDOWN_TIMEOUT);
		assert_eq!(BREAKDOWN_TIMEOUT, 144);

		for delay in [144, 288, 2016] {
			let config = Config { our_to_self_delay: Some(delay), ..Default::default() };
			let user = super::default_user_config(&config);
			assert_eq!(user.channel_handshake_config.our_to_self_delay, delay);
			assert_eq!(
				user.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx,
				unset.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx
			);
			assert_eq!(
				user.channel_handshake_limits.their_to_self_delay,
				unset.channel_handshake_limits.their_to_self_delay
			);
		}
	}

	#[test]
	fn node_announce_channel() {
		// Default configuration with node alias and listening addresses unset
		let mut node_config = Config::default();
		assert_eq!(
			may_announce_channel(&node_config),
			Err(AnnounceError::MissingAliasAndAddresses)
		);

		// Set node alias with listening addresses unset
		let alias_frm_str = |alias: &str| {
			let mut bytes = [0u8; 32];
			bytes[..alias.as_bytes().len()].copy_from_slice(alias.as_bytes());
			NodeAlias(bytes)
		};
		node_config.node_alias = Some(alias_frm_str("LDK_Node"));
		assert_eq!(
			may_announce_channel(&node_config),
			Err(AnnounceError::MissingListeningAddresses)
		);

		// Set announcement addresses with listening addresses unset
		let announcement_address = SocketAddress::from_str("123.45.67.89:9735")
			.expect("Socket address conversion failed.");
		node_config.announcement_addresses = Some(vec![announcement_address]);
		assert_eq!(
			may_announce_channel(&node_config),
			Err(AnnounceError::MissingListeningAddresses)
		);

		// Set node alias with an empty list of listening addresses
		node_config.listening_addresses = Some(vec![]);
		assert_eq!(
			may_announce_channel(&node_config),
			Err(AnnounceError::MissingListeningAddresses)
		);

		// Set node alias with a non-empty list of listening addresses
		let socket_address =
			SocketAddress::from_str("localhost:8000").expect("Socket address conversion failed.");
		if let Some(ref mut addresses) = node_config.listening_addresses {
			addresses.push(socket_address);
		}
		assert!(may_announce_channel(&node_config).is_ok());
	}
}
