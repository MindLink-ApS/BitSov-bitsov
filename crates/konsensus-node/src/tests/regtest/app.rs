use super::*;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use konsensus_core::traits::transport::MessageTransport;
use konsensus_crypto::SessionManager;
use konsensus_message::{NoiseTransport, ReachabilityMode, TransportConfig};
use std::collections::HashMap;
use std::net::SocketAddr;
use tower::ServiceExt;
const JWT_SECRET: &str = "disposable-regtest-jwt-secret";
type InvoiceRequests = Arc<
    tokio::sync::Mutex<
        HashMap<String, tokio::sync::oneshot::Sender<konsensus_api::state::InvoiceRequestOutcome>>,
    >,
>;
/// The owner's terminal, captured: grant confirmations are read from it.
#[derive(Clone, Default)]
struct OwnerConsole(Arc<std::sync::Mutex<Vec<u8>>>);

impl OwnerConsole {
    fn confirmation(&self, label: &str) -> String {
        let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        text.lines()
            .rfind(|line| line.starts_with(&format!("{label} CODE ")))
            .unwrap_or_else(|| panic!("owner console has no confirmation for {label}"))
            .to_owned()
    }
}

impl std::io::Write for OwnerConsole {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A paired app on node A whose owner granted `terms` at the node's terminal.
/// Returns the pairing service, the client id and a paired token carrying the grant.
fn paired_client(
    dir: &std::path::Path,
    node: &NodeIdentity,
    terms: konsensus_api::spend_budget::GrantTerms,
) -> (Arc<konsensus_api::pairing::PairingService>, String, String) {
    use ed25519_dalek::Signer;
    use konsensus_api::pairing::{self, PairingService};

    let console = OwnerConsole::default();
    let fingerprint = pairing::identity_fingerprint(&node.node_id().to_hex());
    let service = Arc::new(
        PairingService::open(dir, fingerprint, true)
            .unwrap()
            .with_owner_console(Box::new(console.clone()))
            .without_stdout_code(),
    );
    let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let pubkey = hex::encode(key.verifying_key().to_bytes());
    let outcome = service.request_pairing("desktop app", &pubkey).unwrap();
    let challenge =
        std::fs::read(service.dir().join(format!("challenge-{}", outcome.pair_id))).unwrap();
    let proof = key.sign(&PairingService::proof_message(
        &outcome.pair_id,
        &pubkey,
        &challenge,
    ));
    let client = service
        .confirm_pairing(
            &outcome.pair_id,
            &hex::encode(proof.to_bytes()),
            pairing::default_pairing_scopes(),
        )
        .unwrap();

    let pending = service
        .create_budget_elevation_request(
            &client.client_id,
            vec![konsensus_api::auth::Scope::Spend],
            None,
        )
        .unwrap();
    let phrase = console.confirmation(&pairing::grant_confirmation_phrase(&pending));
    service
        .grant_elevation(&pending.op_id, &phrase, terms)
        .unwrap();

    let challenge = service.issue_token_challenge(&client.client_id).unwrap();
    let signature = hex::encode(key.sign(challenge.as_bytes()).to_bytes());
    let token = service
        .issue_token(
            &node.node_id().to_hex(),
            JWT_SECRET,
            &client.client_id,
            &challenge,
            &signature,
        )
        .unwrap()
        .token;
    (service, client.client_id, token)
}

/// New TEST5 fixture options; legacy tests keep their original setup.
pub struct Options {
    pub identity: Arc<NodeIdentity>,
    pub chain_url: String,
    pub calls: Option<CallOptions>,
    /// The production readiness wrappers and settlement check on this node's
    /// gate. Lets a scenario watch what it does while its chain sync has lapsed.
    pub readiness_gated: bool,
    pub owner_approval_key: Option<ed25519_dalek::VerifyingKey>,
    /// This node's own chain source, built the production way (an owned Core
    /// under the fail-closed tip bound). `None`: the shared Esplora at `chain_url`.
    pub chain: Option<Arc<dyn konsensus_core::traits::chain::ChainProvider>>,
}

/// The starter-channel role a node plays, wired as main.rs does it.
pub enum StarterRole {
    /// A hub: runs the `[starter_hub]` worker and advertises `starter_hub_v1`.
    Hub(crate::onboarding::starter_hub::StarterHubConfig),
    /// A newcomer: the API reads these settings and the newcomer worker sends
    /// the request to the configured hub.
    Newcomer(konsensus_api::handlers::starter_channel::StarterSettings),
}

/// The live pairing service of a box its own app set up, and that app's client id.
pub type OwnBox = (Arc<konsensus_api::pairing::PairingService>, String);

/// Production call settings; the block clock is never shortened by the fixture.
pub struct CallOptions {
    pub block_msat: u64,
    pub max_minutes: u16,
    pub offer_msat: u64,
    pub chat_msat: u64,
}

struct NoTerminal;
impl std::io::Write for NoTerminal {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::from_raw_os_error(libc::ENXIO))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn read_only_client(
    dir: &std::path::Path,
    node: &NodeIdentity,
    owner_approval_key: Option<ed25519_dalek::VerifyingKey>,
) -> (Arc<konsensus_api::pairing::PairingService>, String, String) {
    use ed25519_dalek::Signer;
    use konsensus_api::pairing::{self, PairingService};
    let service = PairingService::open(
        dir,
        pairing::identity_fingerprint(&node.node_id().to_hex()),
        true,
    )
    .unwrap()
    .with_owner_console(Box::new(NoTerminal))
    .without_stdout_code();
    let service = Arc::new(match owner_approval_key {
        Some(key) => service.with_owner_approval_key(key),
        None => service,
    });
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let pubkey = hex::encode(key.verifying_key().to_bytes());
    let clients = service.list_clients();
    let client = if let Some(client) = clients.first() {
        client.clone()
    } else {
        let pending = service
            .request_pairing("regtest remote device", &pubkey)
            .unwrap();
        let challenge =
            std::fs::read(service.dir().join(format!("challenge-{}", pending.pair_id))).unwrap();
        let proof = key.sign(&PairingService::proof_message(
            &pending.pair_id,
            &pubkey,
            &challenge,
        ));
        service
            .confirm_pairing(
                &pending.pair_id,
                &hex::encode(proof.to_bytes()),
                pairing::default_pairing_scopes(),
            )
            .unwrap()
    };
    let challenge = service.issue_token_challenge(&client.client_id).unwrap();
    let signature = hex::encode(key.sign(challenge.as_bytes()).to_bytes());
    let token = service
        .issue_token(
            &node.node_id().to_hex(),
            JWT_SECRET,
            &client.client_id,
            &challenge,
            &signature,
        )
        .unwrap()
        .token;
    (service, client.client_id, token)
}

pub struct App {
    pub state: Arc<konsensus_api::AppState>,
    pub transport: Arc<NoiseTransport>,
    pub received: tokio::sync::broadcast::Receiver<Arc<konsensus_api::state::WsMessage>>,
    router: axum::Router,
    remote_router: Option<axum::Router>,
    pub(super) token: String,
    pub(super) media_addr: Option<SocketAddr>,
    pub service: Arc<konsensus_api::pairing::PairingService>,
    pub client: String,
    shutdown: tokio::sync::watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}
impl Drop for App {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.transport.shutdown();
        for task in &self.tasks {
            task.abort();
        }
    }
}
impl App {
    pub async fn start(
        dir: &std::path::Path,
        chain: &infra::Chain,
        wallet: Arc<LdkProvider>,
    ) -> Self {
        Self::start_with_options(dir, chain, wallet, None).await
    }

    pub async fn start_with_options(
        dir: &std::path::Path,
        chain: &infra::Chain,
        wallet: Arc<LdkProvider>,
        options: Option<Options>,
    ) -> Self {
        Self::start_configured(dir, chain, wallet, options, None, None, None, None, None, None, None, false).await
    }

    /// A box run by the app on the same computer: that app's own pairing
    /// service and client, only the local API, and no owner control socket.
    /// The caller redeems the first token.
    pub async fn start_local_owner(
        dir: &std::path::Path,
        chain: &infra::Chain,
        wallet: Arc<LdkProvider>,
        options: Options,
        own_box: OwnBox,
        starter: Option<StarterRole>,
    ) -> Self {
        Self::start_configured(dir, chain, wallet, Some(options), None, None, None, None, None, starter, Some(own_box), false).await
    }

    /// A legacy-setup node playing a starter-channel role.
    pub async fn start_starter(
        dir: &std::path::Path,
        chain: &infra::Chain,
        wallet: Arc<LdkProvider>,
        role: StarterRole,
    ) -> Self {
        Self::start_configured(dir, chain, wallet, None, None, None, None, None, None, Some(role), None, false).await
    }

    /// Opt in to the production Porch handlers without changing legacy fixtures.
    /// An optional web-content tariff overrides only the pricing configuration.
    pub async fn start_with_content(
        dir: &std::path::Path,
        chain: &infra::Chain,
        wallet: Arc<LdkProvider>,
        content_dir: std::path::PathBuf,
        web_content_msat: Option<u64>,
    ) -> Self {
        Self::start_configured(
            dir,
            chain,
            wallet,
            None,
            Some(content_dir),
            web_content_msat,
            None,
            None,
            None,
            None,
            None,
            false,
        )
        .await
    }

    /// As [`App::start`], also serving as a one-hop relay (in-memory store).
    pub async fn start_relay(
        dir: &std::path::Path,
        chain: &infra::Chain,
        wallet: Arc<LdkProvider>,
    ) -> Self {
        Self::start_configured(dir, chain, wallet, None, None, None, None, None, None, None, None, true).await
    }

    /// As [`App::start`], re-sharing unchanged route hops every `every`
    /// instead of the production interval.
    pub async fn start_with_route_hop_reshare(
        dir: &std::path::Path,
        chain: &infra::Chain,
        wallet: Arc<LdkProvider>,
        every: Duration,
    ) -> Self {
        Self::start_configured(dir, chain, wallet, None, None, None, Some(every), None, None, None, None, false).await
    }

    /// A legacy-setup node whose own chat, file and calendar tariffs are
    /// `chat_msat`.
    pub async fn start_priced(
        dir: &std::path::Path,
        chain: &infra::Chain,
        wallet: Arc<LdkProvider>,
        chat_msat: u64,
    ) -> Self {
        Self::start_configured(dir, chain, wallet, None, None, None, None, Some(chat_msat), None, None, None, false).await
    }

    /// As [`App::start`] (or with `reshare`, as
    /// [`App::start_with_route_hop_reshare`]), pricing with `pricing` instead
    /// of the fixture's static tariff.
    pub async fn start_with_pricing(
        dir: &std::path::Path,
        chain: &infra::Chain,
        wallet: Arc<LdkProvider>,
        reshare: Option<Duration>,
        pricing: Arc<dyn konsensus_core::traits::pricing::PricingEngine>,
    ) -> Self {
        Self::start_configured(dir, chain, wallet, None, None, None, reshare, None, Some(pricing), None, None, false).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_configured(
        dir: &std::path::Path,
        chain: &infra::Chain,
        wallet: Arc<LdkProvider>,
        options: Option<Options>,
        content_dir: Option<std::path::PathBuf>,
        web_content_msat: Option<u64>,
        reshare: Option<Duration>,
        chat_msat: Option<u64>,
        pricing: Option<Arc<dyn konsensus_core::traits::pricing::PricingEngine>>,
        starter: Option<StarterRole>,
        own_box: Option<OwnBox>,
        relay: bool,
    ) -> Self {
        let content_server = content_dir.as_ref().map(|dir| {
            Arc::new(
                crate::content_server::ContentServer::new(
                    crate::content_server::ContentServerConfig {
                        content_dir: dir.clone(),
                        ..Default::default()
                    },
                )
                .unwrap(),
            )
        });
        let identity = &options
            .as_ref()
            .map(|o| o.identity.clone())
            .unwrap_or_else(|| Arc::new(NodeIdentity::generate().unwrap().1));
        let transport = &Arc::new(NoiseTransport::new(
            identity.clone(),
            TransportConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                admission_mode: ReachabilityMode::PriceOpen,
                capabilities: {
                    let mut caps = crate::node::default_advertised_capabilities(relay);
                    if matches!(starter, Some(StarterRole::Hub(_))) {
                        caps.push(konsensus_message::Capability::Custom("starter_hub_v1".into()));
                    }
                    caps
                },
                ..Default::default()
            },
        ));
        transport.start_listener().await.unwrap();
        let storage: Arc<dyn konsensus_storage::Storage> = if options.is_some() {
            Arc::new(
                konsensus_storage::SqliteStorage::open(
                    dir.join("messages.sqlite").to_str().unwrap(),
                )
                .await
                .unwrap(),
            )
        } else {
            Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap())
        };
        let sessions = &Arc::new(if options.is_some() {
            SessionManager::with_store(
                identity.clone(),
                Arc::new(crate::StorageSessionAdapter {
                    storage: storage.clone(),
                }),
            )
        } else {
            SessionManager::new(identity.clone())
        });
        sessions.restore_sessions().await;
        let local_app = own_box.is_some();
        let pairing = if let Some((service, client)) = own_box {
            (service, client, String::new())
        } else if options.is_some() {
            read_only_client(
                &dir.join("pairing"),
                identity,
                options.as_ref().and_then(|o| o.owner_approval_key),
            )
        } else {
            paired_client(
                &dir.join("pairing"),
                identity,
                konsensus_api::spend_budget::GrantTerms::new(1_000_000)
                    .per_call(200_000)
                    .for_secs(3600),
            )
        };
        let mut registry = konsensus_message::PeerRegistry::new();
        if options.is_some() {
            crate::node::merge_persisted_peers(&mut registry, storage.list_peers().await.unwrap());
            for peer in registry.whitelist() {
                transport.add_to_whitelist(&peer).await;
            }
        }
        let invoice_requests: InvoiceRequests = Default::default();
        let calls = options.as_ref().and_then(|o| o.calls.as_ref());
        let media = calls.map(|_| {
            crate::call_media::CallMediaRouter::new(
                transport.clone(),
                Arc::new(crate::call_media::PaidCallAdmission::new(storage.clone())),
            )
        });
        let readiness_gated = options.as_ref().is_some_and(|o| o.readiness_gated);
        let owned_chain = options.as_ref().and_then(|o| o.chain.clone());
        // A starter role always runs behind the readiness wrappers the node
        // ships with: the starter capability has to reach the wallet through them.
        let lightning: Arc<dyn LightningProvider> = if readiness_gated || starter.is_some() {
            let policy = wallet.routing_fee_policy();
            let backend = wallet.clone() as Arc<dyn LightningProvider>;
            let recovering = konsensus_lightning::RecoveringLightning::new(
                move || {
                    let backend = backend.clone();
                    async move { Ok(backend) }
                },
                policy,
            )
            .await
            .unwrap();
            Arc::new(crate::guarded_lightning::GuardedLightning {
                inner: Arc::new(recovering),
                disk: Arc::new(crate::safety::DiskGuard::new(dir.to_path_buf(), 0)),
                channel_peers: Default::default(),
                _state_guard: Arc::new(std::fs::File::open(dir).unwrap()),
            })
        } else {
            wallet.clone()
        };
        let state = Arc::new(konsensus_api::AppState {
            starter: match &starter {
                Some(StarterRole::Newcomer(settings)) => settings.clone(),
                _ => Default::default(),
            },
            identity: Arc::clone(identity),
            storage,
            lightning,
            chain: match owned_chain.clone() {
                Some(owned) => owned,
                None => Arc::new(
                    konsensus_chain::EsploraProvider::new(konsensus_chain::EsploraConfig::custom(
                        options
                            .as_ref()
                            .map(|o| o.chain_url.clone())
                            .unwrap_or_else(|| chain.api_url.clone()),
                        konsensus_core::traits::chain::TrustLevel::FullValidation,
                    ))
                    .unwrap(),
                ),
            },
            pricing: pricing.unwrap_or_else(|| {
                Arc::new(konsensus_pricing::StaticPricingEngine::new(
                    konsensus_pricing::StaticPricingConfig {
                        chat_msat: calls.map_or(chat_msat.unwrap_or(2_001), |c| c.chat_msat),
                        call_block_msat: calls.map_or(10_000, |c| c.block_msat),
                        // Tests choose offer and block tariffs independently.
                        call_msat: calls.map_or(10_000, |c| c.offer_msat),
                        web_content_msat: web_content_msat.unwrap_or_else(|| {
                            konsensus_pricing::StaticPricingConfig::default().web_content_msat
                        }),
                        file_ref_msat: chat_msat.unwrap_or(konsensus_pricing::StaticPricingConfig::default().file_ref_msat),
                        calendar_msat: chat_msat.unwrap_or(konsensus_pricing::StaticPricingConfig::default().calendar_msat),
                        ..Default::default()
                    },
                ))
            }),
            gate: Arc::new(konsensus_core::PaymentGate::with_config(konsensus_core::gate::GateConfig {
                verify_lightning_settlement: readiness_gated,
                ..Default::default()
            })),
            peer_registry: Arc::new(tokio::sync::RwLock::new(registry)),
            transport: Arc::clone(transport) as Arc<dyn MessageTransport>,
            session_manager: Arc::clone(sessions),
            jwt_secret: JWT_SECRET.into(),
            auth_challenges: konsensus_api::AuthChallenges::new(),
            pairing: Some(pairing.0.clone()),
            cors_enabled: false,
            operator_probes_enabled: true,
            sensitive_identity_routes_enabled: true,
            has_identity_passphrase: false,
            ws_broadcast: tokio::sync::broadcast::channel(16).0,
            call_devices: Default::default(),
            ws_delivery_broadcast: tokio::sync::broadcast::channel(16).0,
            rate_limiter: Arc::new(konsensus_api::rate_limit::RateLimiter::new(100)),
            mnemonic_reveal_limiter: Arc::new(
                konsensus_api::rate_limit::RateLimiter::mnemonic_reveal_default(),
            ),
            audit_log: Arc::new(
                konsensus_api::audit::AuditLog::open(dir.join("audit.log")).unwrap(),
            ),
            started_at: std::time::Instant::now(),
            content_dir,
            web_page_price_msat: None,
            peer_prices: Arc::new(konsensus_pricing::PeerPriceCache::new()),
            routing: Arc::new(konsensus_routing::RoutingTable::with_defaults()),
            // As in main.rs: the API reads the plaintext cache the receive loop writes.
            plaintext_cipher: Some(Arc::new(konsensus_crypto::PlaintextCacheCipher::new(
                identity.aes_key(),
            ))),
            send_timestamps: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            invoice_requests: Arc::clone(&invoice_requests),
            // The admission journal lives here, so a stale settled admission is on disk.
            data_dir: Some(dir.to_path_buf()),
            backup_dir: None,
            peer_ln_pubkeys: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            peer_ln_key_proofs: Default::default(),
            lightning_backend: "ldk".into(),
            chain_backend: if owned_chain.is_some() { "bitcoind" } else { "esplora" }.into(),
            // A dialable loopback endpoint on regtest, so a front-door card
            // can be issued and knocked on.
            introduction: konsensus_api::handlers::introduction::IntroductionSettings::fixed(
                Some("regtest"),
                transport.listen_addr().map(|a| a.to_string()).as_deref(),
            ),
            front_door: Default::default(),
            sponsor: Default::default(),
            stun_port: None,
            max_call_minutes: calls.map_or(60, |c| c.max_minutes),
            call_reply_free: false,
            call_hangup_invoice: false,
            allow_unbound_invoice_payee: false,
            configured_stun_server: None,
            custody_mode: konsensus_api::custody::CustodyMode::LocalSeed,
            call_media: media
                .clone()
                .map(|m| m as Arc<dyn konsensus_api::call_media::CallMediaPort>),
            recovery_dir: None,
            gossip_validator: None,
            message_runtime: Default::default(),
            file_staging: Default::default(),
        });

        let expected_height: u64 = chain.bitcoin.client.call("getblockcount", &[]).unwrap();
        assert_eq!(
            state
                .chain
                .get_block_height()
                .await
                .expect("application chain endpoint"),
            expected_height
        );
        let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
        let (pending_tx, _pending_rx) = tokio::sync::mpsc::channel(64);
        let (auto_channel_tx, _auto_channel_rx) = tokio::sync::mpsc::channel(64);
        // As main.rs: each starter worker gets the frames the session handler
        // routes to it and sends its own frames over this node's transport.
        let mut starter_tasks = Vec::new();
        let (mut starter_hub_tx, mut starter_newcomer_tx) = (None, None);
        match starter {
            Some(StarterRole::Hub(config)) => {
                let (tx, rx) = tokio::sync::mpsc::channel(64);
                let door = crate::onboarding::starter_hub::StarterDoor {
                    tx,
                    uninvited: config.admit_without_invite,
                };
                let hub = crate::onboarding::starter_hub::StarterHub {
                    request_windows: Default::default(),
                    network: state.lightning.starter_network().expect("hub network"),
                    config,
                    storage: state.storage.clone(),
                    lightning: state.lightning.clone(),
                    hub_id: *identity.node_id(),
                };
                starter_tasks.push(tokio::spawn(crate::onboarding::starter_hub::run(
                    hub,
                    transport.clone(),
                    rx,
                    shutdown_rx.clone(),
                )));
                starter_hub_tx = Some(door);
            }
            Some(StarterRole::Newcomer(settings)) => {
                let (tx, rx) = tokio::sync::mpsc::channel(128);
                let client = crate::onboarding::starter_newcomer::StarterNewcomer {
                    audit_log: state.audit_log.clone(),
                    settings,
                    storage: state.storage.clone(),
                    lightning: state.lightning.clone(),
                    node_id: *identity.node_id(),
                };
                starter_tasks.push(tokio::spawn(crate::onboarding::starter_newcomer::run(
                    client,
                    transport.clone(),
                    rx,
                    shutdown_rx.clone(),
                )));
                starter_newcomer_tx = Some(tx);
            }
            None => {}
        }
        let session = tokio::spawn(crate::session_handler::run_with_route_hop_reshare(
            crate::session_handler::SessionHandlerDeps {
                call_hangup_invoice: false,
                content_server: content_server.clone(),
                front_door: state.front_door.clone(),
                min_admission_cost_msat: 0,
                privacy: Default::default(),
                peer_exchange_floor: 0,
                transport: transport.clone(),
                session_manager: sessions.clone(),
                storage: state.storage.clone(),
                our_node_id: *identity.node_id(),
                identity: identity.clone(),
                audit_log: state.audit_log.clone(),
                pricing: state.pricing.clone(),
                chain: state.chain.clone(),
                peer_prices: state.peer_prices.clone(),
                peer_registry: state.peer_registry.clone(),
                routing: state.routing.clone(),
                gossip_validator: Arc::new(konsensus_gossip::GossipValidator::new(
                    Default::default(),
                )),
                send_timestamps: state.send_timestamps.clone(),
                lightning: state.lightning.clone(),
                lightning_addr: None,
                mock_lightning: false,
                invoice_requests: state.invoice_requests.clone(),
                peer_ln_pubkeys: state.peer_ln_pubkeys.clone(),
                peer_ln_key_proofs: state.peer_ln_key_proofs.clone(),
                ws_broadcast: state.ws_broadcast.clone(),
                ws_delivery_tx: state.ws_delivery_broadcast.clone(),
                pending_tx,
                starter_hub_tx,
                starter_newcomer_tx,
                auto_channel_tx,
                shutdown_rx: shutdown_rx.clone(),
            },
            reshare,
        ));
        let messages = tokio::spawn(crate::msg_handler::run(
            crate::msg_handler::MsgHandlerDeps {
                transport: transport.clone(),
                transport_ack: transport.clone(),
                storage: state.storage.clone(),
                gate: state.gate.clone(),
                pricing: state.pricing.clone(),
                lightning: state.lightning.clone(),
                chain: state.chain.clone(),
                peer_registry: state.peer_registry.clone(),
                session_manager: sessions.clone(),
                nonce_adapter: Arc::new(konsensus_storage::StorageNonceAdapter::new(
                    state.storage.clone(),
                )),
                content_server: content_server.clone(),
                front_door: state.front_door.clone(),
                routing: state.routing.clone(),
                identity: identity.clone(),
                plaintext_cipher: Arc::new(konsensus_crypto::PlaintextCacheCipher::new(
                    identity.aes_key(),
                )),
                call_devices: state.call_devices.clone(),
                call_reply_free: false,
                ws_tx: state.ws_broadcast.clone(),
                audit_log: state.audit_log.clone(),
                admission_mode: ReachabilityMode::PriceOpen,
                relay_engine: relay.then(|| {
                    Arc::new(crate::relay::RelayEngine::new(
                        Arc::new(crate::relay::InMemoryRelayStore::new()),
                        crate::relay::RelayPolicy::inert_default(),
                    ))
                }),
                shutdown_rx,
            },
        ));
        let router = konsensus_api::build_router(state.clone()).layer(
            axum::extract::connect_info::MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 50000))),
        );
        let remote_router = options.as_ref().filter(|_| !local_app).map(|_| {
            konsensus_api::build_remote_router(state.clone())
                .layer(axum::extract::connect_info::MockConnectInfo(
                    SocketAddr::from(([127, 0, 0, 1], 50001)),
                ))
                // In-memory remote fixture: production installs this only after Noise.
                .layer(axum::Extension(
                    konsensus_api::rate_limit::AuthenticatedNoise {
                        client_id: pairing.1.clone().into(),
                        binding: konsensus_api::sas::NoiseBinding {
                            handshake_hash: [1; 32],
                            box_public_key: [2; 32],
                            client_static: [3; 32],
                        },
                    },
                ))
        });
        let mut tasks = vec![session, messages];
        tasks.extend(starter_tasks);
        let media_addr = if let Some(media) = media {
            tasks.push(media.spawn(shutdown.subscribe()));
            let addr = infra::loopback().parse::<SocketAddr>().unwrap();
            let api_state = state.clone();
            let api_shutdown = shutdown.subscribe();
            // Use production serve, including its real one-second expiry and
            // reservation maintenance timers, not a test-driven expiry loop.
            tasks.push(tokio::spawn(async move {
                konsensus_api::serve(addr, api_state, api_shutdown)
                    .await
                    .unwrap();
            }));
            wait("owner media API listening", || async {
                tokio::net::TcpStream::connect(addr).await.is_ok()
            })
            .await;
            Some(addr)
        } else {
            None
        };
        #[cfg(unix)]
        if options.is_some() && !local_app {
            use konsensus_api::control::{ControlContext, ControlServer, ReplacementGuard};
            let control = ControlServer::bind(
                dir,
                Arc::new(ControlContext {
                    service: pairing.0.clone(),
                    identity_fingerprint: konsensus_api::pairing::identity_fingerprint(
                        &identity.node_id().to_hex(),
                    ),
                    data_dir: dir.to_path_buf(),
                    mnemonic_path: dir.join("mnemonic.txt"),
                    replacement_guard: ReplacementGuard {
                        layout: konsensus_api::bootstrap::DataDirLayout::new(dir),
                        uses_identity_derived_keys: true,
                        has_identity_passphrase: false,
                    },
                }),
            )
            .unwrap()
            .with_approval_state(state.clone());
            tasks.push(tokio::spawn(control.serve(shutdown.subscribe())));
        }
        let (service, client, token) = pairing;
        Self {
            received: state.ws_broadcast.subscribe(),
            state,
            transport: transport.clone(),
            router,
            remote_router,
            service,
            client,
            token,
            media_addr,
            shutdown,
            tasks,
        }
    }

    pub async fn post(&self, uri: &str, body: Value, owner: bool) -> (StatusCode, Value) {
        self.request("POST", uri, Some(body), owner).await
    }
    pub async fn put(&self, uri: &str, body: Value, owner: bool) -> (StatusCode, Value) {
        self.request("PUT", uri, Some(body), owner).await
    }
    pub async fn get(&self, uri: &str, owner: bool) -> (StatusCode, Value) {
        self.request("GET", uri, None, owner).await
    }
    async fn request(
        &self,
        method: &str,
        uri: &str,
        body: Option<Value>,
        owner: bool,
    ) -> (StatusCode, Value) {
        let token = if owner {
            konsensus_api::auth::create_token(
                &self.state.identity.node_id().to_hex(),
                JWT_SECRET,
                konsensus_api::auth::Scope::all(),
            )
            .unwrap()
        } else {
            self.token.clone()
        };
        let router = if owner {
            &self.router
        } else {
            self.remote_router.as_ref().unwrap_or(&self.router)
        };
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        // Scope extractors return text/plain; keep their exact refusal body so
        // the TEST5 scenario can assert it. JSON endpoints remain strict.
        let plain = response
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/plain"));
        let bytes = axum::body::to_bytes(response.into_body(), 8 << 20)
            .await
            .unwrap();
        let body = if plain {
            Value::String(String::from_utf8(bytes.to_vec()).unwrap())
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, body)
    }
    /// Reauthenticate exactly as a paired remote device does after owner approval.
    pub async fn refresh_token(&mut self) -> Value {
        use ed25519_dalek::Signer;
        let (status, body) = self
            .get(
                &format!("/api/v1/pair/challenge?client_id={}", self.client),
                false,
            )
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "TEST5 run 4 relaunch: remote challenge {body}"
        );
        let challenge = body["challenge"].as_str().unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let (status, body) = self
            .post(
                "/api/v1/pair/token",
                serde_json::json!({
                    "client_id": self.client, "challenge": challenge,
                    "signature": hex::encode(key.sign(challenge.as_bytes()).to_bytes()),
                }),
                false,
            )
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "TEST5 run 4 relaunch: remote token {body}"
        );
        self.token = body["token"].as_str().unwrap().to_owned();
        body["scopes"].clone()
    }

    /// Join all handlers before reopening persistent state in the restart test.
    pub async fn stop(mut self) {
        let _ = self.shutdown.send(true);
        self.transport.shutdown();
        for task in self.tasks.drain(..) {
            task.abort();
            let _ = task.await;
        }
    }

    /// Stop the app, then its Lightning node, as a node's own shutdown does. A test
    /// calls this while the box's data folder is still there. The onboarding poll is
    /// a task of its own and may hold the wallet for as long as the runtime lives;
    /// that is harmless for a node already stopped, but a node still running when its
    /// folder goes panics in its background work, and again when it is dropped, which
    /// ends the whole test program.
    pub async fn stop_with_wallet(self) {
        let lightning = self.state.lightning.clone();
        self.stop().await;
        lightning.shutdown().await.unwrap();
    }

    pub fn used(&self) -> u64 {
        self.service.grant_view_for(&self.client).unwrap().used_msat
    }
    pub async fn compose(&self, receiver: &mut Self, text: &str) -> Value {
        let started = std::time::Instant::now();
        let (status, body) = self
            .post(
                "/api/v1/messages/compose",
                json!({
                    "recipient": receiver.state.identity.node_id().to_hex(), "kind": 0,
                    "plaintext": text
                }),
                false,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "compose: {body}");
        assert_eq!(body["delivered"], true, "{body}");
        assert_eq!(body["accepted"], true, "{body}");
        let message = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let message = receiver.received.recv().await.unwrap();
                // The receiver's feed also echoes its own outbound messages.
                if message.envelope.sender != *self.state.identity.node_id() {
                    continue;
                }
                if message.envelope.ciphertext == b"konsensus:admission:v1" {
                    assert!(
                        message.plaintext.is_none(),
                        "admission marker is not E2EE content"
                    );
                    continue;
                }
                return message;
            }
        })
        .await
        .unwrap();
        assert_eq!(message.plaintext.as_deref(), Some(text));
        assert_ne!(message.envelope.ciphertext, text.as_bytes());
        println!("compose {text:?}: {:?} {body}", started.elapsed());
        body
    }
}

/// The fixture's static tariff with an adjustable chat price, so a test can
/// change what a node asks while it runs (e.g. while a contact is away).
pub struct AdjustableChatPricing {
    engine: std::sync::RwLock<Arc<konsensus_pricing::StaticPricingEngine>>,
}

impl AdjustableChatPricing {
    pub fn new(chat_msat: u64) -> Self {
        Self {
            engine: std::sync::RwLock::new(Self::tariff(chat_msat)),
        }
    }

    pub fn set_chat_msat(&self, chat_msat: u64) {
        *self.engine.write().unwrap() = Self::tariff(chat_msat);
    }

    fn tariff(chat_msat: u64) -> Arc<konsensus_pricing::StaticPricingEngine> {
        Arc::new(konsensus_pricing::StaticPricingEngine::new(
            konsensus_pricing::StaticPricingConfig {
                chat_msat,
                call_block_msat: 10_000,
                call_msat: 10_000,
                ..Default::default()
            },
        ))
    }

    fn current(&self) -> Arc<konsensus_pricing::StaticPricingEngine> {
        self.engine.read().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl konsensus_core::traits::pricing::PricingEngine for AdjustableChatPricing {
    async fn get_price_msat(
        &self,
        kind: u16,
    ) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        self.current().get_price_msat(kind).await
    }

    async fn get_price_msat_with_chain_height(
        &self,
        kind: u16,
        height: u64,
        observed_at: std::time::Instant,
    ) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        self.current()
            .get_price_msat_with_chain_height(kind, height, observed_at)
            .await
    }

    async fn get_category_price_msat(
        &self,
        category: konsensus_core::kind::KindCategory,
    ) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        self.current().get_category_price_msat(category).await
    }

    fn category_price_overrides(&self) -> Option<Vec<u16>> {
        self.current().category_price_overrides()
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}
