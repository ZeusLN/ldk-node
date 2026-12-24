// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

#![crate_name = "ldk_node"]

//! # LDK Node
//! A ready-to-go Lightning node library built using [LDK](https://lightningdevkit.org/) and
//! [BDK](https://bitcoindevkit.org/).
//!
//! LDK Node is a non-custodial Lightning node in library form. Its central goal is to provide a
//! small, simple, and straightforward interface that enables users to easily set up and run a
//! Lightning node with an integrated on-chain wallet. While minimalism is at its core, LDK Node
//! aims to be sufficiently modular and configurable to be useful for a variety of use cases.
//!
//! ## Getting Started
//!
//! The primary abstraction of the library is the [`Node`], which can be retrieved by setting up
//! and configuring a [`Builder`] to your liking and calling [`build`]. `Node` can then be
//! controlled via commands such as [`start`], [`stop`], [`open_channel`], [`send`], etc.:
//!
//! ```no_run
//! # #[cfg(not(feature = "uniffi"))]
//! # {
//! use std::str::FromStr;
//!
//! use ldk_node::bitcoin::secp256k1::PublicKey;
//! use ldk_node::bitcoin::Network;
//! use ldk_node::entropy::{generate_entropy_mnemonic, NodeEntropy};
//! use ldk_node::lightning::ln::msgs::SocketAddress;
//! use ldk_node::lightning_invoice::Bolt11Invoice;
//! use ldk_node::Builder;
//!
//! fn main() {
//! 	let mut builder = Builder::new();
//! 	builder.set_network(Network::Testnet);
//! 	builder.set_chain_source_esplora("https://blockstream.info/testnet/api".to_string(), None);
//! 	builder.set_gossip_source_rgs(
//! 		"https://rapidsync.lightningdevkit.org/testnet/snapshot".to_string(),
//! 	);
//!
//! 	let mnemonic = generate_entropy_mnemonic(None);
//! 	let node_entropy = NodeEntropy::from_bip39_mnemonic(mnemonic, None);
//! 	let node = builder.build(node_entropy).unwrap();
//!
//! 	node.start().unwrap();
//!
//! 	let funding_address = node.onchain_payment().new_address();
//!
//! 	// .. fund address ..
//!
//! 	let node_id = PublicKey::from_str("NODE_ID").unwrap();
//! 	let node_addr = SocketAddress::from_str("IP_ADDR:PORT").unwrap();
//! 	node.open_channel(node_id, node_addr, 10000, None, None).unwrap();
//!
//! 	let event = node.wait_next_event();
//! 	println!("EVENT: {:?}", event);
//! 	node.event_handled();
//!
//! 	let invoice = Bolt11Invoice::from_str("INVOICE_STR").unwrap();
//! 	node.bolt11_payment().send(&invoice, None, None).unwrap();
//!
//! 	node.stop().unwrap();
//! }
//! # }
//! ```
//!
//! [`build`]: Builder::build
//! [`start`]: Node::start
//! [`stop`]: Node::stop
//! [`open_channel`]: Node::open_channel
//! [`send`]: Bolt11Payment::send
#![cfg_attr(not(feature = "uniffi"), deny(missing_docs))]
#![deny(rustdoc::broken_intra_doc_links)]
#![deny(rustdoc::private_intra_doc_links)]
#![allow(bare_trait_objects)]
#![allow(ellipsis_inclusive_range_patterns)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod balance;
mod builder;
mod chain;
/// Closed channel tracking and persistence.
pub mod closed_channel;
pub mod config;
mod connection;
mod data_store;
pub mod entropy;
mod error;
mod event;
mod fee_estimator;
mod ffi;
mod gossip;
pub mod graph;
mod hex_utils;
pub mod io;
pub mod liquidity;
pub mod logger;
mod message_handler;
pub mod payment;
mod peer_store;
pub mod pq;
mod runtime;
mod scoring;
mod tx_broadcaster;
mod types;
mod wallet;

use std::default::Default;
use std::net::ToSocketAddrs;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use balance::{BalanceDetails, LightningBalance, PendingSweepBalance};
use bitcoin::secp256k1::PublicKey;
use bitcoin::{Address, Amount, OutPoint, WPubkeyHash};
#[cfg(feature = "uniffi")]
pub use builder::ArcedNodeBuilder as Builder;
pub use builder::BuildError;
#[cfg(not(feature = "uniffi"))]
pub use builder::NodeBuilder as Builder;
use chain::ChainSource;
pub use closed_channel::ClosedChannelDetails;
use config::{
	default_user_config, may_announce_channel, AsyncPaymentsRole, ChannelConfig, Config,
	NODE_ANN_BCAST_INTERVAL, PEER_RECONNECTION_INTERVAL, RGS_SYNC_INTERVAL,
	STARTUP_FEE_RATE_RETRY_INITIAL_DELAY_SECS, STARTUP_FEE_RATE_RETRY_MAX_DELAY_SECS,
};
pub use config::{
	OnchainAddressType, P2mrDescriptorPolicy, P2mrSpendPath, P2mrWalletConfig, PqOnionMode,
	PqP2pConfig, PqTransportMode, ShrincsKeyState,
};
use connection::ConnectionManager;
pub use error::Error as NodeError;
use error::Error;
pub use event::Event;
use event::{EventHandler, EventQueue};
use fee_estimator::{
	get_fallback_rate_for_target, splice_fee_rate_per_kw, splice_in_max_wallet_spend_sats,
	splice_out_fee_sats, ConfirmationTarget, FeeEstimator, OnchainFeeEstimator,
	EMPTY_SCRIPT_SIG_WEIGHT, MIN_SPLICE_FEE_RATE,
};
#[cfg(feature = "uniffi")]
use ffi::*;
use ffi::{maybe_map_fee_rate_opt, FfiFeeRate};
use gossip::GossipSource;
use graph::NetworkGraph;
use io::utils::write_node_metrics;
use lightning::chain::BlockLocator;
use lightning::impl_writeable_tlv_based;
use lightning::ln::chan_utils::FUNDING_TRANSACTION_WITNESS_WEIGHT;
use lightning::ln::channel_state::{ChannelDetails as LdkChannelDetails, ChannelShutdownState};
use lightning::ln::channelmanager::PaymentId;
use lightning::ln::funding::FundingContributionError;
use lightning::ln::msgs::SocketAddress;
use lightning::routing::gossip::NodeAlias;
use lightning::util::persist::KVStoreSync;
use lightning::util::wallet_utils::{
	CoinSelection, CoinSelectionSourceSync, ConfirmedUtxo, Input, Wallet as LdkWallet,
};
use lightning_background_processor::process_events_async;
use lightning_types::features::InitFeatures;
use liquidity::{LSPS1Liquidity, LSPS7Liquidity, LiquiditySource};
use logger::{log_debug, log_error, log_info, log_trace, LdkLogger, Logger};
use payment::asynchronous::om_mailbox::OnionMessageMailbox;
use payment::asynchronous::static_invoice_store::StaticInvoiceStore;
use payment::{
	Bolt11Payment, Bolt12Payment, OnchainPayment, PaymentDetails, SpontaneousPayment,
	UnifiedQrPayment, WalletUtxo,
};
use peer_store::{PeerInfo, PeerStore};
use rand::Rng;
use runtime::Runtime;
use types::{
	Broadcaster, BumpTransactionEventHandler, ChainMonitor, ChannelManager, ClosedChannelStore,
	Graph, KeysManager, OnionMessenger, PaymentStore, PeerManager, Router, Scorer, Sweeper, Wallet,
};
pub use types::{
	ChannelCryptoType, ChannelDetails, CustomTlvRecord, DynStore, PeerDetails,
	PqChannelLifecyclePhase, PqChannelSummary, SyncAndAsyncKVStore, UserChannelId,
};
use wallet::SpliceInInputs;
pub use {
	bip39, bitcoin, lightning, lightning_invoice, lightning_liquidity, lightning_types, tokio,
	vss_client,
};

use crate::scoring::setup_background_pathfinding_scores_sync;

#[cfg(feature = "uniffi")]
uniffi::include_scaffolding!("ldk_node");

/// The main interface object of LDK Node, wrapping the necessary LDK and BDK functionalities.
///
/// Needs to be initialized and instantiated through [`Builder::build`].
pub struct Node {
	runtime: Arc<Runtime>,
	stop_sender: tokio::sync::watch::Sender<()>,
	background_processor_stop_sender: tokio::sync::watch::Sender<()>,
	config: Arc<Config>,
	wallet: Arc<Wallet>,
	chain_source: Arc<ChainSource>,
	tx_broadcaster: Arc<Broadcaster>,
	fee_estimator: Arc<OnchainFeeEstimator>,
	event_queue: Arc<EventQueue<Arc<Logger>>>,
	channel_manager: Arc<ChannelManager>,
	chain_monitor: Arc<ChainMonitor>,
	output_sweeper: Arc<Sweeper>,
	peer_manager: Arc<PeerManager>,
	onion_messenger: Arc<OnionMessenger>,
	connection_manager: Arc<ConnectionManager<Arc<Logger>>>,
	keys_manager: Arc<KeysManager>,
	network_graph: Arc<Graph>,
	gossip_source: Arc<GossipSource>,
	pathfinding_scores_sync_url: Option<String>,
	liquidity_source: Option<Arc<LiquiditySource<Arc<Logger>>>>,
	kv_store: Arc<DynStore>,
	logger: Arc<Logger>,
	_router: Arc<Router>,
	scorer: Arc<Mutex<Scorer>>,
	peer_store: Arc<PeerStore<Arc<Logger>>>,
	payment_store: Arc<PaymentStore>,
	closed_channel_store: Arc<ClosedChannelStore>,
	is_running: Arc<RwLock<bool>>,
	node_metrics: Arc<RwLock<NodeMetrics>>,
	om_mailbox: Option<Arc<OnionMessageMailbox>>,
	async_payments_role: Option<AsyncPaymentsRole>,
	pq_p2p_config: PqP2pConfig,
	pq_transport_keypair: Option<Arc<crate::pq::PqTransportKeypair>>,
	pq_onion_keypair: Option<Arc<crate::pq::PqOnionKeypair>>,
	pq_gossip_keypair: Option<Arc<crate::pq::PqGossipKeypair>>,
	pq_channel_manager: Option<Arc<crate::pq::LocalPqChannelManager>>,
}

impl Node {
	/// Starts the necessary background tasks, such as handling events coming from user input,
	/// LDK/BDK, and the peer-to-peer network.
	///
	/// This will try to auto-detect an outer pre-existing runtime, e.g., to avoid stacking Tokio
	/// runtime contexts. Note we require the outer runtime to be of the `multithreaded` flavor.
	///
	/// After this returns, the [`Node`] instance can be controlled via the provided API methods in
	/// a thread-safe manner.
	///
	/// With the Esplora and `bitcoind` chain sources, a failed or timed-out initial fee rate update
	/// doesn't fail the start. The node starts on fallback fee rates and retries the update in the
	/// background. Until an update succeeds, channel opens, splices, and on-chain sends without an
	/// explicit fee rate return [`Error::FeerateEstimationUpdateFailed`].
	pub fn start(&self) -> Result<(), Error> {
		// Acquire a run lock and hold it until we're setup.
		let mut is_running_lock = self.is_running.write().unwrap();
		if *is_running_lock {
			return Err(Error::AlreadyRunning);
		}

		log_info!(
			self.logger,
			"Starting up LDK Node with node ID {} on network: {}",
			self.node_id(),
			self.config.network
		);

		// Start up any runtime-dependant chain sources (e.g. Electrum)
		self.chain_source.start(Arc::clone(&self.runtime)).map_err(|e| {
			log_error!(self.logger, "Failed to start chain syncing: {}", e);
			e
		})?;

		// Block to ensure we update our fee rate cache once on startup. Upstream fails the start
		// when this update fails, so a node without network access (e.g. a phone with no signal)
		// can't start at all. Instead we start on the fallback rates from `fee_estimator` and retry
		// in the background until the first update succeeds; the sync loop takes over from there.
		let chain_source = Arc::clone(&self.chain_source);
		match self.runtime.block_on(async move { chain_source.update_fee_rate_estimates().await }) {
			Ok(()) => self.fee_estimator.set_awaiting_first_update(false),
			Err(e @ Error::FeerateEstimationUpdateFailed)
			| Err(e @ Error::FeerateEstimationUpdateTimeout) => {
				log_error!(
					self.logger,
					"Failed to update fee rate estimates on startup, continuing with fallback rates: {}",
					e
				);
				// Until an update succeeds, sends, channel opens and splices that rely on our
				// estimate fail instead of using a fallback rate.
				self.fee_estimator.set_awaiting_first_update(true);
				let chain_source = Arc::clone(&self.chain_source);
				let retry_fee_estimator = Arc::clone(&self.fee_estimator);
				let retry_logger = Arc::clone(&self.logger);
				let mut stop_retry = self.stop_sender.subscribe();
				self.runtime.spawn_cancellable_background_task(async move {
					let mut delay = Duration::from_secs(STARTUP_FEE_RATE_RETRY_INITIAL_DELAY_SECS);
					loop {
						tokio::select! {
							_ = stop_retry.changed() => return,
							_ = tokio::time::sleep(delay) => {},
						}
						match chain_source.update_fee_rate_estimates().await {
							Ok(()) => {
								retry_fee_estimator.set_awaiting_first_update(false);
								log_info!(
									retry_logger,
									"Updated fee rate estimates after the failed startup update."
								);
								return;
							},
							Err(e) => {
								log_debug!(
									retry_logger,
									"Retrying fee rate estimate update: {}",
									e
								);
								delay = (delay * 2).min(Duration::from_secs(
									STARTUP_FEE_RATE_RETRY_MAX_DELAY_SECS,
								));
							},
						}
					}
				});
			},
			Err(e) => return Err(e),
		}

		// Spawn background task continuously syncing onchain, lightning, and fee rate cache.
		let stop_sync_receiver = self.stop_sender.subscribe();
		let chain_source = Arc::clone(&self.chain_source);
		let sync_wallet = Arc::clone(&self.wallet);
		let sync_cman = Arc::clone(&self.channel_manager);
		let sync_cmon = Arc::clone(&self.chain_monitor);
		let sync_sweeper = Arc::clone(&self.output_sweeper);
		self.runtime.spawn_background_task(async move {
			chain_source
				.continuously_sync_wallets(
					stop_sync_receiver,
					sync_wallet,
					sync_cman,
					sync_cmon,
					sync_sweeper,
				)
				.await;
		});

		if self.gossip_source.is_rgs() {
			let gossip_source = Arc::clone(&self.gossip_source);
			let gossip_sync_store = Arc::clone(&self.kv_store);
			let gossip_sync_logger = Arc::clone(&self.logger);
			let gossip_node_metrics = Arc::clone(&self.node_metrics);
			let mut stop_gossip_sync = self.stop_sender.subscribe();
			self.runtime.spawn_cancellable_background_task(async move {
				let mut interval = tokio::time::interval(RGS_SYNC_INTERVAL);
				loop {
					tokio::select! {
						_ = stop_gossip_sync.changed() => {
							log_debug!(
								gossip_sync_logger,
								"Stopping background syncing RGS gossip data.",
							);
							return;
						}
						_ = interval.tick() => {
							let now = Instant::now();
							match gossip_source.update_rgs_snapshot().await {
								Ok(updated_timestamp) => {
									log_info!(
										gossip_sync_logger,
										"Background sync of RGS gossip data finished in {}ms.",
										now.elapsed().as_millis()
										);
									{
										let mut locked_node_metrics = gossip_node_metrics.write().unwrap();
										locked_node_metrics.latest_rgs_snapshot_timestamp = Some(updated_timestamp);
										write_node_metrics(&*locked_node_metrics, Arc::clone(&gossip_sync_store), Arc::clone(&gossip_sync_logger))
											.unwrap_or_else(|e| {
												log_error!(gossip_sync_logger, "Persistence failed: {}", e);
											});
									}
								}
								Err(e) => {
									log_error!(
										gossip_sync_logger,
										"Background sync of RGS gossip data failed: {}",
										e
									);
								}
							}
						}
					}
				}
			});
		}

		if let Some(pathfinding_scores_sync_url) = self.pathfinding_scores_sync_url.as_ref() {
			setup_background_pathfinding_scores_sync(
				pathfinding_scores_sync_url.clone(),
				Arc::clone(&self.scorer),
				Arc::clone(&self.node_metrics),
				Arc::clone(&self.kv_store),
				Arc::clone(&self.logger),
				Arc::clone(&self.runtime),
				self.stop_sender.subscribe(),
			);
		}

		if let Some(listening_addresses) = &self.config.listening_addresses {
			// Setup networking
			let peer_manager_connection_handler = Arc::clone(&self.peer_manager);
			let listening_logger = Arc::clone(&self.logger);

			let mut bind_addrs = Vec::with_capacity(listening_addresses.len());

			for listening_addr in listening_addresses {
				let resolved_address = listening_addr.to_socket_addrs().map_err(|e| {
					log_error!(
						self.logger,
						"Unable to resolve listening address: {:?}. Error details: {}",
						listening_addr,
						e,
					);
					Error::InvalidSocketAddress
				})?;

				bind_addrs.extend(resolved_address);
			}

			let logger = Arc::clone(&listening_logger);
			let listeners = self.runtime.block_on(async move {
				let mut listeners = Vec::new();

				// Try to bind to all addresses
				for addr in &*bind_addrs {
					match tokio::net::TcpListener::bind(addr).await {
						Ok(listener) => {
							log_trace!(logger, "Listener bound to {}", addr);
							listeners.push(listener);
						},
						Err(e) => {
							log_error!(
								logger,
								"Failed to bind to {}: {} - is something else already listening?",
								addr,
								e
							);
							return Err(Error::InvalidSocketAddress);
						},
					}
				}

				Ok(listeners)
			})?;

			for listener in listeners {
				let logger = Arc::clone(&listening_logger);
				let peer_mgr = Arc::clone(&peer_manager_connection_handler);
				let mut stop_listen = self.stop_sender.subscribe();
				let runtime = Arc::clone(&self.runtime);
				self.runtime.spawn_cancellable_background_task(async move {
					loop {
						tokio::select! {
							_ = stop_listen.changed() => {
								log_debug!(
									logger,
									"Stopping listening to inbound connections."
								);
								break;
							}
							res = listener.accept() => {
								let tcp_stream = res.unwrap().0;
								let peer_mgr = Arc::clone(&peer_mgr);
								runtime.spawn_cancellable_background_task(async move {
									lightning_net_tokio::setup_inbound(
										Arc::clone(&peer_mgr),
										tcp_stream.into_std().unwrap(),
										)
										.await;
								});
							}
						}
					}
				});
			}
		}

		// Regularly reconnect to persisted peers.
		let connect_cm = Arc::clone(&self.connection_manager);
		let connect_pm = Arc::clone(&self.peer_manager);
		let connect_logger = Arc::clone(&self.logger);
		let connect_peer_store = Arc::clone(&self.peer_store);
		let mut stop_connect = self.stop_sender.subscribe();
		self.runtime.spawn_cancellable_background_task(async move {
			let mut interval = tokio::time::interval(PEER_RECONNECTION_INTERVAL);
			interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
			loop {
				tokio::select! {
						_ = stop_connect.changed() => {
							log_debug!(
								connect_logger,
								"Stopping reconnecting known peers."
							);
							return;
						}
						_ = interval.tick() => {
							let pm_peers = connect_pm
								.list_peers()
								.iter()
								.map(|peer| peer.counterparty_node_id)
								.collect::<Vec<_>>();

							for peer_info in connect_peer_store.list_peers().iter().filter(|info| !pm_peers.contains(&info.node_id)) {
								let _ = connect_cm.do_connect_peer(
									peer_info.node_id,
									peer_info.address.clone(),
									).await;
							}
						}
				}
			}
		});

		// Regularly broadcast node announcements.
		let bcast_cm = Arc::clone(&self.channel_manager);
		let bcast_pm = Arc::clone(&self.peer_manager);
		let bcast_config = Arc::clone(&self.config);
		let bcast_store = Arc::clone(&self.kv_store);
		let bcast_logger = Arc::clone(&self.logger);
		let bcast_node_metrics = Arc::clone(&self.node_metrics);
		let mut stop_bcast = self.stop_sender.subscribe();
		let node_alias = self.config.node_alias.clone();
		let bcast_pq_excess_data = self.pq_node_announcement_excess_data();
		if may_announce_channel(&self.config).is_ok() {
			self.runtime.spawn_cancellable_background_task(async move {
				// We check every 30 secs whether our last broadcast is NODE_ANN_BCAST_INTERVAL away.
				#[cfg(not(test))]
				let mut interval = tokio::time::interval(Duration::from_secs(30));
				#[cfg(test)]
				let mut interval = tokio::time::interval(Duration::from_secs(5));
				loop {
					tokio::select! {
						_ = stop_bcast.changed() => {
							log_debug!(
								bcast_logger,
								"Stopping broadcasting node announcements.",
								);
							return;
						}
						_ = interval.tick() => {
							let skip_broadcast = match bcast_node_metrics.read().unwrap().latest_node_announcement_broadcast_timestamp {
								Some(latest_bcast_time_secs) => {
									// Skip if the time hasn't elapsed yet.
									let next_bcast_unix_time = SystemTime::UNIX_EPOCH + Duration::from_secs(latest_bcast_time_secs) + NODE_ANN_BCAST_INTERVAL;
									next_bcast_unix_time.elapsed().is_err()
								}
								None => {
									// Don't skip if we haven't broadcasted before.
									false
								}
							};

							if skip_broadcast {
								continue;
							}

							if !bcast_cm.list_channels().iter().any(|chan| chan.is_announced && chan.is_channel_ready) {
								// Skip if we don't have any public channels that are ready.
								continue;
							}

							if bcast_pm.list_peers().is_empty() {
								// Skip if we don't have any connected peers to gossip to.
								continue;
							}

							let addresses = if let Some(announcement_addresses) = bcast_config.announcement_addresses.clone() {
								announcement_addresses
							} else if let Some(listening_addresses) = bcast_config.listening_addresses.clone() {
								listening_addresses
							} else {
								debug_assert!(false, "We checked whether the node may announce, so listening addresses should always be set");
								continue;
							};

							if let Some(node_alias) = node_alias.as_ref() {
								if bcast_pq_excess_data.is_empty() {
									bcast_pm.broadcast_node_announcement(
										[0; 3],
										node_alias.0,
										addresses,
									);
								} else {
									bcast_pm.broadcast_node_announcement_with_excess_data(
										[0; 3],
										node_alias.0,
										addresses,
										bcast_pq_excess_data.clone(),
									);
								}

								let unix_time_secs_opt =
									SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
								{
									let mut locked_node_metrics = bcast_node_metrics.write().unwrap();
									locked_node_metrics.latest_node_announcement_broadcast_timestamp = unix_time_secs_opt;
									write_node_metrics(&*locked_node_metrics, Arc::clone(&bcast_store), Arc::clone(&bcast_logger))
										.unwrap_or_else(|e| {
											log_error!(bcast_logger, "Persistence failed: {}", e);
										});
								}
							} else {
								debug_assert!(false, "We checked whether the node may announce, so node alias should always be set");
								continue
							}
						}
					}
				}
			});
		}

		let stop_tx_bcast = self.stop_sender.subscribe();
		let chain_source = Arc::clone(&self.chain_source);
		self.runtime.spawn_cancellable_background_task(async move {
			chain_source.continuously_process_broadcast_queue(stop_tx_bcast).await
		});

		let bump_tx_event_handler = Arc::new(BumpTransactionEventHandler::new(
			Arc::clone(&self.tx_broadcaster),
			Arc::new(LdkWallet::new(Arc::clone(&self.wallet), Arc::clone(&self.logger))),
			Arc::clone(&self.keys_manager),
			Arc::clone(&self.logger),
		));

		let static_invoice_store = if let Some(AsyncPaymentsRole::Server) = self.async_payments_role
		{
			Some(StaticInvoiceStore::new(Arc::clone(&self.kv_store)))
		} else {
			None
		};

		let event_handler = Arc::new(EventHandler::new(
			Arc::clone(&self.event_queue),
			Arc::clone(&self.wallet),
			bump_tx_event_handler,
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.connection_manager),
			Arc::clone(&self.output_sweeper),
			Arc::clone(&self.network_graph),
			self.liquidity_source.clone(),
			Arc::clone(&self.payment_store),
			Arc::clone(&self.peer_store),
			Arc::clone(&self.closed_channel_store),
			static_invoice_store,
			Arc::clone(&self.onion_messenger),
			self.om_mailbox.clone(),
			Arc::clone(&self.runtime),
			Arc::clone(&self.logger),
			Arc::clone(&self.config),
		));

		// Setup background processing
		let background_persister = Arc::clone(&self.kv_store);
		let background_event_handler = Arc::clone(&event_handler);
		let background_chain_mon = Arc::clone(&self.chain_monitor);
		let background_chan_man = Arc::clone(&self.channel_manager);
		let background_gossip_sync = self.gossip_source.as_gossip_sync();
		let background_peer_man = Arc::clone(&self.peer_manager);
		let background_liquidity_man_opt =
			self.liquidity_source.as_ref().map(|ls| ls.liquidity_manager());
		let background_sweeper = Arc::clone(&self.output_sweeper);
		let background_onion_messenger = Arc::clone(&self.onion_messenger);
		let background_logger = Arc::clone(&self.logger);
		let background_error_logger = Arc::clone(&self.logger);
		let background_scorer = Arc::clone(&self.scorer);
		let stop_bp = self.background_processor_stop_sender.subscribe();
		let sleeper_logger = Arc::clone(&self.logger);
		let sleeper = move |d| {
			let mut stop = stop_bp.clone();
			let sleeper_logger = Arc::clone(&sleeper_logger);
			Box::pin(async move {
				tokio::select! {
					_ = stop.changed() => {
						log_debug!(
							sleeper_logger,
							"Stopping processing events.",
						);
						true
					}
					_ = tokio::time::sleep(d) => {
						false
					}
				}
			})
		};

		self.runtime.spawn_background_processor_task(async move {
			process_events_async(
				background_persister,
				|e| background_event_handler.handle_event(e),
				background_chain_mon,
				background_chan_man,
				Some(background_onion_messenger),
				background_gossip_sync,
				background_peer_man,
				background_liquidity_man_opt,
				Some(background_sweeper),
				background_logger,
				Some(background_scorer),
				sleeper,
				true,
				|| Some(SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap()),
			)
			.await
			.unwrap_or_else(|e| {
				log_error!(background_error_logger, "Failed to process events: {}", e);
				panic!("Failed to process events");
			});
		});

		if let Some(liquidity_source) = self.liquidity_source.as_ref() {
			let mut stop_liquidity_handler = self.stop_sender.subscribe();
			let liquidity_handler = Arc::clone(&liquidity_source);
			let liquidity_logger = Arc::clone(&self.logger);
			self.runtime.spawn_background_task(async move {
				loop {
					tokio::select! {
						_ = stop_liquidity_handler.changed() => {
							log_debug!(
								liquidity_logger,
								"Stopping processing liquidity events.",
							);
							return;
						}
						_ = liquidity_handler.handle_next_event() => {}
					}
				}
			});
		}

		log_info!(self.logger, "Startup complete.");
		*is_running_lock = true;
		Ok(())
	}

	/// Disconnects all peers, stops all running background tasks, and shuts down [`Node`].
	///
	/// After this returns most API methods will return [`Error::NotRunning`].
	pub fn stop(&self) -> Result<(), Error> {
		let mut is_running_lock = self.is_running.write().unwrap();
		if !*is_running_lock {
			return Err(Error::NotRunning);
		}

		log_info!(self.logger, "Shutting down LDK Node with node ID {}...", self.node_id());

		// Stop background tasks.
		self.stop_sender
			.send(())
			.map(|_| {
				log_trace!(self.logger, "Sent shutdown signal to background tasks.");
			})
			.unwrap_or_else(|e| {
				log_error!(
					self.logger,
					"Failed to send shutdown signal. This should never happen: {}",
					e
				);
				debug_assert!(false);
			});

		// Cancel cancellable background tasks
		self.runtime.abort_cancellable_background_tasks();

		// Disconnect all peers.
		self.peer_manager.disconnect_all_peers();
		log_debug!(self.logger, "Disconnected all network peers.");

		// Wait until non-cancellable background tasks (mod LDK's background processor) are done.
		self.runtime.wait_on_background_tasks();

		// Stop any runtime-dependant chain sources.
		self.chain_source.stop();
		log_debug!(self.logger, "Stopped chain sources.");

		// Stop the background processor.
		self.background_processor_stop_sender
			.send(())
			.map(|_| {
				log_trace!(self.logger, "Sent shutdown signal to background processor.");
			})
			.unwrap_or_else(|e| {
				log_error!(
					self.logger,
					"Failed to send shutdown signal. This should never happen: {}",
					e
				);
				debug_assert!(false);
			});

		// Finally, wait until background processing stopped, at least until a timeout is reached.
		self.runtime.wait_on_background_processor_task();

		#[cfg(tokio_unstable)]
		self.runtime.log_metrics();

		log_info!(self.logger, "Shutdown complete.");
		*is_running_lock = false;
		Ok(())
	}

	/// Returns the status of the [`Node`].
	pub fn status(&self) -> NodeStatus {
		let is_running = *self.is_running.read().unwrap();
		let current_best_block = self.channel_manager.current_best_block().into();
		let locked_node_metrics = self.node_metrics.read().unwrap();
		let latest_lightning_wallet_sync_timestamp =
			locked_node_metrics.latest_lightning_wallet_sync_timestamp;
		let latest_onchain_wallet_sync_timestamp =
			locked_node_metrics.latest_onchain_wallet_sync_timestamp;
		let latest_fee_rate_cache_update_timestamp =
			locked_node_metrics.latest_fee_rate_cache_update_timestamp;
		let latest_rgs_snapshot_timestamp =
			locked_node_metrics.latest_rgs_snapshot_timestamp.map(|val| val as u64);
		let latest_pathfinding_scores_sync_timestamp =
			locked_node_metrics.latest_pathfinding_scores_sync_timestamp;
		let latest_node_announcement_broadcast_timestamp =
			locked_node_metrics.latest_node_announcement_broadcast_timestamp;
		let latest_channel_monitor_archival_height =
			locked_node_metrics.latest_channel_monitor_archival_height;

		NodeStatus {
			is_running,
			current_best_block,
			latest_lightning_wallet_sync_timestamp,
			latest_onchain_wallet_sync_timestamp,
			latest_fee_rate_cache_update_timestamp,
			latest_rgs_snapshot_timestamp,
			latest_pathfinding_scores_sync_timestamp,
			latest_node_announcement_broadcast_timestamp,
			latest_channel_monitor_archival_height,
		}
	}

	/// Returns the config with which the [`Node`] was initialized.
	pub fn config(&self) -> Config {
		self.config.as_ref().clone()
	}

	/// Returns the next event in the event queue, if currently available.
	///
	/// Will return `Some(..)` if an event is available and `None` otherwise.
	///
	/// **Note:** this will always return the same event until handling is confirmed via [`Node::event_handled`].
	///
	/// **Caution:** Users must handle events as quickly as possible to prevent a large event backlog,
	/// which can increase the memory footprint of [`Node`].
	pub fn next_event(&self) -> Option<Event> {
		self.event_queue.next_event()
	}

	/// Returns the next event in the event queue.
	///
	/// Will asynchronously poll the event queue until the next event is ready.
	///
	/// **Note:** this will always return the same event until handling is confirmed via [`Node::event_handled`].
	///
	/// **Caution:** Users must handle events as quickly as possible to prevent a large event backlog,
	/// which can increase the memory footprint of [`Node`].
	pub async fn next_event_async(&self) -> Event {
		self.event_queue.next_event_async().await
	}

	/// Returns the next event in the event queue.
	///
	/// Will block the current thread until the next event is available.
	///
	/// **Note:** this will always return the same event until handling is confirmed via [`Node::event_handled`].
	///
	/// **Caution:** Users must handle events as quickly as possible to prevent a large event backlog,
	/// which can increase the memory footprint of [`Node`].
	pub fn wait_next_event(&self) -> Event {
		let fut = self.event_queue.next_event_async();
		// We use our runtime for the sync variant to ensure `tokio::task::block_in_place` is
		// always called if we'd ever hit this in an outer runtime context.
		self.runtime.block_on(fut)
	}

	/// Confirm the last retrieved event handled.
	///
	/// **Note:** This **MUST** be called after each event has been handled.
	pub fn event_handled(&self) -> Result<(), Error> {
		// We use our runtime for the sync variant to ensure `tokio::task::block_in_place` is
		// always called if we'd ever hit this in an outer runtime context.
		let fut = self.event_queue.event_handled();
		self.runtime.block_on(fut).map_err(|e| {
			log_error!(
				self.logger,
				"Couldn't mark event handled due to persistence failure: {}",
				e
			);
			e
		})
	}

	/// Returns our own node id
	pub fn node_id(&self) -> PublicKey {
		self.channel_manager.get_our_node_id()
	}

	/// Returns our own listening addresses.
	pub fn listening_addresses(&self) -> Option<Vec<SocketAddress>> {
		self.config.listening_addresses.clone()
	}

	/// Returns the addresses that the node will announce to the network.
	pub fn announcement_addresses(&self) -> Option<Vec<SocketAddress>> {
		self.config
			.announcement_addresses
			.clone()
			.or_else(|| self.config.listening_addresses.clone())
	}

	/// Returns our node alias.
	pub fn node_alias(&self) -> Option<NodeAlias> {
		self.config.node_alias
	}

	/// Returns the active Milestone M4 post-quantum P2P transport and onion routing configuration.
	pub fn pq_p2p_config(&self) -> PqP2pConfig {
		self.pq_p2p_config
	}

	/// Returns this node's 1,250-byte static `#3921` `ML-KEM-768 + P521packed` transport public
	/// key when post-quantum P2P is enabled on Signet (SHRINCSnet) or Regtest.
	///
	/// Returns `None` when running in classical-only mode.
	pub fn pq_mlkem_pubkey(&self) -> Option<Vec<u8>> {
		self.pq_transport_keypair.as_ref().map(|kp| kp.public_key_bytes().to_vec())
	}

	/// Returns this node's 32-byte `#3921` `transport_id` tagged hash
	/// (`H_tag("lightning/transport_id", transport_pk)`) when PQ P2P is enabled.
	pub fn pq_transport_id(&self) -> Option<Vec<u8>> {
		self.pq_transport_keypair.as_ref().map(|kp| kp.transport_id().to_vec())
	}

	/// Returns this node's 1,251-byte dedicated `#3473` `DHKEM-P521 + ML-KEM-768` PQ Sphinx onion
	/// public key (strictly separate from the BOLT 8 transport keypair per ADR-004).
	pub fn pq_onion_pubkey(&self) -> Option<Vec<u8>> {
		self.pq_onion_keypair.as_ref().map(|kp| kp.public_key_bytes())
	}

	/// Returns the canonical BigSize `node_announcement` TLV (`type = 65537`, 1,250 B) encoding
	/// this node's `#3921` hybrid transport public key for `UnsignedNodeAnnouncement::excess_data`.
	pub fn pq_node_announcement_tlv(&self) -> Option<Vec<u8>> {
		self.pq_transport_keypair
			.as_ref()
			.and_then(|kp| crate::pq::encode_pq_transport_node_tlv(&kp.public_key_bytes()).ok())
	}

	/// Returns the canonical BigSize `node_announcement` TLV (`type = 65543`, 1,251 B) encoding
	/// this node's dedicated `#3473` PQ Sphinx onion public key.
	pub fn pq_onion_node_announcement_tlv(&self) -> Option<Vec<u8>> {
		self.pq_onion_keypair
			.as_ref()
			.and_then(|kp| crate::pq::encode_pq_onion_node_tlv(&kp.public_key_bytes()).ok())
	}

	/// Returns this node's static `#3921` hybrid transport keypair when PQ P2P is enabled.
	#[cfg(not(feature = "uniffi"))]
	pub fn pq_transport_keypair(&self) -> Option<Arc<crate::pq::PqTransportKeypair>> {
		self.pq_transport_keypair.clone()
	}

	/// Returns this node's dedicated `#3473` PQ Sphinx onion keypair when PQ P2P/onion is enabled.
	#[cfg(not(feature = "uniffi"))]
	pub fn pq_onion_keypair(&self) -> Option<Arc<crate::pq::PqOnionKeypair>> {
		self.pq_onion_keypair.clone()
	}

	/// Returns `Some(true)` if the connected peer negotiated hybrid PQNoise (`0x01`) transport,
	/// `Some(false)` if it negotiated classical BOLT 8 (`0x00`), or `None` if not connected.
	pub fn peer_uses_pq_transport(&self, node_id: PublicKey) -> Option<bool> {
		self.peer_manager.peer_uses_pq_transport(&node_id)
	}

	/// Returns this node's live [`crate::pq::LocalPqChannelManager`] on Signet (SHRINCSnet) and
	/// Regtest when PQ channels or PQ P2P are enabled.
	#[cfg(not(feature = "uniffi"))]
	pub fn pq_channel_manager(&self) -> Option<Arc<crate::pq::LocalPqChannelManager>> {
		self.pq_channel_manager.clone()
	}

	/// Connects to a peer using `#3921` 4-act hybrid `ML-KEM-768 + P521packed` BOLT 8 (`0x01`)
	/// transport.
	///
	/// `transport_id_or_pk` may be either the peer's 32-byte `#3921` `transport_id` hash or its
	/// full 1,250-byte `ML-KEM-768 + P521packed` static public key (which is validated and hashed
	/// to the 32-byte `transport_id`).
	pub fn connect_pq(
		&self, node_id: PublicKey, transport_id_or_pk: Vec<u8>, address: SocketAddress,
	) -> Result<(), Error> {
		if !*self.is_running.read().unwrap() {
			return Err(Error::NotRunning);
		}
		if matches!(
			self.pq_p2p_config.transport_mode,
			crate::config::PqTransportMode::ClassicalOnly
		) {
			return self.connect(node_id, address, false);
		}
		let transport_id: [u8; crate::pq::TRANSPORT_ID_LEN] = match transport_id_or_pk.len() {
			crate::pq::TRANSPORT_ID_LEN => {
				transport_id_or_pk.try_into().map_err(|_| Error::InvalidPublicKey)?
			},
			crate::pq::HYBRID_TRANSPORT_PK_LEN => {
				let pk: [u8; crate::pq::HYBRID_TRANSPORT_PK_LEN] =
					transport_id_or_pk.try_into().map_err(|_| Error::InvalidPublicKey)?;
				crate::pq::validate_hybrid_transport_pk(&pk).map_err(|_| Error::InvalidPublicKey)?;
				crate::pq::transport_id_from_pubkey(&pk)
			},
			_ => return Err(Error::InvalidPublicKey),
		};
		self.runtime.block_on(
			self.connection_manager.do_connect_peer_pq(node_id, transport_id, address),
		)
	}

	/// Lists all active post-quantum P2MR channels tracked by [`Self::pq_channel_manager`].
	///
	/// Always returns an empty list on non-SHRINCSnet/non-Regtest networks.
	pub fn list_pq_channels(&self) -> Vec<PqChannelSummary> {
		self.pq_channel_manager
			.as_ref()
			.map(|mgr| mgr.list_channels().into_iter().map(Into::into).collect())
			.unwrap_or_default()
	}

	/// Returns `true` if the on-chain wallet can build a relay-valid BIP 431 TRUC v3 P2A
	/// anchor-bump child transaction (rejects post-restore stateless-only SHRINCS wallets
	/// whose `5,777 B` signatures exceed BIP 431's 4,000 WU child limit).
	pub fn can_bump_truc_p2a_anchors(&self) -> bool {
		let key_state = self.wallet.shrincs_key_state().ok().flatten();
		crate::pq::check_truc_p2a_anchor_bump_capability(self.wallet.p2mr_spend_path(), key_state)
			.is_ok()
	}

	/// Initiates a live post-quantum P2MR channel open (`33001`) to an already connected peer.
	///
	/// Strictly gated to Signet (SHRINCSnet) and Regtest where `pq_channel_manager` is enabled.
	pub fn open_pq_channel(
		&self, node_id: PublicKey, funding_satoshis: u64, push_msat: u64,
		preferred_type: Option<ChannelCryptoType>,
	) -> Result<lightning::ln::types::ChannelId, Error> {
		if !*self.is_running.read().unwrap() {
			return Err(Error::NotRunning);
		}
		let mgr = self.pq_channel_manager.as_ref().ok_or_else(|| Error::ChannelCreationFailed {
			message: "PQ channels are not enabled on this network".to_string(),
		})?;
		let key_state = self.wallet.shrincs_key_state().ok().flatten();
		crate::pq::check_truc_p2a_anchor_bump_capability(self.wallet.p2mr_spend_path(), key_state)
			.map_err(|msg| Error::ChannelCreationFailed { message: msg.to_string() })?;
		let policy_override = preferred_type.map(|ct| match ct {
			ChannelCryptoType::P2wsh | ChannelCryptoType::P2tr => {
				crate::pq::ChannelCryptoPolicy::ClassicalOnly
			},
			ChannelCryptoType::P2mrHashstoneTree => {
				crate::pq::ChannelCryptoPolicy::HashstonePreferred {
					preferred: lightning::types::features::ChannelCryptoType::P2mrHashstoneTree,
					allow_fallback_tiers: true,
					allow_classical_fallback: false,
				}
			},
			ChannelCryptoType::P2mrP521Tree => {
				crate::pq::ChannelCryptoPolicy::HashstonePreferred {
					preferred: lightning::types::features::ChannelCryptoType::P2mrP521Tree,
					allow_fallback_tiers: false,
					allow_classical_fallback: false,
				}
			},
		});
		let channel_id = {
			use lightning::sign::EntropySource;
			lightning::ln::types::ChannelId(self.keys_manager.get_secure_random_bytes())
		};
		mgr.initiate_channel(node_id, channel_id, funding_satoshis, push_msat, policy_override)
			.map_err(|e| Error::ChannelCreationFailed {
				message: format!("PQ channel open failed: {:?}", e),
			})?;
		self.peer_manager.process_events();
		Ok(channel_id)
	}

	/// Initiates cooperative closure of a live post-quantum P2MR channel (`33029`), optionally
	/// spending through the SHRINCS quantum-emergency fallback leaf on `HashstoneTree` channels.
	pub fn close_pq_channel(
		&self, channel_id: &lightning::ln::types::ChannelId,
		destination_address: &bitcoin::Address, fee_satoshis: u64, use_emergency_shrincs: bool,
	) -> Result<(), Error> {
		if !*self.is_running.read().unwrap() {
			return Err(Error::NotRunning);
		}
		let mgr = self.pq_channel_manager.as_ref().ok_or(Error::ChannelClosingFailed)?;
		mgr.close_channel(
			*channel_id,
			destination_address.script_pubkey(),
			fee_satoshis,
			use_emergency_shrincs,
		)
		.map_err(|_| Error::ChannelClosingFailed)?;
		self.peer_manager.process_events();
		Ok(())
	}

	/// Returns this node's dedicated 48-byte gossip SHRINCS public key when post-quantum
	/// P2P/gossip is enabled on Signet (SHRINCSnet) or Regtest.
	///
	/// Strictly isolated from on-chain P2MR wallet keys and channel funding keys. Returns `None`
	/// when running in classical-only mode.
	pub fn pq_gossip_pubkey(&self) -> Option<Vec<u8>> {
		self.pq_gossip_keypair.as_ref().map(|kp| kp.pubkey().to_vec())
	}

	/// Returns the canonical BigSize `node_announcement` TLV (`type = 65541`, 112-byte payload)
	/// binding this node's dedicated gossip SHRINCS public key to its secp256k1 `node_id`.
	///
	/// Returns `None` when post-quantum P2P/gossip is disabled.
	pub fn pq_gossip_node_tlv(&self) -> Option<Vec<u8>> {
		let kp = self.pq_gossip_keypair.as_ref()?;
		let node_sk = self.keys_manager.get_node_secret_key();
		let pk = kp.pubkey();
		let binding_sig = crate::pq::sign_shrincs_gossip_binding(&node_sk, &pk);
		crate::pq::encode_shrincs_gossip_node_tlv(&pk, &binding_sig).ok()
	}

	/// Builds the combined BOLT 1 `excess_data` TLV stream for outgoing `node_announcement`
	/// broadcasts in strictly ascending TLV type order (`65537` `#3921` hybrid transport pk,
	/// `65541` dedicated gossip SHRINCS key + binding signature, `65543` `#3473` PQ onion pk).
	/// Returns an empty `Vec` when PQ P2P/gossip is inactive.
	pub(crate) fn pq_node_announcement_excess_data(&self) -> Vec<u8> {
		let mut excess_data = Vec::new();
		if let Some(transport_tlv) = self.pq_node_announcement_tlv() {
			excess_data.extend_from_slice(&transport_tlv);
		}
		if let Some(gossip_tlv) = self.pq_gossip_node_tlv() {
			excess_data.extend_from_slice(&gossip_tlv);
		}
		if let Some(onion_tlv) = self.pq_onion_node_announcement_tlv() {
			excess_data.extend_from_slice(&onion_tlv);
		}
		excess_data
	}

	/// Returns this node's dedicated stateless gossip SHRINCS keypair when PQ P2P/gossip is
	/// enabled on Signet (SHRINCSnet) or Regtest.
	#[cfg(not(feature = "uniffi"))]
	pub fn pq_gossip_keypair(&self) -> Option<Arc<crate::pq::PqGossipKeypair>> {
		self.pq_gossip_keypair.clone()
	}

	/// Returns a payment handler allowing to create and pay [BOLT 11] invoices.
	///
	/// [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md
	#[cfg(not(feature = "uniffi"))]
	pub fn bolt11_payment(&self) -> Bolt11Payment {
		Bolt11Payment::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.connection_manager),
			self.liquidity_source.clone(),
			Arc::clone(&self.payment_store),
			Arc::clone(&self.peer_store),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.logger),
		)
	}

	/// Returns a payment handler allowing to create and pay [BOLT 11] invoices.
	///
	/// [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md
	#[cfg(feature = "uniffi")]
	pub fn bolt11_payment(&self) -> Arc<Bolt11Payment> {
		Arc::new(Bolt11Payment::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.connection_manager),
			self.liquidity_source.clone(),
			Arc::clone(&self.payment_store),
			Arc::clone(&self.peer_store),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.logger),
		))
	}

	/// Returns a payment handler allowing to create and pay [BOLT 12] offers and refunds.
	///
	/// [BOLT 12]: https://github.com/lightning/bolts/blob/master/12-offer-encoding.md
	#[cfg(not(feature = "uniffi"))]
	pub fn bolt12_payment(&self) -> Bolt12Payment {
		Bolt12Payment::new(
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.payment_store),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.logger),
			self.async_payments_role,
		)
	}

	/// Returns a payment handler allowing to create and pay [BOLT 12] offers and refunds.
	///
	/// [BOLT 12]: https://github.com/lightning/bolts/blob/master/12-offer-encoding.md
	#[cfg(feature = "uniffi")]
	pub fn bolt12_payment(&self) -> Arc<Bolt12Payment> {
		Arc::new(Bolt12Payment::new(
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.payment_store),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.logger),
			self.async_payments_role,
		))
	}

	/// Returns a payment handler allowing to send spontaneous ("keysend") payments.
	#[cfg(not(feature = "uniffi"))]
	pub fn spontaneous_payment(&self) -> SpontaneousPayment {
		SpontaneousPayment::new(
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.keys_manager),
			Arc::clone(&self.payment_store),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.logger),
		)
	}

	/// Returns a payment handler allowing to send spontaneous ("keysend") payments.
	#[cfg(feature = "uniffi")]
	pub fn spontaneous_payment(&self) -> Arc<SpontaneousPayment> {
		Arc::new(SpontaneousPayment::new(
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.keys_manager),
			Arc::clone(&self.payment_store),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.logger),
		))
	}

	/// Returns a payment handler allowing to send and receive on-chain payments.
	#[cfg(not(feature = "uniffi"))]
	pub fn onchain_payment(&self) -> OnchainPayment {
		OnchainPayment::new(
			Arc::clone(&self.wallet),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.logger),
		)
	}

	/// Returns a payment handler allowing to send and receive on-chain payments.
	#[cfg(feature = "uniffi")]
	pub fn onchain_payment(&self) -> Arc<OnchainPayment> {
		Arc::new(OnchainPayment::new(
			Arc::clone(&self.wallet),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.logger),
		))
	}

	/// Returns a payment handler allowing to create [BIP 21] URIs with an on-chain, [BOLT 11],
	/// and [BOLT 12] payment options.
	///
	/// [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md
	/// [BOLT 12]: https://github.com/lightning/bolts/blob/master/12-offer-encoding.md
	/// [BIP 21]: https://github.com/bitcoin/bips/blob/master/bip-0021.mediawiki
	#[cfg(not(feature = "uniffi"))]
	pub fn unified_qr_payment(&self) -> UnifiedQrPayment {
		UnifiedQrPayment::new(
			self.onchain_payment().into(),
			self.bolt11_payment().into(),
			self.bolt12_payment().into(),
			Arc::clone(&self.config),
			Arc::clone(&self.logger),
		)
	}

	/// Returns a payment handler allowing to create [BIP 21] URIs with an on-chain, [BOLT 11],
	/// and [BOLT 12] payment options.
	///
	/// [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md
	/// [BOLT 12]: https://github.com/lightning/bolts/blob/master/12-offer-encoding.md
	/// [BIP 21]: https://github.com/bitcoin/bips/blob/master/bip-0021.mediawiki
	#[cfg(feature = "uniffi")]
	pub fn unified_qr_payment(&self) -> Arc<UnifiedQrPayment> {
		Arc::new(UnifiedQrPayment::new(
			self.onchain_payment(),
			self.bolt11_payment(),
			self.bolt12_payment(),
			Arc::clone(&self.config),
			Arc::clone(&self.logger),
		))
	}

	/// Returns a liquidity handler allowing to request channels via the [bLIP-51 / LSPS1] protocol.
	///
	/// [bLIP-51 / LSPS1]: https://github.com/lightning/blips/blob/master/blip-0051.md
	#[cfg(not(feature = "uniffi"))]
	pub fn lsps1_liquidity(&self) -> LSPS1Liquidity {
		LSPS1Liquidity::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.wallet),
			Arc::clone(&self.connection_manager),
			self.liquidity_source.clone(),
			Arc::clone(&self.logger),
		)
	}

	/// Returns a liquidity handler allowing to request channels via the [bLIP-51 / LSPS1] protocol.
	///
	/// [bLIP-51 / LSPS1]: https://github.com/lightning/blips/blob/master/blip-0051.md
	#[cfg(feature = "uniffi")]
	pub fn lsps1_liquidity(&self) -> Arc<LSPS1Liquidity> {
		Arc::new(LSPS1Liquidity::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.wallet),
			Arc::clone(&self.connection_manager),
			self.liquidity_source.clone(),
			Arc::clone(&self.logger),
		))
	}

	/// Returns a liquidity handler allowing to extend channel leases via the [bLIP-57 / LSPS7]
	/// protocol.
	///
	/// [bLIP-57 / LSPS7]: https://github.com/lightning/blips/blob/master/blip-0057.md
	#[cfg(not(feature = "uniffi"))]
	pub fn lsps7_liquidity(&self) -> LSPS7Liquidity {
		LSPS7Liquidity::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.connection_manager),
			self.liquidity_source.clone(),
			Arc::clone(&self.logger),
		)
	}

	/// Returns a liquidity handler allowing to extend channel leases via the [bLIP-57 / LSPS7]
	/// protocol.
	///
	/// [bLIP-57 / LSPS7]: https://github.com/lightning/blips/blob/master/blip-0057.md
	#[cfg(feature = "uniffi")]
	pub fn lsps7_liquidity(&self) -> Arc<LSPS7Liquidity> {
		Arc::new(LSPS7Liquidity::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.connection_manager),
			self.liquidity_source.clone(),
			Arc::clone(&self.logger),
		))
	}

	/// Retrieve a list of known channels.
	pub fn list_channels(&self) -> Vec<ChannelDetails> {
		self.channel_manager.list_channels().into_iter().map(|c| c.into()).collect()
	}

	/// Retrieve a list of closed channels.
	pub fn list_closed_channels(&self) -> Vec<ClosedChannelDetails> {
		self.closed_channel_store.list_filter(|_| true)
	}

	/// Connect to a node on the peer-to-peer network.
	///
	/// If `persist` is set to `true`, we'll remember the peer and reconnect to it on restart.
	pub fn connect(
		&self, node_id: PublicKey, address: SocketAddress, persist: bool,
	) -> Result<(), Error> {
		if !*self.is_running.read().unwrap() {
			return Err(Error::NotRunning);
		}

		let peer_info = PeerInfo { node_id, address };

		let con_node_id = peer_info.node_id;
		let con_addr = peer_info.address.clone();
		let con_cm = Arc::clone(&self.connection_manager);

		// We need to use our main runtime here as a local runtime might not be around to poll
		// connection futures going forward.
		self.runtime.block_on(async move {
			con_cm.connect_peer_if_necessary(con_node_id, con_addr).await
		})?;

		log_info!(self.logger, "Connected to peer {}@{}. ", peer_info.node_id, peer_info.address);

		if persist {
			self.peer_store.add_peer(peer_info)?;
		}

		Ok(())
	}

	/// Disconnects the peer with the given node id.
	///
	/// Will also remove the peer from the peer store, i.e., after this has been called we won't
	/// try to reconnect on restart.
	pub fn disconnect(&self, counterparty_node_id: PublicKey) -> Result<(), Error> {
		if !*self.is_running.read().unwrap() {
			return Err(Error::NotRunning);
		}

		log_info!(self.logger, "Disconnecting peer {}..", counterparty_node_id);

		match self.peer_store.remove_peer(&counterparty_node_id) {
			Ok(()) => {},
			Err(e) => {
				log_error!(self.logger, "Failed to remove peer {}: {}", counterparty_node_id, e);
			},
		}

		self.peer_manager.disconnect_by_node_id(counterparty_node_id);
		Ok(())
	}

	fn open_channel_inner(
		&self, node_id: PublicKey, address: SocketAddress, channel_amount: FundingAmount,
		push_to_counterparty_msat: Option<u64>, channel_config: Option<ChannelConfig>,
		announce_for_forwarding: bool, utxos: Option<Vec<OutPoint>>,
	) -> Result<UserChannelId, Error> {
		if !*self.is_running.read().unwrap() {
			return Err(Error::NotRunning);
		}
		self.fee_estimator.ensure_estimates_available()?;

		let peer_info = PeerInfo { node_id, address };

		let con_node_id = peer_info.node_id;
		let con_addr = peer_info.address.clone();
		let con_cm = Arc::clone(&self.connection_manager);

		// We need to use our main runtime here as a local runtime might not be around to poll
		// connection futures going forward.
		self.runtime.block_on(async move {
			con_cm.connect_peer_if_necessary(con_node_id, con_addr).await
		})?;

		let init_features = self
			.peer_manager
			.peer_by_node_id(&node_id)
			.ok_or(Error::ConnectionFailed)?
			.init_features;
		let cur_anchor_reserve_sats =
			total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let new_channel_reserve_sats =
			new_channel_anchor_reserve_sats(&self.config, &init_features, &node_id);

		let user_channel_id: u128 = rand::rng().random();

		// Check funds availability after connection (includes anchor reserve and funding fee
		// calculation), and record the inputs for the funding transaction. Funding with all of
		// our funds still retains the anchor reserve, which we need to fee-bump our anchor
		// channels' transactions on force-close.
		let channel_amount_sats = self.wallet.check_funds_for_new_channel(
			user_channel_id,
			channel_amount,
			cur_anchor_reserve_sats,
			new_channel_reserve_sats,
			utxos.as_deref(),
		)?;
		if let FundingAmount::Max = channel_amount {
			log_info!(
				self.logger,
				"Estimated max channel funding amount: {}sats",
				channel_amount_sats
			);
		}

		let mut user_config = default_user_config(&self.config);
		user_config.channel_handshake_config.announce_for_forwarding = announce_for_forwarding;
		user_config.channel_config = (channel_config.unwrap_or_default()).clone().into();
		// We set the max inflight to 100% for private channels.
		// FIXME: LDK will default to this behavior soon, too, at which point we should drop this
		// manual override.
		if !announce_for_forwarding {
			user_config
				.channel_handshake_config
				.unannounced_channel_max_inbound_htlc_value_in_flight_percentage = 100;
		}

		let push_msat = push_to_counterparty_msat.unwrap_or(0);

		match self.channel_manager.create_channel(
			peer_info.node_id,
			channel_amount_sats,
			push_msat,
			user_channel_id,
			None,
			Some(user_config),
		) {
			Ok(_) => {
				log_info!(
					self.logger,
					"Initiated channel creation with peer {}. ",
					peer_info.node_id
				);
				// The channel is being created either way, so failing here would have a caller
				// that retries open a second one. Until a later call persists the peer, we just
				// won't reconnect to it.
				if let Err(e) = self.peer_store.add_peer(peer_info) {
					log_error!(self.logger, "Failed to persist peer {}: {}", node_id, e);
				}
				Ok(UserChannelId(user_channel_id))
			},
			Err(e) => {
				log_error!(self.logger, "Failed to initiate channel creation: {:?}", e);
				self.wallet.release_funding(user_channel_id);
				Err(Error::ChannelCreationFailed { message: format!("{:?}", e) })
			},
		}
	}

	/// Checks that a splice-in of `splice_amount_sats` at `funding_feerate_per_kw`, spending the
	/// inputs coin selection picked, leaves the anchor reserve of our confirmed funds, the only
	/// ones a splice spends. Outputs that cost more to spend than they hold at that feerate don't
	/// count toward it, as for channel opens. Fails with [`Error::InsufficientFunds`] otherwise.
	///
	/// The fee for our contribution is paid from the same on-chain funds as the amount, and coin
	/// selection doesn't keep the anchor reserve aside. As LDK negotiates the splice at exactly
	/// this feerate, the most it takes from our wallet is known before we start it.
	fn check_funds_for_splice_in(
		&self, selection: &SpliceInInputs, splice_amount_sats: u64, funding_feerate_per_kw: u32,
	) -> Result<(), Error> {
		let (inputs_sats, input_count) = (selection.inputs_sats, selection.inputs.len());
		let required_funds_sats = splice_in_max_wallet_spend_sats(
			inputs_sats,
			input_count,
			splice_amount_sats,
			funding_feerate_per_kw,
		);
		log_debug!(
			self.logger,
			"Splice-in takes at most {}sats from our on-chain wallet: {} inputs worth {}sats, splicing in {}sats at {} sat/kw",
			required_funds_sats,
			input_count,
			inputs_sats,
			splice_amount_sats,
			funding_feerate_per_kw,
		);
		let cur_anchor_reserve_sats =
			total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let available_funds_sats =
			selection.economical_confirmed_sats.saturating_sub(cur_anchor_reserve_sats);
		if required_funds_sats > available_funds_sats {
			log_error!(
				self.logger,
				"Unable to splice-in due to insufficient funds. Available: {}sats, Required: {}sats (including fees)",
				available_funds_sats,
				required_funds_sats,
			);
			return Err(Error::InsufficientFunds);
		}
		Ok(())
	}

	/// Connect to a node and open a new unannounced channel.
	///
	/// To open an announced channel, see [`Node::open_announced_channel`].
	///
	/// Disconnects and reconnects are handled automatically.
	///
	/// If `push_to_counterparty_msat` is set, the given value will be pushed (read: sent) to the
	/// channel counterparty on channel open. This can be useful to start out with the balance not
	/// entirely shifted to one side, therefore allowing to receive payments from the getgo.
	///
	/// If Anchor channels are enabled, this will ensure the configured
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`] is available and will be retained before
	/// opening the channel.
	///
	/// As the funding transaction's fee is paid from the same on-chain funds, `channel_amount_sats`
	/// can be at most what funding the channel with all of them would add at our fee estimate for
	/// channel funding, while retaining the anchor reserve. Otherwise, this fails with
	/// [`Error::InsufficientFunds`].
	///
	/// Returns [`Error::FeerateEstimationUpdateFailed`] if the node started without fee rate
	/// estimates and no fee rate update has succeeded since.
	///
	/// Returns a [`UserChannelId`] allowing to locally keep track of the channel.
	///
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`]: crate::config::AnchorChannelsConfig::per_channel_reserve_sats
	pub fn open_channel(
		&self, node_id: PublicKey, address: SocketAddress, channel_amount_sats: u64,
		push_to_counterparty_msat: Option<u64>, channel_config: Option<ChannelConfig>,
	) -> Result<UserChannelId, Error> {
		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Exact { amount_sats: channel_amount_sats },
			push_to_counterparty_msat,
			channel_config,
			false,
			None,
		)
	}

	/// Connect to a node and open a new announced channel.
	///
	/// This will return an error if the node has not been sufficiently configured to operate as a
	/// forwarding node that can properly announce its existence to the publip network graph, i.e.,
	/// [`Config::listening_addresses`] and [`Config::node_alias`] are unset.
	///
	/// To open an unannounced channel, see [`Node::open_channel`].
	///
	/// Disconnects and reconnects are handled automatically.
	///
	/// If `push_to_counterparty_msat` is set, the given value will be pushed (read: sent) to the
	/// channel counterparty on channel open. This can be useful to start out with the balance not
	/// entirely shifted to one side, therefore allowing to receive payments from the getgo.
	///
	/// If Anchor channels are enabled, this will ensure the configured
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`] is available and will be retained before
	/// opening the channel.
	///
	/// As the funding transaction's fee is paid from the same on-chain funds, `channel_amount_sats`
	/// can be at most what funding the channel with all of them would add at our fee estimate for
	/// channel funding, while retaining the anchor reserve. Otherwise, this fails with
	/// [`Error::InsufficientFunds`].
	///
	/// Returns [`Error::FeerateEstimationUpdateFailed`] if the node started without fee rate
	/// estimates and no fee rate update has succeeded since.
	///
	/// Returns a [`UserChannelId`] allowing to locally keep track of the channel.
	///
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`]: crate::config::AnchorChannelsConfig::per_channel_reserve_sats
	pub fn open_announced_channel(
		&self, node_id: PublicKey, address: SocketAddress, channel_amount_sats: u64,
		push_to_counterparty_msat: Option<u64>, channel_config: Option<ChannelConfig>,
	) -> Result<UserChannelId, Error> {
		if let Err(err) = may_announce_channel(&self.config) {
			log_error!(self.logger, "Failed to open announced channel as the node hasn't been sufficiently configured to act as a forwarding node: {}", err);
			return Err(Error::ChannelCreationFailed {
				message: format!("Node not configured for channel forwarding: {}", err),
			});
		}

		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Exact { amount_sats: channel_amount_sats },
			push_to_counterparty_msat,
			channel_config,
			true,
			None,
		)
	}

	/// Connect to a node and open a new unannounced channel using only the specified UTXOs
	/// for the funding transaction.
	///
	/// As the funding transaction's fee is paid from the same UTXOs, `channel_amount_sats` can be at
	/// most what funding the channel with all of them would add at our fee estimate for channel
	/// funding. It also can't exceed what funding it with all of our on-chain funds would add while
	/// retaining the anchor reserve. Otherwise, this fails with [`Error::InsufficientFunds`].
	///
	/// Returns [`Error::FeerateEstimationUpdateFailed`] if the node started without fee rate
	/// estimates and no fee rate update has succeeded since.
	pub fn open_channel_with_utxos(
		&self, node_id: PublicKey, address: SocketAddress, channel_amount_sats: u64,
		push_to_counterparty_msat: Option<u64>, channel_config: Option<ChannelConfig>,
		utxos: Vec<OutPoint>,
	) -> Result<UserChannelId, Error> {
		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Exact { amount_sats: channel_amount_sats },
			push_to_counterparty_msat,
			channel_config,
			false,
			Some(utxos),
		)
	}

	/// Connect to a node and open a new announced channel using only the specified UTXOs
	/// for the funding transaction.
	///
	/// As the funding transaction's fee is paid from the same UTXOs, `channel_amount_sats` can be at
	/// most what funding the channel with all of them would add at our fee estimate for channel
	/// funding. It also can't exceed what funding it with all of our on-chain funds would add while
	/// retaining the anchor reserve. Otherwise, this fails with [`Error::InsufficientFunds`].
	///
	/// Returns [`Error::FeerateEstimationUpdateFailed`] if the node started without fee rate
	/// estimates and no fee rate update has succeeded since.
	pub fn open_announced_channel_with_utxos(
		&self, node_id: PublicKey, address: SocketAddress, channel_amount_sats: u64,
		push_to_counterparty_msat: Option<u64>, channel_config: Option<ChannelConfig>,
		utxos: Vec<OutPoint>,
	) -> Result<UserChannelId, Error> {
		if let Err(err) = may_announce_channel(&self.config) {
			log_error!(self.logger, "Failed to open announced channel as the node hasn't been sufficiently configured to act as a forwarding node: {}", err);
			return Err(Error::ChannelCreationFailed {
				message: format!("Node not configured for channel forwarding: {}", err),
			});
		}

		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Exact { amount_sats: channel_amount_sats },
			push_to_counterparty_msat,
			channel_config,
			true,
			Some(utxos),
		)
	}

	/// Connect to a node and open a new unannounced channel, funding it with the maximum
	/// possible amount from the on-chain wallet.
	///
	/// If Anchor channels are enabled, the anchor reserve of our existing channels and of the new
	/// one is retained, as for the other opens.
	///
	/// Returns [`Error::FeerateEstimationUpdateFailed`] if the node started without fee rate
	/// estimates and no fee rate update has succeeded since.
	pub fn open_channel_fund_max(
		&self, node_id: PublicKey, address: SocketAddress, push_to_counterparty_msat: Option<u64>,
		channel_config: Option<ChannelConfig>, utxos: Option<Vec<OutPoint>>,
	) -> Result<UserChannelId, Error> {
		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Max,
			push_to_counterparty_msat,
			channel_config,
			false,
			utxos,
		)
	}

	/// Connect to a node and open a new announced channel, funding it with the maximum
	/// possible amount from the on-chain wallet.
	///
	/// If Anchor channels are enabled, the anchor reserve of our existing channels and of the new
	/// one is retained, as for the other opens.
	///
	/// Returns [`Error::FeerateEstimationUpdateFailed`] if the node started without fee rate
	/// estimates and no fee rate update has succeeded since.
	pub fn open_announced_channel_fund_max(
		&self, node_id: PublicKey, address: SocketAddress, push_to_counterparty_msat: Option<u64>,
		channel_config: Option<ChannelConfig>, utxos: Option<Vec<OutPoint>>,
	) -> Result<UserChannelId, Error> {
		if let Err(err) = may_announce_channel(&self.config) {
			log_error!(self.logger, "Failed to open announced channel as the node hasn't been sufficiently configured to act as a forwarding node: {}", err);
			return Err(Error::ChannelCreationFailed {
				message: format!("Node not configured for channel forwarding: {}", err),
			});
		}

		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Max,
			push_to_counterparty_msat,
			channel_config,
			true,
			utxos,
		)
	}

	/// Returns the feerate, in sat/kW, for a splice we initiate: `min_fee_rate` if set, raised to
	/// the 253 sat/kW floor if below it, otherwise our [`ConfirmationTarget::ChannelFunding`]
	/// estimate.
	///
	/// Returns [`Error::InvalidFeeRate`] if `min_fee_rate` is below 1 sat/vB (250 sat/kW).
	fn resolve_splice_fee_rate(&self, min_fee_rate: Option<FfiFeeRate>) -> Result<u32, Error> {
		if let Some(fee_rate) = maybe_map_fee_rate_opt(min_fee_rate) {
			return splice_fee_rate_per_kw(fee_rate).ok_or_else(|| {
				log_error!(
					self.logger,
					"Failed to splice channel: fee rate of {} sat/kwu is below {} sat/kwu or out of range",
					fee_rate.to_sat_per_kwu(),
					MIN_SPLICE_FEE_RATE.to_sat_per_kwu(),
				);
				Error::InvalidFeeRate
			});
		}
		self.fee_estimator.ensure_estimates_available()?;
		let fee_rate = self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding);
		Ok(fee_rate.to_sat_per_kwu().try_into().unwrap_or_else(|_| {
			let fallback_rate = get_fallback_rate_for_target(ConfirmationTarget::ChannelFunding);
			log_error!(
				self.logger,
				"Splice fee rate estimate of {} sat/kwu is out of range, using {} sat/kwu instead",
				fee_rate.to_sat_per_kwu(),
				fallback_rate
			);
			debug_assert!(false);
			fallback_rate
		}))
	}

	/// Add funds from the on-chain wallet into an existing channel.
	///
	/// This provides for increasing a channel's outbound liquidity without re-balancing or closing
	/// it. Once negotiation with the counterparty is complete, the channel remains operational
	/// while waiting for a new funding transaction to confirm.
	///
	/// If `min_fee_rate` is not set and the node started without fee rate estimates, this returns
	/// [`Error::FeerateEstimationUpdateFailed`] until a fee rate update succeeds.
	///
	/// If `min_fee_rate` is set, it will be used as the feerate for our contribution to the splice
	/// transaction instead of a feerate estimate retrieved from the configured chain source.
	/// Despite the name, it is the exact feerate: the splice is never negotiated at a higher one.
	/// As a splice can't be fee-bumped, a feerate below 253 sat/kW, the floor applied to our
	/// estimates, is raised to it, and one below 250 sat/kW (1 sat/vB) returns
	/// [`Error::InvalidFeeRate`].
	///
	/// The fee for our contribution is paid from the same on-chain funds as `splice_amount_sats`.
	/// Together, they must fit within our confirmed on-chain funds beyond the anchor reserve, or
	/// this fails with [`Error::InsufficientFunds`].
	///
	/// # Experimental API
	///
	/// This API is experimental. Currently, a splice-in will be marked as an outbound payment, but
	/// this classification may change in the future.
	pub fn splice_in(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		splice_amount_sats: u64, min_fee_rate: Option<FfiFeeRate>,
	) -> Result<(), Error> {
		if !*self.is_running.read().unwrap() {
			return Err(Error::NotRunning);
		}

		let funding_feerate_per_kw = self.resolve_splice_fee_rate(min_fee_rate)?;

		let open_channels =
			self.channel_manager.list_channels_with_counterparty(&counterparty_node_id);
		if let Some(channel_details) =
			open_channels.iter().find(|c| c.user_channel_id == user_channel_id.0)
		{
			let funding_txo = channel_details.funding_txo.ok_or_else(|| {
				log_error!(self.logger, "Failed to splice channel: channel not yet ready",);
				Error::ChannelSplicingFailed
			})?;

			let funding_output = channel_details.get_funding_output().ok_or_else(|| {
				log_error!(self.logger, "Failed to splice channel: channel not yet ready");
				Error::ChannelSplicingFailed
			})?;

			let shared_input = Input {
				outpoint: funding_txo.into_bitcoin_outpoint(),
				previous_utxo: funding_output.clone(),
				satisfaction_weight: EMPTY_SCRIPT_SIG_WEIGHT + FUNDING_TRANSACTION_WITNESS_WEIGHT,
			};

			// An amount this large can't be covered anyway, and adding it would overflow.
			let shared_output_value = shared_input
				.previous_utxo
				.value
				.checked_add(Amount::from_sat(splice_amount_sats))
				.ok_or_else(|| {
					log_error!(
						self.logger,
						"Unable to splice-in due to insufficient funds. Required: {}sats",
						splice_amount_sats
					);
					Error::InsufficientFunds
				})?;
			let shared_output = bitcoin::TxOut {
				value: shared_output_value,
				// will not actually be the exact same script pubkey after splice
				// but it is the same size and good enough for coin selection purposes
				script_pubkey: funding_output.script_pubkey.clone(),
			};

			let fee_rate = bitcoin::FeeRate::from_sat_per_kwu(u64::from(funding_feerate_per_kw));

			let selection = self
				.wallet
				.select_confirmed_utxos(
					user_channel_id.0,
					vec![shared_input],
					&[shared_output],
					fee_rate,
				)
				.map_err(|e| match e {
					Error::InsufficientFunds => {
						log_error!(
							self.logger,
							"Failed to splice channel: insufficient confirmed funds to splice in {}sats at {} sat/kwu",
							splice_amount_sats,
							funding_feerate_per_kw,
						);
						e
					},
					_ => {
						log_error!(self.logger, "Failed to splice channel: unable to select UTXOs");
						Error::ChannelSplicingFailed
					},
				})?;

			// The selected inputs are reserved for this splice from here on. If it isn't started,
			// they're released again.
			let selected_outpoints: Vec<OutPoint> =
				selection.inputs.iter().map(|input| input.outpoint()).collect();
			let start_splice = || -> Result<(), Error> {
				self.check_funds_for_splice_in(
					&selection,
					splice_amount_sats,
					funding_feerate_per_kw,
				)?;

				// insert channel's funding utxo into the wallet so we can later calculate fees
				// correctly when viewing this splice-in.
				self.wallet.insert_txo(funding_txo.into_bitcoin_outpoint(), funding_output)?;

				let change_address = selection
					.change_value_sats
					.map(|_| self.wallet.get_new_internal_address())
					.transpose()?;
				let change_output = change_address.as_ref().and_then(|addr| {
					selection.change_value_sats.map(|value_sats| bitcoin::TxOut {
						value: Amount::from_sat(value_sats),
						script_pubkey: addr.script_pubkey(),
					})
				});

				struct PreselectedSpliceCoinSelection {
					inputs: Vec<ConfirmedUtxo>,
					change_output: Option<bitcoin::TxOut>,
				}

				impl CoinSelectionSourceSync for PreselectedSpliceCoinSelection {
					fn select_confirmed_utxos(
						&self, _claim_id: Option<lightning::chain::ClaimId>,
						_must_spend: Vec<Input>, _must_pay_to: &[bitcoin::TxOut],
						_target_feerate_sat_per_1000_weight: u32, _max_tx_weight: u64,
					) -> Result<CoinSelection, ()> {
						Ok(CoinSelection {
							confirmed_utxos: self.inputs.clone(),
							change_output: self.change_output.clone(),
						})
					}

					fn sign_psbt(&self, _psbt: bitcoin::Psbt) -> Result<bitcoin::Transaction, ()> {
						Err(())
					}
				}

				let cancel_change_address = |change_address: &Option<Address>| {
					if let Some(addr) = change_address {
						let tx = bitcoin::Transaction {
							version: bitcoin::transaction::Version::TWO,
							lock_time: bitcoin::absolute::LockTime::ZERO,
							input: vec![],
							output: vec![bitcoin::TxOut {
								value: Amount::ZERO,
								script_pubkey: addr.script_pubkey(),
							}],
						};
						let _ = self.wallet.cancel_tx(&tx);
					}
				};

				let funding_template = self
					.channel_manager
					.splice_channel(&channel_details.channel_id, &counterparty_node_id)
					.map_err(|e| {
						log_error!(self.logger, "Failed to splice channel: {:?}", e);
						cancel_change_address(&change_address);
						Error::ChannelSplicingFailed
					})?;

				let coin_selection =
					PreselectedSpliceCoinSelection { inputs: selection.inputs, change_output };
				let contribution = funding_template
					.without_prior_contribution(fee_rate, fee_rate)
					.with_coin_selection_source_sync(coin_selection)
					.add_value(Amount::from_sat(splice_amount_sats))
					.and_then(|builder| builder.build())
					.map_err(|e| {
						log_error!(self.logger, "Failed to build splice contribution: {:?}", e);
						cancel_change_address(&change_address);
						match e {
							FundingContributionError::ManuallySelectedInputsInsufficient => {
								Error::InsufficientFunds
							},
							_ => Error::ChannelSplicingFailed,
						}
					})?;

				self.channel_manager
					.funding_contributed(
						&channel_details.channel_id,
						&counterparty_node_id,
						contribution,
						None,
					)
					.map_err(|e| {
						log_error!(self.logger, "Failed to splice channel: {:?}", e);
						cancel_change_address(&change_address);
						Error::ChannelSplicingFailed
					})
			};
			start_splice().map_err(|e| {
				self.wallet.release_splice_in_inputs(user_channel_id.0, &selected_outpoints);
				e
			})
		} else {
			log_error!(
				self.logger,
				"Channel not found for user_channel_id {} and counterparty {}",
				user_channel_id,
				counterparty_node_id
			);

			Err(Error::ChannelSplicingFailed)
		}
	}

	/// Remove funds from an existing channel, sending them to an on-chain address.
	///
	/// This provides for decreasing a channel's outbound liquidity without re-balancing or closing
	/// it. Once negotiation with the counterparty is complete, the channel remains operational
	/// while waiting for a new funding transaction to confirm.
	///
	/// If `min_fee_rate` is not set and the node started without fee rate estimates, this returns
	/// [`Error::FeerateEstimationUpdateFailed`] until a fee rate update succeeds.
	///
	/// If `min_fee_rate` is set, it will be used as the feerate for our contribution to the splice
	/// transaction instead of a feerate estimate retrieved from the configured chain source.
	/// Despite the name, it is the exact feerate: the splice is never negotiated at a higher one.
	/// As a splice can't be fee-bumped, a feerate below 253 sat/kW, the floor applied to our
	/// estimates, is raised to it, and one below 250 sat/kW (1 sat/vB) returns
	/// [`Error::InvalidFeeRate`].
	///
	/// The fee for our contribution is paid from our channel balance, on top of
	/// `splice_amount_sats`. If our outbound capacity can't cover both, this fails with
	/// [`Error::InsufficientFunds`].
	///
	/// # Experimental API
	///
	/// This API is experimental. Currently, a splice-out will be marked as an inbound payment if
	/// paid to an address associated with the on-chain wallet, but this classification may change
	/// in the future.
	pub fn splice_out(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey, address: &Address,
		splice_amount_sats: u64, min_fee_rate: Option<FfiFeeRate>,
	) -> Result<(), Error> {
		if !*self.is_running.read().unwrap() {
			return Err(Error::NotRunning);
		}

		let funding_feerate_per_kw = self.resolve_splice_fee_rate(min_fee_rate)?;

		let open_channels =
			self.channel_manager.list_channels_with_counterparty(&counterparty_node_id);
		if let Some(channel_details) =
			open_channels.iter().find(|c| c.user_channel_id == user_channel_id.0)
		{
			let output = bitcoin::TxOut {
				value: Amount::from_sat(splice_amount_sats),
				script_pubkey: address.script_pubkey(),
			};

			// The fee is paid from our channel balance, on top of the amount.
			let fee_sats = splice_out_fee_sats(&output, funding_feerate_per_kw);
			let required_msat = splice_amount_sats.saturating_add(fee_sats).saturating_mul(1_000);
			if required_msat > channel_details.outbound_capacity_msat {
				log_error!(
					self.logger,
					"Failed to splice channel: splice-out of {}sats plus a fee of {}sats exceeds outbound capacity of {}msat",
					splice_amount_sats,
					fee_sats,
					channel_details.outbound_capacity_msat,
				);
				return Err(Error::InsufficientFunds);
			}

			self.wallet.parse_and_validate_address(address)?;

			let funding_txo = channel_details.funding_txo.ok_or_else(|| {
				log_error!(self.logger, "Failed to splice channel: channel not yet ready",);
				Error::ChannelSplicingFailed
			})?;

			let funding_output = channel_details.get_funding_output().ok_or_else(|| {
				log_error!(self.logger, "Failed to splice channel: channel not yet ready");
				Error::ChannelSplicingFailed
			})?;

			self.wallet.insert_txo(funding_txo.into_bitcoin_outpoint(), funding_output)?;

			let fee_rate = bitcoin::FeeRate::from_sat_per_kwu(u64::from(funding_feerate_per_kw));
			let funding_template = self
				.channel_manager
				.splice_channel(&channel_details.channel_id, &counterparty_node_id)
				.map_err(|e| {
					log_error!(
						self.logger,
						"Failed to splice out {}sats at {} sat/kwu: {:?}",
						splice_amount_sats,
						funding_feerate_per_kw,
						e
					);
					Error::ChannelSplicingFailed
				})?;

			let contribution = funding_template
				.without_prior_contribution(fee_rate, fee_rate)
				.add_outputs(vec![output])
				.build()
				.map_err(|e| {
					log_error!(
						self.logger,
						"Failed to build splice-out contribution for {}sats at {} sat/kwu: {:?}",
						splice_amount_sats,
						funding_feerate_per_kw,
						e
					);
					Error::ChannelSplicingFailed
				})?;

			self.channel_manager
				.funding_contributed(
					&channel_details.channel_id,
					&counterparty_node_id,
					contribution,
					None,
				)
				.map_err(|e| {
					// LDK checks our balance net of the commitment fee against the post-splice
					// reserve, rather than our outbound capacity, so a splice-out at the limit can
					// still be refused here.
					log_error!(
						self.logger,
						"Failed to splice out {}sats at {} sat/kwu: {:?}",
						splice_amount_sats,
						funding_feerate_per_kw,
						e
					);
					Error::ChannelSplicingFailed
				})
		} else {
			log_error!(
				self.logger,
				"Channel not found for user_channel_id {} and counterparty {}",
				user_channel_id,
				counterparty_node_id
			);
			Err(Error::ChannelSplicingFailed)
		}
	}

	/// Manually sync the LDK and BDK wallets with the current chain state and update the fee rate
	/// cache.
	///
	/// **Note:** The wallets are regularly synced in the background if background syncing is enabled
	/// via [`EsploraSyncConfig::background_sync_config`]. Therefore, using this blocking sync method
	/// is almost always redundant when background syncing is enabled and should be avoided where possible.
	/// However, if background syncing is disabled (i.e., `background_sync_config` is set to `None`),
	/// this method must be called manually to keep wallets in sync with the chain state.
	///
	/// [`EsploraSyncConfig::background_sync_config`]: crate::config::EsploraSyncConfig::background_sync_config
	pub fn sync_wallets(&self) -> Result<(), Error> {
		if !*self.is_running.read().unwrap() {
			return Err(Error::NotRunning);
		}

		let chain_source = Arc::clone(&self.chain_source);
		let sync_wallet = Arc::clone(&self.wallet);
		let sync_cman = Arc::clone(&self.channel_manager);
		let sync_cmon = Arc::clone(&self.chain_monitor);
		let sync_sweeper = Arc::clone(&self.output_sweeper);
		self.runtime.block_on(async move {
			if chain_source.is_transaction_based() {
				chain_source.update_fee_rate_estimates().await?;
				chain_source
					.sync_lightning_wallet(sync_cman, sync_cmon, Arc::clone(&sync_sweeper))
					.await?;
				chain_source.sync_onchain_wallet(sync_wallet).await?;
			} else {
				chain_source.update_fee_rate_estimates().await?;
				chain_source
					.poll_and_update_listeners(
						sync_wallet,
						sync_cman,
						sync_cmon,
						Arc::clone(&sync_sweeper),
					)
					.await?;
			}
			let _ = sync_sweeper.regenerate_and_broadcast_spend_if_necessary().await;
			Ok(())
		})
	}

	/// Close a previously opened channel.
	///
	/// Will attempt to close a channel coopertively. If this fails, users might need to resort to
	/// [`Node::force_close_channel`].
	pub fn close_channel(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
	) -> Result<(), Error> {
		self.close_channel_internal(user_channel_id, counterparty_node_id, false, None)
	}

	/// Force-close a previously opened channel.
	///
	/// Will force-close the channel, potentially broadcasting our latest state. Note that in
	/// contrast to cooperative closure, force-closing will have the channel funds time-locked,
	/// i.e., they will only be available after the counterparty had time to contest our claim.
	/// Force-closing channels also more costly in terms of on-chain fees. So cooperative closure
	/// should always be preferred (and tried first).
	///
	/// Broadcasting the closing transactions will be omitted for Anchor channels if we trust the
	/// counterparty to broadcast for us (see [`AnchorChannelsConfig::trusted_peers_no_reserve`]
	/// for more information).
	///
	/// [`AnchorChannelsConfig::trusted_peers_no_reserve`]: crate::config::AnchorChannelsConfig::trusted_peers_no_reserve
	pub fn force_close_channel(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		reason: Option<String>,
	) -> Result<(), Error> {
		self.close_channel_internal(user_channel_id, counterparty_node_id, true, reason)
	}

	fn close_channel_internal(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey, force: bool,
		force_close_reason: Option<String>,
	) -> Result<(), Error> {
		debug_assert!(
			force_close_reason.is_none() || force,
			"Reason can only be set for force closures"
		);
		let open_channels: Vec<LdkChannelDetails> =
			self.channel_manager.list_channels_with_counterparty(&counterparty_node_id);
		if let Some(channel_details) =
			open_channels.iter().find(|c| c.user_channel_id == user_channel_id.0)
		{
			if force {
				self.channel_manager
					.force_close_broadcasting_latest_txn(
						&channel_details.channel_id,
						&counterparty_node_id,
						force_close_reason.unwrap_or_default(),
					)
					.map_err(|e| {
						log_error!(self.logger, "Failed to force-close channel: {:?}", e);
						Error::ChannelClosingFailed
					})?;
			} else {
				self.channel_manager
					.close_channel(&channel_details.channel_id, &counterparty_node_id)
					.map_err(|e| {
						log_error!(self.logger, "Failed to close channel: {:?}", e);
						Error::ChannelClosingFailed
					})?;
			}

			// Check if this was the last open channel, if so, forget the peer.
			if open_channels.len() == 1 {
				self.peer_store.remove_peer(&counterparty_node_id)?;
			}
		}

		Ok(())
	}

	/// Update the config for a previously opened channel.
	pub fn update_channel_config(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		channel_config: ChannelConfig,
	) -> Result<(), Error> {
		let open_channels: Vec<LdkChannelDetails> =
			self.channel_manager.list_channels_with_counterparty(&counterparty_node_id);
		if let Some(channel_details) =
			open_channels.iter().find(|c| c.user_channel_id == user_channel_id.0)
		{
			self.channel_manager
				.update_partial_channel_config(
					&counterparty_node_id,
					&[channel_details.channel_id],
					&channel_config.into(),
				)
				.map_err(|_| Error::ChannelConfigUpdateFailed)
		} else {
			Err(Error::ChannelConfigUpdateFailed)
		}
	}

	/// Retrieve the details of a specific payment with the given id.
	///
	/// Returns `Some` if the payment was known and `None` otherwise.
	pub fn payment(&self, payment_id: &PaymentId) -> Option<PaymentDetails> {
		self.payment_store.get(payment_id)
	}

	/// Remove the payment with the given id from the store.
	pub fn remove_payment(&self, payment_id: &PaymentId) -> Result<(), Error> {
		self.payment_store.remove(&payment_id)
	}

	/// Retrieves an overview of all known balances.
	pub fn list_balances(&self) -> BalanceDetails {
		let cur_anchor_reserve_sats =
			total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let (total_onchain_balance_sats, spendable_onchain_balance_sats) =
			self.wallet.get_balances(cur_anchor_reserve_sats).unwrap_or((0, 0));

		let total_anchor_channels_reserve_sats =
			std::cmp::min(cur_anchor_reserve_sats, total_onchain_balance_sats);

		let mut total_lightning_balance_sats = 0;
		let mut lightning_balances = Vec::new();
		for channel_id in self.chain_monitor.list_monitors() {
			match self.chain_monitor.get_monitor(channel_id) {
				Ok(monitor) => {
					let counterparty_node_id = monitor.get_counterparty_node_id();
					for ldk_balance in monitor.get_claimable_balances() {
						total_lightning_balance_sats += ldk_balance.claimable_amount_satoshis();
						lightning_balances.push(LightningBalance::from_ldk_balance(
							channel_id,
							counterparty_node_id,
							ldk_balance,
						));
					}
				},
				Err(()) => {
					continue;
				},
			}
		}

		let pending_balances_from_channel_closures = self
			.output_sweeper
			.tracked_spendable_outputs()
			.into_iter()
			.map(PendingSweepBalance::from_tracked_spendable_output)
			.collect();

		BalanceDetails {
			total_onchain_balance_sats,
			spendable_onchain_balance_sats,
			total_anchor_channels_reserve_sats,
			total_lightning_balance_sats,
			lightning_balances,
			pending_balances_from_channel_closures,
		}
	}

	/// Retrieves all payments that match the given predicate.
	///
	/// For example, you could retrieve all stored outbound payments as follows:
	/// ```
	/// # use ldk_node::Builder;
	/// # use ldk_node::config::Config;
	/// # use ldk_node::payment::PaymentDirection;
	/// # use ldk_node::bitcoin::Network;
	/// # use ldk_node::entropy::{generate_entropy_mnemonic, NodeEntropy};
	/// # use rand::distr::Alphanumeric;
	/// # use rand::{rng, Rng};
	/// # let mut config = Config::default();
	/// # config.network = Network::Regtest;
	/// # let mut temp_path = std::env::temp_dir();
	/// # let rand_dir: String = (0..7).map(|_| rng().sample(Alphanumeric) as char).collect();
	/// # temp_path.push(rand_dir);
	/// # config.storage_dir_path = temp_path.display().to_string();
	/// # let builder = Builder::from_config(config);
	/// # let mnemonic = generate_entropy_mnemonic(None);
	/// # let node_entropy = NodeEntropy::from_bip39_mnemonic(mnemonic, None);
	/// # let node = builder.build(node_entropy.into()).unwrap();
	/// node.list_payments_with_filter(|p| p.direction == PaymentDirection::Outbound);
	/// ```
	pub fn list_payments_with_filter<F: FnMut(&&PaymentDetails) -> bool>(
		&self, f: F,
	) -> Vec<PaymentDetails> {
		self.payment_store.list_filter(f)
	}

	/// Retrieves all payments.
	pub fn list_payments(&self) -> Vec<PaymentDetails> {
		self.payment_store.list_filter(|_| true)
	}

	/// Retrieves a list of known peers.
	pub fn list_peers(&self) -> Vec<PeerDetails> {
		let mut peers = Vec::new();

		// First add all connected peers, preferring to list the connected address if available.
		let connected_peers = self.peer_manager.list_peers();
		let connected_peers_len = connected_peers.len();
		for connected_peer in connected_peers {
			let node_id = connected_peer.counterparty_node_id;
			let stored_peer = self.peer_store.get_peer(&node_id);
			let stored_addr_opt = stored_peer.as_ref().map(|p| p.address.clone());
			let address = match (connected_peer.socket_address, stored_addr_opt) {
				(Some(con_addr), _) => con_addr,
				(None, Some(stored_addr)) => stored_addr,
				(None, None) => continue,
			};

			let is_persisted = stored_peer.is_some();
			let is_connected = true;
			let details = PeerDetails { node_id, address, is_persisted, is_connected };
			peers.push(details);
		}

		// Now add all known-but-offline peers, too.
		for p in self.peer_store.list_peers() {
			if peers.iter().take(connected_peers_len).any(|d| d.node_id == p.node_id) {
				continue;
			}

			let details = PeerDetails {
				node_id: p.node_id,
				address: p.address,
				is_persisted: true,
				is_connected: false,
			};

			peers.push(details);
		}

		peers
	}

	/// Returns a handler allowing to query the network graph.
	#[cfg(not(feature = "uniffi"))]
	pub fn network_graph(&self) -> NetworkGraph {
		NetworkGraph::new(Arc::clone(&self.network_graph))
	}

	/// Returns a handler allowing to query the network graph.
	#[cfg(feature = "uniffi")]
	pub fn network_graph(&self) -> Arc<NetworkGraph> {
		Arc::new(NetworkGraph::new(Arc::clone(&self.network_graph)))
	}

	/// Resets the network graph by clearing all channels and nodes, and resets the RGS
	/// sync timestamp so the next sync fetches the full snapshot.
	///
	/// This is useful for troubleshooting when the graph appears sparse or corrupted.
	/// After calling this, either restart the node or wait up to one hour for the
	/// background RGS sync to repopulate the graph.
	pub fn reset_network_graph(&self) -> Result<(), Error> {
		// Reset the in-memory RGS timestamp so the next background tick fetches from 0
		self.gossip_source.reset_rgs_timestamp();

		// Reset the persisted RGS timestamp
		{
			let mut locked_node_metrics = self.node_metrics.write().unwrap();
			locked_node_metrics.latest_rgs_snapshot_timestamp = None;
			write_node_metrics(
				&*locked_node_metrics,
				Arc::clone(&self.kv_store),
				Arc::clone(&self.logger),
			)
			.map_err(|e| {
				log_error!(self.logger, "Failed writing node metrics: {}", e);
				e
			})?;
		}

		// Clear the in-memory graph by marking all channels as stale.
		// Note: LDK's implementation returns early if current_time > u32::MAX,
		// so we pass u32::MAX to ensure all channels appear stale and get removed.
		self.network_graph.remove_stale_channels_and_tracking_with_time(u32::MAX as u64);

		Ok(())
	}

	/// Manually triggers an RGS gossip snapshot update and returns the new sync timestamp.
	///
	/// This is useful after calling [`reset_network_graph`] to immediately repopulate
	/// the graph without waiting for the background sync interval.
	///
	/// [`reset_network_graph`]: Self::reset_network_graph
	pub fn update_rgs_snapshot(&self) -> Result<u32, Error> {
		self.runtime.block_on(async { self.gossip_source.update_rgs_snapshot().await })
	}

	/// Creates a digital ECDSA signature of a message with the node’s secret key.
	///
	/// A receiver knowing the corresponding `PublicKey` (e.g. the node’s id) and the message
	/// can be sure that the signature was generated by the caller.
	/// Signatures are EC recoverable, meaning that given the message and the
	/// signature the `PublicKey` of the signer can be extracted.
	pub fn sign_message(&self, msg: &[u8]) -> Result<String, Error> {
		self.keys_manager.sign_message(msg).map_err(|()| Error::MessageSigningFailed)
	}

	/// Verifies that the given ECDSA signature was created for the given message with the
	/// secret key corresponding to the given public key.
	pub fn verify_signature(&self, msg: &[u8], sig: &str, pkey: &PublicKey) -> bool {
		self.keys_manager.verify_signature(msg, sig, pkey)
	}

	/// Exports the current state of the scorer. The result can be shared with and merged by light nodes that only have
	/// a limited view of the network.
	pub fn export_pathfinding_scores(&self) -> Result<Vec<u8>, Error> {
		KVStoreSync::read(
			&*self.kv_store,
			lightning::util::persist::SCORER_PERSISTENCE_PRIMARY_NAMESPACE,
			lightning::util::persist::SCORER_PERSISTENCE_SECONDARY_NAMESPACE,
			lightning::util::persist::SCORER_PERSISTENCE_KEY,
		)
		.map_err(|e| {
			log_error!(
				self.logger,
				"Failed to access store while exporting pathfinding scores: {}",
				e
			);
			Error::PersistenceFailed
		})
	}

	/// Scans for funds from counterparty force-closed channels and creates a sweep transaction.
	///
	/// This method derives all possible payment scripts from the node's seed, queries the
	/// Esplora server for UTXOs matching those scripts, and builds a signed transaction
	/// sweeping all found funds to the given `sweep_address`.
	///
	/// Returns the hex-encoded signed transaction, which can then be broadcast.
	///
	/// Only works with Esplora chain source. Requires the node to have been started with
	/// `v2_remote_key_derivation` enabled (which is the default in ldk-node).
	pub fn sweep_remote_closed_outputs(
		&self, sweep_address: &str, fee_rate_sats_per_vbyte: u64, sleep_seconds: u64,
	) -> Result<String, Error> {
		use bitcoin::consensus::encode::serialize_hex;
		use bitcoin::hashes::Hash;
		use bitcoin::sighash::SighashCache;
		use bitcoin::transaction::Version;
		use bitcoin::{EcdsaSighashType, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
		use lightning::ln::chan_utils::get_to_countersigner_keyed_anchor_redeemscript;

		let sweep_addr = sweep_address
			.parse::<Address<bitcoin::address::NetworkUnchecked>>()
			.map_err(|_| {
				log_error!(self.logger, "Invalid sweep address: {}", sweep_address);
				Error::InvalidAddress
			})?
			.require_network(self.config.network)
			.map_err(|_| {
				log_error!(
					self.logger,
					"Sweep address does not match configured network: {}",
					sweep_address
				);
				Error::InvalidAddress
			})?;

		// Get all possible scripts with their signing keys
		let spks_with_keys =
			self.keys_manager.possible_v2_counterparty_closed_balance_spks_with_keys();

		// Build a map from script -> signing key for quick lookup
		let script_to_key: std::collections::HashMap<ScriptBuf, bitcoin::secp256k1::SecretKey> =
			spks_with_keys.into_iter().collect();

		let chain_source = Arc::clone(&self.chain_source);

		log_info!(
			self.logger,
			"Scanning {} scripts for counterparty force-closed UTXOs",
			script_to_key.len()
		);

		let logger = Arc::clone(&self.logger);

		// Query Esplora for UTXOs matching our scripts
		let found_utxos: Vec<(esplora_client::Utxo, ScriptBuf, bitcoin::secp256k1::SecretKey)> =
			self.runtime.block_on(async {
				let mut results = Vec::new();
				let scripts: Vec<_> = script_to_key.keys().cloned().collect();
				let mut scanned = 0u64;
				let mut errors = 0u64;

				// Process in batches of 20 for concurrency
				for chunk in scripts.chunks(20) {
					let mut join_set = tokio::task::JoinSet::new();
					for script in chunk {
						let cs = Arc::clone(&chain_source);
						let s = script.clone();
						join_set.spawn(async move {
							let utxos = cs.get_scripthash_utxos(&s).await;
							(s, utxos)
						});
					}

					while let Some(result) = join_set.join_next().await {
						scanned += 1;
						match result {
							Ok((script, Ok(utxos))) => {
								for utxo in utxos {
									if let Some(key) = script_to_key.get(&script) {
										log_info!(
											logger,
											"Found UTXO: txid={} vout={} value={}",
											utxo.txid,
											utxo.vout,
											utxo.value
										);
										results.push((utxo, script.clone(), *key));
									}
								}
							},
							Ok((_script, Err(e))) => {
								errors += 1;
								if errors <= 3 {
									log_error!(logger, "Esplora scripthash query failed: {}", e);
								}
							},
							Err(e) => {
								errors += 1;
								if errors <= 3 {
									log_error!(logger, "Task join error: {}", e);
								}
							},
						}
					}

					// Sleep between batches to avoid rate limiting by the Esplora server
					if sleep_seconds > 0 {
						tokio::time::sleep(Duration::from_secs(sleep_seconds)).await;
					}
				}

				log_info!(
					logger,
					"Scan complete: checked {} scripts, {} errors, {} UTXOs found",
					scanned,
					errors,
					results.len()
				);
				results
			});

		if found_utxos.is_empty() {
			log_info!(self.logger, "No recoverable funds found for sweep_remote_closed");
			return Err(Error::InsufficientFunds);
		}

		log_info!(
			self.logger,
			"Found {} UTXOs to sweep from counterparty force-closed channels",
			found_utxos.len()
		);

		// Build the transaction
		let secp = bitcoin::secp256k1::Secp256k1::new();

		let mut tx_ins = Vec::new();
		let mut total_value = Amount::ZERO;

		for (utxo, _script, _key) in &found_utxos {
			tx_ins.push(TxIn {
				previous_output: bitcoin::OutPoint { txid: utxo.txid, vout: utxo.vout },
				script_sig: bitcoin::ScriptBuf::new(),
				sequence: Sequence(1), // CSV 1 for anchor outputs, also fine for P2WPKH
				witness: Witness::default(),
			});
			total_value += utxo.value;
		}

		// Calculate fee: estimate witness size
		// P2WPKH input witness: ~107 vbytes (1 sig + 1 pubkey)
		// P2WSH anchor input witness: ~115 vbytes (1 sig + witness script)
		// For simplicity, use a conservative estimate
		let estimated_weight = 40u64 // base tx overhead (version + locktime + marker + flag)
			+ (tx_ins.len() as u64) * 41 // input without witness (outpoint + sequence + script_sig len)
			+ 31 // single output (value + script_pubkey)
			+ (tx_ins.len() as u64) * 112; // witness per input (conservative)
		let estimated_vbytes = (estimated_weight + 3) / 4;
		let fee = Amount::from_sat(estimated_vbytes * fee_rate_sats_per_vbyte);

		if total_value <= fee {
			log_error!(
				self.logger,
				"Total UTXO value ({}) is less than or equal to estimated fee ({})",
				total_value,
				fee
			);
			return Err(Error::InsufficientFunds);
		}

		let tx_out = TxOut { value: total_value - fee, script_pubkey: sweep_addr.script_pubkey() };

		let mut tx = Transaction {
			version: Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: tx_ins,
			output: vec![tx_out],
		};

		// Sign each input
		for (idx, (utxo, script, key)) in found_utxos.iter().enumerate() {
			let pubkey = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, key);

			// Determine if this is P2WPKH or P2WSH (anchor)
			let wpkh_script = ScriptBuf::new_p2wpkh(&WPubkeyHash::hash(&pubkey.serialize()));

			if *script == wpkh_script {
				// P2WPKH signing
				let mut sighash_cache = SighashCache::new(&tx);
				let sighash = sighash_cache
					.p2wpkh_signature_hash(
						idx,
						&ScriptBuf::new_p2wpkh(&WPubkeyHash::hash(&pubkey.serialize())),
						utxo.value,
						EcdsaSighashType::All,
					)
					.map_err(|e| {
						log_error!(self.logger, "Failed to compute sighash: {:?}", e);
						Error::WalletOperationFailed
					})?;

				let msg = bitcoin::secp256k1::Message::from_digest(sighash.to_byte_array());
				let sig = secp.sign_ecdsa(&msg, key);

				let mut sig_bytes = sig.serialize_der().to_vec();
				sig_bytes.push(EcdsaSighashType::All as u8);

				tx.input[idx].witness = Witness::new();
				tx.input[idx].witness.push(sig_bytes);
				tx.input[idx].witness.push(pubkey.serialize().to_vec());
			} else {
				// P2WSH anchor output signing
				let witness_script = get_to_countersigner_keyed_anchor_redeemscript(&pubkey);

				let mut sighash_cache = SighashCache::new(&tx);
				let sighash = sighash_cache
					.p2wsh_signature_hash(idx, &witness_script, utxo.value, EcdsaSighashType::All)
					.map_err(|e| {
						log_error!(self.logger, "Failed to compute sighash: {:?}", e);
						Error::WalletOperationFailed
					})?;

				let msg = bitcoin::secp256k1::Message::from_digest(sighash.to_byte_array());
				let sig = secp.sign_ecdsa(&msg, key);

				let mut sig_bytes = sig.serialize_der().to_vec();
				sig_bytes.push(EcdsaSighashType::All as u8);

				tx.input[idx].witness = Witness::new();
				tx.input[idx].witness.push(sig_bytes);
				tx.input[idx].witness.push(witness_script.to_bytes());
			}
		}

		let tx_hex = serialize_hex(&tx);
		log_info!(
			self.logger,
			"Created sweep transaction with {} inputs, total value: {}, fee: {}",
			tx.input.len(),
			total_value,
			fee
		);

		Ok(tx_hex)
	}
}

impl Drop for Node {
	fn drop(&mut self) {
		let _ = self.stop();
	}
}

/// Details of a known block as returned by [`Node::status`].
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct BestBlock {
	/// The block's hash.
	pub block_hash: bitcoin::BlockHash,
	/// The block's height.
	pub height: u32,
}

impl From<BlockLocator> for BestBlock {
	fn from(locator: BlockLocator) -> Self {
		Self { block_hash: locator.block_hash, height: locator.height }
	}
}

/// Represents the status of the [`Node`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeStatus {
	/// Indicates whether the [`Node`] is running.
	pub is_running: bool,
	/// The best block to which our Lightning wallet is currently synced.
	pub current_best_block: BestBlock,
	/// The timestamp, in seconds since start of the UNIX epoch, when we last successfully synced
	/// our Lightning wallet to the chain tip.
	///
	/// Will be `None` if the wallet hasn't been synced yet.
	pub latest_lightning_wallet_sync_timestamp: Option<u64>,
	/// The timestamp, in seconds since start of the UNIX epoch, when we last successfully synced
	/// our on-chain wallet to the chain tip.
	///
	/// Will be `None` if the wallet hasn't been synced yet.
	pub latest_onchain_wallet_sync_timestamp: Option<u64>,
	/// The timestamp, in seconds since start of the UNIX epoch, when we last successfully update
	/// our fee rate cache.
	///
	/// Will be `None` if the cache hasn't been updated yet.
	pub latest_fee_rate_cache_update_timestamp: Option<u64>,
	/// The timestamp, in seconds since start of the UNIX epoch, when the last rapid gossip sync
	/// (RGS) snapshot we successfully applied was generated.
	///
	/// Will be `None` if RGS isn't configured or the snapshot hasn't been updated yet.
	pub latest_rgs_snapshot_timestamp: Option<u64>,
	/// The timestamp, in seconds since start of the UNIX epoch, when we last successfully merged external scores.
	pub latest_pathfinding_scores_sync_timestamp: Option<u64>,
	/// The timestamp, in seconds since start of the UNIX epoch, when we last broadcasted a node
	/// announcement.
	///
	/// Will be `None` if we have no public channels or we haven't broadcasted yet.
	pub latest_node_announcement_broadcast_timestamp: Option<u64>,
	/// The block height when we last archived closed channel monitor data.
	///
	/// Will be `None` if we haven't archived any monitors of closed channels yet.
	pub latest_channel_monitor_archival_height: Option<u32>,
}

/// Status fields that are persisted across restarts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NodeMetrics {
	latest_lightning_wallet_sync_timestamp: Option<u64>,
	latest_onchain_wallet_sync_timestamp: Option<u64>,
	latest_fee_rate_cache_update_timestamp: Option<u64>,
	latest_rgs_snapshot_timestamp: Option<u32>,
	latest_pathfinding_scores_sync_timestamp: Option<u64>,
	latest_node_announcement_broadcast_timestamp: Option<u64>,
	latest_channel_monitor_archival_height: Option<u32>,
	// The fee rate estimates of the latest successful update, used to seed the cache on startup.
	latest_fee_rate_cache: Vec<fee_estimator::PersistedFeeRate>,
}

impl Default for NodeMetrics {
	fn default() -> Self {
		Self {
			latest_lightning_wallet_sync_timestamp: None,
			latest_onchain_wallet_sync_timestamp: None,
			latest_fee_rate_cache_update_timestamp: None,
			latest_rgs_snapshot_timestamp: None,
			latest_pathfinding_scores_sync_timestamp: None,
			latest_node_announcement_broadcast_timestamp: None,
			latest_channel_monitor_archival_height: None,
			latest_fee_rate_cache: Vec::new(),
		}
	}
}

impl_writeable_tlv_based!(NodeMetrics, {
	(0, latest_lightning_wallet_sync_timestamp, option),
	(1, latest_pathfinding_scores_sync_timestamp, option),
	(2, latest_onchain_wallet_sync_timestamp, option),
	(4, latest_fee_rate_cache_update_timestamp, option),
	(5, latest_fee_rate_cache, optional_vec),
	(6, latest_rgs_snapshot_timestamp, option),
	(8, latest_node_announcement_broadcast_timestamp, option),
	(10, latest_channel_monitor_archival_height, option),
});

/// The amount to fund a new channel with.
#[derive(Clone, Copy)]
pub(crate) enum FundingAmount {
	/// Exactly `amount_sats`.
	Exact { amount_sats: u64 },
	/// The most our on-chain funds, or the given UTXOs, can fund while retaining the anchor
	/// reserve.
	Max,
}

/// Returns the anchor reserve we retain for a new channel with `peer_node_id`, which supports the
/// features in `init_features`.
pub(crate) fn new_channel_anchor_reserve_sats(
	config: &Config, init_features: &InitFeatures, peer_node_id: &PublicKey,
) -> u64 {
	config.anchor_channels_config.as_ref().map_or(0, |c| {
		if init_features.supports_anchors_zero_fee_htlc_tx()
			&& !c.trusted_peers_no_reserve.contains(peer_node_id)
		{
			c.per_channel_reserve_sats
		} else {
			0
		}
	})
}

pub(crate) fn total_anchor_channels_reserve_sats(
	channel_manager: &ChannelManager, config: &Config,
) -> u64 {
	config.anchor_channels_config.as_ref().map_or(0, |anchor_channels_config| {
		channel_manager
			.list_channels()
			.into_iter()
			.filter(|c| {
				!anchor_channels_config.trusted_peers_no_reserve.contains(&c.counterparty.node_id)
					&& c.channel_shutdown_state
						.map_or(true, |s| s != ChannelShutdownState::ShutdownComplete)
					&& c.channel_type
						.as_ref()
						.map_or(true, |t| t.requires_anchors_zero_fee_htlc_tx())
			})
			.count() as u64
			* anchor_channels_config.per_channel_reserve_sats
	})
}

#[cfg(test)]
mod tests {
	use std::collections::HashMap;

	use bitcoin::FeeRate;
	use lightning::chain::chaininterface::ConfirmationTarget as LdkConfirmationTarget;
	use lightning::util::ser::{Readable, Writeable};

	use super::*;

	#[test]
	fn node_metrics_persist_the_fee_rate_cache() {
		let estimator = OnchainFeeEstimator::new();
		let mut update = HashMap::new();
		update.insert(
			LdkConfirmationTarget::AnchorChannelFee.into(),
			FeeRate::from_sat_per_kwu(2500),
		);
		update.insert(ConfirmationTarget::ChannelFunding, FeeRate::from_sat_per_kwu(1500));
		estimator.set_fee_rate_cache(update);

		let mut metrics = NodeMetrics::default();
		metrics.latest_fee_rate_cache_update_timestamp = Some(1_700_000_000);
		metrics.latest_fee_rate_cache = estimator.fee_rate_cache_snapshot();
		assert_eq!(metrics.latest_fee_rate_cache.len(), 2);

		let read = NodeMetrics::read(&mut &metrics.encode()[..]).unwrap();
		assert_eq!(read, metrics);

		let restarted = OnchainFeeEstimator::new();
		restarted.seed_fee_rate_cache(&read.latest_fee_rate_cache);
		assert_eq!(
			restarted.estimate_fee_rate(LdkConfirmationTarget::AnchorChannelFee.into()),
			FeeRate::from_sat_per_kwu(2500)
		);
	}

	#[test]
	fn node_metrics_without_a_fee_rate_cache_still_read() {
		// Metrics written before the cache was persisted carry no such field, which is also how
		// an empty cache is written.
		let mut metrics = NodeMetrics::default();
		metrics.latest_fee_rate_cache_update_timestamp = Some(1_700_000_000);
		let encoded = metrics.encode();

		let mut with_cache = metrics.clone();
		let estimator = OnchainFeeEstimator::new();
		let mut update = HashMap::new();
		update.insert(ConfirmationTarget::OnchainPayment, FeeRate::from_sat_per_kwu(2500));
		estimator.set_fee_rate_cache(update);
		with_cache.latest_fee_rate_cache = estimator.fee_rate_cache_snapshot();
		assert!(with_cache.encode().len() > encoded.len());

		let read = NodeMetrics::read(&mut &encoded[..]).unwrap();
		assert!(read.latest_fee_rate_cache.is_empty());
		assert_eq!(read.latest_fee_rate_cache_update_timestamp, Some(1_700_000_000));
	}
}
