// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::HashMap;
use std::convert::TryInto;
use std::default::Default;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, Once, RwLock};
use std::time::SystemTime;
use std::{fmt, fs};

use bdk_wallet::descriptor::IntoWalletDescriptor;
use bdk_wallet::miniscript::descriptor::KeyMapWrapper;
use bdk_wallet::shrincs::StateStore as ShrincsStateStoreTrait;
use bdk_wallet::template::Bip84;
use bdk_wallet::{KeychainKind, Wallet as BdkWallet};
use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv, Xpub};
use bitcoin::key::Secp256k1;
use bitcoin::secp256k1::PublicKey;
use bitcoin::Network;
use lightning::chain::{chainmonitor, BlockLocator, Watch};
use lightning::io::Cursor;
use lightning::ln::channelmanager::{self, ChainParameters, ChannelManagerReadArgs};
use lightning::ln::msgs::{RoutingMessageHandler, SocketAddress};
use lightning::ln::peer_handler::{IgnoringMessageHandler, MessageHandler};
use lightning::log_trace;
use lightning::routing::gossip::NodeAlias;
use lightning::routing::router::DefaultRouter;
use lightning::routing::scoring::{
	CombinedScorer, ProbabilisticScorer, ProbabilisticScoringDecayParameters,
	ProbabilisticScoringFeeParameters,
};
use lightning::sign::{EntropySource, NodeSigner};
use lightning::util::persist::{
	KVStoreSync, CHANNEL_MANAGER_PERSISTENCE_KEY, CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
	CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
};
use lightning::util::ser::ReadableArgs;
use lightning::util::sweep::OutputSweeper;
use lightning_persister::fs_store::v1::FilesystemStore;
use vss_client::headers::VssHeaderProvider;

use crate::chain::ChainSource;
use crate::config::{
	default_user_config, may_announce_channel, AnnounceError, AsyncPaymentsRole,
	BitcoindRestClientConfig, Config, ElectrumSyncConfig, EsploraSyncConfig, P2mrDescriptorPolicy,
	P2mrSpendPath, P2mrWalletConfig, PqP2pConfig, DEFAULT_ESPLORA_SERVER_URL, DEFAULT_LOG_FILENAME,
	DEFAULT_LOG_LEVEL, MAX_SHRINCS_TREE_DEPTH,
};
use crate::connection::ConnectionManager;
use crate::entropy::NodeEntropy;
use crate::event::EventQueue;
use crate::fee_estimator::OnchainFeeEstimator;
use crate::gossip::GossipSource;
use crate::io::sqlite_store::SqliteStore;
use crate::io::utils::{
	read_external_pathfinding_scores_from_cache, read_node_metrics, write_node_metrics,
};
use crate::io::vss_store::VssStoreBuilder;
use crate::io::{
	self, CLOSED_CHANNEL_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
	CLOSED_CHANNEL_INFO_PERSISTENCE_SECONDARY_NAMESPACE,
	PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE, PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE,
};
use crate::liquidity::{
	LSPS1ClientConfig, LSPS2ClientConfig, LSPS2ServiceConfig, LSPS7ClientConfig,
	LiquiditySourceBuilder,
};
use crate::logger::{log_error, log_info, LdkLogger, LogLevel, LogWriter, Logger};
use crate::message_handler::NodeCustomMessageHandler;
use crate::payment::asynchronous::om_mailbox::OnionMessageMailbox;
use crate::peer_store::PeerStore;
use crate::runtime::Runtime;
use crate::tx_broadcaster::TransactionBroadcaster;
use crate::types::{
	ChainMonitor, ChannelManager, ClosedChannelStore, DynStore, GossipSync, Graph, KeysManager,
	MessageRouter, OnionMessenger, PaymentStore, PeerManager, Persister,
};
use crate::wallet::persist::KVStoreWalletPersister;
use crate::wallet::Wallet;
use crate::{Node, NodeMetrics};

const LSPS_HARDENED_CHILD_INDEX: u32 = 577;
const PERSISTER_MAX_PENDING_UPDATES: u64 = 100;

#[derive(Debug, Clone)]
enum ChainDataSourceConfig {
	Esplora {
		server_url: String,
		headers: HashMap<String, String>,
		sync_config: Option<EsploraSyncConfig>,
	},
	Electrum {
		server_url: String,
		sync_config: Option<ElectrumSyncConfig>,
	},
	Bitcoind {
		rpc_host: String,
		rpc_port: u16,
		rpc_user: String,
		rpc_password: String,
		rest_client_config: Option<BitcoindRestClientConfig>,
	},
}

#[derive(Debug, Clone)]
enum GossipSourceConfig {
	P2PNetwork,
	RapidGossipSync(String),
}

#[derive(Debug, Clone)]
struct PathfindingScoresSyncConfig {
	url: String,
}

#[derive(Debug, Clone, Default)]
struct LiquiditySourceConfig {
	// Act as an LSPS1 client connecting to the given service.
	lsps1_client: Option<LSPS1ClientConfig>,
	// Act as an LSPS2 client connecting to the given service.
	lsps2_client: Option<LSPS2ClientConfig>,
	// Act as an LSPS2 service.
	lsps2_service: Option<LSPS2ServiceConfig>,
	// Act as an LSPS7 client connecting to the given service.
	lsps7_client: Option<LSPS7ClientConfig>,
}

#[derive(Clone)]
enum LogWriterConfig {
	File { log_file_path: Option<String>, max_log_level: Option<LogLevel> },
	Log,
	Custom(Arc<dyn LogWriter>),
}

impl std::fmt::Debug for LogWriterConfig {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			LogWriterConfig::File { max_log_level, log_file_path } => f
				.debug_struct("LogWriterConfig")
				.field("max_log_level", max_log_level)
				.field("log_file_path", log_file_path)
				.finish(),
			LogWriterConfig::Log => write!(f, "LogWriterConfig::Log"),
			LogWriterConfig::Custom(_) => {
				f.debug_tuple("Custom").field(&"<config internal to custom log writer>").finish()
			},
		}
	}
}

/// An error encountered during building a [`Node`].
///
/// [`Node`]: crate::Node
#[derive(Debug, Clone, PartialEq)]
pub enum BuildError {
	/// The current system time is invalid, clocks might have gone backwards.
	InvalidSystemTime,
	/// The a read channel monitor is invalid.
	InvalidChannelMonitor,
	/// The given listening addresses are invalid, e.g. too many were passed.
	InvalidListeningAddresses,
	/// The given announcement addresses are invalid, e.g. too many were passed.
	InvalidAnnouncementAddresses,
	/// The provided alias is invalid.
	InvalidNodeAlias,
	/// An attempt to setup a runtime has failed.
	RuntimeSetupFailed,
	/// We failed to read data from the [`KVStore`].
	///
	/// [`KVStore`]: lightning::util::persist::KVStoreSync
	ReadFailed,
	/// We failed to write data to the [`KVStore`].
	///
	/// [`KVStore`]: lightning::util::persist::KVStoreSync
	WriteFailed,
	/// We failed to access the given `storage_dir_path`.
	StoragePathAccessFailed,
	/// We failed to setup our [`KVStore`].
	///
	/// [`KVStore`]: lightning::util::persist::KVStoreSync
	KVStoreSetupFailed,
	/// We failed to setup the onchain wallet.
	WalletSetupFailed,
	/// We failed to setup the logger.
	LoggerSetupFailed,
	/// The given network does not match the node's previously configured network.
	NetworkMismatch,
	/// The role of the node in an asynchronous payments context is not compatible with the current configuration.
	AsyncPaymentsConfigMismatch,
	/// Experimental post-quantum P2P or onion routing was requested on an unsupported network.
	InvalidPqP2pConfig,
}

impl fmt::Display for BuildError {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match *self {
			Self::InvalidSystemTime => {
				write!(f, "System time is invalid. Clocks might have gone back in time.")
			},
			Self::InvalidChannelMonitor => {
				write!(f, "Failed to watch a deserialized ChannelMonitor")
			},
			Self::InvalidListeningAddresses => write!(f, "Given listening addresses are invalid."),
			Self::InvalidAnnouncementAddresses => {
				write!(f, "Given announcement addresses are invalid.")
			},
			Self::RuntimeSetupFailed => write!(f, "Failed to setup a runtime."),
			Self::ReadFailed => write!(f, "Failed to read from store."),
			Self::WriteFailed => write!(f, "Failed to write to store."),
			Self::StoragePathAccessFailed => write!(f, "Failed to access the given storage path."),
			Self::KVStoreSetupFailed => write!(f, "Failed to setup KVStore."),
			Self::WalletSetupFailed => write!(f, "Failed to setup onchain wallet."),
			Self::LoggerSetupFailed => write!(f, "Failed to setup the logger."),
			Self::InvalidNodeAlias => write!(f, "Given node alias is invalid."),
			Self::NetworkMismatch => {
				write!(f, "Given network does not match the node's previously configured network.")
			},
			Self::AsyncPaymentsConfigMismatch => {
				write!(
					f,
					"The async payments role is not compatible with the current configuration."
				)
			},
			Self::InvalidPqP2pConfig => {
				write!(
					f,
					"Experimental post-quantum P2P/onion policies are only supported on Signet (SHRINCSnet) and Regtest."
				)
			},
		}
	}
}

impl std::error::Error for BuildError {}

/// A builder for an [`Node`] instance, allowing to set some configuration and module choices from
/// the getgo.
///
/// ### Defaults
/// - Wallet entropy is sourced from a `keys_seed` file located under [`Config::storage_dir_path`]
/// - Chain data is sourced from the Esplora endpoint `https://blockstream.info/api`
/// - Gossip data is sourced via the peer-to-peer network
#[derive(Debug)]
pub struct NodeBuilder {
	config: Config,
	chain_data_source_config: Option<ChainDataSourceConfig>,
	gossip_source_config: Option<GossipSourceConfig>,
	liquidity_source_config: Option<LiquiditySourceConfig>,
	log_writer_config: Option<LogWriterConfig>,
	async_payments_role: Option<AsyncPaymentsRole>,
	runtime_handle: Option<tokio::runtime::Handle>,
	pathfinding_scores_sync_config: Option<PathfindingScoresSyncConfig>,
	p2mr_wallet_config: Option<P2mrWalletConfig>,
	pq_p2p_config: Option<PqP2pConfig>,
}

impl NodeBuilder {
	/// Creates a new builder instance with the default configuration.
	pub fn new() -> Self {
		let config = Config::default();
		Self::from_config(config)
	}

	/// Creates a new builder instance from an [`Config`].
	pub fn from_config(config: Config) -> Self {
		let chain_data_source_config = None;
		let gossip_source_config = None;
		let liquidity_source_config = None;
		let log_writer_config = None;
		let runtime_handle = None;
		let pathfinding_scores_sync_config = None;
		let p2mr_wallet_config = None;
		let pq_p2p_config = None;
		Self {
			config,
			chain_data_source_config,
			gossip_source_config,
			liquidity_source_config,
			log_writer_config,
			runtime_handle,
			async_payments_role: None,
			pathfinding_scores_sync_config,
			p2mr_wallet_config,
			pq_p2p_config,
		}
	}

	/// Configures the [`Node`] instance to (re-)use a specific `tokio` runtime.
	///
	/// If not provided, the node will spawn its own runtime or reuse any outer runtime context it
	/// can detect.
	#[cfg_attr(feature = "uniffi", allow(dead_code))]
	pub fn set_runtime(&mut self, runtime_handle: tokio::runtime::Handle) -> &mut Self {
		self.runtime_handle = Some(runtime_handle);
		self
	}

	/// Configures the on-chain wallet to use Pay-to-Merkle-Root (P2MR, BIP 360) descriptors with
	/// ECC and SHRINCS post-quantum signing leaves.
	///
	/// The SHRINCS stateful counter store is always kept strictly local under
	/// `<storage_dir_path>/shrincs_state` (never synced to VSS). When restoring a wallet from a
	/// mnemonic on a new device, leave [`P2mrWalletConfig::register_fresh_shrincs_state`] as
	/// `false` so the signer safely falls back to stateless SHRINCS signatures.
	pub fn set_p2mr_wallet(&mut self, config: P2mrWalletConfig) -> &mut Self {
		self.p2mr_wallet_config = Some(config);
		self
	}

	/// Configures experimental Milestone M4 hybrid post-quantum BOLT 8 P2P transport and
	/// BOLT 4 onion routing policies.
	///
	/// Non-classical modes are strictly gated to Signet (SHRINCSnet) and Regtest; attempting to
	/// build a node with PQ P2P/onion enabled on mainnet or testnet returns
	/// [`BuildError::InvalidPqP2pConfig`].
	pub fn set_pq_p2p_config(&mut self, config: PqP2pConfig) -> &mut Self {
		self.pq_p2p_config = Some(config);
		self
	}

	/// Configures the [`Node`] instance to source its chain data from the given Esplora server.
	///
	/// If no `sync_config` is given, default values are used. See [`EsploraSyncConfig`] for more
	/// information.
	pub fn set_chain_source_esplora(
		&mut self, server_url: String, sync_config: Option<EsploraSyncConfig>,
	) -> &mut Self {
		self.chain_data_source_config = Some(ChainDataSourceConfig::Esplora {
			server_url,
			headers: Default::default(),
			sync_config,
		});
		self
	}

	/// Configures the [`Node`] instance to source its chain data from the given Esplora server.
	///
	/// The given `headers` will be included in all requests to the Esplora server, typically used for
	/// authentication purposes.
	///
	/// If no `sync_config` is given, default values are used. See [`EsploraSyncConfig`] for more
	/// information.
	pub fn set_chain_source_esplora_with_headers(
		&mut self, server_url: String, headers: HashMap<String, String>,
		sync_config: Option<EsploraSyncConfig>,
	) -> &mut Self {
		self.chain_data_source_config =
			Some(ChainDataSourceConfig::Esplora { server_url, headers, sync_config });
		self
	}

	/// Configures the [`Node`] instance to source its chain data from the given Electrum server.
	///
	/// If no `sync_config` is given, default values are used. See [`ElectrumSyncConfig`] for more
	/// information.
	pub fn set_chain_source_electrum(
		&mut self, server_url: String, sync_config: Option<ElectrumSyncConfig>,
	) -> &mut Self {
		self.chain_data_source_config =
			Some(ChainDataSourceConfig::Electrum { server_url, sync_config });
		self
	}

	/// Configures the [`Node`] instance to connect to a Bitcoin Core node via RPC.
	///
	/// This method establishes an RPC connection that enables all essential chain operations including
	/// transaction broadcasting and chain data synchronization.
	///
	/// ## Parameters:
	/// * `rpc_host`, `rpc_port`, `rpc_user`, `rpc_password` - Required parameters for the Bitcoin Core RPC
	///   connection.
	pub fn set_chain_source_bitcoind_rpc(
		&mut self, rpc_host: String, rpc_port: u16, rpc_user: String, rpc_password: String,
	) -> &mut Self {
		self.chain_data_source_config = Some(ChainDataSourceConfig::Bitcoind {
			rpc_host,
			rpc_port,
			rpc_user,
			rpc_password,
			rest_client_config: None,
		});
		self
	}

	/// Configures the [`Node`] instance to synchronize chain data from a Bitcoin Core REST endpoint.
	///
	/// This method enables chain data synchronization via Bitcoin Core's REST interface. We pass
	/// additional RPC configuration to non-REST-supported API calls like transaction broadcasting.
	///
	/// ## Parameters:
	/// * `rest_host`, `rest_port` - Required parameters for the Bitcoin Core REST connection.
	/// * `rpc_host`, `rpc_port`, `rpc_user`, `rpc_password` - Required parameters for the Bitcoin Core RPC
	///   connection
	pub fn set_chain_source_bitcoind_rest(
		&mut self, rest_host: String, rest_port: u16, rpc_host: String, rpc_port: u16,
		rpc_user: String, rpc_password: String,
	) -> &mut Self {
		self.chain_data_source_config = Some(ChainDataSourceConfig::Bitcoind {
			rpc_host,
			rpc_port,
			rpc_user,
			rpc_password,
			rest_client_config: Some(BitcoindRestClientConfig { rest_host, rest_port }),
		});

		self
	}

	/// Configures the [`Node`] instance to source its gossip data from the Lightning peer-to-peer
	/// network.
	pub fn set_gossip_source_p2p(&mut self) -> &mut Self {
		self.gossip_source_config = Some(GossipSourceConfig::P2PNetwork);
		self
	}

	/// Configures the [`Node`] instance to source its gossip data from the given RapidGossipSync
	/// server.
	pub fn set_gossip_source_rgs(&mut self, rgs_server_url: String) -> &mut Self {
		self.gossip_source_config = Some(GossipSourceConfig::RapidGossipSync(rgs_server_url));
		self
	}

	/// Configures the [`Node`] instance to source its external scores from the given URL.
	///
	/// The external scores are merged into the local scoring system to improve routing.
	pub fn set_pathfinding_scores_source(&mut self, url: String) -> &mut Self {
		self.pathfinding_scores_sync_config = Some(PathfindingScoresSyncConfig { url });
		self
	}

	/// Configures the [`Node`] instance to source inbound liquidity from the given
	/// [bLIP-51 / LSPS1] service.
	///
	/// Will mark the LSP as trusted for 0-confirmation channels, see [`Config::trusted_peers_0conf`].
	///
	/// The given `token` will be used by the LSP to authenticate the user.
	///
	/// [bLIP-51 / LSPS1]: https://github.com/lightning/blips/blob/master/blip-0051.md
	pub fn set_liquidity_source_lsps1(
		&mut self, node_id: PublicKey, address: SocketAddress, token: Option<String>,
	) -> &mut Self {
		// Mark the LSP as trusted for 0conf
		self.config.trusted_peers_0conf.push(node_id.clone());

		let liquidity_source_config =
			self.liquidity_source_config.get_or_insert(LiquiditySourceConfig::default());
		let lsps1_client_config = LSPS1ClientConfig { node_id, address, token };
		liquidity_source_config.lsps1_client = Some(lsps1_client_config);
		self
	}

	/// Configures the [`Node`] instance to source just-in-time inbound liquidity from the given
	/// [bLIP-52 / LSPS2] service.
	///
	/// Will mark the LSP as trusted for 0-confirmation channels, see [`Config::trusted_peers_0conf`].
	///
	/// The given `token` will be used by the LSP to authenticate the user.
	///
	/// [bLIP-52 / LSPS2]: https://github.com/lightning/blips/blob/master/blip-0052.md
	pub fn set_liquidity_source_lsps2(
		&mut self, node_id: PublicKey, address: SocketAddress, token: Option<String>,
	) -> &mut Self {
		// Mark the LSP as trusted for 0conf
		self.config.trusted_peers_0conf.push(node_id.clone());

		let liquidity_source_config =
			self.liquidity_source_config.get_or_insert(LiquiditySourceConfig::default());
		let lsps2_client_config = LSPS2ClientConfig { node_id, address, token };
		liquidity_source_config.lsps2_client = Some(lsps2_client_config);
		self
	}

	/// Configures the [`Node`] instance to source channel lease extensions from the given
	/// [bLIP-57 / LSPS7] service.
	///
	/// The given `token` will be used by the LSP to authenticate the user.
	///
	/// [bLIP-57 / LSPS7]: https://github.com/lightning/blips/blob/master/blip-0057.md
	pub fn set_liquidity_source_lsps7(
		&mut self, node_id: PublicKey, address: SocketAddress, token: Option<String>,
	) -> &mut Self {
		let liquidity_source_config =
			self.liquidity_source_config.get_or_insert(LiquiditySourceConfig::default());
		let lsps7_client_config = LSPS7ClientConfig { node_id, address, token };
		liquidity_source_config.lsps7_client = Some(lsps7_client_config);
		self
	}

	/// Configures the [`Node`] instance to provide an [LSPS2] service, issuing just-in-time
	/// channels to clients.
	///
	/// **Caution**: LSP service support is in **alpha** and is considered an experimental feature.
	///
	/// [LSPS2]: https://github.com/BitcoinAndLightningLayerSpecs/lsp/blob/main/LSPS2/README.md
	pub fn set_liquidity_provider_lsps2(
		&mut self, service_config: LSPS2ServiceConfig,
	) -> &mut Self {
		let liquidity_source_config =
			self.liquidity_source_config.get_or_insert(LiquiditySourceConfig::default());
		liquidity_source_config.lsps2_service = Some(service_config);
		self
	}

	/// Sets the used storage directory path.
	pub fn set_storage_dir_path(&mut self, storage_dir_path: String) -> &mut Self {
		self.config.storage_dir_path = storage_dir_path;
		self
	}

	/// Configures the [`Node`] instance to write logs to the filesystem.
	///
	/// The `log_file_path` defaults to [`DEFAULT_LOG_FILENAME`] in the configured
	/// [`Config::storage_dir_path`] if set to `None`.
	///
	/// If set, the `max_log_level` sets the maximum log level. Otherwise, the latter defaults to
	/// [`DEFAULT_LOG_LEVEL`].
	///
	/// [`DEFAULT_LOG_FILENAME`]: crate::config::DEFAULT_LOG_FILENAME
	pub fn set_filesystem_logger(
		&mut self, log_file_path: Option<String>, max_log_level: Option<LogLevel>,
	) -> &mut Self {
		self.log_writer_config = Some(LogWriterConfig::File { log_file_path, max_log_level });
		self
	}

	/// Configures the [`Node`] instance to write logs to the [`log`](https://crates.io/crates/log) facade.
	pub fn set_log_facade_logger(&mut self) -> &mut Self {
		self.log_writer_config = Some(LogWriterConfig::Log);
		self
	}

	/// Configures the [`Node`] instance to write logs to the provided custom [`LogWriter`].
	pub fn set_custom_logger(&mut self, log_writer: Arc<dyn LogWriter>) -> &mut Self {
		self.log_writer_config = Some(LogWriterConfig::Custom(log_writer));
		self
	}

	/// Sets the Bitcoin network used.
	pub fn set_network(&mut self, network: Network) -> &mut Self {
		self.config.network = network;
		self
	}

	/// Sets the IP address and TCP port on which [`Node`] will listen for incoming network connections.
	pub fn set_listening_addresses(
		&mut self, listening_addresses: Vec<SocketAddress>,
	) -> Result<&mut Self, BuildError> {
		if listening_addresses.len() > 100 {
			return Err(BuildError::InvalidListeningAddresses);
		}

		self.config.listening_addresses = Some(listening_addresses);
		Ok(self)
	}

	/// Sets the IP address and TCP port which [`Node`] will announce to the gossip network that it accepts connections on.
	///
	/// **Note**: If unset, the [`listening_addresses`] will be used as the list of addresses to announce.
	///
	/// [`listening_addresses`]: Self::set_listening_addresses
	pub fn set_announcement_addresses(
		&mut self, announcement_addresses: Vec<SocketAddress>,
	) -> Result<&mut Self, BuildError> {
		if announcement_addresses.len() > 100 {
			return Err(BuildError::InvalidAnnouncementAddresses);
		}

		self.config.announcement_addresses = Some(announcement_addresses);
		Ok(self)
	}

	/// Sets the node alias that will be used when broadcasting announcements to the gossip
	/// network.
	///
	/// The provided alias must be a valid UTF-8 string and no longer than 32 bytes in total.
	pub fn set_node_alias(&mut self, node_alias: String) -> Result<&mut Self, BuildError> {
		let node_alias = sanitize_alias(&node_alias)?;

		self.config.node_alias = Some(node_alias);
		Ok(self)
	}

	/// Sets the role of the node in an asynchronous payments context.
	///
	/// See <https://github.com/lightning/bolts/pull/1149> for more information about the async payments protocol.
	pub fn set_async_payments_role(
		&mut self, role: Option<AsyncPaymentsRole>,
	) -> Result<&mut Self, BuildError> {
		if let Some(AsyncPaymentsRole::Server) = role {
			may_announce_channel(&self.config)
				.map_err(|_| BuildError::AsyncPaymentsConfigMismatch)?;
		}

		self.async_payments_role = role;
		Ok(self)
	}

	/// Builds a [`Node`] instance with a [`SqliteStore`] backend and according to the options
	/// previously configured.
	pub fn build(&self, node_entropy: NodeEntropy) -> Result<Node, BuildError> {
		let storage_dir_path = self.config.storage_dir_path.clone();
		fs::create_dir_all(storage_dir_path.clone())
			.map_err(|_| BuildError::StoragePathAccessFailed)?;
		let kv_store = Arc::new(
			SqliteStore::new(
				storage_dir_path.into(),
				Some(io::sqlite_store::SQLITE_DB_FILE_NAME.to_string()),
				Some(io::sqlite_store::KV_TABLE_NAME.to_string()),
			)
			.map_err(|_| BuildError::KVStoreSetupFailed)?,
		);
		self.build_with_store(node_entropy, kv_store)
	}

	/// Builds a [`Node`] instance with a [`FilesystemStore`] backend and according to the options
	/// previously configured.
	pub fn build_with_fs_store(&self, node_entropy: NodeEntropy) -> Result<Node, BuildError> {
		let mut storage_dir_path: PathBuf = self.config.storage_dir_path.clone().into();
		storage_dir_path.push("fs_store");

		fs::create_dir_all(storage_dir_path.clone())
			.map_err(|_| BuildError::StoragePathAccessFailed)?;
		let kv_store = Arc::new(FilesystemStore::new(storage_dir_path));
		self.build_with_store(node_entropy, kv_store)
	}

	/// Builds a [`Node`] instance with a [VSS] backend and according to the options
	/// previously configured.
	///
	/// Uses [LNURL-auth] based authentication scheme as default method for authentication/authorization.
	///
	/// The LNURL challenge will be retrieved by making a request to the given `lnurl_auth_server_url`.
	/// The returned JWT token in response to the signed LNURL request, will be used for
	/// authentication/authorization of all the requests made to VSS.
	///
	/// `fixed_headers` are included as it is in all the requests made to VSS and LNURL auth server.
	///
	/// **Caution**: VSS support is in **alpha** and is considered experimental.
	/// Using VSS (or any remote persistence) may cause LDK to panic if persistence failures are
	/// unrecoverable, i.e., if they remain unresolved after internal retries are exhausted.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	/// [LNURL-auth]: https://github.com/lnurl/luds/blob/luds/04.md
	pub fn build_with_vss_store(
		&self, node_entropy: NodeEntropy, vss_url: String, store_id: String,
		lnurl_auth_server_url: String, fixed_headers: HashMap<String, String>,
	) -> Result<Node, BuildError> {
		let logger = setup_logger(&self.log_writer_config, &self.config)?;
		let builder = VssStoreBuilder::new(node_entropy, vss_url, store_id, self.config.network);
		let vss_store = builder.build(lnurl_auth_server_url, fixed_headers).map_err(|e| {
			log_error!(logger, "Failed to setup VSS store: {}", e);
			BuildError::KVStoreSetupFailed
		})?;

		self.build_with_store(node_entropy, Arc::new(vss_store))
	}

	/// Builds a [`Node`] instance with a [VSS] backend and according to the options
	/// previously configured.
	///
	/// Uses [`FixedHeaders`] as default method for authentication/authorization.
	///
	/// Given `fixed_headers` are included as it is in all the requests made to VSS.
	///
	/// **Caution**: VSS support is in **alpha** and is considered experimental.
	/// Using VSS (or any remote persistence) may cause LDK to panic if persistence failures are
	/// unrecoverable, i.e., if they remain unresolved after internal retries are exhausted.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	/// [`FixedHeaders`]: vss_client::headers::FixedHeaders
	pub fn build_with_vss_store_and_fixed_headers(
		&self, node_entropy: NodeEntropy, vss_url: String, store_id: String,
		fixed_headers: HashMap<String, String>,
	) -> Result<Node, BuildError> {
		let logger = setup_logger(&self.log_writer_config, &self.config)?;
		let builder = VssStoreBuilder::new(node_entropy, vss_url, store_id, self.config.network);
		let vss_store = builder.build_with_fixed_headers(fixed_headers).map_err(|e| {
			log_error!(logger, "Failed to setup VSS store: {}", e);
			BuildError::KVStoreSetupFailed
		})?;

		self.build_with_store(node_entropy, Arc::new(vss_store))
	}

	/// Builds a [`Node`] instance with a [VSS] backend and according to the options
	/// previously configured.
	///
	/// Given `header_provider` is used to attach headers to every request made
	/// to VSS.
	///
	/// **Caution**: VSS support is in **alpha** and is considered experimental.
	/// Using VSS (or any remote persistence) may cause LDK to panic if persistence failures are
	/// unrecoverable, i.e., if they remain unresolved after internal retries are exhausted.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	pub fn build_with_vss_store_and_header_provider(
		&self, node_entropy: NodeEntropy, vss_url: String, store_id: String,
		header_provider: Arc<dyn VssHeaderProvider>,
	) -> Result<Node, BuildError> {
		let logger = setup_logger(&self.log_writer_config, &self.config)?;
		let builder = VssStoreBuilder::new(node_entropy, vss_url, store_id, self.config.network);
		let vss_store = builder.build_with_header_provider(header_provider).map_err(|e| {
			log_error!(logger, "Failed to setup VSS store: {}", e);
			BuildError::KVStoreSetupFailed
		})?;

		self.build_with_store(node_entropy, Arc::new(vss_store))
	}

	/// Builds a [`Node`] instance with a dual-write store (VSS + local SQLite) backend and
	/// according to the options previously configured.
	///
	/// Uses [`FixedHeaders`] as default method for authentication/authorization with VSS.
	/// All writes go to both stores (local first, then VSS best-effort).
	/// Reads go to local SQLite only; VSS is read as fallback only during restore-from-seed.
	///
	/// [`FixedHeaders`]: vss_client::headers::FixedHeaders
	pub fn build_with_dual_store_and_fixed_headers(
		&self, node_entropy: NodeEntropy, vss_url: String, store_id: String,
		fixed_headers: HashMap<String, String>,
	) -> Result<Node, BuildError> {
		use crate::io::dual_store::DualStore;

		let logger = setup_logger(&self.log_writer_config, &self.config)?;

		let vss_builder =
			VssStoreBuilder::new(node_entropy, vss_url, store_id, self.config.network);
		let vss_store = vss_builder.build_with_fixed_headers(fixed_headers).map_err(|e| {
			log_error!(logger, "Failed to setup VSS store: {}", e);
			BuildError::KVStoreSetupFailed
		})?;

		let storage_dir_path = self.config.storage_dir_path.clone();
		fs::create_dir_all(storage_dir_path.clone())
			.map_err(|_| BuildError::StoragePathAccessFailed)?;
		let local_store = SqliteStore::new(
			storage_dir_path.into(),
			Some(io::sqlite_store::SQLITE_DB_FILE_NAME.to_string()),
			Some(io::sqlite_store::KV_TABLE_NAME.to_string()),
		)
		.map_err(|_| BuildError::KVStoreSetupFailed)?;

		let dual_store = DualStore::new(vss_store, local_store);
		self.build_with_store(node_entropy, Arc::new(dual_store))
	}

	/// Builds a [`Node`] instance with a dual-write store (VSS + local SQLite) backend and
	/// according to the options previously configured.
	///
	/// Given `header_provider` is used to attach headers to every request made to VSS.
	/// All writes go to both stores (local first, then VSS best-effort).
	/// Reads go to local SQLite only; VSS is read as fallback only during restore-from-seed.
	pub fn build_with_dual_store_and_header_provider(
		&self, node_entropy: NodeEntropy, vss_url: String, store_id: String,
		header_provider: Arc<dyn VssHeaderProvider>,
	) -> Result<Node, BuildError> {
		use crate::io::dual_store::DualStore;

		let logger = setup_logger(&self.log_writer_config, &self.config)?;

		let vss_builder =
			VssStoreBuilder::new(node_entropy, vss_url, store_id, self.config.network);
		let vss_store = vss_builder.build_with_header_provider(header_provider).map_err(|e| {
			log_error!(logger, "Failed to setup VSS store: {}", e);
			BuildError::KVStoreSetupFailed
		})?;

		let storage_dir_path = self.config.storage_dir_path.clone();
		fs::create_dir_all(storage_dir_path.clone())
			.map_err(|_| BuildError::StoragePathAccessFailed)?;
		let local_store = SqliteStore::new(
			storage_dir_path.into(),
			Some(io::sqlite_store::SQLITE_DB_FILE_NAME.to_string()),
			Some(io::sqlite_store::KV_TABLE_NAME.to_string()),
		)
		.map_err(|_| BuildError::KVStoreSetupFailed)?;

		let dual_store = DualStore::new(vss_store, local_store);
		self.build_with_store(node_entropy, Arc::new(dual_store))
	}

	/// Builds a [`Node`] instance according to the options previously configured.
	pub fn build_with_store(
		&self, node_entropy: NodeEntropy, kv_store: Arc<DynStore>,
	) -> Result<Node, BuildError> {
		let logger = setup_logger(&self.log_writer_config, &self.config)?;

		let runtime = if let Some(handle) = self.runtime_handle.as_ref() {
			Arc::new(Runtime::with_handle(handle.clone(), Arc::clone(&logger)))
		} else {
			Arc::new(Runtime::new(Arc::clone(&logger)).map_err(|e| {
				log_error!(logger, "Failed to setup tokio runtime: {}", e);
				BuildError::RuntimeSetupFailed
			})?)
		};

		let seed_bytes = node_entropy.to_seed_bytes();
		let config = Arc::new(self.config.clone());

		build_with_store_internal(
			config,
			self.chain_data_source_config.as_ref(),
			self.gossip_source_config.as_ref(),
			self.liquidity_source_config.as_ref(),
			self.pathfinding_scores_sync_config.as_ref(),
			self.async_payments_role,
			self.p2mr_wallet_config.as_ref(),
			self.pq_p2p_config.as_ref(),
			seed_bytes,
			runtime,
			logger,
			kv_store,
		)
	}
}

/// A builder for an [`Node`] instance, allowing to set some configuration and module choices from
/// the getgo.
///
/// ### Defaults
/// - Wallet entropy is sourced from a `keys_seed` file located under [`Config::storage_dir_path`]
/// - Chain data is sourced from the Esplora endpoint `https://blockstream.info/api`
/// - Gossip data is sourced via the peer-to-peer network
#[derive(Debug)]
#[cfg(feature = "uniffi")]
pub struct ArcedNodeBuilder {
	inner: RwLock<NodeBuilder>,
}

#[cfg(feature = "uniffi")]
impl ArcedNodeBuilder {
	/// Creates a new builder instance with the default configuration.
	pub fn new() -> Self {
		let inner = RwLock::new(NodeBuilder::new());
		Self { inner }
	}

	/// Creates a new builder instance from an [`Config`].
	pub fn from_config(config: Config) -> Self {
		let inner = RwLock::new(NodeBuilder::from_config(config));
		Self { inner }
	}

	/// Configures the [`Node`] instance to source its chain data from the given Esplora server.
	///
	/// If no `sync_config` is given, default values are used. See [`EsploraSyncConfig`] for more
	/// information.
	pub fn set_chain_source_esplora(
		&self, server_url: String, sync_config: Option<EsploraSyncConfig>,
	) {
		self.inner.write().unwrap().set_chain_source_esplora(server_url, sync_config);
	}

	/// Configures the [`Node`] instance to source its chain data from the given Esplora server.
	///
	/// The given `headers` will be included in all requests to the Esplora server, typically used for
	/// authentication purposes.
	///
	/// If no `sync_config` is given, default values are used. See [`EsploraSyncConfig`] for more
	/// information.
	pub fn set_chain_source_esplora_with_headers(
		&self, server_url: String, headers: HashMap<String, String>,
		sync_config: Option<EsploraSyncConfig>,
	) {
		self.inner.write().unwrap().set_chain_source_esplora_with_headers(
			server_url,
			headers,
			sync_config,
		);
	}

	/// Configures the [`Node`] instance to source its chain data from the given Electrum server.
	///
	/// If no `sync_config` is given, default values are used. See [`ElectrumSyncConfig`] for more
	/// information.
	pub fn set_chain_source_electrum(
		&self, server_url: String, sync_config: Option<ElectrumSyncConfig>,
	) {
		self.inner.write().unwrap().set_chain_source_electrum(server_url, sync_config);
	}

	/// Configures the [`Node`] instance to connect to a Bitcoin Core node via RPC.
	///
	/// This method establishes an RPC connection that enables all essential chain operations including
	/// transaction broadcasting and chain data synchronization.
	///
	/// ## Parameters:
	/// * `rpc_host`, `rpc_port`, `rpc_user`, `rpc_password` - Required parameters for the Bitcoin Core RPC
	///   connection.
	pub fn set_chain_source_bitcoind_rpc(
		&self, rpc_host: String, rpc_port: u16, rpc_user: String, rpc_password: String,
	) {
		self.inner.write().unwrap().set_chain_source_bitcoind_rpc(
			rpc_host,
			rpc_port,
			rpc_user,
			rpc_password,
		);
	}

	/// Configures the [`Node`] instance to synchronize chain data from a Bitcoin Core REST endpoint.
	///
	/// This method enables chain data synchronization via Bitcoin Core's REST interface. We pass
	/// additional RPC configuration to non-REST-supported API calls like transaction broadcasting.
	///
	/// ## Parameters:
	/// * `rest_host`, `rest_port` - Required parameters for the Bitcoin Core REST connection.
	/// * `rpc_host`, `rpc_port`, `rpc_user`, `rpc_password` - Required parameters for the Bitcoin Core RPC
	///   connection
	pub fn set_chain_source_bitcoind_rest(
		&self, rest_host: String, rest_port: u16, rpc_host: String, rpc_port: u16,
		rpc_user: String, rpc_password: String,
	) {
		self.inner.write().unwrap().set_chain_source_bitcoind_rest(
			rest_host,
			rest_port,
			rpc_host,
			rpc_port,
			rpc_user,
			rpc_password,
		);
	}

	/// Configures the [`Node`] instance to source its gossip data from the Lightning peer-to-peer
	/// network.
	pub fn set_gossip_source_p2p(&self) {
		self.inner.write().unwrap().set_gossip_source_p2p();
	}

	/// Configures the [`Node`] instance to source its gossip data from the given RapidGossipSync
	/// server.
	pub fn set_gossip_source_rgs(&self, rgs_server_url: String) {
		self.inner.write().unwrap().set_gossip_source_rgs(rgs_server_url);
	}

	/// Configures the [`Node`] instance to source its external scores from the given URL.
	///
	/// The external scores are merged into the local scoring system to improve routing.
	pub fn set_pathfinding_scores_source(&self, url: String) {
		self.inner.write().unwrap().set_pathfinding_scores_source(url);
	}

	/// Configures the [`Node`] instance to source inbound liquidity from the given
	/// [bLIP-51 / LSPS1] service.
	///
	/// Will mark the LSP as trusted for 0-confirmation channels, see [`Config::trusted_peers_0conf`].
	///
	/// The given `token` will be used by the LSP to authenticate the user.
	///
	/// [bLIP-51 / LSPS1]: https://github.com/lightning/blips/blob/master/blip-0051.md
	pub fn set_liquidity_source_lsps1(
		&self, node_id: PublicKey, address: SocketAddress, token: Option<String>,
	) {
		self.inner.write().unwrap().set_liquidity_source_lsps1(node_id, address, token);
	}

	/// Configures the [`Node`] instance to source just-in-time inbound liquidity from the given
	/// [bLIP-52 / LSPS2] service.
	///
	/// Will mark the LSP as trusted for 0-confirmation channels, see [`Config::trusted_peers_0conf`].
	///
	/// The given `token` will be used by the LSP to authenticate the user.
	///
	/// [bLIP-52 / LSPS2]: https://github.com/lightning/blips/blob/master/blip-0052.md
	pub fn set_liquidity_source_lsps2(
		&self, node_id: PublicKey, address: SocketAddress, token: Option<String>,
	) {
		self.inner.write().unwrap().set_liquidity_source_lsps2(node_id, address, token);
	}

	/// Configures the [`Node`] instance to source channel lease extensions from the given
	/// [bLIP-57 / LSPS7] service.
	///
	/// The given `token` will be used by the LSP to authenticate the user.
	///
	/// [bLIP-57 / LSPS7]: https://github.com/lightning/blips/blob/master/blip-0057.md
	pub fn set_liquidity_source_lsps7(
		&self, node_id: PublicKey, address: SocketAddress, token: Option<String>,
	) {
		self.inner.write().unwrap().set_liquidity_source_lsps7(node_id, address, token);
	}

	/// Configures the [`Node`] instance to provide an [LSPS2] service, issuing just-in-time
	/// channels to clients.
	///
	/// **Caution**: LSP service support is in **alpha** and is considered an experimental feature.
	///
	/// [LSPS2]: https://github.com/BitcoinAndLightningLayerSpecs/lsp/blob/main/LSPS2/README.md
	pub fn set_liquidity_provider_lsps2(&self, service_config: LSPS2ServiceConfig) {
		self.inner.write().unwrap().set_liquidity_provider_lsps2(service_config);
	}

	/// Sets the used storage directory path.
	pub fn set_storage_dir_path(&self, storage_dir_path: String) {
		self.inner.write().unwrap().set_storage_dir_path(storage_dir_path);
	}

	/// Configures the [`Node`] instance to write logs to the filesystem.
	///
	/// The `log_file_path` defaults to [`DEFAULT_LOG_FILENAME`] in the configured
	/// [`Config::storage_dir_path`] if set to `None`.
	///
	/// If set, the `max_log_level` sets the maximum log level. Otherwise, the latter defaults to
	/// [`DEFAULT_LOG_LEVEL`].
	///
	/// [`DEFAULT_LOG_FILENAME`]: crate::config::DEFAULT_LOG_FILENAME
	pub fn set_filesystem_logger(
		&self, log_file_path: Option<String>, log_level: Option<LogLevel>,
	) {
		self.inner.write().unwrap().set_filesystem_logger(log_file_path, log_level);
	}

	/// Configures the [`Node`] instance to write logs to the [`log`](https://crates.io/crates/log) facade.
	pub fn set_log_facade_logger(&self) {
		self.inner.write().unwrap().set_log_facade_logger();
	}

	/// Configures the [`Node`] instance to write logs to the provided custom [`LogWriter`].
	pub fn set_custom_logger(&self, log_writer: Arc<dyn LogWriter>) {
		self.inner.write().unwrap().set_custom_logger(log_writer);
	}

	/// Configures the on-chain wallet to use Pay-to-Merkle-Root (P2MR, BIP 360) descriptors with
	/// ECC and SHRINCS post-quantum signing leaves.
	pub fn set_p2mr_wallet(&self, config: P2mrWalletConfig) {
		self.inner.write().unwrap().set_p2mr_wallet(config);
	}

	/// Configures experimental Milestone M4 hybrid post-quantum BOLT 8 P2P transport and
	/// BOLT 4 onion routing policies.
	pub fn set_pq_p2p_config(&self, config: PqP2pConfig) {
		self.inner.write().unwrap().set_pq_p2p_config(config);
	}

	/// Sets the Bitcoin network used.
	pub fn set_network(&self, network: Network) {
		self.inner.write().unwrap().set_network(network);
	}

	/// Sets the IP address and TCP port on which [`Node`] will listen for incoming network connections.
	pub fn set_listening_addresses(
		&self, listening_addresses: Vec<SocketAddress>,
	) -> Result<(), BuildError> {
		self.inner.write().unwrap().set_listening_addresses(listening_addresses).map(|_| ())
	}

	/// Sets the IP address and TCP port which [`Node`] will announce to the gossip network that it accepts connections on.
	///
	/// **Note**: If unset, the [`listening_addresses`] will be used as the list of addresses to announce.
	///
	/// [`listening_addresses`]: Self::set_listening_addresses
	pub fn set_announcement_addresses(
		&self, announcement_addresses: Vec<SocketAddress>,
	) -> Result<(), BuildError> {
		self.inner.write().unwrap().set_announcement_addresses(announcement_addresses).map(|_| ())
	}

	/// Sets the node alias that will be used when broadcasting announcements to the gossip
	/// network.
	///
	/// The provided alias must be a valid UTF-8 string and no longer than 32 bytes in total.
	pub fn set_node_alias(&self, node_alias: String) -> Result<(), BuildError> {
		self.inner.write().unwrap().set_node_alias(node_alias).map(|_| ())
	}

	/// Sets the role of the node in an asynchronous payments context.
	pub fn set_async_payments_role(
		&self, role: Option<AsyncPaymentsRole>,
	) -> Result<(), BuildError> {
		self.inner.write().unwrap().set_async_payments_role(role).map(|_| ())
	}

	/// Builds a [`Node`] instance with a [`SqliteStore`] backend and according to the options
	/// previously configured.
	pub fn build(&self, node_entropy: Arc<NodeEntropy>) -> Result<Arc<Node>, BuildError> {
		self.inner.read().unwrap().build(*node_entropy).map(Arc::new)
	}

	/// Builds a [`Node`] instance with a [`FilesystemStore`] backend and according to the options
	/// previously configured.
	pub fn build_with_fs_store(
		&self, node_entropy: Arc<NodeEntropy>,
	) -> Result<Arc<Node>, BuildError> {
		self.inner.read().unwrap().build_with_fs_store(*node_entropy).map(Arc::new)
	}

	/// Builds a [`Node`] instance with a [VSS] backend and according to the options
	/// previously configured.
	///
	/// Uses [LNURL-auth] based authentication scheme as default method for authentication/authorization.
	///
	/// The LNURL challenge will be retrieved by making a request to the given `lnurl_auth_server_url`.
	/// The returned JWT token in response to the signed LNURL request, will be used for
	/// authentication/authorization of all the requests made to VSS.
	///
	/// `fixed_headers` are included as it is in all the requests made to VSS and LNURL auth server.
	///
	/// **Caution**: VSS support is in **alpha** and is considered experimental.
	/// Using VSS (or any remote persistence) may cause LDK to panic if persistence failures are
	/// unrecoverable, i.e., if they remain unresolved after internal retries are exhausted.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	/// [LNURL-auth]: https://github.com/lnurl/luds/blob/luds/04.md
	pub fn build_with_vss_store(
		&self, node_entropy: Arc<NodeEntropy>, vss_url: String, store_id: String,
		lnurl_auth_server_url: String, fixed_headers: HashMap<String, String>,
	) -> Result<Arc<Node>, BuildError> {
		self.inner
			.read()
			.unwrap()
			.build_with_vss_store(
				*node_entropy,
				vss_url,
				store_id,
				lnurl_auth_server_url,
				fixed_headers,
			)
			.map(Arc::new)
	}

	/// Builds a [`Node`] instance with a [VSS] backend and according to the options
	/// previously configured.
	///
	/// Uses [`FixedHeaders`] as default method for authentication/authorization.
	///
	/// Given `fixed_headers` are included as it is in all the requests made to VSS.
	///
	/// **Caution**: VSS support is in **alpha** and is considered experimental.
	/// Using VSS (or any remote persistence) may cause LDK to panic if persistence failures are
	/// unrecoverable, i.e., if they remain unresolved after internal retries are exhausted.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	pub fn build_with_vss_store_and_fixed_headers(
		&self, node_entropy: Arc<NodeEntropy>, vss_url: String, store_id: String,
		fixed_headers: HashMap<String, String>,
	) -> Result<Arc<Node>, BuildError> {
		self.inner
			.read()
			.unwrap()
			.build_with_vss_store_and_fixed_headers(*node_entropy, vss_url, store_id, fixed_headers)
			.map(Arc::new)
	}

	/// Builds a [`Node`] instance with a [VSS] backend and according to the options
	/// previously configured.
	///
	/// Given `header_provider` is used to attach headers to every request made
	/// to VSS.
	///
	/// **Caution**: VSS support is in **alpha** and is considered experimental.
	/// Using VSS (or any remote persistence) may cause LDK to panic if persistence failures are
	/// unrecoverable, i.e., if they remain unresolved after internal retries are exhausted.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	pub fn build_with_vss_store_and_header_provider(
		&self, node_entropy: Arc<NodeEntropy>, vss_url: String, store_id: String,
		header_provider: Arc<dyn VssHeaderProvider>,
	) -> Result<Arc<Node>, BuildError> {
		self.inner
			.read()
			.unwrap()
			.build_with_vss_store_and_header_provider(
				*node_entropy,
				vss_url,
				store_id,
				header_provider,
			)
			.map(Arc::new)
	}

	/// Builds a [`Node`] instance with a dual-write store (VSS + local SQLite) backend and
	/// according to the options previously configured.
	///
	/// Uses [`FixedHeaders`] as default method for authentication/authorization with VSS.
	/// All writes go to both stores (local first, then VSS best-effort).
	/// Reads go to local SQLite only; VSS is read as fallback only during restore-from-seed.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	pub fn build_with_dual_store_and_fixed_headers(
		&self, node_entropy: Arc<NodeEntropy>, vss_url: String, store_id: String,
		fixed_headers: HashMap<String, String>,
	) -> Result<Arc<Node>, BuildError> {
		self.inner
			.read()
			.unwrap()
			.build_with_dual_store_and_fixed_headers(
				*node_entropy,
				vss_url,
				store_id,
				fixed_headers,
			)
			.map(Arc::new)
	}

	/// Builds a [`Node`] instance with a dual-write store (VSS + local SQLite) backend and
	/// according to the options previously configured.
	///
	/// Given `header_provider` is used to attach headers to every request made to VSS.
	/// All writes go to both stores (local first, then VSS best-effort).
	/// Reads go to local SQLite only; VSS is read as fallback only during restore-from-seed.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	pub fn build_with_dual_store_and_header_provider(
		&self, node_entropy: Arc<NodeEntropy>, vss_url: String, store_id: String,
		header_provider: Arc<dyn VssHeaderProvider>,
	) -> Result<Arc<Node>, BuildError> {
		self.inner
			.read()
			.unwrap()
			.build_with_dual_store_and_header_provider(
				*node_entropy,
				vss_url,
				store_id,
				header_provider,
			)
			.map(Arc::new)
	}

	/// Builds a [`Node`] instance according to the options previously configured.
	pub fn build_with_store(
		&self, node_entropy: Arc<NodeEntropy>, kv_store: Arc<DynStore>,
	) -> Result<Arc<Node>, BuildError> {
		self.inner.read().unwrap().build_with_store(*node_entropy, kv_store).map(Arc::new)
	}
}

/// Builds a [`Node`] instance according to the options previously configured.
fn build_with_store_internal(
	config: Arc<Config>, chain_data_source_config: Option<&ChainDataSourceConfig>,
	gossip_source_config: Option<&GossipSourceConfig>,
	liquidity_source_config: Option<&LiquiditySourceConfig>,
	pathfinding_scores_sync_config: Option<&PathfindingScoresSyncConfig>,
	async_payments_role: Option<AsyncPaymentsRole>, p2mr_wallet_config: Option<&P2mrWalletConfig>,
	pq_p2p_config: Option<&PqP2pConfig>, seed_bytes: [u8; 64], runtime: Arc<Runtime>,
	logger: Arc<Logger>, kv_store: Arc<DynStore>,
) -> Result<Node, BuildError> {
	optionally_install_rustls_cryptoprovider();

	let effective_pq_p2p_config = pq_p2p_config.copied().unwrap_or_default();
	if effective_pq_p2p_config.is_pq_enabled()
		&& !matches!(config.network, Network::Signet | Network::Regtest)
	{
		log_error!(
			logger,
			"Refusing experimental PQ P2P/onion configuration on unsupported network: {}",
			config.network
		);
		return Err(BuildError::InvalidPqP2pConfig);
	}
	let pq_transport_keypair = if effective_pq_p2p_config.is_pq_enabled() {
		Some(Arc::new(crate::pq::derive_node_mlkem768_keypair(&seed_bytes, config.network)))
	} else {
		None
	};
	let pq_onion_keypair = if effective_pq_p2p_config.is_pq_enabled() {
		Some(Arc::new(crate::pq::derive_node_pq_onion_keypair(&seed_bytes, config.network)))
	} else {
		None
	};
	let pq_gossip_keypair = if effective_pq_p2p_config.is_pq_enabled() {
		Some(Arc::new(
			crate::pq::derive_node_gossip_shrincs_keypair(
				&seed_bytes,
				config.network,
				Arc::new(crate::pq::StatelessShrincsCounterStore),
			)
			.map_err(|_| BuildError::WalletSetupFailed)?,
		))
	} else {
		None
	};

	if let Err(err) = may_announce_channel(&config) {
		if config.announcement_addresses.is_some() {
			log_error!(logger, "Announcement addresses were set but some required configuration options for node announcement are missing: {}", err);
			let build_error = if matches!(err, AnnounceError::MissingNodeAlias) {
				BuildError::InvalidNodeAlias
			} else {
				BuildError::InvalidListeningAddresses
			};
			return Err(build_error);
		}

		if config.node_alias.is_some() {
			log_error!(logger, "Node alias was set but some required configuration options for node announcement are missing: {}", err);
			return Err(BuildError::InvalidListeningAddresses);
		}
	}

	// Initialize the status fields.
	let node_metrics = match read_node_metrics(Arc::clone(&kv_store), Arc::clone(&logger)) {
		Ok(metrics) => Arc::new(RwLock::new(metrics)),
		Err(e) => {
			if e.kind() == std::io::ErrorKind::NotFound {
				Arc::new(RwLock::new(NodeMetrics::default()))
			} else {
				log_error!(logger, "Failed to read node metrics from store: {}", e);
				return Err(BuildError::ReadFailed);
			}
		},
	};
	let tx_broadcaster = Arc::new(TransactionBroadcaster::new(Arc::clone(&logger)));
	let fee_estimator = Arc::new(OnchainFeeEstimator::new());
	// Start from the commitment fee rates of the previous run, so that a node starting without a
	// reachable chain source doesn't have LDK send `update_fee` with the hardcoded fallback rates.
	fee_estimator.seed_fee_rate_cache(&node_metrics.read().unwrap().latest_fee_rate_cache);

	let payment_store = match io::utils::read_payments(Arc::clone(&kv_store), Arc::clone(&logger)) {
		Ok(payments) => Arc::new(PaymentStore::new(
			payments,
			PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE.to_string(),
			PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE.to_string(),
			Arc::clone(&kv_store),
			Arc::clone(&logger),
		)),
		Err(e) => {
			log_error!(logger, "Failed to read payment data from store: {}", e);
			return Err(BuildError::ReadFailed);
		},
	};

	let closed_channel_store =
		match io::utils::read_closed_channels(Arc::clone(&kv_store), Arc::clone(&logger)) {
			Ok(closed_channels) => Arc::new(ClosedChannelStore::new(
				closed_channels,
				CLOSED_CHANNEL_INFO_PERSISTENCE_PRIMARY_NAMESPACE.to_string(),
				CLOSED_CHANNEL_INFO_PERSISTENCE_SECONDARY_NAMESPACE.to_string(),
				Arc::clone(&kv_store),
				Arc::clone(&logger),
			)),
			Err(e) => {
				log_error!(logger, "Failed to read closed channel data from store: {}", e);
				return Err(BuildError::ReadFailed);
			},
		};

	let (chain_source, chain_tip_opt) = match chain_data_source_config {
		Some(ChainDataSourceConfig::Esplora { server_url, headers, sync_config }) => {
			let sync_config = sync_config.unwrap_or(EsploraSyncConfig::default());
			ChainSource::new_esplora(
				server_url.clone(),
				headers.clone(),
				sync_config,
				Arc::clone(&fee_estimator),
				Arc::clone(&tx_broadcaster),
				Arc::clone(&kv_store),
				Arc::clone(&config),
				Arc::clone(&logger),
				Arc::clone(&node_metrics),
			)
		},
		Some(ChainDataSourceConfig::Electrum { server_url, sync_config }) => {
			let sync_config = sync_config.unwrap_or(ElectrumSyncConfig::default());
			ChainSource::new_electrum(
				server_url.clone(),
				sync_config,
				Arc::clone(&fee_estimator),
				Arc::clone(&tx_broadcaster),
				Arc::clone(&kv_store),
				Arc::clone(&config),
				Arc::clone(&logger),
				Arc::clone(&node_metrics),
			)
		},
		Some(ChainDataSourceConfig::Bitcoind {
			rpc_host,
			rpc_port,
			rpc_user,
			rpc_password,
			rest_client_config,
		}) => match rest_client_config {
			Some(rest_client_config) => runtime.block_on(async {
				ChainSource::new_bitcoind_rest(
					rpc_host.clone(),
					*rpc_port,
					rpc_user.clone(),
					rpc_password.clone(),
					Arc::clone(&fee_estimator),
					Arc::clone(&tx_broadcaster),
					Arc::clone(&kv_store),
					Arc::clone(&config),
					rest_client_config.clone(),
					Arc::clone(&logger),
					Arc::clone(&node_metrics),
				)
				.await
			}),
			None => runtime.block_on(async {
				ChainSource::new_bitcoind_rpc(
					rpc_host.clone(),
					*rpc_port,
					rpc_user.clone(),
					rpc_password.clone(),
					Arc::clone(&fee_estimator),
					Arc::clone(&tx_broadcaster),
					Arc::clone(&kv_store),
					Arc::clone(&config),
					Arc::clone(&logger),
					Arc::clone(&node_metrics),
				)
				.await
			}),
		},

		None => {
			// Default to Esplora client.
			let server_url = DEFAULT_ESPLORA_SERVER_URL.to_string();
			let sync_config = EsploraSyncConfig::default();
			ChainSource::new_esplora(
				server_url.clone(),
				HashMap::new(),
				sync_config,
				Arc::clone(&fee_estimator),
				Arc::clone(&tx_broadcaster),
				Arc::clone(&kv_store),
				Arc::clone(&config),
				Arc::clone(&logger),
				Arc::clone(&node_metrics),
			)
		},
	};
	let chain_source = Arc::new(chain_source);

	// Initialize the on-chain wallet and chain access
	let xprv = bitcoin::bip32::Xpriv::new_master(config.network, &seed_bytes).map_err(|e| {
		log_error!(logger, "Failed to derive master secret: {}", e);
		BuildError::WalletSetupFailed
	})?;

	let secp_wallet = Secp256k1::new();
	let network_kind = bitcoin::NetworkKind::from(config.network);
	let mut wallet_persister =
		KVStoreWalletPersister::new(Arc::clone(&kv_store), Arc::clone(&logger));

	// Always initialize the primary BIP 84 (P2WPKH) wallet in the default KVStore namespace.
	let (bip84_descriptor, mut bip84_keymap) = Bip84(xprv, KeychainKind::External)
		.into_wallet_descriptor(&secp_wallet, network_kind)
		.map_err(|e| {
			log_error!(logger, "Failed to build external descriptor: {}", e);
			BuildError::WalletSetupFailed
		})?;
	let (bip84_change_descriptor, bip84_change_keymap) = Bip84(xprv, KeychainKind::Internal)
		.into_wallet_descriptor(&secp_wallet, network_kind)
		.map_err(|e| {
			log_error!(logger, "Failed to build internal descriptor: {}", e);
			BuildError::WalletSetupFailed
		})?;
	bip84_keymap.extend(bip84_change_keymap);
	let bip84_signer = crate::wallet::WalletSigner::Bip84(KeyMapWrapper::from(bip84_keymap));
	let bip84_bdk_wallet = load_or_create_bdk_wallet(
		bip84_descriptor,
		bip84_change_descriptor,
		config.network,
		chain_tip_opt,
		&mut wallet_persister,
		&logger,
	)?
	.0;

	let mut wallet = Wallet::new(
		bip84_bdk_wallet,
		bip84_signer,
		wallet_persister,
		Arc::clone(&tx_broadcaster),
		Arc::clone(&fee_estimator),
		Arc::clone(&payment_store),
		Arc::clone(&config),
		Arc::clone(&logger),
	);

	// Optionally attach a secondary BIP 360 P2MR + SHRINCS sub-wallet persisted under its own
	// secondary KVStore namespace ("p2mr") so the node can generate and spend both P2WPKH and
	// P2MR addresses side by side.
	if let Some(p2mr_cfg) = p2mr_wallet_config {
		if p2mr_cfg.shrincs_tree_depth == 0 || p2mr_cfg.shrincs_tree_depth > MAX_SHRINCS_TREE_DEPTH
		{
			log_error!(
				logger,
				"Invalid SHRINCS tree depth {}: must be in 1..={}",
				p2mr_cfg.shrincs_tree_depth,
				MAX_SHRINCS_TREE_DEPTH
			);
			return Err(BuildError::WalletSetupFailed);
		}
		let coin_type = if config.network == Network::Bitcoin { 0 } else { 1 };
		let fp = xprv.fingerprint(&secp_wallet);
		let structure = bdk_wallet::shrincs::Structure::balanced(p2mr_cfg.shrincs_tree_depth)
			.map_err(|e| {
				log_error!(logger, "Invalid SHRINCS structure: {}", e);
				BuildError::WalletSetupFailed
			})?;
		let state_dir = Path::new(&config.storage_dir_path).join("shrincs_state");

		// Legacy/configured primary P2MR sub-wallet on m/360'/coin'/0' + 1' ("p2mr").
		// Skipped when `DoubleProtection` is selected so default multi-tier nodes run exactly
		// the 3 dedicated P2MR tier sub-wallets without redundant chain scanning.
		if p2mr_cfg.descriptor_policy != P2mrDescriptorPolicy::DoubleProtection {
			let acct_path_str = format!("m/360'/{}'/0'", coin_type);
			let acct_path = DerivationPath::from_str(&acct_path_str).map_err(|e| {
				log_error!(logger, "Failed to parse P2MR account path: {}", e);
				BuildError::WalletSetupFailed
			})?;
			let acct_xprv = xprv.derive_priv(&secp_wallet, &acct_path).map_err(|e| {
				log_error!(logger, "Failed to derive P2MR account key: {}", e);
				BuildError::WalletSetupFailed
			})?;
			let acct_xpub = Xpub::from_priv(&secp_wallet, &acct_xprv);
			let account = format!("[{}/360'/{}'/0']{}", fp, coin_type, acct_xpub);

			let shrincs_path_str = format!("m/360'/{}'/1'", coin_type);
			let shrincs_path = DerivationPath::from_str(&shrincs_path_str).map_err(|e| {
				log_error!(logger, "Failed to parse SHRINCS derivation path: {}", e);
				BuildError::WalletSetupFailed
			})?;
			let shrincs_seed =
				bdk_wallet::shrincs::seed_from_xprv(&secp_wallet, &xprv, &shrincs_path).map_err(
					|e| {
						log_error!(logger, "Failed to derive SHRINCS seed: {}", e);
						BuildError::WalletSetupFailed
					},
				)?;
			let (shrincs_sk, shrincs_pk) =
				bdk_wallet::shrincs::scheme::keygen(&shrincs_seed, structure).map_err(|e| {
					log_error!(logger, "Failed to generate SHRINCS key: {}", e);
					BuildError::WalletSetupFailed
				})?;

			let (receive_desc, change_desc, p521_master) = match p2mr_cfg.descriptor_policy {
				P2mrDescriptorPolicy::Hybrid => (
					format!("mr(multi_mr(2,{}/0/*,shrincs({})))", account, shrincs_pk),
					format!("mr(multi_mr(2,{}/1/*,shrincs({})))", account, shrincs_pk),
					None,
				),
				P2mrDescriptorPolicy::TripleBagged => {
					let p521_root = bdk_wallet::p2mr::p521_master(&seed_bytes).map_err(|e| {
						log_error!(logger, "Failed to derive P-521 master key: {}", e);
						BuildError::WalletSetupFailed
					})?;
					let p521_account =
						bdk_wallet::p2mr::p521_account_xpub(&p521_root, network_kind, 0).map_err(
							|e| {
								log_error!(logger, "Failed to derive P-521 account xpub: {}", e);
								BuildError::WalletSetupFailed
							},
						)?;
					(
						format!(
							"mr(multi_mr(3,{}/0/*,p521({}/0/*),shrincs({})))",
							account, p521_account, shrincs_pk
						),
						format!(
							"mr(multi_mr(3,{}/1/*,p521({}/1/*),shrincs({})))",
							account, p521_account, shrincs_pk
						),
						Some(p521_root),
					)
				},
				P2mrDescriptorPolicy::DualLeaf => {
					let (recv, chg) = bdk_wallet::p2mr::wallet_descriptors(&account, &shrincs_pk);
					(recv, chg, None)
				},
				P2mrDescriptorPolicy::HashstoneThreeLeaf => {
					let p521_root = bdk_wallet::p2mr::p521_master(&seed_bytes).map_err(|e| {
						log_error!(logger, "Failed to derive P-521 master key: {}", e);
						BuildError::WalletSetupFailed
					})?;
					let p521_account =
						bdk_wallet::p2mr::p521_account_xpub(&p521_root, network_kind, 0).map_err(
							|e| {
								log_error!(logger, "Failed to derive P-521 account xpub: {}", e);
								BuildError::WalletSetupFailed
							},
						)?;
					let (recv, chg) = bdk_wallet::p2mr::wallet_descriptors_p521(
						&account,
						&p521_account,
						&shrincs_pk,
					);
					(recv, chg, Some(p521_root))
				},
				P2mrDescriptorPolicy::DoubleProtection => unreachable!(),
				P2mrDescriptorPolicy::SingleProtection => {
					let p521_root = bdk_wallet::p2mr::p521_master(&seed_bytes).map_err(|e| {
						log_error!(logger, "Failed to derive P-521 master key: {}", e);
						BuildError::WalletSetupFailed
					})?;
					let p521_account =
						bdk_wallet::p2mr::p521_account_xpub(&p521_root, network_kind, 2).map_err(
							|e| {
								log_error!(logger, "Failed to derive P-521 account xpub: {}", e);
								BuildError::WalletSetupFailed
							},
						)?;
					let (recv, chg) = bdk_wallet::p2mr::wallet_descriptors_single_protection(
						&account,
						&p521_account,
						&shrincs_pk,
					);
					(recv, chg, Some(p521_root))
				},
			};
			let initial_spend_path = match p2mr_cfg.descriptor_policy {
				P2mrDescriptorPolicy::Hybrid => P2mrSpendPath::Hybrid,
				P2mrDescriptorPolicy::TripleBagged => P2mrSpendPath::TripleBagged,
				P2mrDescriptorPolicy::DualLeaf => match p2mr_cfg.default_spend_path {
					P2mrSpendPath::Hybrid | P2mrSpendPath::TripleBagged | P2mrSpendPath::P521 => {
						P2mrSpendPath::Shrincs
					},
					other => other,
				},
				P2mrDescriptorPolicy::HashstoneThreeLeaf
				| P2mrDescriptorPolicy::SingleProtection => match p2mr_cfg.default_spend_path {
					P2mrSpendPath::Hybrid | P2mrSpendPath::TripleBagged => P2mrSpendPath::Ecc,
					other => other,
				},
				P2mrDescriptorPolicy::DoubleProtection => unreachable!(),
			};
			let mut p2mr_persister = KVStoreWalletPersister::new_with_secondary_namespace(
				Arc::clone(&kv_store),
				crate::io::BDK_WALLET_P2MR_SECONDARY_NAMESPACE,
				Arc::clone(&logger),
			);
			let (p2mr_bdk_wallet, p2mr_wallet_was_created) = load_or_create_bdk_wallet(
				receive_desc,
				change_desc,
				config.network,
				chain_tip_opt,
				&mut p2mr_persister,
				&logger,
			)?;

			// SHRINCS stateful signing counters live strictly on the local filesystem, completely
			// outside KVStore / DualStore / VSS. A restored wallet has no local state file and
			// therefore automatically falls back to stateless SHRINCS signatures (5,777 bytes)
			// instead of risking counter reuse.
			let mut state_store =
				bdk_wallet::shrincs::FileStateStore::open(&state_dir).map_err(|e| {
					log_error!(
						logger,
						"Failed to open local SHRINCS state store at {}: {}",
						state_dir.display(),
						e
					);
					BuildError::StoragePathAccessFailed
				})?;
			let existing_state = state_store.state(&shrincs_pk).map_err(|e| {
				log_error!(logger, "Failed to read local SHRINCS state: {}", e);
				BuildError::ReadFailed
			})?;
			if existing_state.is_none()
				&& p2mr_cfg.register_fresh_shrincs_state
				&& p2mr_wallet_was_created
			{
				state_store.register(&shrincs_pk).map_err(|e| {
					log_error!(logger, "Failed to register fresh SHRINCS key state: {}", e);
					BuildError::WriteFailed
				})?;
				log_info!(
					logger,
					"Registered fresh local SHRINCS state for key {} (depth {}, {} stateful sigs)",
					shrincs_pk,
					p2mr_cfg.shrincs_tree_depth,
					1u64 << p2mr_cfg.shrincs_tree_depth
				);
			} else if existing_state.is_none() {
				log_info!(
					logger,
					"No local SHRINCS state for key {}; SHRINCS spends will safely use the stateless fallback",
					shrincs_pk
				);
			}
			let shrincs_signer = bdk_wallet::shrincs::ShrincsSigner::new(
				shrincs_sk,
				crate::wallet::ShrincsStateStore::File(state_store),
			);
			let p2mr_signer = crate::wallet::WalletSigner::P2mr {
				master_xprv: xprv,
				p521_master,
				shrincs_signer,
				descriptor_policy: p2mr_cfg.descriptor_policy,
				spend_path: initial_spend_path,
			};
			let p2mr_wallet = Wallet::new(
				p2mr_bdk_wallet,
				p2mr_signer,
				p2mr_persister,
				Arc::clone(&tx_broadcaster),
				Arc::clone(&fee_estimator),
				Arc::clone(&payment_store),
				Arc::clone(&config),
				Arc::clone(&logger),
			);
			wallet.set_p2mr_subwallet(Arc::new(p2mr_wallet));
		}

		// Initialize isolated Double Protection P2MR sub-wallet
		// (`(secp256k1 + P-521) OR SHRINCS`) on deterministic paths (`m/360'/coin'/4'` for ECC,
		// `m/360'/coin'/1'` for P-521, and `m/360'/coin'/5'` for SHRINCS) under namespace
		// `"p2mr_double"`.
		let multi_leaf_initial_spend = match p2mr_cfg.default_spend_path {
			P2mrSpendPath::Shrincs => P2mrSpendPath::Shrincs,
			_ => P2mrSpendPath::Ecc,
		};
		{
			let dbl_acct_path = DerivationPath::from_str(&format!("m/360'/{}'/4'", coin_type))
				.map_err(|e| {
					log_error!(
						logger,
						"Failed to parse double-protection P2MR account path: {}",
						e
					);
					BuildError::WalletSetupFailed
				})?;
			let dbl_acct_xprv = xprv.derive_priv(&secp_wallet, &dbl_acct_path).map_err(|e| {
				log_error!(logger, "Failed to derive double-protection P2MR account key: {}", e);
				BuildError::WalletSetupFailed
			})?;
			let dbl_acct_xpub = Xpub::from_priv(&secp_wallet, &dbl_acct_xprv);
			let dbl_account = format!("[{}/360'/{}'/4']{}", fp, coin_type, dbl_acct_xpub);

			let dbl_shrincs_path = DerivationPath::from_str(&format!("m/360'/{}'/5'", coin_type))
				.map_err(|e| {
				log_error!(logger, "Failed to parse double-protection SHRINCS path: {}", e);
				BuildError::WalletSetupFailed
			})?;
			let dbl_shrincs_seed =
				bdk_wallet::shrincs::seed_from_xprv(&secp_wallet, &xprv, &dbl_shrincs_path)
					.map_err(|e| {
						log_error!(
							logger,
							"Failed to derive double-protection SHRINCS seed: {}",
							e
						);
						BuildError::WalletSetupFailed
					})?;
			let (dbl_shrincs_sk, dbl_shrincs_pk) =
				bdk_wallet::shrincs::scheme::keygen(&dbl_shrincs_seed, structure).map_err(|e| {
					log_error!(logger, "Failed to generate double-protection SHRINCS key: {}", e);
					BuildError::WalletSetupFailed
				})?;
			let dbl_p521_root = bdk_wallet::p2mr::p521_master(&seed_bytes).map_err(|e| {
				log_error!(
					logger,
					"Failed to derive P-521 master key for double protection: {}",
					e
				);
				BuildError::WalletSetupFailed
			})?;
			let dbl_p521_account =
				bdk_wallet::p2mr::p521_account_xpub(&dbl_p521_root, network_kind, 1).map_err(
					|e| {
						log_error!(
							logger,
							"Failed to derive P-521 account xpub for double protection: {}",
							e
						);
						BuildError::WalletSetupFailed
					},
				)?;
			let dbl_receive_desc = format!(
				"mr({{multi_mr(2,{}/0/*,p521({}/0/*)),pk_mr(shrincs({}))}})",
				dbl_account, dbl_p521_account, dbl_shrincs_pk
			);
			let dbl_change_desc = format!(
				"mr({{multi_mr(2,{}/1/*,p521({}/1/*)),pk_mr(shrincs({}))}})",
				dbl_account, dbl_p521_account, dbl_shrincs_pk
			);
			let mut dbl_persister = KVStoreWalletPersister::new_with_secondary_namespace(
				Arc::clone(&kv_store),
				crate::io::BDK_WALLET_P2MR_DOUBLE_SECONDARY_NAMESPACE,
				Arc::clone(&logger),
			);
			let (dbl_bdk_wallet, dbl_wallet_was_created) = load_or_create_bdk_wallet(
				dbl_receive_desc,
				dbl_change_desc,
				config.network,
				chain_tip_opt,
				&mut dbl_persister,
				&logger,
			)?;
			let mut dbl_state_store = bdk_wallet::shrincs::FileStateStore::open(&state_dir)
				.map_err(|e| {
					log_error!(
						logger,
						"Failed to open local SHRINCS state store for double protection at {}: {}",
						state_dir.display(),
						e
					);
					BuildError::StoragePathAccessFailed
				})?;
			let dbl_existing_state = dbl_state_store.state(&dbl_shrincs_pk).map_err(|e| {
				log_error!(logger, "Failed to read double-protection SHRINCS state: {}", e);
				BuildError::ReadFailed
			})?;
			if dbl_existing_state.is_none()
				&& p2mr_cfg.register_fresh_shrincs_state
				&& dbl_wallet_was_created
			{
				dbl_state_store.register(&dbl_shrincs_pk).map_err(|e| {
					log_error!(
						logger,
						"Failed to register double-protection SHRINCS key state: {}",
						e
					);
					BuildError::WriteFailed
				})?;
			}
			let dbl_shrincs_signer = bdk_wallet::shrincs::ShrincsSigner::new(
				dbl_shrincs_sk,
				crate::wallet::ShrincsStateStore::File(dbl_state_store),
			);
			let dbl_signer = crate::wallet::WalletSigner::P2mr {
				master_xprv: xprv,
				p521_master: Some(dbl_p521_root),
				shrincs_signer: dbl_shrincs_signer,
				descriptor_policy: P2mrDescriptorPolicy::DoubleProtection,
				spend_path: multi_leaf_initial_spend,
			};
			let dbl_wallet = Wallet::new(
				dbl_bdk_wallet,
				dbl_signer,
				dbl_persister,
				Arc::clone(&tx_broadcaster),
				Arc::clone(&fee_estimator),
				Arc::clone(&payment_store),
				Arc::clone(&config),
				Arc::clone(&logger),
			);
			wallet.set_p2mr_double_protection_subwallet(Arc::new(dbl_wallet));
		}

		// Initialize isolated Single Protection P2MR sub-wallet
		// (`secp256k1 -> (secp256k1 + P-521) -> SHRINCS`) on deterministic paths
		// (`m/360'/coin'/6'` for ECC, `m/360'/coin'/2'` for P-521, and `m/360'/coin'/7'` for
		// SHRINCS) under namespace `"p2mr_single"`.
		{
			let low_acct_path = DerivationPath::from_str(&format!("m/360'/{}'/6'", coin_type))
				.map_err(|e| {
					log_error!(logger, "Failed to parse single-protection P2MR account path: {}", e);
					BuildError::WalletSetupFailed
				})?;
			let low_acct_xprv = xprv.derive_priv(&secp_wallet, &low_acct_path).map_err(|e| {
				log_error!(logger, "Failed to derive single-protection P2MR account key: {}", e);
				BuildError::WalletSetupFailed
			})?;
			let low_acct_xpub = Xpub::from_priv(&secp_wallet, &low_acct_xprv);
			let low_account = format!("[{}/360'/{}'/6']{}", fp, coin_type, low_acct_xpub);

			let low_shrincs_path = DerivationPath::from_str(&format!("m/360'/{}'/7'", coin_type))
				.map_err(|e| {
				log_error!(logger, "Failed to parse single-protection SHRINCS path: {}", e);
				BuildError::WalletSetupFailed
			})?;
			let low_shrincs_seed =
				bdk_wallet::shrincs::seed_from_xprv(&secp_wallet, &xprv, &low_shrincs_path)
					.map_err(|e| {
						log_error!(
							logger,
							"Failed to derive single-protection SHRINCS seed: {}",
							e
						);
						BuildError::WalletSetupFailed
					})?;
			let (low_shrincs_sk, low_shrincs_pk) =
				bdk_wallet::shrincs::scheme::keygen(&low_shrincs_seed, structure).map_err(|e| {
					log_error!(logger, "Failed to generate single-protection SHRINCS key: {}", e);
					BuildError::WalletSetupFailed
				})?;
			let low_p521_root = bdk_wallet::p2mr::p521_master(&seed_bytes).map_err(|e| {
				log_error!(
					logger,
					"Failed to derive P-521 master key for single protection: {}",
					e
				);
				BuildError::WalletSetupFailed
			})?;
			let low_p521_account =
				bdk_wallet::p2mr::p521_account_xpub(&low_p521_root, network_kind, 2).map_err(
					|e| {
						log_error!(
							logger,
							"Failed to derive P-521 account xpub for single protection: {}",
							e
						);
						BuildError::WalletSetupFailed
					},
				)?;
			let (low_receive_desc, low_change_desc) =
				bdk_wallet::p2mr::wallet_descriptors_single_protection(
					&low_account,
					&low_p521_account,
					&low_shrincs_pk,
				);
			let mut low_persister = KVStoreWalletPersister::new_with_secondary_namespace(
				Arc::clone(&kv_store),
				crate::io::BDK_WALLET_P2MR_SINGLE_SECONDARY_NAMESPACE,
				Arc::clone(&logger),
			);
			let (low_bdk_wallet, low_wallet_was_created) = load_or_create_bdk_wallet(
				low_receive_desc,
				low_change_desc,
				config.network,
				chain_tip_opt,
				&mut low_persister,
				&logger,
			)?;
			let mut low_state_store = bdk_wallet::shrincs::FileStateStore::open(&state_dir)
				.map_err(|e| {
					log_error!(
						logger,
						"Failed to open local SHRINCS state store for single protection at {}: {}",
						state_dir.display(),
						e
					);
					BuildError::StoragePathAccessFailed
				})?;
			let low_existing_state = low_state_store.state(&low_shrincs_pk).map_err(|e| {
				log_error!(logger, "Failed to read single-protection SHRINCS state: {}", e);
				BuildError::ReadFailed
			})?;
			if low_existing_state.is_none()
				&& p2mr_cfg.register_fresh_shrincs_state
				&& low_wallet_was_created
			{
				low_state_store.register(&low_shrincs_pk).map_err(|e| {
					log_error!(
						logger,
						"Failed to register single-protection SHRINCS key state: {}",
						e
					);
					BuildError::WriteFailed
				})?;
			}
			let low_shrincs_signer = bdk_wallet::shrincs::ShrincsSigner::new(
				low_shrincs_sk,
				crate::wallet::ShrincsStateStore::File(low_state_store),
			);
			let low_signer = crate::wallet::WalletSigner::P2mr {
				master_xprv: xprv,
				p521_master: Some(low_p521_root),
				shrincs_signer: low_shrincs_signer,
				descriptor_policy: P2mrDescriptorPolicy::SingleProtection,
				spend_path: multi_leaf_initial_spend,
			};
			let low_wallet = Wallet::new(
				low_bdk_wallet,
				low_signer,
				low_persister,
				Arc::clone(&tx_broadcaster),
				Arc::clone(&fee_estimator),
				Arc::clone(&payment_store),
				Arc::clone(&config),
				Arc::clone(&logger),
			);
			wallet.set_p2mr_lowest_fee_subwallet(Arc::new(low_wallet));
		}

		// Also initialize an isolated Triple-Bagged Hashstone P2MR sub-wallet
		// (`secp256k1 + P-521 + SHRINCS`) using dedicated account paths (`m/360'/coin'/2'` for
		// ECC, `m/360'/coin'/0'` for P-521, and `m/360'/coin'/3'` for SHRINCS) so one node can
		// offer SegWit (default), Double-Bagged P2MR, and Triple-Bagged P2MR side-by-side with
		// independent local SHRINCS counter files.
		let triple_acct_path_str = format!("m/360'/{}'/2'", coin_type);
		let triple_acct_path = DerivationPath::from_str(&triple_acct_path_str).map_err(|e| {
			log_error!(logger, "Failed to parse triple-bagged P2MR account path: {}", e);
			BuildError::WalletSetupFailed
		})?;
		let triple_acct_xprv = xprv.derive_priv(&secp_wallet, &triple_acct_path).map_err(|e| {
			log_error!(logger, "Failed to derive triple-bagged P2MR account key: {}", e);
			BuildError::WalletSetupFailed
		})?;
		let triple_acct_xpub = Xpub::from_priv(&secp_wallet, &triple_acct_xprv);
		let triple_account = format!("[{}/360'/{}'/2']{}", fp, coin_type, triple_acct_xpub);

		let triple_shrincs_path_str = format!("m/360'/{}'/3'", coin_type);
		let triple_shrincs_path =
			DerivationPath::from_str(&triple_shrincs_path_str).map_err(|e| {
				log_error!(logger, "Failed to parse triple-bagged SHRINCS path: {}", e);
				BuildError::WalletSetupFailed
			})?;
		let triple_shrincs_seed =
			bdk_wallet::shrincs::seed_from_xprv(&secp_wallet, &xprv, &triple_shrincs_path)
				.map_err(|e| {
					log_error!(logger, "Failed to derive triple-bagged SHRINCS seed: {}", e);
					BuildError::WalletSetupFailed
				})?;
		let (triple_shrincs_sk, triple_shrincs_pk) =
			bdk_wallet::shrincs::scheme::keygen(&triple_shrincs_seed, structure).map_err(|e| {
				log_error!(logger, "Failed to generate triple-bagged SHRINCS key: {}", e);
				BuildError::WalletSetupFailed
			})?;
		let triple_p521_root = bdk_wallet::p2mr::p521_master(&seed_bytes).map_err(|e| {
			log_error!(logger, "Failed to derive P-521 master key for triple-bagged P2MR: {}", e);
			BuildError::WalletSetupFailed
		})?;
		let triple_p521_account = bdk_wallet::p2mr::p521_account_xpub(
			&triple_p521_root,
			network_kind,
			0,
		)
		.map_err(|e| {
			log_error!(logger, "Failed to derive P-521 account xpub for triple-bagged P2MR: {}", e);
			BuildError::WalletSetupFailed
		})?;
		let triple_receive_desc = format!(
			"mr(multi_mr(3,{}/0/*,p521({}/0/*),shrincs({})))",
			triple_account, triple_p521_account, triple_shrincs_pk
		);
		let triple_change_desc = format!(
			"mr(multi_mr(3,{}/1/*,p521({}/1/*),shrincs({})))",
			triple_account, triple_p521_account, triple_shrincs_pk
		);
		let mut triple_persister = KVStoreWalletPersister::new_with_secondary_namespace(
			Arc::clone(&kv_store),
			crate::io::BDK_WALLET_P2MR_TRIPLE_SECONDARY_NAMESPACE,
			Arc::clone(&logger),
		);
		let (triple_bdk_wallet, triple_wallet_was_created) = load_or_create_bdk_wallet(
			triple_receive_desc,
			triple_change_desc,
			config.network,
			chain_tip_opt,
			&mut triple_persister,
			&logger,
		)?;
		let mut triple_state_store = bdk_wallet::shrincs::FileStateStore::open(&state_dir)
			.map_err(|e| {
				log_error!(
					logger,
					"Failed to open local SHRINCS state store for triple-bagged P2MR at {}: {}",
					state_dir.display(),
					e
				);
				BuildError::StoragePathAccessFailed
			})?;
		let triple_existing_state = triple_state_store.state(&triple_shrincs_pk).map_err(|e| {
			log_error!(logger, "Failed to read triple-bagged SHRINCS state: {}", e);
			BuildError::ReadFailed
		})?;
		if triple_existing_state.is_none()
			&& p2mr_cfg.register_fresh_shrincs_state
			&& triple_wallet_was_created
		{
			triple_state_store.register(&triple_shrincs_pk).map_err(|e| {
				log_error!(logger, "Failed to register triple-bagged SHRINCS key state: {}", e);
				BuildError::WriteFailed
			})?;
		}
		let triple_shrincs_signer = bdk_wallet::shrincs::ShrincsSigner::new(
			triple_shrincs_sk,
			crate::wallet::ShrincsStateStore::File(triple_state_store),
		);
		let triple_signer = crate::wallet::WalletSigner::P2mr {
			master_xprv: xprv,
			p521_master: Some(triple_p521_root),
			shrincs_signer: triple_shrincs_signer,
			descriptor_policy: P2mrDescriptorPolicy::TripleBagged,
			spend_path: P2mrSpendPath::TripleBagged,
		};
		let triple_wallet = Wallet::new(
			triple_bdk_wallet,
			triple_signer,
			triple_persister,
			Arc::clone(&tx_broadcaster),
			Arc::clone(&fee_estimator),
			Arc::clone(&payment_store),
			Arc::clone(&config),
			Arc::clone(&logger),
		);
		wallet.set_p2mr_triple_subwallet(Arc::new(triple_wallet));
	}

	let wallet = Arc::new(wallet);

	// Initialize the KeysManager
	let cur_time = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_err(|e| {
		log_error!(logger, "Failed to get current time: {}", e);
		BuildError::InvalidSystemTime
	})?;

	let ldk_seed_bytes: [u8; 32] = xprv.private_key.secret_bytes();
	let keys_manager = Arc::new(KeysManager::new(
		&ldk_seed_bytes,
		cur_time.as_secs(),
		cur_time.subsec_nanos(),
		Arc::clone(&wallet),
		Arc::clone(&logger),
	));

	let peer_storage_key = keys_manager.get_peer_storage_key();
	let persister = Arc::new(Persister::new(
		Arc::clone(&kv_store),
		Arc::clone(&logger),
		PERSISTER_MAX_PENDING_UPDATES,
		Arc::clone(&keys_manager),
		Arc::clone(&keys_manager),
		Arc::clone(&tx_broadcaster),
		Arc::clone(&fee_estimator),
	));

	// Read ChannelMonitor state from store
	let channel_monitors = match persister.read_all_channel_monitors_with_updates() {
		Ok(monitors) => monitors,
		Err(e) => {
			if e.kind() == lightning::io::ErrorKind::NotFound {
				Vec::new()
			} else {
				log_error!(logger, "Failed to read channel monitors from store: {}", e.to_string());
				return Err(BuildError::ReadFailed);
			}
		},
	};

	// Initialize the ChainMonitor
	let chain_monitor: Arc<ChainMonitor> = Arc::new(chainmonitor::ChainMonitor::new(
		Some(Arc::clone(&chain_source)),
		Arc::clone(&tx_broadcaster),
		Arc::clone(&logger),
		Arc::clone(&fee_estimator),
		Arc::clone(&persister),
		Arc::clone(&keys_manager),
		peer_storage_key,
		false,
	));

	// Initialize the network graph, scorer, and router
	let network_graph =
		match io::utils::read_network_graph(Arc::clone(&kv_store), Arc::clone(&logger)) {
			Ok(graph) => Arc::new(graph),
			Err(e) => {
				if e.kind() == std::io::ErrorKind::NotFound {
					Arc::new(Graph::new(config.network.into(), Arc::clone(&logger)))
				} else {
					log_error!(logger, "Failed to read network graph from store: {}", e);
					return Err(BuildError::ReadFailed);
				}
			},
		};

	let local_scorer = match io::utils::read_scorer(
		Arc::clone(&kv_store),
		Arc::clone(&network_graph),
		Arc::clone(&logger),
	) {
		Ok(scorer) => scorer,
		Err(e) => {
			if e.kind() == std::io::ErrorKind::NotFound {
				let params = ProbabilisticScoringDecayParameters::default();
				ProbabilisticScorer::new(params, Arc::clone(&network_graph), Arc::clone(&logger))
			} else {
				log_error!(logger, "Failed to read scoring data from store: {}", e);
				return Err(BuildError::ReadFailed);
			}
		},
	};

	let scorer = Arc::new(Mutex::new(CombinedScorer::new(local_scorer)));

	// Restore external pathfinding scores from cache if possible.
	match read_external_pathfinding_scores_from_cache(Arc::clone(&kv_store), Arc::clone(&logger)) {
		Ok(external_scores) => {
			scorer.lock().unwrap().merge(external_scores, cur_time);
			log_trace!(logger, "External scores from cache merged successfully");
		},
		Err(e) => {
			if e.kind() != std::io::ErrorKind::NotFound {
				log_error!(logger, "Error while reading external scores from cache: {}", e);
				return Err(BuildError::ReadFailed);
			}
		},
	}

	// let scoring_fee_params = ProbabilisticScoringFeeParameters::default();
	let scoring_fee_params = ProbabilisticScoringFeeParameters {
		// Penalize longer routes https://blog.mutinywallet.com/fixing-payment-reliability/
		// * 4 recommended by BlueMatt // https://github.com/lightningdevkit/rust-lightning/issues/3040
		base_penalty_amount_multiplier_msat: ProbabilisticScoringFeeParameters::default()
			.base_penalty_amount_multiplier_msat
			* 100,
		base_penalty_msat: ProbabilisticScoringFeeParameters::default().base_penalty_msat * 100,
		..Default::default()
	};
	let router = Arc::new(DefaultRouter::new(
		Arc::clone(&network_graph),
		Arc::clone(&logger),
		Arc::clone(&keys_manager),
		Arc::clone(&scorer),
		scoring_fee_params,
	));

	let mut user_config = default_user_config(&config);

	let pq_channels_active = matches!(config.network, Network::Signet | Network::Regtest)
		&& (p2mr_wallet_config.is_some() || effective_pq_p2p_config.is_pq_enabled());
	if pq_channels_active {
		user_config.channel_handshake_config.pq_channel_policy =
			Some(crate::pq::ChannelCryptoPolicy::HashstonePreferred {
				preferred: lightning_types::features::ChannelCryptoType::P2mrHashstoneTree,
				allow_fallback_tiers: true,
				allow_classical_fallback: false,
			});
	}

	if liquidity_source_config.and_then(|lsc| lsc.lsps2_service.as_ref()).is_some() {
		// If we act as an LSPS2 service, we need to be able to intercept HTLCs and forward the
		// information to the service handler.
		user_config.htlc_interception_flags =
			lightning::util::config::HTLCInterceptionFlags::ToInterceptSCIDs as u8;

		// If we act as an LSPS2 service, we allow forwarding to unannounced channels.
		user_config.accept_forwards_to_priv_channels = true;

		// If we act as an LSPS2 service, set the HTLC-value-in-flight to 100% of the channel value
		// to ensure we can forward the initial payment.
		user_config
			.channel_handshake_config
			.announced_channel_max_inbound_htlc_value_in_flight_percentage = 100;
		user_config
			.channel_handshake_config
			.unannounced_channel_max_inbound_htlc_value_in_flight_percentage = 100;
	}

	if let Some(role) = async_payments_role {
		match role {
			AsyncPaymentsRole::Server => {
				user_config.accept_forwards_to_priv_channels = true;
				user_config.enable_htlc_hold = true;
			},
			AsyncPaymentsRole::Client => user_config.hold_outbound_htlcs_at_next_hop = true,
		}
	}

	let message_router =
		Arc::new(MessageRouter::new(Arc::clone(&network_graph), Arc::clone(&keys_manager)));

	// Initialize the ChannelManager
	let channel_manager = {
		let channel_manager_bytes = match KVStoreSync::read(
			&*kv_store,
			CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
			CHANNEL_MANAGER_PERSISTENCE_KEY,
		) {
			Ok(res) => Some(res),
			Err(e) if e.kind() == lightning::io::ErrorKind::NotFound => None,
			Err(e) => {
				log_error!(logger, "Failed to read channel manager from store: {}", e);
				return Err(BuildError::ReadFailed);
			},
		};

		if let Some(res) = channel_manager_bytes {
			let mut reader = Cursor::new(res);
			let channel_monitor_references =
				channel_monitors.iter().map(|(_, chanmon)| chanmon).collect();
			let read_args = ChannelManagerReadArgs::new(
				Arc::clone(&keys_manager),
				Arc::clone(&keys_manager),
				Arc::clone(&keys_manager),
				Arc::clone(&fee_estimator),
				Arc::clone(&chain_monitor),
				Arc::clone(&tx_broadcaster),
				Arc::clone(&router),
				Arc::clone(&message_router),
				Arc::clone(&logger),
				user_config,
				channel_monitor_references,
			);
			let (_locator, channel_manager) =
				<(BlockLocator, ChannelManager)>::read(&mut reader, read_args).map_err(|e| {
					log_error!(logger, "Failed to read channel manager from store: {}", e);
					BuildError::ReadFailed
				})?;
			channel_manager
		} else {
			// We're starting a fresh node.
			let best_block =
				chain_tip_opt.unwrap_or_else(|| BlockLocator::from_network(config.network));

			let chain_params = ChainParameters { network: config.network.into(), best_block };
			channelmanager::ChannelManager::new(
				Arc::clone(&fee_estimator),
				Arc::clone(&chain_monitor),
				Arc::clone(&tx_broadcaster),
				Arc::clone(&router),
				Arc::clone(&message_router),
				Arc::clone(&logger),
				Arc::clone(&keys_manager),
				Arc::clone(&keys_manager),
				Arc::clone(&keys_manager),
				user_config,
				chain_params,
				cur_time.as_secs() as u32,
			)
		}
	};

	let channel_manager = Arc::new(channel_manager);

	// Give ChannelMonitors to ChainMonitor
	for (_blockhash, channel_monitor) in channel_monitors.into_iter() {
		let channel_id = channel_monitor.channel_id();
		chain_monitor.watch_channel(channel_id, channel_monitor).map_err(|e| {
			log_error!(logger, "Failed to watch channel monitor: {:?}", e);
			BuildError::InvalidChannelMonitor
		})?;
	}

	// Initialize the PeerManager
	let onion_messenger: Arc<OnionMessenger> =
		if let Some(AsyncPaymentsRole::Server) = async_payments_role {
			Arc::new(OnionMessenger::new_with_offline_peer_interception(
				Arc::clone(&keys_manager),
				Arc::clone(&keys_manager),
				Arc::clone(&logger),
				Arc::clone(&channel_manager),
				message_router,
				Arc::clone(&channel_manager),
				Arc::clone(&channel_manager),
				IgnoringMessageHandler {},
				IgnoringMessageHandler {},
				false,
			))
		} else {
			Arc::new(OnionMessenger::new(
				Arc::clone(&keys_manager),
				Arc::clone(&keys_manager),
				Arc::clone(&logger),
				Arc::clone(&channel_manager),
				message_router,
				Arc::clone(&channel_manager),
				Arc::clone(&channel_manager),
				IgnoringMessageHandler {},
				IgnoringMessageHandler {},
			))
		};
	let ephemeral_bytes: [u8; 32] = keys_manager.get_secure_random_bytes();

	// Initialize the GossipSource
	// Use the configured gossip source, if the user set one, otherwise default to P2PNetwork.
	let gossip_source_config = gossip_source_config.unwrap_or(&GossipSourceConfig::P2PNetwork);

	let gossip_source = match gossip_source_config {
		GossipSourceConfig::P2PNetwork => {
			let p2p_source = Arc::new(GossipSource::new_p2p(
				Arc::clone(&network_graph),
				Arc::clone(&chain_source),
				Arc::clone(&runtime),
				Arc::clone(&logger),
			));

			// Reset the RGS sync timestamp in case we somehow switch gossip sources
			{
				let mut locked_node_metrics = node_metrics.write().unwrap();
				locked_node_metrics.latest_rgs_snapshot_timestamp = None;
				write_node_metrics(
					&*locked_node_metrics,
					Arc::clone(&kv_store),
					Arc::clone(&logger),
				)
				.map_err(|e| {
					log_error!(logger, "Failed writing to store: {}", e);
					BuildError::WriteFailed
				})?;
			}
			p2p_source
		},
		GossipSourceConfig::RapidGossipSync(rgs_server) => {
			let stored_timestamp =
				node_metrics.read().unwrap().latest_rgs_snapshot_timestamp.unwrap_or(0);
			let graph_channel_count = network_graph.read_only().channels().len();

			// If the graph is sparse but we have a stored timestamp, force a full sync
			// from timestamp 0. This handles cases where the graph failed to persist
			// (e.g., VSS size limits) but the RGS timestamp was saved successfully.
			let latest_sync_timestamp = if stored_timestamp > 0 && graph_channel_count < 1000 {
				log_info!(
					logger,
					"Network graph has only {} channels but RGS timestamp is {}. Forcing full RGS sync.",
					graph_channel_count,
					stored_timestamp
				);
				0
			} else {
				stored_timestamp
			};

			Arc::new(GossipSource::new_rgs(
				rgs_server.clone(),
				latest_sync_timestamp,
				Arc::clone(&network_graph),
				Arc::clone(&logger),
			))
		},
	};

	let pq_channel_manager = if pq_channels_active {
		let shrincs_store = crate::pq::open_local_shrincs_counter_store(std::path::Path::new(
			&config.storage_dir_path,
		))
		.map_err(|e| {
			log_error!(logger, "Failed to open local SHRINCS counter store: {}", e);
			BuildError::WalletSetupFailed
		})?;
		let our_node_id = keys_manager.get_node_id(lightning::sign::Recipient::Node).ok();
		let factory =
			crate::pq::LocalPqChannelSignerFactory::new(seed_bytes, config.network, shrincs_store);
		Some(Arc::new(crate::pq::PqChannelManager::new(
			crate::pq::PqChannelManagerConfig { our_node_id, ..Default::default() },
			factory,
		)))
	} else {
		None
	};

	let (liquidity_source, custom_message_handler) =
		if let Some(lsc) = liquidity_source_config.as_ref() {
			let mut liquidity_source_builder = LiquiditySourceBuilder::new(
				Arc::clone(&wallet),
				Arc::clone(&channel_manager),
				Arc::clone(&keys_manager),
				Arc::clone(&tx_broadcaster),
				Arc::clone(&kv_store),
				Arc::clone(&config),
				Arc::clone(&logger),
			);

			lsc.lsps1_client.as_ref().map(|config| {
				liquidity_source_builder.lsps1_client(
					config.node_id,
					config.address.clone(),
					config.token.clone(),
				)
			});

			lsc.lsps2_client.as_ref().map(|config| {
				liquidity_source_builder.lsps2_client(
					config.node_id,
					config.address.clone(),
					config.token.clone(),
				)
			});

			lsc.lsps7_client.as_ref().map(|config| {
				liquidity_source_builder.lsps7_client(
					config.node_id,
					config.address.clone(),
					config.token.clone(),
				)
			});

			let promise_secret = {
				let lsps_xpriv = derive_xprv(
					Arc::clone(&config),
					&seed_bytes,
					LSPS_HARDENED_CHILD_INDEX,
					Arc::clone(&logger),
				)?;
				lsps_xpriv.private_key.secret_bytes()
			};
			lsc.lsps2_service.as_ref().map(|config| {
				liquidity_source_builder.lsps2_service(promise_secret, config.clone())
			});

			let liquidity_source = runtime
				.block_on(async move { liquidity_source_builder.build().await.map(Arc::new) })?;
			let custom_message_handler = Arc::new(NodeCustomMessageHandler::new_liquidity(
				Arc::clone(&liquidity_source),
				Arc::clone(&logger),
				pq_channel_manager.clone(),
			));
			(Some(liquidity_source), custom_message_handler)
		} else {
			(None, Arc::new(NodeCustomMessageHandler::new_ignoring(pq_channel_manager.clone())))
		};

	let msg_handler = match gossip_source.as_gossip_sync() {
		GossipSync::P2P(p2p_gossip_sync) => MessageHandler {
			chan_handler: Arc::clone(&channel_manager),
			route_handler: Arc::clone(&p2p_gossip_sync)
				as Arc<dyn RoutingMessageHandler + Sync + Send>,
			onion_message_handler: Arc::clone(&onion_messenger),
			custom_message_handler,
			send_only_message_handler: Arc::clone(&chain_monitor),
		},
		GossipSync::Rapid(_) => MessageHandler {
			chan_handler: Arc::clone(&channel_manager),
			route_handler: Arc::new(IgnoringMessageHandler {})
				as Arc<dyn RoutingMessageHandler + Sync + Send>,
			onion_message_handler: Arc::clone(&onion_messenger),
			custom_message_handler,
			send_only_message_handler: Arc::clone(&chain_monitor),
		},
		GossipSync::None => {
			unreachable!("We must always have a gossip sync!");
		},
	};

	let cur_time = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_err(|e| {
		log_error!(logger, "Failed to get current time: {}", e);
		BuildError::InvalidSystemTime
	})?;

	let peer_manager = Arc::new(PeerManager::new(
		msg_handler,
		cur_time.as_secs().try_into().map_err(|e| {
			log_error!(logger, "Failed to get current time: {}", e);
			BuildError::InvalidSystemTime
		})?,
		&ephemeral_bytes,
		Arc::clone(&logger),
		Arc::clone(&keys_manager),
	));

	if let Some(ref kp) = pq_transport_keypair {
		peer_manager.set_pq_transport_keypair(Some((**kp).clone()));
	}

	liquidity_source.as_ref().map(|l| l.set_peer_manager(Arc::clone(&peer_manager)));

	let connection_manager =
		Arc::new(ConnectionManager::new(Arc::clone(&peer_manager), Arc::clone(&logger)));

	let output_sweeper = match io::utils::read_output_sweeper(
		Arc::clone(&tx_broadcaster),
		Arc::clone(&fee_estimator),
		Arc::clone(&chain_source),
		Arc::clone(&keys_manager),
		Arc::clone(&kv_store),
		Arc::clone(&logger),
	) {
		Ok(output_sweeper) => Arc::new(output_sweeper),
		Err(e) => {
			if e.kind() == std::io::ErrorKind::NotFound {
				Arc::new(OutputSweeper::new(
					channel_manager.current_best_block(),
					Arc::clone(&tx_broadcaster),
					Arc::clone(&fee_estimator),
					Some(Arc::clone(&chain_source)),
					Arc::clone(&keys_manager),
					Arc::clone(&keys_manager),
					Arc::clone(&kv_store),
					Arc::clone(&logger),
				))
			} else {
				log_error!(logger, "Failed to read output sweeper data from store: {}", e);
				return Err(BuildError::ReadFailed);
			}
		},
	};

	let event_queue = match io::utils::read_event_queue(Arc::clone(&kv_store), Arc::clone(&logger))
	{
		Ok(event_queue) => Arc::new(event_queue),
		Err(e) => {
			if e.kind() == std::io::ErrorKind::NotFound {
				Arc::new(EventQueue::new(Arc::clone(&kv_store), Arc::clone(&logger)))
			} else {
				log_error!(logger, "Failed to read event queue from store: {}", e);
				return Err(BuildError::ReadFailed);
			}
		},
	};

	let peer_store = match io::utils::read_peer_info(Arc::clone(&kv_store), Arc::clone(&logger)) {
		Ok(peer_store) => Arc::new(peer_store),
		Err(e) => {
			if e.kind() == std::io::ErrorKind::NotFound {
				Arc::new(PeerStore::new(Arc::clone(&kv_store), Arc::clone(&logger)))
			} else {
				log_error!(logger, "Failed to read peer data from store: {}", e);
				return Err(BuildError::ReadFailed);
			}
		},
	};

	let om_mailbox = if let Some(AsyncPaymentsRole::Server) = async_payments_role {
		Some(Arc::new(OnionMessageMailbox::new()))
	} else {
		None
	};

	let (stop_sender, _) = tokio::sync::watch::channel(());
	let (background_processor_stop_sender, _) = tokio::sync::watch::channel(());
	let is_running = Arc::new(RwLock::new(false));

	let pathfinding_scores_sync_url = pathfinding_scores_sync_config.map(|c| c.url.clone());

	Ok(Node {
		runtime,
		stop_sender,
		background_processor_stop_sender,
		config,
		wallet,
		chain_source,
		tx_broadcaster,
		fee_estimator,
		event_queue,
		channel_manager,
		chain_monitor,
		output_sweeper,
		peer_manager,
		onion_messenger,
		connection_manager,
		keys_manager,
		network_graph,
		gossip_source,
		pathfinding_scores_sync_url,
		liquidity_source,
		kv_store,
		logger,
		_router: router,
		scorer,
		peer_store,
		payment_store,
		closed_channel_store,
		is_running,
		node_metrics,
		om_mailbox,
		async_payments_role,
		pq_p2p_config: effective_pq_p2p_config,
		pq_transport_keypair,
		pq_onion_keypair,
		pq_gossip_keypair,
		pq_channel_manager,
	})
}

fn load_or_create_bdk_wallet<D>(
	descriptor: D, change_descriptor: D, network: Network, chain_tip_opt: Option<BlockLocator>,
	wallet_persister: &mut KVStoreWalletPersister, logger: &Arc<Logger>,
) -> Result<(bdk_wallet::PersistedWallet<KVStoreWalletPersister>, bool), BuildError>
where
	D: IntoWalletDescriptor + Send + Clone + 'static,
{
	let wallet_opt = BdkWallet::load()
		.descriptor(KeychainKind::External, Some(descriptor.clone()))
		.descriptor(KeychainKind::Internal, Some(change_descriptor.clone()))
		.check_network(network)
		.load_wallet(wallet_persister)
		.map_err(|e| match e {
			bdk_wallet::LoadWithPersistError::InvalidChangeSet(
				bdk_wallet::LoadError::Mismatch(bdk_wallet::LoadMismatch::Network {
					loaded,
					expected,
				}),
			) => {
				log_error!(
					logger,
					"Failed to setup wallet: Networks do not match. Expected {} but got {}",
					expected,
					loaded
				);
				BuildError::NetworkMismatch
			},
			_ => {
				log_error!(logger, "Failed to set up wallet: {}", e);
				BuildError::WalletSetupFailed
			},
		})?;
	match wallet_opt {
		Some(wallet) => Ok((wallet, false)),
		None => {
			if wallet_persister.has_any_persisted_keys().map_err(|e| {
				log_error!(logger, "Failed to list persisted wallet metadata: {}", e);
				BuildError::ReadFailed
			})? {
				log_error!(
					logger,
					"Refusing to create a new wallet over incomplete persisted metadata"
				);
				return Err(BuildError::WalletSetupFailed);
			}

			let mut wallet = BdkWallet::create(descriptor, change_descriptor)
				.network(network)
				.create_wallet(wallet_persister)
				.map_err(|e| {
					log_error!(logger, "Failed to set up wallet: {}", e);
					BuildError::WalletSetupFailed
				})?;

			if let Some(best_block) = chain_tip_opt {
				// Insert the first checkpoint if we have it, to avoid resyncing from genesis.
				// TODO: Use a proper wallet birthday once BDK supports it.
				let mut latest_checkpoint = wallet.latest_checkpoint();
				let block_id =
					bdk_chain::BlockId { height: best_block.height, hash: best_block.block_hash };
				latest_checkpoint = latest_checkpoint.insert(block_id);
				let update =
					bdk_wallet::Update { chain: Some(latest_checkpoint), ..Default::default() };
				wallet.apply_update(update).map_err(|e| {
					log_error!(logger, "Failed to apply checkpoint during wallet setup: {}", e);
					BuildError::WalletSetupFailed
				})?;
			}
			Ok((wallet, true))
		},
	}
}

fn optionally_install_rustls_cryptoprovider() {
	// Acquire a global Mutex, ensuring that only one process at a time install the provider. This
	// is mostly required for running tests concurrently.
	static INIT_CRYPTO: Once = Once::new();

	INIT_CRYPTO.call_once(|| {
		// Ensure we always install a `CryptoProvider` for `rustls` if it was somehow not previously installed by now.
		if rustls::crypto::CryptoProvider::get_default().is_none() {
			#[allow(deprecated)]
			let _ = rustls::crypto::ring::default_provider().install_default();
		}

		// Refuse to startup without TLS support. Better to catch it now than even later at runtime.
		assert!(
			rustls::crypto::CryptoProvider::get_default().is_some(),
			"We need to have a CryptoProvider"
		);
	});
}

/// Sets up the node logger.
fn setup_logger(
	log_writer_config: &Option<LogWriterConfig>, config: &Config,
) -> Result<Arc<Logger>, BuildError> {
	let logger = match log_writer_config {
		Some(LogWriterConfig::File { log_file_path, max_log_level }) => {
			let log_file_path = log_file_path
				.clone()
				.unwrap_or_else(|| format!("{}/{}", config.storage_dir_path, DEFAULT_LOG_FILENAME));
			let max_log_level = max_log_level.unwrap_or_else(|| DEFAULT_LOG_LEVEL);

			Logger::new_fs_writer(log_file_path, max_log_level)
				.map_err(|_| BuildError::LoggerSetupFailed)?
		},
		Some(LogWriterConfig::Log) => Logger::new_log_facade(),

		Some(LogWriterConfig::Custom(custom_log_writer)) => {
			Logger::new_custom_writer(Arc::clone(&custom_log_writer))
		},
		None => {
			// Default to use `FileWriter`
			let log_file_path = format!("{}/{}", config.storage_dir_path, DEFAULT_LOG_FILENAME);
			let log_level = DEFAULT_LOG_LEVEL;
			Logger::new_fs_writer(log_file_path, log_level)
				.map_err(|_| BuildError::LoggerSetupFailed)?
		},
	};

	Ok(Arc::new(logger))
}

fn derive_xprv(
	config: Arc<Config>, seed_bytes: &[u8; 64], hardened_child_index: u32, logger: Arc<Logger>,
) -> Result<Xpriv, BuildError> {
	let xprv = Xpriv::new_master(config.network, seed_bytes).map_err(|e| {
		log_error!(logger, "Failed to derive master secret: {}", e);
		BuildError::WalletSetupFailed
	})?;

	xprv.derive_priv(&Secp256k1::new(), &[ChildNumber::Hardened { index: hardened_child_index }])
		.map_err(|e| {
			log_error!(logger, "Failed to derive hardened child secret: {}", e);
			BuildError::WalletSetupFailed
		})
}

/// Sanitize the user-provided node alias to ensure that it is a valid protocol-specified UTF-8 string.
pub(crate) fn sanitize_alias(alias_str: &str) -> Result<NodeAlias, BuildError> {
	let alias = alias_str.trim();

	// Alias must be 32-bytes long or less.
	if alias.as_bytes().len() > 32 {
		return Err(BuildError::InvalidNodeAlias);
	}

	let mut bytes = [0u8; 32];
	bytes[..alias.as_bytes().len()].copy_from_slice(alias.as_bytes());
	Ok(NodeAlias(bytes))
}

#[cfg(test)]
mod tests {
	use std::future::Future;
	use std::pin::Pin;
	use std::sync::Arc;

	use lightning::io;
	use lightning::util::persist::{
		KVStore, KVStoreSync, CHANNEL_MANAGER_PERSISTENCE_KEY,
		CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
		CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
	};

	use super::{sanitize_alias, BuildError, NodeAlias, NodeBuilder};
	use crate::entropy::NodeEntropy;
	use crate::io::test_utils::InMemoryStore;
	use crate::types::DynStore;

	struct ChannelManagerReadFailingStore(InMemoryStore);

	impl ChannelManagerReadFailingStore {
		fn fails_read(primary_namespace: &str, secondary_namespace: &str, key: &str) -> bool {
			primary_namespace == CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE
				&& secondary_namespace == CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE
				&& key == CHANNEL_MANAGER_PERSISTENCE_KEY
		}
	}

	impl KVStoreSync for ChannelManagerReadFailingStore {
		fn read(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
		) -> io::Result<Vec<u8>> {
			if Self::fails_read(primary_namespace, secondary_namespace, key) {
				return Err(io::Error::new(io::ErrorKind::Other, "channel manager read failed"));
			}
			KVStoreSync::read(&self.0, primary_namespace, secondary_namespace, key)
		}

		fn write(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
		) -> io::Result<()> {
			KVStoreSync::write(&self.0, primary_namespace, secondary_namespace, key, buf)
		}

		fn remove(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
		) -> io::Result<()> {
			KVStoreSync::remove(&self.0, primary_namespace, secondary_namespace, key, lazy)
		}

		fn list(
			&self, primary_namespace: &str, secondary_namespace: &str,
		) -> io::Result<Vec<String>> {
			KVStoreSync::list(&self.0, primary_namespace, secondary_namespace)
		}
	}

	impl KVStore for ChannelManagerReadFailingStore {
		fn read(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
		) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, io::Error>> + 'static + Send>> {
			let res = KVStoreSync::read(self, primary_namespace, secondary_namespace, key);
			Box::pin(async move { res })
		}

		fn write(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
		) -> Pin<Box<dyn Future<Output = Result<(), io::Error>> + 'static + Send>> {
			let res = KVStoreSync::write(self, primary_namespace, secondary_namespace, key, buf);
			Box::pin(async move { res })
		}

		fn remove(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
		) -> Pin<Box<dyn Future<Output = Result<(), io::Error>> + 'static + Send>> {
			let res = KVStoreSync::remove(self, primary_namespace, secondary_namespace, key, lazy);
			Box::pin(async move { res })
		}

		fn list(
			&self, primary_namespace: &str, secondary_namespace: &str,
		) -> Pin<Box<dyn Future<Output = Result<Vec<String>, io::Error>> + 'static + Send>> {
			let res = KVStoreSync::list(self, primary_namespace, secondary_namespace);
			Box::pin(async move { res })
		}
	}

	#[test]
	fn channel_manager_read_failure_fails_build() {
		let mut builder = NodeBuilder::new();
		builder.set_log_facade_logger();
		#[cfg(not(feature = "uniffi"))]
		let node_entropy = NodeEntropy::from_seed_bytes([42; 64]);
		#[cfg(feature = "uniffi")]
		let node_entropy = NodeEntropy::from_seed_bytes(vec![42; 64]).unwrap();
		let store: Arc<DynStore> = Arc::new(ChannelManagerReadFailingStore(InMemoryStore::new()));

		let result = builder.build_with_store(node_entropy, store);

		assert!(matches!(result, Err(BuildError::ReadFailed)));
	}

	#[test]
	fn sanitize_empty_node_alias() {
		// Empty node alias
		let alias = "";
		let mut buf = [0u8; 32];
		buf[..alias.as_bytes().len()].copy_from_slice(alias.as_bytes());

		let expected_node_alias = NodeAlias([0; 32]);
		let node_alias = sanitize_alias(alias).unwrap();
		assert_eq!(node_alias, expected_node_alias);
	}

	#[test]
	fn sanitize_alias_with_sandwiched_null() {
		// Alias with emojis
		let alias = "I\u{1F496}LDK-Node!";
		let mut buf = [0u8; 32];
		buf[..alias.as_bytes().len()].copy_from_slice(alias.as_bytes());
		let expected_alias = NodeAlias(buf);

		let user_provided_alias = "I\u{1F496}LDK-Node!\0\u{26A1}";
		let node_alias = sanitize_alias(user_provided_alias).unwrap();

		let node_alias_display = format!("{}", node_alias);

		assert_eq!(alias, &node_alias_display);
		assert_ne!(expected_alias, node_alias);
	}

	#[test]
	fn sanitize_alias_gt_32_bytes() {
		let alias = "This is a string longer than thirty-two bytes!"; // 46 bytes
		let node = sanitize_alias(alias);
		assert_eq!(node.err().unwrap(), BuildError::InvalidNodeAlias);
	}

	fn test_node_entropy(seed: [u8; 64]) -> NodeEntropy {
		#[cfg(not(feature = "uniffi"))]
		{
			NodeEntropy::from_seed_bytes(seed)
		}
		#[cfg(feature = "uniffi")]
		{
			NodeEntropy::from_seed_bytes(seed.to_vec()).unwrap()
		}
	}

	struct TestTempDir(std::path::PathBuf);

	impl TestTempDir {
		fn new(prefix: &str) -> Self {
			use std::sync::atomic::{AtomicU64, Ordering};
			static COUNTER: AtomicU64 = AtomicU64::new(0);
			let n = COUNTER.fetch_add(1, Ordering::Relaxed);
			let path = std::env::temp_dir().join(format!(
				"ldk-node-{}-{}-{}",
				prefix,
				std::process::id(),
				n
			));
			let _ = std::fs::remove_dir_all(&path);
			std::fs::create_dir_all(&path).unwrap();
			Self(path)
		}

		fn path(&self) -> &std::path::Path {
			&self.0
		}
	}

	impl Drop for TestTempDir {
		fn drop(&mut self) {
			let _ = std::fs::remove_dir_all(&self.0);
		}
	}

	#[test]
	fn p2mr_local_counter_isolation_and_restore_safety() {
		use crate::config::{P2mrSpendPath, P2mrWalletConfig, ShrincsKeyState};
		use bitcoin::Network;

		let seed = [77u8; 64];
		let dir_a = TestTempDir::new("p2mr-a");
		let dir_b = TestTempDir::new("p2mr-b");
		let dir_c = TestTempDir::new("p2mr-c");
		let kv_store_a: Arc<DynStore> = Arc::new(InMemoryStore::new());

		// 1. Fresh device A with register_fresh_shrincs_state = true creates local state at counter 0.
		let pk_hex = {
			let mut builder = NodeBuilder::new();
			builder.set_log_facade_logger();
			builder.set_network(Network::Signet);
			builder.set_storage_dir_path(dir_a.path().to_string_lossy().into_owned());
			builder.set_p2mr_wallet(P2mrWalletConfig {
				shrincs_tree_depth: 4,
				register_fresh_shrincs_state: true,
				..Default::default()
			});
			let node =
				builder.build_with_store(test_node_entropy(seed), Arc::clone(&kv_store_a)).unwrap();
			let default_addr = node.onchain_payment().new_address().unwrap();
			assert!(default_addr.to_string().starts_with("tb1q"));
			let addr = node
				.onchain_payment()
				.new_address_with_type(crate::config::OnchainAddressType::P2mr)
				.unwrap();
			assert!(addr.to_string().starts_with("tb1z"));
			let triple_addr = node
				.onchain_payment()
				.new_address_with_type(crate::config::OnchainAddressType::P2mrTripleBagged)
				.unwrap();
			assert!(triple_addr.to_string().starts_with("tb1z"));
			assert_ne!(addr, triple_addr);
			assert_eq!(node.onchain_payment().p2mr_spend_path(), Some(P2mrSpendPath::Hybrid));
			assert_eq!(
				node.onchain_payment().shrincs_key_state(),
				Ok(Some(ShrincsKeyState::Stateful { next_counter: 0, remaining: 16 }))
			);
			assert!(dir_a.path().join("shrincs_state").is_dir());
			node.onchain_payment().shrincs_public_key().unwrap()
		};

		// 2. Restarting device A preserves the existing local counter even when
		// register_fresh_shrincs_state is false (the default).
		{
			let mut builder = NodeBuilder::new();
			builder.set_log_facade_logger();
			builder.set_network(Network::Signet);
			builder.set_storage_dir_path(dir_a.path().to_string_lossy().into_owned());
			builder.set_p2mr_wallet(P2mrWalletConfig {
				shrincs_tree_depth: 4,
				register_fresh_shrincs_state: false,
				..Default::default()
			});
			let node =
				builder.build_with_store(test_node_entropy(seed), Arc::clone(&kv_store_a)).unwrap();
			assert_eq!(
				node.onchain_payment().shrincs_public_key().as_deref(),
				Some(pk_hex.as_str())
			);
			assert_eq!(
				node.onchain_payment().shrincs_key_state(),
				Ok(Some(ShrincsKeyState::Stateful { next_counter: 0, remaining: 16 }))
			);
		}

		// 3. If local shrincs_state is lost on an already-created wallet (or restored from VSS onto
		// a new device B sharing kv_store_a), even passing register_fresh_shrincs_state = true
		// refuses to reset counter 0 and safely falls back to stateless.
		std::fs::remove_dir_all(dir_a.path().join("shrincs_state")).unwrap();
		for dir in [&dir_a, &dir_b] {
			let mut builder = NodeBuilder::new();
			builder.set_log_facade_logger();
			builder.set_network(Network::Signet);
			builder.set_storage_dir_path(dir.path().to_string_lossy().into_owned());
			builder.set_p2mr_wallet(P2mrWalletConfig {
				shrincs_tree_depth: 4,
				register_fresh_shrincs_state: true,
				..Default::default()
			});
			let node =
				builder.build_with_store(test_node_entropy(seed), Arc::clone(&kv_store_a)).unwrap();
			assert_eq!(
				node.onchain_payment().shrincs_public_key().as_deref(),
				Some(pk_hex.as_str())
			);
			assert_eq!(
				node.onchain_payment().shrincs_key_state(),
				Ok(Some(ShrincsKeyState::Stateless))
			);
		}

		// 4. Restoring from bare seed on device C with default config (register_fresh_shrincs_state
		// = false) and a fresh store derives the same SHRINCS key and safely uses stateless sigs.
		{
			let kv_store_c: Arc<DynStore> = Arc::new(InMemoryStore::new());
			let mut builder = NodeBuilder::new();
			builder.set_log_facade_logger();
			builder.set_network(Network::Signet);
			builder.set_storage_dir_path(dir_c.path().to_string_lossy().into_owned());
			builder.set_p2mr_wallet(P2mrWalletConfig {
				shrincs_tree_depth: 4,
				register_fresh_shrincs_state: false,
				..Default::default()
			});
			let node = builder.build_with_store(test_node_entropy(seed), kv_store_c).unwrap();
			assert_eq!(
				node.onchain_payment().shrincs_public_key().as_deref(),
				Some(pk_hex.as_str())
			);
			assert_eq!(
				node.onchain_payment().shrincs_key_state(),
				Ok(Some(ShrincsKeyState::Stateless))
			);
		}
	}

	#[test]
	fn p2mr_rejects_invalid_shrincs_tree_depth() {
		use crate::config::{P2mrWalletConfig, MAX_SHRINCS_TREE_DEPTH};
		use bitcoin::Network;

		for bad_depth in [0, MAX_SHRINCS_TREE_DEPTH + 1] {
			let dir = TestTempDir::new("p2mr-bad-depth");
			let mut builder = NodeBuilder::new();
			builder.set_log_facade_logger();
			builder.set_network(Network::Signet);
			builder.set_storage_dir_path(dir.path().to_string_lossy().into_owned());
			builder.set_p2mr_wallet(P2mrWalletConfig {
				shrincs_tree_depth: bad_depth,
				register_fresh_shrincs_state: false,
				..Default::default()
			});
			let res = builder.build(test_node_entropy([9u8; 64]));
			assert!(matches!(res, Err(BuildError::WalletSetupFailed)));
		}
	}

	#[test]
	fn p2mr_dual_subwallet_generates_both_p2wpkh_and_p2mr_addresses() {
		use crate::config::{OnchainAddressType, P2mrWalletConfig};
		use bitcoin::Network;

		// Standard BIP 84 wallet: P2wpkh works, P2mr returns WalletOperationFailed.
		{
			let dir = TestTempDir::new("bip84-only");
			let kv_store: Arc<DynStore> = Arc::new(InMemoryStore::new());
			let mut builder = NodeBuilder::new();
			builder.set_log_facade_logger();
			builder.set_network(Network::Signet);
			builder.set_storage_dir_path(dir.path().to_string_lossy().into_owned());
			let node = builder.build_with_store(test_node_entropy([55u8; 64]), kv_store).unwrap();
			let wpkh =
				node.onchain_payment().new_address_with_type(OnchainAddressType::P2wpkh).unwrap();
			assert!(wpkh.to_string().starts_with("tb1q"));
			assert!(node
				.onchain_payment()
				.new_address_with_type(OnchainAddressType::P2mr)
				.is_err());
		}

		// P2MR-enabled wallet: both P2wpkh (tb1q...) and P2mr (tb1z...) coexist cleanly.
		{
			let dir = TestTempDir::new("dual-p2wpkh-p2mr");
			let kv_store: Arc<DynStore> = Arc::new(InMemoryStore::new());
			let mut builder = NodeBuilder::new();
			builder.set_log_facade_logger();
			builder.set_network(Network::Signet);
			builder.set_storage_dir_path(dir.path().to_string_lossy().into_owned());
			builder.set_p2mr_wallet(P2mrWalletConfig {
				shrincs_tree_depth: 4,
				register_fresh_shrincs_state: true,
				..Default::default()
			});
			let node = builder
				.build_with_store(test_node_entropy([56u8; 64]), Arc::clone(&kv_store))
				.unwrap();
			let default_addr = node.onchain_payment().new_address().unwrap();
			let wpkh_addr =
				node.onchain_payment().new_address_with_type(OnchainAddressType::P2wpkh).unwrap();
			let p2mr_addr =
				node.onchain_payment().new_address_with_type(OnchainAddressType::P2mr).unwrap();
			let triple_addr = node
				.onchain_payment()
				.new_address_with_type(OnchainAddressType::P2mrTripleBagged)
				.unwrap();
			// Default stays SegWit (P2WPKH), while both double-bagged and triple-bagged P2MR
			// addresses are available on demand with distinct witness programs.
			assert!(default_addr.to_string().starts_with("tb1q"));
			assert!(wpkh_addr.to_string().starts_with("tb1q"));
			assert_ne!(default_addr, wpkh_addr);
			assert!(p2mr_addr.to_string().starts_with("tb1z"));
			assert!(triple_addr.to_string().starts_with("tb1z"));
			assert_ne!(p2mr_addr, triple_addr);
		}
	}

	#[test]
	#[ignore = "requires live network access to SHRINCSnet Electrum (ssl://hashcover.space:50002)"]
	fn live_shrincsnet_electrum_sync_smoke_test() {
		use crate::config::{OnchainAddressType, P2mrWalletConfig, ShrincsKeyState};
		use bitcoin::Network;

		let dir = TestTempDir::new("p2mr-shrincsnet");
		let mut builder = NodeBuilder::new();
		builder.set_log_facade_logger();
		builder.set_network(Network::Signet);
		builder.set_storage_dir_path(dir.path().to_string_lossy().into_owned());
		builder.set_chain_source_electrum("ssl://hashcover.space:50002".to_string(), None);
		builder.set_p2mr_wallet(P2mrWalletConfig {
			shrincs_tree_depth: 4,
			register_fresh_shrincs_state: true,
			..Default::default()
		});
		let node = builder.build(test_node_entropy([11u8; 64])).unwrap();
		node.start().unwrap();
		node.sync_wallets().unwrap();

		let best_block = node.status().current_best_block;
		assert!(best_block.height > 1889, "unexpected SHRINCSnet height: {}", best_block.height);

		let p2mr_addr =
			node.onchain_payment().new_address_with_type(OnchainAddressType::P2mr).unwrap();
		let wpkh_addr =
			node.onchain_payment().new_address_with_type(OnchainAddressType::P2wpkh).unwrap();
		assert!(p2mr_addr.to_string().starts_with("tb1z"));
		assert!(wpkh_addr.to_string().starts_with("tb1q"));
		assert_eq!(
			node.onchain_payment().shrincs_key_state(),
			Ok(Some(ShrincsKeyState::Stateful { next_counter: 0, remaining: 16 }))
		);

		node.stop().unwrap();
	}

	#[test]
	fn pq_p2p_config_is_gated_to_signet_and_regtest() {
		use crate::config::{PqOnionMode, PqP2pConfig, PqTransportMode};
		use bitcoin::Network;

		let pq_cfg = PqP2pConfig {
			transport_mode: PqTransportMode::PqPreferredWithFallback,
			onion_mode: PqOnionMode::PqPreferred,
		};

		// Mainnet and testnets must reject non-classical PQ P2P/onion policies.
		for unsupported in [Network::Bitcoin, Network::Testnet, Network::Testnet4] {
			let dir = TestTempDir::new("pq-p2p-reject");
			let kv_store: Arc<DynStore> = Arc::new(InMemoryStore::new());
			let mut builder = NodeBuilder::new();
			builder.set_log_facade_logger();
			builder.set_network(unsupported);
			builder.set_storage_dir_path(dir.path().to_string_lossy().into_owned());
			builder.set_pq_p2p_config(pq_cfg);
			let err = builder
				.build_with_store(test_node_entropy([71u8; 64]), kv_store)
				.err()
				.expect("expected InvalidPqP2pConfig");
			assert_eq!(err, BuildError::InvalidPqP2pConfig);
		}

		// Classical-only config is allowed on mainnet and produces no ML-KEM key.
		{
			let dir = TestTempDir::new("pq-p2p-mainnet-classical");
			let kv_store: Arc<DynStore> = Arc::new(InMemoryStore::new());
			let mut builder = NodeBuilder::new();
			builder.set_log_facade_logger();
			builder.set_network(Network::Bitcoin);
			builder.set_storage_dir_path(dir.path().to_string_lossy().into_owned());
			builder.set_pq_p2p_config(PqP2pConfig::default());
			let node = builder.build_with_store(test_node_entropy([72u8; 64]), kv_store).unwrap();
			assert_eq!(node.pq_p2p_config(), PqP2pConfig::default());
			assert!(node.pq_mlkem_pubkey().is_none());
			assert!(node.pq_node_announcement_tlv().is_none());
			assert!(node.pq_gossip_pubkey().is_none());
			assert!(node.pq_gossip_node_tlv().is_none());
			assert!(node.pq_node_announcement_excess_data().is_empty());
			assert!(node.peer_manager.pq_transport_encapsulation_key().is_none());
			assert!(node.pq_channel_manager.is_none());
		}

		// Signet (SHRINCSnet) accepts PQ P2P/onion and derives a deterministic ML-KEM-768 key.
		let dir = TestTempDir::new("pq-p2p-signet");
		let kv_store: Arc<DynStore> = Arc::new(InMemoryStore::new());
		let seed = [73u8; 64];
		let (first_pk, first_gpk) = {
			let mut builder = NodeBuilder::new();
			builder.set_log_facade_logger();
			builder.set_network(Network::Signet);
			builder.set_storage_dir_path(dir.path().to_string_lossy().into_owned());
			builder.set_pq_p2p_config(pq_cfg);
			let node =
				builder.build_with_store(test_node_entropy(seed), Arc::clone(&kv_store)).unwrap();
			assert_eq!(node.pq_p2p_config(), pq_cfg);
			let pk = node.pq_mlkem_pubkey().expect("expected #3921 hybrid transport pubkey on Signet");
			assert_eq!(pk.len(), crate::pq::HYBRID_TRANSPORT_PK_LEN);
			assert_eq!(
				node.peer_manager.pq_transport_public_key().as_ref().map(|k| k.as_slice()),
				Some(pk.as_slice())
			);
			let tid = node.pq_transport_id().expect("expected #3921 transport_id on Signet");
			assert_eq!(tid.len(), crate::pq::TRANSPORT_ID_LEN);
			assert_eq!(tid.as_slice(), crate::pq::transport_id_from_pubkey(&pk).as_slice());

			let opk = node.pq_onion_pubkey().expect("expected #3473 PQ onion pubkey on Signet");
			assert_eq!(opk.len(), crate::pq::DHKEM_P521_MLKEM768_PK_LEN);
			assert!(node.pq_channel_manager.is_some());
			let tlv =
				node.pq_node_announcement_tlv().expect("expected PQ transport node_announcement TLV");
			let decoded = crate::pq::decode_pq_transport_node_tlv(&tlv).unwrap().unwrap();
			assert_eq!(decoded.as_slice(), pk.as_slice());

			let gpk = node.pq_gossip_pubkey().expect("expected SHRINCS gossip pubkey on Signet");
			assert_eq!(gpk.len(), 48);
			let gtlv =
				node.pq_gossip_node_tlv().expect("expected SHRINCS gossip node_announcement TLV");
			let decoded_gpk =
				crate::pq::decode_shrincs_gossip_node_tlv(&gtlv, &node.node_id()).unwrap().unwrap();
			assert_eq!(decoded_gpk.as_slice(), gpk.as_slice());

			let otlv = node
				.pq_onion_node_announcement_tlv()
				.expect("expected PQ onion node_announcement TLV");
			let decoded_opk = crate::pq::decode_pq_onion_node_tlv(&otlv).unwrap().unwrap();
			assert_eq!(decoded_opk.as_slice(), opk.as_slice());

			// Combined outgoing node_announcement excess_data carries all 3 TLVs in ascending order.
			let excess = node.pq_node_announcement_excess_data();
			assert_eq!(excess.len(), tlv.len() + gtlv.len() + otlv.len());
			assert_eq!(
				crate::pq::decode_pq_transport_node_tlv(&excess).unwrap().unwrap().as_slice(),
				pk.as_slice()
			);
			assert_eq!(
				crate::pq::decode_shrincs_gossip_node_tlv(&excess, &node.node_id())
					.unwrap()
					.unwrap()
					.as_slice(),
				gpk.as_slice()
			);
			assert_eq!(
				crate::pq::decode_pq_onion_node_tlv(&excess).unwrap().unwrap().as_slice(),
				opk.as_slice()
			);
			(pk, gpk)
		};

		// Restarting with the same seed yields the exact same ML-KEM-768 and gossip SHRINCS pubkeys.
		{
			let mut builder = NodeBuilder::new();
			builder.set_log_facade_logger();
			builder.set_network(Network::Signet);
			builder.set_storage_dir_path(dir.path().to_string_lossy().into_owned());
			builder.set_pq_p2p_config(pq_cfg);
			let node = builder.build_with_store(test_node_entropy(seed), kv_store).unwrap();
			assert_eq!(node.pq_mlkem_pubkey().as_deref(), Some(first_pk.as_slice()));
			assert_eq!(node.pq_gossip_pubkey().as_deref(), Some(first_gpk.as_slice()));
		}
	}

	#[test]
	fn p2mr_multi_subwallet_tiers_and_spend_mode() {
		use crate::config::{
			OnchainAddressType, P2mrDescriptorPolicy, P2mrSpendPath, P2mrWalletConfig,
			ShrincsKeyState,
		};
		use bitcoin::Network;

		let dir = TestTempDir::new("p2mr-multi-tier");
		let kv_store: Arc<DynStore> = Arc::new(InMemoryStore::new());
		let seed = [88u8; 64];

		let mut builder = NodeBuilder::new();
		builder.set_log_facade_logger();
		builder.set_network(Network::Signet);
		builder.set_storage_dir_path(dir.path().to_string_lossy().into_owned());
		builder.set_p2mr_wallet(P2mrWalletConfig {
			descriptor_policy: P2mrDescriptorPolicy::DoubleProtection,
			default_spend_path: P2mrSpendPath::Ecc,
			shrincs_tree_depth: 4,
			register_fresh_shrincs_state: true,
		});
		let node = builder.build_with_store(test_node_entropy(seed), kv_store).unwrap();

		let segwit =
			node.onchain_payment().new_address_with_type(OnchainAddressType::P2wpkh).unwrap();
		let double_prot = node
			.onchain_payment()
			.new_address_with_type(OnchainAddressType::P2mrDoubleProtection)
			.unwrap();
		let lowest_fee = node
			.onchain_payment()
			.new_address_with_type(OnchainAddressType::P2mrLowestFee)
			.unwrap();
		let triple = node
			.onchain_payment()
			.new_address_with_type(OnchainAddressType::P2mrTripleBagged)
			.unwrap();

		assert!(segwit.to_string().starts_with("tb1q"));
		assert!(double_prot.to_string().starts_with("tb1z"));
		assert!(lowest_fee.to_string().starts_with("tb1z"));
		assert!(triple.to_string().starts_with("tb1z"));
		assert_ne!(double_prot, lowest_fee);
		assert_ne!(double_prot, triple);
		assert_ne!(lowest_fee, triple);

		assert_eq!(node.onchain_payment().p2mr_spend_path(), Some(P2mrSpendPath::Ecc));
		assert_eq!(
			node.onchain_payment().shrincs_key_state(),
			Ok(Some(ShrincsKeyState::Stateful { next_counter: 0, remaining: 16 }))
		);
		node.onchain_payment().set_p2mr_spend_path(P2mrSpendPath::Shrincs).unwrap();
		assert_eq!(node.onchain_payment().p2mr_spend_path(), Some(P2mrSpendPath::Shrincs));
		node.onchain_payment().set_p2mr_spend_path(P2mrSpendPath::Ecc).unwrap();
		assert_eq!(node.onchain_payment().p2mr_spend_path(), Some(P2mrSpendPath::Ecc));
	}

	#[test]
	fn rejects_incomplete_persisted_wallet_metadata() {
		use crate::config::{P2mrDescriptorPolicy, P2mrSpendPath, P2mrWalletConfig};
		use bitcoin::Network;

		let seed = [89u8; 64];

		// 1. Primary BIP 84 wallet: removing change_descriptor leaves partial metadata and must
		// fail rather than silently overwriting the wallet.
		{
			let dir = TestTempDir::new("partial-bip84");
			let store: Arc<DynStore> = Arc::new(InMemoryStore::new());
			let build = |store| {
				let mut builder = NodeBuilder::new();
				builder.set_log_facade_logger();
				builder.set_network(Network::Signet);
				builder.set_storage_dir_path(dir.path().to_string_lossy().into_owned());
				builder.build_with_store(test_node_entropy(seed), store)
			};

			let original = build(Arc::clone(&store)).unwrap();
			drop(original);

			KVStoreSync::remove(
				&*store,
				crate::io::BDK_WALLET_CHANGE_DESCRIPTOR_PRIMARY_NAMESPACE,
				crate::io::BDK_WALLET_CHANGE_DESCRIPTOR_SECONDARY_NAMESPACE,
				crate::io::BDK_WALLET_CHANGE_DESCRIPTOR_KEY,
				false,
			)
			.unwrap();

			assert!(matches!(build(store), Err(BuildError::WalletSetupFailed)));
		}

		// 2. Multi-subwallet P2MR tiers: partial metadata in any P2MR sub-wallet namespace must
		// also be rejected rather than recreating that sub-wallet.
		{
			let dir = TestTempDir::new("partial-p2mr");
			let store: Arc<DynStore> = Arc::new(InMemoryStore::new());
			let build = |store| {
				let mut builder = NodeBuilder::new();
				builder.set_log_facade_logger();
				builder.set_network(Network::Signet);
				builder.set_storage_dir_path(dir.path().to_string_lossy().into_owned());
				builder.set_p2mr_wallet(P2mrWalletConfig {
					descriptor_policy: P2mrDescriptorPolicy::DoubleProtection,
					default_spend_path: P2mrSpendPath::Ecc,
					shrincs_tree_depth: 4,
					register_fresh_shrincs_state: true,
				});
				builder.build_with_store(test_node_entropy(seed), store)
			};

			let original = build(Arc::clone(&store)).unwrap();
			drop(original);

			KVStoreSync::remove(
				&*store,
				crate::io::BDK_WALLET_CHANGE_DESCRIPTOR_PRIMARY_NAMESPACE,
				crate::io::BDK_WALLET_P2MR_DOUBLE_SECONDARY_NAMESPACE,
				crate::io::BDK_WALLET_CHANGE_DESCRIPTOR_KEY,
				false,
			)
			.unwrap();

			assert!(matches!(build(store), Err(BuildError::WalletSetupFailed)));
		}
	}
}
