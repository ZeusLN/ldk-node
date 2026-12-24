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
	ChannelConfig as LdkChannelConfig, ChannelConfigUpdate,
	MaxDustHTLCExposure as LdkMaxDustHTLCExposure, UserConfig,
};

use crate::logger::LogLevel;

// Config defaults
const DEFAULT_NETWORK: Network = Network::Bitcoin;
const DEFAULT_BDK_WALLET_SYNC_INTERVAL_SECS: u64 = 80;
const DEFAULT_LDK_WALLET_SYNC_INTERVAL_SECS: u64 = 30;
const DEFAULT_FEE_RATE_CACHE_UPDATE_INTERVAL_SECS: u64 = 60 * 10;
const DEFAULT_PROBING_LIQUIDITY_LIMIT_MULTIPLIER: u64 = 3;
const DEFAULT_ANCHOR_PER_CHANNEL_RESERVE_SATS: u64 = 25_000;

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

// The timeout after which we abort a wallet syncing operation.
pub(crate) const LDK_WALLET_SYNC_TIMEOUT_SECS: u64 = 10;

// The timeout after which we give up waiting on LDK's event handler to exit on shutdown.
pub(crate) const LDK_EVENT_HANDLER_SHUTDOWN_TIMEOUT_SECS: u64 = 30;

// The timeout after which we give up waiting on a background task to exit on shutdown.
pub(crate) const BACKGROUND_TASK_SHUTDOWN_TIMEOUT_SECS: u64 = 5;

// The timeout after which we abort a fee rate cache update operation.
pub(crate) const FEE_RATE_CACHE_UPDATE_TIMEOUT_SECS: u64 = 5;

// After a failed fee rate cache update on startup, the delay before the first retry. The delay
// doubles on each failed retry, up to `STARTUP_FEE_RATE_RETRY_MAX_DELAY_SECS`.
pub(crate) const STARTUP_FEE_RATE_RETRY_INITIAL_DELAY_SECS: u64 = 5;

// The longest delay between retries of a fee rate cache update that failed on startup.
pub(crate) const STARTUP_FEE_RATE_RETRY_MAX_DELAY_SECS: u64 = 60;

// The timeout after which we abort a transaction broadcast operation.
pub(crate) const TX_BROADCAST_TIMEOUT_SECS: u64 = 5;

// The timeout after which we abort a RGS sync operation.
// Increased from upstream default of 5s to accommodate mobile network conditions.
pub(crate) const RGS_SYNC_TIMEOUT_SECS: u64 = 30;

/// The default balanced SHRINCS tree depth (`2^8 = 256` compact stateful signatures).
pub const DEFAULT_SHRINCS_TREE_DEPTH: u8 = 8;

/// The maximum balanced SHRINCS tree depth accepted by [`P2mrWalletConfig`].
pub const MAX_SHRINCS_TREE_DEPTH: u8 = 16;

/// The descriptor policy used when constructing a Pay-to-Merkle-Root (P2MR, BIP 360) wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2mrDescriptorPolicy {
	/// Single-leaf double-bagged hybrid: `mr(multi_mr(2, <ecc>, shrincs(<pk>)))`.
	///
	/// Every spend requires BOTH a BIP 340 secp256k1 Schnorr signature and a SHRINCS
	/// post-quantum signature, with no alternative spend leaf in the Merkle tree.
	Hybrid,
	/// Dual-leaf Hashcover policy: `mr({pk_mr(<ecc>), pk_mr(shrincs(<pk>))})`.
	///
	/// Either the classical secp256k1 leaf or the SHRINCS post-quantum leaf can spend
	/// independently.
	DualLeaf,
	/// Three-leaf Hashstone policy: `mr({pk_mr(<ecc>/0/*), {pk_mr(p521(<p521>/0/*)), pk_mr(shrincs(<pk>))}})`.
	///
	/// Opt-in policy adding a fresh P-521 (`secp521r1`) key per address alongside a fresh
	/// secp256k1 key and a shared SHRINCS fallback key. Normal ECC spends do not link addresses
	/// via the shared SHRINCS key. Note: P-521 spends require a chain enforcing
	/// `bip-p521-tapscript` (SHRINCSnet currently rejects P-521 spends as non-standard).
	HashstoneThreeLeaf,
	/// Single-leaf triple-bagged Hashstone policy:
	/// `mr(multi_mr(3, <ecc>, p521(<p521>), shrincs(<pk>)))`.
	///
	/// Every spend requires ALL THREE signatures: secp256k1 BIP 340 Schnorr, P-521 (`secp521r1`),
	/// and SHRINCS post-quantum, with no alternative spend leaf in the Merkle tree.
	TripleBagged,
	/// Two-leaf Hashstone double-protection policy:
	/// `mr({multi_mr(2, <ecc>, p521(<p521>)), pk_mr(shrincs(<pk>))})`.
	///
	/// Normal ("Cheapest") spends require both secp256k1 and P-521 without consuming stateful
	/// SHRINCS signatures; quantum-safe spends use the independent SHRINCS leaf.
	DoubleProtection,
	/// Three-leaf Hashstone single-protection policy with a middle secp256k1 + P-521 fallback:
	/// `mr({pk_mr(<ecc>), {multi_mr(2, <ecc>, p521(<p521>)), pk_mr(shrincs(<pk>))}})`.
	///
	/// Everyday spends use compact secp256k1 only (`P2mrSpendPath::Ecc`) without revealing the
	/// shared SHRINCS key. If secp256k1 alone is weakened, coins can rescue via the middle
	/// `secp256k1 + P-521` leaf (`P2mrSpendPath::P521`) before falling back to `SHRINCS`
	/// (`P2mrSpendPath::Shrincs`).
	SingleProtection,
}

/// The spend path used when spending from a Pay-to-Merkle-Root (P2MR) wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2mrSpendPath {
	/// Double-bagged hybrid spend: requires both secp256k1 and SHRINCS signatures in the single
	/// 2-of-2 leaf (`OP_CHECKSIG` + `OP_CHECKSHRINCSADD`).
	///
	/// Uses compact stateful SHRINCS signatures when local counter state is available, and falls
	/// back automatically to stateless SHRINCS signatures (5,777 bytes) when no local state exists
	/// or the stateful tree is exhausted.
	Hybrid,
	/// Spend through the SHRINCS post-quantum script leaf (`OP_CHECKSHRINCS`) in a dual-leaf or
	/// three-leaf wallet.
	///
	/// Uses compact stateful signatures when local counter state is available, and falls back
	/// automatically to stateless signatures (5,777 bytes) when no local state exists or the
	/// stateful tree is exhausted.
	Shrincs,
	/// Spend through the classical BIP 340 secp256k1 leaf (`OP_CHECKSIG`) in a dual-leaf or
	/// three-leaf wallet.
	Ecc,
	/// Spend through the Hashstone P-521 (`secp521r1`) leaf: standalone `P-521` on
	/// [`P2mrDescriptorPolicy::HashstoneThreeLeaf`], or composite `secp256k1 + P-521` middle
	/// fallback on [`P2mrDescriptorPolicy::SingleProtection`] and
	/// [`P2mrDescriptorPolicy::DoubleProtection`].
	P521,
	/// Triple-bagged Hashstone spend: requires secp256k1, P-521, and SHRINCS signatures in the
	/// single 3-of-3 leaf (`OP_CHECKSIG` + `OP_CHECKSIGADD` + `OP_CHECKSHRINCSADD`).
	TripleBagged,
}

/// Configuration for a Pay-to-Merkle-Root (P2MR, BIP 360) wallet with SHRINCS signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2mrWalletConfig {
	/// The descriptor policy for the P2MR sub-wallet.
	///
	/// Defaults to [`P2mrDescriptorPolicy::Hybrid`] (double-bagged 2-of-2 SHRINCS + secp256k1).
	pub descriptor_policy: P2mrDescriptorPolicy,
	/// The default spend path used when building and signing transactions.
	///
	/// Defaults to [`P2mrSpendPath::Hybrid`]. For [`P2mrDescriptorPolicy::Hybrid`], spends always
	/// use [`P2mrSpendPath::Hybrid`].
	pub default_spend_path: P2mrSpendPath,
	/// Depth of the balanced SHRINCS stateful tree (`2^depth` stateful signatures).
	///
	/// Defaults to [`DEFAULT_SHRINCS_TREE_DEPTH`] (`8`, i.e., 256 stateful signatures).
	/// Must be in `1..=16`.
	pub shrincs_tree_depth: u8,
	/// Whether to register a brand-new SHRINCS key in the local state store if the wallet is
	/// newly created and the key is not already tracked locally.
	///
	/// Set this to `true` ONLY when creating a freshly generated wallet whose seed has never been
	/// used before. Leave `false` (the default) when restoring a wallet from a mnemonic backup so
	/// the node safely uses the stateless SHRINCS fallback instead of risking stateful counter
	/// reuse.
	pub register_fresh_shrincs_state: bool,
}

impl Default for P2mrWalletConfig {
	fn default() -> Self {
		Self {
			descriptor_policy: P2mrDescriptorPolicy::Hybrid,
			default_spend_path: P2mrSpendPath::Hybrid,
			shrincs_tree_depth: DEFAULT_SHRINCS_TREE_DEPTH,
			register_fresh_shrincs_state: false,
		}
	}
}

/// The local stateful signing state of the wallet's SHRINCS key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShrincsKeyState {
	/// Compact stateful signing is active.
	Stateful {
		/// The next one-time leaf counter that will be consumed.
		next_counter: u64,
		/// How many compact stateful signatures remain before falling back to stateless.
		remaining: u64,
	},
	/// No local state exists for this key (for example, after restoring from a mnemonic).
	/// All SHRINCS signatures safely use the stateless fallback path (5,777 bytes).
	Stateless,
	/// The stateful tree is exhausted. All SHRINCS signatures safely use the stateless fallback
	/// path (5,777 bytes).
	Exhausted,
}

/// Outbound BOLT 8 P2P transport negotiation mode for Milestone M4 hybrid post-quantum links
/// (`Noise_XK_secp256k1+MLKEM768_ChaChaPoly_SHA256`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PqTransportMode {
	/// Always use classical BOLT 8 (`Noise_XK_secp256k1_ChaChaPoly_SHA256`).
	#[default]
	ClassicalOnly,
	/// Prefer hybrid ML-KEM-768 transport when the peer advertises a valid ML-KEM-768 key,
	/// falling back to classical BOLT 8 if unavailable.
	PqPreferredWithFallback,
	/// Prefer hybrid ML-KEM-768 transport without permitting silent classical downgrade.
	PqPreferredNoFallback,
	/// Require hybrid ML-KEM-768 transport; refuse connections to classical-only peers.
	PqStrict,
}

impl From<PqTransportMode> for lightning::ln::pq_transport::PqTransportPolicy {
	fn from(mode: PqTransportMode) -> Self {
		match mode {
			PqTransportMode::ClassicalOnly => Self::ClassicalOnly,
			PqTransportMode::PqPreferredWithFallback => {
				Self::PqPreferred { allow_classical_fallback: true }
			},
			PqTransportMode::PqPreferredNoFallback => {
				Self::PqPreferred { allow_classical_fallback: false }
			},
			PqTransportMode::PqStrict => Self::PqStrict,
		}
	}
}

/// Outbound BOLT 4 onion routing mode for Milestone M4 hybrid post-quantum Sphinx packets
/// (secp256k1 ECDH + FIPS 203 ML-KEM-768, tracking Delving Bitcoin #3473).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PqOnionMode {
	/// Always construct classical BOLT 4 Sphinx onion packets.
	#[default]
	ClassicalOnly,
	/// Prefer hybrid PQ onion packets when every hop on the route advertises
	/// `option_pq_onion_mlkem` (`1008/1009`) and a valid ML-KEM-768 key; otherwise fall back
	/// to classical Sphinx.
	PqPreferred,
	/// Require hybrid PQ onion routing on every hop; fail route construction if any hop lacks
	/// PQ onion support.
	PqStrict,
}

impl From<PqOnionMode> for lightning::ln::pq_onion::PqOnionPolicy {
	fn from(mode: PqOnionMode) -> Self {
		match mode {
			PqOnionMode::ClassicalOnly => Self::ClassicalOnly,
			PqOnionMode::PqPreferred => Self::PqOnionPreferred,
			PqOnionMode::PqStrict => Self::PqOnionStrict,
		}
	}
}

/// Configuration for Milestone M4 hybrid post-quantum P2P transport and onion routing.
///
/// Experimental post-quantum P2P and onion modes are restricted to Signet (SHRINCSnet) and
/// Regtest; configuring non-classical policies on mainnet or testnet is rejected during build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PqP2pConfig {
	/// Outbound BOLT 8 P2P transport policy. Defaults to [`PqTransportMode::ClassicalOnly`].
	pub transport_mode: PqTransportMode,
	/// Outbound BOLT 4 onion routing policy. Defaults to [`PqOnionMode::ClassicalOnly`].
	pub onion_mode: PqOnionMode,
}

impl PqP2pConfig {
	/// Returns `true` if either hybrid PQ transport or hybrid PQ onion routing is enabled.
	pub fn is_pq_enabled(&self) -> bool {
		!matches!(self.transport_mode, PqTransportMode::ClassicalOnly)
			|| !matches!(self.onion_mode, PqOnionMode::ClassicalOnly)
	}
}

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
}

impl Default for Config {
	fn default() -> Self {
		Self {
			storage_dir_path: DEFAULT_STORAGE_DIR_PATH.to_string(),
			network: DEFAULT_NETWORK,
			listening_addresses: None,
			announcement_addresses: None,
			trusted_peers_0conf: Vec::new(),
			probing_liquidity_limit_multiplier: DEFAULT_PROBING_LIQUIDITY_LIMIT_MULTIPLIER,
			anchor_channels_config: Some(AnchorChannelsConfig::default()),
			route_parameters: None,
			node_alias: None,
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
	/// Channels with these peers won't count towards the retained on-chain reserve and we won't
	/// take any action to get the required channel closing transactions confirmed ourselves.
	///
	/// **Note:** Trusting the channel counterparty to take the necessary actions to get the
	/// required Anchor spending transactions confirmed on-chain is potentially insecure
	/// as the channel may not be closed if they refuse to do so.
	pub trusted_peers_no_reserve: Vec<PublicKey>,
	/// The amount of satoshis per anchors-negotiated channel with an untrusted peer that we keep
	/// as an emergency reserve in our on-chain wallet.
	///
	/// This allows for having the required Anchor output spending and HTLC transactions confirmed
	/// when the channel is closed.
	///
	/// If the channel peer is not marked as trusted via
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
			},
			AnnounceError::MissingAliasAndAddresses => {
				write!(f, "Node alias and listening addresses are not configured")
			},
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
	user_config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx =
		config.anchor_channels_config.is_some();
	user_config.reject_inbound_splices = false;

	if may_announce_channel(config).is_err() {
		user_config.accept_forwards_to_priv_channels = false;
		user_config.channel_handshake_config.announce_for_forwarding = false;
		user_config.channel_handshake_limits.force_announced_channel_preference = true;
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

impl From<ChannelConfig> for ChannelConfigUpdate {
	fn from(value: ChannelConfig) -> Self {
		Self {
			forwarding_fee_proportional_millionths: Some(
				value.forwarding_fee_proportional_millionths,
			),
			forwarding_fee_base_msat: Some(value.forwarding_fee_base_msat),
			cltv_expiry_delta: Some(value.cltv_expiry_delta),
			max_dust_htlc_exposure_msat: Some(value.max_dust_htlc_exposure.into()),
			force_close_avoidance_max_fee_satoshis: Some(
				value.force_close_avoidance_max_fee_satoshis,
			),
			accept_underpaying_htlcs: Some(value.accept_underpaying_htlcs),
			..Default::default()
		}
	}
}

impl From<ChannelConfig> for LdkChannelConfig {
	fn from(value: ChannelConfig) -> Self {
		let mut config = LdkChannelConfig::default();
		config.apply(&value.into());
		config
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
			},
		}
	}
}

impl From<MaxDustHTLCExposure> for LdkMaxDustHTLCExposure {
	fn from(value: MaxDustHTLCExposure) -> Self {
		match value {
			MaxDustHTLCExposure::FixedLimit { limit_msat } => Self::FixedLimitMsat(limit_msat),
			MaxDustHTLCExposure::FeeRateMultiplier { multiplier } => {
				Self::FeeRateMultiplier(multiplier)
			},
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

/// On-chain receive address type supported by [`OnchainPayment::new_address_with_type`].
///
/// [`OnchainPayment::new_address_with_type`]: crate::payment::OnchainPayment::new_address_with_type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnchainAddressType {
	/// Native SegWit v0 Pay-to-Witness-Public-Key-Hash (BIP 84, `bc1q` / `tb1q` / `bcrt1q`).
	P2wpkh,
	/// Post-quantum SegWit v2 Pay-to-Merkle-Root double-bagged hybrid
	/// (BIP 360 `secp256k1 + SHRINCS`, `bc1z` / `tb1z` / `bcrt1z`).
	/// Requires [`Builder::set_p2mr_wallet`] to be configured.
	///
	/// [`Builder::set_p2mr_wallet`]: crate::Builder::set_p2mr_wallet
	P2mr,
	/// Post-quantum SegWit v2 Pay-to-Merkle-Root triple-bagged Hashstone
	/// (BIP 360 `secp256k1 + P-521 + SHRINCS`, `bc1z` / `tb1z` / `bcrt1z`).
	/// Requires [`Builder::set_p2mr_wallet`] to be configured.
	///
	/// [`Builder::set_p2mr_wallet`]: crate::Builder::set_p2mr_wallet
	P2mrTripleBagged,
	/// Post-quantum SegWit v2 Pay-to-Merkle-Root double protection
	/// (BIP 360 `(secp256k1 + P-521) OR SHRINCS`, `bc1z` / `tb1z` / `bcrt1z`).
	/// Requires [`Builder::set_p2mr_wallet`] to be configured.
	///
	/// [`Builder::set_p2mr_wallet`]: crate::Builder::set_p2mr_wallet
	P2mrDoubleProtection,
	/// Post-quantum SegWit v2 Pay-to-Merkle-Root lowest fee
	/// (BIP 360 `secp256k1 OR SHRINCS`, `bc1z` / `tb1z` / `bcrt1z`).
	/// Requires [`Builder::set_p2mr_wallet`] to be configured.
	///
	/// [`Builder::set_p2mr_wallet`]: crate::Builder::set_p2mr_wallet
	P2mrLowestFee,
}

#[cfg(test)]
mod tests {
	use std::str::FromStr;

	use super::{may_announce_channel, AnnounceError, Config, NodeAlias, SocketAddress};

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
