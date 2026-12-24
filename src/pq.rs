// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Post-quantum Hashcover P2MR channel integration for `ldk-node`.
//!
//! Bridges `lightning::ln::pq_channel` and `lightning::sign::pq` with `bdk-hashcover`'s
//! local-only [`bdk_wallet::shrincs::FileStateStore`] (`<storage_dir_path>/shrincs_state`,
//! never synced to VSS) so channel SHRINCS signing counters are persisted atomically before
//! signing and safely fall back to stateless (`5,777 B`) signatures on restore.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::Network;
use lightning::ln::chan_utils_p2mr::ShrincsPublicKey;
use lightning::sign::pq::{PqChannelPublicKeys, ShrincsCounterStore};

pub use lightning::ln::chan_utils_p2mr::{PqChannelMode, PQ_MAX_ACCEPTED_HTLCS};
pub use lightning::ln::pq_channel::{
	build_pq_splice_transaction, CounterpartyCloseOutcome, HolderForceCloseBundle,
	PqAcceptChannelMsg, PqChannelDetails, PqChannelError, PqChannelEvent, PqChannelManager,
	PqChannelManagerConfig, PqChannelPhase, PqChannelReadyMsg, PqChannelReestablishMsg,
	PqChannelSignerFactory, PqChannelState, PqClosingSignedMsg, PqCommitmentSignedMsg,
	PqFundingCreatedMsg, PqFundingSignedMsg, PqOpenChannelMsg, PqRevokeAndAckMsg, PqShutdownMsg,
	PqSpliceAckMsg, PqSpliceInitMsg, PqSpliceLockedMsg, PqTurnState, PqUpdateAddHtlcMsg,
	PqUpdateFailHtlcMsg, PqUpdateFulfillHtlcMsg, PqUpdateNoopMsg, PqWireMessage, PqYieldMsg,
	DEFAULT_SHRINCS_ROTATION_THRESHOLD, PQ_MSG_CHANNEL_REESTABLISH, PQ_MSG_SHUTDOWN,
	PQ_MSG_SPLICE_ACK, PQ_MSG_SPLICE_INIT, PQ_MSG_SPLICE_LOCKED, PQ_MSG_UPDATE_ADD_HTLC,
	PQ_MSG_UPDATE_FAIL_HTLC, PQ_MSG_UPDATE_FULFILL_HTLC, PQ_MSG_UPDATE_NOOP, PQ_MSG_YIELD,
};
pub use lightning::ln::pq_gossip::{
	channel_update_gossip_digest, decode_channel_update_shrincs_tlv,
	decode_shrincs_gossip_node_tlv, encode_channel_update_shrincs_tlv,
	encode_shrincs_gossip_node_tlv, gossip_key_binding_digest, sign_shrincs_gossip_binding,
	verify_gossip_signature, verify_shrincs_gossip_binding, PqChannelAnnouncement, PqGossipError,
	PqGossipKeypair, DEFAULT_GOSSIP_SHRINCS_DEPTH, GOSSIP_SHRINCS_CTX,
	NODE_ANNOUNCEMENT_TLV_SHRINCS_GOSSIP_PK, PQ_MSG_CHANNEL_ANNOUNCEMENT, SHRINCS_GOSSIP_TLV_LEN,
	TLV_CHANNEL_UPDATE_SHRINCS_SIG,
};
pub use lightning::ln::pq_onion::{
	construct_pq_onion_packet, construct_pq_onion_packet_for_suite, create_pq_onion_failure,
	decode_pq_onion_node_tlv, decrypt_pq_onion_failure, encode_pq_onion_node_tlv,
	gen_replay_tag_from_shared_secret, obfuscate_pq_onion_failure, peel_pq_onion_hop,
	peel_pq_onion_hop_with_size, pq_sphinx_split_key_combine, select_onion_mode, OnionMode,
	PqOnionError, PqOnionHopSpec, PqOnionKeypair, PqOnionPacket, PqOnionPolicy, PqOnionSuite,
	PqPeeledHop, DHKEM_P521_MLKEM768_CT_LEN, DHKEM_P521_MLKEM768_PK_LEN,
	NODE_ANNOUNCEMENT_TLV_PQ_ONION_PK, PQ_FAILURE_PACKET_LEN, PQ_ONION_MAX_HOPS,
	PQ_ONION_PACKET_LEN, PQ_ONION_ROUTING_INFO_SIZE, PQ_ONION_VERSION,
	TLV_UPDATE_ADD_HTLC_PQ_ONION,
};
pub use lightning::ln::pq_transport::{
	decode_pq_transport_node_tlv, detect_inbound_handshake_version, encapsulate_hybrid_transport,
	encapsulate_mlkem768, encode_pq_transport_node_tlv, select_outbound_transport,
	transport_id_from_pubkey, validate_hybrid_transport_pk, validate_mlkem768_ek, HandshakeVersion,
	PqPeerChannelEncryptor, PqTransportError, PqTransportKeypair, PqTransportPolicy,
	HANDSHAKE_VERSION_CLASSICAL, HANDSHAKE_VERSION_PQ_MLKEM768, HYBRID_TRANSPORT_CT_LEN,
	HYBRID_TRANSPORT_PK_LEN, MLKEM768_CT_LEN, MLKEM768_EK_LEN, MLKEM768_SS_LEN,
	NODE_ANNOUNCEMENT_TLV_MLKEM768_PK, NODE_ANNOUNCEMENT_TLV_PQ_TRANSPORT_PK, PQ_ACT_FOUR_LEN,
	PQ_ACT_ONE_LEN, PQ_ACT_THREE_LEN, PQ_ACT_TWO_LEN, TRANSPORT_ID_LEN,
};
pub use lightning::sign::pq::{
	InMemoryPqChannelSigner, PqChannelSigner, PqRole, DEFAULT_MOBILE_FUNDING_DEPTH,
	DEFAULT_SHRINCS_TREE_DEPTH, MAX_FUNDING_SHRINCS_DEPTH,
};
pub use lightning_types::features::{ChannelCryptoPolicy, PqNegotiationError};

const MLKEM768_NODE_KEY_DOMAIN: &[u8] = b"ldk-node/pq-p2p/mlkem768-v1";
const PQ_ONION_NODE_KEY_DOMAIN: &[u8] = b"ldk-node/pq-onion/dhkem-p521-mlkem768-v1";
const SHRINCS_GOSSIP_NODE_KEY_DOMAIN: &[u8] = b"ldk-node/pq-gossip/shrincs-v1";

/// BIP 431 TRUC (v3) child transaction weight limit in weight units (1,000 vB).
pub const TRUC_MAX_CHILD_WEIGHT_WU: u64 = 4_000;

/// Maximum SHRINCS signature byte length that fits a 1-input + P2A + change TRUC v3
/// anchor-bump child transaction within BIP 431's 4,000 WU limit.
///
/// Compact stateful SHRINCS signatures (~660 to 854 B) fit comfortably; stateless
/// (`5,777 B`) signatures produce ~6,000 to 6,600 WU children and fail BIP 431 relay.
pub const TRUC_P2A_MAX_SHRINCS_SIG_BYTES: usize = 3_370;

/// Returns `true` if a SHRINCS signature of `sig_len_bytes` fits inside a BIP 431 TRUC v3
/// P2A anchor-bump child transaction (`<= 3,370 B`).
pub const fn shrincs_sig_fits_truc_p2a_child(sig_len_bytes: usize) -> bool {
	sig_len_bytes <= TRUC_P2A_MAX_SHRINCS_SIG_BYTES
}

/// Evaluates whether a wallet with the given [`crate::config::P2mrSpendPath`] and
/// [`crate::config::ShrincsKeyState`] can build a relay-valid BIP 431 TRUC v3 P2A
/// anchor-bump child transaction.
///
/// Returns `Err` when the active spend path requires SHRINCS (`Shrincs` or `Hybrid`) and the
/// wallet has no remaining stateful SHRINCS signatures (post-restore `Stateless` or exhausted
/// `remaining == 0`), because a `5,777 B` stateless SHRINCS input exceeds BIP 431's 4,000 WU
/// child limit.
pub fn check_truc_p2a_anchor_bump_capability(
	spend_path: Option<crate::config::P2mrSpendPath>,
	key_state: Option<crate::config::ShrincsKeyState>,
) -> Result<(), &'static str> {
	use crate::config::{P2mrSpendPath, ShrincsKeyState};
	let requires_shrincs =
		matches!(spend_path, Some(P2mrSpendPath::Shrincs) | Some(P2mrSpendPath::Hybrid));
	if !requires_shrincs {
		return Ok(());
	}
	match key_state {
		Some(ShrincsKeyState::Stateful { remaining, .. }) if remaining > 0 => Ok(()),
		Some(ShrincsKeyState::Exhausted) | Some(ShrincsKeyState::Stateful { .. }) => Err(
			"P2MR wallet SHRINCS stateful counter is exhausted; stateless 5,777 B signatures exceed BIP 431's 4,000 WU TRUC P2A child limit. Sweep to a fresh stateful P2MR address or switch to an ECC spend path before opening a TRUC PQ channel.",
		),
		Some(ShrincsKeyState::Stateless) => Err(
			"Restored P2MR wallet is in stateless-only SHRINCS mode; stateless 5,777 B signatures exceed BIP 431's 4,000 WU TRUC P2A child limit. Fund a fresh stateful P2MR fee-reserve UTXO or use an ECC spend path before opening a TRUC PQ channel.",
		),
		None => Ok(()),
	}
}

/// Stateless-only [`ShrincsCounterStore`] that always selects stateless SLH-DSA signing.
///
/// Used by default for low-frequency gossip announcements so node restores and restarts can
/// never reuse a stateful SHRINCS counter.
pub struct StatelessShrincsCounterStore;

impl ShrincsCounterStore for StatelessShrincsCounterStore {
	fn allocate_counter(
		&self, _pubkey: &ShrincsPublicKey, _capacity: u64,
	) -> Result<Option<u64>, ()> {
		Ok(None)
	}

	fn reserve_leaf(
		&self, _pubkey: &ShrincsPublicKey, _leaf_index: u64, _capacity: u64,
	) -> Result<Option<u64>, ()> {
		Ok(None)
	}

	fn remaining_stateful(&self, _pubkey: &ShrincsPublicKey, _capacity: u64) -> Option<u64> {
		None
	}
}

/// Deterministically derives a node's dedicated gossip SHRINCS keypair from the
/// 64-byte node entropy seed and Bitcoin network, strictly domain-separated from
/// both on-chain P2MR wallet keys and channel funding keys.
pub fn derive_node_gossip_shrincs_keypair(
	seed_bytes: &[u8; 64], network: Network, counter_store: Arc<dyn ShrincsCounterStore>,
) -> Result<PqGossipKeypair, PqGossipError> {
	let network_tag: &[u8] = match network {
		Network::Bitcoin => b"bitcoin",
		Network::Testnet => b"testnet",
		Network::Testnet4 => b"testnet4",
		Network::Signet => b"signet",
		Network::Regtest => b"regtest",
	};
	let mut engine = Sha256::engine();
	engine.input(SHRINCS_GOSSIP_NODE_KEY_DOMAIN);
	engine.input(&[0x00]);
	engine.input(network_tag);
	engine.input(&[0x00]);
	engine.input(seed_bytes);
	let derived_seed = Sha256::from_engine(engine).to_byte_array();
	PqGossipKeypair::derive_from_seed(&derived_seed, DEFAULT_GOSSIP_SHRINCS_DEPTH, counter_store)
}

/// Returns `true` when a channel's SHRINCS funding key should be rotated via a PQ splice
/// (`funding_gen + 1`) because it is running in stateless fallback mode (`None`) or has
/// `<= threshold` compact stateful signatures remaining.
pub fn channel_needs_shrincs_rotation(
	crypto_type: crate::ChannelCryptoType, shrincs_funding_remaining: Option<u64>, threshold: u64,
) -> bool {
	let uses_shrincs = matches!(
		crypto_type,
		crate::ChannelCryptoType::P2mrHashstoneTree | crate::ChannelCryptoType::P2mrP521Tree
	);
	if !uses_shrincs {
		return false;
	}
	match shrincs_funding_remaining {
		None => true,
		Some(rem) => rem <= threshold,
	}
}

/// Deterministically derives a node's static `#3921` hybrid `ML-KEM-768 + P521packed` BOLT 8
/// transport keypair from the 64-byte node entropy seed and Bitcoin network.
pub fn derive_node_mlkem768_keypair(seed_bytes: &[u8; 64], network: Network) -> PqTransportKeypair {
	let network_tag: &[u8] = match network {
		Network::Bitcoin => b"bitcoin",
		Network::Testnet => b"testnet",
		Network::Testnet4 => b"testnet4",
		Network::Signet => b"signet",
		Network::Regtest => b"regtest",
	};
	let mut engine = Sha256::engine();
	engine.input(MLKEM768_NODE_KEY_DOMAIN);
	engine.input(&[0x00]);
	engine.input(network_tag);
	engine.input(&[0x00]);
	engine.input(seed_bytes);
	let derived_seed = Sha256::from_engine(engine).to_byte_array();
	PqTransportKeypair::derive_from_seed(&derived_seed)
}

/// Deterministically derives a node's dedicated `#3473` `DHKEM-P521 + ML-KEM-768` PQ Sphinx onion
/// keypair, strictly domain-separated from the BOLT 8 transport keypair (`#3921` ADR-004).
pub fn derive_node_pq_onion_keypair(seed_bytes: &[u8; 64], network: Network) -> PqOnionKeypair {
	let network_tag: &[u8] = match network {
		Network::Bitcoin => b"bitcoin",
		Network::Testnet => b"testnet",
		Network::Testnet4 => b"testnet4",
		Network::Signet => b"signet",
		Network::Regtest => b"regtest",
	};
	let mut engine = Sha256::engine();
	engine.input(PQ_ONION_NODE_KEY_DOMAIN);
	engine.input(&[0x00]);
	engine.input(network_tag);
	engine.input(&[0x00]);
	engine.input(seed_bytes);
	let derived_seed = Sha256::from_engine(engine).to_byte_array();
	PqOnionKeypair::derive_from_seed(PqOnionSuite::DhkemP521MlKem768, &derived_seed)
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct LocalKeyCounterEntry {
	next_sequential: u64,
	#[serde(default)]
	used_leaves: BTreeSet<u64>,
}

/// Local-only durable [`ShrincsCounterStore`] persisted atomically under
/// `<storage_dir_path>/shrincs_state/channel_leaves.json` (never synced to VSS).
///
/// Tracks exact per-leaf reservations for `ClosingBalanced` funding trees (commitments +
/// 16 shallow closing leaves) and per-commitment HTLC trees. Any SHRINCS key not registered
/// in this local store (for example, after restoring a wallet from seed on a new device)
/// automatically returns `Ok(None)`, triggering the stateless (`5,777 B`) SLH-DSA signing
/// path without risking stateful counter reuse.
pub struct FileShrincsCounterStore {
	path: PathBuf,
	entries: Mutex<HashMap<String, LocalKeyCounterEntry>>,
}

impl FileShrincsCounterStore {
	/// Opens or creates the local SHRINCS counter store directory.
	pub fn open(dir: &Path) -> Result<Self, std::io::Error> {
		std::fs::create_dir_all(dir)?;
		let path = dir.join("channel_leaves.json");
		let entries = if path.exists() {
			let raw = std::fs::read_to_string(&path)?;
			serde_json::from_str(&raw).unwrap_or_default()
		} else {
			HashMap::new()
		};
		Ok(Self { path, entries: Mutex::new(entries) })
	}

	fn key_hex(pubkey: &ShrincsPublicKey) -> String {
		crate::hex_utils::to_string(pubkey)
	}

	fn persist_locked(&self, map: &HashMap<String, LocalKeyCounterEntry>) -> Result<(), ()> {
		let tmp = self.path.with_extension("json.tmp");
		let body = serde_json::to_vec(map).map_err(|_| ())?;
		std::fs::write(&tmp, body).map_err(|_| ())?;
		std::fs::rename(&tmp, &self.path).map_err(|_| ())?;
		Ok(())
	}

	/// Registers a newly generated SHRINCS key at counter `0`.
	///
	/// Must ONLY be called for brand-new keys generated locally, never on restored keys.
	pub fn register_fresh_key(&self, pubkey: &ShrincsPublicKey) -> Result<(), ()> {
		let mut guard = self.entries.lock().map_err(|_| ())?;
		let k = Self::key_hex(pubkey);
		if !guard.contains_key(&k) {
			guard.insert(k, LocalKeyCounterEntry::default());
			self.persist_locked(&guard)?;
		}
		Ok(())
	}

	/// Registers all 5 role keys of a freshly opened PQ channel.
	pub fn register_fresh_channel_keys(&self, keys: &PqChannelPublicKeys) -> Result<(), ()> {
		let mut guard = self.entries.lock().map_err(|_| ())?;
		let mut changed = false;
		for pk in [
			&keys.funding_shrincs,
			&keys.htlc_shrincs,
			&keys.delayed_payment_shrincs,
			&keys.payment_shrincs,
			&keys.revocation_shrincs,
		] {
			let k = Self::key_hex(pk);
			if !guard.contains_key(&k) {
				guard.insert(k, LocalKeyCounterEntry::default());
				changed = true;
			}
		}
		if changed {
			self.persist_locked(&guard)?;
		}
		Ok(())
	}
}

impl ShrincsCounterStore for FileShrincsCounterStore {
	fn allocate_counter(
		&self, pubkey: &ShrincsPublicKey, capacity: u64,
	) -> Result<Option<u64>, ()> {
		let mut guard = self.entries.lock().map_err(|_| ())?;
		let k = Self::key_hex(pubkey);
		let Some(entry) = guard.get_mut(&k) else {
			return Ok(None);
		};
		while entry.next_sequential < capacity && entry.used_leaves.contains(&entry.next_sequential) {
			entry.next_sequential += 1;
		}
		if entry.next_sequential >= capacity {
			return Ok(None);
		}
		let allocated = entry.next_sequential;
		entry.used_leaves.insert(allocated);
		entry.next_sequential = allocated + 1;
		self.persist_locked(&guard)?;
		Ok(Some(allocated))
	}

	fn reserve_leaf(
		&self, pubkey: &ShrincsPublicKey, leaf_index: u64, capacity: u64,
	) -> Result<Option<u64>, ()> {
		if leaf_index >= capacity {
			return Ok(None);
		}
		let mut guard = self.entries.lock().map_err(|_| ())?;
		let k = Self::key_hex(pubkey);
		// Auto-track freshly derived depth-8 per-commitment HTLC keys (`capacity == 256`) on
		// live devices while keeping an empty post-restore store strictly stateless.
		if !guard.contains_key(&k) && capacity == 256 && !guard.is_empty() {
			guard.insert(k.clone(), LocalKeyCounterEntry::default());
		}
		let Some(entry) = guard.get_mut(&k) else {
			return Ok(None);
		};
		if !entry.used_leaves.insert(leaf_index) {
			return Err(());
		}
		if leaf_index == entry.next_sequential {
			entry.next_sequential = leaf_index + 1;
		}
		self.persist_locked(&guard)?;
		Ok(Some(leaf_index))
	}

	fn remaining_stateful(&self, pubkey: &ShrincsPublicKey, capacity: u64) -> Option<u64> {
		let guard = self.entries.lock().ok()?;
		let entry = guard.get(&Self::key_hex(pubkey))?;
		let used = entry.used_leaves.iter().filter(|&&idx| idx < capacity).count() as u64;
		Some(capacity.saturating_sub(used))
	}
}

/// Opens the node's local-only SHRINCS counter store at `<storage_dir_path>/shrincs_state`.
pub fn open_local_shrincs_counter_store(
	storage_dir_path: &Path,
) -> Result<Arc<FileShrincsCounterStore>, std::io::Error> {
	let state_dir = storage_dir_path.join("shrincs_state");
	FileShrincsCounterStore::open(&state_dir).map(Arc::new)
}

const PQ_CHANNEL_SIGNER_DOMAIN: &[u8] = b"ldk-node/pq-channel/signer-v1";

/// Local [`PqChannelSignerFactory`] backed by `InMemoryPqChannelSigner` and
/// [`FileShrincsCounterStore`] (stored locally at `<storage_dir_path>/shrincs_state`).
pub struct LocalPqChannelSignerFactory {
	seed_bytes: [u8; 64],
	network: Network,
	funding_depth: u8,
	counter_store: Arc<FileShrincsCounterStore>,
}

impl LocalPqChannelSignerFactory {
	/// Constructs a signer factory with default mobile `ClosingBalanced` funding depth
	/// (`DEFAULT_MOBILE_FUNDING_DEPTH = 14`, `16,384` commits + 16 shallow closing leaves).
	pub fn new(
		seed_bytes: [u8; 64], network: Network, counter_store: Arc<FileShrincsCounterStore>,
	) -> Self {
		Self::new_with_depth(seed_bytes, network, DEFAULT_MOBILE_FUNDING_DEPTH, counter_store)
	}

	/// Constructs a signer factory with an explicit `ClosingBalanced` funding tree depth (`1..=20`).
	pub fn new_with_depth(
		seed_bytes: [u8; 64], network: Network, funding_depth: u8,
		counter_store: Arc<FileShrincsCounterStore>,
	) -> Self {
		Self { seed_bytes, network, funding_depth, counter_store }
	}
}

impl PqChannelSignerFactory for LocalPqChannelSignerFactory {
	type Signer = InMemoryPqChannelSigner;

	fn create_signer(
		&self, _counterparty_node_id: bitcoin::secp256k1::PublicKey,
		channel_id: lightning::ln::types::ChannelId, mode: PqChannelMode,
	) -> Result<Self::Signer, PqChannelError> {
		let network_tag: &[u8] = match self.network {
			Network::Bitcoin => b"bitcoin",
			Network::Testnet => b"testnet",
			Network::Testnet4 => b"testnet4",
			Network::Signet => b"signet",
			Network::Regtest => b"regtest",
		};
		let mut engine = Sha256::engine();
		engine.input(PQ_CHANNEL_SIGNER_DOMAIN);
		engine.input(&[0x00]);
		engine.input(network_tag);
		engine.input(&[0x00]);
		engine.input(&self.seed_bytes);
		engine.input(&channel_id.0);
		let channel_seed = Sha256::from_engine(engine).to_byte_array();
		let signer = InMemoryPqChannelSigner::new_with_depth(
			channel_seed,
			mode,
			self.funding_depth,
			0,
			Arc::clone(&self.counter_store) as Arc<dyn ShrincsCounterStore>,
		)
		.map_err(|_| PqChannelError::SignerError)?;
		self.counter_store
			.register_fresh_channel_keys(signer.pubkeys())
			.map_err(|_| PqChannelError::SignerError)?;
		Ok(signer)
	}
}

/// Concrete [`PqChannelManager`] type used by `ldk-node` on Signet (SHRINCSnet) and Regtest.
pub type LocalPqChannelManager = PqChannelManager<LocalPqChannelSignerFactory>;

#[cfg(test)]
mod tests {
	use super::*;
	use bitcoin::hashes::sha256::Hash as Sha256;
	use bitcoin::hashes::Hash;
	use bitcoin::OutPoint;
	use lightning::ln::types::ChannelId;
	use lightning_types::features::{ChannelCryptoType as LdkCryptoType, InitFeatures};
	use lightning_types::payment::{PaymentHash, PaymentPreimage};

	fn temp_dir(label: &str) -> std::path::PathBuf {
		let dir = std::env::temp_dir().join(format!(
			"ldk-node-pq-test-{}-{}-{}",
			label,
			std::process::id(),
			std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
		));
		std::fs::create_dir_all(&dir).unwrap();
		dir
	}

	fn pq_init() -> InitFeatures {
		let mut f = InitFeatures::empty();
		f.set_p2mr_hashstone_tree_optional();
		f.set_p2mr_p521_tree_optional();
		f.set_anchor_zero_fee_commitments_optional();
		f
	}

	#[test]
	fn file_shrincs_counter_store_persists_counters_and_falls_back_stateless_on_restore() {
		let dir_a = temp_dir("alice");
		let dir_b = temp_dir("bob");
		let dir_restore = temp_dir("alice-restored");

		let store_a = open_local_shrincs_counter_store(&dir_a).unwrap();
		let store_b = open_local_shrincs_counter_store(&dir_b).unwrap();

		let signer_a = InMemoryPqChannelSigner::new_with_depth(
			[0x31; 32],
			PqChannelMode::HashstoneTree,
			3,
			0,
			store_a.clone(),
		)
		.unwrap();
		let signer_b = InMemoryPqChannelSigner::new_with_depth(
			[0x32; 32],
			PqChannelMode::HashstoneTree,
			3,
			0,
			store_b.clone(),
		)
		.unwrap();

		store_a.register_fresh_channel_keys(signer_a.pubkeys()).unwrap();
		store_b.register_fresh_channel_keys(signer_b.pubkeys()).unwrap();

		let init = pq_init();
		let (mut alice, open) = PqChannelState::new_outbound(
			ChannelId([0xcc; 32]),
			ChannelCryptoPolicy::HashstonePreferred {
				preferred: LdkCryptoType::P2mrHashstoneTree,
				allow_fallback_tiers: true,
				allow_classical_fallback: false,
			},
			&init,
			&init,
			500_000,
			50_000_000,
			546,
			144,
			60,
			signer_a,
		)
		.unwrap();
		let (mut bob, accept) =
			PqChannelState::accept_inbound(&open, 546, 144, 60, signer_b).unwrap();
		alice.receive_accept(&accept).unwrap();

		let outpoint = OutPoint { txid: bitcoin::Txid::from_slice(&[0x44; 32]).unwrap(), vout: 0 };
		let fc = alice.create_funding(outpoint).unwrap();
		let fs = bob.receive_funding_created(&fc).unwrap();
		alice.receive_funding_signed(&fs).unwrap();
		let ra = alice.build_channel_ready().unwrap();
		let rb = bob.build_channel_ready().unwrap();
		alice.receive_channel_ready(&rb).unwrap();
		bob.receive_channel_ready(&ra).unwrap();

		assert_eq!(alice.channel_crypto_type(), LdkCryptoType::P2mrHashstoneTree);
		assert_eq!(alice.shrincs_funding_remaining(), Some(7));

		// Perform an HTLC update + revocation and verify counter persisted across reopen.
		let preimage = PaymentPreimage([0x55; 32]);
		let hash = PaymentHash(*Sha256::hash(&preimage.0).as_byte_array());
		alice.add_htlc(true, 20_000_000, hash, 500_000).unwrap();
		bob.add_htlc(true, 20_000_000, hash, 500_000).unwrap();
		let cs = alice.sign_next_remote_commitment().unwrap();
		let raa = bob.receive_commitment_signed(&cs).unwrap();
		alice.receive_revoke_and_ack(&raa).unwrap();
		assert_eq!(alice.shrincs_funding_remaining(), Some(6));

		// Reopening the same local dir preserves counter state (remaining == 6).
		let reopened = open_local_shrincs_counter_store(&dir_a).unwrap();
		assert_eq!(
			reopened.remaining_stateful(&alice.signer.pubkeys().funding_shrincs, 8),
			Some(6)
		);

		// Restoring the same seed on a new device without local shrincs_state falls back
		// cleanly to stateless (remaining == None, emergency leaf produces 5,777 B signature).
		let restored_store = open_local_shrincs_counter_store(&dir_restore).unwrap();
		let restored_signer = InMemoryPqChannelSigner::new_with_depth(
			[0x31; 32],
			PqChannelMode::HashstoneTree,
			3,
			0,
			restored_store,
		)
		.unwrap();
		assert_eq!(restored_signer.funding_remaining(), None);
		let stateless_sig = restored_signer
			.sign_p2mr_emergency_input(
				PqRole::Funding,
				&[0xaa; 32],
				&[0xab; 32],
				&[0xbb; 32],
				false,
			)
			.unwrap();
		assert!(stateless_sig.is_stateless());

		// Also exercise Tier 2 (P521Tree) against the local FileStateStore.
		let p521_signer = InMemoryPqChannelSigner::new_with_depth(
			[0x34; 32],
			PqChannelMode::P521Tree,
			2,
			0,
			store_a.clone(),
		)
		.unwrap();
		store_a.register_fresh_channel_keys(p521_signer.pubkeys()).unwrap();
		let p521_fast = p521_signer
			.sign_p2mr_input(PqRole::Funding, &[0x11; 32], &[0x22; 32], &[0x33; 32], false)
			.unwrap();
		assert!(p521_fast.is_stateless());
		let p521_emerg = p521_signer
			.sign_p2mr_emergency_input(
				PqRole::Funding,
				&[0x11; 32],
				&[0x22; 32],
				&[0x33; 32],
				false,
			)
			.unwrap();
		assert!(!p521_emerg.is_stateless());
		assert_eq!(p521_signer.funding_remaining(), Some(3));

		let _ = std::fs::remove_dir_all(&dir_a);
		let _ = std::fs::remove_dir_all(&dir_b);
		let _ = std::fs::remove_dir_all(&dir_restore);
	}

	#[test]
	fn node_mlkem768_keypair_is_deterministic_and_network_separated() {
		let seed = [0x42u8; 64];
		let kp1 = derive_node_mlkem768_keypair(&seed, Network::Signet);
		let kp2 = derive_node_mlkem768_keypair(&seed, Network::Signet);
		let kp_regtest = derive_node_mlkem768_keypair(&seed, Network::Regtest);

		assert_eq!(kp1.public_key_bytes(), kp2.public_key_bytes());
		assert_ne!(kp1.public_key_bytes(), kp_regtest.public_key_bytes());
		assert_eq!(kp1.transport_id(), kp2.transport_id());
		assert_ne!(kp1.transport_id(), kp_regtest.transport_id());

		let tlv = encode_pq_transport_node_tlv(&kp1.public_key_bytes()).unwrap();
		let decoded = decode_pq_transport_node_tlv(&tlv).unwrap();
		assert_eq!(decoded, Some(kp1.public_key_bytes()));

		let okp1 = derive_node_pq_onion_keypair(&seed, Network::Signet);
		let okp2 = derive_node_pq_onion_keypair(&seed, Network::Signet);
		assert_eq!(okp1.public_key_bytes(), okp2.public_key_bytes());
		let otlv = encode_pq_onion_node_tlv(&okp1.public_key_bytes()).unwrap();
		let odecoded = decode_pq_onion_node_tlv(&otlv).unwrap();
		assert_eq!(odecoded.as_ref().map(|a| a.as_slice()), Some(okp1.public_key_bytes().as_slice()));
	}

	#[test]
	fn pq_transport_and_onion_policies_roundtrip() {
		use crate::config::{PqOnionMode, PqP2pConfig, PqTransportMode};
		use lightning_types::features::NodeFeatures;

		let cfg = PqP2pConfig::default();
		assert!(!cfg.is_pq_enabled());
		assert_eq!(PqTransportPolicy::from(cfg.transport_mode), PqTransportPolicy::ClassicalOnly);
		assert_eq!(PqOnionPolicy::from(cfg.onion_mode), PqOnionPolicy::ClassicalOnly);

		let pq_cfg = PqP2pConfig {
			transport_mode: PqTransportMode::PqPreferredWithFallback,
			onion_mode: PqOnionMode::PqPreferred,
		};
		assert!(pq_cfg.is_pq_enabled());
		assert_eq!(
			select_outbound_transport(PqTransportPolicy::from(pq_cfg.transport_mode), true),
			Ok(HandshakeVersion::HybridMlKem768)
		);
		assert_eq!(
			select_outbound_transport(PqTransportPolicy::from(pq_cfg.transport_mode), false),
			Ok(HandshakeVersion::Classical)
		);
		assert_eq!(
			select_outbound_transport(
				PqTransportPolicy::from(PqTransportMode::PqPreferredNoFallback),
				false
			),
			Err(PqTransportError::PeerMissingPqTransport)
		);

		let mut pq_features = NodeFeatures::empty();
		pq_features.set_pq_onion_mlkem_optional();
		assert_eq!(
			select_onion_mode(PqOnionPolicy::from(pq_cfg.onion_mode), &[(&pq_features, true)]),
			Ok(OnionMode::HybridPqMlKem768)
		);
		assert_eq!(
			select_onion_mode(
				PqOnionPolicy::from(PqOnionMode::PqStrict),
				&[(&NodeFeatures::empty(), false)]
			),
			Err(PqOnionError::RouteMissingPqOnion)
		);
	}

	#[test]
	fn node_gossip_shrincs_keypair_and_rotation_helper() {
		let seed = [0x66u8; 64];
		let store = Arc::new(StatelessShrincsCounterStore);
		let g1 = derive_node_gossip_shrincs_keypair(&seed, Network::Signet, store.clone()).unwrap();
		let g2 = derive_node_gossip_shrincs_keypair(&seed, Network::Signet, store.clone()).unwrap();
		let g_regtest = derive_node_gossip_shrincs_keypair(&seed, Network::Regtest, store).unwrap();

		assert_eq!(g1.pubkey(), g2.pubkey());
		assert_ne!(g1.pubkey(), g_regtest.pubkey());
		assert_eq!(g1.remaining_stateful(), None);

		// Rotation helper checks 2-leaf PQ modes vs classical modes.
		assert!(!channel_needs_shrincs_rotation(
			crate::ChannelCryptoType::P2wsh,
			None,
			DEFAULT_SHRINCS_ROTATION_THRESHOLD
		));
		assert!(!channel_needs_shrincs_rotation(
			crate::ChannelCryptoType::P2tr,
			None,
			DEFAULT_SHRINCS_ROTATION_THRESHOLD
		));
		assert!(channel_needs_shrincs_rotation(
			crate::ChannelCryptoType::P2mrHashstoneTree,
			None,
			DEFAULT_SHRINCS_ROTATION_THRESHOLD
		));
		assert!(channel_needs_shrincs_rotation(
			crate::ChannelCryptoType::P2mrP521Tree,
			Some(16),
			DEFAULT_SHRINCS_ROTATION_THRESHOLD
		));
		assert!(!channel_needs_shrincs_rotation(
			crate::ChannelCryptoType::P2mrHashstoneTree,
			Some(200),
			DEFAULT_SHRINCS_ROTATION_THRESHOLD
		));
	}

	#[test]
	fn truc_p2a_anchor_bump_guard_rejects_stateless_shrincs_only_wallets() {
		use crate::config::{P2mrSpendPath, ShrincsKeyState};

		// Signature length boundary check (stateful fits, stateless 5,777 B does not).
		assert!(shrincs_sig_fits_truc_p2a_child(660));
		assert!(shrincs_sig_fits_truc_p2a_child(854));
		assert!(shrincs_sig_fits_truc_p2a_child(TRUC_P2A_MAX_SHRINCS_SIG_BYTES));
		assert!(!shrincs_sig_fits_truc_p2a_child(TRUC_P2A_MAX_SHRINCS_SIG_BYTES + 1));
		assert!(!shrincs_sig_fits_truc_p2a_child(5_777));

		// Classical wallet or ECC / P-521 spend path can always CPFP-bump a P2A anchor.
		assert!(check_truc_p2a_anchor_bump_capability(None, None).is_ok());
		assert!(check_truc_p2a_anchor_bump_capability(
			Some(P2mrSpendPath::Ecc),
			Some(ShrincsKeyState::Stateless),
		)
		.is_ok());
		assert!(check_truc_p2a_anchor_bump_capability(
			Some(P2mrSpendPath::P521),
			Some(ShrincsKeyState::Stateless),
		)
		.is_ok());

		// Stateful SHRINCS / Hybrid wallet with remaining capacity fits inside 4,000 WU.
		let stateful_ok = Some(ShrincsKeyState::Stateful { next_counter: 2, remaining: 14 });
		assert!(
			check_truc_p2a_anchor_bump_capability(Some(P2mrSpendPath::Shrincs), stateful_ok).is_ok()
		);
		assert!(
			check_truc_p2a_anchor_bump_capability(Some(P2mrSpendPath::Hybrid), stateful_ok).is_ok()
		);

		// Restored stateless-only or exhausted SHRINCS / Hybrid wallet MUST be blocked.
		assert!(check_truc_p2a_anchor_bump_capability(
			Some(P2mrSpendPath::Shrincs),
			Some(ShrincsKeyState::Stateless),
		)
		.is_err());
		assert!(check_truc_p2a_anchor_bump_capability(
			Some(P2mrSpendPath::Hybrid),
			Some(ShrincsKeyState::Stateless),
		)
		.is_err());
		let exhausted = Some(ShrincsKeyState::Stateful { next_counter: 16, remaining: 0 });
		assert!(
			check_truc_p2a_anchor_bump_capability(Some(P2mrSpendPath::Shrincs), exhausted).is_err()
		);
		assert!(
			check_truc_p2a_anchor_bump_capability(Some(P2mrSpendPath::Hybrid), exhausted).is_err()
		);
		assert!(check_truc_p2a_anchor_bump_capability(
			Some(P2mrSpendPath::Shrincs),
			Some(ShrincsKeyState::Exhausted),
		)
		.is_err());
		assert!(check_truc_p2a_anchor_bump_capability(
			Some(P2mrSpendPath::Hybrid),
			Some(ShrincsKeyState::Exhausted),
		)
		.is_err());
	}
}
