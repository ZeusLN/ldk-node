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

use std::path::Path;
use std::sync::{Arc, Mutex};

use bdk_wallet::shrincs::{
	FileStateStore, KeyState, PublicKey as BdkShrincsPk, StateStore as BdkStateStore, Structure,
};
use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::Network;
use lightning::ln::chan_utils_p2mr::ShrincsPublicKey;
use lightning::sign::pq::{PqChannelPublicKeys, ShrincsCounterStore};

pub use lightning::ln::chan_utils_p2mr::{PqChannelMode, PQ_MAX_ACCEPTED_HTLCS};
pub use lightning::ln::pq_channel::{
	build_pq_splice_transaction, CounterpartyCloseOutcome, HolderForceCloseBundle,
	PqAcceptChannelMsg, PqChannelDetails, PqChannelError, PqChannelEvent, PqChannelManager,
	PqChannelManagerConfig, PqChannelPhase, PqChannelReadyMsg, PqChannelSignerFactory,
	PqChannelState, PqClosingSignedMsg, PqCommitmentSignedMsg, PqFundingCreatedMsg,
	PqFundingSignedMsg, PqOpenChannelMsg, PqRevokeAndAckMsg, PqShutdownMsg, PqSpliceAckMsg,
	PqSpliceInitMsg, PqSpliceLockedMsg, PqUpdateAddHtlcMsg, PqUpdateFailHtlcMsg,
	PqUpdateFulfillHtlcMsg, PqWireMessage, DEFAULT_SHRINCS_ROTATION_THRESHOLD, PQ_MSG_SHUTDOWN,
	PQ_MSG_SPLICE_ACK, PQ_MSG_SPLICE_INIT, PQ_MSG_SPLICE_LOCKED, PQ_MSG_UPDATE_ADD_HTLC,
	PQ_MSG_UPDATE_FAIL_HTLC, PQ_MSG_UPDATE_FULFILL_HTLC,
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
	construct_pq_onion_packet, create_pq_onion_failure, decrypt_pq_onion_failure,
	obfuscate_pq_onion_failure, peel_pq_onion_hop, pq_onion_kem_combine, select_onion_mode,
	OnionMode, PqOnionError, PqOnionHopSpec, PqOnionPacket, PqOnionPolicy, PqPeeledHop,
	PQ_FAILURE_PACKET_LEN, PQ_ONION_MAX_HOPS, PQ_ONION_PACKET_LEN, PQ_ONION_ROUTING_INFO_SIZE,
	PQ_ONION_VERSION, TLV_UPDATE_ADD_HTLC_PQ_ONION,
};
pub use lightning::ln::pq_transport::{
	combine_hybrid_shared_secret, decode_mlkem768_node_tlv, detect_inbound_handshake_version,
	encapsulate_mlkem768, encode_mlkem768_node_tlv, select_outbound_transport,
	validate_mlkem768_ek, HandshakeVersion, PqPeerChannelEncryptor, PqTransportError,
	PqTransportKeypair, PqTransportPolicy, HANDSHAKE_VERSION_CLASSICAL,
	HANDSHAKE_VERSION_PQ_MLKEM768, MLKEM768_CT_LEN, MLKEM768_EK_LEN, MLKEM768_SS_LEN,
	NODE_ANNOUNCEMENT_TLV_MLKEM768_PK, PQ_ACT_ONE_LEN, PQ_ACT_THREE_LEN, PQ_ACT_TWO_LEN,
};
pub use lightning::sign::pq::{
	InMemoryPqChannelSigner, PqChannelSigner, PqRole, DEFAULT_SHRINCS_TREE_DEPTH,
};
pub use lightning_types::features::{ChannelCryptoPolicy, PqNegotiationError};

const MLKEM768_NODE_KEY_DOMAIN: &[u8] = b"ldk-node/pq-p2p/mlkem768-v1";
const SHRINCS_GOSSIP_NODE_KEY_DOMAIN: &[u8] = b"ldk-node/pq-gossip/shrincs-v1";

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
		crate::ChannelCryptoType::P2mrHybrid
			| crate::ChannelCryptoType::P2mrMusig2
			| crate::ChannelCryptoType::P2mrShrincs
			| crate::ChannelCryptoType::P2mrTripleBagged
			| crate::ChannelCryptoType::P2mrP521Shrincs
			| crate::ChannelCryptoType::P2mrHashstoneTree
	);
	if !uses_shrincs {
		return false;
	}
	match shrincs_funding_remaining {
		None => true,
		Some(rem) => rem <= threshold,
	}
}

/// Deterministically derives a node's static FIPS 203 ML-KEM-768 keypair from the
/// 64-byte node entropy seed and Bitcoin network, using domain-separated SHA-256.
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

/// Local-only durable [`ShrincsCounterStore`] backed by `bdk_wallet::shrincs::FileStateStore`
/// in `<storage_dir_path>/shrincs_state` (never synced to VSS).
///
/// Any SHRINCS key not registered in this local store (for example, after restoring a wallet
/// from seed on a new device) automatically returns `Ok(None)`, triggering the stateless
/// (`5,777 B`) SLH-DSA signing path without risking stateful counter reuse.
pub struct FileShrincsCounterStore {
	inner: Mutex<FileStateStore>,
}

impl FileShrincsCounterStore {
	/// Opens or creates the local SHRINCS counter store directory.
	pub fn open(dir: &Path) -> Result<Self, std::io::Error> {
		let store = FileStateStore::open(dir)
			.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
		Ok(Self { inner: Mutex::new(store) })
	}

	/// Registers a newly generated SHRINCS key at counter `0`.
	///
	/// Must ONLY be called for brand-new keys generated locally, never on restored keys.
	pub fn register_fresh_key(&self, pubkey: &ShrincsPublicKey) -> Result<(), ()> {
		let pk = BdkShrincsPk::from_bytes(*pubkey);
		let mut guard = self.inner.lock().map_err(|_| ())?;
		if guard.state(&pk).map_err(|_| ())?.is_none() {
			guard.register(&pk).map_err(|_| ())?;
		}
		Ok(())
	}

	/// Registers all 5 role keys of a freshly opened PQ channel.
	pub fn register_fresh_channel_keys(&self, keys: &PqChannelPublicKeys) -> Result<(), ()> {
		self.register_fresh_key(&keys.funding_shrincs)?;
		self.register_fresh_key(&keys.htlc_shrincs)?;
		self.register_fresh_key(&keys.delayed_payment_shrincs)?;
		self.register_fresh_key(&keys.payment_shrincs)?;
		self.register_fresh_key(&keys.revocation_shrincs)?;
		Ok(())
	}

	fn structure_for_capacity(capacity: u64) -> Option<Structure> {
		if capacity == 0 || !capacity.is_power_of_two() {
			return None;
		}
		let depth = capacity.trailing_zeros() as u8;
		Structure::balanced(depth).ok()
	}
}

impl ShrincsCounterStore for FileShrincsCounterStore {
	fn allocate_counter(
		&self, pubkey: &ShrincsPublicKey, capacity: u64,
	) -> Result<Option<u64>, ()> {
		let structure = Self::structure_for_capacity(capacity).ok_or(())?;
		let pk = BdkShrincsPk::from_bytes(*pubkey);
		let mut guard = self.inner.lock().map_err(|_| ())?;
		guard.reserve(&pk, structure).map_err(|_| ())
	}

	fn remaining_stateful(&self, pubkey: &ShrincsPublicKey, capacity: u64) -> Option<u64> {
		let pk = BdkShrincsPk::from_bytes(*pubkey);
		let guard = self.inner.lock().ok()?;
		match guard.state(&pk).ok()? {
			Some(KeyState::Next(next)) => Some(capacity.saturating_sub(next)),
			Some(KeyState::Exhausted) => Some(0),
			None => None,
		}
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
	counter_store: Arc<FileShrincsCounterStore>,
}

impl LocalPqChannelSignerFactory {
	/// Constructs a signer factory from the node entropy seed, network, and local SHRINCS counter
	/// store.
	pub fn new(
		seed_bytes: [u8; 64], network: Network, counter_store: Arc<FileShrincsCounterStore>,
	) -> Self {
		Self { seed_bytes, network, counter_store }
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
			DEFAULT_SHRINCS_TREE_DEPTH,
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
		f.set_p2mr_hashcover_hybrid_optional();
		f.set_p2mr_hashcover_shrincs_optional();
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
			PqChannelMode::Hybrid,
			3,
			0,
			store_a.clone(),
		)
		.unwrap();
		let signer_b = InMemoryPqChannelSigner::new_with_depth(
			[0x32; 32],
			PqChannelMode::Hybrid,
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
			ChannelCryptoPolicy::PqHybridOnly,
			&init,
			&init,
			500_000,
			50_000_000,
			546,
			144,
			44,
			signer_a,
		)
		.unwrap();
		let (mut bob, accept) =
			PqChannelState::accept_inbound(&open, 546, 144, 44, signer_b).unwrap();
		alice.receive_accept(&accept).unwrap();

		let outpoint = OutPoint { txid: bitcoin::Txid::from_slice(&[0x44; 32]).unwrap(), vout: 0 };
		let fc = alice.create_funding(outpoint).unwrap();
		let fs = bob.receive_funding_created(&fc).unwrap();
		alice.receive_funding_signed(&fs).unwrap();
		let ra = alice.build_channel_ready().unwrap();
		let rb = bob.build_channel_ready().unwrap();
		alice.receive_channel_ready(&rb).unwrap();
		bob.receive_channel_ready(&ra).unwrap();

		assert_eq!(alice.channel_crypto_type(), LdkCryptoType::P2mrHybrid);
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
		// cleanly to stateless (remaining == None, allocates None -> 5,777 B signature).
		let restored_store = open_local_shrincs_counter_store(&dir_restore).unwrap();
		let restored_signer = InMemoryPqChannelSigner::new_with_depth(
			[0x31; 32],
			PqChannelMode::Hybrid,
			3,
			0,
			restored_store,
		)
		.unwrap();
		assert_eq!(restored_signer.funding_remaining(), None);
		let stateless_sig = restored_signer
			.sign_p2mr_input(PqRole::Funding, &[0xaa; 32], &[0xab; 32], &[0xbb; 32], false)
			.unwrap();
		assert!(stateless_sig.is_stateless());

		// Also exercise Hashstone triple-bagged (secp256k1 + P-521 + SHRINCS) and stateless
		// HashstoneTree normal path against the local FileStateStore.
		let triple_signer = InMemoryPqChannelSigner::new_with_depth(
			[0x33; 32],
			PqChannelMode::TripleBagged,
			2,
			0,
			store_a.clone(),
		)
		.unwrap();
		store_a.register_fresh_channel_keys(triple_signer.pubkeys()).unwrap();
		let triple_sig = triple_signer
			.sign_p2mr_input(PqRole::Funding, &[0x11; 32], &[0x22; 32], &[0x33; 32], false)
			.unwrap();
		assert!(!triple_sig.is_stateless());
		assert_eq!(triple_signer.funding_remaining(), Some(3));

		let tree_signer = InMemoryPqChannelSigner::new_with_depth(
			[0x34; 32],
			PqChannelMode::HashstoneTree,
			2,
			0,
			store_a,
		)
		.unwrap();
		let tree_sig = tree_signer
			.sign_p2mr_input(PqRole::Funding, &[0x11; 32], &[0x22; 32], &[0x33; 32], false)
			.unwrap();
		assert!(tree_sig.is_stateless());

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

		assert_eq!(kp1.encapsulation_key_bytes(), kp2.encapsulation_key_bytes());
		assert_ne!(kp1.encapsulation_key_bytes(), kp_regtest.encapsulation_key_bytes());

		let tlv = encode_mlkem768_node_tlv(&kp1.encapsulation_key_bytes()).unwrap();
		let decoded = decode_mlkem768_node_tlv(&tlv).unwrap();
		assert_eq!(decoded, Some(kp1.encapsulation_key_bytes()));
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

		// Rotation helper checks SHRINCS-bearing modes vs stateless/classical modes.
		assert!(!channel_needs_shrincs_rotation(
			crate::ChannelCryptoType::P2wsh,
			None,
			DEFAULT_SHRINCS_ROTATION_THRESHOLD
		));
		assert!(!channel_needs_shrincs_rotation(
			crate::ChannelCryptoType::P2mrEccP521,
			None,
			DEFAULT_SHRINCS_ROTATION_THRESHOLD
		));
		assert!(channel_needs_shrincs_rotation(
			crate::ChannelCryptoType::P2mrHybrid,
			None,
			DEFAULT_SHRINCS_ROTATION_THRESHOLD
		));
		assert!(channel_needs_shrincs_rotation(
			crate::ChannelCryptoType::P2mrTripleBagged,
			Some(16),
			DEFAULT_SHRINCS_ROTATION_THRESHOLD
		));
		assert!(!channel_needs_shrincs_rotation(
			crate::ChannelCryptoType::P2mrTripleBagged,
			Some(200),
			DEFAULT_SHRINCS_ROTATION_THRESHOLD
		));
	}
}
