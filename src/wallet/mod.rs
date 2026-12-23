// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::ops::Deref;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use bdk_chain::spk_client::{FullScanRequest, SyncRequest};
use bdk_wallet::descriptor::ExtendedDescriptor;
use bdk_wallet::miniscript::descriptor::KeyMapWrapper;
#[cfg(test)]
use bdk_wallet::shrincs::{state::AlreadyRegistered, MemoryStateStore};
use bdk_wallet::shrincs::{
	FileStateStore, FileStateStoreError, KeyState as BdkShrincsKeyState,
	PublicKey as ShrincsPublicKey, Shape as ShrincsShape, ShrincsSigner,
	StateStore as BdkShrincsStateStore, Structure as ShrincsStructure,
};
use bdk_wallet::{KeychainKind, LocalOutput, PersistedWallet, TxBuilder, Update};
use bitcoin::address::NetworkUnchecked;
use bitcoin::bip32::Xpriv;
use bitcoin::blockdata::constants::WITNESS_SCALE_FACTOR;
use bitcoin::blockdata::locktime::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::psbt::{self, Psbt};
use bitcoin::secp256k1::ecdh::SharedSecret;
use bitcoin::secp256k1::ecdsa::{RecoverableSignature, Signature};
use bitcoin::secp256k1::{All, PublicKey, Scalar, Secp256k1, SecretKey};
use bitcoin::transaction::Sequence;
use bitcoin::{
	Address, Amount, FeeRate, OutPoint, ScriptBuf, Transaction, TxOut, Txid, WPubkeyHash, Weight,
	WitnessProgram, WitnessVersion,
};
use lightning::chain::channelmonitor::ANTI_REORG_DELAY;
use lightning::chain::{BlockLocator, Listen};
use lightning::ln::channelmanager::PaymentId;
use lightning::ln::inbound_payment::ExpandedKey;
use lightning::ln::msgs::UnsignedGossipMessage;
use lightning::ln::script::ShutdownScript;
use lightning::sign::{
	ChangeDestinationSource, EntropySource, InMemorySigner, KeysManager, NodeSigner, OutputSpender,
	PeerStorageKey, Recipient, SignerProvider, SpendableOutputDescriptor,
};
use lightning::util::message_signing;
use lightning::util::wallet_utils::{ConfirmedUtxo, Input, Utxo, WalletSource};
use lightning_invoice::RawBolt11Invoice;
use persist::KVStoreWalletPersister;
use rand::RngCore;
use reserved::{PendingFunding, ReservedOutpoints};

use crate::config::{
	Config, OnchainAddressType, P2mrDescriptorPolicy, P2mrSpendPath, ShrincsKeyState,
};
use crate::fee_estimator::{
	ConfirmationTarget, FeeEstimator, OnchainFeeEstimator, DUST_LIMIT_SATS, P2WPKH_INPUT_WEIGHT,
	P2WPKH_OUTPUT_WEIGHT,
};
use crate::logger::{log_debug, log_error, log_info, log_trace, LdkLogger, Logger};
use crate::payment::store::ConfirmationStatus;
use crate::payment::{PaymentDetails, PaymentDirection, PaymentStatus};
use crate::types::{Broadcaster, PaymentStore};
use crate::{Error, FundingAmount};

#[derive(Clone, Copy)]
pub(crate) enum OnchainSendAmount {
	ExactRetainingReserve { amount_sats: u64, cur_anchor_reserve_sats: u64 },
	AllRetainingReserve { cur_anchor_reserve_sats: u64 },
	AllDrainingReserve,
}

pub(crate) mod persist;
mod reserved;
pub(crate) mod ser;

/// Base non-witness weight of a SegWit transaction input: outpoint (36) + empty scriptSig (1) +
/// nSequence (4) = 41 bytes = 164 WU.
const BASE_SEGWIT_INPUT_WEIGHT: u64 = 164;

/// Weight of a P2MR (`OP_2 <32-byte>`) output: value (8) + scriptLen (1) + script (34) = 43 bytes
/// = 172 WU.
const P2MR_OUTPUT_WEIGHT: u64 = 172;

#[derive(Debug)]
pub(crate) enum ShrincsStateStoreError {
	File(FileStateStoreError),
	#[cfg(test)]
	Memory(AlreadyRegistered),
}

impl fmt::Display for ShrincsStateStoreError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::File(e) => write!(f, "{}", e),
			#[cfg(test)]
			Self::Memory(e) => write!(f, "{}", e),
		}
	}
}

impl std::error::Error for ShrincsStateStoreError {}

pub(crate) enum ShrincsStateStore {
	File(FileStateStore),
	#[cfg(test)]
	Memory(MemoryStateStore),
}

impl BdkShrincsStateStore for ShrincsStateStore {
	type Error = ShrincsStateStoreError;

	fn register(&mut self, key: &ShrincsPublicKey) -> Result<(), Self::Error> {
		match self {
			Self::File(s) => s.register(key).map_err(ShrincsStateStoreError::File),
			#[cfg(test)]
			Self::Memory(s) => s.register(key).map_err(ShrincsStateStoreError::Memory),
		}
	}

	fn state(&self, key: &ShrincsPublicKey) -> Result<Option<BdkShrincsKeyState>, Self::Error> {
		match self {
			Self::File(s) => s.state(key).map_err(ShrincsStateStoreError::File),
			#[cfg(test)]
			Self::Memory(s) => s.state(key).map_err(ShrincsStateStoreError::Memory),
		}
	}

	fn reserve(
		&mut self, key: &ShrincsPublicKey, structure: ShrincsStructure,
	) -> Result<Option<u64>, Self::Error> {
		match self {
			Self::File(s) => s.reserve(key, structure).map_err(ShrincsStateStoreError::File),
			#[cfg(test)]
			Self::Memory(s) => s.reserve(key, structure).map_err(ShrincsStateStoreError::Memory),
		}
	}

	fn mark_exhausted(&mut self, key: &ShrincsPublicKey) -> Result<(), Self::Error> {
		match self {
			Self::File(s) => s.mark_exhausted(key).map_err(ShrincsStateStoreError::File),
			#[cfg(test)]
			Self::Memory(s) => s.mark_exhausted(key).map_err(ShrincsStateStoreError::Memory),
		}
	}

	fn resume(
		&mut self, key: &ShrincsPublicKey, structure: ShrincsStructure, next: u64,
	) -> Result<BdkShrincsKeyState, Self::Error> {
		match self {
			Self::File(s) => s.resume(key, structure, next).map_err(ShrincsStateStoreError::File),
			#[cfg(test)]
			Self::Memory(s) => s.resume(key, structure, next).map_err(ShrincsStateStoreError::Memory),
		}
	}
}

pub(crate) enum WalletSigner {
	Bip84(KeyMapWrapper),
	P2mr {
		master_xprv: Xpriv,
		p521_master:
			Option<bdk_wallet::p2mr::p521_hd::hd::Node<bdk_wallet::p2mr::p521_hd::SigningKey>>,
		shrincs_signer: ShrincsSigner<ShrincsStateStore>,
		descriptor_policy: P2mrDescriptorPolicy,
		spend_path: P2mrSpendPath,
	},
}

pub(crate) struct Wallet {
	// A BDK on-chain wallet.
	inner: Mutex<PersistedWallet<KVStoreWalletPersister>>,
	signer: Mutex<WalletSigner>,
	persister: Mutex<KVStoreWalletPersister>,
	// Optional secondary BIP 360 P2MR sub-wallets persisted under their own KVStore namespaces
	// so one node can generate and spend SegWit (P2WPKH), Double protection P2MR, Lowest fee
	// P2MR, and Always SHRINCS (Triple-Bagged) P2MR addresses side-by-side while keeping SegWit
	// as the default.
	p2mr_subwallet: Option<Arc<Wallet>>,
	p2mr_double_protection_subwallet: Option<Arc<Wallet>>,
	p2mr_lowest_fee_subwallet: Option<Arc<Wallet>>,
	p2mr_triple_subwallet: Option<Arc<Wallet>>,
	broadcaster: Arc<Broadcaster>,
	fee_estimator: Arc<OnchainFeeEstimator>,
	payment_store: Arc<PaymentStore>,
	config: Arc<Config>,
	logger: Arc<Logger>,
	// The outputs reserved for the funding transactions of channels we're opening and for
	// splice-ins. Where both locks are held, `inner` is taken first.
	reserved_outpoints: Mutex<ReservedOutpoints>,
}

/// The inputs selected for a splice-in, with what our wallet held for it when they were selected.
pub(crate) struct SpliceInInputs {
	/// The inputs, all confirmed outputs of ours.
	pub(crate) inputs: Vec<ConfirmedUtxo>,
	/// What they hold together.
	pub(crate) inputs_sats: u64,
	/// Change output value in satoshis from the dry-run selection, if above dust.
	pub(crate) change_value_sats: Option<u64>,
	/// What our confirmed outputs worth more than spending them costs at the splice's fee rate
	/// hold, these inputs included. A splice spends only confirmed funds, and only outputs worth
	/// spending can pay for an anchor channel's fee-bumps at that fee rate.
	pub(crate) economical_confirmed_sats: u64,
}

/// Our funds as our wallet sees them, read once under its lock for the checks and transactions
/// made while it's held. Reading them walks all of our wallet's transactions.
///
/// The outputs reserved for channel fundings and splice-ins are kept apart: our wallet still
/// holds them unspent, but they aren't ours to spend again.
struct Funds {
	/// Our unspent outputs, other than the reserved ones.
	unspent: Vec<LocalOutput>,
	/// Our unspent outputs that are reserved, which no other transaction may spend.
	reserved: Vec<OutPoint>,
	/// Our total balance, reserved outputs included.
	total_sats: u64,
	/// Our confirmed funds and our own unconfirmed change, other than reserved outputs.
	trusted_spendable_sats: u64,
	/// Our confirmed funds, other than reserved outputs.
	confirmed_sats: u64,
}

impl Funds {
	/// Reads our funds from `wallet`, releasing the reserved outputs it has seen spent since.
	fn read(
		wallet: &PersistedWallet<KVStoreWalletPersister>,
		reserved_outpoints: &mut ReservedOutpoints,
	) -> Self {
		let balance = wallet.balance();
		let mut unspent: Vec<LocalOutput> = wallet.list_unspent().collect();
		let mut reserved = Vec::new();
		if !reserved_outpoints.is_empty() {
			let unspent_outpoints: HashSet<OutPoint> =
				unspent.iter().map(|utxo| utxo.outpoint).collect();
			reserved_outpoints.release_spent(|outpoint| unspent_outpoints.contains(outpoint));
			let reserved_outpoints = reserved_outpoints.outpoints();
			(reserved, unspent) =
				unspent.into_iter().partition(|utxo| reserved_outpoints.contains(&utxo.outpoint));
		}
		// A reserved deposit that's still unconfirmed isn't in our spendable balance to begin with.
		let reserved_spendable_sats =
			sum_sats(reserved.iter().filter(|utxo| !is_untrusted_pending(utxo)));
		let reserved_confirmed_sats =
			sum_sats(reserved.iter().filter(|utxo| utxo.chain_position.is_confirmed()));
		Self {
			unspent,
			reserved: reserved.iter().map(|utxo| utxo.outpoint).collect(),
			total_sats: balance.total().to_sat(),
			trusted_spendable_sats: balance
				.trusted_spendable()
				.to_sat()
				.saturating_sub(reserved_spendable_sats),
			confirmed_sats: balance.confirmed.to_sat().saturating_sub(reserved_confirmed_sats),
		}
	}

	/// Returns what we may spend while retaining `anchor_reserve_sats`.
	fn spendable_sats(&self, anchor_reserve_sats: u64) -> u64 {
		self.trusted_spendable_sats.saturating_sub(anchor_reserve_sats)
	}
}

impl Wallet {
	pub(crate) fn new(
		wallet: bdk_wallet::PersistedWallet<KVStoreWalletPersister>, signer: WalletSigner,
		wallet_persister: KVStoreWalletPersister, broadcaster: Arc<Broadcaster>,
		fee_estimator: Arc<OnchainFeeEstimator>, payment_store: Arc<PaymentStore>,
		config: Arc<Config>, logger: Arc<Logger>,
	) -> Self {
		let inner = Mutex::new(wallet);
		let signer = Mutex::new(signer);
		let persister = Mutex::new(wallet_persister);
		let reserved_outpoints = Mutex::new(ReservedOutpoints::default());
		Self {
			inner,
			signer,
			persister,
			p2mr_subwallet: None,
			p2mr_double_protection_subwallet: None,
			p2mr_lowest_fee_subwallet: None,
			p2mr_triple_subwallet: None,
			broadcaster,
			fee_estimator,
			payment_store,
			config,
			logger,
			reserved_outpoints,
		}
	}

	pub(crate) fn set_p2mr_subwallet(&mut self, subwallet: Arc<Wallet>) {
		self.p2mr_subwallet = Some(subwallet);
	}

	pub(crate) fn set_p2mr_double_protection_subwallet(&mut self, subwallet: Arc<Wallet>) {
		self.p2mr_double_protection_subwallet = Some(subwallet);
	}

	pub(crate) fn set_p2mr_lowest_fee_subwallet(&mut self, subwallet: Arc<Wallet>) {
		self.p2mr_lowest_fee_subwallet = Some(subwallet);
	}

	pub(crate) fn set_p2mr_triple_subwallet(&mut self, subwallet: Arc<Wallet>) {
		self.p2mr_triple_subwallet = Some(subwallet);
	}

	pub(crate) fn p2mr_subwallets(&self) -> Vec<Arc<Wallet>> {
		let mut subs = Vec::new();
		if let Some(sub) = &self.p2mr_subwallet {
			subs.push(Arc::clone(sub));
		}
		if let Some(sub) = &self.p2mr_double_protection_subwallet {
			subs.push(Arc::clone(sub));
		}
		if let Some(sub) = &self.p2mr_lowest_fee_subwallet {
			subs.push(Arc::clone(sub));
		}
		if let Some(sub) = &self.p2mr_triple_subwallet {
			subs.push(Arc::clone(sub));
		}
		subs
	}

	fn owns_outpoint(&self, outpoint: OutPoint) -> bool {
		self.inner.lock().unwrap().get_utxo(outpoint).is_some()
	}

	pub(crate) fn p2mr_spend_path(&self) -> Option<P2mrSpendPath> {
		if let Some(p2mr) = &self.p2mr_subwallet {
			return p2mr.p2mr_spend_path();
		}
		if let Some(p2mr) = &self.p2mr_double_protection_subwallet {
			return p2mr.p2mr_spend_path();
		}
		if let Some(p2mr) = &self.p2mr_lowest_fee_subwallet {
			return p2mr.p2mr_spend_path();
		}
		match &*self.signer.lock().unwrap() {
			WalletSigner::Bip84(_) => None,
			WalletSigner::P2mr { spend_path, .. } => Some(*spend_path),
		}
	}

	pub(crate) fn set_p2mr_spend_path(&self, new_spend_path: P2mrSpendPath) -> Result<(), Error> {
		if self.p2mr_subwallet.is_some()
			|| self.p2mr_double_protection_subwallet.is_some()
			|| self.p2mr_lowest_fee_subwallet.is_some()
		{
			if let Some(p2mr) = &self.p2mr_subwallet {
				p2mr.set_p2mr_spend_path(new_spend_path)?;
			}
			// Propagate multi-leaf spend modes (Ecc, P521 middle rescue, Shrincs)
			// to the dedicated Double protection and Single protection sub-wallets.
			let propagated_path = match new_spend_path {
				P2mrSpendPath::Ecc | P2mrSpendPath::P521 | P2mrSpendPath::Shrincs => {
					Some(new_spend_path)
				},
				P2mrSpendPath::Hybrid | P2mrSpendPath::TripleBagged => None,
			};
			if let Some(path) = propagated_path {
				if let Some(sub) = &self.p2mr_double_protection_subwallet {
					sub.set_p2mr_spend_path(path)?;
				}
				if let Some(sub) = &self.p2mr_lowest_fee_subwallet {
					sub.set_p2mr_spend_path(path)?;
				}
				return Ok(());
			}
			if self.p2mr_subwallet.is_some() {
				return Ok(());
			}
			return Err(Error::WalletOperationFailed);
		}
		match &mut *self.signer.lock().unwrap() {
			WalletSigner::Bip84(_) => Err(Error::WalletOperationFailed),
			WalletSigner::P2mr { descriptor_policy, spend_path, .. } => match descriptor_policy {
				P2mrDescriptorPolicy::Hybrid => {
					if new_spend_path == P2mrSpendPath::Hybrid {
						*spend_path = P2mrSpendPath::Hybrid;
						Ok(())
					} else {
						Err(Error::WalletOperationFailed)
					}
				},
				P2mrDescriptorPolicy::TripleBagged => {
					if new_spend_path == P2mrSpendPath::TripleBagged {
						*spend_path = P2mrSpendPath::TripleBagged;
						Ok(())
					} else {
						Err(Error::WalletOperationFailed)
					}
				},
				P2mrDescriptorPolicy::DualLeaf => match new_spend_path {
					P2mrSpendPath::Ecc | P2mrSpendPath::Shrincs => {
						*spend_path = new_spend_path;
						Ok(())
					},
					P2mrSpendPath::Hybrid | P2mrSpendPath::TripleBagged | P2mrSpendPath::P521 => {
						Err(Error::WalletOperationFailed)
					},
				},
				P2mrDescriptorPolicy::DoubleProtection
				| P2mrDescriptorPolicy::SingleProtection
				| P2mrDescriptorPolicy::HashstoneThreeLeaf => match new_spend_path {
					P2mrSpendPath::Ecc | P2mrSpendPath::P521 | P2mrSpendPath::Shrincs => {
						*spend_path = new_spend_path;
						Ok(())
					},
					P2mrSpendPath::Hybrid | P2mrSpendPath::TripleBagged => {
						Err(Error::WalletOperationFailed)
					},
				},
			},
		}
	}

	pub(crate) fn shrincs_public_key(&self) -> Option<String> {
		if let Some(p2mr) = &self.p2mr_subwallet {
			return p2mr.shrincs_public_key();
		}
		if let Some(p2mr) = &self.p2mr_double_protection_subwallet {
			return p2mr.shrincs_public_key();
		}
		if let Some(p2mr) = &self.p2mr_lowest_fee_subwallet {
			return p2mr.shrincs_public_key();
		}
		match &*self.signer.lock().unwrap() {
			WalletSigner::Bip84(_) => None,
			WalletSigner::P2mr { shrincs_signer, .. } => {
				Some(shrincs_signer.public_key().to_string())
			},
		}
	}

	pub(crate) fn shrincs_key_state(&self) -> Result<Option<ShrincsKeyState>, Error> {
		if let Some(p2mr) = &self.p2mr_subwallet {
			return p2mr.shrincs_key_state();
		}
		if let Some(p2mr) = &self.p2mr_double_protection_subwallet {
			return p2mr.shrincs_key_state();
		}
		if let Some(p2mr) = &self.p2mr_lowest_fee_subwallet {
			return p2mr.shrincs_key_state();
		}
		match &*self.signer.lock().unwrap() {
			WalletSigner::Bip84(_) => Ok(None),
			WalletSigner::P2mr { shrincs_signer, .. } => {
				let pk = shrincs_signer.public_key();
				let structure = shrincs_signer.structure();
				let raw_state = match shrincs_signer.store() {
					Some(store) => store.state(&pk).map_err(|e| {
						log_error!(self.logger, "Failed to read SHRINCS key state: {}", e);
						Error::WalletOperationFailed
					})?,
					None => None,
				};
				let mapped = match raw_state {
					None => ShrincsKeyState::Stateless,
					Some(BdkShrincsKeyState::Exhausted) => ShrincsKeyState::Exhausted,
					Some(BdkShrincsKeyState::Next(next_counter)) => {
						let total = match structure.shape() {
							ShrincsShape::Balanced => 1u64.checked_shl(structure.depth() as u32),
							ShrincsShape::Unbalanced => Some(u64::from(structure.depth()) + 1),
							ShrincsShape::ClosingBalanced => structure.capacity(),
						};
						let remaining = total.map(|t| t.saturating_sub(next_counter)).unwrap_or(0);
						if remaining == 0 {
							ShrincsKeyState::Exhausted
						} else {
							ShrincsKeyState::Stateful { next_counter, remaining }
						}
					},
				};
				Ok(Some(mapped))
			},
		}
	}

	fn is_p2mr_wallet(&self) -> bool {
		matches!(&*self.signer.lock().unwrap(), WalletSigner::P2mr { .. })
	}

	fn configure_tx_builder<Cs>(
		&self, tx_builder: &mut TxBuilder<'_, Cs>, expected_inputs: usize,
	) -> Result<(), Error> {
		let signer = self.signer.lock().unwrap();
		match &*signer {
			WalletSigner::Bip84(_) => Ok(()),
			WalletSigner::P2mr { descriptor_policy, shrincs_signer, spend_path, .. } => {
				match (descriptor_policy, spend_path) {
					(
						P2mrDescriptorPolicy::DoubleProtection,
						P2mrSpendPath::Ecc | P2mrSpendPath::P521,
					)
					| (P2mrDescriptorPolicy::SingleProtection, P2mrSpendPath::P521) => {
						tx_builder.p2mr_ecc_and_p521_spend();
					},
					(_, P2mrSpendPath::Ecc) => {
						tx_builder.p2mr_ecc_spend();
					},
					(_, P2mrSpendPath::P521) => {
						tx_builder.p2mr_p521_spend();
					},
					(
						_,
						P2mrSpendPath::Hybrid
						| P2mrSpendPath::TripleBagged
						| P2mrSpendPath::Shrincs,
					) => {
						let sig_size = shrincs_signer
							.max_next_signature_size(expected_inputs.max(1))
							.map_err(|e| {
								log_error!(
									self.logger,
									"Failed to read SHRINCS signature size from state store: {}",
									e
								);
								Error::WalletOperationFailed
							})?;
						tx_builder.shrincs_signature_size(sig_size);
					},
				}
				Ok(())
			},
		}
	}

	fn p2mr_satisfaction_weight(
		&self, locked_wallet: &PersistedWallet<KVStoreWalletPersister>, keychain: KeychainKind,
		expected_inputs: usize,
	) -> Result<Weight, Error> {
		let descriptor = locked_wallet.public_descriptor(keychain);
		let signer = self.signer.lock().unwrap();
		match &*signer {
			WalletSigner::Bip84(_) => {
				descriptor.max_weight_to_satisfy().map_err(|_| Error::WalletOperationFailed)
			},
			WalletSigner::P2mr { descriptor_policy, shrincs_signer, spend_path, .. } => {
				match (descriptor_policy, spend_path) {
					(
						P2mrDescriptorPolicy::DoubleProtection,
						P2mrSpendPath::Ecc | P2mrSpendPath::P521,
					)
					| (P2mrDescriptorPolicy::SingleProtection, P2mrSpendPath::P521) => {
						if let Ok(bdk_wallet::miniscript::Descriptor::Mr(mr)) =
							descriptor.at_derivation_index(0)
						{
							if let Some(weight) = mr
								.leaves()
								.iter()
								.filter(|info| bdk_wallet::p2mr::is_ecc_and_p521_leaf(info.leaf))
								.map(|info| bdk_wallet::p2mr::leaf_witness_weight(info, 0))
								.min()
							{
								return Ok(weight);
							}
						}
						descriptor.max_weight_to_satisfy().map_err(|_| Error::WalletOperationFailed)
					},
					(_, P2mrSpendPath::Ecc) => {
						if let Ok(bdk_wallet::miniscript::Descriptor::Mr(mr)) =
							descriptor.at_derivation_index(0)
						{
							if let Some(weight) =
								mr.weight_to_satisfy_with_keys(0, |key| key.secp256k1().is_some())
							{
								return Ok(weight);
							}
						}
						descriptor.max_weight_to_satisfy().map_err(|_| Error::WalletOperationFailed)
					},
					(_, P2mrSpendPath::P521) => {
						if let Ok(bdk_wallet::miniscript::Descriptor::Mr(mr)) =
							descriptor.at_derivation_index(0)
						{
							if let Some(weight) =
								mr.weight_to_satisfy_with_keys(0, |key| key.p521().is_some())
							{
								return Ok(weight);
							}
						}
						descriptor.max_weight_to_satisfy().map_err(|_| Error::WalletOperationFailed)
					},
					(
						_,
						P2mrSpendPath::Hybrid
						| P2mrSpendPath::TripleBagged
						| P2mrSpendPath::Shrincs,
					) => {
						let sig_size = shrincs_signer
							.max_next_signature_size(expected_inputs.max(1))
							.map_err(|e| {
								log_error!(
									self.logger,
									"Failed to read SHRINCS signature size from state store: {}",
									e
								);
								Error::WalletOperationFailed
							})?;
						descriptor
							.max_weight_to_satisfy_with_shrincs_sig_size(sig_size)
							.map_err(|_| Error::WalletOperationFailed)
					},
				}
			},
		}
	}

	fn wallet_input_weight_wu(
		&self, locked_wallet: &PersistedWallet<KVStoreWalletPersister>, expected_inputs: usize,
	) -> u64 {
		if !self.is_p2mr_wallet() {
			return P2WPKH_INPUT_WEIGHT;
		}
		self.p2mr_satisfaction_weight(locked_wallet, KeychainKind::External, expected_inputs)
			.map(|w| BASE_SEGWIT_INPUT_WEIGHT.saturating_add(w.to_wu()))
			.unwrap_or(P2WPKH_INPUT_WEIGHT)
	}

	fn wallet_change_output_weight_wu(&self) -> u64 {
		if self.is_p2mr_wallet() {
			P2MR_OUTPUT_WEIGHT
		} else {
			P2WPKH_OUTPUT_WEIGHT
		}
	}

	fn wallet_dry_run_change_script(&self) -> ScriptBuf {
		if self.is_p2mr_wallet() {
			dry_run_p2mr_change_script()
		} else {
			dry_run_change_script()
		}
	}

	fn sign_and_finalize_psbt(
		&self, locked_wallet: &PersistedWallet<KVStoreWalletPersister>, psbt: &mut Psbt,
		require_all_finalized: bool,
	) -> Result<bool, Error> {
		let mut signer = self.signer.lock().unwrap();
		match &mut *signer {
			WalletSigner::Bip84(keymap) => {
				if let Err((_signed, errors)) = psbt.sign(keymap, locked_wallet.secp_ctx()) {
					// When signing a partially owned PSBT (e.g. LDK bump/splice tx), foreign inputs
					// may report missing-key errors; only fail if we require full finalization or
					// if finalizing owned inputs fails.
					if require_all_finalized {
						log_error!(self.logger, "Failed to sign PSBT: {:?}", errors);
						return Err(Error::OnchainTxSigningFailed);
					}
					log_trace!(
						self.logger,
						"Partial PSBT sign reported non-owned input errors: {:?}",
						errors
					);
				}
			},
			WalletSigner::P2mr {
				descriptor_policy,
				master_xprv,
				p521_master,
				shrincs_signer,
				spend_path,
			} => match spend_path {
				P2mrSpendPath::Hybrid => {
					let mut aux = [0u8; 32];
					rand::rng().fill_bytes(&mut aux);
					if let Err(err) = bdk_wallet::p2mr::sign_ecc_xpriv(psbt, master_xprv, &aux) {
						log_error!(self.logger, "Failed to sign P2MR hybrid ECC key: {}", err);
						return Err(Error::OnchainTxSigningFailed);
					}
					if let Err(err) = bdk_wallet::p2mr::sign_shrincs(psbt, shrincs_signer) {
						log_error!(self.logger, "Failed to sign P2MR hybrid SHRINCS key: {}", err);
						return Err(Error::OnchainTxSigningFailed);
					}
				},
				P2mrSpendPath::TripleBagged => {
					let Some(p521_root) = p521_master.as_ref() else {
						log_error!(
							self.logger,
							"Triple-bagged P2MR spend requested without a P-521 master key"
						);
						return Err(Error::OnchainTxSigningFailed);
					};
					let mut aux = [0u8; 32];
					rand::rng().fill_bytes(&mut aux);
					if let Err(err) = bdk_wallet::p2mr::sign_ecc_xpriv(psbt, master_xprv, &aux) {
						log_error!(
							self.logger,
							"Failed to sign P2MR triple-bagged ECC key: {}",
							err
						);
						return Err(Error::OnchainTxSigningFailed);
					}
					rand::rng().fill_bytes(&mut aux);
					if let Err(err) = bdk_wallet::p2mr::sign_p521_xpriv(psbt, p521_root, &aux) {
						log_error!(
							self.logger,
							"Failed to sign P2MR triple-bagged P-521 key: {}",
							err
						);
						return Err(Error::OnchainTxSigningFailed);
					}
					if let Err(err) = bdk_wallet::p2mr::sign_shrincs(psbt, shrincs_signer) {
						log_error!(
							self.logger,
							"Failed to sign P2MR triple-bagged SHRINCS key: {}",
							err
						);
						return Err(Error::OnchainTxSigningFailed);
					}
				},
				P2mrSpendPath::Ecc => {
					if *descriptor_policy == P2mrDescriptorPolicy::DoubleProtection {
						let Some(p521_root) = p521_master.as_ref() else {
							log_error!(
								self.logger,
								"Double-protection P2MR spend requested without a P-521 master key"
							);
							return Err(Error::OnchainTxSigningFailed);
						};
						let mut ecc_aux = [0u8; 32];
						let mut p521_aux = [0u8; 32];
						rand::rng().fill_bytes(&mut ecc_aux);
						rand::rng().fill_bytes(&mut p521_aux);
						if let Err(err) = bdk_wallet::p2mr::sign_ecc_and_p521_xpriv(
							psbt,
							master_xprv,
							p521_root,
							&ecc_aux,
							&p521_aux,
						) {
							log_error!(
								self.logger,
								"Failed to sign P2MR double-protection keys: {}",
								err
							);
							return Err(Error::OnchainTxSigningFailed);
						}
					} else {
						let mut aux = [0u8; 32];
						rand::rng().fill_bytes(&mut aux);
						if let Err(err) = bdk_wallet::p2mr::sign_ecc_xpriv(psbt, master_xprv, &aux) {
							log_error!(self.logger, "Failed to sign P2MR ECC PSBT: {}", err);
							return Err(Error::OnchainTxSigningFailed);
						}
					}
				},
				P2mrSpendPath::P521 => {
					let Some(p521_root) = p521_master.as_ref() else {
						log_error!(self.logger, "P-521 spend requested without a P-521 master key");
						return Err(Error::OnchainTxSigningFailed);
					};
					if matches!(
						*descriptor_policy,
						P2mrDescriptorPolicy::SingleProtection
							| P2mrDescriptorPolicy::DoubleProtection
					) {
						let mut ecc_aux = [0u8; 32];
						let mut p521_aux = [0u8; 32];
						rand::rng().fill_bytes(&mut ecc_aux);
						rand::rng().fill_bytes(&mut p521_aux);
						if let Err(err) = bdk_wallet::p2mr::sign_ecc_and_p521_xpriv(
							psbt,
							master_xprv,
							p521_root,
							&ecc_aux,
							&p521_aux,
						) {
							log_error!(
								self.logger,
								"Failed to sign P2MR secp256k1 + P-521 rescue leaf: {}",
								err
							);
							return Err(Error::OnchainTxSigningFailed);
						}
					} else {
						let mut aux = [0u8; 32];
						rand::rng().fill_bytes(&mut aux);
						if let Err(err) = bdk_wallet::p2mr::sign_p521_xpriv(psbt, p521_root, &aux) {
							log_error!(self.logger, "Failed to sign P2MR P-521 PSBT: {}", err);
							return Err(Error::OnchainTxSigningFailed);
						}
					}
				},
				P2mrSpendPath::Shrincs => {
					if let Err(err) = bdk_wallet::p2mr::sign_shrincs(psbt, shrincs_signer) {
						log_error!(self.logger, "Failed to sign P2MR SHRINCS PSBT: {}", err);
						return Err(Error::OnchainTxSigningFailed);
					}
				},
			},
		}

		let finalized = locked_wallet.finalize_psbt(psbt).map_err(|err| {
			log_error!(self.logger, "Failed to finalize PSBT: {}", err);
			Error::OnchainTxSigningFailed
		})?;
		if require_all_finalized && !finalized {
			return Err(Error::OnchainTxCreationFailed);
		}
		Ok(finalized)
	}

	pub(crate) fn get_full_scan_request(&self) -> FullScanRequest<KeychainKind> {
		self.inner.lock().unwrap().start_full_scan().build()
	}

	pub(crate) fn get_incremental_sync_request(&self) -> SyncRequest<(KeychainKind, u32)> {
		self.inner.lock().unwrap().start_sync_with_revealed_spks().build()
	}

	pub(crate) fn get_cached_txs(&self) -> Vec<Arc<Transaction>> {
		self.inner.lock().unwrap().tx_graph().full_txs().map(|tx_node| tx_node.tx).collect()
	}

	pub(crate) fn get_unconfirmed_txids(&self) -> Vec<Txid> {
		let mut txids: Vec<Txid> = self
			.inner
			.lock()
			.unwrap()
			.transactions()
			.filter(|t| t.chain_position.is_unconfirmed())
			.map(|t| t.tx_node.txid)
			.collect();
		for sub in self.p2mr_subwallets() {
			txids.extend(sub.get_unconfirmed_txids());
		}
		txids
	}

	pub(crate) fn current_best_block(&self) -> BlockLocator {
		let checkpoint = self.inner.lock().unwrap().latest_checkpoint();
		BlockLocator::new(checkpoint.hash(), checkpoint.height())
	}

	pub(crate) fn apply_update(&self, update: impl Into<Update>) -> Result<(), Error> {
		let mut locked_wallet = self.inner.lock().unwrap();
		match locked_wallet.apply_update(update) {
			Ok(()) => {
				let mut locked_persister = self.persister.lock().unwrap();
				locked_wallet.persist(&mut locked_persister).map_err(|e| {
					log_error!(self.logger, "Failed to persist wallet: {}", e);
					Error::PersistenceFailed
				})?;

				self.update_payment_store(&mut *locked_wallet).map_err(|e| {
					log_error!(self.logger, "Failed to update payment store: {}", e);
					Error::PersistenceFailed
				})?;

				Ok(())
			},
			Err(e) => {
				log_error!(self.logger, "Sync failed due to chain connection error: {}", e);
				Err(Error::WalletOperationFailed)
			},
		}
	}

	pub(crate) fn apply_mempool_txs(
		&self, unconfirmed_txs: Vec<(Transaction, u64)>, evicted_txids: Vec<(Txid, u64)>,
	) -> Result<(), Error> {
		for sub in self.p2mr_subwallets() {
			sub.apply_mempool_txs(unconfirmed_txs.clone(), evicted_txids.clone())?;
		}
		let mut locked_wallet = self.inner.lock().unwrap();
		locked_wallet.apply_unconfirmed_txs(unconfirmed_txs);
		locked_wallet.apply_evicted_txs(evicted_txids);

		let mut locked_persister = self.persister.lock().unwrap();
		locked_wallet.persist(&mut locked_persister).map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			Error::PersistenceFailed
		})?;

		Ok(())
	}

	pub(crate) fn insert_txo(&self, outpoint: OutPoint, txout: TxOut) -> Result<(), Error> {
		let mut locked_wallet = self.inner.lock().unwrap();
		locked_wallet.insert_txout(outpoint, txout);

		let mut locked_persister = self.persister.lock().unwrap();
		locked_wallet.persist(&mut locked_persister).map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			Error::PersistenceFailed
		})?;

		Ok(())
	}

	fn update_payment_store<'a>(
		&self, locked_wallet: &'a mut PersistedWallet<KVStoreWalletPersister>,
	) -> Result<(), Error> {
		for wtx in locked_wallet.transactions() {
			let id = PaymentId(wtx.tx_node.txid.to_byte_array());
			let txid = wtx.tx_node.txid;
			let (payment_status, confirmation_status) = match wtx.chain_position {
				bdk_chain::ChainPosition::Confirmed { anchor, .. } => {
					let confirmation_height = anchor.block_id.height;
					let cur_height = locked_wallet.latest_checkpoint().height();
					let payment_status = if cur_height >= confirmation_height + ANTI_REORG_DELAY - 1
					{
						PaymentStatus::Succeeded
					} else {
						PaymentStatus::Pending
					};
					let confirmation_status = ConfirmationStatus::Confirmed {
						block_hash: anchor.block_id.hash,
						height: confirmation_height,
						timestamp: anchor.confirmation_time,
					};
					(payment_status, confirmation_status)
				},
				bdk_chain::ChainPosition::Unconfirmed { .. } => {
					(PaymentStatus::Pending, ConfirmationStatus::Unconfirmed)
				},
			};
			// TODO: It would be great to introduce additional variants for
			// `ChannelFunding` and `ChannelClosing`. For the former, we could just
			// take a reference to `ChannelManager` here and check against
			// `list_channels`. But for the latter the best approach is much less
			// clear: for force-closes/HTLC spends we should be good querying
			// `OutputSweeper::tracked_spendable_outputs`, but regular channel closes
			// (i.e., `SpendableOutputDescriptor::StaticOutput` variants) are directly
			// spent to a wallet address. The only solution I can come up with is to
			// create and persist a list of 'static pending outputs' that we could use
			// here to determine the `PaymentKind`, but that's not really satisfactory, so
			// we're punting on it until we can come up with a better solution.
			let kind = crate::payment::PaymentKind::Onchain { txid, status: confirmation_status };
			let fee = locked_wallet.calculate_fee(&wtx.tx_node.tx).unwrap_or(Amount::ZERO);
			let (sent, received) = locked_wallet.sent_and_received(&wtx.tx_node.tx);
			let (direction, amount_msat) = if sent > received {
				let direction = PaymentDirection::Outbound;
				let amount_msat = Some(
					sent.to_sat().saturating_sub(fee.to_sat()).saturating_sub(received.to_sat())
						* 1000,
				);
				(direction, amount_msat)
			} else {
				let direction = PaymentDirection::Inbound;
				let amount_msat = Some(
					received.to_sat().saturating_sub(sent.to_sat().saturating_sub(fee.to_sat()))
						* 1000,
				);
				(direction, amount_msat)
			};

			let fee_paid_msat = Some(fee.to_sat() * 1000);

			let payment = PaymentDetails::new(
				id,
				kind,
				amount_msat,
				fee_paid_msat,
				direction,
				payment_status,
			);

			self.payment_store.insert_or_update(payment)?;
		}

		Ok(())
	}

	pub(crate) fn ensure_fee_estimates_available(&self) -> Result<(), Error> {
		self.fee_estimator.ensure_estimates_available()
	}

	/// Reads our funds, without the outputs reserved for channel fundings and splice-ins. The
	/// caller holds the wallet lock, and keeps it until it has reserved whatever it selects from
	/// them.
	fn read_funds(&self, locked_wallet: &PersistedWallet<KVStoreWalletPersister>) -> Funds {
		Funds::read(locked_wallet, &mut self.reserved_outpoints.lock().unwrap())
	}

	/// Fails with [`Error::InsufficientFunds`] if one of the given `utxos` is reserved for a
	/// channel funding or a splice-in, which leaves it out of what we can spend.
	fn check_utxos_not_reserved(&self, funds: &Funds, utxos: &[OutPoint]) -> Result<(), Error> {
		match utxos.iter().find(|utxo| funds.reserved.contains(utxo)) {
			Some(utxo) => {
				log_error!(
					self.logger,
					"Unable to spend the given output {}: it's reserved for a channel funding or a splice-in",
					utxo,
				);
				Err(Error::InsufficientFunds)
			},
			None => Ok(()),
		}
	}

	/// Releases the outputs reserved for the funding transaction of the channel with
	/// `user_channel_id`: the channel won't be funded, or LDK didn't take the transaction.
	pub(crate) fn release_funding(&self, user_channel_id: u128) {
		self.reserved_outpoints.lock().unwrap().release_funding(user_channel_id);
		for sub in self.p2mr_subwallets() {
			sub.release_funding(user_channel_id);
		}
	}

	/// Releases the outputs reserved for the funding transaction of the channel with
	/// `user_channel_id`, which closed, if it wasn't built yet.
	///
	/// One that was built stays reserved: it may have been broadcast without our wallet having
	/// seen it yet. If it wasn't, LDK discards it, see [`Self::release_discarded_funding`].
	pub(crate) fn release_pending_funding(&self, user_channel_id: u128) {
		self.reserved_outpoints.lock().unwrap().release_pending_funding(user_channel_id);
		for sub in self.p2mr_subwallets() {
			sub.release_pending_funding(user_channel_id);
		}
	}

	/// Releases the inputs of our funding transaction with `funding_txid`, which LDK discarded as
	/// its channel closed before it was broadcast.
	///
	/// LDK also discards the splice transactions of a channel that didn't lock, which releases
	/// nothing here: the inputs of a splice-in are released when it fails, or once our wallet sees
	/// them spent.
	pub(crate) fn release_discarded_funding(&self, funding_txid: Txid) {
		self.reserved_outpoints.lock().unwrap().release_built_funding(funding_txid);
		for sub in self.p2mr_subwallets() {
			sub.release_discarded_funding(funding_txid);
		}
	}

	/// Builds the funding transaction of the channel with `user_channel_id` from exactly the
	/// inputs its funds check reserved, at the fee rate it was checked at, so what was checked is
	/// what's spent. Without a funds check, it's built from any of our funds that aren't
	/// reserved, at our [`ConfirmationTarget::ChannelFunding`] estimate.
	///
	/// The inputs it spends stay reserved until our wallet sees them spent, LDK doesn't take the
	/// transaction, see [`Self::release_funding`], or LDK discards it unbroadcast, see
	/// [`Self::release_discarded_funding`].
	#[allow(deprecated)]
	pub(crate) fn create_funding_transaction(
		&self, output_script: ScriptBuf, amount: Amount, user_channel_id: u128, locktime: LockTime,
	) -> Result<Transaction, Error> {
		let subs = self.p2mr_subwallets();
		for sub in &subs {
			if sub.reserved_outpoints.lock().unwrap().has_pending_funding(user_channel_id) {
				return sub.create_funding_transaction(
					output_script,
					amount,
					user_channel_id,
					locktime,
				);
			}
		}
		if !subs.is_empty()
			&& !self.reserved_outpoints.lock().unwrap().has_pending_funding(user_channel_id)
		{
			for sub in &subs {
				match sub.create_funding_transaction(
					output_script.clone(),
					amount,
					user_channel_id,
					locktime,
				) {
					Ok(tx) => return Ok(tx),
					Err(Error::InsufficientFunds) => {},
					Err(e) => return Err(e),
				}
			}
		}
		let mut locked_wallet = self.inner.lock().unwrap();
		// From here until the transaction's inputs are reserved below, the wallet lock keeps
		// anything else from selecting them.
		let funding = self.reserved_outpoints.lock().unwrap().take_pending_funding(user_channel_id);
		let (fee_rate, utxos, excluded_outpoints) = match funding {
			Some(PendingFunding { fee_rate, inputs }) => (fee_rate, Some(inputs), Vec::new()),
			None => {
				self.fee_estimator.ensure_estimates_available()?;
				let fee_rate =
					self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding);
				let funds = self.read_funds(&locked_wallet);
				let input_weight = self.wallet_input_weight_wu(&locked_wallet, funds.unspent.len());
				(
					fee_rate,
					None,
					funding_excluded_outpoints_with_weight(&funds, fee_rate, input_weight),
				)
			},
		};
		let mut psbt = self.build_funding_psbt(
			&mut locked_wallet,
			output_script,
			amount,
			fee_rate,
			locktime,
			utxos.as_deref(),
			&excluded_outpoints,
			false,
		)?;
		log_trace!(self.logger, "Created funding PSBT: {:?}", psbt);

		self.sign_and_finalize_psbt(&locked_wallet, &mut psbt, true)?;

		let mut locked_persister = self.persister.lock().unwrap();
		locked_wallet.persist(&mut locked_persister).map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			Error::PersistenceFailed
		})?;

		let tx = psbt.extract_tx().map_err(|e| {
			log_error!(self.logger, "Failed to extract transaction: {}", e);
			e
		})?;

		let inputs = tx.input.iter().map(|input| input.previous_output).collect();
		self.reserved_outpoints.lock().unwrap().insert_built_funding(
			user_channel_id,
			tx.compute_txid(),
			inputs,
		);

		Ok(tx)
	}

	/// Estimates the maximum amount a channel funding transaction at `fee_rate` could fund while
	/// retaining `cur_anchor_reserve_sats`, by draining our funds. The funding transaction for that
	/// amount pays the reserve as change instead, which can make its fee differ slightly, so
	/// [`Self::check_funds_for_new_channel`] checks the actual one.
	///
	/// If `utxos` is given, the transaction spends exactly those, as a funding transaction built
	/// from them does. Otherwise it may spend any of our outputs except `excluded_outpoints`, see
	/// [`funding_excluded_outpoints`].
	fn get_max_funding_amount(
		&self, locked_wallet: &mut PersistedWallet<KVStoreWalletPersister>, funds: &Funds,
		cur_anchor_reserve_sats: u64, fee_rate: FeeRate, utxos: Option<&[OutPoint]>,
		excluded_outpoints: &[OutPoint],
	) -> Result<u64, Error> {
		let spendable_amount_sats = funds.spendable_sats(cur_anchor_reserve_sats);
		// Given UTXOs count in full, even an unconfirmed deposit our spendable funds leave out, so
		// draining them decides.
		if spendable_amount_sats == 0 && utxos.is_none() {
			log_error!(
				self.logger,
				"Unable to determine max funding amount: no spendable funds available."
			);
			return Err(Error::InsufficientFunds);
		}

		// A reserve too small for an output of its own is kept back from the funding amount.
		let reserve_kept_back_sats =
			if cur_anchor_reserve_sats > DUST_LIMIT_SATS { 0 } else { cur_anchor_reserve_sats };

		// Use a dummy P2WSH script (34 bytes) to match the size of a real funding output.
		let dummy_p2wsh_script = ScriptBuf::new().to_p2wsh();
		let psbt = self.build_reserve_retaining_drain_psbt(
			locked_wallet,
			dummy_p2wsh_script.clone(),
			cur_anchor_reserve_sats,
			fee_rate,
			utxos,
			excluded_outpoints,
		)?;

		let max_amount = psbt
			.unsigned_tx
			.output
			.iter()
			.find(|o| o.script_pubkey == dummy_p2wsh_script)
			.map(|o| o.value.to_sat())
			.ok_or_else(|| {
				log_error!(self.logger, "Failed to find drain output in temporary transaction");
				Error::InsufficientFunds
			})?
			.saturating_sub(reserve_kept_back_sats);

		if max_amount < DUST_LIMIT_SATS {
			log_error!(
				self.logger,
				"Unable to proceed: available funds would be consumed entirely by fees. Available: {}sats, drain output: {}sats.",
				spendable_amount_sats,
				max_amount,
			);
			return Err(Error::InsufficientFunds);
		}

		Ok(max_amount)
	}

	/// Builds a transaction draining our funds to `drain_script` at `fee_rate` that pays
	/// `reserve_sats` back to us as an output of its own, unless it's too small for one. It spends
	/// exactly `utxos` if given, or else any of our funds except `excluded_outpoints`.
	///
	/// The transaction is only for working out amounts and fees, and we intentionally don't
	/// `cancel_tx` it: draining to a fixed script means BDK neither reserves a change address nor
	/// locks inputs for it. Cancelling it would instead clear the usage mark on the anchor reserve
	/// placeholder address, which a pending transaction may have reserved as its change address,
	/// leading to address reuse.
	fn build_reserve_retaining_drain_psbt(
		&self, locked_wallet: &mut PersistedWallet<KVStoreWalletPersister>,
		drain_script: ScriptBuf, reserve_sats: u64, fee_rate: FeeRate, utxos: Option<&[OutPoint]>,
		excluded_outpoints: &[OutPoint],
	) -> Result<Psbt, Error> {
		let reserve_address = (reserve_sats > DUST_LIMIT_SATS)
			.then(|| locked_wallet.peek_address(KeychainKind::Internal, 0));

		let mut tx_builder = locked_wallet.build_tx();
		let expected_inputs = utxos.map_or(1, |u| u.len().max(1));
		self.configure_tx_builder(&mut tx_builder, expected_inputs)?;
		tx_builder.drain_to(drain_script).fee_rate(fee_rate);
		if utxos.is_none() {
			tx_builder.drain_wallet();
		}
		self.restrict_inputs(&mut tx_builder, utxos, excluded_outpoints)?;
		if let Some(address_info) = reserve_address {
			tx_builder.add_recipient(
				address_info.address.script_pubkey(),
				Amount::from_sat(reserve_sats),
			);
		}

		tx_builder.finish().map_err(|err| {
			log_error!(self.logger, "Failed to create temporary drain transaction: {}", err);
			Error::from(err)
		})
	}

	/// Checks that we can fund a new channel with `amount` at `fee_rate`, from `utxos` if given,
	/// and returns the channel's amount. Fails with [`Error::InsufficientFunds`] otherwise.
	///
	/// The check builds the funding transaction as a dry run, so what it takes from our wallet, the
	/// amount plus the fee, including any change too small to keep, is what the real one takes.
	/// What's left of our spendable funds, other than outputs that cost more to spend than they
	/// hold, then has to cover the anchor reserve of our existing channels,
	/// `cur_anchor_reserve_sats`, and of the new one, `new_channel_reserve_sats`.
	///
	/// If it passes, the inputs the dry run selected are reserved for the channel with
	/// `user_channel_id`: nothing else may spend them, they no longer count toward what we can
	/// spend, and [`Self::create_funding_transaction`] spends exactly those, so what was checked
	/// is what's spent. A later check thus only passes on what this one leaves, without the change
	/// of its funding transaction, which our wallet only learns of at a sync.
	///
	/// For [`FundingAmount::Max`], it starts from the estimate of `get_max_funding_amount` and
	/// lowers it by whatever the funding transaction for it still lacks, until one fits.
	pub(crate) fn check_funds_for_new_channel(
		&self, user_channel_id: u128, amount: FundingAmount, cur_anchor_reserve_sats: u64,
		new_channel_reserve_sats: u64, utxos: Option<&[OutPoint]>,
	) -> Result<u64, Error> {
		let subs = self.p2mr_subwallets();
		if !subs.is_empty() {
			let fee_rate = self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding);
			let primary_rest_sats = self.get_funds_for_anchor_reserve_sats_self(fee_rate);
			let sub_rests: Vec<u64> =
				subs.iter().map(|s| s.get_funds_for_anchor_reserve_sats_self(fee_rate)).collect();
			let total_sub_rest_sats: u64 =
				sub_rests.iter().copied().fold(0u64, |acc, v| acc.saturating_add(v));
			let total_reserve = cur_anchor_reserve_sats.saturating_add(new_channel_reserve_sats);

			if let Some(selected) = utxos {
				for (idx, sub) in subs.iter().enumerate() {
					let any_sub = selected.iter().any(|o| sub.owns_outpoint(*o));
					let all_sub =
						!selected.is_empty() && selected.iter().all(|o| sub.owns_outpoint(*o));
					if all_sub {
						let other_rest = primary_rest_sats
							.saturating_add(total_sub_rest_sats.saturating_sub(sub_rests[idx]));
						let sub_reserve = total_reserve.saturating_sub(other_rest);
						return sub.check_funds_for_new_channel(
							user_channel_id,
							amount,
							sub_reserve,
							0,
							utxos,
						);
					} else if any_sub {
						return Err(Error::OnchainTxCreationFailed);
					}
				}
				let primary_reserve = total_reserve.saturating_sub(total_sub_rest_sats);
				return self.check_funds_for_new_channel_self(
					user_channel_id,
					amount,
					primary_reserve,
					utxos,
				);
			}

			let primary_reserve = total_reserve.saturating_sub(total_sub_rest_sats);
			match self.check_funds_for_new_channel_self(
				user_channel_id,
				amount,
				primary_reserve,
				None,
			) {
				Ok(funded) => return Ok(funded),
				Err(Error::InsufficientFunds) => {},
				Err(e) => return Err(e),
			}
			for (idx, sub) in subs.iter().enumerate() {
				let other_rest = primary_rest_sats
					.saturating_add(total_sub_rest_sats.saturating_sub(sub_rests[idx]));
				let sub_reserve = total_reserve.saturating_sub(other_rest);
				match sub.check_funds_for_new_channel(user_channel_id, amount, sub_reserve, 0, None)
				{
					Ok(funded) => return Ok(funded),
					Err(Error::InsufficientFunds) => {},
					Err(e) => return Err(e),
				}
			}
			return Err(Error::InsufficientFunds);
		}

		let total_anchor_reserve_sats =
			cur_anchor_reserve_sats.saturating_add(new_channel_reserve_sats);
		self.check_funds_for_new_channel_self(
			user_channel_id,
			amount,
			total_anchor_reserve_sats,
			utxos,
		)
	}

	fn check_funds_for_new_channel_self(
		&self, user_channel_id: u128, amount: FundingAmount, total_anchor_reserve_sats: u64,
		utxos: Option<&[OutPoint]>,
	) -> Result<u64, Error> {
		// The funds are checked at this fee rate, and the funding transaction is built at it once
		// the channel is negotiated.
		let fee_rate = self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding);

		let mut locked_wallet = self.inner.lock().unwrap();
		let funds = self.read_funds(&locked_wallet);
		let (amount_sats, inputs) = self.select_funding_inputs(
			&mut locked_wallet,
			&funds,
			amount,
			total_anchor_reserve_sats,
			fee_rate,
			utxos,
		)?;
		// LDK refuses a channel too small for any inputs, so there's no funding transaction to
		// build then.
		if let Some(inputs) = inputs {
			let funding = PendingFunding { fee_rate, inputs };
			self.reserved_outpoints
				.lock()
				.unwrap()
				.insert_pending_funding(user_channel_id, funding);
		}
		Ok(amount_sats)
	}

	/// Selects the inputs of a funding transaction for `amount` at `fee_rate`, from `utxos` if
	/// given, that leaves `total_anchor_reserve_sats` of our funds, and returns the channel's
	/// amount and those inputs, or none for an amount too small for any funding output. See
	/// [`Self::check_funds_for_new_channel`].
	///
	/// `funds` is what our wallet holds, read once by the caller.
	fn select_funding_inputs(
		&self, locked_wallet: &mut PersistedWallet<KVStoreWalletPersister>, funds: &Funds,
		amount: FundingAmount, total_anchor_reserve_sats: u64, fee_rate: FeeRate,
		utxos: Option<&[OutPoint]>,
	) -> Result<(u64, Option<Vec<OutPoint>>), Error> {
		let input_weight = self.wallet_input_weight_wu(locked_wallet, funds.unspent.len());
		// Given UTXOs are spent as given, so nothing is left out of them.
		let excluded_outpoints = match utxos {
			Some(utxos) => {
				self.check_utxos_not_reserved(funds, utxos)?;
				Vec::new()
			},
			None => funding_excluded_outpoints_with_weight(funds, fee_rate, input_weight),
		};
		let mut amount_sats = match amount {
			FundingAmount::Exact { amount_sats } => amount_sats,
			FundingAmount::Max => {
				// From given UTXOs, the most they fund. The rest of our funds may keep the reserve.
				let reserve_sats = if utxos.is_some() { 0 } else { total_anchor_reserve_sats };
				self.get_max_funding_amount(
					locked_wallet,
					funds,
					reserve_sats,
					fee_rate,
					utxos,
					&excluded_outpoints,
				)?
			},
		};

		// What the funding transaction may take from our wallet. Given UTXOs are spent whole and
		// the funding transaction returns their change to us, so they count in full, even an
		// unconfirmed deposit or an output our spendable funds leave out, alongside the rest of
		// our funds.
		let around_utxos =
			funds_around_utxos_with_weight(funds, utxos.unwrap_or(&[]), fee_rate, input_weight);
		let available_sats = around_utxos
			.rest_sats
			.saturating_add(around_utxos.given_sats)
			.saturating_sub(total_anchor_reserve_sats);

		// Each attempt lowers the amount by what the previous one lacked. As the fee barely
		// changes with it, the second attempt fits unless change appears or disappears.
		const MAX_ATTEMPTS: usize = 4;
		// What a change output costs at `fee_rate`, and the least it must hold to be created.
		let change_output_fee_sats = fee_rate
			.fee_wu(Weight::from_wu(self.wallet_change_output_weight_wu()))
			.map_or(u64::MAX, |f| f.to_sat());
		let change_script = self.wallet_dry_run_change_script();
		// Change counts toward the reserve only if it's worth spending at `fee_rate`.
		let min_change_sats = min_change_sats_with_weight(fee_rate, input_weight, &change_script);
		for _ in 0..MAX_ATTEMPTS {
			if amount_sats < DUST_LIMIT_SATS {
				match amount {
					// No funding output this small can be built, and LDK refuses a channel this
					// small anyway, so leave it to `create_channel` to say so.
					FundingAmount::Exact { .. } => return Ok((amount_sats, None)),
					FundingAmount::Max => break,
				}
			}

			// A dummy P2WSH script (34 bytes) of the size of the real funding output.
			let dummy_p2wsh_script = ScriptBuf::new().to_p2wsh();
			let psbt = match self.build_funding_psbt(
				locked_wallet,
				dummy_p2wsh_script,
				Amount::from_sat(amount_sats),
				fee_rate,
				LockTime::ZERO,
				utxos,
				&excluded_outpoints,
				true,
			) {
				Ok(psbt) => psbt,
				Err(Error::InsufficientFunds) => {
					log_error!(
						self.logger,
						"Unable to create channel due to insufficient funds. Requested: {}sats, which our {} can't fund at {} sat/kw",
						amount_sats,
						if utxos.is_some() { "given UTXOs" } else { "funds" },
						fee_rate.to_sat_per_kwu(),
					);
					return Err(Error::InsufficientFunds);
				},
				Err(e) => return Err(e),
			};
			let fee_sats = psbt.fee().map_err(|e| {
				log_error!(self.logger, "Failed to compute funding transaction fee: {}", e);
				Error::OnchainTxCreationFailed
			})?;
			let change_sats = psbt
				.unsigned_tx
				.output
				.iter()
				.find(|output| output.script_pubkey == change_script)
				.map(|output| output.value.to_sat());
			// Change that costs more to spend than it holds can't cover the reserve, so it's as
			// good as taken.
			let uneconomical_change_sats =
				change_sats.filter(|change_sats| *change_sats < min_change_sats).unwrap_or(0);
			let wallet_spend_sats = amount_sats
				.saturating_add(fee_sats.to_sat())
				.saturating_add(uneconomical_change_sats);
			if wallet_spend_sats <= available_sats {
				let inputs = psbt.unsigned_tx.input.iter().map(|input| input.previous_output);
				return Ok((amount_sats, Some(inputs.collect())));
			}

			if let FundingAmount::Exact { .. } = amount {
				log_error!(
					self.logger,
					"Unable to create channel due to insufficient funds. Requested: {}sats, taking {}sats with the funding fee at {} sat/kw, of {}sats spendable beyond the {}sats anchor reserve",
					amount_sats,
					wallet_spend_sats,
					fee_rate.to_sat_per_kwu(),
					available_sats,
					total_anchor_reserve_sats,
				);
				return Err(Error::InsufficientFunds);
			}
			// Without change, what the inputs hold beyond the fee at `fee_rate` went to the fee,
			// and returns once there's a change output.
			let leftover_sats = match change_sats {
				Some(_) => 0,
				None => fee_sats.to_sat().saturating_sub(max_fee_at_rate_sats_with_weight(
					&psbt.unsigned_tx,
					fee_rate,
					input_weight,
				)),
			};
			amount_sats = amount_sats.saturating_sub(funding_amount_step_sats(
				wallet_spend_sats - available_sats,
				change_sats,
				leftover_sats,
				change_output_fee_sats,
				min_change_sats,
			));
		}

		log_error!(
			self.logger,
			"Unable to create channel due to insufficient funds: none of our funds are left to fund it at {} sat/kw beyond the {}sats anchor reserve",
			fee_rate.to_sat_per_kwu(),
			total_anchor_reserve_sats,
		);
		Err(Error::InsufficientFunds)
	}

	/// Makes `tx_builder` spend exactly `utxos` if given, or else any of our outputs except
	/// `excluded_outpoints`, on top of any it already leaves out.
	fn restrict_inputs<Cs>(
		&self, tx_builder: &mut TxBuilder<'_, Cs>, utxos: Option<&[OutPoint]>,
		excluded_outpoints: &[OutPoint],
	) -> Result<(), Error> {
		match utxos {
			Some(utxos) => {
				tx_builder.add_utxos(utxos).map_err(|e| {
					log_error!(self.logger, "Failed to add UTXOs {:?}: {}", utxos, e);
					Error::OnchainTxCreationFailed
				})?;
				tx_builder.manually_selected_only();
			},
			None => {
				for outpoint in excluded_outpoints {
					tx_builder.add_unspendable(*outpoint);
				}
			},
		}
		Ok(())
	}

	/// Builds a transaction funding a channel with `amount` to `output_script` at `fee_rate`, from
	/// exactly `utxos` if given, or else from any of our funds except `excluded_outpoints`, see
	/// [`funding_excluded_outpoints`].
	///
	/// With `dry_run`, change goes to a dummy script of the size of ours rather than to our next
	/// change address, which building would otherwise reveal and mark used.
	fn build_funding_psbt(
		&self, locked_wallet: &mut PersistedWallet<KVStoreWalletPersister>,
		output_script: ScriptBuf, amount: Amount, fee_rate: FeeRate, locktime: LockTime,
		utxos: Option<&[OutPoint]>, excluded_outpoints: &[OutPoint], dry_run: bool,
	) -> Result<Psbt, Error> {
		let mut tx_builder = locked_wallet.build_tx();
		let expected_inputs = utxos.map_or(1, |u| u.len().max(1));
		self.configure_tx_builder(&mut tx_builder, expected_inputs)?;
		tx_builder.add_recipient(output_script, amount).fee_rate(fee_rate).nlocktime(locktime);
		self.restrict_inputs(&mut tx_builder, utxos, excluded_outpoints)?;
		if dry_run {
			tx_builder.drain_to(self.wallet_dry_run_change_script());
		}

		tx_builder.finish().map_err(|err| {
			if dry_run {
				log_debug!(self.logger, "Failed to create temporary funding transaction: {}", err);
			} else {
				log_error!(self.logger, "Failed to create funding transaction: {}", err);
			}
			Error::from(err)
		})
	}

	fn get_new_primary_address(&self) -> Result<bitcoin::Address, Error> {
		let mut locked_wallet = self.inner.lock().unwrap();
		let mut locked_persister = self.persister.lock().unwrap();

		let address_info = locked_wallet.reveal_next_address(KeychainKind::External);
		locked_wallet.persist(&mut locked_persister).map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			Error::PersistenceFailed
		})?;
		Ok(address_info.address)
	}

	pub(crate) fn get_new_address(&self) -> Result<bitcoin::Address, Error> {
		self.get_new_primary_address()
	}

	pub(crate) fn get_new_address_with_type(
		&self, address_type: OnchainAddressType,
	) -> Result<bitcoin::Address, Error> {
		match address_type {
			OnchainAddressType::P2wpkh => {
				if self.is_p2mr_wallet() {
					return Err(Error::WalletOperationFailed);
				}
				self.get_new_primary_address()
			},
			OnchainAddressType::P2mr => {
				if let Some(p2mr) = &self.p2mr_subwallet {
					p2mr.get_new_primary_address()
				} else if let Some(p2mr) = &self.p2mr_double_protection_subwallet {
					p2mr.get_new_primary_address()
				} else if self.is_p2mr_wallet() {
					self.get_new_primary_address()
				} else {
					Err(Error::WalletOperationFailed)
				}
			},
			OnchainAddressType::P2mrTripleBagged => {
				if let Some(p2mr_triple) = &self.p2mr_triple_subwallet {
					p2mr_triple.get_new_primary_address()
				} else {
					Err(Error::WalletOperationFailed)
				}
			},
			OnchainAddressType::P2mrDoubleProtection => {
				if let Some(p2mr_double) = &self.p2mr_double_protection_subwallet {
					p2mr_double.get_new_primary_address()
				} else {
					Err(Error::WalletOperationFailed)
				}
			},
			OnchainAddressType::P2mrLowestFee => {
				if let Some(p2mr_lowest) = &self.p2mr_lowest_fee_subwallet {
					p2mr_lowest.get_new_primary_address()
				} else {
					Err(Error::WalletOperationFailed)
				}
			},
		}
	}

	pub(crate) fn get_new_internal_address(&self) -> Result<bitcoin::Address, Error> {
		let mut locked_wallet = self.inner.lock().unwrap();
		let mut locked_persister = self.persister.lock().unwrap();

		let address_info = locked_wallet.next_unused_address(KeychainKind::Internal);
		locked_wallet.persist(&mut locked_persister).map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			Error::PersistenceFailed
		})?;
		Ok(address_info.address)
	}

	pub(crate) fn cancel_tx(&self, tx: &Transaction) -> Result<(), Error> {
		for sub in self.p2mr_subwallets() {
			sub.cancel_tx(tx)?;
		}
		let mut locked_wallet = self.inner.lock().unwrap();
		let mut locked_persister = self.persister.lock().unwrap();

		for txout in &tx.output {
			if let Some((keychain, index)) =
				locked_wallet.derivation_of_spk(txout.script_pubkey.clone())
			{
				locked_wallet.unmark_used(keychain, index);
			}
		}
		locked_wallet.persist(&mut locked_persister).map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			Error::PersistenceFailed
		})?;

		Ok(())
	}

	fn read_balance_totals_self(&self) -> (u64, u64) {
		let locked_wallet = self.inner.lock().unwrap();
		let funds = self.read_funds(&locked_wallet);

		// Make sure `list_confirmed_utxos` returns at least one `Utxo` we could use to spend/bump
		// Anchors if we have any confirmed amounts.
		#[cfg(debug_assertions)]
		if funds.confirmed_sats != 0 {
			debug_assert!(
				self.confirmed_utxos(&locked_wallet, &funds).map_or(false, |v| !v.is_empty()),
				"Confirmed amounts should always be available for Anchor spending"
			);
		}

		(funds.total_sats, funds.trusted_spendable_sats)
	}

	pub(crate) fn get_balances(
		&self, total_anchor_channels_reserve_sats: u64,
	) -> Result<(u64, u64), Error> {
		let (mut total_sats, mut trusted_spendable_sats) = self.read_balance_totals_self();
		for sub in self.p2mr_subwallets() {
			let (p2mr_total, p2mr_trusted) = sub.read_balance_totals_self();
			total_sats = total_sats.saturating_add(p2mr_total);
			trusted_spendable_sats = trusted_spendable_sats.saturating_add(p2mr_trusted);
		}
		Ok((total_sats, trusted_spendable_sats.saturating_sub(total_anchor_channels_reserve_sats)))
	}

	fn get_funds_for_anchor_reserve_sats_self(&self, fee_rate: FeeRate) -> u64 {
		let locked_wallet = self.inner.lock().unwrap();
		let funds = self.read_funds(&locked_wallet);
		let input_weight = self.wallet_input_weight_wu(&locked_wallet, funds.unspent.len());
		funds_around_utxos_with_weight(&funds, &[], fee_rate, input_weight).rest_sats
	}

	/// Returns what we hold toward the anchor reserve of another channel, beyond
	/// `cur_anchor_reserve_sats`, that of our channels.
	///
	/// As for the channels we open, reserved outputs don't count, nor do outputs that cost more
	/// to spend than they hold at our [`ConfirmationTarget::ChannelFunding`] estimate, which
	/// couldn't pay for a fee-bump at that fee rate.
	pub(crate) fn get_funds_for_anchor_reserve_sats(&self, cur_anchor_reserve_sats: u64) -> u64 {
		let fee_rate = self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding);
		let mut rest_sats = self.get_funds_for_anchor_reserve_sats_self(fee_rate);
		for sub in self.p2mr_subwallets() {
			rest_sats =
				rest_sats.saturating_add(sub.get_funds_for_anchor_reserve_sats_self(fee_rate));
		}
		rest_sats.saturating_sub(cur_anchor_reserve_sats)
	}

	pub(crate) fn list_utxos(&self) -> Result<Vec<crate::WalletUtxo>, Error> {
		let mut result = Vec::new();
		{
			let locked_wallet = self.inner.lock().unwrap();
			let network = self.config.network;

			for utxo in locked_wallet.list_unspent() {
				let address = bitcoin::Address::from_script(&utxo.txout.script_pubkey, network)
					.map(|a| a.to_string())
					.unwrap_or_default();
				result.push(crate::WalletUtxo {
					txid: utxo.outpoint.txid.to_string(),
					vout: utxo.outpoint.vout,
					value_sats: utxo.txout.value.to_sat(),
					address,
					is_spent: utxo.is_spent,
				});
			}
		}
		for sub in self.p2mr_subwallets() {
			result.extend(sub.list_utxos()?);
		}

		Ok(result)
	}

	pub(crate) fn parse_and_validate_address(&self, address: &Address) -> Result<Address, Error> {
		Address::<NetworkUnchecked>::from_str(address.to_string().as_str())
			.map_err(|_| Error::InvalidAddress)?
			.require_network(self.config.network)
			.map_err(|_| Error::InvalidAddress)
	}

	#[allow(deprecated)]
	pub(crate) fn send_to_address(
		&self, address: &bitcoin::Address, send_amount: OnchainSendAmount,
		fee_rate: Option<FeeRate>, utxos: Option<Vec<OutPoint>>,
	) -> Result<Txid, Error> {
		let subs = self.p2mr_subwallets();
		if !subs.is_empty() {
			if let Some(ref selected) = utxos {
				for sub in &subs {
					let any_sub = selected.iter().any(|o| sub.owns_outpoint(*o));
					let all_sub =
						!selected.is_empty() && selected.iter().all(|o| sub.owns_outpoint(*o));
					if all_sub {
						return sub.send_to_address(address, send_amount, fee_rate, utxos);
					} else if any_sub {
						return Err(Error::OnchainTxCreationFailed);
					}
				}
			} else {
				let is_sweep = matches!(
					send_amount,
					OnchainSendAmount::AllRetainingReserve { .. }
						| OnchainSendAmount::AllDrainingReserve
				);
				if is_sweep {
					// Fail fast before broadcasting if funds span multiple wallets/subwallets so
					// a full sweep never silently drains only one subwallet and leaves funds behind.
					let self_has_funds = self.read_balance_totals_self().0 > 0;
					let funded_subs: Vec<&Arc<Wallet>> = subs
						.iter()
						.filter(|sub| sub.read_balance_totals_self().0 > 0)
						.collect();
					let total_funded_wallets =
						funded_subs.len() + if self_has_funds { 1 } else { 0 };
					if total_funded_wallets > 1 {
						log_error!(
							self.logger,
							"Cannot sweep all funds in a single transaction across {} funded subwallets; sweep each subwallet explicitly with coin control.",
							total_funded_wallets
						);
						return Err(Error::OnchainTxCreationFailed);
					}
					if let Some(only_sub) = funded_subs.first() {
						return only_sub.send_to_address(address, send_amount, fee_rate, None);
					}
				} else {
					for sub in &subs {
						match sub.send_to_address(address, send_amount, fee_rate, None) {
							Ok(txid) => return Ok(txid),
							Err(Error::InsufficientFunds) => {},
							Err(e) => return Err(e),
						}
					}
				}
			}
		}
		self.parse_and_validate_address(&address)?;

		// Use the set fee_rate or default to fee estimation.
		if fee_rate.is_none() {
			self.fee_estimator.ensure_estimates_available()?;
		}
		let confirmation_target = ConfirmationTarget::OnchainPayment;
		let fee_rate =
			fee_rate.unwrap_or_else(|| self.fee_estimator.estimate_fee_rate(confirmation_target));

		let tx = {
			let mut locked_wallet = self.inner.lock().unwrap();
			let funds = self.read_funds(&locked_wallet);
			if let Some(ref utxos) = utxos {
				self.check_utxos_not_reserved(&funds, utxos)?;
			}
			let input_weight = self.wallet_input_weight_wu(&locked_wallet, funds.unspent.len());
			let change_script = self.wallet_dry_run_change_script();
			// What given UTXOs and the rest of our funds hold. Only the rest's outputs worth
			// spending at `fee_rate` cover the anchor reserve, as for opens and splice-ins.
			let around_utxos = utxos
				.as_deref()
				.map(|utxos| funds_around_utxos_with_weight(&funds, utxos, fee_rate, input_weight));

			// Prepare the tx_builder. We properly check the reserve requirements (again) further down.
			let mut tx_builder = match send_amount {
				OnchainSendAmount::ExactRetainingReserve { amount_sats, .. } => {
					let mut tx_builder = locked_wallet.build_tx();
					let amount = Amount::from_sat(amount_sats);
					tx_builder.add_recipient(address.script_pubkey(), amount).fee_rate(fee_rate);
					tx_builder
				},
				OnchainSendAmount::AllRetainingReserve { cur_anchor_reserve_sats }
					if cur_anchor_reserve_sats > DUST_LIMIT_SATS =>
				{
					let spendable_amount_sats = funds.spendable_sats(cur_anchor_reserve_sats);
					// From given UTXOs, keep back only the part of the reserve the rest of our
					// funds don't cover.
					let reserve_sats = match around_utxos {
						None => cur_anchor_reserve_sats,
						Some(ref around_utxos) => reserve_keep_back_sats_with_weight(
							cur_anchor_reserve_sats,
							around_utxos.rest_sats,
							fee_rate,
							input_weight,
							&change_script,
						),
					};
					let drain_script = address.script_pubkey();
					let tmp_tx = self
						.build_reserve_retaining_drain_psbt(
							&mut locked_wallet,
							drain_script.clone(),
							reserve_sats,
							fee_rate,
							utxos.as_deref(),
							&funds.reserved,
						)?
						.unsigned_tx;

					let estimated_tx_fee = locked_wallet.calculate_fee(&tmp_tx).map_err(|e| {
						log_error!(
							self.logger,
							"Failed to calculate fee of temporary transaction: {}",
							e
						);
						e
					})?;

					// From given UTXOs, send what the drain of just them sends.
					let estimated_spendable_amount = match utxos {
						None => Amount::from_sat(
							spendable_amount_sats.saturating_sub(estimated_tx_fee.to_sat()),
						),
						Some(_) => tmp_tx
							.output
							.iter()
							.find(|output| output.script_pubkey == drain_script)
							.map_or(Amount::ZERO, |output| output.value),
					};

					if estimated_spendable_amount == Amount::ZERO {
						log_error!(self.logger,
							"Unable to send payment without infringing on Anchor reserves. Available: {}sats, estimated fee required: {}sats.",
							spendable_amount_sats,
							estimated_tx_fee,
						);
						return Err(Error::InsufficientFunds);
					}

					let mut tx_builder = locked_wallet.build_tx();
					tx_builder
						.add_recipient(address.script_pubkey(), estimated_spendable_amount)
						.fee_absolute(estimated_tx_fee);
					tx_builder
				},
				OnchainSendAmount::AllDrainingReserve
				| OnchainSendAmount::AllRetainingReserve { cur_anchor_reserve_sats: _ } => {
					let mut tx_builder = locked_wallet.build_tx();
					tx_builder.drain_wallet().drain_to(address.script_pubkey()).fee_rate(fee_rate);
					tx_builder
				},
			};

			// Configure P2MR ECC/SHRINCS fee-estimation weight before finalizing coin selection.
			let expected_inputs =
				utxos.as_ref().map_or(funds.unspent.len().max(1), |u| u.len().max(1));
			self.configure_tx_builder(&mut tx_builder, expected_inputs)?;

			// Spend the given UTXOs if specified, or else anything but reserved outputs.
			self.restrict_inputs(&mut tx_builder, utxos.as_deref(), &funds.reserved)?;

			let mut psbt = match tx_builder.finish() {
				Ok(psbt) => {
					log_trace!(self.logger, "Created PSBT: {:?}", psbt);
					psbt
				},
				Err(err) => {
					log_error!(self.logger, "Failed to create transaction: {}", err);
					return Err(err.into());
				},
			};

			// Check the reserve requirements (again) and return an error if they aren't met.
			match send_amount {
				OnchainSendAmount::ExactRetainingReserve {
					amount_sats,
					cur_anchor_reserve_sats,
				} => {
					let spendable_amount_sats = funds.spendable_sats(cur_anchor_reserve_sats);
					let tx_fee_sats = locked_wallet
						.calculate_fee(&psbt.unsigned_tx)
						.map_err(|e| {
							log_error!(
								self.logger,
								"Failed to calculate fee of candidate transaction: {}",
								e
							);
							e
						})?
						.to_sat();
					if spendable_amount_sats < amount_sats.saturating_add(tx_fee_sats) {
						log_error!(self.logger,
							"Unable to send payment due to insufficient funds. Available: {}sats, Required: {}sats + {}sats fee",
							spendable_amount_sats,
							amount_sats,
							tx_fee_sats,
						);
						return Err(Error::InsufficientFunds);
					}
				},
				OnchainSendAmount::AllRetainingReserve { cur_anchor_reserve_sats } => {
					let (sent, received) = locked_wallet.sent_and_received(&psbt.unsigned_tx);
					match around_utxos {
						None => {
							let spendable_amount_sats =
								funds.spendable_sats(cur_anchor_reserve_sats);
							let drain_amount = sent - received;
							if spendable_amount_sats < drain_amount.to_sat() {
								log_error!(self.logger,
									"Unable to send payment due to insufficient funds. Available: {}sats, Required: {}",
									spendable_amount_sats,
									drain_amount,
								);
								return Err(Error::InsufficientFunds);
							}
						},
						// Given UTXOs, even an unconfirmed deposit, are spent whole, so what's left
						// is the rest of our spendable funds plus the change, counting only outputs
						// worth spending at `fee_rate`.
						Some(ref around_utxos) => {
							let change_sats = if is_economical_input_with_weight(
								received,
								fee_rate,
								input_weight,
							) {
								received.to_sat()
							} else {
								0
							};
							let left_sats = around_utxos.rest_sats.saturating_add(change_sats);
							if left_sats < cur_anchor_reserve_sats {
								log_error!(self.logger,
									"Unable to send payment due to insufficient funds: {}sats would be left, less than the {}sats anchor reserve",
									left_sats,
									cur_anchor_reserve_sats,
								);
								return Err(Error::InsufficientFunds);
							}
						},
					}
				},
				_ => {},
			}

			self.sign_and_finalize_psbt(&locked_wallet, &mut psbt, true)?;

			let mut locked_persister = self.persister.lock().unwrap();
			locked_wallet.persist(&mut locked_persister).map_err(|e| {
				log_error!(self.logger, "Failed to persist wallet: {}", e);
				Error::PersistenceFailed
			})?;

			psbt.extract_tx().map_err(|e| {
				log_error!(self.logger, "Failed to extract transaction: {}", e);
				e
			})?
		};

		self.broadcaster.broadcast_wallet_transaction(&tx);

		let txid = tx.compute_txid();

		match send_amount {
			OnchainSendAmount::ExactRetainingReserve { amount_sats, .. } => {
				log_info!(
					self.logger,
					"Created new transaction {} sending {}sats on-chain to address {}",
					txid,
					amount_sats,
					address
				);
			},
			OnchainSendAmount::AllRetainingReserve { cur_anchor_reserve_sats } => {
				log_info!(
					self.logger,
					"Created new transaction {} sending available on-chain funds retaining a reserve of {}sats to address {}",
					txid,
					cur_anchor_reserve_sats,
					address,
				);
			},
			OnchainSendAmount::AllDrainingReserve => {
				log_info!(
					self.logger,
					"Created new transaction {} sending all available on-chain funds to address {}",
					txid,
					address
				);
			},
		}

		Ok(txid)
	}

	/// Returns the selected inputs along with what they and our confirmed funds hold, or
	/// [`Error::InsufficientFunds`] if our confirmed UTXOs can't cover `must_pay_to` plus the fee
	/// at `fee_rate`.
	///
	/// The inputs are reserved for the splice-in of the channel with `user_channel_id` they're
	/// selected for, until our wallet sees them spent. If the splice isn't started or fails, as
	/// when its channel closes while its transaction is negotiated,
	/// [`Self::release_splice_in_inputs`] releases them.
	pub(crate) fn select_confirmed_utxos(
		&self, user_channel_id: u128, must_spend: Vec<Input>, must_pay_to: &[TxOut],
		fee_rate: FeeRate,
	) -> Result<SpliceInInputs, Error> {
		let mut locked_wallet = self.inner.lock().unwrap();
		let funds = self.read_funds(&locked_wallet);
		let uneconomical_confirmed_sats = sum_sats(funds.unspent.iter().filter(|utxo| {
			utxo.chain_position.is_confirmed() && !is_economical_input(utxo.txout.value, fee_rate)
		}));
		let economical_confirmed_sats =
			funds.confirmed_sats.saturating_sub(uneconomical_confirmed_sats);
		if !matches!(
			locked_wallet.public_descriptor(KeychainKind::External),
			ExtendedDescriptor::Wpkh(_)
		) || !matches!(
			locked_wallet.public_descriptor(KeychainKind::Internal),
			ExtendedDescriptor::Wpkh(_)
		) {
			log_error!(
				self.logger,
				"Splice-in UTXO selection currently requires a P2WPKH wallet descriptor."
			);
			return Err(Error::ChannelSplicingFailed);
		}

		let mut tx_builder = locked_wallet.build_tx();
		tx_builder.only_witness_utxo();

		for input in &must_spend {
			let psbt_input = psbt::Input {
				witness_utxo: Some(input.previous_utxo.clone()),
				..Default::default()
			};
			let weight = Weight::from_wu(input.satisfaction_weight);
			tx_builder
				.add_foreign_utxo(input.outpoint, psbt_input, weight)
				.map_err(|_| Error::OnchainTxCreationFailed)?;
		}

		for output in must_pay_to {
			tx_builder.add_recipient(output.script_pubkey.clone(), output.value);
		}

		// This transaction only picks the inputs, so send its change to a dummy script of the size
		// of ours. Change to our wallet would reveal and mark used the next change address each
		// time, refused splices included, eventually past the gap a restore scans.
		let dry_run_change_spk = dry_run_change_script();
		tx_builder.drain_to(dry_run_change_spk.clone());
		tx_builder.fee_rate(fee_rate);
		tx_builder.exclude_unconfirmed();
		for outpoint in &funds.reserved {
			tx_builder.add_unspendable(*outpoint);
		}

		let dry_run_tx = tx_builder
			.finish()
			.map_err(|e| {
				log_error!(self.logger, "Failed to select confirmed UTXOs: {}", e);
				Error::from(e)
			})?
			.unsigned_tx;

		let change_value_sats = dry_run_tx
			.output
			.iter()
			.find(|o| o.script_pubkey == dry_run_change_spk)
			.map(|o| o.value.to_sat());

		let (inputs, input_values_sats): (Vec<_>, Vec<_>) = dry_run_tx
			.input
			.iter()
			.filter(|txin| must_spend.iter().all(|input| input.outpoint != txin.previous_output))
			.map(|txin| {
				let tx_details =
					locked_wallet.tx_details(txin.previous_output.txid).ok_or_else(|| {
						log_error!(
							self.logger,
							"Failed to select confirmed UTXOs: missing parent transaction of {}",
							txin.previous_output
						);
					})?;
				let prevtx = tx_details.tx.deref().clone();
				let vout = txin.previous_output.vout;
				let value_sats = prevtx.output.get(vout as usize).map_or(0, |o| o.value.to_sat());
				ConfirmedUtxo::new_p2wpkh(prevtx, vout).map(|input| (input, value_sats))
			})
			.collect::<Result<Vec<_>, ()>>()
			.map_err(|()| Error::OnchainTxCreationFailed)?
			.into_iter()
			.unzip();

		let outpoints = inputs.iter().map(|input| input.outpoint());
		self.reserved_outpoints.lock().unwrap().insert_splice_in(user_channel_id, outpoints);

		Ok(SpliceInInputs {
			inputs,
			inputs_sats: input_values_sats.into_iter().sum(),
			change_value_sats,
			economical_confirmed_sats,
		})
	}

	/// Releases `inputs`, selected for a splice-in of the channel with `user_channel_id` that
	/// wasn't started or failed.
	pub(crate) fn release_splice_in_inputs(&self, user_channel_id: u128, inputs: &[OutPoint]) {
		self.reserved_outpoints.lock().unwrap().release_splice_in(user_channel_id, inputs);
	}

	fn list_confirmed_utxos_inner(&self) -> Result<Vec<Utxo>, ()> {
		let mut utxos = {
			let locked_wallet = self.inner.lock().unwrap();
			let funds = self.read_funds(&locked_wallet);
			self.confirmed_utxos(&locked_wallet, &funds)?
		};
		for sub in self.p2mr_subwallets() {
			utxos.extend(sub.list_confirmed_utxos_inner()?);
		}
		Ok(utxos)
	}

	/// Returns our confirmed outputs among `funds` for LDK to spend, such as to fee-bump an
	/// anchor channel's transactions. Reserved outputs aren't among them.
	fn confirmed_utxos(
		&self, locked_wallet: &PersistedWallet<KVStoreWalletPersister>, funds: &Funds,
	) -> Result<Vec<Utxo>, ()> {
		let mut utxos = Vec::new();
		let unspent_confirmed_utxos =
			funds.unspent.iter().filter(|u| u.chain_position.is_confirmed());

		for u in unspent_confirmed_utxos {
			let script_pubkey = u.txout.script_pubkey.clone();
			match script_pubkey.witness_version() {
				Some(version @ WitnessVersion::V0) => {
					// According to the SegWit rules of [BIP 141] a witness program is defined as:
					// > A scriptPubKey (or redeemScript as defined in BIP16/P2SH) that consists of
					// > a 1-byte push opcode (one of OP_0,OP_1,OP_2,.. .,OP_16) followed by a direct
					// > data push between 2 and 40 bytes gets a new special meaning. The value of
					// > the first push is called the "version byte". The following byte vector
					// > pushed is called the "witness program"."
					//
					// We therefore skip the first byte we just read via `witness_version` and use
					// the rest (i.e., the data push) as the raw bytes to construct the
					// `WitnessProgram` below.
					//
					// [BIP 141]: https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki#witness-program
					let witness_bytes = &script_pubkey.as_bytes()[2..];
					let witness_program =
						WitnessProgram::new(version, witness_bytes).map_err(|e| {
							log_error!(self.logger, "Failed to retrieve script payload: {}", e);
						})?;

					let wpkh = WPubkeyHash::from_slice(&witness_program.program().as_bytes())
						.map_err(|e| {
							log_error!(self.logger, "Failed to retrieve script payload: {}", e);
						})?;
					let utxo = Utxo::new_v0_p2wpkh(u.outpoint, u.txout.value, &wpkh);
					utxos.push(utxo);
				},
				Some(version @ WitnessVersion::V1) => {
					// According to the SegWit rules of [BIP 141] a witness program is defined as:
					// > A scriptPubKey (or redeemScript as defined in BIP16/P2SH) that consists of
					// > a 1-byte push opcode (one of OP_0,OP_1,OP_2,.. .,OP_16) followed by a direct
					// > data push between 2 and 40 bytes gets a new special meaning. The value of
					// > the first push is called the "version byte". The following byte vector
					// > pushed is called the "witness program"."
					//
					// We therefore skip the first byte we just read via `witness_version` and use
					// the rest (i.e., the data push) as the raw bytes to construct the
					// `WitnessProgram` below.
					//
					// [BIP 141]: https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki#witness-program
					let witness_bytes = &script_pubkey.as_bytes()[2..];
					let witness_program =
						WitnessProgram::new(version, witness_bytes).map_err(|e| {
							log_error!(self.logger, "Failed to retrieve script payload: {}", e);
						})?;

					XOnlyPublicKey::from_slice(&witness_program.program().as_bytes()).map_err(
						|e| {
							log_error!(self.logger, "Failed to retrieve script payload: {}", e);
						},
					)?;

					let utxo = Utxo {
						outpoint: u.outpoint,
						output: TxOut {
							value: u.txout.value,
							script_pubkey: ScriptBuf::new_witness_program(&witness_program),
						},
						satisfaction_weight: 1 /* empty script_sig */ * WITNESS_SCALE_FACTOR as u64 +
							1 /* witness items */ + 1 /* schnorr sig len */ + 64, // schnorr sig
						sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
					};
					utxos.push(utxo);
				},
				Some(version @ WitnessVersion::V2) => {
					let witness_bytes = &script_pubkey.as_bytes()[2..];
					let witness_program =
						WitnessProgram::new(version, witness_bytes).map_err(|e| {
							log_error!(self.logger, "Failed to retrieve script payload: {}", e);
						})?;
					let satisfaction_weight = self
						.p2mr_satisfaction_weight(&locked_wallet, u.keychain, 1)
						.map(|w| w.to_wu())
						.map_err(|e| {
							log_error!(
								self.logger,
								"Failed to compute P2MR satisfaction weight: {:?}",
								e
							);
						})?;
					let utxo = Utxo {
						outpoint: u.outpoint,
						output: TxOut {
							value: u.txout.value,
							script_pubkey: ScriptBuf::new_witness_program(&witness_program),
						},
						satisfaction_weight,
						sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
					};
					utxos.push(utxo);
				},
				Some(version) => {
					log_error!(self.logger, "Unexpected witness version: {}", version,);
				},
				None => {
					log_error!(
						self.logger,
						"Tried to use a non-witness script. This must never happen."
					);
					panic!("Tried to use a non-witness script. This must never happen.");
				},
			}
		}

		Ok(utxos)
	}

	#[allow(deprecated)]
	fn get_change_script_inner(&self) -> Result<ScriptBuf, ()> {
		let mut locked_wallet = self.inner.lock().unwrap();
		let mut locked_persister = self.persister.lock().unwrap();

		let address_info = locked_wallet.next_unused_address(KeychainKind::Internal);
		locked_wallet.persist(&mut locked_persister).map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			()
		})?;
		Ok(address_info.address.script_pubkey())
	}

	#[allow(deprecated)]
	pub(crate) fn sign_owned_inputs(&self, unsigned_tx: Transaction) -> Result<Transaction, ()> {
		let mut psbt = Psbt::from_unsigned_tx(unsigned_tx).map_err(|e| {
			log_error!(self.logger, "Failed to construct PSBT: {}", e);
		})?;
		{
			let locked_wallet = self.inner.lock().unwrap();
			for (i, txin) in psbt.unsigned_tx.input.iter().enumerate() {
				if let Some(utxo) = locked_wallet.get_utxo(txin.previous_output) {
					debug_assert!(!utxo.is_spent);
					psbt.inputs[i] =
						locked_wallet.get_psbt_input(utxo, None, true).map_err(|e| {
							log_error!(self.logger, "Failed to construct PSBT input: {}", e);
						})?;
				}
			}

			let _finalized =
				self.sign_and_finalize_psbt(&locked_wallet, &mut psbt, false).map_err(|e| {
					log_error!(self.logger, "Failed to sign owned inputs: {:?}", e);
				})?;
		}
		for sub in self.p2mr_subwallets() {
			let locked_p2mr = sub.inner.lock().unwrap();
			let mut has_p2mr_inputs = false;
			for (i, txin) in psbt.unsigned_tx.input.iter().enumerate() {
				if let Some(utxo) = locked_p2mr.get_utxo(txin.previous_output) {
					debug_assert!(!utxo.is_spent);
					psbt.inputs[i] = locked_p2mr.get_psbt_input(utxo, None, true).map_err(|e| {
						log_error!(self.logger, "Failed to construct P2MR PSBT input: {}", e);
					})?;
					has_p2mr_inputs = true;
				}
			}
			if has_p2mr_inputs {
				let _finalized =
					sub.sign_and_finalize_psbt(&locked_p2mr, &mut psbt, false).map_err(|e| {
						log_error!(self.logger, "Failed to sign owned P2MR inputs: {:?}", e);
					})?;
			}
		}

		match psbt.extract_tx() {
			Ok(tx) => Ok(tx),
			Err(bitcoin::psbt::ExtractTxError::MissingInputValue { tx }) => Ok(tx),
			Err(e) => {
				log_error!(self.logger, "Failed to extract transaction: {}", e);
				Err(())
			},
		}
	}

	#[allow(deprecated)]
	fn sign_psbt_inner(&self, mut psbt: Psbt) -> Result<Transaction, ()> {
		{
			let locked_wallet = self.inner.lock().unwrap();

			// BDK will fail to finalize for all LDK-provided inputs of the PSBT. Unfortunately we
			// can't check more fine grained if it succeeded for all the other inputs here, so we
			// just ignore the returned `finalized` bool.
			let _finalized =
				self.sign_and_finalize_psbt(&locked_wallet, &mut psbt, false).map_err(|e| {
					log_error!(self.logger, "Failed to sign transaction: {:?}", e);
				})?;
		}
		for sub in self.p2mr_subwallets() {
			let locked_p2mr = sub.inner.lock().unwrap();
			let mut has_p2mr_inputs = false;
			for (i, txin) in psbt.unsigned_tx.input.iter().enumerate() {
				if let Some(utxo) = locked_p2mr.get_utxo(txin.previous_output) {
					psbt.inputs[i] = locked_p2mr.get_psbt_input(utxo, None, true).map_err(|e| {
						log_error!(self.logger, "Failed to populate P2MR PSBT input: {}", e);
					})?;
					has_p2mr_inputs = true;
				}
			}
			if has_p2mr_inputs {
				let _finalized =
					sub.sign_and_finalize_psbt(&locked_p2mr, &mut psbt, false).map_err(|e| {
						log_error!(self.logger, "Failed to sign P2MR transaction: {:?}", e);
					})?;
			}
		}

		let tx = psbt.extract_tx().map_err(|e| {
			log_error!(self.logger, "Failed to extract transaction: {}", e);
			()
		})?;

		Ok(tx)
	}
}

impl Listen for Wallet {
	fn filtered_block_connected(
		&self, _header: &bitcoin::block::Header,
		_txdata: &lightning::chain::transaction::TransactionData, _height: u32,
	) {
		debug_assert!(false, "Syncing filtered blocks is currently not supported");
		// As far as we can tell this would be a no-op anyways as we don't have to tell BDK about
		// the header chain of intermediate blocks. According to the BDK team, it's sufficient to
		// only connect full blocks starting from the last point of disagreement.
	}

	fn block_connected(&self, block: &bitcoin::Block, height: u32) {
		for sub in self.p2mr_subwallets() {
			sub.block_connected(block, height);
		}
		let mut locked_wallet = self.inner.lock().unwrap();

		let pre_checkpoint = locked_wallet.latest_checkpoint();
		if pre_checkpoint.height() != height - 1
			|| pre_checkpoint.hash() != block.header.prev_blockhash
		{
			log_debug!(
				self.logger,
				"Detected reorg while applying a connected block to on-chain wallet: new block with hash {} at height {}",
				block.header.block_hash(),
				height
			);
		}

		match locked_wallet.apply_block(block, height) {
			Ok(()) => {
				if let Err(e) = self.update_payment_store(&mut *locked_wallet) {
					log_error!(self.logger, "Failed to update payment store: {}", e);
					return;
				}
			},
			Err(e) => {
				log_error!(
					self.logger,
					"Failed to apply connected block to on-chain wallet: {}",
					e
				);
				return;
			},
		};

		let mut locked_persister = self.persister.lock().unwrap();
		match locked_wallet.persist(&mut locked_persister) {
			Ok(_) => (),
			Err(e) => {
				log_error!(self.logger, "Failed to persist on-chain wallet: {}", e);
				return;
			},
		};
	}

	fn blocks_disconnected(&self, _fork_point_block: BlockLocator) {
		// This is a no-op as we don't have to tell BDK about disconnections. According to the BDK
		// team, it's sufficient in case of a reorg to always connect blocks starting from the last
		// point of disagreement.
	}
}

impl Wallet {
	fn get_prevtx_inner(&self, outpoint: OutPoint) -> Result<Transaction, ()> {
		if let Some(tx_node) = self.inner.lock().unwrap().get_tx(outpoint.txid) {
			return Ok(tx_node.tx_node.tx.deref().clone());
		}
		for sub in self.p2mr_subwallets() {
			if let Ok(tx) = sub.get_prevtx_inner(outpoint) {
				return Ok(tx);
			}
		}
		Err(())
	}
}

impl WalletSource for Wallet {
	fn list_confirmed_utxos<'a>(
		&'a self,
	) -> impl Future<Output = Result<Vec<Utxo>, ()>> + Send + 'a {
		async move { self.list_confirmed_utxos_inner() }
	}

	fn get_prevtx<'a>(
		&'a self, outpoint: OutPoint,
	) -> impl Future<Output = Result<Transaction, ()>> + Send + 'a {
		async move { self.get_prevtx_inner(outpoint) }
	}

	fn get_change_script<'a>(&'a self) -> impl Future<Output = Result<ScriptBuf, ()>> + Send + 'a {
		async move { self.get_change_script_inner() }
	}

	fn sign_psbt<'a>(
		&'a self, psbt: Psbt,
	) -> impl Future<Output = Result<Transaction, ()>> + Send + 'a {
		async move { self.sign_psbt_inner(psbt) }
	}
}

/// Similar to [`KeysManager`], but overrides the destination and shutdown scripts so they are
/// directly spendable by the BDK wallet.
pub(crate) struct WalletKeysManager {
	inner: KeysManager,
	wallet: Arc<Wallet>,
	logger: Arc<Logger>,
	static_payment_key: bitcoin::bip32::Xpriv,
	secp_ctx: Secp256k1<All>,
}

impl WalletKeysManager {
	/// Constructs a `WalletKeysManager` that overrides the destination and shutdown scripts.
	///
	/// See [`KeysManager::new`] for more information on `seed`, `starting_time_secs`, and
	/// `starting_time_nanos`.
	pub fn new(
		seed: &[u8; 32], starting_time_secs: u64, starting_time_nanos: u32, wallet: Arc<Wallet>,
		logger: Arc<Logger>,
	) -> Self {
		let inner = KeysManager::new(seed, starting_time_secs, starting_time_nanos, true);

		// Replicate the static_payment_key derivation from KeysManager::new so we can
		// generate scripts+keys for sweep_remote_closed without accessing private fields.
		let secp_ctx = Secp256k1::new();
		let master_key =
			bitcoin::bip32::Xpriv::new_master(bitcoin::Network::Testnet, seed).unwrap();
		let static_payment_key = master_key
			.derive_priv(
				&secp_ctx,
				&bitcoin::bip32::ChildNumber::from_hardened_idx(8).expect("key space exhausted"),
			)
			.expect("Your RNG is busted");

		Self { inner, wallet, logger, static_payment_key, secp_ctx }
	}

	pub fn sign_message(&self, msg: &[u8]) -> Result<String, ()> {
		message_signing::sign(msg, &self.inner.get_node_secret_key())
	}

	pub fn get_node_secret_key(&self) -> SecretKey {
		self.inner.get_node_secret_key()
	}

	pub fn verify_signature(&self, msg: &[u8], sig: &str, pkey: &PublicKey) -> bool {
		message_signing::verify(msg, sig, pkey)
	}

	/// Returns the possible script pubkeys for counterparty force-closed channels along with
	/// their corresponding signing keys. This is used by `sweep_remote_closed_outputs` to
	/// find and sign sweep transactions.
	pub(crate) fn possible_v2_counterparty_closed_balance_spks_with_keys(
		&self,
	) -> Vec<(ScriptBuf, SecretKey)> {
		use lightning::ln::chan_utils::get_countersigner_payment_script;
		use lightning::sign::STATIC_PAYMENT_KEY_COUNT;
		use lightning::types::features::ChannelTypeFeatures;

		let mut res = Vec::with_capacity(usize::from(STATIC_PAYMENT_KEY_COUNT) * 2);
		let static_remote_key_features = ChannelTypeFeatures::only_static_remote_key();
		let mut zero_fee_htlc_features = ChannelTypeFeatures::only_static_remote_key();
		zero_fee_htlc_features.set_anchors_zero_fee_htlc_tx_required();

		for idx in 0..STATIC_PAYMENT_KEY_COUNT {
			let key = self
				.static_payment_key
				.derive_priv(
					&self.secp_ctx,
					&bitcoin::bip32::ChildNumber::from_hardened_idx(u32::from(idx))
						.expect("key space exhausted"),
				)
				.expect("Your RNG is busted")
				.private_key;
			let pubkey = PublicKey::from_secret_key(&self.secp_ctx, &key);
			res.push((get_countersigner_payment_script(&static_remote_key_features, &pubkey), key));
			res.push((get_countersigner_payment_script(&zero_fee_htlc_features, &pubkey), key));
		}
		res
	}
}

impl NodeSigner for WalletKeysManager {
	fn get_node_id(&self, recipient: Recipient) -> Result<PublicKey, ()> {
		self.inner.get_node_id(recipient)
	}

	fn ecdh(
		&self, recipient: Recipient, other_key: &PublicKey, tweak: Option<&Scalar>,
	) -> Result<SharedSecret, ()> {
		self.inner.ecdh(recipient, other_key, tweak)
	}

	fn get_expanded_key(&self) -> ExpandedKey {
		self.inner.get_expanded_key()
	}

	fn get_peer_storage_key(&self) -> PeerStorageKey {
		self.inner.get_peer_storage_key()
	}

	fn get_receive_auth_key(&self) -> lightning::sign::ReceiveAuthKey {
		self.inner.get_receive_auth_key()
	}

	fn sign_invoice(
		&self, invoice: &RawBolt11Invoice, recipient: Recipient,
	) -> Result<RecoverableSignature, ()> {
		self.inner.sign_invoice(invoice, recipient)
	}

	fn sign_gossip_message(&self, msg: UnsignedGossipMessage<'_>) -> Result<Signature, ()> {
		self.inner.sign_gossip_message(msg)
	}

	fn sign_bolt12_invoice(
		&self, invoice: &lightning::offers::invoice::UnsignedBolt12Invoice,
	) -> Result<bitcoin::secp256k1::schnorr::Signature, ()> {
		self.inner.sign_bolt12_invoice(invoice)
	}
	fn sign_message(&self, msg: &[u8]) -> Result<String, ()> {
		self.inner.sign_message(msg)
	}
}

impl OutputSpender for WalletKeysManager {
	/// See [`KeysManager::spend_spendable_outputs`] for documentation on this method.
	fn spend_spendable_outputs(
		&self, descriptors: &[&SpendableOutputDescriptor], outputs: Vec<TxOut>,
		change_destination_script: ScriptBuf, feerate_sat_per_1000_weight: u32,
		locktime: Option<LockTime>, secp_ctx: &Secp256k1<All>,
	) -> Result<Transaction, ()> {
		self.inner.spend_spendable_outputs(
			descriptors,
			outputs,
			change_destination_script,
			feerate_sat_per_1000_weight,
			locktime,
			secp_ctx,
		)
	}
}

impl EntropySource for WalletKeysManager {
	fn get_secure_random_bytes(&self) -> [u8; 32] {
		self.inner.get_secure_random_bytes()
	}
}

impl SignerProvider for WalletKeysManager {
	type EcdsaSigner = InMemorySigner;

	fn generate_channel_keys_id(&self, inbound: bool, user_channel_id: u128) -> [u8; 32] {
		self.inner.generate_channel_keys_id(inbound, user_channel_id)
	}

	fn derive_channel_signer(&self, channel_keys_id: [u8; 32]) -> Self::EcdsaSigner {
		self.inner.derive_channel_signer(channel_keys_id)
	}

	fn get_destination_script(&self, _channel_keys_id: [u8; 32]) -> Result<ScriptBuf, ()> {
		let address = self.wallet.get_new_address().map_err(|e| {
			log_error!(self.logger, "Failed to retrieve new address from wallet: {}", e);
		})?;
		Ok(address.script_pubkey())
	}

	fn get_shutdown_scriptpubkey(&self) -> Result<ShutdownScript, ()> {
		let address = self.wallet.get_new_address().map_err(|e| {
			log_error!(self.logger, "Failed to retrieve new address from wallet: {}", e);
		})?;

		match address.witness_program() {
			Some(program) => ShutdownScript::new_witness_program(&program).map_err(|e| {
				log_error!(self.logger, "Invalid shutdown script: {:?}", e);
			}),
			_ => {
				log_error!(
					self.logger,
					"Tried to use a non-witness address. This must never happen."
				);
				panic!("Tried to use a non-witness address. This must never happen.");
			},
		}
	}
}

impl ChangeDestinationSource for WalletKeysManager {
	fn get_change_destination_script<'a>(
		&'a self,
	) -> impl Future<Output = Result<ScriptBuf, ()>> + Send + 'a {
		let wallet = Arc::clone(&self.wallet);
		let logger = Arc::clone(&self.logger);
		async move {
			wallet
				.get_new_internal_address()
				.map_err(|e| {
					log_error!(logger, "Failed to retrieve new address from wallet: {}", e);
				})
				.map(|addr| addr.script_pubkey())
				.map_err(|_| ())
		}
	}
}

/// Returns whether `utxo` is an unconfirmed output we didn't create, such as an incoming deposit,
/// which our spendable balance leaves out.
fn is_untrusted_pending(utxo: &LocalOutput) -> bool {
	utxo.keychain == KeychainKind::External && !utxo.chain_position.is_confirmed()
}

/// Returns the outputs among `funds` we leave out when funding a channel from any of them:
/// reserved ones, unconfirmed ones we didn't create, which our spendable balance leaves out, and
/// ones that cost more to spend than they hold at `fee_rate`, which coin selection leaves out
/// too.
fn funding_excluded_outpoints_with_weight(
	funds: &Funds, fee_rate: FeeRate, input_weight_wu: u64,
) -> Vec<OutPoint> {
	let unspendable = funds.unspent.iter().filter(|utxo| {
		is_untrusted_pending(utxo)
			|| !is_economical_input_with_weight(utxo.txout.value, fee_rate, input_weight_wu)
	});
	funds.reserved.iter().copied().chain(unspendable.map(|utxo| utxo.outpoint)).collect()
}

/// Returns what `utxos` hold together.
fn sum_sats<'a>(utxos: impl Iterator<Item = &'a LocalOutput>) -> u64 {
	utxos.fold(0u64, |sum, utxo| sum.saturating_add(utxo.txout.value.to_sat()))
}

/// Our funds as the check of a transaction spending given UTXOs counts them.
struct FundsAroundUtxos {
	/// What the given UTXOs hold, all of which the transaction spends.
	given_sats: u64,
	/// What the rest of our spendable funds hold in outputs worth more than spending them costs
	/// at the transaction's fee rate. Only those can pay for an anchor channel's fee-bumps at that
	/// fee rate, so only those cover the anchor reserve.
	rest_sats: u64,
}

/// Returns what the given `utxos` among our `funds` hold, and what the rest of our spendable
/// funds hold in outputs worth spending at `fee_rate`. Without `utxos`, the rest is all of them.
fn funds_around_utxos_with_weight(
	funds: &Funds, utxos: &[OutPoint], fee_rate: FeeRate, input_weight_wu: u64,
) -> FundsAroundUtxos {
	let unspent = &funds.unspent;
	let utxos: HashSet<&OutPoint> = utxos.iter().collect();
	let is_spendable = |utxo: &&LocalOutput| !is_untrusted_pending(utxo);
	let is_economical = |utxo: &&LocalOutput| {
		is_economical_input_with_weight(utxo.txout.value, fee_rate, input_weight_wu)
	};
	let is_given = |utxo: &&LocalOutput| utxos.contains(&utxo.outpoint);

	// Our spendable balance counts neither the outputs that aren't worth spending nor the given
	// ones that are.
	let uneconomical_sats =
		sum_sats(unspent.iter().filter(is_spendable).filter(|utxo| !is_economical(utxo)));
	let given_economical_sats =
		sum_sats(unspent.iter().filter(is_given).filter(is_spendable).filter(is_economical));
	FundsAroundUtxos {
		given_sats: sum_sats(unspent.iter().filter(is_given)),
		rest_sats: funds
			.trusted_spendable_sats
			.saturating_sub(uneconomical_sats)
			.saturating_sub(given_economical_sats),
	}
}

/// Returns how far to lower a funding amount whose transaction takes `shortfall_sats` more than
/// we can spend, given its change, `change_sats`, if any.
///
/// The transaction then has to return the shortfall to us as change, and at least
/// `min_change_sats`, the least worth spending: less than that counts as taken. So this lowers the
/// amount by what the change lacks. Without a change output, it also pays for one, less the
/// `leftover_sats` that went to the fee for want of one.
fn funding_amount_step_sats(
	shortfall_sats: u64, change_sats: Option<u64>, leftover_sats: u64, change_output_fee_sats: u64,
	min_change_sats: u64,
) -> u64 {
	let needed_change_sats = shortfall_sats.max(min_change_sats);
	match change_sats {
		None => {
			needed_change_sats.saturating_add(change_output_fee_sats).saturating_sub(leftover_sats)
		},
		Some(change_sats) if change_sats < min_change_sats => needed_change_sats - change_sats,
		Some(_) => shortfall_sats,
	}
}

fn is_economical_input_with_weight(value: Amount, fee_rate: FeeRate, input_weight_wu: u64) -> bool {
	fee_rate.fee_wu(Weight::from_wu(input_weight_wu)).is_some_and(|spend_cost| value > spend_cost)
}

fn max_fee_at_rate_sats_with_weight(
	unsigned_tx: &Transaction, fee_rate: FeeRate, input_weight_wu: u64,
) -> u64 {
	let fee_sats =
		|weight: u64| fee_rate.fee_wu(Weight::from_wu(weight)).map_or(u64::MAX, |fee| fee.to_sat());
	let without_inputs = Transaction { input: Vec::new(), ..unsigned_tx.clone() };
	let inputs_fee_sats =
		(unsigned_tx.input.len() as u64).saturating_mul(fee_sats(input_weight_wu));
	fee_sats(without_inputs.weight().to_wu()).saturating_add(inputs_fee_sats)
}

#[cfg(test)]
fn max_fee_at_rate_sats(unsigned_tx: &Transaction, fee_rate: FeeRate) -> u64 {
	max_fee_at_rate_sats_with_weight(unsigned_tx, fee_rate, P2WPKH_INPUT_WEIGHT)
}

fn min_change_sats_with_weight(
	fee_rate: FeeRate, input_weight_wu: u64, change_script: &ScriptBuf,
) -> u64 {
	let input_spend_sats =
		fee_rate.fee_wu(Weight::from_wu(input_weight_wu)).map_or(u64::MAX, |f| f.to_sat());
	change_script.minimal_non_dust().to_sat().max(input_spend_sats.saturating_add(1))
}

#[cfg(test)]
fn min_change_sats(fee_rate: FeeRate) -> u64 {
	min_change_sats_with_weight(fee_rate, P2WPKH_INPUT_WEIGHT, &dry_run_change_script())
}

fn reserve_keep_back_sats_with_weight(
	reserve_sats: u64, rest_sats: u64, fee_rate: FeeRate, input_weight_wu: u64,
	change_script: &ScriptBuf,
) -> u64 {
	match reserve_sats.saturating_sub(rest_sats) {
		0 => 0,
		shortfall_sats => shortfall_sats
			.max(min_change_sats_with_weight(fee_rate, input_weight_wu, change_script))
			.max(DUST_LIMIT_SATS.saturating_add(1)),
	}
}

#[cfg(test)]
fn reserve_keep_back_sats(reserve_sats: u64, rest_sats: u64, fee_rate: FeeRate) -> u64 {
	reserve_keep_back_sats_with_weight(
		reserve_sats,
		rest_sats,
		fee_rate,
		P2WPKH_INPUT_WEIGHT,
		&dry_run_change_script(),
	)
}

fn dry_run_p2mr_change_script() -> ScriptBuf {
	let program = WitnessProgram::new(WitnessVersion::V2, &[0u8; 32])
		.expect("32-byte witness v2 program is valid");
	ScriptBuf::new_witness_program(&program)
}

/// The script a dry-run funding transaction sends its change to: a dummy P2WPKH script of the
/// size of our change scripts, so building it doesn't reveal and mark used a change address.
fn dry_run_change_script() -> ScriptBuf {
	ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros())
}

/// Returns whether an output of ours holding `value` is worth more than spending it costs at
/// `fee_rate`.
fn is_economical_input(value: Amount, fee_rate: FeeRate) -> bool {
	fee_rate.fee_wu(Weight::from_wu(P2WPKH_INPUT_WEIGHT)).map_or(false, |cost| value > cost)
}

#[cfg(test)]
mod tests {
	use std::sync::Arc;

	use bdk_chain::{BlockId, ConfirmationBlockTime, TxUpdate};
	use bdk_wallet::{KeychainKind, Update};
	use bitcoin::absolute::LockTime;
	use bitcoin::hashes::Hash;
	use bitcoin::transaction::Version;
	use bitcoin::{
		Amount, BlockHash, FeeRate, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid,
		WScriptHash,
	};
	use lightning::util::wallet_utils::Input;

	use super::persist::KVStoreWalletPersister;
	use super::{
		funding_amount_step_sats, is_economical_input, max_fee_at_rate_sats, min_change_sats,
		reserve_keep_back_sats, OnchainSendAmount, Wallet,
	};
	use crate::config::Config;
	use crate::fee_estimator::{ConfirmationTarget, OnchainFeeEstimator};
	use crate::io::test_utils::InMemoryStore;
	use crate::io::{
		PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE, PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE,
	};
	use crate::logger::Logger;
	use crate::types::{Broadcaster, DynStore, PaymentStore};
	use crate::{Error, FundingAmount};

	const EXTERNAL_DESCRIPTOR: &str = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/0/*)";
	const INTERNAL_DESCRIPTOR: &str = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/1/*)";

	/// A regtest wallet over an in-memory store, with no funds and no fee rate estimates.
	fn new_test_wallet() -> Wallet {
		let logger = Arc::new(Logger::new_log_facade());
		let config = Arc::new(Config { network: Network::Regtest, ..Default::default() });
		let store: Arc<DynStore> = Arc::new(InMemoryStore::new());
		let mut persister = KVStoreWalletPersister::new(Arc::clone(&store), Arc::clone(&logger));
		use bdk_wallet::descriptor::IntoWalletDescriptor;
		use bdk_wallet::miniscript::descriptor::KeyMapWrapper;

		let secp = bitcoin::secp256k1::Secp256k1::new();
		let (ext_desc, mut keymap) =
			EXTERNAL_DESCRIPTOR.into_wallet_descriptor(&secp, bitcoin::NetworkKind::Test).unwrap();
		let (int_desc, int_keymap) =
			INTERNAL_DESCRIPTOR.into_wallet_descriptor(&secp, bitcoin::NetworkKind::Test).unwrap();
		keymap.extend(int_keymap);
		let signer = super::WalletSigner::Bip84(KeyMapWrapper::from(keymap));
		let bdk_wallet = bdk_wallet::Wallet::create(ext_desc, int_desc)
			.network(Network::Regtest)
			.create_wallet(&mut persister)
			.unwrap();
		let payment_store = Arc::new(PaymentStore::new(
			Vec::new(),
			PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE.to_string(),
			PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE.to_string(),
			Arc::clone(&store),
			Arc::clone(&logger),
		));
		Wallet::new(
			bdk_wallet,
			signer,
			persister,
			Arc::new(Broadcaster::new(Arc::clone(&logger))),
			Arc::new(OnchainFeeEstimator::new()),
			payment_store,
			config,
			logger,
		)
	}

	/// Pays `value_sats` to `wallet` in a transaction confirmed at `height`, and returns the
	/// output.
	fn fund_wallet(wallet: &Wallet, value_sats: u64, height: u32) -> OutPoint {
		let mut locked_wallet = wallet.inner.lock().unwrap();
		let script_pubkey =
			locked_wallet.reveal_next_address(KeychainKind::External).address.script_pubkey();
		let funding_input = TxIn {
			previous_output: OutPoint { txid: Txid::from_byte_array([height as u8; 32]), vout: 0 },
			..Default::default()
		};
		let tx = Transaction {
			version: Version::TWO,
			lock_time: LockTime::ZERO,
			input: vec![funding_input],
			output: vec![TxOut { value: Amount::from_sat(value_sats), script_pubkey }],
		};
		let txid = tx.compute_txid();
		let block_id = BlockId { height, hash: BlockHash::from_byte_array([height as u8; 32]) };
		let chain = locked_wallet.latest_checkpoint().insert(block_id);
		let mut tx_update = TxUpdate::default();
		tx_update.txs = vec![Arc::new(tx)];
		tx_update.anchors =
			[(ConfirmationBlockTime { block_id, confirmation_time: 100 }, txid)].into();
		locked_wallet
			.apply_update(Update { tx_update, chain: Some(chain), ..Default::default() })
			.unwrap();
		OutPoint { txid, vout: 0 }
	}

	fn channel_funding_script() -> ScriptBuf {
		ScriptBuf::new_p2wsh(&WScriptHash::from_byte_array([7; 32]))
	}

	/// Checks the funds for opening a channel with `amount_sats`, the anchor reserve of our
	/// channels being `cur_anchor_reserve_sats` and of the new one `new_channel_reserve_sats`.
	fn check_funds(
		wallet: &Wallet, user_channel_id: u128, amount_sats: u64, cur_anchor_reserve_sats: u64,
		new_channel_reserve_sats: u64, utxos: Option<&[OutPoint]>,
	) -> Result<u64, Error> {
		wallet.check_funds_for_new_channel(
			user_channel_id,
			FundingAmount::Exact { amount_sats },
			cur_anchor_reserve_sats,
			new_channel_reserve_sats,
			utxos,
		)
	}

	fn spent_outpoints(tx: &Transaction) -> Vec<OutPoint> {
		tx.input.iter().map(|input| input.previous_output).collect()
	}

	#[test]
	fn an_input_is_economical_only_above_its_spend_cost() {
		// 272 WU at 12,500 sat/kW (50 sat/vB) costs 3,400 sats.
		let fee_rate = FeeRate::from_sat_per_kwu(12_500);
		assert!(!is_economical_input(Amount::from_sat(2_000), fee_rate));
		assert!(!is_economical_input(Amount::from_sat(3_400), fee_rate));
		assert!(is_economical_input(Amount::from_sat(3_401), fee_rate));
		// At 253 sat/kW, it costs 68.816 sats, rounded up.
		assert!(!is_economical_input(Amount::from_sat(69), FeeRate::from_sat_per_kwu(253)));
		assert!(is_economical_input(Amount::from_sat(546), FeeRate::from_sat_per_kwu(253)));
	}

	#[test]
	fn a_funding_amount_is_lowered_far_enough_for_change_worth_spending() {
		// At 12,500 sat/kW, change must hold more than the 3,400 sats spending it costs, and its
		// output costs 1,550 sats.
		let (change_output_fee_sats, min_change_sats) = (1_550, 3_401);
		let step = |shortfall_sats, change_sats, leftover_sats| {
			funding_amount_step_sats(
				shortfall_sats,
				change_sats,
				leftover_sats,
				change_output_fee_sats,
				min_change_sats,
			)
		};
		// Worthwhile change: the shortfall is enough.
		assert_eq!(step(500, Some(10_000), 0), 500);
		// 1,200 sats of change can't pay for a bump, so it grows to 3,401 sats, which covers the
		// 500 sats we're short too.
		assert_eq!(step(500, Some(1_200), 0), 3_401 - 1_200);
		// Short by more than that, the change grows to the shortfall.
		assert_eq!(step(5_000, Some(1_200), 0), 5_000 - 1_200);
		// Without change, its output is paid for too, partly by what was left over.
		assert_eq!(step(1_000, None, 0), 3_401 + 1_550);
		assert_eq!(step(1_000, None, 300), 3_401 + 1_550 - 300);
		assert_eq!(step(5_000, None, 300), 5_000 + 1_550 - 300);
	}

	#[test]
	fn a_send_all_keeps_back_change_that_counts_toward_the_reserve() {
		let floor = FeeRate::from_sat_per_kwu(253);
		// At 5,000 sat/kW (20 sat/vB), spending an output costs 1,360 sats.
		let higher = FeeRate::from_sat_per_kwu(5_000);
		assert_eq!(min_change_sats(floor), 294);
		assert_eq!(min_change_sats(higher), 1_361);

		// The rest of our funds cover the reserve.
		assert_eq!(reserve_keep_back_sats(25_000, 25_000, higher), 0);
		assert_eq!(reserve_keep_back_sats(25_000, 30_000, higher), 0);
		// They're 500 sats short: at the floor that takes an output just above the dust limit, at
		// the higher fee rate one worth spending.
		assert_eq!(reserve_keep_back_sats(25_000, 24_500, floor), 547);
		assert_eq!(reserve_keep_back_sats(25_000, 24_500, higher), 1_361);
		assert!(is_economical_input(Amount::from_sat(1_361), higher));
		// A larger shortfall is kept back as it is.
		assert_eq!(reserve_keep_back_sats(25_000, 10_000, higher), 15_000);
	}

	#[test]
	fn an_open_reserves_its_inputs_until_it_is_released() {
		let wallet = new_test_wallet();
		let coin = fund_wallet(&wallet, 100_000, 1);
		assert_eq!(wallet.get_balances(0).unwrap(), (100_000, 100_000));
		assert_eq!(wallet.list_confirmed_utxos_inner().unwrap().len(), 1);

		// The funds check of the first open selects our only output. Until our wallet sees it
		// spent, we still own it, but can't spend it again: not for another open, from any of our
		// funds or from that output, and not to fee-bump an anchor channel.
		assert_eq!(check_funds(&wallet, 1, 50_000, 0, 0, None), Ok(50_000));
		assert_eq!(wallet.get_balances(0).unwrap(), (100_000, 0));
		assert_eq!(check_funds(&wallet, 2, 10_000, 0, 0, None), Err(Error::InsufficientFunds));
		assert_eq!(
			check_funds(&wallet, 2, 10_000, 0, 0, Some(&[coin])),
			Err(Error::InsufficientFunds)
		);
		assert!(wallet.list_confirmed_utxos_inner().unwrap().is_empty());

		// The first channel isn't created after all, or closes before it's funded.
		wallet.release_funding(1);
		assert_eq!(wallet.get_balances(0).unwrap(), (100_000, 100_000));
		assert_eq!(check_funds(&wallet, 2, 10_000, 0, 0, None), Ok(10_000));
	}

	#[test]
	fn a_later_open_keeps_the_anchor_reserve_without_what_an_earlier_one_reserved() {
		let wallet = new_test_wallet();
		fund_wallet(&wallet, 100_000, 1);
		fund_wallet(&wallet, 100_000, 2);

		// With a reserve of 25,000 sats per channel, the first open takes one output for 80,000
		// sats. The second can't take the other for 80,000 sats as well: what the two funding
		// transactions leave would be under the 50,000 sats both channels need.
		assert_eq!(check_funds(&wallet, 1, 80_000, 0, 25_000, None), Ok(80_000));
		assert_eq!(wallet.get_balances(0).unwrap(), (200_000, 100_000));
		assert_eq!(
			check_funds(&wallet, 2, 80_000, 25_000, 25_000, None),
			Err(Error::InsufficientFunds)
		);
		// One that leaves that much of the other output passes.
		assert_eq!(check_funds(&wallet, 2, 40_000, 25_000, 25_000, None), Ok(40_000));
		assert_eq!(wallet.get_balances(0).unwrap(), (200_000, 0));
	}

	#[test]
	fn a_funding_transaction_spends_what_its_check_reserved_and_keeps_it_reserved() {
		let wallet = new_test_wallet();
		let coin = fund_wallet(&wallet, 100_000, 1);
		assert_eq!(check_funds(&wallet, 1, 50_000, 0, 0, None), Ok(50_000));

		let amount = Amount::from_sat(50_000);
		let tx = wallet
			.create_funding_transaction(channel_funding_script(), amount, 1, LockTime::ZERO)
			.unwrap();
		assert_eq!(spent_outpoints(&tx), vec![coin]);

		// Our wallet doesn't know the transaction yet, so the output stays reserved.
		assert_eq!(wallet.get_balances(0).unwrap(), (100_000, 0));
		assert_eq!(check_funds(&wallet, 2, 10_000, 0, 0, None), Err(Error::InsufficientFunds));

		// A sync shows it to our wallet, which then counts the output as spent itself, and the
		// change as ours.
		wallet.apply_mempool_txs(vec![(tx.clone(), 100)], Vec::new()).unwrap();
		let change_sats = tx
			.output
			.iter()
			.find(|output| output.script_pubkey != channel_funding_script())
			.map(|output| output.value.to_sat())
			.unwrap();
		assert!(change_sats > 49_000 && change_sats < 50_000);
		assert_eq!(wallet.get_balances(0).unwrap(), (change_sats, change_sats));
		assert!(wallet.reserved_outpoints.lock().unwrap().is_empty());
		assert_eq!(check_funds(&wallet, 2, 10_000, 0, 0, None), Ok(10_000));
	}

	#[test]
	fn a_closed_channel_keeps_its_funding_transaction_reserved_until_ldk_discards_it() {
		let wallet = new_test_wallet();
		fund_wallet(&wallet, 100_000, 1);
		assert_eq!(check_funds(&wallet, 1, 50_000, 0, 0, None), Ok(50_000));
		let amount = Amount::from_sat(50_000);
		let funding_tx = wallet
			.create_funding_transaction(channel_funding_script(), amount, 1, LockTime::ZERO)
			.unwrap();
		assert_eq!(wallet.get_balances(0).unwrap(), (100_000, 0));

		// The channel closes, maybe after the funding transaction was broadcast.
		wallet.release_pending_funding(1);
		assert_eq!(wallet.get_balances(0).unwrap(), (100_000, 0));

		// LDK discards it, as it never broadcast it.
		wallet.release_discarded_funding(funding_tx.compute_txid());
		assert_eq!(wallet.get_balances(0).unwrap(), (100_000, 100_000));
	}

	#[test]
	fn a_funding_transaction_without_a_check_leaves_reserved_outputs_alone() {
		let wallet = new_test_wallet();
		let large_coin = fund_wallet(&wallet, 100_000, 1);
		let small_coin = fund_wallet(&wallet, 60_000, 2);
		assert_eq!(check_funds(&wallet, 1, 90_000, 0, 0, Some(&[large_coin])), Ok(90_000));

		let amount = Amount::from_sat(30_000);
		let tx = wallet
			.create_funding_transaction(channel_funding_script(), amount, 2, LockTime::ZERO)
			.unwrap();
		assert_eq!(spent_outpoints(&tx), vec![small_coin]);
		assert_eq!(wallet.get_balances(0).unwrap(), (160_000, 0));

		// Nothing is left to build another from.
		assert!(wallet
			.create_funding_transaction(channel_funding_script(), amount, 3, LockTime::ZERO)
			.is_err());
	}

	#[tokio::test]
	async fn sends_leave_reserved_outputs_alone() {
		let wallet = new_test_wallet();
		let large_coin = fund_wallet(&wallet, 100_000, 1);
		let small_coin = fund_wallet(&wallet, 60_000, 2);
		assert_eq!(check_funds(&wallet, 1, 90_000, 0, 0, Some(&[large_coin])), Ok(90_000));

		let address = wallet.get_new_address().unwrap();
		let exact = |amount_sats| OnchainSendAmount::ExactRetainingReserve {
			amount_sats,
			cur_anchor_reserve_sats: 0,
		};
		// The 60,000 sats that aren't reserved can't pay 70,000, and the reserved output can't be
		// given to spend.
		assert_eq!(
			wallet.send_to_address(&address, exact(70_000), None, None),
			Err(Error::InsufficientFunds)
		);
		assert_eq!(
			wallet.send_to_address(&address, exact(10_000), None, Some(vec![large_coin])),
			Err(Error::InsufficientFunds)
		);

		// Sending all of our funds sends all but the reserved output.
		wallet
			.send_to_address(&address, OnchainSendAmount::AllDrainingReserve, None, None)
			.unwrap();
		let broadcast = wallet.broadcaster.get_broadcast_queue().await.try_recv().unwrap();
		assert_eq!(broadcast.len(), 1);
		assert_eq!(spent_outpoints(&broadcast[0]), vec![small_coin]);
	}

	/// The input of a splice spending a channel's 200,000 sat funding output.
	fn splice_funding_input() -> Input {
		Input {
			outpoint: OutPoint { txid: Txid::from_byte_array([42; 32]), vout: 0 },
			previous_utxo: TxOut {
				value: Amount::from_sat(200_000),
				script_pubkey: channel_funding_script(),
			},
			satisfaction_weight: 222,
		}
	}

	const SPLICED_CHANNEL: u128 = 7;

	/// Selects our inputs for splicing `splice_amount_sats` into that channel.
	fn select_splice_in_inputs(
		wallet: &Wallet, splice_amount_sats: u64,
	) -> Result<super::SpliceInInputs, Error> {
		let new_funding_output = TxOut {
			value: Amount::from_sat(200_000 + splice_amount_sats),
			script_pubkey: channel_funding_script(),
		};
		wallet.select_confirmed_utxos(
			SPLICED_CHANNEL,
			vec![splice_funding_input()],
			&[new_funding_output],
			FeeRate::from_sat_per_kwu(253),
		)
	}

	#[test]
	fn a_splice_in_selects_its_inputs_around_reserved_outputs() {
		let wallet = new_test_wallet();
		let large_coin = fund_wallet(&wallet, 100_000, 1);
		let small_coin = fund_wallet(&wallet, 60_000, 2);
		assert_eq!(check_funds(&wallet, 1, 90_000, 0, 0, Some(&[large_coin])), Ok(90_000));

		// Splicing in more than the other output holds fails, although the reserved one is
		// confirmed too.
		assert_eq!(select_splice_in_inputs(&wallet, 70_000).err(), Some(Error::InsufficientFunds));

		let selection = select_splice_in_inputs(&wallet, 30_000).unwrap();
		let selected: Vec<OutPoint> =
			selection.inputs.iter().map(|input| input.outpoint()).collect();
		assert_eq!(selected, vec![small_coin]);
		assert_eq!(selection.inputs_sats, 60_000);
		assert_eq!(selection.economical_confirmed_sats, 60_000);
	}

	#[test]
	fn a_splice_in_reserves_its_inputs_until_it_is_released() {
		let wallet = new_test_wallet();
		let coin = fund_wallet(&wallet, 100_000, 1);

		// The inputs selected for a splice-in are reserved for it: another splice-in or an open
		// can't spend them, and they no longer count toward what we can spend.
		let selection = select_splice_in_inputs(&wallet, 30_000).unwrap();
		let selected: Vec<OutPoint> =
			selection.inputs.iter().map(|input| input.outpoint()).collect();
		assert_eq!(selected, vec![coin]);
		assert_eq!(wallet.get_balances(0).unwrap(), (100_000, 0));
		assert_eq!(select_splice_in_inputs(&wallet, 30_000).err(), Some(Error::InsufficientFunds));
		assert_eq!(check_funds(&wallet, 1, 10_000, 0, 0, None), Err(Error::InsufficientFunds));

		// The splice isn't started, or fails.
		wallet.release_splice_in_inputs(SPLICED_CHANNEL, &selected);
		assert_eq!(wallet.get_balances(0).unwrap(), (100_000, 100_000));
		assert_eq!(check_funds(&wallet, 1, 10_000, 0, 0, None), Ok(10_000));
	}

	#[test]
	fn another_channels_anchor_reserve_counts_only_outputs_we_can_spend_for_it() {
		let wallet = new_test_wallet();
		for height in 1..=30 {
			fund_wallet(&wallet, 1_000, height);
		}
		// Without an estimate we fall back to 1,000 sat/kW, at which spending an output costs
		// 272 sats, so all thirty count.
		assert_eq!(wallet.get_funds_for_anchor_reserve_sats(0), 30_000);
		assert_eq!(wallet.get_funds_for_anchor_reserve_sats(25_000), 5_000);

		// At 12,500 sat/kW it costs 3,400 sats, more than each holds: we still own them, but
		// they couldn't pay for a fee-bump.
		let estimate = (ConfirmationTarget::ChannelFunding, FeeRate::from_sat_per_kwu(12_500));
		wallet.fee_estimator.set_fee_rate_cache([estimate].into());
		assert_eq!(wallet.get_balances(0).unwrap(), (30_000, 30_000));
		assert_eq!(wallet.get_funds_for_anchor_reserve_sats(0), 0);

		// An output worth spending counts, until it's reserved for a channel we're opening.
		let coin = fund_wallet(&wallet, 100_000, 31);
		assert_eq!(wallet.get_funds_for_anchor_reserve_sats(25_000), 75_000);
		assert_eq!(check_funds(&wallet, 1, 50_000, 0, 0, Some(&[coin])), Ok(50_000));
		assert_eq!(wallet.get_funds_for_anchor_reserve_sats(0), 0);
	}

	#[test]
	fn the_fee_at_a_rate_counts_each_input_rounded_up() {
		let input = TxIn { previous_output: OutPoint::null(), ..Default::default() };
		let funding_output =
			TxOut { value: Amount::from_sat(100_000), script_pubkey: ScriptBuf::new().to_p2wsh() };
		let tx = Transaction {
			version: Version::TWO,
			lock_time: LockTime::ZERO,
			input: vec![input.clone(), input],
			output: vec![funding_output],
		};
		// Version, locktime, the input and output counts and a 43-byte P2WSH output, plus the
		// segwit marker and flag, weigh 214 WU, and each input 272 WU.
		assert_eq!(max_fee_at_rate_sats(&tx, FeeRate::from_sat_per_kwu(12_500)), 2_675 + 2 * 3_400);
		// At 253 sat/kW, that's 54.142 and 68.816 sats, each rounded up.
		assert_eq!(max_fee_at_rate_sats(&tx, FeeRate::from_sat_per_kwu(253)), 55 + 2 * 69);
	}

	/// A regtest P2MR + SHRINCS wallet backed by an in-memory KVStore and an in-memory SHRINCS
	/// state store, with no funds and a default fee estimate configured.
	fn new_p2mr_test_wallet_with_policy(
		policy: crate::config::P2mrDescriptorPolicy, register_fresh: bool,
		default_spend_path: crate::config::P2mrSpendPath, tree_depth: u8,
	) -> (Wallet, bdk_wallet::shrincs::PublicKey, bdk_wallet::shrincs::Structure) {
		use std::str::FromStr;

		use crate::config::P2mrDescriptorPolicy;
		use bdk_wallet::shrincs::{
			MemoryStateStore, ShrincsSigner, StateStore as _, Structure as ShrincsStructure,
		};
		use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};

		let logger = Arc::new(Logger::new_log_facade());
		let config = Arc::new(Config { network: Network::Regtest, ..Default::default() });
		let store: Arc<DynStore> = Arc::new(InMemoryStore::new());
		let mut persister = KVStoreWalletPersister::new(Arc::clone(&store), Arc::clone(&logger));

		let secp = bitcoin::secp256k1::Secp256k1::new();
		let master_xprv = Xpriv::new_master(Network::Regtest, &[42u8; 64]).unwrap();
		let fp = master_xprv.fingerprint(&secp);
		let acct_path = DerivationPath::from_str("m/360'/1'/0'").unwrap();
		let acct_xprv = master_xprv.derive_priv(&secp, &acct_path).unwrap();
		let acct_xpub = Xpub::from_priv(&secp, &acct_xprv);
		let account = format!("[{}/360'/1'/0']{}", fp, acct_xpub);

		let shrincs_path = DerivationPath::from_str("m/360'/1'/1'").unwrap();
		let shrincs_seed =
			bdk_wallet::shrincs::seed_from_xprv(&secp, &master_xprv, &shrincs_path).unwrap();
		let structure = ShrincsStructure::balanced(tree_depth).unwrap();
		let (shrincs_sk, shrincs_pk) =
			bdk_wallet::shrincs::scheme::keygen(&shrincs_seed, structure).unwrap();

		let (ext_desc, int_desc, p521_master) = match policy {
			P2mrDescriptorPolicy::Hybrid => (
				format!("mr(multi_mr(2,{}/0/*,shrincs({})))", account, shrincs_pk),
				format!("mr(multi_mr(2,{}/1/*,shrincs({})))", account, shrincs_pk),
				None,
			),
			P2mrDescriptorPolicy::TripleBagged => {
				let p521_root = bdk_wallet::p2mr::p521_master(&[42u8; 64]).unwrap();
				let p521_account =
					bdk_wallet::p2mr::p521_account_xpub(&p521_root, bitcoin::NetworkKind::Test, 0)
						.unwrap();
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
				let (ext, int) = bdk_wallet::p2mr::wallet_descriptors(&account, &shrincs_pk);
				(ext, int, None)
			},
			P2mrDescriptorPolicy::HashstoneThreeLeaf => {
				let p521_root = bdk_wallet::p2mr::p521_master(&[42u8; 64]).unwrap();
				let p521_account =
					bdk_wallet::p2mr::p521_account_xpub(&p521_root, bitcoin::NetworkKind::Test, 0)
						.unwrap();
				let (ext, int) =
					bdk_wallet::p2mr::wallet_descriptors_p521(&account, &p521_account, &shrincs_pk);
				(ext, int, Some(p521_root))
			},
			P2mrDescriptorPolicy::DoubleProtection => {
				let p521_root = bdk_wallet::p2mr::p521_master(&[42u8; 64]).unwrap();
				let p521_account =
					bdk_wallet::p2mr::p521_account_xpub(&p521_root, bitcoin::NetworkKind::Test, 1)
						.unwrap();
				(
					format!(
						"mr({{multi_mr(2,{}/0/*,p521({}/0/*)),pk_mr(shrincs({}))}})",
						account, p521_account, shrincs_pk
					),
					format!(
						"mr({{multi_mr(2,{}/1/*,p521({}/1/*)),pk_mr(shrincs({}))}})",
						account, p521_account, shrincs_pk
					),
					Some(p521_root),
				)
			},
			P2mrDescriptorPolicy::SingleProtection => {
				let p521_root = bdk_wallet::p2mr::p521_master(&[42u8; 64]).unwrap();
				let p521_account =
					bdk_wallet::p2mr::p521_account_xpub(&p521_root, bitcoin::NetworkKind::Test, 2)
						.unwrap();
				let (ext, int) = bdk_wallet::p2mr::wallet_descriptors_single_protection(
					&account,
					&p521_account,
					&shrincs_pk,
				);
				(ext, int, Some(p521_root))
			},
		};
		let bdk_wallet = bdk_wallet::Wallet::create(ext_desc, int_desc)
			.network(Network::Regtest)
			.create_wallet(&mut persister)
			.unwrap();

		let mut state_store = MemoryStateStore::new();
		if register_fresh {
			state_store.register(&shrincs_pk).unwrap();
		}
		let shrincs_signer =
			ShrincsSigner::new(shrincs_sk, super::ShrincsStateStore::Memory(state_store));

		let signer = super::WalletSigner::P2mr {
			master_xprv,
			p521_master,
			shrincs_signer,
			descriptor_policy: policy,
			spend_path: default_spend_path,
		};

		let fee_estimator = Arc::new(OnchainFeeEstimator::new());
		fee_estimator.set_fee_rate_cache(
			[
				(ConfirmationTarget::OnchainPayment, FeeRate::from_sat_per_kwu(253)),
				(ConfirmationTarget::ChannelFunding, FeeRate::from_sat_per_kwu(253)),
			]
			.into(),
		);
		let payment_store = Arc::new(PaymentStore::new(
			Vec::new(),
			PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE.to_string(),
			PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE.to_string(),
			Arc::clone(&store),
			Arc::clone(&logger),
		));
		let wallet = Wallet::new(
			bdk_wallet,
			signer,
			persister,
			Arc::new(Broadcaster::new(Arc::clone(&logger))),
			fee_estimator,
			payment_store,
			config,
			logger,
		);
		(wallet, shrincs_pk, structure)
	}

	fn new_p2mr_test_wallet(
		register_fresh: bool, default_spend_path: crate::config::P2mrSpendPath, tree_depth: u8,
	) -> (Wallet, bdk_wallet::shrincs::PublicKey, bdk_wallet::shrincs::Structure) {
		new_p2mr_test_wallet_with_policy(
			crate::config::P2mrDescriptorPolicy::DualLeaf,
			register_fresh,
			default_spend_path,
			tree_depth,
		)
	}

	fn prevouts_for_tx(wallet: &Wallet, tx: &Transaction) -> Vec<TxOut> {
		let locked_wallet = wallet.inner.lock().unwrap();
		tx.input
			.iter()
			.map(|txin| {
				locked_wallet
					.get_tx(txin.previous_output.txid)
					.expect("prevout tx in wallet")
					.tx_node
					.tx
					.output[txin.previous_output.vout as usize]
					.clone()
			})
			.collect()
	}

	#[test]
	fn p2mr_addresses_utxos_shutdown_script_and_splice_guard() {
		use crate::config::{P2mrSpendPath, ShrincsKeyState};
		use lightning::ln::script::ShutdownScript;

		let (wallet, shrincs_pk, _) = new_p2mr_test_wallet(true, P2mrSpendPath::Shrincs, 4);

		// Two receive addresses are distinct witness v2 (P2MR, bcrt1z...) addresses.
		let addr1 = wallet.get_new_address().unwrap();
		let addr2 = wallet.get_new_address().unwrap();
		assert_ne!(addr1, addr2);
		assert!(addr1.to_string().starts_with("bcrt1z"));
		assert!(addr2.to_string().starts_with("bcrt1z"));
		assert!(bdk_wallet::p2mr::is_p2mr(&addr1.script_pubkey()));

		// BOLT 2 option_shutdown_anysegwit accepts witness v2 P2MR shutdown scripts.
		let spk = addr1.script_pubkey();
		let program =
			bitcoin::WitnessProgram::new(bitcoin::WitnessVersion::V2, &spk.as_bytes()[2..])
				.unwrap();
		assert!(ShutdownScript::new_witness_program(&program).is_ok());

		assert_eq!(wallet.shrincs_public_key(), Some(shrincs_pk.to_string()));
		assert_eq!(
			wallet.shrincs_key_state(),
			Ok(Some(ShrincsKeyState::Stateful { next_counter: 0, remaining: 16 }))
		);

		// Confirmed P2MR UTXOs report valid satisfaction weights that reflect the active spend path.
		let coin = fund_wallet(&wallet, 100_000, 1);
		let shrincs_utxos = wallet.list_confirmed_utxos_inner().unwrap();
		assert_eq!(shrincs_utxos.len(), 1);
		assert_eq!(shrincs_utxos[0].outpoint, coin);
		let shrincs_weight = shrincs_utxos[0].satisfaction_weight;

		wallet.set_p2mr_spend_path(P2mrSpendPath::Ecc).unwrap();
		let ecc_utxos = wallet.list_confirmed_utxos_inner().unwrap();
		assert_eq!(ecc_utxos.len(), 1);
		let ecc_weight = ecc_utxos[0].satisfaction_weight;
		assert!(ecc_weight > 0);
		assert!(shrincs_weight > ecc_weight);

		// Splice-in UTXO selection returns a clean error for P2MR until rust-lightning supports
		// P2MR FundingTxInput constructors.
		assert_eq!(
			select_splice_in_inputs(&wallet, 30_000).err(),
			Some(Error::ChannelSplicingFailed)
		);
	}

	#[tokio::test]
	async fn p2mr_ecc_and_shrincs_stateful_spends_verify_and_advance_counter() {
		use crate::config::{P2mrSpendPath, ShrincsKeyState};
		use bdk_wallet::p2mr::verify_p2mr_input;
		use bdk_wallet::shrincs::{counter_of, STATELESS_SIGNATURE_SIZE};

		let (wallet, shrincs_pk, structure) = new_p2mr_test_wallet(true, P2mrSpendPath::Ecc, 4);
		let coin1 = fund_wallet(&wallet, 100_000, 1);
		let coin2 = fund_wallet(&wallet, 100_000, 2);
		let coin3 = fund_wallet(&wallet, 100_000, 3);
		let dest = wallet.get_new_address().unwrap();

		// 1. Spend coin1 over the ECC leaf: verifies under P2MR rules and leaves SHRINCS counter at 0.
		wallet
			.send_to_address(
				&dest,
				OnchainSendAmount::ExactRetainingReserve {
					amount_sats: 50_000,
					cur_anchor_reserve_sats: 0,
				},
				Some(FeeRate::from_sat_per_kwu(253)),
				Some(vec![coin1]),
			)
			.unwrap();
		let tx1 = wallet.broadcaster.get_broadcast_queue().await.try_recv().unwrap().remove(0);
		let prevouts1 = prevouts_for_tx(&wallet, &tx1);
		let spend1 = verify_p2mr_input(&tx1, 0, &prevouts1).expect("ECC P2MR spend verifies");
		assert!(spend1.shrincs_signatures.is_empty());
		assert_eq!(
			wallet.shrincs_key_state(),
			Ok(Some(ShrincsKeyState::Stateful { next_counter: 0, remaining: 16 }))
		);

		// 2. Switch to SHRINCS and spend coin2: compact stateful signature at counter 0.
		wallet.set_p2mr_spend_path(P2mrSpendPath::Shrincs).unwrap();
		wallet
			.send_to_address(
				&dest,
				OnchainSendAmount::ExactRetainingReserve {
					amount_sats: 50_000,
					cur_anchor_reserve_sats: 0,
				},
				Some(FeeRate::from_sat_per_kwu(253)),
				Some(vec![coin2]),
			)
			.unwrap();
		let tx2 = wallet.broadcaster.get_broadcast_queue().await.try_recv().unwrap().remove(0);
		let prevouts2 = prevouts_for_tx(&wallet, &tx2);
		let spend2 = verify_p2mr_input(&tx2, 0, &prevouts2).expect("SHRINCS spend 0 verifies");
		assert_eq!(spend2.shrincs_signatures.len(), 1);
		assert_eq!(spend2.shrincs_signatures[0].0, shrincs_pk);
		assert_eq!(counter_of(structure, spend2.shrincs_signatures[0].1), Some(0));
		let sig2_len = tx2.input[0].witness.iter().next().unwrap().len();
		assert!(sig2_len < STATELESS_SIGNATURE_SIZE);
		assert_eq!(
			wallet.shrincs_key_state(),
			Ok(Some(ShrincsKeyState::Stateful { next_counter: 1, remaining: 15 }))
		);

		// 3. Spend coin3 over SHRINCS: stateful counter advances to 1.
		wallet
			.send_to_address(
				&dest,
				OnchainSendAmount::ExactRetainingReserve {
					amount_sats: 50_000,
					cur_anchor_reserve_sats: 0,
				},
				Some(FeeRate::from_sat_per_kwu(253)),
				Some(vec![coin3]),
			)
			.unwrap();
		let tx3 = wallet.broadcaster.get_broadcast_queue().await.try_recv().unwrap().remove(0);
		let prevouts3 = prevouts_for_tx(&wallet, &tx3);
		let spend3 = verify_p2mr_input(&tx3, 0, &prevouts3).expect("SHRINCS spend 1 verifies");
		assert_eq!(spend3.shrincs_signatures.len(), 1);
		assert_eq!(counter_of(structure, spend3.shrincs_signatures[0].1), Some(1));
		assert_eq!(
			wallet.shrincs_key_state(),
			Ok(Some(ShrincsKeyState::Stateful { next_counter: 2, remaining: 14 }))
		);
	}

	#[tokio::test]
	async fn p2mr_unregistered_key_falls_back_to_stateless_shrincs_signature() {
		use crate::config::{P2mrSpendPath, ShrincsKeyState};
		use bdk_wallet::p2mr::verify_p2mr_input;
		use bdk_wallet::shrincs::{SignatureKind, STATELESS_SIGNATURE_SIZE};

		// register_fresh = false simulates a restored wallet with no local counter state.
		let (wallet, shrincs_pk, _) = new_p2mr_test_wallet(false, P2mrSpendPath::Shrincs, 4);
		assert_eq!(wallet.shrincs_key_state(), Ok(Some(ShrincsKeyState::Stateless)));

		let coin = fund_wallet(&wallet, 200_000, 1);
		let dest = wallet.get_new_address().unwrap();
		wallet
			.send_to_address(
				&dest,
				OnchainSendAmount::ExactRetainingReserve {
					amount_sats: 50_000,
					cur_anchor_reserve_sats: 0,
				},
				Some(FeeRate::from_sat_per_kwu(253)),
				Some(vec![coin]),
			)
			.unwrap();
		let tx = wallet.broadcaster.get_broadcast_queue().await.try_recv().unwrap().remove(0);
		let prevouts = prevouts_for_tx(&wallet, &tx);
		let spend = verify_p2mr_input(&tx, 0, &prevouts).expect("stateless SHRINCS spend verifies");
		assert_eq!(spend.shrincs_signatures.len(), 1);
		assert_eq!(spend.shrincs_signatures[0].0, shrincs_pk);
		assert_eq!(spend.shrincs_signatures[0].1, SignatureKind::Stateless);
		let sig_len = tx.input[0].witness.iter().next().unwrap().len();
		assert_eq!(sig_len, STATELESS_SIGNATURE_SIZE);
		assert_eq!(wallet.shrincs_key_state(), Ok(Some(ShrincsKeyState::Stateless)));
	}

	#[test]
	fn p2mr_channel_funding_transaction_retains_reserve_and_verifies() {
		use crate::config::{P2mrSpendPath, ShrincsKeyState};
		use bdk_wallet::p2mr::verify_p2mr_input;
		use bdk_wallet::shrincs::counter_of;

		let (wallet, _, structure) = new_p2mr_test_wallet(true, P2mrSpendPath::Shrincs, 4);
		let coin = fund_wallet(&wallet, 200_000, 1);

		let channel_id = 42u128;
		let funded = check_funds(&wallet, channel_id, 100_000, 0, 25_000, Some(&[coin])).unwrap();
		assert_eq!(funded, 100_000);

		let funding_script = channel_funding_script();
		let tx = wallet
			.create_funding_transaction(
				funding_script.clone(),
				Amount::from_sat(100_000),
				channel_id,
				LockTime::ZERO,
			)
			.unwrap();

		let prevouts = prevouts_for_tx(&wallet, &tx);
		let spend =
			verify_p2mr_input(&tx, 0, &prevouts).expect("P2MR channel funding spend verifies");
		assert_eq!(spend.shrincs_signatures.len(), 1);
		assert_eq!(counter_of(structure, spend.shrincs_signatures[0].1), Some(0));
		assert_eq!(
			wallet.shrincs_key_state(),
			Ok(Some(ShrincsKeyState::Stateful { next_counter: 1, remaining: 15 }))
		);

		// Funding output is 100,000 sats and change output retains at least the 25,000 sat reserve.
		let funding_out = tx.output.iter().find(|o| o.script_pubkey == funding_script).unwrap();
		assert_eq!(funding_out.value.to_sat(), 100_000);
		let change_out = tx.output.iter().find(|o| o.script_pubkey != funding_script).unwrap();
		assert!(change_out.value.to_sat() >= 25_000);
		assert!(bdk_wallet::p2mr::is_p2mr(&change_out.script_pubkey));
	}

	#[tokio::test]
	async fn p2mr_hybrid_double_bagged_spends_require_both_ecc_and_shrincs() {
		use crate::config::{P2mrDescriptorPolicy, P2mrSpendPath, ShrincsKeyState};
		use bdk_wallet::p2mr::verify_p2mr_input;
		use bdk_wallet::shrincs::{counter_of, SignatureKind, STATELESS_SIGNATURE_SIZE};

		// 1. Stateful double-bagged hybrid wallet: single-leaf multi_mr(2, ecc, shrincs).
		let (wallet, shrincs_pk, structure) = new_p2mr_test_wallet_with_policy(
			P2mrDescriptorPolicy::Hybrid,
			true,
			P2mrSpendPath::Hybrid,
			4,
		);
		assert_eq!(wallet.p2mr_spend_path(), Some(P2mrSpendPath::Hybrid));
		// Single-leaf hybrid rejects switching to ECC-only or SHRINCS-only.
		assert!(wallet.set_p2mr_spend_path(P2mrSpendPath::Ecc).is_err());
		assert!(wallet.set_p2mr_spend_path(P2mrSpendPath::Shrincs).is_err());
		assert!(wallet.set_p2mr_spend_path(P2mrSpendPath::Hybrid).is_ok());

		let addr1 = wallet.get_new_address().unwrap();
		let addr2 = wallet.get_new_address().unwrap();
		assert_ne!(addr1, addr2);
		assert!(addr1.to_string().starts_with("bcrt1z"));

		let coin = fund_wallet(&wallet, 200_000, 1);
		wallet
			.send_to_address(
				&addr2,
				OnchainSendAmount::ExactRetainingReserve {
					amount_sats: 50_000,
					cur_anchor_reserve_sats: 0,
				},
				Some(FeeRate::from_sat_per_kwu(253)),
				Some(vec![coin]),
			)
			.unwrap();
		let tx = wallet.broadcaster.get_broadcast_queue().await.try_recv().unwrap().remove(0);
		let prevouts = prevouts_for_tx(&wallet, &tx);
		let spend =
			verify_p2mr_input(&tx, 0, &prevouts).expect("double-bagged hybrid spend verifies");
		// Single-leaf control block is 1 byte (0xc3, leaf version 0xc2 | 1, depth 0), and witness has 4 items:
		// [shrincs_sig, ecc_sig, leaf_script, control_block].
		let witness_items: Vec<&[u8]> = tx.input[0].witness.iter().collect();
		assert_eq!(witness_items.len(), 4);
		assert_eq!(witness_items[1].len(), 64); // BIP 340 Schnorr signature
		assert_eq!(witness_items[3], &[0xc3]); // single-leaf 0xc2 P2MR control block (no sibling leaves)
		assert_eq!(spend.shrincs_signatures.len(), 1);
		assert_eq!(spend.shrincs_signatures[0].0, shrincs_pk);
		assert_eq!(counter_of(structure, spend.shrincs_signatures[0].1), Some(0));
		assert_eq!(
			wallet.shrincs_key_state(),
			Ok(Some(ShrincsKeyState::Stateful { next_counter: 1, remaining: 15 }))
		);

		// 2. Restored double-bagged hybrid wallet (no local state): uses 64B ECC + 5,777B stateless SHRINCS.
		let (restored, restored_pk, _) = new_p2mr_test_wallet_with_policy(
			P2mrDescriptorPolicy::Hybrid,
			false,
			P2mrSpendPath::Hybrid,
			4,
		);
		let coin_r = fund_wallet(&restored, 200_000, 1);
		let dest_r = restored.get_new_address().unwrap();
		restored
			.send_to_address(
				&dest_r,
				OnchainSendAmount::ExactRetainingReserve {
					amount_sats: 50_000,
					cur_anchor_reserve_sats: 0,
				},
				Some(FeeRate::from_sat_per_kwu(253)),
				Some(vec![coin_r]),
			)
			.unwrap();
		let tx_r = restored.broadcaster.get_broadcast_queue().await.try_recv().unwrap().remove(0);
		let prevouts_r = prevouts_for_tx(&restored, &tx_r);
		let spend_r =
			verify_p2mr_input(&tx_r, 0, &prevouts_r).expect("stateless hybrid spend verifies");
		let witness_r: Vec<&[u8]> = tx_r.input[0].witness.iter().collect();
		assert_eq!(witness_r.len(), 4);
		assert_eq!(witness_r[0].len(), STATELESS_SIGNATURE_SIZE);
		assert_eq!(witness_r[1].len(), 64);
		assert_eq!(witness_r[3], &[0xc3]);
		assert_eq!(spend_r.shrincs_signatures.len(), 1);
		assert_eq!(spend_r.shrincs_signatures[0].0, restored_pk);
		assert_eq!(spend_r.shrincs_signatures[0].1, SignatureKind::Stateless);
	}

	#[tokio::test]
	async fn p2mr_hashstone_three_leaf_spends_ecc_p521_and_shrincs() {
		use crate::config::{P2mrDescriptorPolicy, P2mrSpendPath, ShrincsKeyState};
		use bdk_wallet::p2mr::{verify_p2mr_input, P521_DRAFT, P521_SIGNATURE_SIZE};
		use bdk_wallet::shrincs::counter_of;

		// Hashstone BIP (bip-p521-schnorr) locks P-521 to libp521/v4 (132-byte signatures).
		assert_eq!(P521_DRAFT, 4);

		let (wallet, shrincs_pk, structure) = new_p2mr_test_wallet_with_policy(
			P2mrDescriptorPolicy::HashstoneThreeLeaf,
			true,
			P2mrSpendPath::Ecc,
			4,
		);
		assert_eq!(wallet.p2mr_spend_path(), Some(P2mrSpendPath::Ecc));
		assert!(wallet.set_p2mr_spend_path(P2mrSpendPath::Hybrid).is_err());

		let coin1 = fund_wallet(&wallet, 100_000, 1);
		let coin2 = fund_wallet(&wallet, 100_000, 2);
		let coin3 = fund_wallet(&wallet, 100_000, 3);
		let dest = wallet.get_new_address().unwrap();
		assert!(dest.to_string().starts_with("bcrt1z"));

		// 1. ECC leaf spend (depth 1 control block: 1 + 32 = 33 bytes).
		wallet
			.send_to_address(
				&dest,
				OnchainSendAmount::ExactRetainingReserve {
					amount_sats: 50_000,
					cur_anchor_reserve_sats: 0,
				},
				Some(FeeRate::from_sat_per_kwu(253)),
				Some(vec![coin1]),
			)
			.unwrap();
		let tx1 = wallet.broadcaster.get_broadcast_queue().await.try_recv().unwrap().remove(0);
		let prevouts1 = prevouts_for_tx(&wallet, &tx1);
		let spend1 = verify_p2mr_input(&tx1, 0, &prevouts1).expect("ECC leaf verifies");
		assert!(spend1.shrincs_signatures.is_empty());
		let wit1: Vec<&[u8]> = tx1.input[0].witness.iter().collect();
		assert_eq!(wit1[0].len(), 64);
		assert_eq!(wit1[2].len(), 1 + 32);

		// 2. P-521 leaf spend (depth 2 control block: 1 + 64 = 65 bytes; 132B draft 4 sig).
		wallet.set_p2mr_spend_path(P2mrSpendPath::P521).unwrap();
		wallet
			.send_to_address(
				&dest,
				OnchainSendAmount::ExactRetainingReserve {
					amount_sats: 50_000,
					cur_anchor_reserve_sats: 0,
				},
				Some(FeeRate::from_sat_per_kwu(253)),
				Some(vec![coin2]),
			)
			.unwrap();
		let tx2 = wallet.broadcaster.get_broadcast_queue().await.try_recv().unwrap().remove(0);
		let prevouts2 = prevouts_for_tx(&wallet, &tx2);
		let spend2 = verify_p2mr_input(&tx2, 0, &prevouts2).expect("P-521 leaf verifies");
		assert!(spend2.shrincs_signatures.is_empty());
		let wit2: Vec<&[u8]> = tx2.input[0].witness.iter().collect();
		assert_eq!(wit2[0].len(), P521_SIGNATURE_SIZE);
		assert_eq!(wit2[2].len(), 1 + 64);
		assert_eq!(
			wallet.shrincs_key_state(),
			Ok(Some(ShrincsKeyState::Stateful { next_counter: 0, remaining: 16 }))
		);

		// 3. SHRINCS leaf spend (depth 2 control block, consumes counter 0).
		wallet.set_p2mr_spend_path(P2mrSpendPath::Shrincs).unwrap();
		wallet
			.send_to_address(
				&dest,
				OnchainSendAmount::ExactRetainingReserve {
					amount_sats: 50_000,
					cur_anchor_reserve_sats: 0,
				},
				Some(FeeRate::from_sat_per_kwu(253)),
				Some(vec![coin3]),
			)
			.unwrap();
		let tx3 = wallet.broadcaster.get_broadcast_queue().await.try_recv().unwrap().remove(0);
		let prevouts3 = prevouts_for_tx(&wallet, &tx3);
		let spend3 = verify_p2mr_input(&tx3, 0, &prevouts3).expect("SHRINCS leaf verifies");
		assert_eq!(spend3.shrincs_signatures.len(), 1);
		assert_eq!(spend3.shrincs_signatures[0].0, shrincs_pk);
		assert_eq!(counter_of(structure, spend3.shrincs_signatures[0].1), Some(0));
		assert_eq!(
			wallet.shrincs_key_state(),
			Ok(Some(ShrincsKeyState::Stateful { next_counter: 1, remaining: 15 }))
		);
	}

	#[tokio::test]
	async fn p2mr_triple_bagged_spends_all_three_keys_and_verifies() {
		use crate::config::{P2mrDescriptorPolicy, P2mrSpendPath, ShrincsKeyState};
		use bdk_wallet::p2mr::{verify_p2mr_input, P521_SIGNATURE_SIZE};
		use bdk_wallet::shrincs::counter_of;

		let (wallet, shrincs_pk, structure) = new_p2mr_test_wallet_with_policy(
			P2mrDescriptorPolicy::TripleBagged,
			true,
			P2mrSpendPath::TripleBagged,
			4,
		);
		assert_eq!(wallet.p2mr_spend_path(), Some(P2mrSpendPath::TripleBagged));
		assert!(wallet.set_p2mr_spend_path(P2mrSpendPath::Ecc).is_err());

		let coin = fund_wallet(&wallet, 100_000, 1);
		let dest = wallet.get_new_address().unwrap();
		assert!(dest.to_string().starts_with("bcrt1z"));

		wallet
			.send_to_address(
				&dest,
				OnchainSendAmount::ExactRetainingReserve {
					amount_sats: 50_000,
					cur_anchor_reserve_sats: 0,
				},
				Some(FeeRate::from_sat_per_kwu(253)),
				Some(vec![coin]),
			)
			.unwrap();
		let tx = wallet.broadcaster.get_broadcast_queue().await.try_recv().unwrap().remove(0);
		let prevouts = prevouts_for_tx(&wallet, &tx);
		let spend = verify_p2mr_input(&tx, 0, &prevouts).expect("triple-bagged 3-of-3 verifies");
		assert_eq!(spend.shrincs_signatures.len(), 1);
		assert_eq!(spend.shrincs_signatures[0].0, shrincs_pk);
		assert_eq!(counter_of(structure, spend.shrincs_signatures[0].1), Some(0));

		// Single-leaf 3-of-3 witness: [shrincs_sig, p521_sig, secp_sig, script, 0xc3].
		let witness: Vec<&[u8]> = tx.input[0].witness.iter().collect();
		assert_eq!(witness.len(), 5);
		assert_eq!(witness[1].len(), P521_SIGNATURE_SIZE);
		assert_eq!(witness[2].len(), 64);
		assert_eq!(witness[4], &[0xc3]);
		assert_eq!(
			wallet.shrincs_key_state(),
			Ok(Some(ShrincsKeyState::Stateful { next_counter: 1, remaining: 15 }))
		);
	}

	#[tokio::test]
	async fn p2mr_double_protection_spends_cheapest_and_shrincs() {
		use crate::config::{P2mrDescriptorPolicy, P2mrSpendPath, ShrincsKeyState};
		use bdk_wallet::p2mr::{verify_p2mr_input, P521_SIGNATURE_SIZE};
		use bdk_wallet::shrincs::counter_of;

		let (wallet, shrincs_pk, structure) = new_p2mr_test_wallet_with_policy(
			P2mrDescriptorPolicy::DoubleProtection,
			true,
			P2mrSpendPath::Ecc,
			4,
		);
		assert_eq!(wallet.p2mr_spend_path(), Some(P2mrSpendPath::Ecc));
		assert!(wallet.set_p2mr_spend_path(P2mrSpendPath::Hybrid).is_err());

		// 1. Cheapest spend uses the composite (secp256k1 + P-521) leaf without touching SHRINCS state.
		let coin1 = fund_wallet(&wallet, 100_000, 1);
		let dest = wallet.get_new_address().unwrap();
		assert!(dest.to_string().starts_with("bcrt1z"));

		wallet
			.send_to_address(
				&dest,
				OnchainSendAmount::ExactRetainingReserve {
					amount_sats: 50_000,
					cur_anchor_reserve_sats: 0,
				},
				Some(FeeRate::from_sat_per_kwu(253)),
				Some(vec![coin1]),
			)
			.unwrap();
		let tx1 = wallet.broadcaster.get_broadcast_queue().await.try_recv().unwrap().remove(0);
		let prevouts1 = prevouts_for_tx(&wallet, &tx1);
		let spend1 = verify_p2mr_input(&tx1, 0, &prevouts1)
			.expect("double-protection composite (secp256k1 + P-521) leaf verifies");
		assert!(spend1.shrincs_signatures.is_empty());
		// Depth-1 composite 2-of-2 witness: [p521_sig, secp_sig, script, control_block(33 B)].
		let wit1: Vec<&[u8]> = tx1.input[0].witness.iter().collect();
		assert_eq!(wit1.len(), 4);
		assert_eq!(wit1[0].len(), P521_SIGNATURE_SIZE);
		assert_eq!(wit1[1].len(), 64);
		assert_eq!(wit1[3].len(), 33);
		assert_eq!(
			wallet.shrincs_key_state(),
			Ok(Some(ShrincsKeyState::Stateful { next_counter: 0, remaining: 16 }))
		);

		// 2. Switching to Quantum-safe (SHRINCS) uses the independent SHRINCS leaf and consumes counter #0.
		wallet.set_p2mr_spend_path(P2mrSpendPath::Shrincs).unwrap();
		let coin2 = fund_wallet(&wallet, 100_000, 2);
		wallet
			.send_to_address(
				&dest,
				OnchainSendAmount::ExactRetainingReserve {
					amount_sats: 50_000,
					cur_anchor_reserve_sats: 0,
				},
				Some(FeeRate::from_sat_per_kwu(253)),
				Some(vec![coin2]),
			)
			.unwrap();
		let tx2 = wallet.broadcaster.get_broadcast_queue().await.try_recv().unwrap().remove(0);
		let prevouts2 = prevouts_for_tx(&wallet, &tx2);
		let spend2 = verify_p2mr_input(&tx2, 0, &prevouts2)
			.expect("double-protection SHRINCS fallback leaf verifies");
		assert_eq!(spend2.shrincs_signatures.len(), 1);
		assert_eq!(spend2.shrincs_signatures[0].0, shrincs_pk);
		assert_eq!(counter_of(structure, spend2.shrincs_signatures[0].1), Some(0));
		assert_eq!(
			wallet.shrincs_key_state(),
			Ok(Some(ShrincsKeyState::Stateful { next_counter: 1, remaining: 15 }))
		);
	}

	#[tokio::test]
	async fn p2mr_single_protection_spends_ecc_p521_rescue_and_shrincs() {
		use crate::config::{P2mrDescriptorPolicy, P2mrSpendPath, ShrincsKeyState};
		use bdk_wallet::p2mr::{is_ecc_and_p521_leaf, verify_p2mr_input, P521_SIGNATURE_SIZE};
		use bdk_wallet::shrincs::counter_of;

		let (wallet, shrincs_pk, structure) = new_p2mr_test_wallet_with_policy(
			P2mrDescriptorPolicy::SingleProtection,
			true,
			P2mrSpendPath::Ecc,
			4,
		);
		assert_eq!(wallet.p2mr_spend_path(), Some(P2mrSpendPath::Ecc));
		assert!(wallet.set_p2mr_spend_path(P2mrSpendPath::Hybrid).is_err());

		let dest = wallet.get_new_address().unwrap();
		assert!(dest.to_string().starts_with("bcrt1z"));

		// 1. Everyday spend uses depth-1 secp256k1-only leaf without touching SHRINCS state.
		let coin1 = fund_wallet(&wallet, 100_000, 1);
		wallet
			.send_to_address(
				&dest,
				OnchainSendAmount::ExactRetainingReserve {
					amount_sats: 50_000,
					cur_anchor_reserve_sats: 0,
				},
				Some(FeeRate::from_sat_per_kwu(253)),
				Some(vec![coin1]),
			)
			.unwrap();
		let tx1 = wallet.broadcaster.get_broadcast_queue().await.try_recv().unwrap().remove(0);
		let prevouts1 = prevouts_for_tx(&wallet, &tx1);
		let spend1 = verify_p2mr_input(&tx1, 0, &prevouts1)
			.expect("single-protection secp256k1 leaf verifies");
		assert_eq!(spend1.leaf.keys().len(), 1);
		assert!(spend1.leaf.keys()[0].secp256k1().is_some());
		let wit1: Vec<&[u8]> = tx1.input[0].witness.iter().collect();
		assert_eq!(wit1.len(), 3);
		assert_eq!(wit1[0].len(), 64);
		assert_eq!(wit1[2].len(), 33);

		// 2. Middle fallback rescue uses depth-2 composite (secp256k1 + P-521) leaf without SHRINCS.
		wallet.set_p2mr_spend_path(P2mrSpendPath::P521).unwrap();
		let coin2 = fund_wallet(&wallet, 100_000, 2);
		wallet
			.send_to_address(
				&dest,
				OnchainSendAmount::ExactRetainingReserve {
					amount_sats: 50_000,
					cur_anchor_reserve_sats: 0,
				},
				Some(FeeRate::from_sat_per_kwu(253)),
				Some(vec![coin2]),
			)
			.unwrap();
		let tx2 = wallet.broadcaster.get_broadcast_queue().await.try_recv().unwrap().remove(0);
		let prevouts2 = prevouts_for_tx(&wallet, &tx2);
		let spend2 = verify_p2mr_input(&tx2, 0, &prevouts2)
			.expect("single-protection secp256k1 + P-521 rescue leaf verifies");
		assert!(is_ecc_and_p521_leaf(&spend2.leaf));
		assert!(spend2.shrincs_signatures.is_empty());
		// Depth-2 composite 2-of-2 witness: [p521_sig, secp_sig, script, control_block(65 B)].
		let wit2: Vec<&[u8]> = tx2.input[0].witness.iter().collect();
		assert_eq!(wit2.len(), 4);
		assert_eq!(wit2[0].len(), P521_SIGNATURE_SIZE);
		assert_eq!(wit2[1].len(), 64);
		assert_eq!(wit2[3].len(), 65);
		assert_eq!(
			wallet.shrincs_key_state(),
			Ok(Some(ShrincsKeyState::Stateful { next_counter: 0, remaining: 16 }))
		);

		// 3. Quantum emergency uses depth-2 SHRINCS leaf and consumes stateful counter #0.
		wallet.set_p2mr_spend_path(P2mrSpendPath::Shrincs).unwrap();
		let coin3 = fund_wallet(&wallet, 100_000, 3);
		wallet
			.send_to_address(
				&dest,
				OnchainSendAmount::ExactRetainingReserve {
					amount_sats: 50_000,
					cur_anchor_reserve_sats: 0,
				},
				Some(FeeRate::from_sat_per_kwu(253)),
				Some(vec![coin3]),
			)
			.unwrap();
		let tx3 = wallet.broadcaster.get_broadcast_queue().await.try_recv().unwrap().remove(0);
		let prevouts3 = prevouts_for_tx(&wallet, &tx3);
		let spend3 = verify_p2mr_input(&tx3, 0, &prevouts3)
			.expect("single-protection SHRINCS leaf verifies");
		assert_eq!(spend3.shrincs_signatures.len(), 1);
		assert_eq!(spend3.shrincs_signatures[0].0, shrincs_pk);
		assert_eq!(counter_of(structure, spend3.shrincs_signatures[0].1), Some(0));
		assert_eq!(
			wallet.shrincs_key_state(),
			Ok(Some(ShrincsKeyState::Stateful { next_counter: 1, remaining: 15 }))
		);
	}

	#[tokio::test]
	async fn p2mr_sweep_all_rejects_multi_subwallet_without_broadcasting() {
		use crate::config::{P2mrDescriptorPolicy, P2mrSpendPath};

		let mut parent = new_test_wallet();
		let (sub1_raw, _, _) = new_p2mr_test_wallet_with_policy(
			P2mrDescriptorPolicy::DoubleProtection,
			true,
			P2mrSpendPath::Ecc,
			4,
		);
		let (sub2_raw, _, _) = new_p2mr_test_wallet_with_policy(
			P2mrDescriptorPolicy::SingleProtection,
			true,
			P2mrSpendPath::Ecc,
			4,
		);
		let sub1 = Arc::new(sub1_raw);
		let sub2 = Arc::new(sub2_raw);
		parent.set_p2mr_double_protection_subwallet(Arc::clone(&sub1));
		parent.set_p2mr_lowest_fee_subwallet(Arc::clone(&sub2));

		let coin1 = fund_wallet(&sub1, 90_000, 1);
		let coin2 = fund_wallet(&sub2, 110_000, 2);
		assert_eq!(parent.get_balances(0).unwrap(), (200_000, 200_000));

		let external_wallet = new_test_wallet();
		let dest = external_wallet.get_new_address().unwrap();
		let fee_rate = Some(FeeRate::from_sat_per_kwu(253));

		// 1. Sweeping across two funded P2MR subwallets MUST fail before broadcasting anything.
		assert_eq!(
			parent.send_to_address(&dest, OnchainSendAmount::AllDrainingReserve, fee_rate, None),
			Err(Error::OnchainTxCreationFailed)
		);
		assert_eq!(
			parent.send_to_address(
				&dest,
				OnchainSendAmount::AllRetainingReserve { cur_anchor_reserve_sats: 0 },
				fee_rate,
				None,
			),
			Err(Error::OnchainTxCreationFailed)
		);
		assert!(parent.broadcaster.get_broadcast_queue().await.try_recv().is_err());
		assert!(sub1.broadcaster.get_broadcast_queue().await.try_recv().is_err());
		assert!(sub2.broadcaster.get_broadcast_queue().await.try_recv().is_err());

		// 2. Explicit coin-control sweep of sub1 succeeds and spends only coin1.
		parent
			.send_to_address(
				&dest,
				OnchainSendAmount::AllDrainingReserve,
				fee_rate,
				Some(vec![coin1]),
			)
			.unwrap();
		let tx1 = sub1.broadcaster.get_broadcast_queue().await.try_recv().unwrap().remove(0);
		assert_eq!(tx1.input.len(), 1);
		assert_eq!(tx1.input[0].previous_output, coin1);
		assert!(sub2.broadcaster.get_broadcast_queue().await.try_recv().is_err());

		// Observe tx1 in sub1's wallet so sub1 is now empty and only sub2 holds funds.
		sub1.inner.lock().unwrap().apply_unconfirmed_txs([(tx1, 1_000)]);
		assert_eq!(parent.get_balances(0).unwrap(), (110_000, 110_000));

		// 3. Once only sub2 remains funded, send_all without coin control sweeps sub2 cleanly.
		parent
			.send_to_address(&dest, OnchainSendAmount::AllDrainingReserve, fee_rate, None)
			.unwrap();
		let tx2 = sub2.broadcaster.get_broadcast_queue().await.try_recv().unwrap().remove(0);
		assert_eq!(tx2.input.len(), 1);
		assert_eq!(tx2.input[0].previous_output, coin2);
		sub2.inner.lock().unwrap().apply_unconfirmed_txs([(tx2, 1_001)]);
		assert_eq!(parent.get_balances(0).unwrap(), (0, 0));

		// 4. Sweeping across classical SegWit primary wallet + a funded P2MR subwallet also fails
		//    before broadcasting anything.
		let _coin_segwit = fund_wallet(&parent, 80_000, 3);
		let _coin_p2mr = fund_wallet(&sub1, 70_000, 4);
		assert_eq!(
			parent.send_to_address(&dest, OnchainSendAmount::AllDrainingReserve, fee_rate, None),
			Err(Error::OnchainTxCreationFailed)
		);
		assert!(parent.broadcaster.get_broadcast_queue().await.try_recv().is_err());
		assert!(sub1.broadcaster.get_broadcast_queue().await.try_recv().is_err());
	}
}
