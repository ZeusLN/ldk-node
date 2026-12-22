// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::HashSet;
use std::future::Future;
use std::ops::Deref;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use bdk_chain::spk_client::{FullScanRequest, SyncRequest};
use bdk_wallet::descriptor::ExtendedDescriptor;
#[allow(deprecated)]
use bdk_wallet::SignOptions;
use bdk_wallet::{KeychainKind, LocalOutput, PersistedWallet, TxBuilder, Update};
use bitcoin::address::NetworkUnchecked;
use bitcoin::blockdata::constants::WITNESS_SCALE_FACTOR;
use bitcoin::blockdata::locktime::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::psbt::{self, Psbt};
use bitcoin::secp256k1::ecdh::SharedSecret;
use bitcoin::secp256k1::ecdsa::{RecoverableSignature, Signature};
use bitcoin::secp256k1::{All, PublicKey, Scalar, Secp256k1, SecretKey};
use bitcoin::{
	Address, Amount, FeeRate, OutPoint, ScriptBuf, Transaction, TxOut, Txid, WPubkeyHash, Weight,
	WitnessProgram, WitnessVersion,
};
use lightning::chain::chaininterface::BroadcasterInterface;
use lightning::chain::channelmonitor::ANTI_REORG_DELAY;
use lightning::chain::{BestBlock, Listen};
use lightning::events::bump_transaction::{Input, Utxo, WalletSource};
use lightning::ln::channelmanager::PaymentId;
use lightning::ln::funding::FundingTxInput;
use lightning::ln::inbound_payment::ExpandedKey;
use lightning::ln::msgs::UnsignedGossipMessage;
use lightning::ln::script::ShutdownScript;
use lightning::sign::{
	ChangeDestinationSource, EntropySource, InMemorySigner, KeysManager, NodeSigner, OutputSpender,
	PeerStorageKey, Recipient, SignerProvider, SpendableOutputDescriptor,
};
use lightning::util::message_signing;
use lightning_invoice::RawBolt11Invoice;
use persist::KVStoreWalletPersister;
use reserved::{PendingFunding, ReservedOutpoints};

use crate::config::Config;
use crate::fee_estimator::{
	ConfirmationTarget, FeeEstimator, OnchainFeeEstimator, DUST_LIMIT_SATS, P2WPKH_INPUT_WEIGHT,
	P2WPKH_OUTPUT_WEIGHT,
};
use crate::logger::{log_debug, log_error, log_info, log_trace, LdkLogger, Logger};
use crate::payment::store::{ConfirmationStatus, PaymentDetailsUpdate};
use crate::payment::{PaymentDetails, PaymentDirection, PaymentStatus};
use crate::types::{Broadcaster, PaymentStore};
use crate::{Error, FundingAmount};

pub(crate) enum OnchainSendAmount {
	ExactRetainingReserve { amount_sats: u64, cur_anchor_reserve_sats: u64 },
	AllRetainingReserve { cur_anchor_reserve_sats: u64 },
	AllDrainingReserve,
}

pub(crate) mod persist;
mod reserved;
pub(crate) mod ser;

pub(crate) struct Wallet {
	// A BDK on-chain wallet.
	inner: Mutex<PersistedWallet<KVStoreWalletPersister>>,
	persister: Mutex<KVStoreWalletPersister>,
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
	pub(crate) inputs: Vec<FundingTxInput>,
	/// What they hold together.
	pub(crate) inputs_sats: u64,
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
		wallet: bdk_wallet::PersistedWallet<KVStoreWalletPersister>,
		wallet_persister: KVStoreWalletPersister, broadcaster: Arc<Broadcaster>,
		fee_estimator: Arc<OnchainFeeEstimator>, payment_store: Arc<PaymentStore>,
		config: Arc<Config>, logger: Arc<Logger>,
	) -> Self {
		let inner = Mutex::new(wallet);
		let persister = Mutex::new(wallet_persister);
		let reserved_outpoints = Mutex::new(ReservedOutpoints::default());
		Self {
			inner,
			persister,
			broadcaster,
			fee_estimator,
			payment_store,
			config,
			logger,
			reserved_outpoints,
		}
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
		self.inner
			.lock()
			.unwrap()
			.transactions()
			.filter(|t| t.chain_position.is_unconfirmed())
			.map(|t| t.tx_node.txid)
			.collect()
	}

	pub(crate) fn current_best_block(&self) -> BestBlock {
		let checkpoint = self.inner.lock().unwrap().latest_checkpoint();
		BestBlock { block_hash: checkpoint.hash(), height: checkpoint.height() }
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
				drop(locked_persister);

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
		let mut locked_wallet = self.inner.lock().unwrap();
		locked_wallet.apply_unconfirmed_txs(unconfirmed_txs);
		locked_wallet.apply_evicted_txs(evicted_txids);

		let mut locked_persister = self.persister.lock().unwrap();
		locked_wallet.persist(&mut locked_persister).map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			Error::PersistenceFailed
		})?;
		drop(locked_persister);

		self.update_payment_store(&mut *locked_wallet).map_err(|e| {
			log_error!(self.logger, "Failed to update payment store: {}", e);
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
		let mut canonical_txids = HashSet::new();
		for wtx in locked_wallet.transactions() {
			let id = PaymentId(wtx.tx_node.txid.to_byte_array());
			let txid = wtx.tx_node.txid;
			canonical_txids.insert(txid);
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

		// Reconcile pending on-chain payments that are no longer canonical in BDK
		// (e.g. replaced via RBF or evicted from the mempool). Deeply confirmed
		// `Succeeded` records are left untouched; if a replaced tx later mines in
		// a reorg, the loop above restores it to `Confirmed`/`Succeeded`.
		let stale_onchain = self.payment_store.list_filter(|p| {
			p.status == PaymentStatus::Pending
				&& matches!(
					p.kind,
					crate::payment::PaymentKind::Onchain { txid, .. }
						if !canonical_txids.contains(&txid)
				)
		});
		for payment in stale_onchain {
			let mut update = PaymentDetailsUpdate::new(payment.id);
			update.status = Some(PaymentStatus::Failed);
			update.confirmation_status = Some(ConfirmationStatus::Unconfirmed);
			self.payment_store.update(&update)?;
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
	}

	/// Releases the outputs reserved for the funding transaction of the channel with
	/// `user_channel_id`, which closed, if it wasn't built yet.
	///
	/// One that was built stays reserved: it may have been broadcast without our wallet having
	/// seen it yet. If it wasn't, LDK discards it, see [`Self::release_discarded_funding`].
	pub(crate) fn release_pending_funding(&self, user_channel_id: u128) {
		self.reserved_outpoints.lock().unwrap().release_pending_funding(user_channel_id);
	}

	/// Releases the inputs of our funding transaction with `funding_txid`, which LDK discarded as
	/// its channel closed before it was broadcast.
	///
	/// LDK also discards the splice transactions of a channel that didn't lock, which releases
	/// nothing here: the inputs of a splice-in are released when it fails, or once our wallet sees
	/// them spent.
	pub(crate) fn release_discarded_funding(&self, funding_txid: Txid) {
		self.reserved_outpoints.lock().unwrap().release_built_funding(funding_txid);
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
				(fee_rate, None, funding_excluded_outpoints(&funds, fee_rate))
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

		match locked_wallet.sign(&mut psbt, SignOptions::default()) {
			Ok(finalized) => {
				if !finalized {
					return Err(Error::OnchainTxCreationFailed);
				}
			},
			Err(err) => {
				log_error!(self.logger, "Failed to create funding transaction: {}", err);
				return Err(err.into());
			},
		}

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
		// The funds are checked at this fee rate, and the funding transaction is built at it once
		// the channel is negotiated.
		let fee_rate = self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding);
		let total_anchor_reserve_sats =
			cur_anchor_reserve_sats.saturating_add(new_channel_reserve_sats);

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
		// Given UTXOs are spent as given, so nothing is left out of them.
		let excluded_outpoints = match utxos {
			Some(utxos) => {
				self.check_utxos_not_reserved(funds, utxos)?;
				Vec::new()
			},
			None => funding_excluded_outpoints(funds, fee_rate),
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
		let around_utxos = funds_around_utxos(funds, utxos.unwrap_or(&[]), fee_rate);
		let available_sats = around_utxos
			.rest_sats
			.saturating_add(around_utxos.given_sats)
			.saturating_sub(total_anchor_reserve_sats);

		// Each attempt lowers the amount by what the previous one lacked. As the fee barely
		// changes with it, the second attempt fits unless change appears or disappears.
		const MAX_ATTEMPTS: usize = 4;
		// What a change output costs at `fee_rate`, and the least it must hold to be created.
		let change_output_fee_sats =
			fee_rate.fee_wu(Weight::from_wu(P2WPKH_OUTPUT_WEIGHT)).map_or(u64::MAX, |f| f.to_sat());
		let change_script = dry_run_change_script();
		// Change counts toward the reserve only if it's worth spending at `fee_rate`.
		let min_change_sats = min_change_sats(fee_rate);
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
				None => fee_sats
					.to_sat()
					.saturating_sub(max_fee_at_rate_sats(&psbt.unsigned_tx, fee_rate)),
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
		tx_builder.add_recipient(output_script, amount).fee_rate(fee_rate).nlocktime(locktime);
		self.restrict_inputs(&mut tx_builder, utxos, excluded_outpoints)?;
		if dry_run {
			tx_builder.drain_to(dry_run_change_script());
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

	pub(crate) fn get_new_address(&self) -> Result<bitcoin::Address, Error> {
		let mut locked_wallet = self.inner.lock().unwrap();
		let mut locked_persister = self.persister.lock().unwrap();

		let address_info = locked_wallet.reveal_next_address(KeychainKind::External);
		locked_wallet.persist(&mut locked_persister).map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			Error::PersistenceFailed
		})?;
		Ok(address_info.address)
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
		let mut locked_wallet = self.inner.lock().unwrap();
		let mut locked_persister = self.persister.lock().unwrap();

		locked_wallet.cancel_tx(tx);
		locked_wallet.persist(&mut locked_persister).map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			Error::PersistenceFailed
		})?;

		Ok(())
	}

	pub(crate) fn get_balances(
		&self, total_anchor_channels_reserve_sats: u64,
	) -> Result<(u64, u64), Error> {
		let funds = self.read_funds(&self.inner.lock().unwrap());

		// Make sure `list_confirmed_utxos` returns at least one `Utxo` we could use to spend/bump
		// Anchors if we have any confirmed amounts.
		#[cfg(debug_assertions)]
		if funds.confirmed_sats != 0 {
			debug_assert!(
				self.confirmed_utxos(&funds).map_or(false, |v| !v.is_empty()),
				"Confirmed amounts should always be available for Anchor spending"
			);
		}

		Ok((funds.total_sats, funds.spendable_sats(total_anchor_channels_reserve_sats)))
	}

	/// Returns what we hold toward the anchor reserve of another channel, beyond
	/// `cur_anchor_reserve_sats`, that of our channels.
	///
	/// As for the channels we open, reserved outputs don't count, nor do outputs that cost more
	/// to spend than they hold at our [`ConfirmationTarget::ChannelFunding`] estimate, which
	/// couldn't pay for a fee-bump at that fee rate.
	pub(crate) fn get_funds_for_anchor_reserve_sats(&self, cur_anchor_reserve_sats: u64) -> u64 {
		let fee_rate = self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding);
		let funds = self.read_funds(&self.inner.lock().unwrap());
		funds_around_utxos(&funds, &[], fee_rate).rest_sats.saturating_sub(cur_anchor_reserve_sats)
	}

	pub(crate) fn list_utxos(&self) -> Result<Vec<crate::WalletUtxo>, Error> {
		let locked_wallet = self.inner.lock().unwrap();
		let network = self.config.network;
		let mut result = Vec::new();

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
			// What given UTXOs and the rest of our funds hold. Only the rest's outputs worth
			// spending at `fee_rate` cover the anchor reserve, as for opens and splice-ins.
			let around_utxos =
				utxos.as_deref().map(|utxos| funds_around_utxos(&funds, utxos, fee_rate));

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
						Some(ref around_utxos) => reserve_keep_back_sats(
							cur_anchor_reserve_sats,
							around_utxos.rest_sats,
							fee_rate,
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
							let change_sats = if is_economical_input(received, fee_rate) {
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

			match locked_wallet.sign(&mut psbt, SignOptions::default()) {
				Ok(finalized) => {
					if !finalized {
						return Err(Error::OnchainTxCreationFailed);
					}
				},
				Err(err) => {
					log_error!(self.logger, "Failed to create transaction: {}", err);
					return Err(err.into());
				},
			}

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

		self.broadcaster.broadcast_transactions(&[&tx]);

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
		debug_assert!(matches!(
			locked_wallet.public_descriptor(KeychainKind::External),
			ExtendedDescriptor::Wpkh(_)
		));
		debug_assert!(matches!(
			locked_wallet.public_descriptor(KeychainKind::Internal),
			ExtendedDescriptor::Wpkh(_)
		));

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
		tx_builder.drain_to(dry_run_change_script());
		tx_builder.fee_rate(fee_rate);
		tx_builder.exclude_unconfirmed();
		for outpoint in &funds.reserved {
			tx_builder.add_unspendable(*outpoint);
		}

		let (inputs, input_values_sats): (Vec<_>, Vec<_>) = tx_builder
			.finish()
			.map_err(|e| {
				log_error!(self.logger, "Failed to select confirmed UTXOs: {}", e);
				Error::from(e)
			})?
			.unsigned_tx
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
				FundingTxInput::new_p2wpkh(prevtx, vout).map(|input| (input, value_sats))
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
			economical_confirmed_sats,
		})
	}

	/// Releases `inputs`, selected for a splice-in of the channel with `user_channel_id` that
	/// wasn't started or failed.
	pub(crate) fn release_splice_in_inputs(&self, user_channel_id: u128, inputs: &[OutPoint]) {
		self.reserved_outpoints.lock().unwrap().release_splice_in(user_channel_id, inputs);
	}

	fn list_confirmed_utxos_inner(&self) -> Result<Vec<Utxo>, ()> {
		let funds = self.read_funds(&self.inner.lock().unwrap());
		self.confirmed_utxos(&funds)
	}

	/// Returns our confirmed outputs among `funds` for LDK to spend, such as to fee-bump an
	/// anchor channel's transactions. Reserved outputs aren't among them.
	fn confirmed_utxos(&self, funds: &Funds) -> Result<Vec<Utxo>, ()> {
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
		let locked_wallet = self.inner.lock().unwrap();

		let mut psbt = Psbt::from_unsigned_tx(unsigned_tx).map_err(|e| {
			log_error!(self.logger, "Failed to construct PSBT: {}", e);
		})?;
		for (i, txin) in psbt.unsigned_tx.input.iter().enumerate() {
			if let Some(utxo) = locked_wallet.get_utxo(txin.previous_output) {
				debug_assert!(!utxo.is_spent);
				psbt.inputs[i] = locked_wallet.get_psbt_input(utxo, None, true).map_err(|e| {
					log_error!(self.logger, "Failed to construct PSBT input: {}", e);
				})?;
			}
		}

		let mut sign_options = SignOptions::default();
		sign_options.trust_witness_utxo = true;

		match locked_wallet.sign(&mut psbt, sign_options) {
			Ok(finalized) => debug_assert!(!finalized),
			Err(e) => {
				log_error!(self.logger, "Failed to sign owned inputs: {}", e);
				return Err(());
			},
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
		let locked_wallet = self.inner.lock().unwrap();

		// While BDK populates both `witness_utxo` and `non_witness_utxo` fields, LDK does not. As
		// BDK by default doesn't trust the witness UTXO to account for the Segwit bug, we must
		// disable it here as otherwise we fail to sign.
		let mut sign_options = SignOptions::default();
		sign_options.trust_witness_utxo = true;

		match locked_wallet.sign(&mut psbt, sign_options) {
			Ok(_finalized) => {
				// BDK will fail to finalize for all LDK-provided inputs of the PSBT. Unfortunately
				// we can't check more fine grained if it succeeded for all the other inputs here,
				// so we just ignore the returned `finalized` bool.
			},
			Err(err) => {
				log_error!(self.logger, "Failed to sign transaction: {}", err);
				return Err(());
			},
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

	fn blocks_disconnected(&self, _fork_point_block: BestBlock) {
		// This is a no-op as we don't have to tell BDK about disconnections. According to the BDK
		// team, it's sufficient in case of a reorg to always connect blocks starting from the last
		// point of disagreement.
	}
}

impl WalletSource for Wallet {
	fn list_confirmed_utxos<'a>(
		&'a self,
	) -> Pin<Box<dyn Future<Output = Result<Vec<Utxo>, ()>> + Send + 'a>> {
		Box::pin(async move { self.list_confirmed_utxos_inner() })
	}

	fn get_change_script<'a>(
		&'a self,
	) -> Pin<Box<dyn Future<Output = Result<ScriptBuf, ()>> + Send + 'a>> {
		Box::pin(async move { self.get_change_script_inner() })
	}

	fn sign_psbt<'a>(
		&'a self, psbt: Psbt,
	) -> Pin<Box<dyn Future<Output = Result<Transaction, ()>> + Send + 'a>> {
		Box::pin(async move { self.sign_psbt_inner(psbt) })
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

	pub fn sign_message(&self, msg: &[u8]) -> String {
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
	) -> Pin<Box<dyn Future<Output = Result<ScriptBuf, ()>> + Send + 'a>> {
		let wallet = Arc::clone(&self.wallet);
		let logger = Arc::clone(&self.logger);
		Box::pin(async move {
			wallet
				.get_new_internal_address()
				.map_err(|e| {
					log_error!(logger, "Failed to retrieve new address from wallet: {}", e);
				})
				.map(|addr| addr.script_pubkey())
				.map_err(|_| ())
		})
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
fn funding_excluded_outpoints(funds: &Funds, fee_rate: FeeRate) -> Vec<OutPoint> {
	let unspendable = funds.unspent.iter().filter(|utxo| {
		is_untrusted_pending(utxo) || !is_economical_input(utxo.txout.value, fee_rate)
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
fn funds_around_utxos(funds: &Funds, utxos: &[OutPoint], fee_rate: FeeRate) -> FundsAroundUtxos {
	let unspent = &funds.unspent;
	let utxos: HashSet<&OutPoint> = utxos.iter().collect();
	let is_spendable = |utxo: &&LocalOutput| !is_untrusted_pending(utxo);
	let is_economical = |utxo: &&LocalOutput| is_economical_input(utxo.txout.value, fee_rate);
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

/// Returns the most a transaction spending our P2WPKH outputs pays at `fee_rate`: the fee for
/// its inputs and for the rest of it, each rounded up, as coin selection adds them up. A
/// transaction without a change output pays what's left of its inputs on top of this.
fn max_fee_at_rate_sats(unsigned_tx: &Transaction, fee_rate: FeeRate) -> u64 {
	let fee_sats =
		|weight: u64| fee_rate.fee_wu(Weight::from_wu(weight)).map_or(u64::MAX, |fee| fee.to_sat());
	let without_inputs = Transaction { input: Vec::new(), ..unsigned_tx.clone() };
	let inputs_fee_sats =
		(unsigned_tx.input.len() as u64).saturating_mul(fee_sats(P2WPKH_INPUT_WEIGHT));
	fee_sats(without_inputs.weight().to_wu()).saturating_add(inputs_fee_sats)
}

/// Returns the least change that counts toward the anchor reserve at `fee_rate`: an output we can
/// build that is worth more than spending it costs.
fn min_change_sats(fee_rate: FeeRate) -> u64 {
	let input_spend_sats =
		fee_rate.fee_wu(Weight::from_wu(P2WPKH_INPUT_WEIGHT)).map_or(u64::MAX, |f| f.to_sat());
	dry_run_change_script().minimal_non_dust().to_sat().max(input_spend_sats.saturating_add(1))
}

/// Returns what sending all of given UTXOs at `fee_rate` keeps back as change, so that it and
/// `rest_sats`, the rest of our funds, cover `reserve_sats`: nothing if the rest covers it, or
/// else what the rest lacks, and at least an output of its own that counts toward the reserve.
fn reserve_keep_back_sats(reserve_sats: u64, rest_sats: u64, fee_rate: FeeRate) -> u64 {
	match reserve_sats.saturating_sub(rest_sats) {
		0 => 0,
		shortfall_sats => {
			shortfall_sats.max(min_change_sats(fee_rate)).max(DUST_LIMIT_SATS.saturating_add(1))
		},
	}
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
	use lightning::events::bump_transaction::Input;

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
		let bdk_wallet = bdk_wallet::Wallet::create(EXTERNAL_DESCRIPTOR, INTERNAL_DESCRIPTOR)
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

	#[test]
	fn replaced_unconfirmed_onchain_tx_is_marked_failed() {
		use lightning::ln::channelmanager::PaymentId;

		use crate::payment::store::ConfirmationStatus;
		use crate::payment::{PaymentKind, PaymentStatus};

		let wallet = new_test_wallet();
		let script_pubkey = wallet.get_new_address().unwrap().script_pubkey();
		let shared_input = TxIn {
			previous_output: OutPoint { txid: Txid::from_byte_array([42; 32]), vout: 0 },
			..Default::default()
		};

		// 1. Observe old closing transaction unconfirmed.
		let old_tx = Transaction {
			version: Version::TWO,
			lock_time: LockTime::ZERO,
			input: vec![shared_input.clone()],
			output: vec![TxOut {
				value: Amount::from_sat(500_000),
				script_pubkey: script_pubkey.clone(),
			}],
		};
		let old_txid = old_tx.compute_txid();
		let mut tx_update = TxUpdate::default();
		tx_update.txs = vec![Arc::new(old_tx)];
		tx_update.seen_ats = [(old_txid, 1_000)].into();
		wallet.apply_update(Update { tx_update, ..Default::default() }).unwrap();

		let old_payment = wallet.payment_store.get(&PaymentId(old_txid.to_byte_array())).unwrap();
		assert_eq!(old_payment.status, PaymentStatus::Pending);
		assert_eq!(
			old_payment.kind,
			PaymentKind::Onchain { txid: old_txid, status: ConfirmationStatus::Unconfirmed }
		);

		// 2. Replacement closing transaction spends the same input and confirms.
		let new_tx = Transaction {
			version: Version::TWO,
			lock_time: LockTime::ZERO,
			input: vec![shared_input],
			output: vec![TxOut { value: Amount::from_sat(499_000), script_pubkey }],
		};
		let new_txid = new_tx.compute_txid();
		let conf_block = BlockId { height: 100, hash: BlockHash::from_byte_array([100; 32]) };
		let tip_block = BlockId { height: 137, hash: BlockHash::from_byte_array([137; 32]) };
		let chain = {
			let locked = wallet.inner.lock().unwrap();
			locked.latest_checkpoint().insert(conf_block).insert(tip_block)
		};
		let mut tx_update = TxUpdate::default();
		tx_update.txs = vec![Arc::new(new_tx)];
		tx_update.anchors =
			[(ConfirmationBlockTime { block_id: conf_block, confirmation_time: 2_000 }, new_txid)]
				.into();
		wallet
			.apply_update(Update { tx_update, chain: Some(chain), ..Default::default() })
			.unwrap();

		let old_payment = wallet.payment_store.get(&PaymentId(old_txid.to_byte_array())).unwrap();
		assert_eq!(old_payment.status, PaymentStatus::Failed);
		assert_eq!(
			old_payment.kind,
			PaymentKind::Onchain { txid: old_txid, status: ConfirmationStatus::Unconfirmed }
		);

		let new_payment = wallet.payment_store.get(&PaymentId(new_txid.to_byte_array())).unwrap();
		assert_eq!(new_payment.status, PaymentStatus::Succeeded);
		assert_eq!(
			new_payment.kind,
			PaymentKind::Onchain {
				txid: new_txid,
				status: ConfirmationStatus::Confirmed {
					block_hash: conf_block.hash,
					height: 100,
					timestamp: 2_000,
				},
			}
		);
	}

	#[test]
	fn evicted_unconfirmed_onchain_tx_is_marked_failed() {
		use lightning::ln::channelmanager::PaymentId;

		use crate::payment::PaymentStatus;

		let wallet = new_test_wallet();
		let script_pubkey = wallet.get_new_address().unwrap().script_pubkey();
		let tx = Transaction {
			version: Version::TWO,
			lock_time: LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint { txid: Txid::from_byte_array([99; 32]), vout: 0 },
				..Default::default()
			}],
			output: vec![TxOut { value: Amount::from_sat(100_000), script_pubkey }],
		};
		let txid = tx.compute_txid();
		let mut tx_update = TxUpdate::default();
		tx_update.txs = vec![Arc::new(tx)];
		tx_update.seen_ats = [(txid, 1_000)].into();
		wallet.apply_update(Update { tx_update, ..Default::default() }).unwrap();

		assert_eq!(
			wallet.payment_store.get(&PaymentId(txid.to_byte_array())).unwrap().status,
			PaymentStatus::Pending
		);

		wallet.apply_mempool_txs(vec![], vec![(txid, 2_000)]).unwrap();

		assert_eq!(
			wallet.payment_store.get(&PaymentId(txid.to_byte_array())).unwrap().status,
			PaymentStatus::Failed
		);
	}

	#[test]
	fn shallow_reorged_onchain_tx_resets_confirmation_status_and_marks_failed() {
		use lightning::ln::channelmanager::PaymentId;

		use crate::payment::store::ConfirmationStatus;
		use crate::payment::{PaymentKind, PaymentStatus};

		let wallet = new_test_wallet();
		let script_pubkey = wallet.get_new_address().unwrap().script_pubkey();
		let shared_input = TxIn {
			previous_output: OutPoint { txid: Txid::from_byte_array([55; 32]), vout: 0 },
			..Default::default()
		};

		// 1. Confirm old_tx at height 100 (1 conf < ANTI_REORG_DELAY -> still Pending).
		let old_tx = Transaction {
			version: Version::TWO,
			lock_time: LockTime::ZERO,
			input: vec![shared_input.clone()],
			output: vec![TxOut {
				value: Amount::from_sat(300_000),
				script_pubkey: script_pubkey.clone(),
			}],
		};
		let old_txid = old_tx.compute_txid();
		let base_block = BlockId { height: 99, hash: BlockHash::from_byte_array([99; 32]) };
		let old_block = BlockId { height: 100, hash: BlockHash::from_byte_array([100; 32]) };
		let chain_a = {
			let locked = wallet.inner.lock().unwrap();
			locked.latest_checkpoint().insert(base_block).insert(old_block)
		};
		let mut tx_update = TxUpdate::default();
		tx_update.txs = vec![Arc::new(old_tx)];
		tx_update.anchors =
			[(ConfirmationBlockTime { block_id: old_block, confirmation_time: 1_000 }, old_txid)]
				.into();
		wallet
			.apply_update(Update { tx_update, chain: Some(chain_a), ..Default::default() })
			.unwrap();

		let old_payment = wallet.payment_store.get(&PaymentId(old_txid.to_byte_array())).unwrap();
		assert_eq!(old_payment.status, PaymentStatus::Pending);
		assert_eq!(
			old_payment.kind,
			PaymentKind::Onchain {
				txid: old_txid,
				status: ConfirmationStatus::Confirmed {
					block_hash: old_block.hash,
					height: 100,
					timestamp: 1_000,
				},
			}
		);

		// 2. Reorg at height 100 replaces old_tx with new_tx.
		let new_tx = Transaction {
			version: Version::TWO,
			lock_time: LockTime::ZERO,
			input: vec![shared_input],
			output: vec![TxOut { value: Amount::from_sat(299_000), script_pubkey }],
		};
		let new_txid = new_tx.compute_txid();
		let new_block = BlockId { height: 100, hash: BlockHash::from_byte_array([200; 32]) };
		let tip_block = BlockId { height: 101, hash: BlockHash::from_byte_array([201; 32]) };
		let chain_b = {
			let locked = wallet.inner.lock().unwrap();
			let base_cp = locked.latest_checkpoint().get(99).unwrap();
			base_cp.insert(new_block).insert(tip_block)
		};
		let mut tx_update = TxUpdate::default();
		tx_update.txs = vec![Arc::new(new_tx)];
		tx_update.anchors =
			[(ConfirmationBlockTime { block_id: new_block, confirmation_time: 2_000 }, new_txid)]
				.into();
		wallet
			.apply_update(Update { tx_update, chain: Some(chain_b), ..Default::default() })
			.unwrap();

		let old_payment = wallet.payment_store.get(&PaymentId(old_txid.to_byte_array())).unwrap();
		assert_eq!(old_payment.status, PaymentStatus::Failed);
		assert_eq!(
			old_payment.kind,
			PaymentKind::Onchain { txid: old_txid, status: ConfirmationStatus::Unconfirmed }
		);
	}

	#[test]
	fn failed_onchain_tx_recovers_if_later_confirmed() {
		use lightning::ln::channelmanager::PaymentId;

		use crate::payment::store::ConfirmationStatus;
		use crate::payment::{PaymentKind, PaymentStatus};

		let wallet = new_test_wallet();
		let script_pubkey = wallet.get_new_address().unwrap().script_pubkey();
		let tx = Transaction {
			version: Version::TWO,
			lock_time: LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint { txid: Txid::from_byte_array([77; 32]), vout: 0 },
				..Default::default()
			}],
			output: vec![TxOut { value: Amount::from_sat(150_000), script_pubkey }],
		};
		let txid = tx.compute_txid();

		// 1. Seen unconfirmed, then evicted -> Failed.
		let mut tx_update = TxUpdate::default();
		tx_update.txs = vec![Arc::new(tx.clone())];
		tx_update.seen_ats = [(txid, 1_000)].into();
		wallet.apply_update(Update { tx_update, ..Default::default() }).unwrap();
		wallet.apply_mempool_txs(vec![], vec![(txid, 2_000)]).unwrap();
		assert_eq!(
			wallet.payment_store.get(&PaymentId(txid.to_byte_array())).unwrap().status,
			PaymentStatus::Failed
		);

		// 2. Later mined and reaches ANTI_REORG_DELAY -> recovers to Confirmed + Succeeded.
		let conf_block = BlockId { height: 100, hash: BlockHash::from_byte_array([100; 32]) };
		let tip_block = BlockId { height: 110, hash: BlockHash::from_byte_array([110; 32]) };
		let chain = {
			let locked = wallet.inner.lock().unwrap();
			locked.latest_checkpoint().insert(conf_block).insert(tip_block)
		};
		let mut tx_update = TxUpdate::default();
		tx_update.txs = vec![Arc::new(tx)];
		tx_update.anchors =
			[(ConfirmationBlockTime { block_id: conf_block, confirmation_time: 3_000 }, txid)]
				.into();
		wallet
			.apply_update(Update { tx_update, chain: Some(chain), ..Default::default() })
			.unwrap();

		let recovered = wallet.payment_store.get(&PaymentId(txid.to_byte_array())).unwrap();
		assert_eq!(recovered.status, PaymentStatus::Succeeded);
		assert_eq!(
			recovered.kind,
			PaymentKind::Onchain {
				txid,
				status: ConfirmationStatus::Confirmed {
					block_hash: conf_block.hash,
					height: 100,
					timestamp: 3_000,
				},
			}
		);
	}

	#[test]
	fn reconciling_stale_onchain_tx_leaves_lightning_and_succeeded_payments_alone() {
		use lightning::ln::channelmanager::PaymentId;
		use lightning_types::payment::PaymentHash;

		use crate::payment::store::ConfirmationStatus;
		use crate::payment::{PaymentDetails, PaymentDirection, PaymentKind, PaymentStatus};

		let wallet = new_test_wallet();

		// Insert a pending Bolt11 payment and a succeeded historical on-chain payment
		// whose txid is not in BDK.
		let ln_id = PaymentId([11; 32]);
		let ln_payment = PaymentDetails::new(
			ln_id,
			PaymentKind::Bolt11 {
				hash: PaymentHash([11; 32]),
				preimage: None,
				secret: None,
				bolt11_invoice: None,
				description: None,
			},
			Some(50_000),
			None,
			PaymentDirection::Outbound,
			PaymentStatus::Pending,
		);
		wallet.payment_store.insert_or_update(ln_payment).unwrap();

		let historical_txid = Txid::from_byte_array([22; 32]);
		let historical_id = PaymentId(historical_txid.to_byte_array());
		let historical_payment = PaymentDetails::new(
			historical_id,
			PaymentKind::Onchain {
				txid: historical_txid,
				status: ConfirmationStatus::Confirmed {
					block_hash: BlockHash::from_byte_array([22; 32]),
					height: 50,
					timestamp: 500,
				},
			},
			Some(200_000_000),
			Some(1_000_000),
			PaymentDirection::Inbound,
			PaymentStatus::Succeeded,
		);
		wallet.payment_store.insert_or_update(historical_payment.clone()).unwrap();

		// Trigger reconciliation via apply_mempool_txs.
		wallet.apply_mempool_txs(vec![], vec![]).unwrap();

		assert_eq!(wallet.payment_store.get(&ln_id).unwrap().status, PaymentStatus::Pending);
		let persisted_historical = wallet.payment_store.get(&historical_id).unwrap();
		assert_eq!(persisted_historical.status, PaymentStatus::Succeeded);
		assert_eq!(persisted_historical.kind, historical_payment.kind);
	}
}
