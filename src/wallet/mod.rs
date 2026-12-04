// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::ops::Deref;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use bdk_chain::spk_client::{FullScanRequest, SyncRequest};
use bdk_wallet::descriptor::ExtendedDescriptor;
#[allow(deprecated)]
use bdk_wallet::SignOptions;
use bdk_wallet::{Balance, KeychainKind, PersistedWallet, Update};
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

use crate::config::Config;
use crate::fee_estimator::{
	ConfirmationTarget, FeeEstimator, OnchainFeeEstimator, P2WPKH_INPUT_WEIGHT,
	P2WPKH_OUTPUT_WEIGHT,
};
use crate::logger::{log_debug, log_error, log_info, log_trace, LdkLogger, Logger};
use crate::payment::store::ConfirmationStatus;
use crate::payment::{PaymentDetails, PaymentDirection, PaymentStatus};
use crate::types::{Broadcaster, PaymentStore};
use crate::{Error, FundingAmount};

pub(crate) enum OnchainSendAmount {
	ExactRetainingReserve { amount_sats: u64, cur_anchor_reserve_sats: u64 },
	AllRetainingReserve { cur_anchor_reserve_sats: u64 },
	AllDrainingReserve,
}

pub(crate) mod persist;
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
	// What the funding transaction of each channel we're opening is built with, by
	// `user_channel_id`. An entry stays until our wallet sees its inputs spent, or the channel
	// closes, so later opens don't select those inputs or count the funds they take.
	pending_fundings: Mutex<HashMap<u128, PendingFunding>>,
}

/// What the funding transaction of a channel we're opening is built with.
pub(crate) struct PendingFunding {
	/// The fee rate the funds for the open were checked at.
	pub(crate) fee_rate: FeeRate,
	/// The inputs the funding transaction spends: the ones the funds check selected, or the
	/// UTXOs given for the open. `None` only for an amount too small for any channel.
	pub(crate) utxos: Option<Vec<OutPoint>>,
	/// What the funding transaction takes from our wallet, the amount plus the fee.
	pub(crate) wallet_spend_sats: u64,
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
		let pending_fundings = Mutex::new(HashMap::new());
		Self {
			inner,
			persister,
			broadcaster,
			fee_estimator,
			payment_store,
			config,
			logger,
			pending_fundings,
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

	/// Sets what the funding transaction of the channel with `user_channel_id` is built with. Set
	/// before the channel is created, so it's in place for its funding transaction.
	/// Drops what was set for the funding transaction of the channel with `user_channel_id`, for a
	/// channel that won't be funded.
	pub(crate) fn remove_pending_funding(&self, user_channel_id: u128) {
		self.pending_fundings.lock().unwrap().remove(&user_channel_id);
	}

	/// Builds the funding transaction of the channel with `user_channel_id` from the inputs its
	/// funds check selected, at the fee rate it was checked at, or else from any of our funds at
	/// our [`ConfirmationTarget::ChannelFunding`] estimate.
	///
	/// The entry for the channel stays until our wallet sees its inputs spent, see
	/// [`Self::reserve_funds_for_new_channel`].
	#[allow(deprecated)]
	pub(crate) fn create_funding_transaction(
		&self, output_script: ScriptBuf, amount: Amount, user_channel_id: u128, locktime: LockTime,
	) -> Result<Transaction, Error> {
		let mut locked_wallet = self.inner.lock().unwrap();
		let (fee_rate, utxos, excluded_outpoints) = {
			let locked_fundings = self.pending_fundings.lock().unwrap();
			match locked_fundings.get(&user_channel_id) {
				Some(PendingFunding { fee_rate, utxos: Some(utxos), .. }) => {
					(*fee_rate, Some(utxos.clone()), Vec::new())
				},
				funding => {
					let fee_rate = funding.map(|f| f.fee_rate).unwrap_or_else(|| {
						self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding)
					});
					let mut excluded_outpoints =
						funding_excluded_outpoints(&locked_wallet, fee_rate).0;
					excluded_outpoints.extend(held_funding_inputs(&locked_fundings).0);
					(fee_rate, None, excluded_outpoints)
				},
			}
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

		Ok(tx)
	}

	/// Estimates the maximum amount a channel funding transaction at `fee_rate` could fund while
	/// retaining `cur_anchor_reserve_sats`, by draining our funds. The funding transaction for that
	/// amount pays the reserve as change instead, which can make its fee differ slightly, so
	/// [`Self::reserve_funds_for_new_channel`] checks the actual one.
	///
	/// If `utxos` is given, the transaction spends exactly those, as a funding transaction built
	/// from them does. Otherwise it may spend any of our outputs except `excluded_outpoints`, see
	/// [`funding_excluded_outpoints`].
	fn get_max_funding_amount(
		&self, locked_wallet: &mut PersistedWallet<KVStoreWalletPersister>,
		cur_anchor_reserve_sats: u64, fee_rate: FeeRate, utxos: Option<&[OutPoint]>,
		excluded_outpoints: &[OutPoint],
	) -> Result<u64, Error> {
		let balance = locked_wallet.balance();
		let spendable_amount_sats =
			self.get_balances_inner(balance, cur_anchor_reserve_sats).map(|(_, s)| s).unwrap_or(0);
		if spendable_amount_sats == 0 {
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
		match utxos {
			Some(utxos) => {
				tx_builder.add_utxos(utxos).map_err(|e| {
					log_error!(self.logger, "Failed to add UTXOs {:?}: {}", utxos, e);
					Error::OnchainTxCreationFailed
				})?;
				tx_builder.manually_selected_only();
			},
			None => {
				tx_builder.drain_wallet().unspendable(excluded_outpoints.to_vec());
			},
		}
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
	/// hold and what other channels we're opening take, then has to cover the anchor reserve of
	/// our existing channels, `cur_anchor_reserve_sats`, and of the new one,
	/// `new_channel_reserve_sats`.
	///
	/// If it passes, the inputs the dry run selected are set aside for the channel with
	/// `user_channel_id`, and [`Self::create_funding_transaction`] spends exactly those. Other opens
	/// don't select them until our wallet sees them spent or the channel closes, so two opens
	/// can't both count the same funds.
	///
	/// For [`FundingAmount::Max`], it starts from the estimate of `get_max_funding_amount` and
	/// lowers it by whatever the funding transaction for it still lacks, until one fits.
	pub(crate) fn reserve_funds_for_new_channel(
		&self, user_channel_id: u128, amount: FundingAmount, cur_anchor_reserve_sats: u64,
		new_channel_reserve_sats: u64, fee_rate: FeeRate, utxos: Option<&[OutPoint]>,
	) -> Result<u64, Error> {
		let total_anchor_reserve_sats =
			cur_anchor_reserve_sats.saturating_add(new_channel_reserve_sats);

		let mut locked_wallet = self.inner.lock().unwrap();
		let mut locked_fundings = self.pending_fundings.lock().unwrap();
		prune_spent_fundings(&locked_wallet, &mut locked_fundings);
		let (held_inputs, held_spend_sats) = held_funding_inputs(&locked_fundings);
		if let Some(utxos) = utxos {
			if let Some(held) = utxos.iter().find(|utxo| held_inputs.contains(utxo)) {
				log_error!(
					self.logger,
					"Unable to create channel: UTXO {} already funds another channel we're opening",
					held,
				);
				return Err(Error::InsufficientFunds);
			}
		}

		// Computed once for the estimate and every attempt below, as it walks the whole wallet.
		let (excluded_outpoints, uneconomical_spendable_sats) =
			funding_excluded_outpoints(&locked_wallet, fee_rate);
		// Given UTXOs are spent as given.
		let excluded_outpoints = match utxos {
			Some(_) => Vec::new(),
			None => excluded_outpoints.into_iter().chain(held_inputs).collect(),
		};

		let mut amount_sats = match amount {
			FundingAmount::Exact { amount_sats } => amount_sats,
			// From given UTXOs, the most they fund. The rest of our funds may keep the reserve.
			FundingAmount::Max => match utxos {
				None => self.get_max_funding_amount(
					&mut locked_wallet,
					total_anchor_reserve_sats,
					fee_rate,
					None,
					&excluded_outpoints,
				)?,
				Some(utxos) => self.get_max_funding_amount(
					&mut locked_wallet,
					0,
					fee_rate,
					Some(utxos),
					&excluded_outpoints,
				)?,
			},
		};

		// Outputs that cost more to spend than they hold can't cover the reserve, and funds other
		// channels we're opening take aren't ours to spend.
		let spendable_sats = locked_wallet
			.balance()
			.trusted_spendable()
			.to_sat()
			.saturating_sub(uneconomical_spendable_sats)
			.saturating_sub(held_spend_sats);
		// What the funding transaction may take from our wallet. Given UTXOs are spent whole and
		// the funding transaction returns their change to us, so they count in full, even an
		// unconfirmed deposit or an output our spendable funds leave out, alongside the rest of
		// our funds.
		let available_sats = match utxos {
			None => spendable_sats.saturating_sub(total_anchor_reserve_sats),
			Some(utxos) => {
				let (given_sats, given_spendable_sats) =
					given_utxos_sats(&locked_wallet, utxos, fee_rate);
				spendable_sats
					.saturating_sub(given_spendable_sats)
					.saturating_add(given_sats)
					.saturating_sub(total_anchor_reserve_sats)
			},
		};

		// Each attempt lowers the amount by what the previous one lacked. As the fee barely
		// changes with it, the second attempt fits unless change appears or disappears.
		const MAX_ATTEMPTS: usize = 4;
		// What a change output costs at `fee_rate`, and the least it must hold to be created.
		let change_output_fee_sats =
			fee_rate.fee_wu(Weight::from_wu(P2WPKH_OUTPUT_WEIGHT)).map_or(u64::MAX, |f| f.to_sat());
		let change_dust_limit_sats = dry_run_change_script().minimal_non_dust().to_sat();
		for _ in 0..MAX_ATTEMPTS {
			if amount_sats < DUST_LIMIT_SATS {
				match amount {
					// No funding output this small can be built, and LDK refuses a channel this
					// small anyway, so leave it to `create_channel` to say so.
					FundingAmount::Exact { .. } => {
						let funding = PendingFunding {
							fee_rate,
							utxos: utxos.map(|utxos| utxos.to_vec()),
							wallet_spend_sats: 0,
						};
						locked_fundings.insert(user_channel_id, funding);
						return Ok(amount_sats);
					},
					FundingAmount::Max => break,
				}
			}

			// A dummy P2WSH script (34 bytes) of the size of the real funding output.
			let dummy_p2wsh_script = ScriptBuf::new().to_p2wsh();
			let psbt = match self.build_funding_psbt(
				&mut locked_wallet,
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
			let wallet_spend_sats = amount_sats.saturating_add(fee_sats.to_sat());
			if wallet_spend_sats <= available_sats {
				let inputs = psbt.unsigned_tx.input.iter().map(|input| input.previous_output);
				let funding =
					PendingFunding { fee_rate, utxos: Some(inputs.collect()), wallet_spend_sats };
				locked_fundings.insert(user_channel_id, funding);
				return Ok(amount_sats);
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
			// Without change, what's left over after the amount and fee went to the fee, so lowering
			// the amount by the shortfall alone would leave it there and take the same again. Lower
			// it far enough for change to appear: the shortfall, the change output's fee and its
			// dust limit. The funding transaction then returns the rest as change.
			let shortfall_sats = wallet_spend_sats - available_sats;
			let has_change = psbt
				.unsigned_tx
				.output
				.iter()
				.any(|output| output.script_pubkey == dry_run_change_script());
			let step_sats = if has_change {
				shortfall_sats
			} else {
				shortfall_sats
					.saturating_add(change_output_fee_sats)
					.saturating_add(change_dust_limit_sats)
			};
			amount_sats = amount_sats.saturating_sub(step_sats);
		}

		log_error!(
			self.logger,
			"Unable to create channel due to insufficient funds: none of our funds are left to fund it at {} sat/kw beyond the {}sats anchor reserve",
			fee_rate.to_sat_per_kwu(),
			total_anchor_reserve_sats,
		);
		Err(Error::InsufficientFunds)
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
		match utxos {
			Some(utxos) => {
				tx_builder.add_utxos(utxos).map_err(|e| {
					log_error!(self.logger, "Failed to add UTXOs {:?}: {}", utxos, e);
					Error::OnchainTxCreationFailed
				})?;
				tx_builder.manually_selected_only();
			},
			None => {
				tx_builder.unspendable(excluded_outpoints.to_vec());
			},
		}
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
		let balance = self.inner.lock().unwrap().balance();

		// Make sure `list_confirmed_utxos` returns at least one `Utxo` we could use to spend/bump
		// Anchors if we have any confirmed amounts.
		#[cfg(debug_assertions)]
		if balance.confirmed != Amount::ZERO {
			debug_assert!(
				self.list_confirmed_utxos_inner().map_or(false, |v| !v.is_empty()),
				"Confirmed amounts should always be available for Anchor spending"
			);
		}

		self.get_balances_inner(balance, total_anchor_channels_reserve_sats)
	}

	fn get_balances_inner(
		&self, balance: Balance, total_anchor_channels_reserve_sats: u64,
	) -> Result<(u64, u64), Error> {
		let (total, spendable) = (
			balance.total().to_sat(),
			balance.trusted_spendable().to_sat().saturating_sub(total_anchor_channels_reserve_sats),
		);

		Ok((total, spendable))
	}

	pub(crate) fn get_spendable_amount_sats(
		&self, total_anchor_channels_reserve_sats: u64,
	) -> Result<u64, Error> {
		self.get_balances(total_anchor_channels_reserve_sats).map(|(_, s)| s)
	}

	/// Returns the value of our confirmed, unspent outputs, the only ones coin selection for a
	/// splice may spend.
	///
	/// Unlike [`Self::get_spendable_amount_sats`], this leaves out unconfirmed change.
	/// Returns our confirmed funds, other than outputs that cost more to spend than they hold at
	/// `fee_rate`, which can't pay for an anchor channel's fee-bumps at that fee rate either.
	pub(crate) fn get_economical_confirmed_amount_sats(&self, fee_rate: FeeRate) -> u64 {
		let locked_wallet = self.inner.lock().unwrap();
		let uneconomical_sats = locked_wallet
			.list_unspent()
			.filter(|utxo| {
				utxo.chain_position.is_confirmed()
					&& !is_economical_input(utxo.txout.value, fee_rate)
			})
			.fold(0u64, |sum, utxo| sum.saturating_add(utxo.txout.value.to_sat()));
		locked_wallet.balance().confirmed.to_sat().saturating_sub(uneconomical_sats)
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
		let confirmation_target = ConfirmationTarget::OnchainPayment;
		let fee_rate =
			fee_rate.unwrap_or_else(|| self.fee_estimator.estimate_fee_rate(confirmation_target));

		let tx = {
			let mut locked_wallet = self.inner.lock().unwrap();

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
					let balance = locked_wallet.balance();
					let trusted_spendable_sats = balance.trusted_spendable().to_sat();
					let spendable_amount_sats = self
						.get_balances_inner(balance, cur_anchor_reserve_sats)
						.map(|(_, s)| s)
						.unwrap_or(0);
					// From given UTXOs, keep back only the part of the reserve the rest of our
					// funds don't cover.
					let reserve_sats = match utxos {
						None => cur_anchor_reserve_sats,
						Some(ref selected_utxos) => {
							let rest_sats = trusted_spendable_sats
								.saturating_sub(trusted_utxos_sats(&locked_wallet, selected_utxos));
							cur_anchor_reserve_sats.saturating_sub(rest_sats)
						},
					};
					let drain_script = address.script_pubkey();
					let tmp_tx = self
						.build_reserve_retaining_drain_psbt(
							&mut locked_wallet,
							drain_script.clone(),
							reserve_sats,
							fee_rate,
							utxos.as_deref(),
							&[],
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

			// Apply UTXO selection constraints if specified.
			if let Some(ref selected_utxos) = utxos {
				for outpoint in selected_utxos {
					tx_builder.add_utxo(*outpoint).map_err(|e| {
						log_error!(self.logger, "Failed to add UTXO {:?}: {}", outpoint, e);
						Error::OnchainTxCreationFailed
					})?;
				}
				tx_builder.manually_selected_only();
			}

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
					let balance = locked_wallet.balance();
					let spendable_amount_sats = self
						.get_balances_inner(balance, cur_anchor_reserve_sats)
						.map(|(_, s)| s)
						.unwrap_or(0);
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
					let balance = locked_wallet.balance();
					let spendable_amount_sats = self
						.get_balances_inner(balance, cur_anchor_reserve_sats)
						.map(|(_, s)| s)
						.unwrap_or(0);
					let (sent, received) = locked_wallet.sent_and_received(&psbt.unsigned_tx);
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

	/// Returns the selected inputs along with their total value, or [`Error::InsufficientFunds`] if
	/// our confirmed UTXOs can't cover `must_pay_to` plus the fee at `fee_rate`.
	pub(crate) fn select_confirmed_utxos(
		&self, must_spend: Vec<Input>, must_pay_to: &[TxOut], fee_rate: FeeRate,
	) -> Result<(Vec<FundingTxInput>, u64), Error> {
		let mut locked_wallet = self.inner.lock().unwrap();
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
		tx_builder.drain_to(ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros()));
		tx_builder.fee_rate(fee_rate);
		tx_builder.exclude_unconfirmed();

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

		Ok((inputs, input_values_sats.into_iter().sum()))
	}

	fn list_confirmed_utxos_inner(&self) -> Result<Vec<Utxo>, ()> {
		let locked_wallet = self.inner.lock().unwrap();
		let mut utxos = Vec::new();
		let confirmed_txs: Vec<Txid> = locked_wallet
			.transactions()
			.filter(|t| t.chain_position.is_confirmed())
			.map(|t| t.tx_node.txid)
			.collect();
		let unspent_confirmed_utxos =
			locked_wallet.list_unspent().filter(|u| confirmed_txs.contains(&u.outpoint.txid));

		for u in unspent_confirmed_utxos {
			let script_pubkey = u.txout.script_pubkey;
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

/// The smallest output we create: the dust limit for any script type.
const DUST_LIMIT_SATS: u64 = 546;

/// Returns the outputs we leave out when funding a channel from any of our funds: unconfirmed
/// ones we didn't create, such as incoming deposits, which our spendable balance leaves out, and
/// ones that cost more to spend than they hold at `fee_rate`, which coin selection leaves out too.
///
/// Also returns the value of the latter that our spendable balance counts, which can't pay for
/// an anchor channel's fee-bumps at that fee rate either.
fn funding_excluded_outpoints(
	locked_wallet: &PersistedWallet<KVStoreWalletPersister>, fee_rate: FeeRate,
) -> (Vec<OutPoint>, u64) {
	let mut excluded_outpoints = Vec::new();
	let mut uneconomical_spendable_sats = 0u64;
	for utxo in locked_wallet.list_unspent() {
		let untrusted_pending =
			utxo.keychain == KeychainKind::External && !utxo.chain_position.is_confirmed();
		let uneconomical = !is_economical_input(utxo.txout.value, fee_rate);
		if untrusted_pending || uneconomical {
			excluded_outpoints.push(utxo.outpoint);
		}
		if uneconomical && !untrusted_pending {
			uneconomical_spendable_sats =
				uneconomical_spendable_sats.saturating_add(utxo.txout.value.to_sat());
		}
	}
	(excluded_outpoints, uneconomical_spendable_sats)
}

/// Returns what the given `utxos` hold that our spendable balance counts: all but unconfirmed
/// deposits.
fn trusted_utxos_sats(
	locked_wallet: &PersistedWallet<KVStoreWalletPersister>, utxos: &[OutPoint],
) -> u64 {
	locked_wallet
		.list_unspent()
		.filter(|utxo| utxos.contains(&utxo.outpoint))
		.filter(|utxo| {
			utxo.keychain == KeychainKind::Internal || utxo.chain_position.is_confirmed()
		})
		.fold(0u64, |sum, utxo| sum.saturating_add(utxo.txout.value.to_sat()))
}

/// Returns what the given `utxos` hold, and the part of it our spendable funds for a funding
/// transaction at `fee_rate` count: outputs that aren't unconfirmed deposits and that are worth
/// more than spending them costs.
fn given_utxos_sats(
	locked_wallet: &PersistedWallet<KVStoreWalletPersister>, utxos: &[OutPoint], fee_rate: FeeRate,
) -> (u64, u64) {
	let mut given_sats = 0u64;
	let mut given_spendable_sats = 0u64;
	for utxo in locked_wallet.list_unspent().filter(|utxo| utxos.contains(&utxo.outpoint)) {
		let value_sats = utxo.txout.value.to_sat();
		given_sats = given_sats.saturating_add(value_sats);
		let untrusted_pending =
			utxo.keychain == KeychainKind::External && !utxo.chain_position.is_confirmed();
		if !untrusted_pending && is_economical_input(utxo.txout.value, fee_rate) {
			given_spendable_sats = given_spendable_sats.saturating_add(value_sats);
		}
	}
	(given_sats, given_spendable_sats)
}

/// The script a dry-run funding transaction sends its change to: a dummy P2WPKH script of the
/// size of our change scripts, so building it doesn't reveal and mark used a change address.
fn dry_run_change_script() -> ScriptBuf {
	ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros())
}

/// Drops the pending fundings whose inputs our wallet no longer holds unspent: their funding
/// transaction is in our wallet now, so our balance already counts what it takes, or the inputs
/// were spent otherwise and that funding can't be built anymore.
fn prune_spent_fundings(
	locked_wallet: &PersistedWallet<KVStoreWalletPersister>,
	fundings: &mut HashMap<u128, PendingFunding>,
) {
	let unspent: HashSet<OutPoint> =
		locked_wallet.list_unspent().map(|utxo| utxo.outpoint).collect();
	fundings.retain(|_, funding| {
		funding.utxos.as_ref().map_or(true, |utxos| utxos.iter().all(|utxo| unspent.contains(utxo)))
	});
}

/// Returns the inputs of the channels we're opening, which other opens must not select, and the
/// sum of what their funding transactions take from our wallet.
fn held_funding_inputs(fundings: &HashMap<u128, PendingFunding>) -> (HashSet<OutPoint>, u64) {
	let inputs = fundings.values().filter_map(|funding| funding.utxos.as_ref()).flatten().copied();
	let spend_sats =
		fundings.values().fold(0u64, |sum, funding| sum.saturating_add(funding.wallet_spend_sats));
	(inputs.collect(), spend_sats)
}

/// Returns whether an output of ours holding `value` is worth more than spending it costs at
/// `fee_rate`.
fn is_economical_input(value: Amount, fee_rate: FeeRate) -> bool {
	fee_rate.fee_wu(Weight::from_wu(P2WPKH_INPUT_WEIGHT)).map_or(false, |cost| value > cost)
}

#[cfg(test)]
mod tests {
	use bitcoin::{Amount, FeeRate};

	use super::is_economical_input;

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
}
