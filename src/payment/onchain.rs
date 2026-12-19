// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Holds a payment handler allowing to send and receive on-chain payments.

use std::sync::{Arc, RwLock};

use bitcoin::{Address, OutPoint, Txid};

use crate::config::{Config, OnchainAddressType, P2mrSpendPath, ShrincsKeyState};
use crate::error::Error;
use crate::ffi::{maybe_map_fee_rate_opt, FfiFeeRate};
use crate::logger::{log_info, LdkLogger, Logger};
use crate::types::{ChannelManager, Wallet};
use crate::wallet::OnchainSendAmount;

/// A UTXO in the on-chain wallet, suitable for FFI export.
#[derive(Debug, Clone)]
pub struct WalletUtxo {
	/// The transaction ID of the UTXO.
	pub txid: String,
	/// The output index.
	pub vout: u32,
	/// The value in satoshis.
	pub value_sats: u64,
	/// The address this UTXO pays to.
	pub address: String,
	/// Whether the UTXO has been spent.
	pub is_spent: bool,
}

/// A payment handler allowing to send and receive on-chain payments.
///
/// Should be retrieved by calling [`Node::onchain_payment`].
///
/// [`Node::onchain_payment`]: crate::Node::onchain_payment
pub struct OnchainPayment {
	wallet: Arc<Wallet>,
	channel_manager: Arc<ChannelManager>,
	config: Arc<Config>,
	is_running: Arc<RwLock<bool>>,
	logger: Arc<Logger>,
}

impl OnchainPayment {
	pub(crate) fn new(
		wallet: Arc<Wallet>, channel_manager: Arc<ChannelManager>, config: Arc<Config>,
		is_running: Arc<RwLock<bool>>, logger: Arc<Logger>,
	) -> Self {
		Self { wallet, channel_manager, config, is_running, logger }
	}

	/// Retrieve a new on-chain/funding address.
	pub fn new_address(&self) -> Result<Address, Error> {
		let funding_address = self.wallet.get_new_address()?;
		log_info!(self.logger, "Generated new funding address: {}", funding_address);
		Ok(funding_address)
	}

	/// Retrieve a new on-chain/funding address of the requested [`OnchainAddressType`].
	///
	/// Requesting [`OnchainAddressType::P2mr`] requires [`Builder::set_p2mr_wallet`] to have been
	/// configured; otherwise returns [`Error::WalletOperationFailed`].
	///
	/// [`Builder::set_p2mr_wallet`]: crate::Builder::set_p2mr_wallet
	pub fn new_address_with_type(
		&self, address_type: OnchainAddressType,
	) -> Result<Address, Error> {
		let funding_address = self.wallet.get_new_address_with_type(address_type)?;
		log_info!(
			self.logger,
			"Generated new {:?} funding address: {}",
			address_type,
			funding_address
		);
		Ok(funding_address)
	}

	/// Send an on-chain payment to the given address.
	///
	/// This will respect any on-chain reserve we need to keep, i.e., won't allow to cut into
	/// [`BalanceDetails::total_anchor_channels_reserve_sats`].
	///
	/// If `fee_rate` is set it will be used on the resulting transaction. Otherwise we'll retrieve
	/// a reasonable estimate from the configured chain source.
	/// If `fee_rate` is not set and the node started without fee rate estimates, this returns
	/// [`Error::FeerateEstimationUpdateFailed`] until a fee rate update succeeds.
	///
	/// [`BalanceDetails::total_anchor_channels_reserve_sats`]: crate::BalanceDetails::total_anchor_channels_reserve_sats
	pub fn send_to_address(
		&self, address: &bitcoin::Address, amount_sats: u64, fee_rate: Option<FfiFeeRate>,
	) -> Result<Txid, Error> {
		if !*self.is_running.read().unwrap() {
			return Err(Error::NotRunning);
		}

		let cur_anchor_reserve_sats =
			crate::total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let send_amount =
			OnchainSendAmount::ExactRetainingReserve { amount_sats, cur_anchor_reserve_sats };
		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.wallet.send_to_address(address, send_amount, fee_rate_opt, None)
	}

	/// Send an on-chain payment to the given address, draining the available funds.
	///
	/// This is useful if you have closed all channels and want to migrate funds to another
	/// on-chain wallet.
	///
	/// Please note that if `retain_reserves` is set to `false` this will **not** retain any on-chain reserves, which might be potentially
	/// dangerous if you have open Anchor channels for which you can't trust the counterparty to
	/// spend the Anchor output after channel closure. If `retain_reserves` is set to `true`, this
	/// will try to send all spendable onchain funds, i.e.,
	/// [`BalanceDetails::spendable_onchain_balance_sats`].
	///
	/// If `fee_rate` is set it will be used on the resulting transaction. Otherwise a reasonable
	/// we'll retrieve an estimate from the configured chain source.
	/// If `fee_rate` is not set and the node started without fee rate estimates, this returns
	/// [`Error::FeerateEstimationUpdateFailed`] until a fee rate update succeeds.
	///
	/// [`BalanceDetails::spendable_onchain_balance_sats`]: crate::balance::BalanceDetails::spendable_onchain_balance_sats
	pub fn send_all_to_address(
		&self, address: &bitcoin::Address, retain_reserves: bool, fee_rate: Option<FfiFeeRate>,
	) -> Result<Txid, Error> {
		if !*self.is_running.read().unwrap() {
			return Err(Error::NotRunning);
		}

		let send_amount = if retain_reserves {
			let cur_anchor_reserve_sats =
				crate::total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
			OnchainSendAmount::AllRetainingReserve { cur_anchor_reserve_sats }
		} else {
			OnchainSendAmount::AllDrainingReserve
		};

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.wallet.send_to_address(address, send_amount, fee_rate_opt, None)
	}

	/// List all UTXOs in the on-chain wallet.
	pub fn list_utxos(&self) -> Result<Vec<WalletUtxo>, Error> {
		self.wallet.list_utxos()
	}

	/// Send an on-chain payment using only the specified UTXOs.
	///
	/// This will respect any on-chain reserve we need to keep, i.e., won't allow to cut into
	/// [`BalanceDetails::total_anchor_channels_reserve_sats`].
	///
	/// If `fee_rate` is not set and the node started without fee rate estimates, this returns
	/// [`Error::FeerateEstimationUpdateFailed`] until a fee rate update succeeds.
	///
	/// [`BalanceDetails::total_anchor_channels_reserve_sats`]: crate::BalanceDetails::total_anchor_channels_reserve_sats
	pub fn send_to_address_with_utxos(
		&self, address: &bitcoin::Address, amount_sats: u64, utxos: Vec<OutPoint>,
		fee_rate: Option<FfiFeeRate>,
	) -> Result<Txid, Error> {
		if !*self.is_running.read().unwrap() {
			return Err(Error::NotRunning);
		}

		let cur_anchor_reserve_sats =
			crate::total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let send_amount =
			OnchainSendAmount::ExactRetainingReserve { amount_sats, cur_anchor_reserve_sats };
		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.wallet.send_to_address(address, send_amount, fee_rate_opt, Some(utxos))
	}

	/// Send all funds from the specified UTXOs to the given address.
	///
	/// If `fee_rate` is not set and the node started without fee rate estimates, this returns
	/// [`Error::FeerateEstimationUpdateFailed`] until a fee rate update succeeds.
	pub fn send_all_to_address_with_utxos(
		&self, address: &bitcoin::Address, retain_reserves: bool, utxos: Vec<OutPoint>,
		fee_rate: Option<FfiFeeRate>,
	) -> Result<Txid, Error> {
		if !*self.is_running.read().unwrap() {
			return Err(Error::NotRunning);
		}

		let send_amount = if retain_reserves {
			let cur_anchor_reserve_sats =
				crate::total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
			OnchainSendAmount::AllRetainingReserve { cur_anchor_reserve_sats }
		} else {
			OnchainSendAmount::AllDrainingReserve
		};

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.wallet.send_to_address(address, send_amount, fee_rate_opt, Some(utxos))
	}

	/// Returns the active P2MR spend path (`Shrincs` or `Ecc`), or `None` if this node is using a
	/// standard BIP 84 wallet.
	pub fn p2mr_spend_path(&self) -> Option<P2mrSpendPath> {
		self.wallet.p2mr_spend_path()
	}

	/// Sets the spend path (`Shrincs` or `Ecc`) used for subsequent transactions from a P2MR
	/// wallet. Returns [`Error::WalletOperationFailed`] if this node is not configured as a P2MR
	/// wallet.
	pub fn set_p2mr_spend_path(&self, spend_path: P2mrSpendPath) -> Result<(), Error> {
		self.wallet.set_p2mr_spend_path(spend_path)
	}

	/// Returns the hex-encoded 48-byte SHRINCS public key for a P2MR wallet, or `None` for a
	/// standard BIP 84 wallet.
	pub fn shrincs_public_key(&self) -> Option<String> {
		self.wallet.shrincs_public_key()
	}

	/// Returns the local stateful signing state of the wallet's SHRINCS key, or `None` for a
	/// standard BIP 84 wallet.
	pub fn shrincs_key_state(&self) -> Result<Option<ShrincsKeyState>, Error> {
		self.wallet.shrincs_key_state()
	}
}
