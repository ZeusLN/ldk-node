// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::HashMap;
use std::sync::RwLock;

use bitcoin::constants::WITNESS_SCALE_FACTOR;
use bitcoin::transaction::InputWeightPrediction;
use bitcoin::{FeeRate, TxOut, Weight};
use lightning::chain::chaininterface::{
	ConfirmationTarget as LdkConfirmationTarget, FeeEstimator as LdkFeeEstimator,
	FEERATE_FLOOR_SATS_PER_KW,
};
use lightning::ln::chan_utils::FUNDING_TRANSACTION_WITNESS_WEIGHT;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) enum ConfirmationTarget {
	/// The default target for onchain payments.
	OnchainPayment,
	/// The target used for funding transactions.
	ChannelFunding,
	/// Targets used by LDK.
	Lightning(LdkConfirmationTarget),
}

pub(crate) trait FeeEstimator {
	fn estimate_fee_rate(&self, confirmation_target: ConfirmationTarget) -> FeeRate;
}

impl From<LdkConfirmationTarget> for ConfirmationTarget {
	fn from(value: LdkConfirmationTarget) -> Self {
		Self::Lightning(value)
	}
}

pub(crate) struct OnchainFeeEstimator {
	fee_rate_cache: RwLock<HashMap<ConfirmationTarget, FeeRate>>,
}

impl OnchainFeeEstimator {
	pub(crate) fn new() -> Self {
		let fee_rate_cache = RwLock::new(HashMap::new());
		Self { fee_rate_cache }
	}

	// Updates the fee rate cache and returns if the new values changed.
	pub(crate) fn set_fee_rate_cache(
		&self, fee_rate_cache_update: HashMap<ConfirmationTarget, FeeRate>,
	) -> bool {
		let mut locked_fee_rate_cache = self.fee_rate_cache.write().unwrap();
		if fee_rate_cache_update != *locked_fee_rate_cache {
			*locked_fee_rate_cache = fee_rate_cache_update;
			true
		} else {
			false
		}
	}
}

impl FeeEstimator for OnchainFeeEstimator {
	fn estimate_fee_rate(&self, confirmation_target: ConfirmationTarget) -> FeeRate {
		let locked_fee_rate_cache = self.fee_rate_cache.read().unwrap();

		let fallback_sats_kwu = get_fallback_rate_for_target(confirmation_target);

		// We'll fall back on this, if we really don't have any other information.
		let fallback_rate = FeeRate::from_sat_per_kwu(fallback_sats_kwu as u64);

		let estimate = *locked_fee_rate_cache.get(&confirmation_target).unwrap_or(&fallback_rate);

		// For ChannelCloseMinimum, use a lower floor so we don't reject
		// cooperative close proposals from peers using sub-relay feerates.
		let floor = match confirmation_target {
			ConfirmationTarget::Lightning(LdkConfirmationTarget::ChannelCloseMinimum) => {
				FEERATE_FLOOR_SATS_PER_KW as u64 / 2
			},
			_ => FEERATE_FLOOR_SATS_PER_KW as u64,
		};

		FeeRate::from_sat_per_kwu(estimate.to_sat_per_kwu().max(floor))
	}
}

impl LdkFeeEstimator for OnchainFeeEstimator {
	fn get_est_sat_per_1000_weight(&self, confirmation_target: LdkConfirmationTarget) -> u32 {
		let rate = self
			.estimate_fee_rate(confirmation_target.into())
			.to_sat_per_kwu()
			.try_into()
			.unwrap_or_else(|_| get_fallback_rate_for_ldk_target(confirmation_target));

		// For ChannelCloseMinimum, return a value that won't be clamped up
		// by LowerBoundedFeeEstimator. We want to accept cooperative close
		// proposals below the standard relay fee floor.
		if confirmation_target == LdkConfirmationTarget::ChannelCloseMinimum {
			return core::cmp::min(rate, FEERATE_FLOOR_SATS_PER_KW / 2);
		}

		rate
	}
}

pub(crate) fn get_num_block_defaults_for_target(target: ConfirmationTarget) -> usize {
	match target {
		ConfirmationTarget::OnchainPayment => 6,
		ConfirmationTarget::ChannelFunding => 12,
		ConfirmationTarget::Lightning(ldk_target) => match ldk_target {
			LdkConfirmationTarget::MaximumFeeEstimate => 1,
			LdkConfirmationTarget::UrgentOnChainSweep => 6,
			LdkConfirmationTarget::MinAllowedAnchorChannelRemoteFee => 1008,
			LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee => 144,
			LdkConfirmationTarget::AnchorChannelFee => 1008,
			LdkConfirmationTarget::NonAnchorChannelFee => 12,
			LdkConfirmationTarget::ChannelCloseMinimum => 1008,
			LdkConfirmationTarget::OutputSpendingFee => 12,
		},
	}
}

pub(crate) fn get_fallback_rate_for_target(target: ConfirmationTarget) -> u32 {
	match target {
		ConfirmationTarget::OnchainPayment => 5000,
		ConfirmationTarget::ChannelFunding => 1000,
		ConfirmationTarget::Lightning(ldk_target) => get_fallback_rate_for_ldk_target(ldk_target),
	}
}

pub(crate) fn get_fallback_rate_for_ldk_target(target: LdkConfirmationTarget) -> u32 {
	match target {
		LdkConfirmationTarget::MaximumFeeEstimate => 8000,
		LdkConfirmationTarget::UrgentOnChainSweep => 5000,
		LdkConfirmationTarget::MinAllowedAnchorChannelRemoteFee => FEERATE_FLOOR_SATS_PER_KW,
		LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee => FEERATE_FLOOR_SATS_PER_KW,
		LdkConfirmationTarget::AnchorChannelFee => 500,
		LdkConfirmationTarget::NonAnchorChannelFee => 1000,
		LdkConfirmationTarget::ChannelCloseMinimum => 500,
		LdkConfirmationTarget::OutputSpendingFee => 1000,
	}
}

/// The lowest feerate we accept for a splice we initiate: 1 sat/vB, or 250 sat/kW.
pub(crate) const MIN_SPLICE_FEE_RATE: FeeRate = FeeRate::from_sat_per_vb_unchecked(1);

/// Returns the feerate, in sat/kW, to initiate a splice at for a requested `fee_rate`, or `None` if
/// it's below [`MIN_SPLICE_FEE_RATE`] or doesn't fit a `u32`.
///
/// As a splice can't be fee-bumped, a feerate from 1 sat/vB up to the floor we apply to our own
/// estimates, [`FEERATE_FLOOR_SATS_PER_KW`], is raised to that floor, so the splice confirms. A
/// lower one is refused: it's also what a feerate in sat/vB given as sat/kW looks like.
pub(crate) fn splice_fee_rate_per_kw(fee_rate: FeeRate) -> Option<u32> {
	if fee_rate < MIN_SPLICE_FEE_RATE {
		return None;
	}
	u32::try_from(fee_rate.to_sat_per_kwu()).ok().map(|rate| rate.max(FEERATE_FLOOR_SATS_PER_KW))
}

/// The weight of an input spending one of our P2WPKH outputs with a signature of the largest
/// standard size: outpoint, sequence, an empty script_sig and the witness.
pub(crate) const P2WPKH_INPUT_WEIGHT: u64 =
	(32 + 4 + 4) * WITNESS_SCALE_FACTOR as u64 + InputWeightPrediction::P2WPKH_MAX.weight().to_wu();

/// The weight LDK counts for each P2WPKH input we contribute to a splice: 1 WU less than
/// [`P2WPKH_INPUT_WEIGHT`], as its default `grind_signatures` feature makes our signature a byte
/// shorter.
const LDK_SPLICE_P2WPKH_INPUT_WEIGHT: u64 = P2WPKH_INPUT_WEIGHT - 1;

/// The weight of a P2WPKH output: value, script length and script.
pub(crate) const P2WPKH_OUTPUT_WEIGHT: u64 = (8 + 1 + 22) * WITNESS_SCALE_FACTOR as u64;

/// The dust limit LDK applies to our outputs in a splice transaction: `holder_dust_limit_satoshis`,
/// which LDK sets to its crate-private `MIN_CHAN_DUST_LIMIT_SATOSHIS`.
const LDK_HOLDER_DUST_LIMIT_SATS: u64 = 354;

/// The weight of a splice transaction we pay for as its initiator, besides our own inputs and
/// outputs: its common fields, the input spending the current funding output and the new funding
/// output.
const SPLICE_INITIATOR_WEIGHT: u64 = {
	// Version, locktime, input count and output count, plus the segwit marker and flag.
	const COMMON_FIELDS_WEIGHT: u64 = (4 + 4 + 1 + 1) * WITNESS_SCALE_FACTOR as u64 + 2;
	// Outpoint, sequence and an empty script_sig, plus the 2-of-2 multisig witness. LDK takes 1 WU
	// off, as its default `grind_signatures` feature makes our signature a byte shorter.
	const FUNDING_INPUT_WEIGHT: u64 =
		(32 + 4 + 4 + 1) * WITNESS_SCALE_FACTOR as u64 + FUNDING_TRANSACTION_WITNESS_WEIGHT - 1;
	// Value, script length and a P2WSH script.
	const FUNDING_OUTPUT_WEIGHT: u64 = (8 + 1 + 34) * WITNESS_SCALE_FACTOR as u64;

	COMMON_FIELDS_WEIGHT + FUNDING_INPUT_WEIGHT + FUNDING_OUTPUT_WEIGHT
};

/// Returns the fee for `weight` at `fee_rate_per_kw`, rounded up, as LDK does.
fn fee_for_weight(fee_rate_per_kw: u32, weight: u64) -> u64 {
	FeeRate::from_sat_per_kwu(u64::from(fee_rate_per_kw))
		.fee_wu(Weight::from_wu(weight))
		.map_or(u64::MAX, |fee| fee.to_sat())
}

/// Returns the fee, in sats, that a splice-out paying to `output` at `fee_rate_per_kw` takes from
/// our channel balance.
///
/// As the initiator, we pay for the transaction's common fields, the input spending the current
/// funding output and the new funding output, along with our own output. This mirrors how LDK
/// estimates the fee of our contribution when we call `ChannelManager::splice_channel`.
pub(crate) fn splice_out_fee_sats(output: &TxOut, fee_rate_per_kw: u32) -> u64 {
	fee_for_weight(fee_rate_per_kw, SPLICE_INITIATOR_WEIGHT + output.weight().to_wu())
}

/// Returns the amount, in sats, that a splice-in of `splice_amount_sats` at `fee_rate_per_kw`
/// takes from our on-chain wallet: our `input_count` P2WPKH inputs, worth `inputs_sats` in total,
/// less the change they return to us.
///
/// This mirrors how LDK computes our change when we call `ChannelManager::splice_channel`. As the
/// initiator, we pay for the transaction's common fields, the input spending the current funding
/// output and the new funding output, along with our inputs. If less than the dust limit is left
/// beyond the amount and that fee, all of it goes to fees. Otherwise, the change output pays for
/// itself, and is dropped too if no more than the dust limit is left after that.
///
/// LDK keeps this crate-private, so this is a copy of `calculate_change_output_value` in
/// `lightning/src/ln/interactivetxs.rs` and of the change output fee in
/// `FundingNegotiationContext::into_interactive_tx_constructor` in `lightning/src/ln/channel.rs`,
/// as of rust-lightning `4d46c56` (LDK 0.2.8 with ZEUS's patches), built with LDK's default
/// `grind_signatures` feature. Check both against this, and the constants it uses, on every
/// rust-lightning bump: `splice_in_wallet_spend_matches_the_splice_transaction` only catches a
/// difference on regtest.
pub(crate) fn splice_in_wallet_spend_sats(
	inputs_sats: u64, input_count: usize, splice_amount_sats: u64, fee_rate_per_kw: u32,
) -> u64 {
	let weight = SPLICE_INITIATOR_WEIGHT + input_count as u64 * LDK_SPLICE_P2WPKH_INPUT_WEIGHT;
	let remaining_sats = inputs_sats
		.saturating_sub(splice_amount_sats)
		.saturating_sub(fee_for_weight(fee_rate_per_kw, weight));
	let change_sats = if remaining_sats < LDK_HOLDER_DUST_LIMIT_SATS {
		0
	} else {
		let change_sats =
			remaining_sats.saturating_sub(fee_for_weight(fee_rate_per_kw, P2WPKH_OUTPUT_WEIGHT));
		if change_sats > LDK_HOLDER_DUST_LIMIT_SATS {
			change_sats
		} else {
			0
		}
	};
	inputs_sats - change_sats
}

pub(crate) fn get_all_conf_targets() -> [ConfirmationTarget; 10] {
	[
		ConfirmationTarget::OnchainPayment,
		ConfirmationTarget::ChannelFunding,
		LdkConfirmationTarget::MaximumFeeEstimate.into(),
		LdkConfirmationTarget::UrgentOnChainSweep.into(),
		LdkConfirmationTarget::MinAllowedAnchorChannelRemoteFee.into(),
		LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee.into(),
		LdkConfirmationTarget::AnchorChannelFee.into(),
		LdkConfirmationTarget::NonAnchorChannelFee.into(),
		LdkConfirmationTarget::ChannelCloseMinimum.into(),
		LdkConfirmationTarget::OutputSpendingFee.into(),
	]
}

pub(crate) fn apply_post_estimation_adjustments(
	target: ConfirmationTarget, estimated_rate: FeeRate,
) -> FeeRate {
	match target {
		ConfirmationTarget::Lightning(
			LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee,
		) => {
			let slightly_less_than_background = estimated_rate
				.to_sat_per_kwu()
				.saturating_sub(250)
				.max(FEERATE_FLOOR_SATS_PER_KW as u64);
			FeeRate::from_sat_per_kwu(slightly_less_than_background)
		},
		ConfirmationTarget::Lightning(LdkConfirmationTarget::ChannelCloseMinimum) => {
			// ChannelCloseMinimum is the floor we accept from a counterparty's proposed
			// cooperative close fee. We reduce it slightly so that we don't reject
			// proposals that are just below our Esplora estimate.
			let slightly_less = estimated_rate
				.to_sat_per_kwu()
				.saturating_sub(250)
				.max(FEERATE_FLOOR_SATS_PER_KW as u64);
			FeeRate::from_sat_per_kwu(slightly_less)
		},
		ConfirmationTarget::Lightning(LdkConfirmationTarget::MaximumFeeEstimate) => {
			// MaximumFeeEstimate is mostly used for protection against fee-inflation attacks. As
			// users were previously impacted by this limit being too restrictive (read: too low),
			// we bump it here a bit to give them some leeway.
			let slightly_bump = estimated_rate
				.to_sat_per_kwu()
				.saturating_mul(11)
				.saturating_div(10)
				.saturating_add(2500);
			FeeRate::from_sat_per_kwu(slightly_bump)
		},
		_ => estimated_rate,
	}
}

#[cfg(test)]
mod tests {
	use bitcoin::hashes::Hash;
	use bitcoin::{Amount, FeeRate, ScriptBuf, TxOut, WPubkeyHash, WScriptHash};
	use lightning::chain::chaininterface::FEERATE_FLOOR_SATS_PER_KW;

	use super::{
		splice_fee_rate_per_kw, splice_in_wallet_spend_sats, splice_out_fee_sats,
		LDK_HOLDER_DUST_LIMIT_SATS, LDK_SPLICE_P2WPKH_INPUT_WEIGHT, MIN_SPLICE_FEE_RATE,
		P2WPKH_INPUT_WEIGHT, P2WPKH_OUTPUT_WEIGHT, SPLICE_INITIATOR_WEIGHT,
	};

	#[test]
	fn splice_fee_rate_from_1_sat_per_vb_is_raised_to_the_floor() {
		let floor = FEERATE_FLOOR_SATS_PER_KW;
		assert_eq!(MIN_SPLICE_FEE_RATE.to_sat_per_kwu(), 250);
		assert_eq!(splice_fee_rate_per_kw(FeeRate::from_sat_per_vb_unchecked(1)), Some(floor));
		assert_eq!(splice_fee_rate_per_kw(FeeRate::from_sat_per_kwu(252)), Some(floor));
		assert_eq!(splice_fee_rate_per_kw(FeeRate::from_sat_per_kwu(253)), Some(253));
		// There's no upper bound, as for our estimates.
		assert_eq!(splice_fee_rate_per_kw(FeeRate::from_sat_per_vb_unchecked(300)), Some(75_000));
	}

	#[test]
	fn splice_fee_rate_below_1_sat_per_vb_is_refused() {
		assert_eq!(splice_fee_rate_per_kw(FeeRate::ZERO), None);
		assert_eq!(splice_fee_rate_per_kw(FeeRate::from_sat_per_kwu(249)), None);
		// 10 sat/vB given as sat/kW.
		assert_eq!(splice_fee_rate_per_kw(FeeRate::from_sat_per_kwu(10)), None);
		assert_eq!(
			splice_fee_rate_per_kw(FeeRate::from_sat_per_kwu(u64::from(u32::MAX) + 1)),
			None
		);
	}

	#[test]
	fn splice_out_fee_covers_our_share_of_the_splice_transaction() {
		// We pay for 597 WU of the splice transaction, plus our own output.
		let p2wpkh_output = TxOut {
			value: Amount::from_sat(100_000),
			script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros()),
		};
		assert_eq!(p2wpkh_output.weight().to_wu(), 124);
		// 721 WU at 2,500 sat/kW is 1,802.5 sats, and at 253 sat/kW 182.413 sats, rounded up.
		assert_eq!(splice_out_fee_sats(&p2wpkh_output, 2_500), 1_803);
		assert_eq!(splice_out_fee_sats(&p2wpkh_output, 253), 183);

		let p2wsh_output = TxOut {
			value: Amount::from_sat(100_000),
			script_pubkey: ScriptBuf::new_p2wsh(&WScriptHash::all_zeros()),
		};
		assert_eq!(p2wsh_output.weight().to_wu(), 172);
		assert_eq!(splice_out_fee_sats(&p2wsh_output, 2_500), 1_923);
	}

	#[test]
	fn p2wpkh_weights() {
		assert_eq!(P2WPKH_INPUT_WEIGHT, 272);
		assert_eq!(LDK_SPLICE_P2WPKH_INPUT_WEIGHT, 271);
		assert_eq!(P2WPKH_OUTPUT_WEIGHT, 124);
	}

	// The values LDK uses at rust-lightning 4d46c56, which `splice_in_wallet_spend_sats` and
	// `splice_out_fee_sats` copy. If one changes with a rust-lightning bump, check those functions
	// against LDK's again before updating it here.
	#[test]
	fn ldk_splice_constants() {
		// `TX_COMMON_FIELDS_WEIGHT`, the shared input (`BASE_INPUT_WEIGHT`,
		// `EMPTY_SCRIPT_SIG_WEIGHT` and `FUNDING_TRANSACTION_WITNESS_WEIGHT`, less 1 WU for
		// `grind_signatures`) and the P2WSH funding output.
		assert_eq!(SPLICE_INITIATOR_WEIGHT, 42 + 383 + 172);
		assert_eq!(LDK_HOLDER_DUST_LIMIT_SATS, 354);
	}

	#[test]
	fn splice_in_wallet_spend_keeps_change() {
		// We pay for 597 WU of the splice transaction, plus 271 WU per input: 868 WU, or 868 sats
		// at 1,000 sat/kW. The change pays another 124 WU for its own output.
		assert_eq!(splice_in_wallet_spend_sats(100_000, 1, 50_000, 1_000), 50_000 + 868 + 124);
		// A second input adds its own 271 WU.
		assert_eq!(splice_in_wallet_spend_sats(100_000, 2, 50_000, 1_000), 50_000 + 1_139 + 124);
		// 868 WU at 253 sat/kW is 219.604 sats, and 124 WU 31.372 sats, both rounded up.
		assert_eq!(splice_in_wallet_spend_sats(100_000, 1, 50_000, 253), 50_000 + 220 + 32);
	}

	#[test]
	fn splice_in_wallet_spend_drops_change_below_dust() {
		// With 353 sats left beyond the amount and the fee, there's no change.
		assert_eq!(splice_in_wallet_spend_sats(100_000, 1, 100_000 - 868 - 353, 1_000), 100_000);
		// With nothing left, the inputs are spent in full too.
		assert_eq!(splice_in_wallet_spend_sats(100_000, 1, 100_000 - 868, 1_000), 100_000);
	}

	#[test]
	fn splice_in_wallet_spend_drops_change_left_at_dust_after_its_own_fee() {
		// 478 sats left pays 124 sats for the change output, which leaves the dust limit of 354
		// sats, so the change is dropped.
		assert_eq!(splice_in_wallet_spend_sats(100_000, 1, 100_000 - 868 - 478, 1_000), 100_000);
		// One more sat and the change is kept.
		assert_eq!(
			splice_in_wallet_spend_sats(100_000, 1, 100_000 - 868 - 479, 1_000),
			100_000 - 355
		);
	}
}
