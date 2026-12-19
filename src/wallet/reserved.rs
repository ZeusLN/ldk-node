// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::{HashMap, HashSet};

use bitcoin::{FeeRate, OutPoint, Txid};

/// What the funding transaction of a channel we're opening is built with.
pub(crate) struct PendingFunding {
	/// The fee rate the funds for the open were checked at.
	pub(crate) fee_rate: FeeRate,
	/// The inputs the funding transaction spends: the ones the funds check selected, or the UTXOs
	/// given for the open.
	pub(crate) inputs: Vec<OutPoint>,
}

/// A funding transaction we built.
struct BuiltFunding {
	txid: Txid,
	/// The inputs it spends that our wallet hasn't seen spent yet.
	inputs: Vec<OutPoint>,
}

/// The outputs of ours that the funding transactions of channels we're opening spend, and those
/// we contribute to splice-ins, from when they're selected until our wallet sees them spent.
///
/// Our wallet learns of a funding or splice transaction from the chain source, at the first sync
/// after its broadcast, and counts its inputs as ours to spend until then. So while they're
/// reserved here, nothing else may spend them, and they don't count toward what we can spend.
///
/// The wallet lock is held from reading what's reserved until reserving what was selected around
/// it, so that no two selections can pick the same output. Reservations aren't persisted: a
/// restart releases them all.
#[derive(Default)]
pub(crate) struct ReservedOutpoints {
	/// By `user_channel_id`: what the funding transaction of a channel we're opening is built
	/// with, until it's built.
	pending_fundings: HashMap<u128, PendingFunding>,
	/// By `user_channel_id`: a funding transaction we built.
	built_fundings: HashMap<u128, BuiltFunding>,
	/// By `user_channel_id`: the inputs we contributed to splice-ins of a channel.
	splice_ins: HashMap<u128, Vec<OutPoint>>,
}

impl ReservedOutpoints {
	/// Reserves the inputs of `funding` for the funding transaction of the channel with
	/// `user_channel_id`.
	pub(crate) fn insert_pending_funding(
		&mut self, user_channel_id: u128, funding: PendingFunding,
	) {
		self.pending_fundings.insert(user_channel_id, funding);
	}

	/// Returns whether `user_channel_id` has a pending funding reservation.
	pub(crate) fn has_pending_funding(&self, user_channel_id: u128) -> bool {
		self.pending_fundings.contains_key(&user_channel_id)
	}

	/// Returns what the funding transaction of the channel with `user_channel_id` is built with,
	/// if set. Its inputs are no longer reserved: the caller builds the transaction and reserves
	/// what it spends with [`Self::insert_built_funding`], without releasing the wallet lock.
	pub(crate) fn take_pending_funding(&mut self, user_channel_id: u128) -> Option<PendingFunding> {
		self.pending_fundings.remove(&user_channel_id)
	}

	/// Reserves `inputs`, which the funding transaction with `txid` we built for the channel with
	/// `user_channel_id` spends.
	pub(crate) fn insert_built_funding(
		&mut self, user_channel_id: u128, txid: Txid, inputs: Vec<OutPoint>,
	) {
		self.built_fundings.insert(user_channel_id, BuiltFunding { txid, inputs });
	}

	/// Releases what's reserved for the funding transaction of the channel with
	/// `user_channel_id`, built or not.
	pub(crate) fn release_funding(&mut self, user_channel_id: u128) {
		self.pending_fundings.remove(&user_channel_id);
		self.built_fundings.remove(&user_channel_id);
	}

	/// Releases what's reserved for the funding transaction of the channel with
	/// `user_channel_id` if it isn't built yet.
	pub(crate) fn release_pending_funding(&mut self, user_channel_id: u128) {
		self.pending_fundings.remove(&user_channel_id);
	}

	/// Releases the inputs of the funding transaction with `txid` we built, if any.
	pub(crate) fn release_built_funding(&mut self, txid: Txid) {
		self.built_fundings.retain(|_, funding| funding.txid != txid);
	}

	/// Reserves `inputs`, which we contribute to a splice-in of the channel with
	/// `user_channel_id`.
	pub(crate) fn insert_splice_in(
		&mut self, user_channel_id: u128, inputs: impl IntoIterator<Item = OutPoint>,
	) {
		self.splice_ins.entry(user_channel_id).or_default().extend(inputs);
	}

	/// Releases `inputs`, contributed to a splice-in of the channel with `user_channel_id` that
	/// wasn't started or failed.
	pub(crate) fn release_splice_in(&mut self, user_channel_id: u128, inputs: &[OutPoint]) {
		if let Some(reserved) = self.splice_ins.get_mut(&user_channel_id) {
			reserved.retain(|input| !inputs.contains(input));
			if reserved.is_empty() {
				self.splice_ins.remove(&user_channel_id);
			}
		}
	}

	/// Releases the inputs of built funding transactions and of splice-ins that our wallet no
	/// longer holds unspent: it has seen them spent, and leaves them out by itself from here on.
	pub(crate) fn release_spent(&mut self, is_unspent: impl Fn(&OutPoint) -> bool) {
		self.built_fundings.retain(|_, funding| {
			funding.inputs.retain(|input| is_unspent(input));
			!funding.inputs.is_empty()
		});
		self.splice_ins.retain(|_, inputs| {
			inputs.retain(|input| is_unspent(input));
			!inputs.is_empty()
		});
	}

	pub(crate) fn is_empty(&self) -> bool {
		self.pending_fundings.is_empty()
			&& self.built_fundings.is_empty()
			&& self.splice_ins.is_empty()
	}

	/// Returns all reserved outputs.
	pub(crate) fn outpoints(&self) -> HashSet<OutPoint> {
		let pending = self.pending_fundings.values().flat_map(|funding| funding.inputs.iter());
		let built = self.built_fundings.values().flat_map(|funding| funding.inputs.iter());
		pending.chain(built).chain(self.splice_ins.values().flatten()).copied().collect()
	}
}

#[cfg(test)]
mod tests {
	use bitcoin::hashes::Hash;
	use bitcoin::{FeeRate, OutPoint, Txid};

	use super::{PendingFunding, ReservedOutpoints};

	fn txid(byte: u8) -> Txid {
		Txid::from_byte_array([byte; 32])
	}

	fn outpoint(byte: u8) -> OutPoint {
		OutPoint { txid: Txid::from_byte_array([byte; 32]), vout: 0 }
	}

	fn pending_funding(inputs: Vec<OutPoint>) -> PendingFunding {
		PendingFunding { fee_rate: FeeRate::from_sat_per_kwu(253), inputs }
	}

	#[test]
	fn a_funding_keeps_its_inputs_reserved_from_the_check_until_it_is_released() {
		let mut reserved = ReservedOutpoints::default();
		assert!(reserved.is_empty());

		reserved.insert_pending_funding(1, pending_funding(vec![outpoint(1), outpoint(2)]));
		reserved.insert_pending_funding(2, pending_funding(vec![outpoint(3)]));
		assert_eq!(reserved.outpoints(), [outpoint(1), outpoint(2), outpoint(3)].into());

		// Building the first funding transaction hands over its inputs, to be reserved again as
		// the ones it spends.
		let funding = reserved.take_pending_funding(1).unwrap();
		assert_eq!(funding.inputs, vec![outpoint(1), outpoint(2)]);
		assert_eq!(reserved.outpoints(), [outpoint(3)].into());
		assert!(reserved.take_pending_funding(1).is_none());
		reserved.insert_built_funding(1, txid(10), funding.inputs);
		assert_eq!(reserved.outpoints(), [outpoint(1), outpoint(2), outpoint(3)].into());

		// A channel that isn't created, or whose funding transaction LDK doesn't take, releases its
		// inputs, whether that transaction was built or not.
		reserved.release_funding(1);
		assert_eq!(reserved.outpoints(), [outpoint(3)].into());
		reserved.release_funding(2);
		assert!(reserved.is_empty());
	}

	#[test]
	fn inputs_our_wallet_sees_spent_are_released_only_for_built_fundings() {
		let mut reserved = ReservedOutpoints::default();
		reserved.insert_pending_funding(1, pending_funding(vec![outpoint(1)]));
		reserved.insert_built_funding(2, txid(20), vec![outpoint(2), outpoint(3)]);
		reserved.insert_built_funding(3, txid(30), vec![outpoint(4)]);

		// Our wallet has seen the transaction spending the second output and the fourth.
		let spent = [outpoint(2), outpoint(4)];
		reserved.release_spent(|outpoint| !spent.contains(outpoint));
		assert_eq!(reserved.outpoints(), [outpoint(1), outpoint(3)].into());

		// An input of a funding transaction still to be built stays set for it, so that building
		// it fails rather than spending fewer inputs than were checked.
		reserved.release_spent(|_| false);
		assert_eq!(reserved.outpoints(), [outpoint(1)].into());
		assert_eq!(reserved.take_pending_funding(1).unwrap().inputs, vec![outpoint(1)]);
		assert!(reserved.is_empty());
	}

	#[test]
	fn a_closed_channel_keeps_its_built_funding_reserved_until_ldk_discards_it() {
		let mut reserved = ReservedOutpoints::default();
		reserved.insert_pending_funding(1, pending_funding(vec![outpoint(1)]));
		reserved.insert_built_funding(2, txid(20), vec![outpoint(2)]);
		reserved.insert_splice_in(3, [outpoint(3)]);

		// The three channels close. A funding transaction not built yet never will be, but one
		// that was, like a splice transaction, may have been broadcast before our wallet saw it.
		for user_channel_id in 1..=3 {
			reserved.release_pending_funding(user_channel_id);
		}
		assert_eq!(reserved.outpoints(), [outpoint(2), outpoint(3)].into());

		// LDK discards the funding transaction it never broadcast. Discarding another transaction,
		// such as a splice transaction, releases no funding's inputs.
		reserved.release_built_funding(txid(30));
		assert_eq!(reserved.outpoints(), [outpoint(2), outpoint(3)].into());
		reserved.release_built_funding(txid(20));
		assert_eq!(reserved.outpoints(), [outpoint(3)].into());
	}

	#[test]
	fn a_splice_in_keeps_its_inputs_reserved_until_it_fails_or_our_wallet_sees_them_spent() {
		let mut reserved = ReservedOutpoints::default();
		reserved.insert_splice_in(1, [outpoint(1), outpoint(2)]);
		reserved.insert_splice_in(1, [outpoint(3)]);
		reserved.insert_splice_in(2, [outpoint(4)]);
		reserved.insert_splice_in(3, [outpoint(5)]);
		let all = [outpoint(1), outpoint(2), outpoint(3), outpoint(4), outpoint(5)];
		assert_eq!(reserved.outpoints(), all.into());

		// A splice of the first channel fails, and returns only its own inputs.
		reserved.release_splice_in(1, &[outpoint(1), outpoint(2)]);
		assert_eq!(reserved.outpoints(), [outpoint(3), outpoint(4), outpoint(5)].into());

		// Our wallet has seen the transactions of the remaining ones.
		reserved.release_spent(|_| false);
		assert!(reserved.is_empty());
	}
}
