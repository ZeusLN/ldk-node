// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::ops::Deref;
use std::sync::Arc;

use bitcoin::secp256k1::PublicKey;
use lightning::ln::peer_handler::{CompositeCustomMessage, CustomMessageHandler};
use lightning::ln::wire::CustomMessageReader;
use lightning::util::logger::Logger;
use lightning::util::ser::LengthLimitedRead;
use lightning_liquidity::lsps0::ser::RawLSPSMessage;
use lightning_types::features::{InitFeatures, NodeFeatures};

pub(crate) use lightning::log_error;

use crate::liquidity::LiquiditySource;
use crate::pq::{LocalPqChannelManager, PqWireMessage};

pub(crate) struct NodeCustomMessageHandler<L: Deref>
where
	L::Target: Logger,
{
	liquidity: Option<(Arc<LiquiditySource<L>>, L)>,
	pq_channels: Option<Arc<LocalPqChannelManager>>,
}

impl<L: Deref> NodeCustomMessageHandler<L>
where
	L::Target: Logger,
{
	pub(crate) fn new_liquidity(
		liquidity_source: Arc<LiquiditySource<L>>, logger: L,
		pq_channels: Option<Arc<LocalPqChannelManager>>,
	) -> Self {
		Self { liquidity: Some((liquidity_source, logger)), pq_channels }
	}

	pub(crate) fn new_ignoring(pq_channels: Option<Arc<LocalPqChannelManager>>) -> Self {
		Self { liquidity: None, pq_channels }
	}
}

impl<L: Deref> CustomMessageReader for NodeCustomMessageHandler<L>
where
	L::Target: Logger,
{
	type CustomMessage = CompositeCustomMessage<RawLSPSMessage, PqWireMessage>;

	fn read<RD: LengthLimitedRead>(
		&self, message_type: u16, buffer: &mut RD,
	) -> Result<Option<Self::CustomMessage>, lightning::ln::msgs::DecodeError> {
		if let Some((liquidity_source, _)) = &self.liquidity {
			if let Some(msg) = liquidity_source.liquidity_manager().read(message_type, buffer)? {
				return Ok(Some(CompositeCustomMessage::First(msg)));
			}
		}
		if let Some(pq_channels) = &self.pq_channels {
			if let Some(msg) = pq_channels.read(message_type, buffer)? {
				return Ok(Some(CompositeCustomMessage::Second(msg)));
			}
		}
		Ok(None)
	}
}

impl<L: Deref> CustomMessageHandler for NodeCustomMessageHandler<L>
where
	L::Target: Logger,
{
	fn handle_custom_message(
		&self, msg: Self::CustomMessage, sender_node_id: PublicKey,
	) -> Result<(), lightning::ln::msgs::LightningError> {
		match msg {
			CompositeCustomMessage::First(lsps_msg) => {
				if let Some((liquidity_source, logger)) = &self.liquidity {
					let result = liquidity_source
						.liquidity_manager()
						.handle_custom_message(lsps_msg.clone(), sender_node_id);
					if let Err(ref e) = result {
						log_error!(
							logger,
							"LSPS message handling failed for peer {}: {}. Raw payload: {}",
							sender_node_id,
							e.err,
							lsps_msg.payload
						);
					}
					result
				} else {
					Ok(())
				}
			},
			CompositeCustomMessage::Second(pq_msg) => {
				if let Some(pq_channels) = &self.pq_channels {
					pq_channels.handle_custom_message(pq_msg, sender_node_id)
				} else {
					Ok(())
				}
			},
		}
	}

	fn get_and_clear_pending_msg(&self) -> Vec<(PublicKey, Self::CustomMessage)> {
		let mut out = Vec::new();
		if let Some((liquidity_source, _)) = &self.liquidity {
			out.extend(
				liquidity_source
					.liquidity_manager()
					.get_and_clear_pending_msg()
					.into_iter()
					.map(|(pk, msg)| (pk, CompositeCustomMessage::First(msg))),
			);
		}
		if let Some(pq_channels) = &self.pq_channels {
			out.extend(
				pq_channels
					.get_and_clear_pending_msg()
					.into_iter()
					.map(|(pk, msg)| (pk, CompositeCustomMessage::Second(msg))),
			);
		}
		out
	}

	fn provided_node_features(&self) -> NodeFeatures {
		let mut features = NodeFeatures::empty();
		if let Some((liquidity_source, _)) = &self.liquidity {
			features |= liquidity_source.liquidity_manager().provided_node_features();
		}
		if let Some(pq_channels) = &self.pq_channels {
			features |= pq_channels.provided_node_features();
		}
		features
	}

	fn provided_init_features(&self, their_node_id: PublicKey) -> InitFeatures {
		let mut features = InitFeatures::empty();
		if let Some((liquidity_source, _)) = &self.liquidity {
			features |= liquidity_source.liquidity_manager().provided_init_features(their_node_id);
		}
		if let Some(pq_channels) = &self.pq_channels {
			features |= pq_channels.provided_init_features(their_node_id);
		}
		features
	}

	fn peer_connected(
		&self, their_node_id: PublicKey, msg: &lightning::ln::msgs::Init, inbound: bool,
	) -> Result<(), ()> {
		if let Some((liquidity_source, _)) = &self.liquidity {
			liquidity_source.liquidity_manager().peer_connected(their_node_id, msg, inbound)?;
		}
		if let Some(pq_channels) = &self.pq_channels {
			pq_channels.peer_connected(their_node_id, msg, inbound)?;
		}
		Ok(())
	}

	fn peer_disconnected(&self, their_node_id: PublicKey) {
		if let Some((liquidity_source, _)) = &self.liquidity {
			liquidity_source.liquidity_manager().peer_disconnected(their_node_id);
		}
		if let Some(pq_channels) = &self.pq_channels {
			pq_channels.peer_disconnected(their_node_id);
		}
	}
}
