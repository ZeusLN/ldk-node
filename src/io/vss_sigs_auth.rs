// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! A [`VssHeaderProvider`] that signs a new `Authorization` header for every VSS request.
//!
//! Backported from vss-client-ng 0.5's `SigsAuthProvider` (this crate uses vss-client-ng 0.4,
//! which does not have it). The header is the one vss-server's `SignatureValidatingAuthorizer`
//! accepts: hex(compressed public key) followed by hex(compact ECDSA signature) followed by the
//! signing time in seconds since the UNIX epoch, as a decimal string. The signed message is
//! SHA256([`SIGNING_CONSTANT`] || public key || time). The server refuses a time more than 24
//! hours from its clock, so a header signed once at build time stops working after a day of
//! uptime. Signing per request avoids that.

use std::collections::HashMap;
use std::fmt::Write;
use std::time::SystemTime;

use async_trait::async_trait;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey, SignOnly};
use vss_client::headers::{VssHeaderProvider, VssHeaderProviderError};

/// The 64-byte constant that precedes the public key and time in the signed message.
pub const SIGNING_CONSTANT: &[u8] =
	b"VSS Signature Authorizer Signing Salt Constant..................";

fn unix_time_secs() -> u64 {
	SystemTime::now()
		.duration_since(SystemTime::UNIX_EPOCH)
		.expect("System time must be at least Jan 1, 1970")
		.as_secs()
}

fn build_token(secret_key: &SecretKey, secp_ctx: &Secp256k1<SignOnly>, now: u64) -> String {
	let pubkey = secret_key.public_key(secp_ctx).serialize();
	let time = now.to_string();

	let mut msg = Vec::with_capacity(SIGNING_CONSTANT.len() + pubkey.len() + time.len());
	msg.extend_from_slice(SIGNING_CONSTANT);
	msg.extend_from_slice(&pubkey);
	msg.extend_from_slice(time.as_bytes());
	let hash = sha256::Hash::hash(&msg);
	let sig = secp_ctx.sign_ecdsa(&Message::from_digest(hash.to_byte_array()), secret_key);

	let mut out = String::with_capacity((33 + 64) * 2 + time.len());
	for b in pubkey.iter().chain(sig.serialize_compact().iter()) {
		let _ = write!(&mut out, "{:02x}", b);
	}
	out.push_str(&time);
	out
}

/// Proves knowledge of a private key to the VSS server, with a newly signed header on every
/// request.
///
/// Any headers given in `default_headers` are sent as well, except `Authorization` in any
/// spelling, which this provider sets.
pub struct SigsAuthProvider {
	key: SecretKey,
	secp_ctx: Secp256k1<SignOnly>,
	default_headers: HashMap<String, String>,
	now: fn() -> u64,
}

impl SigsAuthProvider {
	/// Creates a provider that signs with `key`.
	pub fn new(key: SecretKey, default_headers: HashMap<String, String>) -> Self {
		Self::with_clock(key, default_headers, unix_time_secs)
	}

	fn with_clock(
		key: SecretKey, mut default_headers: HashMap<String, String>, now: fn() -> u64,
	) -> Self {
		// Header names are case-insensitive and vss-client keeps whichever spelling it inserts
		// last, so drop every spelling of a caller's Authorization, not only this one
		default_headers.retain(|name, _| !name.eq_ignore_ascii_case("Authorization"));
		Self { key, secp_ctx: Secp256k1::signing_only(), default_headers, now }
	}
}

#[async_trait]
impl VssHeaderProvider for SigsAuthProvider {
	async fn get_headers(
		&self, _request: &[u8],
	) -> Result<HashMap<String, String>, VssHeaderProviderError> {
		let mut headers = self.default_headers.clone();
		headers.insert(
			"Authorization".to_owned(),
			build_token(&self.key, &self.secp_ctx, (self.now)()),
		);
		Ok(headers)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	use std::str::FromStr;
	use std::sync::atomic::{AtomicU64, Ordering};

	use bitcoin::hex::FromHex;
	use bitcoin::secp256k1::ecdsa::Signature;
	use bitcoin::secp256k1::PublicKey;

	// The VSS signing key ZEUS derives at m/130'/0' from the "abandon ... about" mnemonic, and
	// the header ZEUS signed with it at 1760000000 back when it signed one header per build
	// (generateVssAuthHeaders, tested in ZEUS's utils/VssAuthUtils.test.ts).
	const ZEUS_KEY: &str = "9801f798e40abfb99ed5a060783cbb7909d9fe24471cd2892ac567165c848abd";
	const ZEUS_HEADER_AT_1760000000: &str = concat!(
		"036cfad5b223bae7981eed0548ef85908f8ad38817cc055d8b7ee8967902273842",
		"888ca4fbefa98c610f4177436f6c1c7967e3331ef3bc13a79bc87884b0482f64",
		"354d40649396833e1230c6004caf1b2a1bb3aab9e4bbe7c4d8f38b805877aefd",
		"1760000000"
	);

	fn zeus_key() -> SecretKey {
		SecretKey::from_str(ZEUS_KEY).unwrap()
	}

	const VALIDITY_WINDOW_SECS: u64 = 24 * 3600;

	// vss-server's SignatureValidatingAuthorizer::verify, including the 24 hour window check
	fn server_accepts(header: &str, now: u64) -> bool {
		if header.len() <= (33 + 64) * 2 {
			return false;
		}
		let pubkey = match <[u8; 33]>::from_hex(&header[..66]) {
			Ok(b) => match PublicKey::from_slice(&b) {
				Ok(pk) => pk,
				Err(_) => return false,
			},
			Err(_) => return false,
		};
		let sig = match <[u8; 64]>::from_hex(&header[66..(33 + 64) * 2]) {
			Ok(b) => match Signature::from_compact(&b) {
				Ok(s) => s,
				Err(_) => return false,
			},
			Err(_) => return false,
		};
		let time = &header[(33 + 64) * 2..];
		let signed_at = match time.parse::<u64>() {
			Ok(t) => t,
			Err(_) => return false,
		};
		if now.abs_diff(signed_at) > VALIDITY_WINDOW_SECS {
			return false;
		}
		let mut msg = SIGNING_CONSTANT.to_vec();
		msg.extend_from_slice(&pubkey.serialize());
		msg.extend_from_slice(time.as_bytes());
		let hash = sha256::Hash::hash(&msg);
		Secp256k1::verification_only()
			.verify_ecdsa(&Message::from_digest(hash.to_byte_array()), &sig, &pubkey)
			.is_ok()
	}

	#[test]
	fn signs_the_same_header_as_zeus() {
		let token = build_token(&zeus_key(), &Secp256k1::signing_only(), 1760000000);
		assert_eq!(token, ZEUS_HEADER_AT_1760000000);
	}

	#[test]
	fn server_accepts_the_header() {
		assert!(server_accepts(ZEUS_HEADER_AT_1760000000, 1760000000));
		let now = unix_time_secs();
		let token = build_token(&zeus_key(), &Secp256k1::signing_only(), now);
		assert!(server_accepts(&token, now));

		// A header whose time was changed after signing is refused
		let tampered = ZEUS_HEADER_AT_1760000000.replace("1760000000", "1760086400");
		assert!(!server_accepts(&tampered, 1760086400));
	}

	const INITIAL_TIME: u64 = 1760000000;
	const ADVANCE_25_HOURS_SECS: u64 = 25 * 3600;
	static CLOCK: AtomicU64 = AtomicU64::new(INITIAL_TIME);

	fn test_clock() -> u64 {
		CLOCK.fetch_add(ADVANCE_25_HOURS_SECS, Ordering::SeqCst)
	}

	#[tokio::test]
	async fn signs_a_new_header_for_every_request() {
		let mut defaults = HashMap::new();
		defaults.insert("X-Client".to_owned(), "zeus".to_owned());
		defaults.insert("authorization".to_owned(), "stale".to_owned());
		defaults.insert("AUTHORIZATION".to_owned(), "stale".to_owned());
		let provider = SigsAuthProvider::with_clock(zeus_key(), defaults, test_clock);

		let first = provider.get_headers(&[]).await.unwrap();
		let second = provider.get_headers(&[]).await.unwrap();
		let later = INITIAL_TIME + ADVANCE_25_HOURS_SECS;

		assert_eq!(first["Authorization"], ZEUS_HEADER_AT_1760000000);
		assert!(server_accepts(&first["Authorization"], INITIAL_TIME));
		assert!(!server_accepts(&first["Authorization"], later));
		assert!(second["Authorization"].ends_with(&later.to_string()));
		assert!(server_accepts(&second["Authorization"], later));
		assert_eq!(first["X-Client"], "zeus");
		assert_eq!(second["X-Client"], "zeus");
		// The caller's Authorization, in any spelling, is not sent alongside the signed one
		for headers in [&first, &second] {
			assert_eq!(headers.len(), 2);
			assert!(!headers.values().any(|v| v == "stale"));
		}
	}
}
