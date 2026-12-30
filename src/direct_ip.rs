//! Encryption of direct IP connections, which no rendezvous server vouches for.
//!
//! The controlled side offers a key exchange with its `Hash`. A controller that knows the offer
//! takes it, and both then prove the password over this very connection, so nobody in between can
//! pass the login on. The controller remembers the key it verified. Older peers ignore the offer
//! or send none, and connect unencrypted as before.

use crate::{
    client::{Data, Interface, LoginConfigHandler},
    common::{create_symmetric_key_msg, decode_id_pk_dtls, pk_to_fingerprint},
};
use base::message_proto::*;
use hbb_common::{
    anyhow::anyhow,
    bail,
    bytes::BytesMut,
    config::{Config, CONNECT_TIMEOUT, READ_TIMEOUT},
    protobuf::Message as _,
    rendezvous_proto::{ConnType, IdPk},
    sha2::{Digest, Sha256},
    sodiumoxide::crypto::{box_, generichash, secretbox, sign},
    tcp::{Encrypt, KxTranscript},
    timeout,
    tokio::{self, sync::mpsc::UnboundedReceiver},
    ResultType, Stream,
};
use std::convert::TryInto;

/// The version of `hbb_common`'s key exchange this runs, fixed so that newer builds still match.
const KX_VERSION: u32 = 1;
/// The peer option that keeps the verified key of a device, base64.
const OPTION_PEER_KEY: &str = "direct-ip-key";
/// What a device may send while the user looks at the fingerprint, video and audio aside.
const MAX_KEPT_MESSAGES: usize = 1024;

const CONTEXT_BINDING: &[u8] = b"rd-direct-ip-binding";
const CONTEXT_CONTROLLER: &[u8] = b"rd-direct-ip-controller";
const CONTEXT_HOST: &[u8] = b"rd-direct-ip-host";

/// Identifies one encrypted connection between two keys. Differs on the two sides of anyone in
/// between.
pub type Binding = [u8; 32];

fn keyed_hash(key: &[u8], parts: &[&[u8]]) -> ResultType<Binding> {
    let failed = |_| anyhow!("Failed to hash");
    let mut state = generichash::State::new(Some(32), Some(key)).map_err(failed)?;
    for part in parts {
        state
            .update(&(part.len() as u64).to_le_bytes())
            .map_err(failed)?;
        state.update(part).map_err(failed)?;
    }
    Ok(state.finalize().map_err(failed)?.as_ref().try_into()?)
}

fn binding(key: &secretbox::Key, identity: &[u8], t: &KxTranscript) -> ResultType<Binding> {
    keyed_hash(
        &key.0,
        &[CONTEXT_BINDING, identity, t.initiator_pk, t.responder_pk],
    )
}

/// What a controller sends for its password on an encrypted connection. Deliberately not the
/// plain login's `sha256(h1 + challenge)` with something added to the challenge: the peer picks
/// the challenge, so it could have an older controller compute the answer.
fn controller_proof(h1: &[u8], challenge: &str, binding: &[u8]) -> ResultType<Binding> {
    keyed_hash(h1, &[CONTEXT_CONTROLLER, challenge.as_bytes(), binding])
}

/// The password part of a login that answers `hash`.
pub fn login_password(h1: &[u8], hash: &Hash) -> Vec<u8> {
    if hash.direct_ip_binding.is_empty() {
        let mut hasher = Sha256::new();
        hasher.update(h1);
        hasher.update(&hash.challenge);
        return hasher.finalize()[..].into();
    }
    controller_proof(h1, &hash.challenge, &hash.direct_ip_binding)
        .map(|x| x.to_vec())
        .unwrap_or_default()
}

/// The controlled side's proof that it knows the password too.
pub fn host_proof(h1: &[u8], challenge: &str, binding: &[u8]) -> ResultType<Binding> {
    keyed_hash(h1, &[CONTEXT_HOST, challenge.as_bytes(), binding])
}

/// The controlled side of the key exchange, good for one connection.
pub struct Offer {
    message: DirectIpKeyOffer,
    pk: box_::PublicKey,
    sk: box_::SecretKey,
}

impl Offer {
    pub fn new() -> Option<Self> {
        let (sk, pk) = Config::get_key_pair();
        Self::signed_by(&sign::SecretKey::from_slice(&sk)?, pk)
    }

    fn signed_by(identity: &sign::SecretKey, identity_pk: Vec<u8>) -> Option<Self> {
        let (pk, sk) = box_::gen_keypair();
        // No ID: the offer goes to anyone who can reach the port.
        let signed = IdPk {
            pk: pk.0.to_vec().into(),
            kx_version: KX_VERSION,
            ..Default::default()
        }
        .write_to_bytes()
        .ok()?;
        Some(Self {
            message: DirectIpKeyOffer {
                identity: identity_pk.into(),
                signed_key: sign::sign(&signed, identity).into(),
                ..Default::default()
            },
            pk,
            sk,
        })
    }

    pub fn message(&self) -> DirectIpKeyOffer {
        self.message.clone()
    }

    /// Takes the controller's key. Everything sent on `stream` afterwards is encrypted.
    pub async fn accept(self, reply: &PublicKey, stream: &mut Stream) -> ResultType<Binding> {
        if reply.kx_version != KX_VERSION {
            bail!("Handshake failed: unsupported key exchange version");
        }
        let key = Encrypt::decode(&reply.symmetric_value, &reply.asymmetric_value, &self.sk)?;
        let transcript = KxTranscript {
            initiator_pk: &reply.asymmetric_value,
            responder_pk: &self.pk.0,
            advertised: KX_VERSION,
            picked: reply.kx_version,
        };
        let binding = binding(&key, &self.message.identity, &transcript)?;
        // Tells the controller which messages before it were still in the clear.
        let mut ack = Message::new();
        ack.set_public_key(PublicKey::new());
        timeout(CONNECT_TIMEOUT, stream.send(&ack)).await??;
        stream.set_negotiated_key(key, false, &transcript)?;
        Ok(binding)
    }
}

/// What became of a direct IP connection's `Hash`.
pub enum Outcome {
    /// Not a direct IP connection, or the peer does not encrypt them.
    Unchanged,
    Encrypted(Peer),
    /// The user did not want to go on, or was already told why it cannot.
    Closed,
}

/// What to do with a message from the device.
#[derive(Debug, PartialEq)]
pub enum Verdict {
    Handle,
    Ignore,
    Close,
}

/// The controlling side of an encrypted direct IP connection.
pub struct Peer {
    identity: Vec<u8>,
    challenge: String,
    binding: Binding,
    /// Known from before, or confirmed by the user.
    trusted: bool,
    logged_in: bool,
}

impl Peer {
    pub fn fingerprint(&self) -> String {
        pk_to_fingerprint(self.identity.clone())
    }

    /// To be called with every message before it is handled. Until a login by the right device,
    /// only what belongs to logging in gets through. That login starts the session, and the device
    /// is remembered. It has no proof of the password if it was accepted by hand; then the user is
    /// asked. Messages that arrive meanwhile go to `kept`; without `stream` nothing is read.
    pub async fn check(
        &mut self,
        msg: &Message,
        interface: &impl Interface,
        receiver: &mut UnboundedReceiver<Data>,
        stream: Option<&mut Stream>,
        kept: &mut Vec<BytesMut>,
    ) -> Verdict {
        if self.logged_in {
            return Verdict::Handle;
        }
        let login = match &msg.union {
            Some(message::Union::LoginResponse(login)) => login,
            Some(message::Union::Hash(_)) | Some(message::Union::TestDelay(_)) => {
                return Verdict::Handle
            }
            Some(message::Union::Misc(misc)) => {
                return match &misc.union {
                    Some(misc::Union::CloseReason(_)) | Some(misc::Union::PermissionInfo(_)) => {
                        Verdict::Handle
                    }
                    _ => Verdict::Ignore,
                }
            }
            _ => return Verdict::Ignore,
        };
        if !matches!(login.union, Some(login_response::Union::PeerInfo(_))) {
            return Verdict::Handle;
        }
        let h1 = interface.get_lch().read().unwrap().last_password();
        let verified = !h1.is_empty()
            && host_proof(&h1, &self.challenge, &self.binding)
                .map_or(false, |x| x[..] == login.direct_ip_proof[..]);
        if !verified && !self.trusted {
            let fingerprint = self.fingerprint();
            if !ask(
                "direct-ip-new-device-tip",
                &fingerprint,
                interface,
                receiver,
                stream,
                kept,
            )
            .await
            {
                return Verdict::Close;
            }
        }
        self.logged_in = true;
        interface
            .get_lch()
            .write()
            .unwrap()
            .set_option(OPTION_PEER_KEY.to_owned(), crate::encode64(&self.identity));
        Verdict::Handle
    }
}

/// Handles the `Hash` of a direct IP connection before it is answered: takes the offer if there is
/// one and warns if the device is not the one known at this address. To be called for every
/// `Hash`, because it also decides which proof the login uses. Messages that arrive meanwhile go
/// to `kept`, except those that need an answer here.
pub async fn on_hash(
    hash: &mut Hash,
    interface: &impl Interface,
    receiver: &mut UnboundedReceiver<Data>,
    stream: &mut Stream,
    kept: &mut Vec<BytesMut>,
) -> ResultType<Outcome> {
    // Ours, never the peer's to set.
    hash.direct_ip_binding.clear();
    let offer = hash.direct_ip_offer.take();
    let lc = interface.get_lch();
    if !crate::common::is_direct_ip_access(&interface.get_id()) {
        return Ok(Outcome::Unchanged);
    }
    if stream.is_secured() {
        // It could only be after an answer for an unencrypted login.
        bail!("Handshake failed: unexpected message");
    }
    let known = crate::decode64(lc.read().unwrap().get_option(OPTION_PEER_KEY)).unwrap_or_default();
    let Some(offer) = offer else {
        if !known.is_empty()
            && !ask(
                "direct-ip-not-encrypted-tip",
                "",
                interface,
                receiver,
                Some(stream),
                kept,
            )
            .await
        {
            return Ok(Outcome::Closed);
        }
        return Ok(Outcome::Unchanged);
    };
    let mut peer = take_offer(&offer, &hash.challenge, stream, kept).await?;
    // The peer measures no further delay, and in the end gives up, until this is answered.
    for bytes in std::mem::take(kept) {
        match Message::parse_from_bytes(&bytes)?.union {
            Some(message::Union::TestDelay(t)) => interface.handle_test_delay(t, stream).await,
            _ => kept.push(bytes),
        }
    }
    peer.trusted = peer.identity == known;
    if !peer.trusted {
        let tip = if !known.is_empty() {
            Some("direct-ip-key-changed-tip")
        } else {
            // Nothing the device could prove first: the user there is asked to accept, or it gets
            // the password of an account.
            let lc = lc.read().unwrap();
            let sends_account = lc.is_terminal_admin && lc.conn_type == ConnType::TERMINAL;
            (lc.skips_saved_password() || sends_account).then_some("direct-ip-new-device-tip")
        };
        if let Some(tip) = tip {
            let fingerprint = peer.fingerprint();
            if !ask(tip, &fingerprint, interface, receiver, Some(stream), kept).await {
                return Ok(Outcome::Closed);
            }
            peer.trusted = true;
        }
    }
    hash.direct_ip_binding = peer.binding.to_vec().into();
    Ok(Outcome::Encrypted(peer))
}

async fn take_offer(
    offer: &DirectIpKeyOffer,
    challenge: &str,
    stream: &mut Stream,
    kept: &mut Vec<BytesMut>,
) -> ResultType<Peer> {
    let identity = sign::PublicKey::from_slice(&offer.identity)
        .ok_or_else(|| anyhow!("Handshake failed: invalid key of the peer"))?;
    let (_, their_pk, _, advertised) = decode_id_pk_dtls(&offer.signed_key, &identity)?;
    if advertised != KX_VERSION {
        bail!("Handshake failed: unsupported key exchange version");
    }
    let (asymmetric_value, symmetric_value, key) = create_symmetric_key_msg(their_pk);
    let mut msg = Message::new();
    msg.set_public_key(PublicKey {
        asymmetric_value: asymmetric_value.clone(),
        symmetric_value,
        kx_version: KX_VERSION,
        ..Default::default()
    });
    timeout(CONNECT_TIMEOUT, stream.send(&msg)).await??;
    loop {
        let Some(bytes) = timeout(READ_TIMEOUT, stream.next()).await? else {
            bail!("Reset by the peer");
        };
        let bytes = bytes?;
        let msg = Message::parse_from_bytes(&bytes)?;
        if matches!(msg.union, Some(message::Union::PublicKey(_))) {
            break;
        }
        keep(bytes, kept)?;
    }
    let transcript = KxTranscript {
        initiator_pk: &asymmetric_value,
        responder_pk: &their_pk,
        advertised: KX_VERSION,
        picked: KX_VERSION,
    };
    let binding = binding(&key, &offer.identity, &transcript)?;
    stream.set_negotiated_key(key, true, &transcript)?;
    Ok(Peer {
        identity: offer.identity.to_vec(),
        challenge: challenge.to_owned(),
        binding,
        trusted: false,
        logged_in: false,
    })
}

fn keep(bytes: BytesMut, kept: &mut Vec<BytesMut>) -> ResultType<()> {
    if kept.len() >= MAX_KEPT_MESSAGES {
        bail!("Too many messages before the connection was confirmed");
    }
    kept.push(bytes);
    Ok(())
}

/// Shows `tip` with the fingerprint and waits for the user, keeping the connection on `stream`
/// alive meanwhile. Video and audio are dropped, everything else that arrives goes to `kept`.
async fn ask(
    tip: &str,
    fingerprint: &str,
    interface: &impl Interface,
    receiver: &mut UnboundedReceiver<Data>,
    mut stream: Option<&mut Stream>,
    kept: &mut Vec<BytesMut>,
) -> bool {
    let mut text = crate::lang::translate(tip.to_owned());
    if !fingerprint.is_empty() {
        text = format!("{text}\n\n{fingerprint}");
    }
    interface.msgbox(
        "insecure-connection-nocancel-hasclose",
        "Confirm the remote device",
        &text,
        "",
    );
    let mut dropped_video = false;
    loop {
        tokio::select! {
            data = receiver.recv() => match data {
                Some(Data::ContinueInsecureConnection) => {
                    if dropped_video {
                        // Decoding can only start with a key frame.
                        interface.send(Data::Message(LoginConfigHandler::refresh()));
                    }
                    return true;
                }
                Some(Data::RejectInsecureConnection) | Some(Data::Close) | None => return false,
                _ => {}
            },
            res = async {
                match stream.as_deref_mut() {
                    Some(stream) => stream.next().await,
                    None => std::future::pending().await,
                }
            } => {
                let Some(Ok(bytes)) = res else {
                    interface.on_establish_connection_error("Reset by the peer".to_owned());
                    return false;
                };
                match Message::parse_from_bytes(&bytes).map(|x| x.union) {
                    Ok(Some(message::Union::TestDelay(t))) => {
                        if let Some(stream) = stream.as_deref_mut() {
                            interface.handle_test_delay(t, stream).await;
                        }
                    }
                    Ok(Some(message::Union::VideoFrame(_))) => dropped_video = true,
                    Ok(Some(message::Union::AudioFrame(_))) => {}
                    _ => {
                        if let Err(err) = keep(bytes, kept) {
                            interface.on_establish_connection_error(err.to_string());
                            return false;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(all(test, feature = "flutter"))]
mod tests;
