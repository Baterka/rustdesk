use super::*;
use crate::{
    flutter::FlutterHandler,
    server::{create_tcp_connection, ConnectionMeta},
    ui_session_interface::Session,
};
use hbb_common::{
    config::{compute_permanent_password_h1, PeerConfig},
    password_security::{temporary_password, update_temporary_password},
    rendezvous_proto::ConnType,
    tcp::FramedStream,
    tokio::{
        net::{TcpListener, TcpStream},
        sync::mpsc::{unbounded_channel, UnboundedSender},
    },
};

type Ui = (
    Session<FlutterHandler>,
    UnboundedSender<Data>,
    UnboundedReceiver<Data>,
    String,
);

async fn connection() -> (Stream, Stream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ours = TcpStream::connect(addr).await.unwrap();
    let (theirs, their_addr) = listener.accept().await.unwrap();
    (
        Stream::Tcp(FramedStream::from(ours, addr)),
        Stream::Tcp(FramedStream::from(theirs, their_addr)),
    )
}

/// RustDesk's own controlled side on a loopback connection.
async fn device() -> Stream {
    let (ours, theirs) = connection().await;
    let meta = ConnectionMeta {
        is_direct_ip: true,
        ..Default::default()
    };
    tokio::spawn(create_tcp_connection(
        crate::server::new_for_test(),
        theirs,
        "127.0.0.1:1".parse().unwrap(),
        false,
        meta,
    ));
    ours
}

/// A controller that forwards a port, which needs no desktop on the controlled side.
fn controller(password: &str, port: u16) -> Ui {
    let session = Session::<FlutterHandler>::default();
    {
        let mut lc = session.lc.write().unwrap();
        // An address of its own per test: the known key is kept by address.
        lc.initialize(
            format!("127.0.0.1:{port}"),
            ConnType::PORT_FORWARD,
            None,
            false,
            None,
            None,
            None,
            "",
        );
        lc.port_forward = ("127.0.0.1".to_owned(), port as _);
    }
    let (tx, rx) = unbounded_channel();
    (session, tx, rx, password.to_owned())
}

async fn message(stream: &mut Stream) -> Option<Message> {
    let bytes = stream.next_timeout(5000).await?.ok()?;
    Message::parse_from_bytes(&bytes).ok()
}

async fn hash(stream: &mut Stream) -> Hash {
    loop {
        if let Some(message::Union::Hash(hash)) = message(stream).await.unwrap().union {
            return hash;
        }
    }
}

async fn login_response(stream: &mut Stream) -> Option<Message> {
    loop {
        let msg = message(stream).await?;
        if matches!(msg.union, Some(message::Union::LoginResponse(_))) {
            return Some(msg);
        }
    }
}

fn error(msg: &Option<Message>) -> &str {
    msg.as_ref()
        .map(|x| x.login_response().error())
        .unwrap_or_default()
}

/// Runs the controller up to its login request.
async fn log_in(ui: &mut Ui, stream: &mut Stream) -> Outcome {
    let mut hash = hash(stream).await;
    let outcome = on_hash(&mut hash, &ui.0, &mut ui.2, stream, &mut Vec::new())
        .await
        .unwrap();
    if !matches!(outcome, Outcome::Closed) {
        assert!(
            ui.0.handle_hash(&ui.3, hash, &mut Default::default(), stream)
                .await
        );
    }
    outcome
}

fn encrypted(outcome: Outcome) -> Peer {
    match outcome {
        Outcome::Encrypted(peer) => peer,
        _ => panic!("not encrypted"),
    }
}

async fn check(ui: &mut Ui, peer: &mut Peer, msg: &Message) -> Verdict {
    peer.check(msg, &ui.0, &mut ui.2, None, &mut Vec::new())
        .await
}

fn known_key(ui: &Ui) -> String {
    PeerConfig::load(&ui.0.get_id())
        .options
        .get(OPTION_PEER_KEY)
        .cloned()
        .unwrap_or_default()
}

fn set_known_key(ui: &Ui, key: &[u8]) {
    ui.0.lc
        .write()
        .unwrap()
        .set_option(OPTION_PEER_KEY.to_owned(), crate::encode64(key));
}

/// The tests share the process-wide password and registry of connections before login. Dropping
/// the runtime before the lock ends the connections a test leaves behind.
fn run(test: impl std::future::Future<Output = ()>) {
    crate::trusted_devices::tests::initialize_config();
    let _serial = crate::server::unauthorized_tests_lock();
    // Another test may have left two-factor authentication on.
    Config::set_option("2fa".to_owned(), "".to_owned());
    if temporary_password().is_empty() {
        update_temporary_password();
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(test);
}

#[test]
fn password_login_is_encrypted_and_remembers_the_device() {
    run(async {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = target.local_addr().unwrap().port();
        let mut ui = controller(&temporary_password(), port);
        let mut stream = device().await;

        let mut peer = encrypted(log_in(&mut ui, &mut stream).await);
        assert!(stream.is_secured());
        let login = login_response(&mut stream).await;
        assert_eq!(error(&login), "");
        assert!(known_key(&ui).is_empty());
        // Nobody is there to answer a question, so there must be none.
        drop(std::mem::replace(&mut ui.1, unbounded_channel().0));
        assert_eq!(
            check(&mut ui, &mut peer, &login.unwrap()).await,
            Verdict::Handle
        );
        assert_eq!(
            known_key(&ui),
            crate::encode64(Config::get_key_pair().1),
            "the key is remembered"
        );
    });
}

#[test]
fn wrong_password_is_refused() {
    run(async {
        let mut ui = controller("not the password", 1001);
        let mut stream = device().await;
        encrypted(log_in(&mut ui, &mut stream).await);
        let login = login_response(&mut stream).await;
        assert_eq!(error(&login), crate::client::LOGIN_MSG_PASSWORD_WRONG);
        assert!(known_key(&ui).is_empty());
    });
}

/// Someone in the middle encrypts with both sides and passes the login on.
#[test]
fn login_cannot_be_passed_on_by_someone_in_the_middle() {
    run(async {
        let mut ui = controller(&temporary_password(), 1002);
        let (mut stream, mut middle) = connection().await;
        let (their_pk, their_sk) = sign::gen_keypair();

        let middle = tokio::spawn(async move {
            let mut to_device = device().await;
            let real = hash(&mut to_device).await;
            let offer = Offer::signed_by(&their_sk, their_pk.0.to_vec()).unwrap();
            let mut msg = Message::new();
            msg.set_hash(Hash {
                direct_ip_offer: Some(offer.message()).into(),
                ..real.clone()
            });
            middle.send(&msg).await.unwrap();
            let reply = message(&mut middle).await.unwrap();
            offer.accept(reply.public_key(), &mut middle).await.unwrap();
            let login = message(&mut middle).await.unwrap();
            assert!(!login.login_request().password.is_empty());
            take_offer(
                &real.direct_ip_offer,
                &real.challenge,
                &mut to_device,
                &mut Vec::new(),
            )
            .await
            .unwrap();
            to_device.send(&login).await.unwrap();
            login_response(&mut to_device).await
        });
        encrypted(log_in(&mut ui, &mut stream).await);
        assert_eq!(
            error(&middle.await.unwrap()),
            crate::client::LOGIN_MSG_PASSWORD_WRONG
        );
    });
}

/// The controller is made to log in without encryption, on a challenge that would be the right
/// one if the encrypted login only added to it.
#[test]
fn unencrypted_login_is_no_use_on_an_encrypted_connection() {
    run(async {
        let mut ui = controller(&temporary_password(), 1003);
        let (mut stream, mut middle) = connection().await;

        let middle = tokio::spawn(async move {
            let mut to_device = device().await;
            let real = hash(&mut to_device).await;
            let peer = take_offer(
                &real.direct_ip_offer,
                &real.challenge,
                &mut to_device,
                &mut Vec::new(),
            )
            .await
            .unwrap();
            let mut msg = Message::new();
            msg.set_hash(Hash {
                salt: real.salt.clone(),
                challenge: real.challenge.clone(),
                // The controller must not believe this from the wire.
                direct_ip_binding: peer.binding.to_vec().into(),
                ..Default::default()
            });
            middle.send(&msg).await.unwrap();
            let login = message(&mut middle).await.unwrap();
            to_device.send(&login).await.unwrap();
            login_response(&mut to_device).await
        });
        assert!(matches!(
            log_in(&mut ui, &mut stream).await,
            Outcome::Unchanged
        ));
        assert_eq!(
            error(&middle.await.unwrap()),
            crate::client::LOGIN_MSG_PASSWORD_WRONG
        );
    });
}

/// After the key exchange, another challenge could only be there to get an unencrypted answer.
#[test]
fn second_challenge_ends_the_connection() {
    run(async {
        let mut ui = controller(&temporary_password(), 1004);
        let mut stream = device().await;
        encrypted(log_in(&mut ui, &mut stream).await);
        let mut hash = Hash {
            challenge: "again".to_owned(),
            ..Default::default()
        };
        assert!(
            on_hash(&mut hash, &ui.0, &mut ui.2, &mut stream, &mut Vec::new())
                .await
                .is_err()
        );
    });
}

/// The device has another key than before, or does not encrypt any more: the user decides before
/// anything is sent.
#[test]
fn unexpected_device_needs_the_user() {
    run(async {
        let (other, _) = sign::gen_keypair();
        for go_on in [false, true] {
            let mut ui = controller(&temporary_password(), 1005);
            set_known_key(&ui, &other.0);
            ui.1.send(if go_on {
                Data::ContinueInsecureConnection
            } else {
                Data::RejectInsecureConnection
            })
            .unwrap();
            let mut stream = device().await;
            let outcome = log_in(&mut ui, &mut stream).await;
            assert_eq!(matches!(outcome, Outcome::Encrypted(_)), go_on);
            assert!(ui.2.try_recv().is_err(), "the user was asked");

            let (mut stream, mut old_device) = connection().await;
            let mut msg = Message::new();
            msg.set_hash(Hash::default());
            old_device.send(&msg).await.unwrap();
            ui.1.send(if go_on {
                Data::ContinueInsecureConnection
            } else {
                Data::Close
            })
            .unwrap();
            let outcome = log_in(&mut ui, &mut stream).await;
            assert_eq!(matches!(outcome, Outcome::Unchanged), go_on);
            assert!(ui.2.try_recv().is_err(), "the user was asked");
            drop(stream);
            assert_eq!(message(&mut old_device).await.is_some(), go_on);
        }
    });
}

/// Without proof that the device knows the password, here because the login was accepted by hand,
/// the user confirms the fingerprint.
#[test]
fn login_without_proof_needs_the_user() {
    run(async {
        for go_on in [false, true] {
            let mut ui = controller(&temporary_password(), 1006);
            let mut stream = device().await;
            let mut peer = encrypted(log_in(&mut ui, &mut stream).await);
            let mut msg = Message::new();
            let mut login = LoginResponse::new();
            login.set_peer_info(PeerInfo::new());
            msg.set_login_response(login);
            ui.1.send(if go_on {
                Data::ContinueInsecureConnection
            } else {
                Data::RejectInsecureConnection
            })
            .unwrap();
            let mut clipboard = Message::new();
            clipboard.set_clipboard(Clipboard::new());
            assert_eq!(
                check(&mut ui, &mut peer, &clipboard).await,
                Verdict::Ignore,
                "nothing gets through before the login"
            );
            let verdict = check(&mut ui, &mut peer, &msg).await;
            assert_eq!(verdict == Verdict::Handle, go_on);
            if go_on {
                assert_eq!(check(&mut ui, &mut peer, &clipboard).await, Verdict::Handle);
            }
            assert_eq!(known_key(&ui).is_empty(), !go_on);
        }
    });
}

/// An older controller ignores the offer. It still gets in, unless only encrypted connections are
/// accepted.
#[test]
fn older_controller_connects_unless_encryption_is_required() {
    run(async {
        use base::config::keys::OPTION_ALLOW_ONLY_ENCRYPTED_DIRECT_ACCESS;
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                Config::set_option(
                    OPTION_ALLOW_ONLY_ENCRYPTED_DIRECT_ACCESS.to_owned(),
                    "".to_owned(),
                );
            }
        }
        let _reset = Reset;
        for required in ["", "Y"] {
            Config::set_option(
                OPTION_ALLOW_ONLY_ENCRYPTED_DIRECT_ACCESS.to_owned(),
                required.to_owned(),
            );
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = target.local_addr().unwrap().port();
            let password = temporary_password();
            let ui = controller(&password, port);
            let mut stream = device().await;
            let hash = hash(&mut stream).await;
            let h1 = compute_permanent_password_h1(&password, &hash.salt);
            let mut hasher = Sha256::new();
            hasher.update(h1);
            hasher.update(&hash.challenge);
            let password = hasher.finalize()[..].to_vec();
            let mut login = LoginRequest {
                username: ui.0.get_id(),
                password: password.into(),
                my_id: "older".to_owned(),
                version: "1.4.0".to_owned(),
                ..Default::default()
            };
            login.set_port_forward(PortForward {
                host: "127.0.0.1".to_owned(),
                port: port as _,
                ..Default::default()
            });
            let mut msg = Message::new();
            msg.set_login_request(login);
            stream.send(&msg).await.unwrap();
            let response = login_response(&mut stream).await;
            assert!(!stream.is_secured());
            assert_eq!(error(&response).is_empty(), required.is_empty());
        }
    });
}
