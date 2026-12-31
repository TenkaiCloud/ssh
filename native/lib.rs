// The native part of @tenkaicloud/ssh: an SSH client over russh with post-quantum key exchange. `src/index.ts`
// wraps it as the promise API and `src/ssh2.ts` as an ssh2-shaped `Client`; this module is not part of the public API.
//
//   const { publicKey, privateKey } = generateEd25519KeyPair()
//   const { publicKey, privateKey } = generateEcdsaP384KeyPair()
//   checkPrivateKey(privateKey)                        // synchronous: INVALID_KEY before any connection
//   const socket = duplicateSocket(sock._handle.fd)    // optional; synchronous, before JS can close the fd
//   const session = await connect({ host, port, username, privateKey, ... }, socket?, hostVerifier?, cancel?)
//   const channel = await session.openExec(command, pty?, cancel?)
//   const socket  = await session.openStreamLocal('/var/run/docker.sock', cancel?)
//   const tcp     = await session.openDirectTcpip(host, port, sourceAddress, sourcePort, cancel?)
//   channel.read() / write() / eof() / resize() / close();  session.closed() / close() / destroy()
//
// Every failure message starts with a code that the JS side moves to `error.code`:
// CONNECT_FAILED, HANDSHAKE_TIMEOUT, HOST_KEY_REJECTED, CLIENT_AUTHENTICATION, ABORTED, CHANNEL_FAILED,
// CONNECTION_LOST, INVALID_KEY, INVALID_ARGUMENT, KEY_GENERATION_FAILED, WEAK_KEX.
//
// russh refills the receive window on read. We keep reading even when JS pauses so unread output can reach
// the overflow limit instead of throttling the Server:
// - a task drains each channel as soon as it opens, into a queue that counts its bytes; past `maxUnreadBytes`
//   it closes that channel, and only that one;
// - a channel ends once, in `ChannelState::finish`, whatever the path: the Server's close, `close()`, an overflow
//   or the session's end. It wakes every wait and sends CHANNEL_CLOSE; `ended()` tells JS why.
use std::collections::VecDeque;
use std::net::{Shutdown, TcpStream as StdTcpStream};
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use napi::bindgen_prelude::Buffer;
use napi::threadsafe_function::ThreadsafeFunction;
use napi::{Error, Status};
use napi_derive::napi;
use russh::client::{self, AuthResult, DisconnectReason, Handle};
use russh::keys::signature::{Signer, Verifier};
use russh::keys::{
	key::safe_rng, ssh_key, Algorithm, EcdsaCurve, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate,
};
use russh::{AlgorithmKind, ChannelMsg, Disconnect, Preferred};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

type Result<T> = napi::Result<T>;

/// ssh2's `hostVerifier`: called with the host key in SSH wire format, returns whether to trust it.
type HostVerifier = ThreadsafeFunction<Buffer, bool, Buffer, Status, false>;

/// A clone of the session's socket, so a timeout, an abort or `destroy()` can cut it while russh's task holds it.
/// Taken and dropped once the session ends.
type SocketClone = Arc<Mutex<Option<StdTcpStream>>>;

const DEFAULT_MAX_UNREAD_BYTES: u32 = 64 * 1024 * 1024;

/// napi's async functions reject only with its own Status, so the code leads the message: `CODE: reason`.
fn failure(code: &str, reason: impl std::fmt::Display) -> Error {
	Error::new(Status::GenericFailure, format!("{code}: {reason}"))
}

fn shut(socket: &SocketClone) {
	if let Some(socket) = socket.lock().unwrap().take() {
		let _ = socket.shutdown(Shutdown::Both);
	}
}

/// A duplicate of a connected socket of Node, owned here: JS cannot forge, close or reuse it, and it closes when
/// collected unless `connect` took it.
#[napi]
pub struct Socket {
	fd: Mutex<Option<OwnedFd>>,
}

/// Duplicates a socket descriptor of Node, close-on-exec, before control returns to JS: Node may close its own
/// descriptor, and the number be reused, as soon as this returns.
#[napi]
pub fn duplicate_socket(fd: i32) -> Result<Socket> {
	if fd < 0 {
		return Err(failure("CONNECT_FAILED", "The socket has no descriptor"));
	}
	// SAFETY: fcntl only reads `fd`; the result is a new descriptor or -1.
	let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
	if duplicate < 0 {
		return Err(failure("CONNECT_FAILED", std::io::Error::last_os_error()));
	}
	// SAFETY: `duplicate` is a new descriptor that nothing else owns.
	Ok(Socket { fd: Mutex::new(Some(unsafe { OwnedFd::from_raw_fd(duplicate) })) })
}

#[napi(object)]
pub struct KeyPair {
	/// One OpenSSH public line without a comment or trailing newline.
	pub public_key: String,
	/// The matching unencrypted OpenSSH private key.
	pub private_key: String,
}

#[napi]
pub fn generate_ed25519_key_pair() -> Result<KeyPair> {
	PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519)
		.and_then(encode_key_pair)
		.map_err(|_| failure("KEY_GENERATION_FAILED", "Could not generate an OpenSSH Ed25519 key pair"))
}

#[napi]
pub fn generate_ecdsa_p384_key_pair() -> Result<KeyPair> {
	PrivateKey::random(&mut safe_rng(), Algorithm::Ecdsa { curve: EcdsaCurve::NistP384 })
		.and_then(encode_key_pair)
		.map_err(|_| failure("KEY_GENERATION_FAILED", "Could not generate an OpenSSH ECDSA P-384 key pair"))
}

fn encode_key_pair(key: PrivateKey) -> ssh_key::Result<KeyPair> {
	Ok(KeyPair {
		public_key: key.public_key().to_openssh()?,
		private_key: key.to_openssh(ssh_key::LineEnding::LF)?.to_string(),
	})
}

/// Decodes `key` as `connect` will, so a key it cannot use fails before any connection:
/// unencrypted Ed25519 or ECDSA P-384 only.
#[napi]
pub fn check_private_key(key: String) -> Result<()> {
	decode_key(&key).map(|_| ())
}

fn parse_openssh_key(key: &str) -> ssh_key::Result<PrivateKey> {
	const BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
	const END: &str = "-----END OPENSSH PRIVATE KEY-----";
	let trimmed = key.trim();
	let mut lines = trimmed.lines();
	if lines.next() == Some(BEGIN) && lines.next_back() == Some(END) {
		// pem-rfc7468 rejects unevenly wrapped PEM bodies (e.g. 64-char then 70-char lines) that OpenSSH accepts.
		let mut normalized = String::with_capacity(trimmed.len() + 2);
		normalized.push_str(BEGIN);
		normalized.push('\n');
		for line in lines {
			normalized.push_str(line);
		}
		normalized.push('\n');
		normalized.push_str(END);
		normalized.push('\n');
		return PrivateKey::from_openssh(&normalized);
	}
	PrivateKey::from_openssh(trimmed)
}

fn decode_key(key: &str) -> Result<PrivateKey> {
	use ssh_key::private::{EcdsaKeypair, KeypairData};

	// Never the key itself in the message.
	let key =
		parse_openssh_key(key).map_err(|_| failure("INVALID_KEY", "The key is not an OpenSSH private key"))?;
	if key.is_encrypted() {
		return Err(failure("INVALID_KEY", "The key is encrypted"));
	}
	match key.key_data() {
		KeypairData::Ed25519(_) => {}
		KeypairData::Ecdsa(EcdsaKeypair::NistP384 { public, .. }) => {
			// RFC 5656 §3.1 requires uncompressed EC points (0x04 || X || Y); OpenSSH rejects compressed ones.
			if public.is_compressed() {
				return Err(failure("INVALID_KEY", "The ECDSA P-384 public key must be uncompressed"));
			}
			// ssh-key validates Ed25519 keypairs on decode, but not ECDSA scalars or public/private consistency.
			let signature = key
				.try_sign(b"")
				.map_err(|_| failure("INVALID_KEY", "The ECDSA P-384 private key is invalid"))?;
			Verifier::verify(key.public_key(), b"", &signature)
				.map_err(|_| failure("INVALID_KEY", "The ECDSA P-384 key pair is inconsistent"))?;
		}
		_ => {
			return Err(failure(
				"INVALID_KEY",
				format!("Only Ed25519 and ECDSA P-384 keys are supported, not {}", key.algorithm()),
			));
		}
	}
	Ok(key)
}

fn host_key_algorithm(algorithm: Option<&str>) -> Result<Algorithm> {
	match algorithm.unwrap_or("ssh-ed25519") {
		"ssh-ed25519" => Ok(Algorithm::Ed25519),
		"ecdsa-sha2-nistp384" => Ok(Algorithm::Ecdsa { curve: EcdsaCurve::NistP384 }),
		"rsa-sha2-512" => Ok(Algorithm::Rsa { hash: Some(HashAlg::Sha512) }),
		other => Err(failure(
			"INVALID_ARGUMENT",
			format!("Unsupported host key algorithm: {other}. Expected ssh-ed25519, ecdsa-sha2-nistp384, or rsa-sha2-512"),
		)),
	}
}

/// Lets JS stop an operation in flight, as an AbortSignal does: the pending promise rejects with ABORTED.
#[napi]
pub struct Cancellation {
	token: CancellationToken,
}

#[napi]
impl Cancellation {
	#[napi(constructor)]
	pub fn new() -> Self {
		Self { token: CancellationToken::new() }
	}

	#[napi]
	pub fn cancel(&self) {
		self.token.cancel();
	}
}

async fn cancelled(cancel: Option<&Cancellation>) {
	match cancel {
		Some(cancel) => cancel.token.cancelled().await,
		None => std::future::pending().await,
	}
}

struct Client {
	expected_fingerprint: Option<String>,
	host_verifier: Option<Arc<HostVerifier>>,
	host_key_rejected: Arc<Mutex<bool>>,
	weak_kex: Arc<Mutex<bool>>,
	negotiated_kex: Arc<Mutex<Option<String>>>,
	/// None while the session lives, then why it ended: null for a clean end, or the error.
	ended: watch::Sender<Option<Option<String>>>,
	session_token: CancellationToken,
	socket: SocketClone,
	/// Set by `destroy()` before it cuts the socket: the error russh then sees is a clean end.
	local_end: Arc<AtomicBool>,
}

impl Client {
	fn end(&self, reason: Option<String>) {
		let _ = self.ended.send(Some(reason));
		self.session_token.cancel();
		// The descriptor of the clone goes now, not when JS collects the session.
		self.socket.lock().unwrap().take();
	}
}

impl client::Handler for Client {
	type Error = russh::Error;

	async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> std::result::Result<bool, Self::Error> {
		let PublicKeyOrCertificate::PublicKey { key, .. } = key else {
			*self.host_key_rejected.lock().unwrap() = true;
			return Ok(false);
		};
		let accepted = if let Some(verifier) = &self.host_verifier {
			let blob = key.to_bytes().map_err(|_| russh::Error::UnknownKey)?;
			verifier.call_async(blob.into()).await.unwrap_or(false)
		} else {
			let expected = self.expected_fingerprint.as_deref().unwrap_or_default();
			let actual = key.fingerprint(HashAlg::Sha256).to_string();
			// Constant-time, as ssh_client.ts compares with timingSafeEqual.
			actual.len() == expected.len()
				&& actual.bytes().zip(expected.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
		};
		*self.host_key_rejected.lock().unwrap() = !accepted;
		Ok(accepted)
	}

	async fn kex_done(
		&mut self,
		_shared_secret: Option<&[u8]>,
		names: &russh::Names,
		_session: &mut client::Session,
	) -> std::result::Result<(), Self::Error> {
		// Terrapin: refuse a session without strict kex rather than rely on the preference list.
		if !names.strict_kex() {
			*self.weak_kex.lock().unwrap() = true;
			return Err(russh::Error::Disconnect);
		}
		*self.negotiated_kex.lock().unwrap() = Some(names.kex.as_ref().to_string());
		Ok(())
	}

	async fn disconnected(&mut self, reason: DisconnectReason<Self::Error>) -> std::result::Result<(), Self::Error> {
		match reason {
			// The end that `close()` or `destroy()` asked for is clean, whatever russh then sees.
			_ if self.local_end.load(Ordering::Acquire) => {
				self.end(None);
				Ok(())
			}
			DisconnectReason::ReceivedDisconnect(info) => {
				self.end(Some(format!("The Server disconnected: {}", info.message)));
				Ok(())
			}
			DisconnectReason::Error(russh::Error::Disconnect) => {
				self.end(Some("The Server closed the connection".into()));
				Ok(())
			}
			DisconnectReason::Error(error) => {
				self.end(Some(error.to_string()));
				Err(error)
			}
		}
	}
}

#[napi(object)]
pub struct ConnectOptions {
	/// Where to connect when no socket is given. Default port 22.
	pub host: Option<String>,
	pub port: Option<u16>,
	pub username: String,
	pub private_key: String,
	/// Expected server host key algorithm: `ssh-ed25519` (default), `ecdsa-sha2-nistp384`, or `rsa-sha2-512`.
	pub host_key_algorithm: Option<String>,
	/// `SHA256:…`, as `ssh-keygen -lf` prints it; or pass a host verifier to `connect`.
	pub host_key_fingerprint: Option<String>,
	/// From here to the end of authentication. Default 20 s, as `connect()`; 0 waits without limit, as ssh2.
	pub ready_timeout_ms: Option<u32>,
	/// Default 10 s and 3, as ssh_client.ts. An interval of 0 disables keepalives and the inactivity timeout.
	pub keepalive_interval_ms: Option<u32>,
	pub keepalive_count_max: Option<u32>,
	/// Unread output a channel may hold before it is closed. Default 64 MiB.
	pub max_unread_bytes: Option<u32>,
}

/// Opens a session over `socket`, a socket of Node from `duplicateSocket`, or else over a new TCP connection to
/// `options.host`. `connect` owns the socket from its first line and closes it on failure.
#[napi]
pub async fn connect(
	options: ConnectOptions,
	socket: Option<&Socket>,
	#[napi(ts_arg_type = "((key: Buffer) => boolean) | undefined | null")] host_verifier: Option<HostVerifier>,
	cancel: Option<&Cancellation>,
) -> Result<SshSession> {
	let given = socket.and_then(|socket| socket.fd.lock().unwrap().take());
	if cancel.is_some_and(|cancel| cancel.token.is_cancelled()) {
		return Err(failure("ABORTED", "SSH operation aborted"));
	}
	let ready_timeout = match options.ready_timeout_ms.unwrap_or(15_000) {
		0 => None,
		ms => Some(Duration::from_millis(ms.into())),
	};
	let socket: SocketClone = Arc::new(Mutex::new(None));
	let attempt = async {
		let stream = match given {
			Some(fd) => StdTcpStream::from(fd),
			None => {
				let host = options.host.clone().ok_or_else(|| failure("CONNECT_FAILED", "No socket and no host"))?;
				let stream = tokio::net::TcpStream::connect((host.as_str(), options.port.unwrap_or(22)))
					.await
					.map_err(|e| failure("CONNECT_FAILED", e))?;
				stream.into_std().map_err(|e| failure("CONNECT_FAILED", e))?
			}
		};
		// Without its clone, destroy() and the deadlines could not cut the socket: refuse rather than lose that.
		*socket.lock().unwrap() = Some(stream.try_clone().map_err(|e| failure("CONNECT_FAILED", e))?);
		establish(options, stream, host_verifier.map(Arc::new), socket.clone()).await
	};
	let result = tokio::select! {
		result = async {
			match ready_timeout {
				Some(limit) => tokio::time::timeout(limit, attempt)
					.await
					.unwrap_or_else(|_| Err(failure("HANDSHAKE_TIMEOUT", "Timed out while waiting for handshake"))),
				None => attempt.await,
			}
		} => result,
		_ = cancelled(cancel) => Err(failure("ABORTED", "SSH operation aborted")),
	};
	if result.is_err() {
		// russh runs the session in a task of its own: dropping the future would leave the socket open.
		shut(&socket);
	}
	result
}

async fn establish(
	options: ConnectOptions,
	stream: StdTcpStream,
	host_verifier: Option<Arc<HostVerifier>>,
	socket: SocketClone,
) -> Result<SshSession> {
	stream.set_nonblocking(true).map_err(|e| failure("CONNECT_FAILED", e))?;
	let stream = tokio::net::TcpStream::from_std(stream).map_err(|e| failure("CONNECT_FAILED", e))?;
	stream.set_nodelay(true).map_err(|e| failure("CONNECT_FAILED", e))?;
	let key = Arc::new(decode_key(&options.private_key)?);
	let host_key = host_key_algorithm(options.host_key_algorithm.as_deref())?;

	let keepalive = match options.keepalive_interval_ms.unwrap_or(10_000) {
		0 => None,
		ms => Some(Duration::from_millis(ms.into())),
	};
	// russh drops a session at its first keepalive when the count is 0.
	let count_max = options.keepalive_count_max.unwrap_or(3).max(1);
	let mut config = client::Config::default();
	config.keepalive_interval = keepalive;
	config.keepalive_max = count_max as usize;
	// Keepalives start only after authentication, and do not run while russh waits on the socket: this bounds
	// a Server that goes silent anywhere else. Answers to keepalives count as activity.
	config.inactivity_timeout = keepalive.map(|interval| interval.saturating_mul(count_max.saturating_add(1)));
	config.nodelay = true;
	// Negotiate only the expected host key algorithm (default `ssh-ed25519`), so pinned Servers keep presenting
	// the exact key whose fingerprint or verifier the caller expects.
	config.preferred.key = std::borrow::Cow::Owned(vec![host_key]);
	// Hybrid post-quantum key exchange only: a Server without one is refused rather than silently classical.
	config.preferred.kex = Preferred::POST_QUANTUM.kex;

	let (ended, ended_receiver) = watch::channel(None);
	let session_token = CancellationToken::new();
	let host_key_rejected = Arc::new(Mutex::new(false));
	let weak_kex = Arc::new(Mutex::new(false));
	let negotiated_kex = Arc::new(Mutex::new(None));
	let local_end = Arc::new(AtomicBool::new(false));
	let handler = Client {
		expected_fingerprint: options.host_key_fingerprint,
		host_verifier,
		host_key_rejected: host_key_rejected.clone(),
		weak_kex: weak_kex.clone(),
		negotiated_kex: negotiated_kex.clone(),
		ended,
		session_token: session_token.clone(),
		socket: socket.clone(),
		local_end: local_end.clone(),
	};

	let mut handle = client::connect_stream(Arc::new(config), stream, handler).await.map_err(|e| {
		if *host_key_rejected.lock().unwrap() {
			failure("HOST_KEY_REJECTED", "Host denied (verification failed)")
		} else if *weak_kex.lock().unwrap() {
			failure("WEAK_KEX", "The Server does not offer strict key exchange")
		} else if matches!(e, russh::Error::NoCommonAlgo { kind: AlgorithmKind::Kex, .. }) {
			failure("WEAK_KEX", "The Server offers no hybrid post-quantum key exchange")
		} else {
			failure("CONNECT_FAILED", e)
		}
	})?;

	let auth = handle
		.authenticate_publickey(options.username, PrivateKeyWithHashAlg::new(key, None))
		.await
		.map_err(|e| failure("CONNECT_FAILED", e))?;
	if !matches!(auth, AuthResult::Success) {
		// russh reports a session that ended during authentication as a failure too: that is no refused key.
		if handle.is_closed() || session_token.is_cancelled() {
			return Err(failure("CONNECT_FAILED", "The connection ended during authentication"));
		}
		let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
		return Err(failure("CLIENT_AUTHENTICATION", "All configured authentication methods failed"));
	}

	Ok(SshSession {
		handle: Arc::new(handle),
		kex: negotiated_kex,
		ended: ended_receiver,
		session_token,
		socket,
		local_end,
		max_unread_bytes: options.max_unread_bytes.unwrap_or(DEFAULT_MAX_UNREAD_BYTES) as usize,
	})
}

#[napi]
pub struct SshSession {
	handle: Arc<Handle<Client>>,
	/// Updated by every key exchange, the rekeys included.
	kex: Arc<Mutex<Option<String>>>,
	ended: watch::Receiver<Option<Option<String>>>,
	/// Cancelled when the session ends, by either side or by `destroy()`: every wait of its channels ends with it.
	session_token: CancellationToken,
	socket: SocketClone,
	local_end: Arc<AtomicBool>,
	max_unread_bytes: usize,
}

enum Open {
	Exec { command: String, pty: Option<TerminalSize> },
	StreamLocal { path: String },
	DirectTcpIp { host: String, port: u32, source_address: String, source_port: u32 },
}

#[napi]
impl SshSession {
	/// The key exchange of the last exchange, such as `sntrup761x25519-sha512`.
	#[napi(getter)]
	pub fn kex(&self) -> String {
		self.kex.lock().unwrap().clone().unwrap_or_default()
	}

	/// Resolves once the session ends: null when it ended cleanly, or why it ended, such as a keepalive timeout.
	#[napi]
	pub async fn closed(&self) -> Option<String> {
		let mut ended = self.ended.clone();
		let reason = match ended.wait_for(|state| state.is_some()).await {
			Ok(state) => state.clone().flatten(),
			Err(_) => None,
		};
		reason
	}

	/// Starts `command`, on a pseudo-terminal when `pty` is given, once the Server accepted both.
	#[napi]
	pub async fn open_exec(&self, command: String, pty: Option<TerminalSize>, cancel: Option<&Cancellation>) -> Result<SshChannel> {
		self.open(Open::Exec { command, pty }, cancel).await
	}

	/// Opens a stream to a Unix socket of the Server, such as `/var/run/docker.sock` (`direct-streamlocal@openssh.com`).
	#[napi]
	pub async fn open_stream_local(&self, path: String, cancel: Option<&Cancellation>) -> Result<SshChannel> {
		self.open(Open::StreamLocal { path }, cancel).await
	}

	/// Asks the Server to connect to `host:port` over a `direct-tcpip` channel.
	#[napi]
	pub async fn open_direct_tcpip(
		&self,
		host: String,
		port: u32,
		source_address: String,
		source_port: u32,
		cancel: Option<&Cancellation>,
	) -> Result<SshChannel> {
		self.open(Open::DirectTcpIp { host, port, source_address, source_port }, cancel).await
	}

	/// Ends the session politely: the Server gets 2 s to see the disconnect and the session to end, then `destroy()`.
	#[napi]
	pub async fn close(&self) -> Result<()> {
		self.local_end.store(true, Ordering::Release);
		let mut ended = self.ended.clone();
		let polite = async {
			if !self.handle.is_closed() {
				let _ = self.handle.disconnect(Disconnect::ByApplication, "", "en").await;
			}
			let _ = ended.wait_for(|state| state.is_some()).await;
		};
		if tokio::time::timeout(Duration::from_secs(2), polite).await.is_err() {
			self.destroy();
		}
		Ok(())
	}

	/// Drops the session at once: the socket is shut, every pending read, write and open ends.
	#[napi]
	pub fn destroy(&self) {
		self.local_end.store(true, Ordering::Release);
		shut(&self.socket);
		self.session_token.cancel();
	}

	async fn open(&self, open: Open, cancel: Option<&Cancellation>) -> Result<SshChannel> {
		if cancel.is_some_and(|cancel| cancel.token.is_cancelled()) {
			return Err(failure("ABORTED", "SSH operation aborted"));
		}
		let handle = self.handle.clone();
		// Cancelled when the caller gives up. The task still sees the open through, then closes what the Server
		// allocated: dropping russh's open future after CHANNEL_OPEN left would leave the Server's slot taken.
		let gave_up = CancellationToken::new();
		let task_gave_up = gave_up.clone();
		let channel_token = self.session_token.child_token();
		let max_unread_bytes = self.max_unread_bytes;
		let (sender, receiver) = oneshot::channel();
		tokio::spawn(async move {
			// A channel nobody claims, because the caller gave up as the Server answered, is dropped: Drop ends it.
			let _ = sender.send(open_channel(&handle, open, &task_gave_up, channel_token, max_unread_bytes).await);
		});
		let result = tokio::select! {
			biased;
			_ = cancelled(cancel) => Err(failure("ABORTED", "SSH operation aborted")),
			_ = self.session_token.cancelled() => Err(failure("CONNECTION_LOST", "The session ended")),
			result = receiver => result.unwrap_or_else(|_| Err(failure("CONNECTION_LOST", "The session ended"))),
		};
		if result.is_err() {
			gave_up.cancel();
		}
		result
	}
}

fn channel_failure(handle: &Handle<Client>, error: impl std::fmt::Display) -> Error {
	if handle.is_closed() {
		failure("CONNECTION_LOST", error)
	} else {
		failure("CHANNEL_FAILED", error)
	}
}

/// Waits for the Server's answer to the last request, keeping any other message that comes first.
async fn accepted(
	handle: &Handle<Client>,
	channel: &mut russh::Channel<client::Msg>,
	pending: &mut VecDeque<ChannelMsg>,
	refusal: &str,
	max_unread_bytes: usize,
) -> Result<()> {
	let mut pending_bytes: usize = pending.iter().map(output_size).sum();
	loop {
		match channel.wait().await {
			Some(ChannelMsg::Success) => return Ok(()),
			Some(ChannelMsg::Failure) => return Err(failure("CHANNEL_FAILED", refusal)),
			Some(message) if reported(&message) => {
				pending_bytes += output_size(&message);
				pending.push_back(message);
				if pending_bytes > max_unread_bytes {
					return Err(failure("CHANNEL_FAILED", "The Server sent too much before it answered"));
				}
			}
			Some(_) => {}
			None => return Err(channel_failure(handle, "The channel closed before the Server answered")),
		}
	}
}

/// The requests after the channel exists: a pty, then the command, each waiting for the Server's answer.
async fn start(
	handle: &Handle<Client>,
	channel: &mut russh::Channel<client::Msg>,
	command: String,
	pty: Option<TerminalSize>,
	pending: &mut VecDeque<ChannelMsg>,
	max_unread_bytes: usize,
) -> Result<()> {
	if let Some(size) = pty {
		channel
			.request_pty(true, "xterm-256color", size.columns, size.rows, 0, 0, &[])
			.await
			.map_err(|e| channel_failure(handle, e))?;
		accepted(handle, channel, pending, "The Server refused a pseudo-terminal", max_unread_bytes).await?;
	}
	channel.exec(true, command).await.map_err(|e| channel_failure(handle, e))?;
	accepted(handle, channel, pending, "The Server refused to run the command", max_unread_bytes).await
}

async fn open_channel(
	handle: &Handle<Client>,
	open: Open,
	gave_up: &CancellationToken,
	channel_token: CancellationToken,
	max_unread_bytes: usize,
) -> Result<SshChannel> {
	let mut pending = VecDeque::new();
	let allocate = async {
		match &open {
			Open::Exec { .. } => handle.channel_open_session().await,
			Open::StreamLocal { path } => handle.channel_open_direct_streamlocal(path.clone()).await,
			Open::DirectTcpIp { host, port, source_address, source_port } => {
				handle.channel_open_direct_tcpip(host, *port, source_address, *source_port).await
			}
		}
	};
	let mut channel = allocate.await.map_err(|e| channel_failure(handle, e))?;
	if gave_up.is_cancelled() {
		let _ = channel.close().await;
		return Err(failure("ABORTED", "SSH operation aborted"));
	}
	if let Open::Exec { command, pty } = open {
		let started = tokio::select! {
			biased;
			_ = gave_up.cancelled() => Err(failure("ABORTED", "SSH operation aborted")),
			result = start(handle, &mut channel, command, pty, &mut pending, max_unread_bytes) => result,
		};
		// Whatever failed after the Server allocated the channel, the channel goes.
		if let Err(error) = started {
			let _ = channel.close().await;
			return Err(error);
		}
	}
	Ok(SshChannel::start(channel, pending, channel_token, max_unread_bytes))
}

#[napi(object)]
pub struct TerminalSize {
	pub columns: u32,
	pub rows: u32,
}

/// One event of a channel: output, error output, the end of output, or how its command ended.
#[napi(object)]
pub struct ChannelEvent {
	pub data: Option<Buffer>,
	pub stderr: Option<Buffer>,
	/// The Server sends no more output; an exit status may still follow.
	pub eof: Option<bool>,
	pub exit_code: Option<u32>,
	/// The signal that ended the command, such as `KILL` (the adapter adds `SIG`), when it had no exit code.
	pub exit_signal: Option<String>,
}

/// Why a channel ended. The first reason wins.
#[derive(Clone, Copy, Debug)]
enum End {
	/// The Server closed it.
	Closed,
	/// Tenkai closed it, or gave up on its open.
	Destroyed,
	/// It held more unread output than allowed.
	Overflow,
	/// The session ended under it.
	SessionEnded,
}

impl End {
	fn name(self) -> &'static str {
		match self {
			End::Closed => "closed",
			End::Destroyed => "destroyed",
			End::Overflow => "overflow",
			End::SessionEnded => "session",
		}
	}
}

/// What both the channel and its drain task hold. `finish` is the one place a channel ends.
struct ChannelState {
	writer: russh::ChannelWriteHalf<client::Msg>,
	/// One request at a time on the wire: two writes larger than the window would interleave their packets, and an
	/// EOF could pass data still waiting for window.
	writing: tokio::sync::Mutex<()>,
	/// The runtime the channel started on, for `Drop`: napi's own spawn panics once Node tears its runtime down.
	runtime: tokio::runtime::Handle,
	/// Cancelled once the channel ended: waiting writes fail, reads return what is queued, then nothing.
	token: CancellationToken,
	end: watch::Sender<Option<End>>,
}

impl ChannelState {
	/// Ends the channel once, whatever the path: the first reason is kept, every wait wakes, and the Server gets
	/// CHANNEL_CLOSE unless it closed the channel first or the session is gone.
	async fn finish(&self, reason: End) {
		let first = self.end.send_if_modified(|end| {
			if end.is_some() {
				return false;
			}
			*end = Some(reason);
			true
		});
		if !first {
			return;
		}
		self.token.cancel();
		if matches!(reason, End::Destroyed | End::Overflow) {
			let _ = self.writer.close().await;
		}
	}
}

#[napi]
pub struct SshChannel {
	events: tokio::sync::Mutex<mpsc::UnboundedReceiver<ChannelMsg>>,
	queued_bytes: Arc<AtomicUsize>,
	max_unread_bytes: usize,
	state: Arc<ChannelState>,
}

fn output_size(message: &ChannelMsg) -> usize {
	match message {
		ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => data.len(),
		_ => 0,
	}
}

/// The messages `read` reports; the others, such as window adjustments, are not queued at all.
fn reported(message: &ChannelMsg) -> bool {
	matches!(
		message,
		ChannelMsg::Data { .. }
			| ChannelMsg::ExtendedData { ext: 1, .. }
			| ChannelMsg::Eof
			| ChannelMsg::ExitStatus { .. }
			| ChannelMsg::ExitSignal { .. }
	)
}

impl SshChannel {
	/// Starts the task that drains the channel even when JS pauses. The task ends the
	/// channel when the Server closes it, when its unread output passes `max_unread_bytes`, or with the session.
	fn start(channel: russh::Channel<client::Msg>, pending: VecDeque<ChannelMsg>, token: CancellationToken, max_unread_bytes: usize) -> Self {
		let (mut reader, writer) = channel.split();
		let (sender, events) = mpsc::unbounded_channel();
		let queued_bytes = Arc::new(AtomicUsize::new(0));
		let (end, _) = watch::channel(None);
		let state = Arc::new(ChannelState {
			writer,
			writing: tokio::sync::Mutex::new(()),
			runtime: tokio::runtime::Handle::current(),
			token,
			end,
		});
		let mut local_end = state.end.subscribe();
		let enqueue = {
			let queued_bytes = queued_bytes.clone();
			move |message: ChannelMsg| -> bool {
				if !reported(&message) {
					return true;
				}
				let size = output_size(&message);
				if queued_bytes.fetch_add(size, Ordering::AcqRel) + size > max_unread_bytes {
					return false;
				}
				let _ = sender.send(message);
				true
			}
		};
		let mut overflowed = false;
		for message in pending {
			overflowed |= !enqueue(message);
		}
		let drain_state = state.clone();
		tokio::spawn(async move {
			let reason = if overflowed {
				End::Overflow
			} else {
				loop {
					// Biased: what the Server already sent, such as the last output and the exit status of a command
					// whose session drops right after, is queued before the end is seen.
					tokio::select! {
						biased;
						message = reader.wait() => match message {
							Some(ChannelMsg::Close) => break End::Closed,
							Some(message) => if !enqueue(message) { break End::Overflow },
							None => break End::SessionEnded,
						},
						// A local close already recorded its reason.
						_ = local_end.wait_for(|end| end.is_some()) => break End::Destroyed,
						_ = drain_state.token.cancelled() => break End::SessionEnded,
					}
				}
			};
			// Dropping the read half, with this task, makes russh discard what still arrives for the channel. Dropping
			// the queue's sender ends `read()` once JS took what is queued.
			drop(reader);
			drop(enqueue);
			drain_state.finish(reason).await;
		});
		Self { events: tokio::sync::Mutex::new(events), queued_bytes, max_unread_bytes, state }
	}
}

fn event() -> ChannelEvent {
	ChannelEvent { data: None, stderr: None, eof: None, exit_code: None, exit_signal: None }
}

/// A channel dropped without `close()` still ends: an open the caller gave up on as the Server answered, or a
/// channel JS let go of. `finish` keeps the first reason, so this changes nothing for a channel that ended.
impl Drop for SshChannel {
	fn drop(&mut self) {
		if self.state.end.borrow().is_none() {
			let state = self.state.clone();
			// After Node tore the runtime down, the task is dropped without running: the socket goes with the process.
			let runtime = self.state.runtime.clone();
			drop(runtime.spawn(async move { state.finish(End::Destroyed).await }));
		}
	}
}

#[napi]
impl SshChannel {
	/// The unread output the channel may hold: JS holds the error output nobody reads to the same limit.
	#[napi(getter)]
	pub fn max_unread_bytes(&self) -> u32 {
		self.max_unread_bytes as u32
	}

	/// The next events, oldest first, up to about 4 MiB of output; an empty list once the channel ended and its
	/// queue is empty.
	#[napi]
	pub async fn read(&self) -> Vec<ChannelEvent> {
		let mut events = self.events.lock().await;
		let mut batch = Vec::new();
		let mut bytes = 0;
		loop {
			// The drain task holds the sender until the channel ended: `None` means everything was read.
			let message = if batch.is_empty() {
				match events.recv().await {
					Some(message) => message,
					None => return batch,
				}
			} else if bytes >= 4 * 1024 * 1024 {
				return batch;
			} else {
				match events.try_recv() {
					Ok(message) => message,
					Err(_) => return batch,
				}
			};
			let size = output_size(&message);
			self.queued_bytes.fetch_sub(size, Ordering::AcqRel);
			bytes += size;
			batch.push(match message {
				ChannelMsg::Data { data } => ChannelEvent { data: Some(data.to_vec().into()), ..event() },
				ChannelMsg::ExtendedData { data, .. } => ChannelEvent { stderr: Some(data.to_vec().into()), ..event() },
				ChannelMsg::Eof => ChannelEvent { eof: Some(true), ..event() },
				ChannelMsg::ExitStatus { exit_status } => ChannelEvent { exit_code: Some(exit_status), ..event() },
				ChannelMsg::ExitSignal { signal_name, .. } => {
					let name = match signal_name {
						russh::Sig::Custom(name) => name,
						known => format!("{known:?}"),
					};
					ChannelEvent { exit_signal: Some(name), ..event() }
				}
				_ => continue,
			});
		}
	}

	/// Resolves once the channel ended, with why: `closed`, `destroyed`, `overflow` or `session`.
	#[napi]
	pub async fn ended(&self) -> String {
		let mut end = self.state.end.subscribe();
		let reason = match end.wait_for(|end| end.is_some()).await {
			Ok(end) => end.map(End::name).unwrap_or("session"),
			Err(_) => "session",
		};
		reason.to_string()
	}

	/// Resolves once the Server's window has room for `data`; fails once the channel ended.
	#[napi]
	pub async fn write(&self, data: Buffer) -> Result<()> {
		tokio::select! {
			biased;
			_ = self.state.token.cancelled() => Err(failure("CONNECTION_LOST", "The channel is closed")),
			result = async {
				let _writing = self.state.writing.lock().await;
				self.state.writer.data_bytes(data.to_vec()).await
			} => result.map_err(|e| failure("CONNECTION_LOST", e)),
		}
	}

	#[napi]
	pub async fn resize(&self, columns: u32, rows: u32) -> Result<()> {
		tokio::select! {
			biased;
			_ = self.state.token.cancelled() => Ok(()),
			result = async {
				let _writing = self.state.writing.lock().await;
				self.state.writer.window_change(columns, rows, 0, 0).await
			} => result.map_err(|e| failure("CONNECTION_LOST", e)),
		}
	}

	#[napi]
	pub async fn eof(&self) -> Result<()> {
		tokio::select! {
			biased;
			_ = self.state.token.cancelled() => Ok(()),
			result = async {
				let _writing = self.state.writing.lock().await;
				self.state.writer.eof().await
			} => result.map_err(|e| failure("CONNECTION_LOST", e)),
		}
	}

	/// Closes the channel at once: reads return what is queued, then nothing; a pending write fails.
	#[napi]
	pub async fn close(&self) -> Result<()> {
		self.state.finish(End::Destroyed).await;
		Ok(())
	}
}

#[cfg(test)]
fn assert_openssh_matches_public_key(pair: &KeyPair) {
	use std::fs::{self, OpenOptions};
	use std::io::Write;
	use std::os::unix::fs::OpenOptionsExt;
	use std::process::Command;
	use std::sync::atomic::AtomicU64;

	static COUNTER: AtomicU64 = AtomicU64::new(0);
	let path = std::env::temp_dir().join(format!(
		"tenkai-ssh-key-test-{}-{}.key",
		std::process::id(),
		COUNTER.fetch_add(1, Ordering::Relaxed),
	));
	let _ = fs::remove_file(&path);
	// macOS `/dev/stdin` pipes have mode 0660, which OpenSSH rejects as too open; a 0600 temp file works everywhere.
	OpenOptions::new()
		.create_new(true)
		.write(true)
		.mode(0o600)
		.open(&path)
		.unwrap()
		.write_all(pair.private_key.as_bytes())
		.unwrap();

	let output = Command::new("ssh-keygen").args(["-y", "-P", "", "-f"]).arg(&path).output().unwrap();
	let _ = fs::remove_file(&path);
	assert!(output.status.success(), "ssh-keygen -y failed: {}", String::from_utf8_lossy(&output.stderr));
	assert_eq!(output.stdout, format!("{}\n", pair.public_key).as_bytes());
}

#[test]
fn openssh_preserves_a_leading_zero_in_the_ed25519_point() {
	use russh::keys::ssh_key::private::Ed25519Keypair;

	// Ed25519 points are 32 bytes, even when the first byte is zero.
	let key = Ed25519Keypair::from_seed(&[79; 32]);
	assert_eq!(key.public.0[0], 0);
	let pair = encode_key_pair(key.into()).unwrap();
	assert_openssh_matches_public_key(&pair);
}

#[test]
fn openssh_accepts_generated_ecdsa_p384_keys_and_scalar_edge_cases() {
	use russh::keys::ssh_key::private::{EcdsaKeypair, KeypairData};

	let generated = generate_ecdsa_p384_key_pair().unwrap();
	assert!(generated.public_key.starts_with("ecdsa-sha2-nistp384 "));
	assert!(!generated.public_key.ends_with('\n'));
	assert_openssh_matches_public_key(&generated);

	// Exercise both mpint edge cases for P-384 private scalars:
	// - high bit set (requires a leading 0x00 sign byte in SSH mpint encoding)
	// - leading zero byte (scalar < 2^376)
	let mut rng = safe_rng();
	let mut high_bit = None;
	let mut leading_zero = None;
	while high_bit.is_none() || leading_zero.is_none() {
		let key = PrivateKey::random(&mut rng, Algorithm::Ecdsa { curve: EcdsaCurve::NistP384 }).unwrap();
		let KeypairData::Ecdsa(EcdsaKeypair::NistP384 { private, .. }) = key.key_data() else {
			panic!("expected NIST P-384 keypair");
		};
		let first = private.as_slice()[0];
		if first >= 0x80 && high_bit.is_none() {
			high_bit = Some(key);
		} else if first == 0x00 && leading_zero.is_none() {
			leading_zero = Some(key);
		}
	}

	assert_openssh_matches_public_key(&encode_key_pair(high_bit.unwrap()).unwrap());
	assert_openssh_matches_public_key(&encode_key_pair(leading_zero.unwrap()).unwrap());
}

#[test]
fn decode_key_rejects_non_openssh_and_invalid_ecdsa_p384_keys() {
	use russh::keys::encode_pkcs8_pem;
	use russh::keys::ssh_key::private::{EcdsaKeypair, EcdsaPrivateKey, KeypairData};
	use russh::keys::ssh_key::sec1;

	let ed25519 = generate_ed25519_key_pair().unwrap();
	let ecdsa = generate_ecdsa_p384_key_pair().unwrap();
	// Control: valid unencrypted OpenSSH Ed25519 and ECDSA P-384 keys decode cleanly.
	let decoded_ed25519 = decode_key(&ed25519.private_key).unwrap();
	let decoded_ecdsa = decode_key(&ecdsa.private_key).unwrap();

	// Unevenly wrapped OpenSSH PEM bodies (e.g. 64-char first line, 70-char remainder) stay accepted like OpenSSH.
	for valid_pem in [&ed25519.private_key, &ecdsa.private_key] {
		let body: String = valid_pem
			.lines()
			.filter(|line| !line.starts_with("-----"))
			.collect();
		let (first, rest) = body.split_at(64);
		let mut uneven = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
		uneven.push_str(first);
		uneven.push('\n');
		for chunk in rest.as_bytes().chunks(70) {
			uneven.push_str(std::str::from_utf8(chunk).unwrap());
			uneven.push('\n');
		}
		uneven.push_str("-----END OPENSSH PRIVATE KEY-----\n");
		assert!(decode_key(&uneven).is_ok(), "unevenly wrapped OpenSSH key should decode");
	}

	// Non-OpenSSH PEM envelopes (PKCS#8) must be rejected for both algorithms.
	for valid in [&decoded_ed25519, &decoded_ecdsa] {
		let mut pkcs8 = Vec::new();
		encode_pkcs8_pem(valid, &mut pkcs8).unwrap();
		let error = decode_key(&String::from_utf8(pkcs8).unwrap()).unwrap_err();
		assert!(error.reason.starts_with("INVALID_KEY:"), "unexpected error: {}", error.reason);
	}

	// Mismatched ECDSA P-384 keypair (public point does not match private scalar).
	let KeypairData::Ecdsa(EcdsaKeypair::NistP384 { public, private }) = decoded_ecdsa.key_data() else {
		panic!("expected NIST P-384 keypair");
	};
	let mut flipped = [0u8; 48];
	flipped.copy_from_slice(private.as_slice());
	flipped[47] ^= 1;
	let mismatched = PrivateKey::new(
		KeypairData::Ecdsa(EcdsaKeypair::NistP384 { public: *public, private: EcdsaPrivateKey::from(flipped) }),
		"",
	)
	.unwrap()
	.to_openssh(ssh_key::LineEnding::LF)
	.unwrap();
	let error = decode_key(&mismatched).unwrap_err();
	assert!(error.reason.starts_with("INVALID_KEY:"), "unexpected error: {}", error.reason);

	// Out-of-range ECDSA P-384 scalar (>= curve order n).
	let out_of_range = PrivateKey::new(
		KeypairData::Ecdsa(EcdsaKeypair::NistP384 { public: *public, private: EcdsaPrivateKey::from([0xff; 48]) }),
		"",
	)
	.unwrap()
	.to_openssh(ssh_key::LineEnding::LF)
	.unwrap();
	let error = decode_key(&out_of_range).unwrap_err();
	assert!(error.reason.starts_with("INVALID_KEY:"), "unexpected error: {}", error.reason);

	// Compressed SEC1 public point (0x02/0x03) is rejected by OpenSSH (RFC 5656 requires uncompressed 0x04).
	let uncompressed = public.as_bytes();
	assert_eq!(uncompressed.len(), 97);
	let mut compressed_bytes = [0u8; 49];
	compressed_bytes[0] = 0x02 | (uncompressed[96] & 1);
	compressed_bytes[1..].copy_from_slice(&uncompressed[1..49]);
	let compressed_point = sec1::EncodedPoint::from_bytes(compressed_bytes).unwrap();
	assert!(compressed_point.is_compressed());
	let compressed = PrivateKey::new(
		KeypairData::Ecdsa(EcdsaKeypair::NistP384 { public: compressed_point, private: private.clone() }),
		"",
	)
	.unwrap()
	.to_openssh(ssh_key::LineEnding::LF)
	.unwrap();
	let error = decode_key(&compressed).unwrap_err();
	assert!(error.reason.starts_with("INVALID_KEY:"), "unexpected error: {}", error.reason);
}
