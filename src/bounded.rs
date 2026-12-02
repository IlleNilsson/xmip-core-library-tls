//! A server's handshake bounded in all: driven to its end within one
//! deadline, each read and write of it waiting no longer than what is left,
//! so a client that dribbles a byte at a time is cut when one that says
//! nothing is; and looked at as it waits, so a listener that stops ends it
//! then rather than at its deadline. A listener counts it in progress until
//! it has ended (`net::accepting`).
//!
//! Until 2026-12-02 the runtime's operate plane kept this for itself, and
//! Xmip Storage's listener and the sync plane's bounded a handshake read by
//! read, so a client sending a byte inside each read's wait held a thread
//! for good (the outside review of 2026-11-28, on unbounded accepts).

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use crate::peer::{Unanswered, completed};
use crate::{GuardedServer, TlsError};

/// What ends a handshake before its deadline: how often it looks, above
/// nothing, and whether its listener is stopping.
pub type Watch<'a> = (Duration, &'a dyn Fn() -> bool);

/// The socket under a handshake, each read and write waiting no longer
/// than what is left until `until`, a read looking each watch whether its
/// listener stops.
struct Bounded<'a> {
    tcp: &'a TcpStream,
    until: Instant,
    watch: Watch<'a>,
}

impl Bounded<'_> {
    fn left(&self) -> std::io::Result<Duration> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "the handshake ran past its deadline",
            ));
        }
        Ok(left)
    }
}

impl Read for Bounded<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let (look, stopping) = self.watch;
        loop {
            if stopping() {
                return Err(std::io::Error::new(
                    ErrorKind::ConnectionAborted,
                    "the listener stopped",
                ));
            }
            self.tcp.set_read_timeout(Some(self.left()?.min(look)))?;
            let mut tcp = self.tcp;
            match tcp.read(buffer) {
                Err(waited)
                    if matches!(waited.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                read => return read,
            }
        }
    }
}

impl Write for Bounded<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.tcp.set_write_timeout(Some(self.left()?))?;
        let mut tcp = self.tcp;
        tcp.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut tcp = self.tcp;
        tcp.flush()
    }
}

/// `guarded`'s handshake driven to its end within `within` in all, looking
/// each `watch` whether its listener stops. The socket's timeouts are left
/// as the last wait set them: the caller sets its own for what follows.
///
/// # Errors
///
/// The handshake did not finish, by kind ([`Unanswered`]): the client's
/// certificate refused; or it stopped, spoke no TLS, did not finish within
/// `within`, or the listener stopped — each in words.
pub fn handshaken(
    guarded: &mut GuardedServer,
    within: Duration,
    watch: Watch<'_>,
) -> Result<(), Unanswered> {
    let until = Instant::now() + within;
    let GuardedServer { conn, sock } = guarded;
    let mut bounded = Bounded {
        tcp: sock,
        until,
        watch,
    };
    completed(conn, &mut bounded).map_err(|unanswered| match unanswered {
        Unanswered::Failed(_) if Instant::now() >= until => Unanswered::Failed(TlsError::new(
            format!("the handshake took longer than {within:?}"),
        )),
        unanswered => unanswered,
    })
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use crate::fixture::connected;
    use crate::{client_with, configure, server, server_config};

    /// How often a test's handshake looks whether its listener stops.
    const LOOK: Duration = Duration::from_millis(20);

    /// A server configuration of a self-signed certificate, and a client's
    /// trusting it.
    fn configs() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
        let signed = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("a certificate");
        let served = server_config(
            signed.cert.pem().as_bytes(),
            signed.signing_key.serialize_pem().as_bytes(),
        )
        .expect("server config");
        let mut roots = rustls::RootCertStore::empty();
        roots.add(signed.cert.der().clone()).expect("trusted");
        (Arc::new(served), Arc::new(configure(roots)))
    }

    #[test]
    fn a_client_that_shakes_hands_is_answered_within_the_deadline() {
        let (served, client) = configs();
        let (near, far) = connected();
        let calling = std::thread::spawn(move || {
            let mut stream = client_with("localhost", near, client).expect("tls");
            stream.write_all(b"ok").expect("written");
            stream.flush().expect("flushed");
        });
        let mut guarded = server(far, served).expect("a session");
        let never = || false;
        handshaken(&mut guarded, Duration::from_secs(5), (LOOK, &never)).expect("handshaken");
        assert!(!guarded.conn.is_handshaking());
        let mut word = [0u8; 2];
        guarded.read_exact(&mut word).expect("read");
        assert_eq!(&word, b"ok");
        calling.join().expect("the client");
    }

    #[test]
    fn a_client_dribbling_its_hello_a_byte_at_a_time_is_cut_at_the_deadline_in_all() {
        let (served, _) = configs();
        let (mut near, far) = connected();
        let within = Duration::from_millis(300);
        let dribbling = std::thread::spawn(move || {
            // A ClientHello record 512 bytes long, a byte each 20 ms: each
            // read gets a byte long before its own wait could end.
            let record = [0x16_u8, 0x03, 0x01, 0x02, 0x00, 0x01];
            for byte in record.into_iter().chain(std::iter::repeat(0)).take(517) {
                if near.write_all(&[byte]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let began = Instant::now();
        let mut guarded = server(far, served).expect("a session");
        let never = || false;
        let cut = handshaken(&mut guarded, within, (LOOK, &never)).expect_err("cut");
        assert!(began.elapsed() >= within, "{:?}", began.elapsed());
        assert_matches!(&cut, Unanswered::Failed(said) if said.message.contains("longer than"));
        drop(guarded);
        dribbling.join().expect("the dribbler");
    }

    #[test]
    fn a_listener_that_stops_ends_a_handshake_in_progress_before_its_deadline() {
        let (served, _) = configs();
        let (near, far) = connected();
        let stopping = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stopping);
        let waiting = std::thread::spawn(move || {
            let mut guarded = server(far, served).expect("a session");
            let asked = || stopped.load(Ordering::SeqCst);
            handshaken(&mut guarded, Duration::from_secs(30), (LOOK, &asked))
        });
        stopping.store(true, Ordering::SeqCst);
        let ended = waiting.join().expect("the handshake").expect_err("ended");
        assert_matches!(&ended, Unanswered::Failed(said) if said.message.contains("stopped"));
        drop(near);
    }
}
