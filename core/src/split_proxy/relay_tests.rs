use super::*;
use crate::tun::Tun;
use std::cell::Cell;
use std::sync::mpsc::{self, Receiver};

fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (relay, _) = listener.accept().unwrap();
    for stream in [&peer, &relay] {
        no_sigpipe(stream);
        let limit = Some(Duration::from_secs(8));
        stream.set_read_timeout(limit).unwrap();
        stream.set_write_timeout(limit).unwrap();
    }
    (peer, relay)
}

fn start_splice(
    client: TcpStream,
    upstream: TcpStream,
) -> (Arc<Routing>, Receiver<()>) {
    let backend = upstream.peer_addr().unwrap();
    let routing = Routing::new(super::super::Table::parse(&[
        format!("proxy:0 socks5 {} {}", backend.ip(), backend.port()),
    ]));
    let (finished, completion) = mpsc::channel();
    let route = routing.clone();
    std::thread::spawn(move || {
        let key = route.health_tag(&route.table(), 0);
        splice(&client, &upstream, &route, Some(Leg::Local), Some((0, key, Road::Direct)), false);
        drop((client, upstream));
        let _ = finished.send(());
    });
    (routing, completion)
}

fn send_then_eof(mut stream: &TcpStream, payload: &[u8]) {
    stream.write_all(payload).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
}

fn receive_to_eof(mut stream: &TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    stream.read_to_end(&mut data).unwrap();
    data
}

#[test]
fn splice_carries_large_simultaneous_transfers() {
    let (client, from_client) = tcp_pair();
    let (upstream, to_upstream) = tcp_pair();
    for stream in [&client, &from_client, &upstream, &to_upstream] {
        socket2::SockRef::from(stream).set_send_buffer_size(8 * 1024).unwrap();
    }
    let (routing, done) = start_splice(from_client, to_upstream);
    let upload: Vec<u8> = (0..305_119).map(|index| (index % 251) as u8).collect();
    let download: Vec<u8> = (0..342_019).map(|index| (index % 239) as u8).collect();
    std::thread::scope(|scope| {
        scope.spawn(|| send_then_eof(&client, &upload));
        scope.spawn(|| send_then_eof(&upstream, &download));
        let uploaded = scope.spawn(|| receive_to_eof(&upstream));
        let downloaded = receive_to_eof(&client);
        let uploaded = uploaded.join().unwrap();
        assert_eq!(downloaded.len(), download.len());
        assert_eq!(uploaded.len(), upload.len());
        assert!(downloaded == download && uploaded == upload, "forwarded payload was corrupted");
    });
    done.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(routing.traffic_json()["local"], serde_json::json!([download.len(), upload.len()]));
    assert!(routing.health_json()[0]["okAgo"].is_u64());
}

fn assert_half_close(first: &TcpStream, second: &TcpStream) {
    send_then_eof(first, b"first half");
    assert_eq!(receive_to_eof(second), b"first half");
    send_then_eof(second, b"return after EOF");
    assert_eq!(receive_to_eof(first), b"return after EOF");
}

#[test]
fn splice_preserves_the_reply_after_client_half_close() {
    let (client, from_client) = tcp_pair();
    let (upstream, to_upstream) = tcp_pair();
    let (_, done) = start_splice(from_client, to_upstream);
    assert_half_close(&client, &upstream);
    done.recv_timeout(Duration::from_secs(2)).unwrap();
}

#[test]
fn splice_keeps_upload_open_after_upstream_half_close() {
    let (client, from_client) = tcp_pair();
    let (upstream, to_upstream) = tcp_pair();
    let (_, done) = start_splice(from_client, to_upstream);
    assert_half_close(&upstream, &client);
    done.recv_timeout(Duration::from_secs(2)).unwrap();
}

#[test]
fn splice_exits_when_either_peer_resets() {
    for reset_client in [true, false] {
        let (client, from_client) = tcp_pair();
        let (upstream, to_upstream) = tcp_pair();
        let (_, done) = start_splice(from_client, to_upstream);
        let (closed, mut other) = if reset_client { (client, upstream) } else { (upstream, client) };
        socket2::SockRef::from(&closed).set_linger(Some(Duration::ZERO)).unwrap();
        drop(closed);
        done.recv_timeout(Duration::from_secs(2)).unwrap();
        let read = other.read(&mut [0]);
        assert!(matches!(read, Ok(0)) || read.is_err_and(|error| error.kind() == io::ErrorKind::ConnectionReset));
    }
}

struct Queue { frames: usize, calls: Cell<usize>, nonblocking: bool }

impl Tun for Queue {
    fn fd(&self) -> RawFd { unreachable!("the caller already polled") }
    fn has_nonblocking_reads(&self) -> bool { self.nonblocking }
    fn read<'a>(&self, buffer: &'a mut [u8]) -> io::Result<&'a mut [u8]> {
        let next = self.calls.get();
        self.calls.set(next + 1);
        if next == self.frames { return Err(io::ErrorKind::WouldBlock.into()); }
        buffer[0] = next as u8;
        Ok(&mut buffer[..1])
    }
    fn write(&self, _: &[u8]) -> io::Result<()> { unreachable!() }
}

#[test]
fn drain_is_bounded_and_preserves_order() {
    let queue = Queue { frames: PACKET_BURST + 3, calls: Cell::new(0), nonblocking: true };
    let mut saved = Vec::new();
    let mut buffer = [0];
    read_tunnel_burst(&queue, &mut buffer, |frame| saved.push(frame[0]));
    assert_eq!(queue.calls.get(), PACKET_BURST);
    assert_eq!(saved, (0..PACKET_BURST as u8).collect::<Vec<_>>());
    read_tunnel_burst(&queue, &mut buffer, |frame| saved.push(frame[0]));
    assert_eq!(queue.calls.get(), queue.frames + 1, "one empty read ends the next burst");
    assert_eq!(saved, (0..queue.frames as u8).collect::<Vec<_>>());
}

#[test]
fn a_blocking_device_reads_at_most_one_frame_per_notification() {
    let queue = Queue { frames: 2, calls: Cell::new(0), nonblocking: false };
    let mut total = 0;
    read_tunnel_burst(&queue, &mut [0], |_| total += 1);
    assert_eq!((total, queue.calls.get()), (1, 1));
}
