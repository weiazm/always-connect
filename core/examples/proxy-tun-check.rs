//! Real TUN round trip in a disposable CI runner (DESIGN §95).

use alwaysconnect_core::split_proxy::{Listener, Routing, Table, FAKE_NETWORK};
use alwaysconnect_core::tun::Tun;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

const LOCAL: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 249);
const PEER: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 250);
const SITE: &str = "proxy-tun.example";
const TCP_ONLY: &str = "tcp-only.example";
const BODY: &str = "through the proxy tunnel";
const DATAGRAM: &[u8] = b"proxy UDP echo";

fn command(program: &str, arguments: &[&str]) -> io::Result<()> {
    let status = Command::new(program).args(arguments).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{program} {arguments:?}: {status}"
        )))
    }
}

#[cfg(target_os = "macos")]
fn open_test_tun() -> io::Result<Arc<dyn Tun + Send + Sync>> {
    let device = alwaysconnect_core::tun::darwin::open()?;
    let name = device.name();
    command(
        "/sbin/ifconfig",
        &[
            name,
            "inet",
            &LOCAL.to_string(),
            &PEER.to_string(),
            "netmask",
            "255.255.255.255",
            "mtu",
            "1500",
            "up",
        ],
    )?;
    command(
        "/sbin/route",
        &["-n", "add", "-net", FAKE_NETWORK, "-interface", name],
    )?;
    Ok(Arc::new(device))
}

#[cfg(target_os = "linux")]
fn open_test_tun() -> io::Result<Arc<dyn Tun + Send + Sync>> {
    let name = "acproxy0";
    let device = alwaysconnect_core::tun::linux::open(name)?;
    command(
        "ip",
        &[
            "addr",
            "add",
            &LOCAL.to_string(),
            "peer",
            &format!("{PEER}/32"),
            "dev",
            name,
        ],
    )?;
    command("ip", &["link", "set", name, "mtu", "1500", "up"])?;
    command(
        "ip",
        &[
            "route",
            "add",
            FAKE_NETWORK,
            "dev",
            name,
            "src",
            &LOCAL.to_string(),
        ],
    )?;
    Ok(Arc::new(device))
}

fn socks_handshake(listener: &TcpListener) -> io::Result<TcpStream> {
    let (mut stream, _) = listener.accept()?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut hello = [0; 3];
    stream.read_exact(&mut hello)?;
    assert_eq!(hello, [5, 1, 0]);
    stream.write_all(&[5, 0])?;
    Ok(stream)
}

// Serve a single CONNECT to a name. The fake address itself must never
// leave the TUN or appear in the proxy request.
fn serve_http(listener: &TcpListener) -> io::Result<()> {
    let mut stream = BufReader::new(socks_handshake(listener)?);
    let mut connect = [0; 5];
    stream.read_exact(&mut connect)?;
    assert_eq!(connect, [5, 1, 0, 3, SITE.len() as u8]);
    let mut destination = vec![0; SITE.len() + 2];
    stream.read_exact(&mut destination)?;
    assert_eq!(&destination[..SITE.len()], SITE.as_bytes());
    assert_eq!(&destination[SITE.len()..], &80u16.to_be_bytes());
    stream
        .get_mut()
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])?;

    let mut line = String::new();
    stream.read_line(&mut line)?;
    assert_eq!(line, "GET / HTTP/1.1\r\n");
    loop {
        line.clear();
        if stream.read_line(&mut line)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if line == "\r\n" {
            break;
        }
    }
    write!(
        stream.get_mut(),
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
        BODY.len()
    )
}

fn serve_udp(listener: &TcpListener) -> io::Result<()> {
    let mut control = socks_handshake(listener)?;
    let mut request = [0; 10];
    control.read_exact(&mut request)?;
    assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
    let relay = UdpSocket::bind("127.0.0.1:0")?;
    relay.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
    reply.extend_from_slice(&relay.local_addr()?.port().to_be_bytes());
    control.write_all(&reply)?;

    let mut expected = vec![0, 0, 0, 3, SITE.len() as u8];
    expected.extend_from_slice(SITE.as_bytes());
    expected.extend_from_slice(&443u16.to_be_bytes());
    expected.extend_from_slice(DATAGRAM);
    let mut packet = [0; 256];
    let (count, from) = relay.recv_from(&mut packet)?;
    assert_eq!(&packet[..count], expected);
    relay.send_to(&expected, from)?;
    Ok(())
}

fn main() -> io::Result<()> {
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") || unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::other("requires a disposable CI runner and root"));
    }
    let socks = TcpListener::bind("127.0.0.1:0")?;
    let config = [
        format!("proxy:0 socks5 127.0.0.1 {}", socks.local_addr()?.port()),
        format!("via:0:full:{SITE}"),
        "proxy:1 http 127.0.0.1 9".into(),
        format!("via:1:full:{TCP_ONLY}"),
    ];
    let routing = Routing::new(Table::parse(&config));
    // The stand-in SOCKS5 server and the UDP client share this process.
    routing.treat_same_process_as_apps();
    let fake = routing.answer(SITE).expect("proxy answer");
    let tcp_only = routing.answer(TCP_ONLY).expect("TCP-only proxy answer");
    let device = open_test_tun()?;
    let _relay = Listener::start_tun(routing, device, LOCAL, PEER)?;
    let socks = std::thread::spawn(move || -> io::Result<()> {
        serve_http(&socks)?;
        serve_udp(&socks)
    });

    let result = Command::new("curl")
        .args([
            "--disable",
            "--noproxy",
            "*",
            "--http1.1",
            "--fail",
            "--silent",
            "--show-error",
            "--max-time",
            "8",
            "--resolve",
            &format!("{SITE}:80:{fake}"),
            &format!("http://{SITE}/"),
        ])
        .output()?;
    if !result.status.success() {
        return Err(io::Error::other(format!(
            "curl failed: {}",
            String::from_utf8_lossy(&result.stderr)
        )));
    }
    assert_eq!(result.stdout, BODY.as_bytes());
    println!("proxy TUN: curl round trip and original SOCKS5 destination confirmed");

    let app = UdpSocket::bind("0.0.0.0:0")?;
    app.set_read_timeout(Some(Duration::from_secs(5)))?;
    app.connect((fake, 443))?;
    app.send(DATAGRAM)?;
    let mut buffer = [0; 256];
    let (size, from) = app.recv_from(&mut buffer)?;
    assert_eq!(from, SocketAddr::from((fake, 443)));
    assert_eq!(&buffer[..size], DATAGRAM);
    socks.join().expect("SOCKS5 server")?;
    println!("proxy TUN: SOCKS5 UDP round trip and original source confirmed");

    let app = UdpSocket::bind("0.0.0.0:0")?;
    app.set_read_timeout(Some(Duration::from_secs(2)))?;
    app.connect((tcp_only, 443))?;
    app.send(DATAGRAM)?;
    assert_eq!(
        app.recv(&mut buffer).unwrap_err().kind(),
        io::ErrorKind::ConnectionRefused
    );
    println!("proxy TUN: ICMP port unreachable confirmed for a TCP-only proxy");
    Ok(())
}
