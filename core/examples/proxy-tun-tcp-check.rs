//! Real TUN round trip in a disposable CI runner (DESIGN §95).

use alwaysconnect_core::split_proxy::{Listener, Routing, Table, FAKE_NETWORK};
use alwaysconnect_core::tun::Tun;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::process::Command;
use std::time::Duration;

const LOCAL: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 249);
const PEER: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 250);
const SITE: &str = "proxy-tun.example";
const BODY: &str = "through the proxy tunnel";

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
fn open_test_tun() -> io::Result<Box<dyn Tun + Send>> {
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
    Ok(Box::new(device))
}

#[cfg(target_os = "linux")]
fn open_test_tun() -> io::Result<Box<dyn Tun + Send>> {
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
    Ok(Box::new(device))
}

// Serve a single CONNECT to a name. The fake address itself must never
// leave the TUN or appear in the proxy request.
fn serve_socks(listener: TcpListener) -> io::Result<()> {
    let (stream, _) = listener.accept()?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut stream = BufReader::new(stream);
    let mut hello = [0; 3];
    stream.read_exact(&mut hello)?;
    assert_eq!(hello, [5, 1, 0]);
    stream.get_mut().write_all(&[5, 0])?;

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

fn main() -> io::Result<()> {
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") || unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::other("requires a disposable CI runner and root"));
    }
    let socks = TcpListener::bind("127.0.0.1:0")?;
    let config = [
        format!("proxy:0 socks5 127.0.0.1 {}", socks.local_addr()?.port()),
        format!("via:0:full:{SITE}"),
    ];
    let routing = Routing::new(Table::parse(&config));
    let fake = routing.answer(SITE).expect("proxy answer");
    let device = open_test_tun()?;
    let _relay = Listener::start_tcp_tun(routing, device, LOCAL, PEER)?;
    let socks = std::thread::spawn(|| serve_socks(socks));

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
    socks.join().expect("SOCKS5 server")?;
    println!("proxy TUN: curl round trip and original SOCKS5 destination confirmed");
    Ok(())
}
