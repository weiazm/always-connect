import Combine
import Darwin
import Foundation

/// The App shows a window only for a quit someone asked for on screen (DESIGN §140.1).
enum QuitRecovery { static func markNonInteractiveQuit() {} }

@main
enum ControlTest {
    @MainActor
    static func main() {
        let args = Array(CommandLine.arguments.dropFirst())
        let role = args[0]
        let path = args[1]
        switch role {
        case "client":
            exit(ControlClient.run(Array(args.dropFirst(2)), socket: path))
        case "raw", "oversized":
            let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
            var address = sockaddr_un()
            address.sun_family = sa_family_t(AF_UNIX)
            let chars = path.utf8CString
            withUnsafeMutableBytes(of: &address.sun_path) { raw in
                for (index, byte) in chars.enumerated() { raw[index] = UInt8(bitPattern: byte) }
            }
            let size = socklen_t(MemoryLayout.size(ofValue: address))
            let connected = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, size) }
            }
            guard connected == 0 else { exit(3) }
            var noSignal: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout.size(ofValue: noSignal)))
            // Untrusted peers are refused before sending a request.
            if role == "oversized" {
                let data = Data(repeating: 65, count: ControlWire.maxMessage + 1)
                data.withUnsafeBytes { _ = Darwin.write(fd, $0.baseAddress, $0.count) }
            } else if let line = args.dropFirst(2).first, line != "{}" {
                let data = Data((line + "\n").utf8)
                data.withUnsafeBytes { _ = Darwin.write(fd, $0.baseAddress, $0.count) }
            }
            var input = ControlLines()
            if case .line(let reply) = input.read(fd, nonblocking: false) { print(reply); exit(0) }
            exit(1)
        case "hangs-up":
            // An App that turns every client away and closes at once, a little
            // later each time: somewhere within the client's preparations.
            signal(SIGPIPE, SIG_IGN)
            var error: Int32 = 0
            guard let listener = ac_control_listen(path, &error) else { exit(3) }
            let source = DispatchSource.makeReadSource(fileDescriptor: ac_control_listener_fd(listener), queue: .main)
            var turned: useconds_t = 0
            source.setEventHandler {
                let fd = ac_control_accept(listener)
                guard fd >= 0 else { return }
                usleep(500 + 250 * (turned % 20))
                turned += 1
                let refusal = ControlResult.failure(code: "busy", message: "fixture turned the client away").json
                let data = Data(((ControlWire.text(refusal) ?? "") + "\n").utf8)
                data.withUnsafeBytes { _ = Darwin.write(fd, $0.baseAddress, $0.count) }
                Darwin.close(fd)
            }
            source.resume()
            print("ready")
            fflush(stdout)
            withExtendedLifetime(source) { dispatchMain() }
        default: break
        }

        var connected = false
        var fixtureSetting = "original"
        var runEvents: [String] = []
        let testRun = role == "server-run" || role == "server-run-old"
        let changed = PassthroughSubject<Void, Never>()
        let snapshot: () -> [String: Any] = {
            let state = role == "server-offline" ? "reconnecting" : (connected ? "connected" : "disconnected")
            let pauseReason: Any = role == "server-offline" ? "no_network" : NSNull()
            return [
                "connection": ["engine": "own", "state": state, "pause_reason": pauseReason],
                "drop_protection": ["on": true, "holding": role == "server-offline"],
                "waiting": NSNull(),
                "fixture_setting": fixtureSetting,
                "fixture_run_events": runEvents,
            ]
        }
        if testRun {
            ControlServer.writeHandler = { id, args in
                switch id {
                case "config.set": fixtureSetting = args["value"] as? String ?? "unset"
                case "config.import":
                    guard args["snapshot"] as? Bool == true, let path = args["path"] as? String,
                          let contents = try? String(contentsOfFile: path, encoding: .utf8) else {
                        return .failure(code: "failed", message: "missing snapshot fixture")
                    }
                    fixtureSetting = contents
                case "recover": break
                default: return .failure(code: "failed", message: "unexpected fixture action")
                }
                runEvents.append(id)
                return .success([:])
            }
        } else {
            ControlServer.writeHandler = { id, args in
                if id == "app.quit" { return .failure(code: "failed", message: "quit fixture") }
                return .success(["action": id, "args": args])
            }
        }
        let server = ControlServer(snapshot: snapshot, observe: { changed.eraseToAnyPublisher() },
                                   runFallback: { _, args in
            if testRun, let operation = args["operation"] as? String {
                runEvents.append(operation == "recover" ? "cleanup" : operation)
            }
            if role == "server-run-old" { return .failure(code: "failed", message: "要先安装或更新后台服务") }
            return .success(args)
        }) { id, args in
            switch id {
            case "status": return .success(snapshot())
            case "version": return .success(["version": "0.0.1"])
            case "split.status": return .success(args)
            case "traffic":
                let via = args["via"] as? String ?? "all"
                let query = (args["query"] as? String ?? "").lowercased()
                let rows: [[String: Any]] = [
                    ["process": "curl", "address": "example.com (198.19.0.1)", "protocol": "HTTPS (TCP 443)",
                     "via": "proxy", "reason": "命中代理规则", "count": 2, "down_bps": 120, "up_bps": 40],
                    ["process": "Safari", "address": "local.example (192.0.2.10)", "protocol": "HTTPS (TCP 443)",
                     "via": "direct", "reason": "命中直连规则", "count": 1, "down_bps": 0, "up_bps": 0],
                ].filter { row in
                    (via == "all" || row["via"] as? String == via)
                        && (query.isEmpty || (row["address"] as? String ?? "").lowercased().contains(query))
                }
                return .success(["rows": rows, "total_connections": 2, "matched_rows": rows.count, "args": args])
            case "diag.snapshot", "diag.incidents", "logs": return .success(args)
            case "config.export", "diag.export": return .success(["text": String(repeating: "x", count: 256 * 1024)])
            case "actions":
                let data = Data((ControlWire.owned(ac_control_actions_json()) ?? "[]").utf8)
                let actions = (try? JSONSerialization.jsonObject(with: data)) as? [[String: Any]] ?? []
                return .success(["actions": role == "no-snapshot"
                    ? actions.filter { $0["id"] as? String != "config.import" }
                    : actions])
            default: return .failure(code: "failed", message: "test action")
            }
        }
        if role == "server" || testRun {
            ControlServer.snapshotExporter = { path in
                let text = testRun ? fixtureSetting : "{\"snapshot_fixture\":true}"
                if let error = ControlWire.writeExport(path, text: text) {
                    return .failure(code: "failed", message: error)
                }
                if testRun { runEvents.append("config.export") }
                return .success(["path": path])
            }
        }
        if role != "baseline", !server.start(path: path) { exit(3) }

        signal(SIGTERM, SIG_IGN)
        signal(SIGUSR1, SIG_IGN)
        let stop = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
        stop.setEventHandler { server.stop(); exit(0) }
        stop.resume()
        let update = DispatchSource.makeSignalSource(signal: SIGUSR1, queue: .main)
        update.setEventHandler { connected.toggle(); changed.send() }
        update.resume()
        print("ready")
        fflush(stdout)
        withExtendedLifetime((stop, update)) { dispatchMain() }
    }
}

@_silgen_name("ac_control_listen")
private func ac_control_listen(_ path: UnsafePointer<CChar>, _ error: UnsafeMutablePointer<Int32>) -> OpaquePointer?
@_silgen_name("ac_control_listener_fd")
private func ac_control_listener_fd(_ listener: OpaquePointer) -> Int32
@_silgen_name("ac_control_accept")
private func ac_control_accept(_ listener: OpaquePointer) -> Int32
