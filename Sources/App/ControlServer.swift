import Combine
import Darwin
import Foundation

/// The menu-bar process owns this listener. Transport descriptors are private
/// and the only work while idle is the kernel's readiness registration.
@MainActor
final class ControlServer {
    typealias Handler = (String, [String: Any]) async -> ControlResult

    // W4 registers the same entry point used by the panel and Settings.
    static var writeHandler: Handler?
    static var snapshotExporter: ((String) async -> ControlResult)?
    private(set) static var health = "stopped"
    private(set) static var lastChangeSource: String?

    static func noteChange(_ source: String) { lastChangeSource = source }

    private let snapshot: () -> [String: Any]
    private let observe: () -> AnyPublisher<Void, Never>
    private let read: Handler
    private let runFallback: Handler?

    private var listener: OpaquePointer?
    private var source: DispatchSourceRead?
    private var peers: [Int32: ControlPeer] = [:]

    init(snapshot: @escaping () -> [String: Any], observe: @escaping () -> AnyPublisher<Void, Never>,
         runFallback: Handler? = nil, read: @escaping Handler) {
        self.snapshot = snapshot
        self.observe = observe
        self.read = read
        self.runFallback = runFallback
    }

    @discardableResult
    func start(path: String = ControlWire.path) -> Bool {
        guard source == nil else { return true }
        var error: Int32 = 0
        guard let listener = ac_control_listen(path, &error) else {
            NSLog("AlwaysConnect: 控制通道无法监听（%d）", error)
            Self.health = "unavailable"
            return false
        }
        let source = DispatchSource.makeReadSource(fileDescriptor: ac_control_listener_fd(listener), queue: .main)
        self.listener = listener
        self.source = source
        source.setEventHandler { [weak self] in self?.acceptReady() }
        source.setCancelHandler { ac_control_listener_close(listener) }
        source.resume()
        Self.health = "listening"
        return true
    }

    func stop() {
        if let listener { ac_control_listener_unlink(listener) }
        listener = nil
        source?.cancel()
        source = nil
        for peer in Array(peers.values) { peer.close() }
        Self.health = "stopped"
    }

    private func acceptReady() {
        guard let listener else { return }
        // Bound the work before giving the main queue back to the App.
        for _ in 0..<4 {
            let fd = ac_control_accept(listener)
            guard fd >= 0 else { return }
            guard ClientRequirement.verifiesControlPeer(fd) else {
                if ClientRequirement.controlRequirement == nil { Self.health = "unsigned" }
                NSLog("AlwaysConnect: 已拒绝控制通道连接（对端用户或签名不符）")
                ControlPeer.reject(fd, .failure(code: "rejected", message: "对端用户或签名不符"))
                continue
            }
            guard peers.count < 16 else {
                ControlPeer.reject(fd, .failure(code: "busy", message: "控制通道忙，请稍后再试"))
                continue
            }
            let peer = ControlPeer(fd: fd) { [weak self] in self?.peers.removeValue(forKey: fd) }
            peers[fd] = peer
            peer.start { [weak self, weak peer] line in
                guard let self, let peer else { return }
                self.dispatch(line, to: peer)
            }
        }
    }

    private func dispatch(_ line: String, to peer: ControlPeer) {
        let validation = ControlWire.owned(ac_control_validate(line)).flatMap(ControlWire.object)
        if let error = validation?["error"] as? [String: Any] {
            peer.reply(.failure(code: error["code"] as? String ?? "usage",
                                message: error["message"] as? String ?? "请求格式错误"))
            return
        }
        guard let action = validation?["action"] as? String,
              let args = validation?["args"] as? [String: Any],
              let kind = validation?["kind"] as? String else {
            peer.reply(.failure(code: "usage", message: "请求格式错误"))
            return
        }
        if action == "watch" || action == "wait" {
            stream(action: action, args: args, to: peer)
            return
        }
        peer.expire(after: .seconds(120)) { [weak peer] in
            peer?.reply(.failure(code: "timeout", message: "等候动作完成超时"))
        }
        Task { [weak peer] in
            let result: ControlResult
            if ControlWire.exportsSnapshot(action, args: args) {
                result = await Self.exportSnapshot(args)
            } else if kind == "read" {
                result = await read(action, args)
            } else if action == "run", let runFallback {
                NSLog("AlwaysConnect: source=cli action=run")
                result = await runFallback(action, args)
            } else if let handler = Self.writeHandler {
                result = await handler(action, args)
            } else {
                result = .failure(code: "not_implemented", message: "这个修改动作尚未接入 App")
            }
            peer?.reply(result)
            if action == "app.quit", case .success = result {
                QuitRecovery.markNonInteractiveQuit()
                AppQuit.request()
            }
        }
    }

    private static func exportSnapshot(_ args: [String: Any]) async -> ControlResult {
        guard let path = args["path"] as? String, path.hasPrefix("/") else {
            return .failure(code: "usage", message: "快照导出需要绝对路径")
        }
        guard let snapshotExporter else {
            return .failure(code: "not_implemented", message: "这个版本尚未提供本机回滚快照")
        }
        return await snapshotExporter(path)
    }

    private func stream(action: String, args: [String: Any], to peer: ControlPeer) {
        let until = args["until"] as? String ?? ""
        let publish = { [weak self, weak peer] in
            guard let self, let peer else { return }
            let status = self.snapshot()
            guard let encoded = ControlWire.text(status) else { return }
            if action == "watch" {
                peer.event(status, encoded: encoded)
            } else if ac_control_wait_matches(encoded, until) != 0 {
                peer.reply(.success(status))
            }
        }
        peer.subscription = observe().receive(on: DispatchQueue.main).sink { publish() }
        publish()
        if action == "wait", let timeout = args["timeout"] as? Int {
            peer.expire(after: .seconds(timeout)) { [weak self, weak peer] in
                let waiting = self?.snapshot()["waiting"] as? String
                let message: String
                switch waiting {
                case "phone": message = "等手机确认登录超时"
                case "code": message = "等输入验证码超时"
                case "admin": message = "等管理员授权超时"
                case "keychain": message = "等钥匙串授权超时"
                default: message = "等候指定状态超时"
                }
                peer?.reply(.failure(code: waiting == nil ? "timeout" : "needs_human", message: message))
            }
        }
    }
}

@MainActor
private final class ControlPeer {
    private let fd: Int32
    private let onClose: () -> Void
    private var input = ControlLines()
    private var reader: DispatchSourceRead?
    private var writer: DispatchSourceWrite?
    private var deadline: DispatchWorkItem?
    private var received = false
    private var finishing = false
    private var pending = Data()
    private var offset = 0
    private var lastStatus: String?
    var subscription: AnyCancellable?

    init(fd: Int32, onClose: @escaping () -> Void) {
        self.fd = fd
        self.onClose = onClose
    }

    func start(_ receive: @escaping (String) -> Void) {
        let reader = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .main)
        let fd = self.fd
        reader.setCancelHandler { Darwin.close(fd) }
        reader.setEventHandler { [weak self] in
            guard let self else { return }
            switch self.input.read(fd, nonblocking: true) {
            case .pending: break
            case .line(let line) where !self.received:
                self.received = true
                self.deadline?.cancel()
                self.deadline = nil
                receive(line)
            case .invalid where !self.received:
                self.reply(.failure(code: "usage", message: "请求无效或超过 1 MiB"))
            default: self.close()
            }
        }
        self.reader = reader
        reader.resume()
        expire(after: .seconds(5)) { [weak self] in self?.close() }
    }

    func expire(after interval: DispatchTimeInterval, _ action: @escaping () -> Void) {
        guard !finishing, reader != nil else { return }
        deadline?.cancel()
        let item = DispatchWorkItem(block: action)
        deadline = item
        DispatchQueue.main.asyncAfter(deadline: .now() + interval, execute: item)
    }

    func event(_ status: [String: Any], encoded: String) {
        guard !finishing, encoded != lastStatus else { return }
        lastStatus = encoded
        send(["t": Int64(Date().timeIntervalSince1970 * 1000), "event": "status", "status": status])
    }

    func reply(_ result: ControlResult) {
        guard !finishing, reader != nil else { return }
        // Keep the current deadline until the final bytes leave the socket;
        // a client that stopped reading must not hold a peer indefinitely.
        expire(after: .seconds(5)) { [weak self] in self?.close() }
        finishing = true
        subscription = nil
        send(result.json)
    }

    private func send(_ json: [String: Any]) {
        guard reader != nil else { return }
        // A slow watcher can reconnect and receives a fresh snapshot. Bound
        // its memory to one queued event without blocking the menu-bar App.
        guard pending.isEmpty else { close(); return }
        guard let text = ControlWire.text(json), text.utf8.count <= ControlWire.maxMessage else {
            finishing = true
            pending = Data("{\"ok\":false,\"error\":{\"code\":\"failed\",\"message\":\"回复超过 1 MiB\"}}\n".utf8)
            flush()
            return
        }
        pending = Data((text + "\n").utf8)
        flush()
    }

    private func flush() {
        let sent = pending.withUnsafeBytes { bytes -> Int in
            guard let start = bytes.baseAddress else { return 0 }
            return Darwin.write(fd, start + offset, bytes.count - offset)
        }
        if sent > 0 {
            offset += sent
            if offset == pending.count {
                pending = Data()
                offset = 0
                writer?.cancel()
                writer = nil
                if finishing { close() }
                return
            }
        } else if sent == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            close()
            return
        }
        if writer == nil {
            let writer = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: .main)
            writer.setEventHandler { [weak self] in self?.flush() }
            self.writer = writer
            writer.resume()
        }
    }

    func close() {
        guard let reader else { return }
        self.reader = nil
        subscription = nil
        deadline?.cancel()
        deadline = nil
        writer?.cancel()
        writer = nil
        reader.cancel()
        onClose()
    }

    static func reject(_ fd: Int32, _ result: ControlResult) {
        defer { Darwin.close(fd) }
        guard let text = ControlWire.text(result.json) else { return }
        let data = Data((text + "\n").utf8)
        data.withUnsafeBytes { _ = Darwin.write(fd, $0.baseAddress, $0.count) }
    }
}

@_silgen_name("ac_control_listen")
private func ac_control_listen(_ path: UnsafePointer<CChar>, _ error: UnsafeMutablePointer<Int32>) -> OpaquePointer?
@_silgen_name("ac_control_listener_fd")
private func ac_control_listener_fd(_ listener: OpaquePointer) -> Int32
@_silgen_name("ac_control_listener_unlink")
private func ac_control_listener_unlink(_ listener: OpaquePointer)
@_silgen_name("ac_control_listener_close")
private func ac_control_listener_close(_ listener: OpaquePointer)
@_silgen_name("ac_control_accept")
private func ac_control_accept(_ listener: OpaquePointer) -> Int32
@_silgen_name("ac_control_validate")
private func ac_control_validate(_ line: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_control_wait_matches")
private func ac_control_wait_matches(_ status: UnsafePointer<CChar>, _ until: UnsafePointer<CChar>) -> UInt32
