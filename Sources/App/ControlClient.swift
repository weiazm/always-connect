import Darwin
import Foundation

enum ControlResult {
    case success([String: Any])
    case failure(code: String, message: String)

    var json: [String: Any] {
        switch self {
        case .success(let result): return ["ok": true, "result": result]
        case .failure(let code, let message): return ["ok": false, "error": ["code": code, "message": message]]
        }
    }
}

enum ControlWire {
    static var path: String {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/AlwaysConnect/control/control.sock").path
    }

    static let maxMessage = Int(ac_control_max_message())

    static func text(_ value: Any) -> String? {
        guard let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]) else { return nil }
        return String(decoding: data, as: UTF8.self)
    }

    static func object(_ text: String) -> [String: Any]? {
        (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any]
    }

    static func exportsSnapshot(_ action: String, args: [String: Any]) -> Bool {
        action == "config.export" && args["snapshot"] as? Bool == true
    }

    static func writeExport(_ path: String, text: String, replace: Bool = false) -> String? {
        owned(ac_control_export_file(path, text, replace ? 1 : 0))
    }

    static func owned(_ pointer: UnsafeMutablePointer<CChar>?) -> String? {
        guard let pointer else { return nil }
        defer { control_string_free(pointer) }
        return String(validatingUTF8: pointer)
    }
}

/// Reads exactly one JSON line at a time, retaining at most one input chunk
/// alongside the current (bounded) frame. The server uses nonblocking reads;
/// the short-lived client uses blocking reads with a per-command timeout.
struct ControlLines {
    enum Read {
        case line(String)
        case pending
        case closed
        case invalid
        case timedOut
    }

    private var data = Data()
    private var scanned = 0

    mutating func read(_ fd: Int32, nonblocking: Bool) -> Read {
        var chunk = [UInt8](repeating: 0, count: 8192)
        while true {
            if let end = data.dropFirst(scanned).firstIndex(of: 10) {
                guard end - data.startIndex <= ControlWire.maxMessage,
                      let line = String(data: data[..<end], encoding: .utf8),
                      !line.utf8.contains(0) else { return .invalid }
                data.removeSubrange(...end)
                scanned = 0
                return .line(line)
            }
            scanned = data.count
            guard data.count <= ControlWire.maxMessage else { return .invalid }
            let count = Darwin.read(fd, &chunk, chunk.count)
            if count > 0 {
                data.append(contentsOf: chunk.prefix(count))
            } else if count == 0 {
                return data.isEmpty ? .closed : .invalid
            } else if errno != EINTR {
                if errno == EAGAIN || errno == EWOULDBLOCK { return nonblocking ? .pending : .timedOut }
                return .closed
            }
        }
    }
}

enum ControlClient {
    static func run(_ arguments: [String], socket: String = ControlWire.path) -> Int32 {
        // --json formats all replies and requests saved rules from split status.
        // The -- separator preserves a literal positional argument named --json.
        let separator = arguments.firstIndex(of: "--") ?? arguments.endIndex
        let options = arguments[..<separator]
        let jsonMode = options.contains("--json")
        let argv = options.filter { $0 != "--json" } + arguments[separator...]
        if argv.isEmpty || argv == ["help"] || argv == ["--help"] || argv == ["-h"] {
            let catalog = ControlWire.owned(ac_control_actions_json()) ?? "[]"
            if jsonMode { print(catalog) }
            else {
                print("用法：alwaysconnect [--json] <命令>\n")
                print(render("actions", "{\"ok\":true,\"result\":{\"actions\":\(catalog)}}", false))
            }
            return 0
        }
        if argv.first == "run" {
            guard let encoded = ControlWire.text(Array(argv.dropFirst())) else {
                return fail("usage", "无法读取测试命令参数", 2, jsonMode)
            }
            return withUnsafePointer(to: socket) { pointer in
                ac_control_run(encoded, socket, jsonMode ? 1 : 0, UnsafeRawPointer(pointer), runExchange)
            }
        }
        guard let encoded = ControlWire.text(argv),
              let parsed = ControlWire.owned(ac_control_parse_argv(encoded)),
              var request = ControlWire.object(parsed) else {
            return fail("usage", "无法读取命令参数", 2, jsonMode)
        }
        if let error = request["error"] as? [String: Any] {
            return fail(error["code"] as? String ?? "usage", error["message"] as? String ?? "用法错误", 2, jsonMode)
        }
        guard let action = request["action"] as? String, var args = request["args"] as? [String: Any] else {
            return fail("usage", "无法生成请求", 2, jsonMode)
        }
        if action == "config.import" || ControlWire.exportsSnapshot(action, args: args),
           let path = args["path"] as? String, !path.hasPrefix("/") {
            // The App may have a different working directory. Preserve
            // path components because walking a symlink and ".." is meaningful.
            args["path"] = FileManager.default.currentDirectoryPath + "/" + path
        }
        if action == "split.status", jsonMode { args["include_direct_rules"] = true }
        request["args"] = args
        guard let wire = ControlWire.text(request), wire.utf8.count <= ControlWire.maxMessage else {
            return fail("usage", "请求超过 1 MiB", 2, jsonMode)
        }
        let timeout = action == "wait" ? (args["timeout"] as? Int ?? 0) + 10 : 130
        let response = exchange(wire, socket: socket, timeoutMS: action == "watch" ? nil : UInt32(timeout * 1000)) { line, response in
            guard action == "watch", response["event"] as? String == "status" else { return false }
            print(render(action, line, jsonMode))
            fflush(stdout)
            return true
        }
        guard let response else { return 0 }
        return finish(action, args: args, response: response, jsonMode: jsonMode)
    }

    private static func exchange(_ request: String, socket: String, timeoutMS: UInt32?,
                                 onEvent: (String, [String: Any]) -> Bool = { _, _ in false }) -> [String: Any]? {
        func failed(_ code: String, _ message: String) -> [String: Any] {
            ControlResult.failure(code: code, message: message).json
        }
        guard request.utf8.count <= ControlWire.maxMessage else {
            return failed("usage", "请求超过 1 MiB")
        }
        let fd = ac_control_connect(socket)
        guard fd >= 0 else {
            let message = fd == -ENAMETOOLONG ? "控制套接字路径过长" : "菜单栏 App 未运行，或控制通道不可用"
            return failed("unavailable", message)
        }
        defer { Darwin.close(fd) }
        guard ClientRequirement.verifiesControlPeer(fd) else {
            return failed("rejected", "控制通道对端的用户或签名不符")
        }

        if let timeoutMS {
            var limit = timeval(tv_sec: Int(timeoutMS / 1000), tv_usec: Int32(timeoutMS % 1000) * 1000)
            let size = socklen_t(MemoryLayout.size(ofValue: limit))
            // EINVAL: the App has already hung up. Nothing can wait any more,
            // and what it said last is still there to read.
            guard setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, size) == 0 || errno == EINVAL,
                  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, size) == 0 || errno == EINVAL else {
                return failed("unavailable", "无法设置控制通道时限")
            }
        }
        let payload = Data((request + "\n").utf8)
        // An App that turns this client away says so and hangs up, perhaps
        // before the request is written: its word is still there to read.
        let sent = sendAll(fd, payload)

        var input = ControlLines()
        var watched = false
        while true {
            switch input.read(fd, nonblocking: false) {
            case .line(let line):
                guard let response = ControlWire.object(line) else {
                    return failed("failed", "无法读取 App 回复")
                }
                if onEvent(line, response) {
                    watched = true
                    continue
                }
                return response
            case .closed: return watched ? nil : failed("unavailable", sent ? "控制通道已关闭" : "控制通道写入失败")
            case .invalid, .pending: return failed("failed", "App 回复无效或超过 1 MiB")
            case .timedOut: return failed("timeout", "等候 App 回复超时")
            }
        }
    }

    private static let runExchange: RunExchange = { context, request, timeoutMS in
        guard let context, let request else { return nil }
        let socket = context.assumingMemoryBound(to: String.self).pointee
        guard let response = exchange(String(cString: request), socket: socket, timeoutMS: timeoutMS),
              let text = ControlWire.text(response) else { return nil }
        return text.withCString { strdup($0) }
    }

    private static func sendAll(_ fd: Int32, _ data: Data) -> Bool {
        data.withUnsafeBytes { bytes in
            guard let start = bytes.baseAddress else { return false }
            var sent = 0
            while sent < bytes.count {
                let count = Darwin.write(fd, start + sent, bytes.count - sent)
                if count < 0, errno == EINTR { continue }
                guard count > 0 else { return false }
                sent += count
            }
            return true
        }
    }

    private static func finish(_ action: String, args: [String: Any], response: [String: Any], jsonMode: Bool) -> Int32 {
        guard response["ok"] as? Bool == true, let result = response["result"] as? [String: Any] else {
            let error = response["error"] as? [String: Any] ?? [:]
            let code = error["code"] as? String ?? "failed"
            let exitCode: Int32
            switch code {
            case "usage", "unknown_action": exitCode = 2
            case "unavailable": exitCode = 3
            case "rejected": exitCode = 4
            case "timeout", "needs_human": exitCode = 5
            default: exitCode = 1
            }
            return fail(code, error["message"] as? String ?? "动作失败", exitCode, jsonMode)
        }
        var final = response
        if action == "config.export" || action == "diag.export" {
            guard let path = args["path"] as? String else {
                return fail("failed", "没有指定导出路径", 1, jsonMode)
            }
            if !ControlWire.exportsSnapshot(action, args: args) {
                guard let text = result["text"] as? String else {
                    return fail("failed", "没有收到导出内容", 1, jsonMode)
                }
                if let error = ControlWire.writeExport(path, text: text, replace: action == "diag.export") {
                    return fail("failed", "写入导出文件失败：\(error)", 1, jsonMode)
                }
            }
            final = ControlResult.success(["path": path]).json
        }
        print(render(action, ControlWire.text(final) ?? "{}", jsonMode))
        return 0
    }

    private static func render(_ action: String, _ text: String, _ jsonMode: Bool) -> String {
        ControlWire.owned(ac_control_render(action, text, jsonMode ? 1 : 0)) ?? text
    }

    private static func fail(_ code: String, _ message: String, _ exitCode: Int32, _ jsonMode: Bool) -> Int32 {
        if jsonMode { print(ControlWire.text(ControlResult.failure(code: code, message: message).json) ?? "{}") }
        else { fputs(message + "\n", stderr) }
        return exitCode
    }
}

private typealias RunExchange = @convention(c) (UnsafeRawPointer?, UnsafePointer<CChar>?, UInt32) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_control_run")
private func ac_control_run(_ argv: UnsafePointer<CChar>, _ socket: UnsafePointer<CChar>, _ jsonMode: UInt32,
                            _ context: UnsafeRawPointer, _ exchange: RunExchange) -> Int32

@_silgen_name("ac_control_actions_json")
func ac_control_actions_json() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_control_parse_argv")
private func ac_control_parse_argv(_ argv: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_control_render")
private func ac_control_render(_ action: UnsafePointer<CChar>, _ response: UnsafePointer<CChar>,
                               _ jsonMode: UInt32) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_control_max_message")
private func ac_control_max_message() -> UInt32
@_silgen_name("ac_control_connect")
private func ac_control_connect(_ path: UnsafePointer<CChar>) -> Int32
@_silgen_name("ac_control_export_file")
private func ac_control_export_file(_ path: UnsafePointer<CChar>, _ text: UnsafePointer<CChar>,
                                    _ replace: UInt32) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_string_free")
private func control_string_free(_ pointer: UnsafeMutablePointer<CChar>?)
