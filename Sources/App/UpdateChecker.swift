import AppKit
import Foundation

@_silgen_name("ac_update_decide")
func ac_update_decide(_ current: UnsafePointer<CChar>, _ releases: UnsafePointer<CChar>,
                      _ skipped: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>?

/// Update check (DESIGN.md §三十三, §一百四十二, user 2026-11-06: "联动到 github 的
/// release 版本上，如果有新版就提示用户更新，手动即可").
///
/// A thin shell: one GET of the GitHub releases list, handed to the Rust
/// core (`ac_update_decide`) together with this App's version; the core
/// parses, compares, summarizes release highlights and picks. No timer: the
/// App asks `checkIfDue()` 30 s after launch and on every panel open, which
/// sends a request at most once a day (once an hour after a failed one).
/// Nothing is downloaded until the user clicks "更新" (DESIGN.md §35.4):
/// then install.sh, the same script as the one-line install, does the
/// download, the checks and the swap, and this App quits the normal way.
///
/// What it found lives in the App's own preferences, so the settings
/// process (its "检查更新" button runs the same code) and the menu-bar App
/// see the same result; uninstall removes them with the rest (§31).
final class UpdateChecker: ObservableObject {
    static let shared = UpdateChecker()

    struct ReleaseGroup: Equatable, Codable {
        var version: String
        var items: [String]
        var total: Int
    }

    struct Available: Equatable {
        var version: String
        var tag: String
        var url: URL
        var prerelease: Bool
        var versionCount: Int = 1
        var fromVersion: String? = nil
        var truncated: Bool = false
        var panelItems: [String] = []
        var panelMore: Int = 0
        var groups: [ReleaseGroup] = []
        var olderVersions: Int = 0

        var isMultiVersion: Bool { versionCount > 1 || truncated }
        var hasNotes: Bool { !panelItems.isEmpty || !groups.isEmpty }
    }

    private struct StoredSummary: Codable {
        var versionCount: Int
        var fromVersion: String?
        var truncated: Bool
        var panelItems: [String]
        var panelMore: Int
        var groups: [ReleaseGroup]
        var olderVersions: Int
    }

    enum Outcome: Equatable {
        case newer(Available)
        case skipped(String)
        case current
        /// The reply was no release list: the repository is private or
        /// gone, GitHub's rate limit, a login page in front of the network.
        case unreadable
        /// No reply at all (offline, drop protection holding the network).
        case failed
    }

    /// The newest release above this App that the user has not skipped.
    @Published private(set) var available: Available?
    @Published private(set) var checking = false
    /// Downloading and checking the new version (before the App quits).
    @Published private(set) var installing = false
    /// Why the last "更新" stopped; nil when it did not fail.
    @Published private(set) var installError: String?

    /// Where a running "更新" is (DESIGN.md §38.5): the user saw only a
    /// spinner for two minutes of a slow download. nil = not installing.
    enum InstallStep: Equatable {
        case finding
        /// Bytes on disk so far and the size GitHub lists (0 = unknown).
        case downloading(done: Int64, total: Int64)
        case checking
        /// Staged and checked: the App quits, the new one opens.
        case restarting
    }
    @Published private(set) var installStep: InstallStep?
    /// Polls the growing download, only while one runs.
    private var downloadWatch: DispatchSourceTimer?

    /// Settable for the harness (scripts/update-check-test.sh) only.
    static var currentVersion: String =
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "0"

    /// The releases list. `AlwaysConnectReleasesAPI` in Info.plist, so a
    /// fork points at its own; ALWAYSCONNECT_UPDATE_URL overrides it only
    /// when test overrides are authorized (DESIGN.md §149). Only HTTPS is
    /// accepted in production (127.0.0.1 HTTP allowed for test harnesses).
    static var feedURL: URL? {
        if let override = TestEnvOverrides.value("ALWAYSCONNECT_UPDATE_URL") {
            guard let url = URL(string: override), TestEnvOverrides.isAllowedFeedURL(url) else { return nil }
            return url
        }
        guard let raw = Bundle.main.object(forInfoDictionaryKey: "AlwaysConnectReleasesAPI") as? String,
              let url = URL(string: raw),
              TestEnvOverrides.isAllowedFeedURL(url) else {
            return nil
        }
        return url
    }

    private enum Key {
        static let lastAttempt = "updateLastAttempt"
        static let lastSuccess = "updateLastSuccess"
        static let lastFailed = "updateLastFailed"
        /// `[tag, url, prerelease]` (legacy) or `[tag, url, prerelease, summaryJSON]`.
        static let found = "updateFound"
        static let skipped = "updateSkippedVersion"
        /// The releases list's ETag: an unchanged list answers 304, which
        /// GitHub does not count against its hourly limit.
        static let etag = "updateETag"
        /// What that list was decided as, and for which version and skip:
        /// a 304 repeats it only while both are the same.
        static let etagContext = "updateETagContext"
        static let lastOutcome = "updateLastOutcome"
    }

    static let dayInterval: TimeInterval = 24 * 3600
    static let retryInterval: TimeInterval = 3600

    /// The App's own preferences; the harness swaps in a scratch suite.
    static var store: UserDefaults = .standard
    private var defaults: UserDefaults { Self.store }

    private init() {
        reload()
    }

    var lastSuccess: Date? {
        let t = defaults.double(forKey: Key.lastSuccess)
        return t > 0 ? Date(timeIntervalSince1970: t) : nil
    }

    /// Checks when the last check is old enough; otherwise only re-reads
    /// what the settings process may have found meanwhile.
    func checkIfDue() {
        reload()
        let now = Date().timeIntervalSince1970
        let attempt = defaults.double(forKey: Key.lastAttempt)
        let wait = defaults.bool(forKey: Key.lastFailed) ? Self.retryInterval : Self.dayInterval
        if now - attempt >= wait { check { _ in } }
    }

    /// Every time the panel opens (user, 2026-11-26: "每次打开这个面板都顺带
    /// 检查一下有没有新版本app，有就显示更新按钮啊"), at most every 30 s.
    /// A conditional request: an unchanged list costs nothing.
    func checkOnPanelOpen() {
        reload()
        let attempt = defaults.double(forKey: Key.lastAttempt)
        if Date().timeIntervalSince1970 - attempt >= Self.panelInterval { check { _ in } }
    }

    static let panelInterval: TimeInterval = 30

    /// Format version + this App's version + skipped version: a stored answer
    /// holds only while all three match (bumping `v2` refreshes legacy caches
    /// that did not store release highlights).
    private static var etagContext: String { "v2|" + currentVersion + "|" + (store.string(forKey: Key.skipped) ?? "") }

    /// One request now (the "检查更新" button, or a due check).
    func check(done: @escaping (Outcome) -> Void) {
        guard !checking else { return }
        guard let url = Self.feedURL, TestEnvOverrides.isAllowedFeedURL(url) else {
            done(.unreadable)
            return
        }
        checking = true
        defaults.set(Date().timeIntervalSince1970, forKey: Key.lastAttempt)
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("2022-11-28", forHTTPHeaderField: "X-GitHub-Api-Version")
        request.setValue("AlwaysConnect/\(Self.currentVersion)", forHTTPHeaderField: "User-Agent")
        if let etag = defaults.string(forKey: Key.etag), defaults.string(forKey: Key.etagContext) == Self.etagContext {
            request.setValue(etag, forHTTPHeaderField: "If-None-Match")
        }
        // Ephemeral and torn down after the one answer (§32.1): no
        // cache, cookies or connection pool stays behind.
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        let session = URLSession(configuration: configuration, delegate: FeedRedirectGuard.shared, delegateQueue: nil)
        session.dataTask(with: request) { [weak self] data, response, _ in
            session.finishTasksAndInvalidate()
            let http = response as? HTTPURLResponse
            if http?.statusCode == 304 {
                // Same list as last time: what it said then still holds,
                // decided again for this version and the skip.
                DispatchQueue.main.async {
                    guard let self else { return }
                    self.checking = false
                    self.defaults.set(false, forKey: Key.lastFailed)
                    self.defaults.set(Date().timeIntervalSince1970, forKey: Key.lastSuccess)
                    self.reload()
                    let last = self.defaults.string(forKey: Key.lastOutcome) ?? ""
                    let outcome: Outcome = self.available.map(Outcome.newer)
                        ?? (last.hasPrefix("skipped:") ? .skipped(String(last.dropFirst(8))) : .current)
                    done(outcome)
                }
                return
            }
            let outcome: Outcome
            if let data, response != nil {
                outcome = Self.decide(body: String(decoding: data, as: UTF8.self))
            } else {
                outcome = .failed
            }
            let etag = http?.statusCode == 200 ? http?.value(forHTTPHeaderField: "ETag") : nil
            DispatchQueue.main.async {
                // A list that was read: remember its ETag; otherwise ask in full next time.
                let read: Bool
                switch outcome {
                case .newer, .current, .skipped: read = true
                case .unreadable, .failed: read = false
                }
                if read, let etag {
                    Self.store.set(etag, forKey: Key.etag)
                    Self.store.set(Self.etagContext, forKey: Key.etagContext)
                } else {
                    Self.store.removeObject(forKey: Key.etag)
                }
                self?.finish(outcome)
                done(outcome)
            }
        }.resume()
    }

    /// Dismisses this version; a later one shows again.
    func skip(_ update: Available) {
        defaults.set(update.version, forKey: Key.skipped)
        reload()
    }

    func openReleasePage(_ update: Available) {
        NSWorkspace.shared.open(update.url)
    }

    // MARK: - One-click update (DESIGN.md §35.4)

    /// The bundled install.sh; settable for a harness.
    static var installScript: String? = Bundle.main.path(forResource: "install", ofType: "sh")

    /// Where the detached second half writes what it did (overwritten
    /// each time, so it stays small; uninstall removes the folder).
    /// Settable for the harness, as are the two below.
    static var updateLog: URL = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Logs/AlwaysConnect/update.log")
    /// The App to replace; nil = this one.
    static var installTarget: String?
    /// The normal quit (VPN off, network direct, §21.5).
    static var quitApp: () -> Void = { AppQuit.request() }  // never from a main-queue block (§37)

    /// Installs the newer version found: install.sh downloads it into a
    /// scratch directory and checks it while this App keeps running (a
    /// failure leaves everything as it was and shows why); then a copy of
    /// the script, detached so that it is no child of this App (quit ends
    /// every child, §23.11), waits for this process to end, swaps the
    /// bundle and opens the new one, and the App quits the normal way:
    /// VPN off and the network back to direct, never a kill.
    func installAvailable() {
        reload()
        guard let update = available else { return }
        install(update)
    }

    /// The find shown can be a day old (one check a day): "更新" looks at
    /// the releases list once more and installs the newest, so it never
    /// puts back a version older than the latest (DESIGN.md §69.12; on
    /// 2026-11-26 it installed 0.3.0 while 0.3.1 was out). No answer:
    /// the release shown, as before.
    func install(_ update: Available) {
        guard !installing else { return }
        guard Self.installScript != nil else {
            installError = "这份 App 里缺少更新脚本，请打开发布页手动下载"
            return
        }
        installing = true
        installError = nil
        installStep = .finding
        guard !checking else { installFound(update); return }
        check { [weak self] outcome in
            guard let self else { return }
            switch outcome {
            case .newer(let newest): self.installFound(newest)
            case .current:
                // Already the newest after all: nothing to install.
                self.installing = false
                self.installStep = nil
            case .skipped, .unreadable, .failed: self.installFound(update)
            }
        }
    }

    private func installFound(_ update: Available) {
        guard let script = Self.installScript else { return }
        // A quarantined App opened from Downloads runs from a read-only
        // translocated copy: install to "应用程序" then.
        let here = Self.installTarget ?? Bundle.main.bundlePath
        let appPath = here.contains("/AppTranslocation/") ? "/Applications/AlwaysConnect.app" : here
        // In the App's caches folder, which uninstall removes (§31); a
        // finished update removes it itself, a failed one right here.
        let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let stage = caches.appendingPathComponent("com.alwaysconnect.app/update-\(UUID().uuidString)").path
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (status, output) = Self.run(script, ["--version", update.tag, "--app", appPath, "--stage", stage]) {
                self?.scriptSaid($0)
            }
            self?.stopWatchingDownload()
            let lines = output.split(separator: "\n").map(String.init)
            guard status == 0, let staged = lines.last(where: { $0.hasPrefix("STAGED ") })?.dropFirst(7) else {
                try? FileManager.default.removeItem(atPath: stage)
                let reason = lines.last(where: { $0.hasPrefix("错误：") }).map { String($0.dropFirst(3)) }
                DispatchQueue.main.async {
                    self?.installing = false
                    self?.installStep = nil
                    self?.installError = reason ?? "下载或校验没有完成"
                }
                return
            }
            let started = Self.detach(script, ["--from", String(staged), "--expected-version", String(update.tag.drop(while: { $0 == "v" })), "--app", appPath,
                                               "--wait-pid", String(getpid()), "--yes"])
            DispatchQueue.main.async {
                guard started else {
                    try? FileManager.default.removeItem(atPath: stage)
                    self?.installing = false
                    self?.installStep = nil
                    self?.installError = "无法启动更新"
                    return
                }
                self?.installStep = .restarting
                Self.quitApp()
            }
        }
    }

    /// Whitelisted environment for install.sh (DESIGN.md §149): passes only
    /// standard shell essentials plus this App's validated releases list, never
    /// inheriting signer or download-prefix overrides in production builds.
    static var scriptEnvironment: [String: String] {
        TestEnvOverrides.installScriptEnvironment(feedURL: feedURL)
    }

    /// Runs the script to the end; its output is a few lines, each handed
    /// to `onLine` as it arrives (on this background thread).
    private static func run(_ script: String, _ arguments: [String],
                            onLine: (String) -> Void = { _ in }) -> (Int32, String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/bash")
        process.arguments = [script] + arguments
        process.environment = scriptEnvironment
        guard let pipe = PrivatePipe() else { return (-1, "") }
        process.standardOutput = pipe.fileHandleForWriting
        process.standardError = pipe.fileHandleForWriting
        process.standardInput = FileHandle.nullDevice
        do { try process.run() } catch { return (-1, "") }
        try? pipe.fileHandleForWriting.close()
        var all = Data()
        var pending = Data()
        while true {
            let chunk = pipe.fileHandleForReading.availableData
            if chunk.isEmpty { break }
            all.append(chunk)
            pending.append(chunk)
            while let newline = pending.firstIndex(of: 0x0A) {
                onLine(String(decoding: pending[pending.startIndex..<newline], as: UTF8.self))
                pending.removeSubrange(pending.startIndex...newline)
            }
        }
        process.waitUntilExit()
        return (process.terminationStatus, String(decoding: all, as: UTF8.self))
    }

    /// install.sh's progress lines (DESIGN.md §38.5), on its reader thread.
    private func scriptSaid(_ line: String) {
        if line.hasPrefix("DOWNLOAD ") {
            let rest = line.dropFirst(9)
            guard let space = rest.lastIndex(of: " ") else { return }
            let path = String(rest[rest.startIndex..<space])
            let total = Int64(rest[rest.index(after: space)...]) ?? 0
            DispatchQueue.main.async { self.installStep = .downloading(done: 0, total: total) }
            watchDownload(path: path, total: total)
        } else if line.hasPrefix("正在校验") {
            stopWatchingDownload()
            DispatchQueue.main.async { self.installStep = .checking }
        }
    }

    /// Twice a second while the download runs, never otherwise.
    private func watchDownload(path: String, total: Int64) {
        stopWatchingDownload()
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        timer.schedule(deadline: .now() + 0.5, repeating: 0.5, leeway: .milliseconds(200))
        timer.setEventHandler { [weak self] in
            let size = ((try? FileManager.default.attributesOfItem(atPath: path))?[.size] as? NSNumber)?.int64Value ?? 0
            DispatchQueue.main.async {
                guard let self, case .downloading = self.installStep else { return }
                self.installStep = .downloading(done: size, total: total)
            }
        }
        downloadLock.lock()
        downloadWatch = timer
        downloadLock.unlock()
        timer.resume()
    }

    private let downloadLock = NSLock()

    private func stopWatchingDownload() {
        downloadLock.lock()
        let timer = downloadWatch
        downloadWatch = nil
        downloadLock.unlock()
        timer?.cancel()
    }

    /// Starts the script in the background through a shell that exits at
    /// once, so the script is re-parented to launchd and outlives the App.
    private static func detach(_ script: String, _ arguments: [String]) -> Bool {
        let log = updateLog
        try? FileManager.default.createDirectory(at: log.deletingLastPathComponent(),
                                                 withIntermediateDirectories: true)
        var env = scriptEnvironment
        env["AC_UPDATE_LOG"] = log.path
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/bash")
        process.arguments = ["-c", "nohup /bin/bash \"$0\" \"$@\" >\"$AC_UPDATE_LOG\" 2>&1 </dev/null &", script] + arguments
        process.environment = env
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do { try process.run() } catch { return false }
        process.waitUntilExit()
        return process.terminationStatus == 0
    }

    // MARK: - Internals

    private func finish(_ outcome: Outcome) {
        checking = false
        defaults.set(outcome == .failed || outcome == .unreadable, forKey: Key.lastFailed)
        switch outcome {
        case .newer: defaults.set("newer", forKey: Key.lastOutcome)
        case .skipped(let version): defaults.set("skipped:" + version, forKey: Key.lastOutcome)
        case .current: defaults.set("current", forKey: Key.lastOutcome)
        case .unreadable, .failed: break
        }
        switch outcome {
        case .newer(let update):
            defaults.set(Date().timeIntervalSince1970, forKey: Key.lastSuccess)
            let summary = StoredSummary(
                versionCount: update.versionCount,
                fromVersion: update.fromVersion,
                truncated: update.truncated,
                panelItems: update.panelItems,
                panelMore: update.panelMore,
                groups: update.groups,
                olderVersions: update.olderVersions
            )
            var stored = [update.tag, update.url.absoluteString, update.prerelease ? "1" : "0"]
            if let data = try? JSONEncoder().encode(summary),
               let encoded = String(data: data, encoding: .utf8) {
                stored.append(encoded)
            }
            defaults.set(stored, forKey: Key.found)
        case .skipped, .current:
            defaults.set(Date().timeIntervalSince1970, forKey: Key.lastSuccess)
            defaults.removeObject(forKey: Key.found)
        case .unreadable, .failed:
            break  // keep what an earlier check found; retry in an hour
        }
        reload()
    }

    /// The stored find, run through the core again with this App's
    /// version and the skip: after the user installed it, or skipped it
    /// (in either process), it no longer shows. Legacy 3-element entries
    /// (without release highlights) are still read normally.
    func reload() {
        var shown: Available?
        if let found = defaults.stringArray(forKey: Key.found), found.count == 3 || found.count == 4 {
            let release: [String: Any] = ["tag_name": found[0], "html_url": found[1],
                                          "draft": false, "prerelease": found[2] == "1"]
            if let data = try? JSONSerialization.data(withJSONObject: [release]),
               case .newer(var update) = Self.decide(body: String(decoding: data, as: UTF8.self)) {
                if found.count == 4,
                   let summaryData = found[3].data(using: .utf8),
                   let summary = try? JSONDecoder().decode(StoredSummary.self, from: summaryData) {
                    update.versionCount = max(1, summary.versionCount)
                    update.fromVersion = summary.fromVersion
                    update.truncated = summary.truncated
                    update.panelItems = summary.panelItems
                    update.panelMore = max(0, summary.panelMore)
                    update.groups = summary.groups
                    update.olderVersions = max(0, summary.olderVersions)
                }
                shown = update
            }
        }
        if available != shown { available = shown }
    }

    private static func decide(body: String) -> Outcome {
        let skipped = store.string(forKey: Key.skipped)
        let raw: UnsafeMutablePointer<CChar>? = currentVersion.withCString { current in
            body.withCString { releases in
                if let skipped {
                    return skipped.withCString { ac_update_decide(current, releases, $0) }
                }
                return ac_update_decide(current, releases, nil)
            }
        }
        guard let raw else { return .unreadable }
        defer { ac_string_free(raw) }
        guard let object = try? JSONSerialization.jsonObject(with: Data(String(cString: raw).utf8)) as? [String: Any],
              let status = object["status"] as? String else { return .unreadable }
        switch status {
        case "newer":
            guard let version = object["version"] as? String, let tag = object["tag"] as? String,
                  let url = (object["url"] as? String).flatMap(URL.init(string:)) else { return .unreadable }
            let rawGroups = (object["groups"] as? [[String: Any]]) ?? []
            let groups: [ReleaseGroup] = rawGroups.compactMap { entry in
                guard let v = entry["version"] as? String,
                      let items = entry["items"] as? [String] else { return nil }
                let total = (entry["total"] as? Int) ?? items.count
                return ReleaseGroup(version: v, items: items, total: total)
            }
            return .newer(Available(
                version: version,
                tag: tag,
                url: url,
                prerelease: (object["prerelease"] as? Bool) ?? false,
                versionCount: max(1, (object["version_count"] as? Int) ?? 1),
                fromVersion: object["from_version"] as? String,
                truncated: (object["truncated"] as? Bool) ?? false,
                panelItems: (object["panel_items"] as? [String]) ?? [],
                panelMore: max(0, (object["panel_more"] as? Int) ?? 0),
                groups: groups,
                olderVersions: max(0, (object["older_versions"] as? Int) ?? 0)
            ))
        case "skipped": return .skipped((object["version"] as? String) ?? "")
        case "current": return .current
        default: return .unreadable
        }
    }
}
