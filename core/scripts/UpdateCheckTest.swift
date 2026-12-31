import Foundation

// Harness for the update check (DESIGN.md §三十三, §一百四十二): the App's
// UpdateChecker against a local HTTP server standing in for GitHub's
// releases list. Run by scripts/update-check-test.sh.

@_silgen_name("ac_string_free")
func ac_string_free(_ s: UnsafeMutablePointer<CChar>?)

@main
struct UpdateCheckTest {
    static var failures = 0

    static func expect(_ ok: Bool, _ name: String) {
        print(ok ? "PASS \(name)" : "FAIL \(name)")
        if !ok { failures += 1 }
    }

    /// One check against `path` on the local server, waited for on the main run loop.
    static func check(_ base: String, _ path: String) -> UpdateChecker.Outcome {
        setenv("ALWAYSCONNECT_UPDATE_URL", base + path, 1)
        var result: UpdateChecker.Outcome?
        UpdateChecker.shared.check { result = $0 }
        let deadline = Date().addingTimeInterval(20)
        while result == nil && Date() < deadline {
            RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        }
        return result ?? .failed
    }

    static func main() {
        let args = CommandLine.arguments
        let base = args[1]          // http://127.0.0.1:<port>/
        let closed = args[2]        // a URL nothing listens on
        let suite = ProcessInfo.processInfo.environment["AC_TEST_SUITE"]!   // a file path inside the test's own directory
        UserDefaults().removePersistentDomain(forName: suite)
        UpdateChecker.store = UserDefaults(suiteName: suite)!
        UpdateChecker.currentVersion = "0.1.0"

        // A newer pre-release counts (user, 2026-11-06); a draft does not.
        if case .newer(let u) = check(base, "releases.json") {
            expect(u.version == "0.2.0-beta.1" && u.prerelease
                   && u.url.absoluteString == "https://github.com/o/r/releases/tag/v0.2.0-beta.1"
                   && u.panelItems == ["预发布首项"] && !u.isMultiVersion, "newer-prerelease")
        } else { expect(false, "newer-prerelease") }
        expect(UpdateChecker.shared.available?.version == "0.2.0-beta.1", "banner-shown")

        // Checked a moment ago: due checks send nothing for a day.
        UpdateChecker.shared.checkIfDue()
        expect(!UpdateChecker.shared.checking, "not-due-within-a-day")

        // The private repository's 404 and a missing server keep the last find.
        expect(check(base, "missing.json") == .unreadable, "not-found-unreadable")
        expect(check(base, "notfound.json") == .unreadable, "error-object-unreadable")
        expect(check(closed, "") == .failed, "offline-failed")
        expect(UpdateChecker.shared.available?.version == "0.2.0-beta.1", "find-kept-after-failures")
        // A failed check retries after an hour, not a day.
        let attempt = UpdateChecker.store.double(forKey: "updateLastAttempt")
        UpdateChecker.store.set(attempt - 3700, forKey: "updateLastAttempt")
        setenv("ALWAYSCONNECT_UPDATE_URL", base + "releases.json", 1)
        UpdateChecker.shared.checkIfDue()
        expect(UpdateChecker.shared.checking, "retry-after-an-hour")
        let deadline = Date().addingTimeInterval(20)
        while UpdateChecker.shared.checking && Date() < deadline {
            RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        }

        // Skipping hides it; the same release stays skipped; a later one shows
        // (and includes the skipped intermediate version's highlights).
        if let u = UpdateChecker.shared.available { UpdateChecker.shared.skip(u) }
        expect(UpdateChecker.shared.available == nil, "skip-hides")
        expect(check(base, "releases.json") == .skipped("0.2.0-beta.1"), "skipped-stays-hidden")
        if case .newer(let u) = check(base, "later.json") {
            expect(u.version == "0.3.0" && !u.prerelease
                   && u.url.absoluteString == "https://github.com/o/r/releases"
                   && u.versionCount == 2
                   && u.panelItems == ["正式版首项", "正式版二项", "预发布首项"], "later-release-shows")
        } else { expect(false, "later-release-shows") }

        // "更新" looks once more and installs the newest, not the find
        // shown (§69.12): a stand-in script reports the tag it was given.
        let stub = NSTemporaryDirectory() + "update-tag-\(getpid()).sh"
        try? "echo \"错误：TAG=$2\"; exit 1\n".write(toFile: stub, atomically: true, encoding: .utf8)
        UpdateChecker.installScript = stub
        UpdateChecker.store.removeObject(forKey: "updateSkippedVersion")
        let shown = UpdateChecker.Available(version: "0.2.0-beta.1", tag: "v0.2.0-beta.1",
                                            url: URL(string: "https://github.com/o/r/releases/tag/v0.2.0-beta.1")!,
                                            prerelease: true)
        setenv("ALWAYSCONNECT_UPDATE_URL", base + "later.json", 1)
        UpdateChecker.shared.install(shown)
        let installDeadline = Date().addingTimeInterval(20)
        while UpdateChecker.shared.installing && Date() < installDeadline {
            RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        }
        expect(UpdateChecker.shared.installError == "TAG=v0.3.0", "update-installs-the-newest-release")
        // Offline: the release shown.
        setenv("ALWAYSCONNECT_UPDATE_URL", closed, 1)
        UpdateChecker.shared.install(shown)
        while UpdateChecker.shared.installing && Date() < installDeadline.addingTimeInterval(20) {
            RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        }
        expect(UpdateChecker.shared.installError == "TAG=v0.2.0-beta.1", "offline-update-installs-the-shown-release")
        try? FileManager.default.removeItem(atPath: stub)

        // Once this version is installed, the stored find no longer shows.
        UpdateChecker.currentVersion = "0.3.0"
        UpdateChecker.shared.checkIfDue()
        expect(UpdateChecker.shared.available == nil, "installed-version-hides")
        expect(check(base, "later.json") == .current, "current")

        // Several newer releases (current 0.3.0 absent -> truncated): opens releases list, no fake total.
        if case .newer(let u) = check(base, "several.json") {
            expect(u.version == "0.9.0" && u.truncated
                   && u.url.absoluteString == "https://github.com/o/r/releases"
                   && u.panelItems == ["九版亮点", "九版二项", "五版亮点"]
                   && u.panelMore == 0 && u.olderVersions == 0, "several-newer-offers-the-newest")
        } else { expect(false, "several-newer-offers-the-newest") }
        // Asked again unchanged: a 304, which keeps the find AND its release notes.
        let log = ProcessInfo.processInfo.environment["AC_REQUEST_LOG"] ?? ""
        let before = (try? String(contentsOfFile: log, encoding: .utf8)) ?? ""
        if case .newer(let u) = check(base, "several.json") {
            expect(u.version == "0.9.0"
                   && u.truncated
                   && u.url.absoluteString == "https://github.com/o/r/releases"
                   && u.panelItems == ["九版亮点", "九版二项", "五版亮点"]
                   && UpdateChecker.shared.available == u, "unchanged-list-keeps-notes-on-304")
        } else { expect(false, "unchanged-list-keeps-notes-on-304") }
        let after = (try? String(contentsOfFile: log, encoding: .utf8)) ?? ""
        expect(after.dropFirst(before.count).contains("/several.json 304"), "unchanged-list-answers-304")

        // Release notes edited later (ETag changes): refresh picks up the new highlights.
        UpdateChecker.currentVersion = "0.9.0"
        if case .newer(let firstEdit) = check(base, "editable.json") {
            expect(firstEdit.version == "0.10.0"
                   && firstEdit.url.absoluteString == "https://github.com/o/r/releases/tag/v0.10.0"
                   && firstEdit.panelItems == ["初版标题", "初版第二条", "初版第三条"]
                   && firstEdit.panelMore == 1, "editable-initial-notes")
        } else { expect(false, "editable-initial-notes") }
        if let wwwDir = ProcessInfo.processInfo.environment["AC_WWW_DIR"] {
            let edited = """
            [{"tag_name":"v0.10.0","html_url":"https://github.com/o/r/releases/tag/v0.10.0","draft":false,"prerelease":false,"body":"### 主要变化\\n- **修订后标题**：说明\\n- **修订后第二条**：说明\\n"},{"tag_name":"v0.9.0","html_url":"https://github.com/o/r/releases/tag/v0.9.0","draft":false,"prerelease":false,"body":""}]
            """
            try? edited.write(toFile: wwwDir + "/editable.json", atomically: true, encoding: .utf8)
        }
        if case .newer(let secondEdit) = check(base, "editable.json") {
            expect(secondEdit.version == "0.10.0"
                   && secondEdit.panelItems == ["修订后标题", "修订后第二条"]
                   && secondEdit.panelMore == 0
                   && UpdateChecker.shared.available?.panelItems == ["修订后标题", "修订后第二条"],
                   "edited-notes-refresh-when-etag-changes")
        } else { expect(false, "edited-notes-refresh-when-etag-changes") }

        // Complete 5-version span with a note-less release in the middle.
        UpdateChecker.currentVersion = "0.10.0"
        if case .newer(let multi) = check(base, "multi.json") {
            expect(multi.version == "0.15.0"
                   && multi.fromVersion == "0.11.0"
                   && multi.versionCount == 5
                   && !multi.truncated
                   && multi.url.absoluteString == "https://github.com/o/r/releases"
                   && multi.panelItems == ["十五版改动一", "十五版改动二", "十四版改动一"]
                   && multi.panelMore == 2
                   && multi.groups.map(\.version) == ["0.15.0", "0.14.0", "0.12.0"]
                   && multi.olderVersions == 1, "multi-version-span-groups-and-older-count")
        } else { expect(false, "multi-version-span-groups-and-older-count") }

        // Legacy 3-element updateFound preference (saved by an older App version)
        // must remain readable without crashing or showing fake notes.
        UpdateChecker.currentVersion = "0.10.0"
        UpdateChecker.store.set(["v0.15.0", "https://github.com/o/r/releases/tag/v0.15.0", "0"], forKey: "updateFound")
        UpdateChecker.shared.reload()
        if let legacy = UpdateChecker.shared.available {
            expect(legacy.version == "0.15.0"
                   && legacy.panelItems.isEmpty
                   && legacy.groups.isEmpty
                   && !legacy.isMultiVersion, "legacy-3-element-updateFound-compatible")
        } else { expect(false, "legacy-3-element-updateFound-compatible") }

        // The panel asks on every opening, at most every 30 s.
        UpdateChecker.shared.checkOnPanelOpen()
        expect(!UpdateChecker.shared.checking, "panel-open-right-after-a-check-asks-nothing")
        UpdateChecker.store.set(Date().timeIntervalSince1970 - 31, forKey: "updateLastAttempt")
        UpdateChecker.shared.checkOnPanelOpen()
        expect(UpdateChecker.shared.checking, "panel-open-after-30-s-asks-again")
        let openDeadline = Date().addingTimeInterval(20)
        while UpdateChecker.shared.checking && Date() < openDeadline {
            RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        }

        UserDefaults().removePersistentDomain(forName: suite)
        print(failures == 0 ? "update-check: all passed" : "update-check: \(failures) failed")
        exit(failures == 0 ? 0 : 1)
    }
}
