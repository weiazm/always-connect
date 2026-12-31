import Foundation

// DESIGN.md §69.19: every secret in one keychain item, older per-secret
// items copied in once. The keychain is replaced by an in-memory stand-in:
// no prompt, no real keychain item is read or written.
@main
struct SecretVaultTest {
    static var fails = 0
    static func check(_ ok: Bool, _ name: String) {
        print((ok ? "ok   " : "FAIL ") + name)
        if !ok { fails += 1 }
    }

    static func main() {
        var vault: [String: String]? = nil
        var refused = false
        var legacy: [String: String] = [:]
        var reads = 0, legacyReads = 0, writes = 0
        SecretVault.load = {
            reads += 1
            if refused { return .refused }
            return vault.map { .found($0) } ?? .missing
        }
        SecretVault.save = { all, exists in
            precondition(exists == (vault != nil), "add vs update follows what was read")
            writes += 1
            vault = all
            return true
        }
        SecretVault.names = { (vault ?? [:]).keys.sorted() }
        SecretVault.readLegacy = { server, username in
            legacyReads += 1
            return legacy["\(username)@\(server)"]
        }
        SecretVault.hasLegacy = { server, username in legacy["\(username)@\(server)"] != nil }

        // An install from before §69.19: the VPN password and a proxy
        // password each in their own item.
        legacy = ["alice@account": "vpn-secret", "proxy@proxy-1": "proxy-secret"]
        check(KeychainStore.read(server: KeychainStore.accountKey, username: "alice") == "vpn-secret"
              && vault == ["alice@account": "vpn-secret"] && writes == 1,
              "an older item is read once and copied into the vault")
        check(KeychainStore.read(server: "proxy-1", username: "proxy") == "proxy-secret"
              && vault?.count == 2 && writes == 2,
              "a second older secret joins the same vault")
        legacyReads = 0
        legacy = [:]  // the older items are not read again
        check(KeychainStore.read(server: KeychainStore.accountKey, username: "alice") == "vpn-secret"
              && KeychainStore.read(server: "proxy-1", username: "proxy") == "proxy-secret" && legacyReads == 0,
              "afterwards every secret comes from the one vault item")
        check(KeychainStore.exists(server: KeychainStore.accountKey, username: "alice"),
              "presence is answered from the vault's names, without reading secrets")

        // Saving, changing and removing go through the vault.
        check(KeychainStore.save(server: "proxy-2", username: "proxy", password: "p2") && vault?["proxy@proxy-2"] == "p2",
              "a new secret is stored in the vault")
        check(KeychainStore.save(server: KeychainStore.accountKey, username: "alice", password: "new")
              && vault?["alice@account"] == "new" && vault?["proxy@proxy-2"] == "p2",
              "changing one secret keeps the others")
        let before = writes
        check(KeychainStore.save(server: KeychainStore.accountKey, username: "alice", password: "new") && writes == before,
              "storing the same value writes nothing")
        _ = SecretVault.set("proxy@proxy-2", nil)
        check(vault?["proxy@proxy-2"] == nil && vault?["alice@account"] == "new", "removing one secret keeps the others")

        // Opening the vault can ask for the keychain: not for nothing.
        reads = 0
        check(SecretVault.commit(["proxy@proxy-9": nil, "proxy-obfs@proxy-9": nil]) && reads == 0,
              "removing secrets that were never stored does not open the vault")
        check(SecretVault.commit(["proxy@proxy-9": "p9", "proxy-obfs@proxy-9": nil]) && vault?["proxy@proxy-9"] == "p9"
              && SecretVault.commit(["proxy@proxy-9": nil]) && vault?["proxy@proxy-9"] == nil && vault?["alice@account"] == "new",
              "stored ones are still removed")

        // A vault the user refused to open is never overwritten.
        refused = true
        let kept = vault
        check(!KeychainStore.save(server: "proxy-3", username: "proxy", password: "p3") && vault == kept,
              "a refused vault is not overwritten (the other secrets would be lost)")
        legacy = ["alice@account": "stale"]
        legacyReads = 0
        check(KeychainStore.read(server: KeychainStore.accountKey, username: "alice") == nil && legacyReads == 0,
              "a refused vault does not fall back to an older item (no second question)")
        refused = false

        // A per-server item of an even older build is read without being
        // copied under its own name (the caller stores it as the account's).
        legacy = ["bob@VPN-A": "per-server"]
        let count = vault?.count
        check(KeychainStore.read(server: "VPN-A", username: "bob", moveToVault: false) == "per-server" && vault?.count == count,
              "moveToVault: false reads without copying")

        // A fresh install: nothing anywhere.
        vault = nil
        legacy = [:]
        check(KeychainStore.read(server: KeychainStore.accountKey, username: "carol") == nil && vault == nil,
              "nothing stored: nothing read, no empty vault created")
        check(KeychainStore.save(server: KeychainStore.accountKey, username: "carol", password: "c") && vault == ["carol@account": "c"],
              "the first secret creates the vault")

        // §175.5: a refused question is not put a second time for the older
        // per-server item; only a password that is really missing looks there.
        do {
            let before = (vault, legacy)
            vault = ["dave@account": "vpn-secret"]
            legacy = ["dave@VPN-A": "older"]
            refused = true
            reads = 0; legacyReads = 0
            let client = TestHelperClient()
            check(client.storedPassword(server: "VPN-A", username: "dave") == nil && reads == 1 && legacyReads == 0,
                  "a refused keychain is asked once per login (asked \(reads) + \(legacyReads))")
            refused = false
            vault = [:]
            check(client.storedPassword(server: "VPN-A", username: "dave") == "older", "a password saved per server is still found")
            (vault, legacy) = before
        }

        // macOS asks whether this version may read an item. Until the person
        // answers, any other look at the same item waits for it, and the App's
        // main thread did too (§125.19).
        let vaultItem = NSLock(), oldItem = NSLock()
        let asked = DispatchSemaphore(value: 0), answer = DispatchSemaphore(value: 0)
        func ask<T>(_ item: NSLock, _ value: () -> T) -> T { item.withLock { asked.signal(); answer.wait(); return value() } }
        SecretVault.names = { vaultItem.withLock { (vault ?? [:]).keys.sorted() } }
        SecretVault.hasLegacy = { server, username in oldItem.withLock { legacy["\(username)@\(server)"] != nil } }
        let account = KeychainStore.accountKey
        for old in [false, true] {
            if old {
                vault = nil
                legacy = ["carol@account": "c"]
                SecretVault.load = { .missing }
                SecretVault.readLegacy = { server, username in ask(oldItem) { legacy["\(username)@\(server)"] } }
            } else {
                SecretVault.load = { ask(vaultItem) { .found(vault!) } }
            }
            var secret: String?, known = false
            let read = DispatchSemaphore(value: 0), looked = DispatchSemaphore(value: 0)
            Thread.detachNewThread { secret = KeychainStore.read(server: account, username: "carol", moveToVault: false); read.signal() }
            asked.wait()
            Thread.detachNewThread { known = KeychainStore.exists(server: account, username: "carol"); looked.signal() }
            let kind = old ? "an older version's item" : "the vault"
            check(looked.wait(timeout: .now() + 2) == .success && known, "the App does not wait for the question about \(kind)")
            answer.signal()
            read.wait()
            check(secret == "c", "the answer still brings the secret from \(kind)")
            vault = old ? nil : [:]
            legacy = [:]
            check(!KeychainStore.exists(server: account, username: "carol"), "afterwards the keychain is looked at again")
        }

        // Regression (OBS-02 / §125.19): while storedPassword() is blocked on
        // the macOS keychain authorization dialog, main-thread credentialsChanged()
        // must NOT block on the password lock, and a late-returning stale read
        // must NOT overwrite the cache with the pre-change secret. Concurrent
        // storedPassword() callers still serialize into a single keychain read.
        do {
            let client = TestHelperClient()
            let promptEntered = DispatchSemaphore(value: 0)
            let promptRelease = DispatchSemaphore(value: 0)
            var currentSecret = "old-secret"
            var readCount = 0
            let readCountLock = NSLock()
            SecretVault.load = { .missing }
            SecretVault.names = { [] }
            SecretVault.hasLegacy = { _, _ in true }
            SecretVault.save = { _, _ in true }
            SecretVault.readLegacy = { _, _ in
                let callIndex = readCountLock.withLock { readCount += 1; return readCount }
                if callIndex == 1 {
                    promptEntered.signal()
                    promptRelease.wait()
                    return "old-secret"
                }
                return currentSecret
            }

            var firstResult: String?
            let firstDone = DispatchSemaphore(value: 0)
            Thread.detachNewThread {
                firstResult = client.storedPassword(server: "VPN-A", username: "carol")
                firstDone.signal()
            }
            check(promptEntered.wait(timeout: .now() + 2) == .success,
                  "storedPassword entered blocking keychain read")
            check(ControlPrompt.waiting == "keychain",
                  "ControlPrompt reports waiting=keychain while keychain dialog is open")

            // Main-thread credentialsChanged() while dialog is open must return immediately.
            let changedDone = DispatchSemaphore(value: 0)
            Thread.detachNewThread {
                client.credentialsChanged()
                changedDone.signal()
            }
            let unblocked = changedDone.wait(timeout: .now() + 0.5) == .success
            check(unblocked,
                  "credentialsChanged does not block while a keychain prompt is open")

            // Update password before the old keychain dialog resolves.
            currentSecret = "new-secret"
            promptRelease.signal()
            check(firstDone.wait(timeout: .now() + 2) == .success && firstResult == "old-secret",
                  "in-flight keychain read completes once dialog is dismissed")
            if !unblocked { _ = changedDone.wait(timeout: .now() + 2) }
            check(ControlPrompt.waiting == nil,
                  "ControlPrompt clears waiting once keychain read returns")

            // Next storedPassword must NOT serve stale "old-secret" from cache.
            let refreshed = client.storedPassword(server: "VPN-A", username: "carol")
            check(refreshed == "new-secret",
                  "late keychain read from before credentialsChanged does not poison cache")

            // Two concurrent storedPassword calls serialize to a single keychain prompt.
            client.credentialsChanged()
            readCountLock.withLock { readCount = 0 }
            let p2Entered = DispatchSemaphore(value: 0)
            let p2Release = DispatchSemaphore(value: 0)
            SecretVault.readLegacy = { _, _ in
                readCountLock.withLock { readCount += 1 }
                p2Entered.signal()
                p2Release.wait()
                return "shared-secret"
            }
            var r1: String?, r2: String?
            let d1 = DispatchSemaphore(value: 0), d2 = DispatchSemaphore(value: 0)
            Thread.detachNewThread { r1 = client.storedPassword(server: "VPN-A", username: "carol"); d1.signal() }
            check(p2Entered.wait(timeout: .now() + 2) == .success, "first concurrent reader entered keychain")
            Thread.detachNewThread { r2 = client.storedPassword(server: "VPN-A", username: "carol"); d2.signal() }
            Thread.sleep(forTimeInterval: 0.1)
            check(readCountLock.withLock { readCount } == 1,
                  "second concurrent storedPassword waits instead of prompting twice")
            p2Release.signal()
            check(d1.wait(timeout: .now() + 2) == .success && d2.wait(timeout: .now() + 2) == .success,
                  "both concurrent readers complete")
            check(r1 == "shared-secret" && r2 == "shared-secret" && readCountLock.withLock { readCount } == 1,
                  "second concurrent reader reuses cache from first without a second keychain read")
        }
        print("FAILS=\(fails)")
        exit(fails == 0 ? 0 : 1)
    }
}
