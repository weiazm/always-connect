import Foundation
import Security

/// Keychain storage for the App's secrets: the VPN password and the
/// proxies' passwords.
/// - All of them live in ONE generic-password item, the vault (DESIGN.md
///   §69.19): a JSON object keyed "username@server". This App is
///   self-signed, so every version has a new code identity and the
///   keychain asks once per item for each new version. One item means one
///   question per update, however many proxies have passwords (user,
///   2026-11-26: "我安装后要输入两次keychain授权？能不能简单点").
/// - Items an older version stored one per secret (account
///   "username@server") are read once more and copied into the vault.
/// - The names of the secrets present are kept in the item's unencrypted
///   generic attribute: "is there a password?" never reads a secret and
///   never asks (§21.12).
/// - Accessibility AfterFirstUnlock: launch-time auto-connect works
///   without unlocking the device first. A secret never touches a
///   plaintext file, a log, or diagnostics.
/// - Touch ID gating belongs in the Settings UI for viewing/editing; it
///   must never gate auto-login itself.
enum KeychainStore {
    private static let service = "com.alwaysconnect.app"
    /// Since servers can be switched (DESIGN.md §21.13), the password
    /// belongs to the account, not to one server: it is stored under
    /// this server key. Passwords saved per server by older builds are
    /// still found (and moved here) by the callers' fallback.
    static let accountKey = "account"
    private static let vaultAccount = "vault"

    static func name(server: String, username: String) -> String { "\(username)@\(server)" }

    static func save(server: String, username: String, password: String) -> Bool {
        SecretVault.set(name(server: server, username: username), password)
    }

    /// Whether a password is stored, WITHOUT reading it (attributes only,
    /// never a prompt). Use this for every "do we have credentials?"
    /// check; read() only when actually connecting (DESIGN.md §21.12).
    static func exists(server: String, username: String) -> Bool {
        SecretVault.contains(name(server: server, username: username))
            || SecretVault.containsLegacy(server, username)
    }

    /// Returns nil when absent or unreadable; callers treat nil as "no
    /// stored password". May prompt for keychain access: call only to
    /// connect. A secret only an older version's own item has is copied
    /// into the vault unless `moveToVault` is false.
    static func read(server: String, username: String, moveToVault: Bool = true) -> String? {
        let key = name(server: server, username: username)
        switch SecretVault.lookup(key) {
        case .found(let value): return value
        case .refused: return nil
        case .absent:
            guard let old = SecretVault.lookupLegacy(server, username) else { return nil }
            // The old item stays: deleting it could ask once more. The
            // vault's copy is the one read from now on.
            if moveToVault { _ = SecretVault.set(key, old) }
            return old
        }
    }

    static func delete(server: String, username: String) -> Bool {
        let vault = SecretVault.set(name(server: server, username: username), nil)
        let status = SecItemDelete(legacyQuery(server: server, username: username) as CFDictionary)
        return vault && (status == errSecSuccess || status == errSecItemNotFound)
    }

    static func deleteLegacy(server: String, username: String) {
        _ = SecItemDelete(legacyQuery(server: server, username: username) as CFDictionary)
    }

    /// Every item this App ever stored, the vault and older per-secret
    /// items alike (the uninstaller, DESIGN.md §31). Repeated because one
    /// call may remove only one item; stops at the first "nothing left"
    /// or error.
    static func deleteAll() {
        let all: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
        ]
        var rounds = 0
        while rounds < 20, SecItemDelete(all as CFDictionary) == errSecSuccess {
            rounds += 1
        }
    }

    // MARK: - The vault item

    private static var vaultQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: vaultAccount,
        ]
    }

    static func loadVault() -> SecretVault.Loaded {
        var q = vaultQuery
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &item)
        if status == errSecItemNotFound { return .missing }
        // Refused, or unreadable: never overwritten from here.
        guard status == errSecSuccess, let data = item as? Data,
              let all = try? JSONDecoder().decode([String: String].self, from: data) else { return .refused }
        return .found(all)
    }

    static func saveVault(_ all: [String: String], exists: Bool) -> Bool {
        guard let data = try? JSONEncoder().encode(all),
              let names = try? JSONEncoder().encode(all.keys.sorted()) else { return false }
        let update: [String: Any] = [kSecValueData as String: data, kSecAttrGeneric as String: names]
        if exists {
            return SecItemUpdate(vaultQuery as CFDictionary, update as CFDictionary) == errSecSuccess
        }
        var item = vaultQuery
        item[kSecValueData as String] = data
        item[kSecAttrGeneric as String] = names
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        var status = SecItemAdd(item as CFDictionary, nil)
        if status == errSecDuplicateItem {
            status = SecItemUpdate(vaultQuery as CFDictionary, update as CFDictionary)
        }
        return status == errSecSuccess
    }

    /// The names in the vault, from its attributes only.
    static func vaultNames() -> [String] {
        var q = vaultQuery
        q[kSecReturnAttributes as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess,
              let attributes = item as? [String: Any],
              let data = attributes[kSecAttrGeneric as String] as? Data,
              let names = try? JSONDecoder().decode([String].self, from: data) else { return [] }
        return names
    }

    // MARK: - Items of older versions (one per secret)

    private static func legacyQuery(server: String, username: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: name(server: server, username: username),
        ]
    }

    static func legacyExists(server: String, username: String) -> Bool {
        var q = legacyQuery(server: server, username: username)
        q[kSecReturnAttributes as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        return SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess
    }

    static func legacyRead(server: String, username: String) -> String? {
        var q = legacyQuery(server: server, username: username)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }
}

/// What was known of a keychain item when this process began to read it.
/// macOS may ask the person first, and until they answer every other look at
/// that item waits inside the Security framework. On the main thread that
/// froze the App for as long as the question was open (§125.19).
final class KeychainReads<Known> {
    private let lock = NSLock()
    private var open: [String: (known: Known, readers: Int)] = [:]

    func look(_ item: String, _ query: () -> Known) -> Known {
        if let known = lock.withLock({ open[item]?.known }) { return known }
        return query()
    }

    func read<T>(_ item: String, known query: () -> Known, _ body: () -> T) -> T {
        let known = look(item, query)
        lock.withLock { open[item] = (known, (open[item]?.readers ?? 0) + 1) }
        defer {
            lock.withLock {
                let left = (open[item]?.readers ?? 1) - 1
                open[item] = left > 0 ? (known, left) : nil
            }
        }
        return body()
    }
}

/// The one keychain item for every secret (DESIGN.md §69.19). Read and
/// written whole; the callers keep what they read for the run (§21.12),
/// so a run reads it at most once per secret and a new version asks once.
enum SecretVault {
    enum Loaded { case found([String: String]), missing, refused }
    enum Lookup: Equatable { case found(String), absent, refused }

    /// The keychain, or stand-ins (tests).
    static var load: () -> Loaded = KeychainStore.loadVault
    static var save: (_ all: [String: String], _ exists: Bool) -> Bool = KeychainStore.saveVault
    static var names: () -> [String] = KeychainStore.vaultNames
    static var readLegacy: (_ server: String, _ username: String) -> String? = KeychainStore.legacyRead
    static var hasLegacy: (_ server: String, _ username: String) -> Bool = KeychainStore.legacyExists
    private static let lock = NSLock()
    private static let vaultReads = KeychainReads<[String]>()
    private static let legacyReads = KeychainReads<Bool>()

    static func lookup(_ name: String) -> Lookup {
        switch vaultReads.read("vault", known: names, load) {
        case .found(let all): return all[name].map { .found($0) } ?? .absent
        case .missing: return .absent
        case .refused: return .refused
        }
    }

    static func contains(_ name: String) -> Bool { vaultReads.look("vault", names).contains(name) }

    static func containsLegacy(_ server: String, _ username: String) -> Bool {
        legacyReads.look(KeychainStore.name(server: server, username: username)) { hasLegacy(server, username) }
    }

    static func lookupLegacy(_ server: String, _ username: String) -> String? {
        legacyReads.read(KeychainStore.name(server: server, username: username),
                         known: { hasLegacy(server, username) }) { readLegacy(server, username) }
    }

    /// nil removes. A vault that could not be read is never overwritten:
    /// that would lose the other secrets.
    @discardableResult
    static func set(_ name: String, _ value: String?) -> Bool {
        commit([name: value])
    }

    /// Applies multiple additions/updates/removals in ONE atomic vault write.
    /// Returns false without modifying the vault if reading or saving fails.
    @discardableResult
    static func commit(_ changes: [String: String?]) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        // Removing a secret that was never stored must not open the vault:
        // that can ask the person for the keychain (a proxy without a
        // password did, on every save). The names never ask.
        var changes = changes
        if changes.values.contains(nil) {
            let stored = Set(vaultReads.look("vault", names))
            changes = changes.filter { $0.value != nil || stored.contains($0.key) }
        }
        guard !changes.isEmpty else { return true }
        var all: [String: String]
        let exists: Bool
        switch vaultReads.read("vault", known: names, load) {
        case .found(let current): all = current; exists = true
        case .missing: all = [:]; exists = false
        case .refused: return false
        }
        var dirty = false
        for (name, value) in changes {
            if all[name] != value {
                all[name] = value
                dirty = true
            }
        }
        if !dirty { return true }
        return save(all, exists)
    }
}

/// In-memory password cache shared between background `storedPassword` reads
/// and main-thread `credentialsChanged()` invalidations (DESIGN.md §21.12, §125.19).
/// `cacheLock` is only held for short in-memory operations (never across blocking
/// Keychain IPC), so main-thread `credentialsChanged()` never stalls while macOS
/// shows a keychain authorization dialog; `readLock` serializes background reads
/// so concurrent connects never stack two dialogs; `generation` ensures a late
/// read started before `invalidate()` never writes a stale password back.
final class PasswordCache {
    private let cacheLock = NSLock()
    private let readLock = NSLock()
    private var cached: (key: String, value: String)?
    private var generation: UInt64 = 0

    func invalidate() {
        cacheLock.lock()
        cached = nil
        generation &+= 1
        cacheLock.unlock()
    }

    func load(key: String, reader: () -> String?) -> String? {
        cacheLock.lock()
        if let cached, cached.key == key {
            cacheLock.unlock()
            return cached.value
        }
        cacheLock.unlock()

        readLock.lock()
        defer { readLock.unlock() }

        cacheLock.lock()
        if let cached, cached.key == key {
            cacheLock.unlock()
            return cached.value
        }
        let startGeneration = generation
        cacheLock.unlock()

        guard let value = reader() else { return nil }

        cacheLock.lock()
        if generation == startGeneration {
            cached = (key, value)
        }
        cacheLock.unlock()
        return value
    }
}
