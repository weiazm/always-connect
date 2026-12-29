import Foundation

// Settings recovery regression tests (DESIGN.md §139, F-29).
// Runs against an isolated UserDefaults suite (rewritten in Models.swift)
// and a temporary backup file passed on the command line.

var failures = 0
func check(_ ok: Bool, _ name: String) {
    print(ok ? "PASS" : "FAIL", name)
    if !ok { failures += 1 }
}

func posixPermissions(of url: URL) -> Int? {
    guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
          let perms = attrs[.posixPermissions] as? NSNumber else { return nil }
    return perms.intValue & 0o777
}

@main
struct SettingsRecoveryTest {
    static func main() {
        let suite = AppGroups.suiteName
        precondition(suite.contains("recoverytest"), "must use isolated test suite")
        let defaults = UserDefaults(suiteName: suite)!
        let backupURL = URL(fileURLWithPath: CommandLine.arguments[1])
        let workDir = backupURL.deletingLastPathComponent()
        let blockerFile = workDir.appendingPathComponent("not-a-directory")
        let unwritableBackup = blockerFile.appendingPathComponent("settings-backup.json")
        try? Data("blocker".utf8).write(to: blockerFile)
        ProfileStore.backupFileURLOverride = backupURL
        defer {
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: backupURL)
            try? FileManager.default.removeItem(at: blockerFile)
        }

        // 1. One unknown DNS fallback enum value in tunnelDNS + startup migrations:
        //    automatic writes must NOT overwrite raw data; backup must be 0600 and verbatim.
        defaults.removePersistentDomain(forName: suite)
        try? FileManager.default.removeItem(at: backupURL)
        let futureSettingsJSON = """
        {
          "dropProtection": false,
          "presetsDropped": false,
          "networksMigrated": true,
          "directSites": [{"id": "00000000-0000-0000-0000-000000000001", "name": "DirectSite", "domains": ["direct.example"]}],
          "proxyRoutes": [{"id": "00000000-0000-0000-0000-000000000002", "name": "MyProxy", "kind": "socks5", "host": "127.0.0.1", "port": 1080, "sites": ["proxied.example"], "enabled": true}],
          "tunnelDNS": {
            "dns": {"primary": "198.51.100.53", "doh": false, "fallback": {"target": "futureTarget"}},
            "rules": ["corp.example"]
          }
        }
        """
        let raw = Data(futureSettingsJSON.utf8)
        defaults.set(raw, forKey: AppGroups.appSettingsKey)

        ProfileStore.migrateSplitList()
        _ = ProfileStore.retireCiscoConnection(clientPresent: false)

        check(defaults.data(forKey: AppGroups.appSettingsKey) == raw,
              "original unreadable appSettings data is not overwritten by startup migration")
        check(defaults.data(forKey: AppGroups.appSettingsBackupKey) == raw,
              "verbatim backup is saved under appSettingsBackupKey")
        check((try? Data(contentsOf: backupURL)) == raw,
              "verbatim backup file is written to settings-backup.json")
        check(posixPermissions(of: backupURL) == 0o600,
              "settings-backup.json permissions are 0600")
        check(ProfileStore.unreadableSettingsNotice?.contains("已将原始设置原样备份") == true,
              "user-facing notice explains backup and salvage")
        let loaded = ProfileStore.loadAppSettings()
        check(loaded.proxyRoutes?.first?.name == "MyProxy",
              "readable proxyRoutes are preserved when another field cannot decode")
        check(loaded.directSites?.first?.domains == ["direct.example"],
              "readable directSites are preserved when another field cannot decode")
        check(loaded.dropProtection == false,
              "readable scalar settings are preserved when another field cannot decode")
        check(loaded.tunnelDNS?.dns.primary == "198.51.100.53" && loaded.tunnelDNS?.rules == ["corp.example"],
              "tunnelDNS primary and rules are salvaged even when fallback target is unknown")

        // 2. User actively edits one setting after unreadable load:
        //    once verbatim backup succeeds, the edit saves on top of salvaged settings and clears the notice.
        var edited = loaded
        edited.dropProtection = true
        check(ProfileStore.saveAppSettings(edited), "saveAppSettings returns true once backup succeeds")
        let afterEdit = ProfileStore.loadAppSettings()
        check(afterEdit.dropProtection == true,
              "user edit is persisted after verbatim backup succeeds")
        check(afterEdit.proxyRoutes?.first?.name == "MyProxy"
              && afterEdit.directSites?.first?.domains == ["direct.example"]
              && afterEdit.tunnelDNS?.dns.primary == "198.51.100.53",
              "salvaged settings stay intact alongside user edit")
        check(defaults.data(forKey: AppGroups.appSettingsBackupKey) == raw
              && (try? Data(contentsOf: backupURL)) == raw,
              "backup remains byte-for-byte identical to original raw data after user edit")
        check(ProfileStore.unreadableSettingsNotice == nil,
              "unreadable notice clears after user saves successfully")

        // 3. Backup write fails (e.g. disk full / unwritable path):
        //    saveAppSettings must refuse to overwrite appSettings and report failure.
        defaults.removePersistentDomain(forName: suite)
        defaults.set(raw, forKey: AppGroups.appSettingsKey)
        ProfileStore.backupFileURLOverride = unwritableBackup
        var failedEdit = ProfileStore.loadAppSettings()
        failedEdit.dropProtection = true
        check(!ProfileStore.saveAppSettings(failedEdit), "saveAppSettings returns false when backup fails")
        check(defaults.data(forKey: AppGroups.appSettingsKey) == raw,
              "failed backup refuses to overwrite original unreadable appSettings")
        check(ProfileStore.unreadableSettingsNotice?.contains("备份失败") == true,
              "failed backup surfaces an explicit save-failure notice")
        ProfileStore.backupFileURLOverride = backupURL

        // 4. Unknown EgressProtection.Unverified value fails closed to .block while keeping sites and countries.
        defaults.removePersistentDomain(forName: suite)
        try? FileManager.default.removeItem(at: backupURL)
        let futureEgressJSON = """
        {
          "presetsDropped": true,
          "networksMigrated": true,
          "egressProtection": {
            "enabled": true,
            "groups": [{
              "id": 1,
              "name": "StrictRule",
              "enabled": true,
              "sites": ["bank.example"],
              "expect": ["ZZ"],
              "unverified": "futureStrictMode"
            }]
          }
        }
        """
        let rawEgress = Data(futureEgressJSON.utf8)
        defaults.set(rawEgress, forKey: AppGroups.appSettingsKey)
        ProfileStore.migrateSplitList()
        check(defaults.data(forKey: AppGroups.appSettingsKey) == rawEgress,
              "unreadable egressProtection raw data is not overwritten by migration")
        let salvagedEgress = ProfileStore.loadAppSettings().egressProtection
        check(salvagedEgress?.enabled == true
              && salvagedEgress?.groups.first?.sites == ["bank.example"]
              && salvagedEgress?.groups.first?.expect == ["ZZ"]
              && salvagedEgress?.groups.first?.unverified == .block,
              "unknown egress unverified enum salvages fail-closed as .block")

        // 5. Completely corrupt non-JSON bytes are backed up verbatim; migration does not overwrite.
        defaults.removePersistentDomain(forName: suite)
        try? FileManager.default.removeItem(at: backupURL)
        let corrupt = Data("{not-valid-json".utf8)
        defaults.set(corrupt, forKey: AppGroups.appSettingsKey)
        ProfileStore.migrateSplitList()
        check(defaults.data(forKey: AppGroups.appSettingsKey) == corrupt,
              "corrupt non-JSON appSettings data is not overwritten by migration")
        check(defaults.data(forKey: AppGroups.appSettingsBackupKey) == corrupt
              && (try? Data(contentsOf: backupURL)) == corrupt,
              "corrupt non-JSON appSettings data is backed up verbatim")
        check(ProfileStore.unreadableSettingsNotice?.contains("损坏") == true,
              "corrupt non-JSON notice tells the user")

        // 6. Corrupt Profile: automatic load backs up verbatim; explicit save succeeds after backup,
        //    and refuses if backup file cannot be written.
        defaults.removePersistentDomain(forName: suite)
        let corruptProfile = Data("{\"defaultMode\":\"futureMode\"}".utf8)
        defaults.set(corruptProfile, forKey: AppGroups.profileKey)
        ProfileStore.backupFileURLOverride = unwritableBackup
        _ = ProfileStore.loadProfile()
        var editedProfile = Profile()
        editedProfile.group = "Staff"
        check(!ProfileStore.saveProfile(editedProfile), "saveProfile returns false when backup fails")
        check(defaults.data(forKey: AppGroups.profileKey) == corruptProfile,
              "unreadable profile is not overwritten when backup fails")
        ProfileStore.backupFileURLOverride = backupURL
        check(ProfileStore.saveProfile(editedProfile), "saveProfile returns true once backup succeeds")
        let profileBackupURL = workDir.appendingPathComponent("profile-backup.json")
        check(posixPermissions(of: profileBackupURL) == 0o600
              && (try? Data(contentsOf: profileBackupURL)) == corruptProfile,
              "profile-backup.json is 0600 and byte-for-byte identical to original")
        check(ProfileStore.loadProfile().group == "Staff",
              "user profile edit persists once backup succeeds")
        check(defaults.data(forKey: AppGroups.profileBackupKey) == corruptProfile,
              "unreadable profile data stays backed up verbatim")

        // 7. Normal valid settings load cleanly with no notice and save normally.
        defaults.removePersistentDomain(forName: suite)
        var normal = AppSettings()
        normal.dropProtection = false
        normal.presetsDropped = true
        normal.networksMigrated = true
        ProfileStore.saveAppSettings(normal)
        check(ProfileStore.unreadableSettingsNotice == nil, "valid settings produce no warning")
        check(ProfileStore.loadAppSettings().dropProtection == false, "valid settings round-trip")

        if failures > 0 { exit(1) }
    }
}
