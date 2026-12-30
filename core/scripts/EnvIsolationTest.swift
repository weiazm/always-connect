import Foundation

// Verifies production-compiled App/Shared/Rust code ignores all test-only
// environment variables and enforces HTTPS + install.sh env whitelisting
// (DESIGN.md §149). Compiled BOTH without `-D ALWAYSCONNECT_TEST_ENV`
// (production mode) and with `-D ALWAYSCONNECT_TEST_ENV` (test-flag mode).

@_silgen_name("ac_string_free")
func ac_string_free(_ s: UnsafeMutablePointer<CChar>?)

@main
struct EnvIsolationTest {
    static var fails = 0

    static func check(_ condition: Bool, _ label: String) {
        if condition {
            print("PASS \(label)")
        } else {
            print("FAIL \(label)")
            fails += 1
        }
    }

    static func main() {
        #if ALWAYSCONNECT_TEST_ENV
        check(TestEnvOverrides.isAllowed, "test-flag-allows-overrides")
        check(TestEnvOverrides.isAllowedFeedURL(URL(string: "https://api.github.com/repos/o/r")!),
              "test-flag-allows-https")
        check(TestEnvOverrides.isAllowedFeedURL(URL(string: "http://127.0.0.1:8080/releases")!),
              "test-flag-allows-loopback-http")
        check(!TestEnvOverrides.isAllowedFeedURL(URL(string: "http://localhost:8080/releases")!),
              "test-flag-rejects-localhost-http")
        check(!TestEnvOverrides.isAllowedFeedURL(URL(string: "http://evil.example/releases")!),
              "test-flag-rejects-external-http")
        check(!TestEnvOverrides.isAllowedFeedURL(URL(string: "http://127.0.0.1@evil.example/releases")!),
              "test-flag-rejects-userinfo-bypass")
        check(!TestEnvOverrides.isAllowedFeedURL(URL(string: "http://127.0.0.1.evil.example/releases")!),
              "test-flag-rejects-prefix-host")
        check(!TestEnvOverrides.isAllowedFeedURL(URL(string: "file:///etc/passwd")!),
              "test-flag-rejects-file-scheme")
        #else
        check(!TestEnvOverrides.isAllowed, "prod-disallows-overrides-without-marker")
        check(TestEnvOverrides.value("ALWAYSCONNECT_GEO_FEED") == nil, "prod-ignores-geo-feed")
        check(TestEnvOverrides.value("ALWAYSCONNECT_UPDATE_URL") == nil, "prod-ignores-update-url")
        check(TestEnvOverrides.value("ALWAYSCONNECT_GEO_DIR") == nil, "prod-ignores-geo-dir")
        check(TestEnvOverrides.value("ALWAYSCONNECT_GEODATA") == nil, "prod-ignores-geodata")

        check(TestEnvOverrides.isAllowedFeedURL(URL(string: "https://api.github.com/repos/o/r")!),
              "prod-allows-https")
        check(!TestEnvOverrides.isAllowedFeedURL(URL(string: "http://127.0.0.1:8080/releases")!),
              "prod-rejects-loopback-http")
        check(!TestEnvOverrides.isAllowedFeedURL(URL(string: "http://evil.example/releases")!),
              "prod-rejects-external-http")
        check(!TestEnvOverrides.isAllowedFeedURL(URL(string: "file:///etc/passwd")!),
              "prod-rejects-file-scheme")

        // GeoData must ignore ALWAYSCONNECT_GEO_DIR and ALWAYSCONNECT_GEODATA.
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        check(GeoData.updateDirectory.path == "\(home)/Library/Application Support/AlwaysConnect/GeoData",
              "prod-geo-dir-ignores-env")
        check(GeoData.siteListFile.path == "\(home)/Library/Application Support/AlwaysConnect/GeoData/geosite.txt",
              "prod-geodata-ignores-env")

        // UpdateChecker.feedURL must ignore ALWAYSCONNECT_UPDATE_URL.
        check(UpdateChecker.feedURL == nil, "prod-update-url-ignores-env")

        // Whitelist for install.sh must strip signer, download prefix and arbitrary vars.
        let poisoned: [String: String] = [
            "PATH": "/usr/bin:/bin",
            "HOME": "/Users/example",
            "TMPDIR": "/tmp",
            "ALWAYSCONNECT_RELEASE_SIGNER": "deadbeef",
            "ALWAYSCONNECT_DOWNLOAD_PREFIX": "http://127.0.0.1:9999/",
            "ALWAYSCONNECT_RELEASES_API": "http://127.0.0.1:9999/releases",
            "ALWAYSCONNECT_INSTALL_NO_OPEN": "1",
            "ALWAYSCONNECT_UPDATE_URL": "http://127.0.0.1:9999/releases",
            "HTTP_PROXY": "http://127.0.0.1:9999",
            "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
            "UNRELATED_SECRET": "must-not-pass",
        ]
        let httpsFeed = URL(string: "https://api.github.com/repos/example/app/releases")!
        let clean = TestEnvOverrides.installScriptEnvironment(from: poisoned, feedURL: httpsFeed)
        check(clean["PATH"] == "/usr/bin:/bin" && clean["HOME"] == "/Users/example" && clean["TMPDIR"] == "/tmp",
              "prod-script-env-keeps-whitelisted-basics")
        check(clean["ALWAYSCONNECT_RELEASES_API"] == httpsFeed.absoluteString,
              "prod-script-env-sets-validated-https-api")
        for forbidden in [
            "ALWAYSCONNECT_RELEASE_SIGNER",
            "ALWAYSCONNECT_DOWNLOAD_PREFIX",
            "ALWAYSCONNECT_INSTALL_NO_OPEN",
            "ALWAYSCONNECT_UPDATE_URL",
            "HTTP_PROXY",
            "DYLD_INSERT_LIBRARIES",
            "UNRELATED_SECRET",
        ] {
            check(clean[forbidden] == nil, "prod-script-env-strips-\(forbidden)")
        }
        let badFeed = URL(string: "http://127.0.0.1:9999/releases")!
        let cleanBadFeed = TestEnvOverrides.installScriptEnvironment(from: poisoned, feedURL: badFeed)
        check(cleanBadFeed["ALWAYSCONNECT_RELEASES_API"] == nil,
              "prod-script-env-rejects-http-feed")
        #endif

        exit(fails == 0 ? 0 : 1)
    }
}
