import Foundation

@_silgen_name("ac_test_env_overrides_allowed")
private func ac_test_env_overrides_allowed() -> UInt32

/// Controls whether non-root test environment variables may alter App behaviour
/// (DESIGN.md §149). Production builds ignore them unless a root-owned,
/// non-user-writable marker exists at
/// `/Library/Application Support/AlwaysConnect-test-env` (created only by VM
/// guest fixtures); local Swift harnesses opt in at compile time with
/// `-D ALWAYSCONNECT_TEST_ENV`.
enum TestEnvOverrides {
    static var isAllowed: Bool {
        #if ALWAYSCONNECT_TEST_ENV
        return true
        #else
        return ac_test_env_overrides_allowed() != 0
        #endif
    }

    static func value(_ name: String) -> String? {
        guard isAllowed,
              let raw = ProcessInfo.processInfo.environment[name],
              !raw.isEmpty
        else { return nil }
        return raw
    }

    /// Only HTTPS is accepted in production; when test overrides are allowed,
    /// loopback HTTP is accepted strictly for exact IPv4 host `127.0.0.1`
    /// (no userinfo, no hostname aliases, no external HTTP hosts).
    static func isAllowedFeedURL(_ url: URL) -> Bool {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let scheme = components.scheme?.lowercased(),
              let host = components.host, !host.isEmpty else {
            return false
        }
        if scheme == "https" {
            return true
        }
        return isAllowed
            && scheme == "http"
            && host == "127.0.0.1"
            && components.user == nil
            && components.password == nil
    }

    /// Whitelisted environment passed to bundled `install.sh` (DESIGN.md §149).
    /// Production builds never inherit `ALWAYSCONNECT_RELEASE_SIGNER`,
    /// `ALWAYSCONNECT_DOWNLOAD_PREFIX`, `ALWAYSCONNECT_RELEASES_API`,
    /// `ALWAYSCONNECT_INSTALL_NO_OPEN`, or any other non-whitelisted variable
    /// from the App's process environment.
    static func installScriptEnvironment(from processEnv: [String: String] = ProcessInfo.processInfo.environment,
                                         feedURL: URL?) -> [String: String] {
        let allowedKeys = [
            "PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "SHELL",
            "LANG", "LC_ALL", "LC_CTYPE",
        ]
        var env: [String: String] = [:]
        for key in allowedKeys {
            if let value = processEnv[key], !value.isEmpty {
                env[key] = value
            }
        }
        if env["PATH"] == nil {
            env["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin"
        }
        if let feed = feedURL, isAllowedFeedURL(feed) {
            env["ALWAYSCONNECT_RELEASES_API"] = feed.absoluteString
        }
        #if ALWAYSCONNECT_TEST_ENV
        for key in [
            "ALWAYSCONNECT_RELEASE_SIGNER",
            "ALWAYSCONNECT_DOWNLOAD_PREFIX",
            "ALWAYSCONNECT_INSTALL_NO_OPEN",
            "AC_SWAP_DEST",
            "AC_SWAP_APP",
            "AC_QUIT_LOG",
        ] {
            if let value = processEnv[key], !value.isEmpty {
                env[key] = value
            }
        }
        #endif
        return env
    }
}

/// Refuses HTTP redirects that downgrade to disallowed schemes or hosts.
final class FeedRedirectGuard: NSObject, URLSessionTaskDelegate {
    static let shared = FeedRedirectGuard()

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        if let url = request.url, TestEnvOverrides.isAllowedFeedURL(url) {
            completionHandler(request)
        } else {
            completionHandler(nil)
        }
    }
}
