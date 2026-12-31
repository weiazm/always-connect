import Foundation

@main
struct CredentialInputTest {
    static var failures = 0

    static func check(_ ok: Bool, _ what: String) {
        print((ok ? "ok   " : "FAIL ") + what)
        if !ok { failures += 1 }
    }

    static func main() {
        // 1. Trailing LF / CR / CRLF stripped from pasted passwords; leading/trailing spaces preserved!
        check((try? CredentialInput.sanitizePassword("  my pass  \n").get()) == "  my pass  ",
              "trailing LF stripped while preserving leading and trailing spaces")
        check((try? CredentialInput.sanitizePassword("  my pass  \r\n\r\n").get()) == "  my pass  ",
              "trailing CRLF stripped while preserving spaces")
        check((try? CredentialInput.sanitizePassword("p@ss\"'&<>\\").get()) == "p@ss\"'&<>\\",
              "special characters preserved intact")
        check((try? CredentialInput.sanitizePassword("   ").get()) == "   ",
              "space-only password preserved as-is")

        // 2. Internal LF / CR / CRLF / NUL rejected with clear Chinese error.
        for bad in ["first\nsecond", "first\rsecond", "first\r\nsecond", "first\0second", "\nlead"] {
            if case .failure(let msg) = CredentialInput.sanitizePassword(bad) {
                check(msg.contains("换行") && msg.contains("空字符"), "rejected internal break/NUL: \(msg)")
            } else {
                check(false, "must reject invalid password: \(bad.debugDescription)")
            }
        }

        // 3. Single-line fields (username, group, server) trim outer whitespace and reject internal breaks/NUL.
        check((try? CredentialInput.sanitizeSingleLine("  staff \n", fieldLabel: "用户名").get()) == "staff",
              "single-line trims outer whitespace/newline")
        check((try? CredentialInput.sanitizeSingleLine("  StaffGroup \r\n", fieldLabel: "登录组").get()) == "StaffGroup",
              "group trims outer whitespace/newline consistently across UI and CLI")
        check((try? CredentialInput.sanitizeSingleLine("", fieldLabel: "登录组").get()) == "",
              "empty group remains allowed")
        for bad in ["user\nevil", "user\revil", "user\0evil"] {
            if case .failure(let msg) = CredentialInput.sanitizeSingleLine(bad, fieldLabel: "用户名") {
                check(msg.contains("用户名") && msg.contains("换行"), "rejected bad username: \(msg)")
            } else {
                check(false, "must reject internal break in single-line field")
            }
        }

        exit(failures == 0 ? 0 : 1)
    }
}
