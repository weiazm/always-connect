import Foundation

/// Input normalization and validation for VPN account credentials (DESIGN.md §146.6).
///
/// - Passwords strip ONLY trailing `\r` / `\n` (common from clipboard paste) and
///   preserve leading/trailing spaces because spaces can be part of a real password.
///   Any remaining `\r`, `\n`, or `\0` is rejected with a clear user-facing error.
/// - Single-line identifiers (username, group, server) trim surrounding whitespace
///   and reject any internal `\r`, `\n`, or `\0`.
enum CredentialInput {
    static func stripTrailingLineBreaks(_ raw: String) -> String {
        // Operate on Unicode scalars so CRLF (`\r\n`, one Swift Character) is handled accurately.
        var scalars = Array(raw.unicodeScalars)
        while let last = scalars.last, last == "\n" || last == "\r" {
            scalars.removeLast()
        }
        return String(String.UnicodeScalarView(scalars))
    }

    static func containsForbiddenLineChars(_ value: String) -> Bool {
        value.unicodeScalars.contains { $0 == "\n" || $0 == "\r" || $0 == "\0" }
    }

    enum ValidationResult: Equatable {
        case success(String)
        case failure(String)

        struct ValidationError: Error {
            let message: String
        }

        func get() throws -> String {
            switch self {
            case .success(let value): return value
            case .failure(let message): throw ValidationError(message: message)
            }
        }
    }

    static func sanitizePassword(_ raw: String) -> ValidationResult {
        let stripped = stripTrailingLineBreaks(raw)
        if containsForbiddenLineChars(stripped) {
            return .failure("密码中间不能包含换行符或空字符，请重新输入。")
        }
        return .success(stripped)
    }

    static func sanitizeSingleLine(_ raw: String, fieldLabel: String) -> ValidationResult {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if containsForbiddenLineChars(trimmed) {
            return .failure("\(fieldLabel)不能包含换行符或空字符，请重新填写。")
        }
        return .success(trimmed)
    }
}
