import Foundation

/// The Rust renderer is the only source of text written to a diagnostic file.
enum DiagnosticsRedaction {
    static func report(_ snapshot: [String: Any]) -> String? {
        guard JSONSerialization.isValidJSONObject(snapshot),
              let data = try? JSONSerialization.data(withJSONObject: snapshot),
              let raw = ac_diagnostics_report(String(decoding: data, as: UTF8.self))
        else { return nil }
        defer { diagnostics_string_free(raw) }
        return String(cString: raw)
    }
}

@_silgen_name("ac_diagnostics_report")
private func ac_diagnostics_report(_ json: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_string_free")
private func diagnostics_string_free(_ value: UnsafeMutablePointer<CChar>?)
