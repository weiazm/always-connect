import Foundation

struct DNSProbeSample: Decodable {
    let epoch: UInt64
    let status: String
    let millis: Int?
    var text: String {
        switch status {
        case "ok": return millis.map { "\($0) ms" } ?? "无效应答"
        case "timeout": return "超时"
        case "certificate": return "证书错误"
        case "refused": return "被拒绝"
        case "invalid": return "无效应答"
        case "applyFirst": return "应用后可测"
        case "failed": return "查询失败"
        default: return "等待线路"
        }
    }
}

/// Transient display state for one visible picker, reset whenever its route changes.
struct DNSPickerHistory {
    private(set) var rows: [String: [DNSProbeSample]] = [:]
    private(set) var notices: [String: String] = [:]
    private(set) var lastUpdate: Date?
    private var epoch: UInt64 = 0

    mutating func record(_ sample: DNSProbeSample?, for address: String) {
        guard let sample, sample.epoch > 0 else {
            rows.removeValue(forKey: address)
            notices[address] = "等待线路"
            return
        }
        guard sample.epoch >= epoch else { return }
        if sample.epoch != epoch { self = Self(); epoch = sample.epoch }
        lastUpdate = Date()
        if sample.status == "applyFirst" {
            rows.removeValue(forKey: address)
            notices[address] = sample.text
            return
        }
        notices.removeValue(forKey: address)
        rows[address] = Array(((rows[address] ?? []) + [sample]).suffix(10))
    }
}
