import Foundation

/// Registers the daemon's kernel socket with dispatch's existing event loop.
/// Rust owns the parser and aggregation. The idle tick completes log groups.
final class NetworkEvents {
    static let shared: NetworkEvents? = {
        guard !TestSeam.isActive else { return nil }
        let fd = ac_network_events_open()
        guard fd >= 0 else { return nil }
        return NetworkEvents(fd: fd)
    }()

    private let source: any DispatchSourceRead

    private init(fd: Int32) {
        source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .global(qos: .utility))
        source.setEventHandler { [weak self] in
            if ac_network_events_read(fd) < 0 {
                self?.source.cancel()
            }
        }
        source.setCancelHandler { Darwin.close(fd) }
        source.resume()
    }

    deinit { source.cancel() }
}

@_silgen_name("ac_network_events_open") private func ac_network_events_open() -> Int32
@_silgen_name("ac_network_events_read") private func ac_network_events_read(_ fd: Int32) -> Int32
@_silgen_name("ac_network_events_flush") func ac_network_events_flush(_ all: UInt32)
@_silgen_name("ac_network_snapshot_init") func ac_network_snapshot_init(_ support: UnsafePointer<CChar>)
@_silgen_name("ac_network_snapshot_update") func ac_network_snapshot_update(_ before: UInt32)
