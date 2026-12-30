import Foundation
import IOKit
import IOKit.pwr_mgt

/// Delivers macOS system wake events (including dark wakes) to the background
/// service without AppKit or polling (DESIGN §136.1).
final class SystemWakeMonitor {
    private let queue = DispatchQueue(label: "com.alwaysconnect.helper.wake")
    private var notifyPort: IONotificationPortRef?
    private var notifier: io_object_t = 0
    private var rootPort: io_connect_t = 0
    private let onWake: () -> Void

    init?(onWake: @escaping () -> Void) {
        self.onWake = onWake
        var port: IONotificationPortRef?
        let refcon = Unmanaged.passUnretained(self).toOpaque()
        let root = IORegisterForSystemPower(refcon, &port, Self.callback, &notifier)
        guard root != 0, let port else { return nil }
        rootPort = root
        notifyPort = port
        IONotificationPortSetDispatchQueue(port, queue)
    }

    func cancel() {
        queue.sync {
            guard rootPort != 0 else { return }
            IODeregisterForSystemPower(&notifier)
            IOServiceClose(rootPort)
            rootPort = 0
            if let port = notifyPort {
                IONotificationPortDestroy(port)
                notifyPort = nil
            }
        }
    }

    deinit { cancel() }

    static func handlePowerMessage(_ messageType: UInt32, rootPort: io_connect_t,
                                   argument: UnsafeMutableRawPointer?, onWake: () -> Void) {
        // IOMessage.h: CanSystemSleep (0x270), SystemWillSleep (0x280), SystemHasPoweredOn (0x300).
        switch messageType {
        case 0xe0000270, 0xe0000280:
            if rootPort != 0 {
                IOAllowPowerChange(rootPort, Int(bitPattern: argument))
            }
        case 0xe0000300:
            onWake()
        default:
            break
        }
    }

    private static let callback: IOServiceInterestCallback = { refcon, _, messageType, messageArgument in
        guard let refcon else { return }
        let monitor = Unmanaged<SystemWakeMonitor>.fromOpaque(refcon).takeUnretainedValue()
        SystemWakeMonitor.handlePowerMessage(UInt32(messageType), rootPort: monitor.rootPort,
                                             argument: messageArgument, onWake: monitor.onWake)
    }
}
