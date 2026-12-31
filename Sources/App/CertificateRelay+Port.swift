import Foundation
import Network

/// Coordinates in-process certificate relay port release on 127.0.0.1:<port>
/// so a replacement relay waits for the previous NWListener to actually reach
/// `.cancelled` instead of racing async teardown into EADDRINUSE (DESIGN §160).
final class RelayPortBook {
    static let shared = RelayPortBook()

    private let lock = NSLock()
    private var closing: [UInt16: Set<UInt64>] = [:]
    private var waiters: [UInt16: [(id: UInt64, queue: DispatchQueue, fire: () -> Void)]] = [:]
    private var nextId: UInt64 = 1

    func newToken() -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        let id = nextId
        nextId &+= 1
        return id
    }

    /// Called synchronously from `CertificateRelay.stop()` before the async
    /// teardown runs on the relay queue, so a new `start()` queued right after
    /// `stop()` always sees the port as closing.
    func markClosing(port: UInt16, token: UInt64) {
        lock.lock()
        closing[port, default: []].insert(token)
        lock.unlock()
    }

    /// Called once the listener reaches `.cancelled`/`.failed`, or when
    /// `stopLocked()` finds no active listener left to cancel.
    func release(port: UInt16, token: UInt64) {
        let ready: [(id: UInt64, queue: DispatchQueue, fire: () -> Void)]
        lock.lock()
        if var set = closing[port] {
            set.remove(token)
            if set.isEmpty { closing.removeValue(forKey: port) }
            else { closing[port] = set }
        }
        if closing[port] == nil {
            ready = waiters.removeValue(forKey: port) ?? []
        } else {
            ready = []
        }
        lock.unlock()
        for waiter in ready {
            waiter.queue.async(execute: waiter.fire)
        }
    }

    /// Runs `body` on `queue` once every previously stopped relay on `port`
    /// has finished releasing its socket (or after `timeout`).
    @discardableResult
    func whenReleased(port: UInt16, timeout: TimeInterval = 1.5,
                      queue: DispatchQueue, _ body: @escaping () -> Void) -> () -> Void {
        lock.lock()
        if closing[port]?.isEmpty ?? true {
            lock.unlock()
            body()
            return {}
        }
        let id = nextId
        nextId &+= 1
        var fired = false
        let fireOnce = {
            guard !fired else { return }
            fired = true
            body()
        }
        let work = DispatchWorkItem { [weak self] in
            self?.removeWaiter(port: port, id: id)
            fireOnce()
        }
        waiters[port, default: []].append((id: id, queue: queue, fire: {
            work.cancel()
            fireOnce()
        }))
        lock.unlock()
        queue.asyncAfter(deadline: .now() + timeout, execute: work)
        return { [weak self] in
            fired = true
            work.cancel()
            self?.removeWaiter(port: port, id: id)
        }
    }

    private func removeWaiter(port: UInt16, id: UInt64) {
        lock.lock()
        if var list = waiters[port] {
            list.removeAll { $0.id == id }
            if list.isEmpty { waiters.removeValue(forKey: port) }
            else { waiters[port] = list }
        }
        lock.unlock()
    }
}

extension CertificateRelay {
    func startListener(clientCertificate: Data, completion: @escaping (Error?) -> Void) {
        let port = self.port
        let token = self.portToken
        queue.async {
            if self.isStopped {
                RelayPortBook.shared.release(port: port, token: token)
                completion(RelayError.listener(Self.listenerFailureReason(port: port, addressInUse: false)))
                return
            }
            guard let identity = self.listenerIdentity, self.gatewayIp != nil else {
                RelayPortBook.shared.release(port: port, token: token)
                completion(RelayError.certificate)
                return
            }
            var reported = false
            let finish: (Error?) -> Void = { [weak self] error in
                guard !reported else { return }
                reported = true
                self?.pendingStartFinish = nil
                completion(error)
            }
            self.pendingStartFinish = finish
            self.cancelPortWait = RelayPortBook.shared.whenReleased(port: port, queue: self.queue) { [weak self] in
                guard let self else {
                    finish(RelayError.listener(Self.listenerFailureReason(port: port, addressInUse: false)))
                    return
                }
                self.cancelPortWait = nil
                if self.isStopped {
                    RelayPortBook.shared.release(port: port, token: token)
                    finish(RelayError.listener(Self.listenerFailureReason(port: port, addressInUse: false)))
                    return
                }
                self.attemptBind(identity: identity, clientCertificate: clientCertificate, attempt: 0, finish: finish)
            }
        }
    }

    private func attemptBind(identity: sec_identity_t, clientCertificate: Data,
                             attempt: Int, finish: @escaping (Error?) -> Void) {
        let port = self.port
        let token = self.portToken
        if isStopped {
            RelayPortBook.shared.release(port: port, token: token)
            finish(RelayError.listener(Self.listenerFailureReason(port: port, addressInUse: false)))
            return
        }
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        sec_protocol_options_set_local_identity(options, identity)
        sec_protocol_options_set_peer_authentication_required(options, true)
        sec_protocol_options_set_verify_block(options, { _, trust, complete in
            let object = sec_trust_copy_ref(trust).takeRetainedValue()
            let leaf = (SecTrustCopyCertificateChain(object) as? [SecCertificate])?.first
            complete(leaf.map { SecCertificateCopyData($0) as Data == clientCertificate } ?? false)
        }, queue)
        let parameters = NWParameters(tls: tls)
        parameters.requiredLocalEndpoint = .hostPort(
            host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!)
        let listener: NWListener
        do {
            listener = try NWListener(using: parameters)
        } catch {
            RelayPortBook.shared.release(port: port, token: token)
            finish(RelayError.listener(Self.listenerFailureReason(port: port, addressInUse: false)))
            return
        }
        listener.stateUpdateHandler = { [weak self, weak listener] state in
            switch state {
            case .ready:
                guard let self, let listener, self.listener === listener, !self.isStopped else { return }
                self.watchNetwork()
                finish(nil)
            case .failed(let error):
                let inUse: Bool
                if case .posix(let code) = error, code == .EADDRINUSE { inUse = true }
                else { inUse = false }
                if let self, let listener, self.listener === listener,
                   inUse, !self.isStopped, attempt < self.bindRetryDelays.count {
                    let delay = self.bindRetryDelays[attempt]
                    self.listener = nil
                    listener.stateUpdateHandler = nil
                    listener.cancel()
                    RelayLog.write("relay: port \(port) busy, retrying bind (\(attempt + 1)/\(self.bindRetryDelays.count))")
                    let work = DispatchWorkItem { [weak self] in
                        guard let self else { return }
                        self.bindRetryWork = nil
                        self.attemptBind(identity: identity, clientCertificate: clientCertificate,
                                         attempt: attempt + 1, finish: finish)
                    }
                    self.bindRetryWork = work
                    self.queue.asyncAfter(deadline: .now() + delay, execute: work)
                    return
                }
                Self.log.error("relay listener failed: \(String(describing: error), privacy: .public)")
                if let self, let listener, self.listener === listener {
                    self.listener = nil
                }
                listener?.stateUpdateHandler = nil
                listener?.cancel()
                RelayPortBook.shared.release(port: port, token: token)
                finish(RelayError.listener(Self.listenerFailureReason(port: port, addressInUse: inUse)))
                self?.stopLocked()
            case .cancelled:
                RelayPortBook.shared.release(port: port, token: token)
            default:
                break
            }
        }
        listener.newConnectionHandler = { [weak self] connection in
            self?.accept(connection)
        }
        self.listener = listener
        listener.start(queue: queue)
    }
}
