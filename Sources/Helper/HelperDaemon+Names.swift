import Foundation

@_silgen_name("ac_names_unanswered_listener")
private func ac_names_unanswered_listener(_ listener: @convention(c) (Int32) -> Void)

/// Names nobody answers (DESIGN §134.5): the core's DNS forwarder notices,
/// the App checks and tells the user.
extension HelperSession {
    private static weak var watched: HelperSession?

    func watchNames(withReply reply: @escaping (Bool) -> Void) {
        let connection = NSXPCConnection.current()
        queue.async {
            guard let connection, self.clients[ObjectIdentifier(connection)] != nil else { reply(false); return }
            self.nameWatchers.insert(ObjectIdentifier(connection))
            Self.watched = self
            // Called on a DNS worker, which must not wait.
            ac_names_unanswered_listener { _ in HelperSession.watched?.tellNameWatchers() }
            reply(true)
        }
    }

    private func tellNameWatchers() {
        queue.async {
            for id in self.nameWatchers {
                (self.clients[id]?.remoteObjectProxy as? AlwaysConnectHelperClientProtocol)?.namesUnanswered()
            }
        }
    }
}
