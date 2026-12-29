import Foundation

/// The gateway's extra question besides the password (DESIGN.md §126). The
/// engine decides everything; the service only passes the question and the
/// user's answer through.
extension HelperSession {
    func getLoginChallenge(withReply reply: @escaping (Bool, String) -> Void) {
        queue.async {
            if let question = self.engine?.loginChallenge {
                reply(true, question)
            } else {
                reply(false, "")
            }
        }
    }

    func answerLoginChallenge(_ code: String, withReply reply: @escaping (Bool) -> Void) {
        queue.async {
            let engine = self.engine
            // The engine answers this one itself: never on the session's queue (§134.3).
            DispatchQueue.global(qos: .userInitiated).async {
                let sent = engine?.answerLoginChallenge(code) ?? false
                HelperSession.log(sent ? "login: answer to the gateway's question sent" : "login: answer not taken")
                reply(sent)
            }
        }
    }
}
