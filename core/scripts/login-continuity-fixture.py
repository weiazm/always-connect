#!/usr/bin/env python3
"""The App's real login code on a virtual clock (DESIGN §175).

Takes the production methods out of Sources/App and puts them on the stand-ins
of LoginContinuityHarness.swift: time, the background service, the keychain and
the relay. `--without N` first undoes one part of the fix, to show that the
orderings below notice it.
"""
from pathlib import Path
import sys

args = sys.argv[1:]
without = args.pop(args.index('--without') + 1) if '--without' in args else None
args = [a for a in args if a != '--without']
root, output = map(Path, args)
app = root / 'Sources/App'
files = {path.name: path.read_text() for path in sorted(app.glob('HelperClient*.swift'))}

# (file, the fix, what it was): undone one at a time by --without.
BROKEN = {
    # A reply for an outdated ticket simply returned.
    '1': [('HelperClient+Connection.swift', 'guard current() else { refreshHeld(); lateLogin(session); return }', 'guard current() else { return }'),
          ('HelperClient+Connection.swift', 'guard current() else { self.lateLogin(session); return }', 'guard current() else { return }')],
    # Switching the server dropped the wish when nothing was connected yet.
    '2': [('HelperClient+LoginContinuity.swift', 'if !continueLogin(after: .serverSwitched) {',
           'if state != .disconnected || networkHeld { restartSession(at: target) } else {\n            cancelProtectedLoginRetry(); preparingEngine = false; sessions.invalidate(.serverChanged)\n            ProfileStore.saveProfile(profile);')],
    # A failed login without a hold only wrote a log line.
    '3': [('HelperClient+Connection.swift', 'if !continueLogin(after: .failed, facts: facts, failure: reason), !loginSettled {', 'do {')],
    # A saved account left the waiting login to cancel itself.
    '4': [('HelperClient+LoginContinuity.swift', 'continueLogin(after: .accountSaved)', ''),
          ('HelperClient+Connection.swift', 'else { self.continueLogin(after: .accountSaved); return }', 'else { return }'),
          ('HelperClient+Connection.swift', 'self.cancelProtectedLoginRetry(); self.continueLogin(after: .late); return',
           'self.cancelProtectedLoginRetry(); return')],
    # A cancelled forced restore resumed nothing.
    '5': [('HelperClient+ServiceAdmin.swift', '''    func forcedRestoreAbandoned() {
        networkResetCancelled()''', '''    func forcedRestoreAbandoned() {
        resettingNetwork = false
        onDemandDisconnect.recover()''')],
    # What the first review found (§175.5).
    # A relay that failed to start left the engine without one, and nobody tried again.
    'r1': [('HelperClient.swift', 'engineRelay != nil && engineRelay !== relay }', 'false }'),
           ('HelperClient+LoginContinuity.swift', '"was_up": sessionWasUp', '"was_up": false')],
    # The restarted service's first "disconnected" counted as an explained end.
    'r2': [('HelperClient+LoginContinuity.swift', 'if !detail.isEmpty, !localNetworkRecoveryUnconfirmed,', 'if !localNetworkRecoveryUnconfirmed,'),
           ('HelperClient+LoginContinuity.swift', 'loginSettled = loginExplained', '')],
    # Its first message ended the recovery's timers without recovering.
    'r3': [('HelperClient.swift', 'serviceAnswered()\n', 'restartRecoveryPending = false; restartRecoveryGeneration += 1\n')],
    # Every try began with the shortest pause.
    'r4': [('HelperClient+DropProtection.swift', 'self.letGoAndStart()', 'self.continueWithoutProtection()')],
    # A refused keychain was read again.
    'r5': [('HelperClient+Connection.swift', 'loginFacts(retryable: kind != .credentialUnavailable)', 'loginFacts(retryable: true)'),
           ('HelperClient+Connection.swift', 'self.keychainRefused = true', '')],
    # An answer after the disconnect still changed what the App believed.
    'r6': [('HelperClient+Connection.swift', 'if self.pendingProtectedStart == session {  // Not after a disconnect.', 'if self.loginSession == session {')],
    # What the second one found, with the service's real session (§175.6).
    # The new relay counted as the engine's only after the answer; the service speaks first.
    's1': [('HelperClient+Connection.swift', 'engineRelay = used\n', ''),
           ('HelperClient+Connection.swift', 'if accepted == false, let self, self.engineRelay === used { self.engineRelay = before }', 'if accepted == true { self?.engineRelay = self?.relay }'),
           ('HelperClient+LoginContinuity.swift', '"connecting": engineRequest.isAsked', '"connecting": false')],
    # The service stops its old engine for the next login: that made it a first one.
    's2': [('HelperClient+LoginContinuity.swift', '"was_up": sessionWasUp', '"was_up": false')],
    # A service gone for long replaced the reason a login had ended for.
    's3': [('HelperClient+Connection.swift', 'if loginSettled && state == .disconnected { return }', '')],
    # What was not answered in time was sent again on every status read.
    's4': [('HelperClient+DropProtection.swift', 'if case .transportError = outcome {', 'if answer == nil {'),
           ('HelperClient+DropProtection.swift', 'if answer == nil { self.refreshHeld() }', 'if answer == nil { self.readStateAgain() }')],
    # Credentials being applied went on after the user's disconnect.
    's5': [('HelperClient+Connection.swift', 'self.state != .disconnected, self.loginIntentActive, self.onDemand', 'self.state != .disconnected, self.onDemand'),
           ('HelperClient+Connection.swift', 'guard self.sessionTakesCredentials else { self.continueLogin(after: .accountSaved); return }', '')],
    # What the third one found (§175.7).
    # A saved account went both ways at once, and one undid the other.
    't1': [('HelperClient+LoginContinuity.swift', '''        } else {
            continueLogin(after: .accountSaved)
        }
    }

    var sessionTakes''', '''        }
        continueLogin(after: .accountSaved)
    }

    var sessionTakes'''),
           ('HelperClient+LoginContinuity.swift', '''state != .disconnected && !sessionLostWithService && !engineCutOff && !enginePreparationCurrent
            && protectedLoginRetryTimer == nil && !sessionRestarting && !restartRecoveryPending''', 'state != .disconnected && !sessionLostWithService'),
           ('HelperClient+Connection.swift', ': self.relay == nil || (certificateChanged && ', ': (certificateChanged && ')],
    # Another server saved with the account was reached through the old one's relay.
    't4': [('HelperClient+Connection.swift', 'connected != targetProfileServer {', 'connected.isEmpty {')],
    # A new service process does not know the relay the old one was told of.
    't5': [('HelperClient.swift', 'if engineRelay != nil, engineRelay === relay { takeRelay(clearTrustNotice: false)?.stop() }\n        engineRelay = nil\n', ''),
           ('HelperClient+LoginContinuity.swift', ' && !restartRecoveryPending\n', '\n')],
    # The answer to a connect was dropped once another login step had begun.
    't6': [('HelperClient+Connection.swift', 'if self?.engineRequest == .asked(session) {', 'if self?.loginSession == session {')],
    # Silence from before the gateway came back still counted.
    't2': [],
    # The older of two connects put the engine back on an older relay.
    't3': [('HelperClient+Connection.swift', 'if accepted == false, let self, self.engineRelay === used { self.engineRelay = before }', 'if accepted == false { self?.engineRelay = before }')],
    # What the fourth one found (§175.8); the other half, u2, is Rust and has its own unit test.
    # Each request to a missing service started the count of tries over.
    'u1': [('HelperClient+OnDemand.swift', 'if self.restartRecoveryPending {', 'if false {')],
    # Rolling the settings back left a rule's pause by starting a login (§175.9).
    'v1': [('HelperClient+LoginContinuity.swift', 'guard onDemandPaused, !onDemand, ProfileStore', 'guard false, !onDemand, ProfileStore')],
    # A late refusal cleared the login started since.
    'refusal': [('HelperClient.swift', ', self.loginSession == ended else', ' else')],
}
if without:
    for name, fix, was in BROKEN[without]:
        assert fix in files[name], (without, fix)
        files[name] = files[name].replace(fix, was)

source = '\n'.join(files.values())
# The harness plays restoreSnapshot's order; it has to stay the App's.
restore = (app / 'ActionConfiguration.swift').read_text().split('func restoreSnapshot(', 1)[1]
order = [restore.index(step) for step in ('ProfileStore.saveAppSettings(next', 'client.willRollBack(', 'applyChanges(from: beforeSettings', 'client.switchServer(')]
assert order == sorted(order), 'restoreSnapshot changed its order'


def block(text, marker):
    start = text.index(marker)
    opening = text.index('{', start)
    if 'func ' in marker:
        level = 0
        for at in range(text.index('(', start), len(text)):
            level += (text[at] == '(') - (text[at] == ')')
            if level == 0:
                opening = text.index('{', at + 1)
                break
    depth = 0
    for end in range(opening, len(text)):
        depth += (text[end] == '{') - (text[end] == '}')
        if depth == 0 and text[end] == '}':
            return text[start:end + 1]
    raise ValueError(marker)


methods = [
    # HelperClient.swift
    'func credentialsChanged(', 'var engineCutOff:', 'struct ServiceMark', 'var stopUnconfirmed:', 'enum EngineRequest', 'var panelConnectionState:', 'var ownLoginProgressText:', 'var awaitsCode:', 'var isDisconnecting:', 'var localNetworkRecoveryUnconfirmed:',
    'var switchIsOn:', 'var loginStopped:', 'var stoppedLogin:', 'var protectsDrops:', 'func markHelperReachable()', 'func markHelperUnreachable()',
    'static func ownLoginError(', 'func clearOwnLoginError()', 'private func updateOwnLoginError(', 'func updateNetworkHeld(for',
    'func refreshStatus()', 'func applyState(', 'func egressRPC<Value>(', 'enum AskOutcome<Value>', 'func ask<Value>(',
    'func askDetailed<Value>(', 'func readStateAgain()', 'private func helperTransportLost(',
    # HelperClient+Connection.swift
    'func applyCredentialsToRunningSession(', 'func watchLogin(', 'func noteLoginReachedGateway(', 'private var loginAwaitsEngine:', 'func loginStepFailed(', 'func retryLoginLater()',
    'private func connect(server:', 'func disconnectByUser()', 'func disconnect(\n', 'private func retire(', 'func takeRelay(',
    'func whenOwnEngineStopped(', 'func connectWithStoredCredentials(', 'func startStoredConnection(', 'private func prepareDirectLogin(',
    'func cancelProtectedLoginRetry()', 'func protectedLoginPathChanged()', 'func protectedLoginPreviousStopFinished()',
    'func scheduleProtectedLoginRetry(', 'private func continueStoredConnection(', 'private enum RelayPreparationFailure',
    'private func startOwnConnection(', 'func resumeOwnSessionIfOrphaned(', 'func refreshHeld()', 'private var mayPrepareLoginGateway:',
    'func resetGatewayPreparation(', 'func prepareGatewayForConnection(', 'func prepareGatewayWhileDirect(',
    'private func isGatewayPreparationCurrent(', 'private func prepareUncachedGateway(', 'func fetchTrustedLoginGateway(',
    'func scheduleRestartRecovery(', 'private func recoverAfterInterruption(', 'func giveUpOnService()', 'func endRestartRecovery()', 'func serviceAnswered()', 'private func gatewayUnreachable(',
    # HelperClient+ServiceAdmin.swift, +OnDemand.swift
    'func prepareForForcedRestore()', 'func forcedRestoreAbandoned()', 'func prepareForNetworkReset()', 'func networkResetCancelled()',
    'func networkResetFinished(', 'func cancelServiceSync()', 'func applyAuthoritativeNetworkHeld(', 'func syncStateAfterServiceRestart(',
    'private func attemptServiceSync(', 'func fetchSessionInfo(', 'func setupOnDemand()', 'private func setupOnDemandDisconnection()',
    'private func verifyOnDemandIdle(', 'func onDemandSettingsChanged()', 'func scheduleOnDemandEvaluation()', 'func finishLaunchConnection(',
]
body = '\n'.join(block(source, marker).replace('private ', '', 1) if marker.startswith('private ') else block(source, marker) for marker in methods)
body += '\n' + next(line for line in source.splitlines() if 'static let servicePatience' in line)
types = '\n'.join([
    block(source, 'struct ReachedGateway'),
    block((app / 'LoginGatewayPreparation.swift').read_text(), 'enum LoginGatewayReadiness'),
    block((root / 'Sources/Shared/HelperXPC.swift').read_text(), 'enum ProtectedLoginNotice'),
])
helper = root / 'Sources/Helper'
daemon = (helper / 'HelperDaemon.swift').read_text()
snapshot = (helper / 'HelperDaemon+ReadSnapshot.swift').read_text()
handover = (helper / 'HelperDaemon+Handover.swift').read_text()
# An action the executor does not know must not pass in silence.
assert handover.count('        default:\n            break\n        }\n    }\n\n    /// openconnect') == 1
handover = handover.replace('        default:\n            break\n        }\n    }\n\n    /// openconnect',
                            '        default:\n            fatalError("the session does not know the action " + action.type)\n        }\n    }\n\n    /// openconnect')
session = '\n'.join([block(snapshot, marker) for marker in (
    'struct ReadSnapshot', 'func publishReadSnapshot()', 'func currentReadSnapshot()', 'func getSessionInfo(', 'func getStatus(',
    'func getNetworkHeld(', 'func getOwnProtectionHeld(')] + [block(daemon, marker) for marker in (
    'func connect(\n', 'func disconnect(withReply', 'private func releaseEverythingLocked(', 'func publishManualStop()',
    'func setDropProtection(', 'func prepareRestart(', 'private func startLoginHolder()', 'func loginPhysicalInterface()',
    'private func loginDirectInterface()', 'private func installProtectedLogin(', 'func requestProtectedLogin(',
    'private func finishPendingLogin(', 'func finishProtectedLogin(')]
    + [block((helper / 'HelperDaemon+LoginCache.swift').read_text(), 'func getLoginGatewayReadiness(')])
service = (root / 'core/scripts/LoginContinuityService.swift').read_text()
service = service.replace('/* SESSION */', session).replace(
    '/* PARSE CANDIDATE */', block((helper / 'LoginGatewayCache.swift').read_text(), 'static func parsePreparedCandidate('))
harness = (root / 'core/scripts/LoginContinuityHarness.swift').read_text()
relay = (app / 'CertificateRelay.swift').read_text()
harness = harness.replace('/* REPEAT UNREACHABLE */', block(relay, 'func repeatUnreachable()')).replace(
    '/* RESETS WHEN CARRYING */', 'true' if 'pair.onStarted = { [weak self] in self?.silentHandshakes = 0 }' in relay and without != 't2' else 'false')
harness = harness.replace('/* TYPES */', types).replace('/* METHODS */', body)
output.mkdir(parents=True, exist_ok=True)
(output / 'Client.swift').write_text(harness)
(output / 'Service.swift').write_text(service)
(output / 'Handover.swift').write_text(handover)
(output / 'GatewayAddress.swift').write_text((root / 'Sources/Shared/GatewayAddress.swift').read_text())
for name in ('HelperClient+LoginContinuity.swift', 'HelperClient+DropProtection.swift'):
    (output / name).write_text(files[name])
