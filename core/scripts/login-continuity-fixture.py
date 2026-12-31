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
    '3': [('HelperClient+Connection.swift', 'continueLogin(after: .failed, facts: facts, failure: reason)', '')],
    # A saved account left the waiting login to cancel itself.
    '4': [('HelperClient+LoginContinuity.swift', 'continueLogin(after: .accountSaved)', ''),
          ('HelperClient.swift', 'continueLogin(after: .accountSaved)', ''),
          ('HelperClient+Connection.swift', 'self.cancelProtectedLoginRetry(); self.continueLogin(after: .late); return',
           'self.cancelProtectedLoginRetry(); return')],
    # A cancelled forced restore resumed nothing.
    '5': [('HelperClient+ServiceAdmin.swift', '''    func forcedRestoreAbandoned() {
        networkResetCancelled()''', '''    func forcedRestoreAbandoned() {
        resettingNetwork = false
        onDemandDisconnect.recover()''')],
    # What the independent review found (§175.5).
    # A relay that failed to start left the engine without one, and nobody tried again.
    'r1': [('HelperClient+Connection.swift', 'if relay != nil, state != .disconnected { engineCutOff = true }  // prepareRelay stops it first.', ''),
           ('HelperClient+Connection.swift', 'engineCutOff = state != .disconnected  // Its relay leads nowhere, also behind a dialog.', '')],
    # The restarted service's first "disconnected" counted as an explained end.
    'r2': [('HelperClient+LoginContinuity.swift', 'let ended = !detail.isEmpty && (', 'let ended = ('),
           ('HelperClient+LoginContinuity.swift', 'loginSettled = loginExplained', '')],
    # Its first message ended the recovery's timers without recovering.
    'r3': [('HelperClient.swift', 'serviceAnswered()\n', 'restartRecoveryPending = false; restartRecoveryGeneration += 1\n')],
    # Every try began with the shortest pause.
    'r4': [('HelperClient+DropProtection.swift', 'self.letGoAndStart()', 'self.continueWithoutProtection()')],
    # A refused keychain was read again by the login watch.
    'r5': [('HelperClient+Connection.swift', 'watchLogin(again ? "failed" : "stopped")', 'watchLogin("failed")'),
           ('HelperClient+Connection.swift', 'self.keychainRefused = true', '')],
    # An answer after the disconnect still changed what the App believed.
    'r6': [('HelperClient+Connection.swift', 'if self.pendingProtectedStart == session {  // Not after a disconnect.', 'if self.loginSession == session {')],
    # A late refusal cleared the login started since.
    'refusal': [('HelperClient.swift', ', self.loginSession == ended else', ' else')],
}
if without:
    for name, fix, was in BROKEN[without]:
        assert fix in files[name], (without, fix)
        files[name] = files[name].replace(fix, was)

source = '\n'.join(files.values())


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
    'func credentialsChanged(', 'var panelConnectionState:', 'var ownLoginProgressText:', 'var awaitsCode:', 'var isDisconnecting:',
    'var switchIsOn:', 'var loginStopped:', 'var stoppedLogin:', 'var protectsDrops:', 'func markHelperReachable()', 'func markHelperUnreachable()',
    'static func ownLoginError(', 'func clearOwnLoginError()', 'private func updateOwnLoginError(', 'func updateNetworkHeld(for',
    'func refreshStatus()', 'func applyState(', 'func egressRPC<Value>(', 'enum AskOutcome<Value>', 'func ask<Value>(',
    'func askDetailed<Value>(', 'private func helperTransportLost(',
    # HelperClient+Connection.swift
    'func watchLogin(', 'func noteLoginReachedGateway(', 'private var loginAwaitsEngine:', 'func loginStepFailed(', 'func retryLoginLater()',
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
harness = (root / 'core/scripts/LoginContinuityHarness.swift').read_text()
harness = harness.replace('/* TYPES */', types).replace('/* METHODS */', body)
output.mkdir(parents=True, exist_ok=True)
(output / 'Client.swift').write_text(harness)
for name in ('HelperClient+LoginContinuity.swift', 'HelperClient+DropProtection.swift'):
    (output / name).write_text(files[name])
