import Foundation

/// The gateway's extra question besides the password (DESIGN.md §126): the
/// panel and the approval bubble read it only when the engine reports one,
/// and hand the user's answer straight back. Nothing is kept here.
extension HelperClient {
    private static let challengeFallback = "网关要求再输入一项验证，例如动态口令或短信验证码。"

    /// Keep the shared challenge UI state aligned with the Helper's status.
    /// Shown strictly on demand: a normal login never activates this state.
    func syncLoginChallenge(state: State, detail: String) {
        guard !AppRole.isSettings else { return }
        let signal = ApprovalPromptTracker.ownLoginSignal(detail)
        let active = state != .disconnected && state != .connected && !gatewayTrustFailed && signal == .challenge
        if active {
            if !loginChallengePending {
                loginChallengePending = true
                loginChallengeSince = Date()
                loginChallengeQuestion = nil
                loginChallengeSubmitting = false
                loginChallengeError = nil
                if ApprovalPrompt.screenIsLocked {
                    Notifier.shared.notifyChallengeRequired()
                }
                loadLoginChallengeQuestion()
            } else if loginChallengeQuestion == nil {
                loadLoginChallengeQuestion()
            }
            return
        }
        if state == .disconnected || state == .connected || gatewayTrustFailed || signal != .ownLogin {
            clearLoginChallenge()
        }
    }

    func clearLoginChallenge() {
        loginChallengeGeneration &+= 1
        if loginChallengePending { loginChallengePending = false }
        if loginChallengeQuestion != nil { loginChallengeQuestion = nil }
        if loginChallengeSubmitting { loginChallengeSubmitting = false }
        if loginChallengeError != nil { loginChallengeError = nil }
        if loginChallengeSince != nil { loginChallengeSince = nil }
    }

    /// Submit the user's one-time answer once from either the panel or the
    /// floating bubble. The answer is never persisted or logged.
    func submitLoginChallenge(_ code: String, completion: @escaping (Bool) -> Void) {
        let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !AppRole.isSettings, loginChallengePending, !loginChallengeSubmitting, !trimmed.isEmpty else {
            completion(false)
            return
        }
        loginChallengeSubmitting = true
        loginChallengeError = nil
        let generation = loginChallengeGeneration
        answerLoginChallenge(trimmed) { [weak self] sent in
            completion(sent)
            guard let self, self.loginChallengeGeneration == generation else { return }
            if sent {
                self.clearLoginChallenge()
            } else {
                self.loginChallengeSubmitting = false
                self.loginChallengeError = "验证码未能提交，可能已超时，请重新连接再试"
            }
        }
    }

    private func loadLoginChallengeQuestion() {
        loginChallengeGeneration &+= 1
        let generation = loginChallengeGeneration
        egressRPC({ proxy, done in
            proxy.getLoginChallenge { pending, question in done((pending, question)) }
        }) { [weak self] (result: (Bool, String)?) in
            guard let self, self.loginChallengeGeneration == generation, self.loginChallengePending else { return }
            guard let result else {
                self.loginChallengeQuestion = Self.challengeFallback
                return
            }
            if !result.0 {
                self.clearLoginChallenge()
                return
            }
            let text = result.1.trimmingCharacters(in: .whitespacesAndNewlines)
            self.loginChallengeQuestion = text.isEmpty ? Self.challengeFallback : text
        }
    }

    /// True when the answer went to the waiting login.
    private func answerLoginChallenge(_ code: String, completion: @escaping (Bool) -> Void) {
        egressRPC({ proxy, done in
            proxy.answerLoginChallenge(code) { done($0) }
        }) { (sent: Bool?) in
            completion(sent ?? false)
        }
    }
}
