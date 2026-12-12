import Foundation
import Security

/// Runtime readiness check for macOS `com.apple.developer.persistent-content-capture`
/// on `dev.pairling.automation` (submitted to Apple under Request ID `4PZ45322P3`).
/// Once Apple approves the entitlement and the signed build includes it, screen
/// capture avoids repeated macOS consent interruption prompts for paired phones.
enum PersistentCaptureReadiness {
    static let entitlementKey = "com.apple.developer.persistent-content-capture"
    static let appleRequestID = "4PZ45322P3"

    static var isEntitledInCurrentProcess: Bool {
        guard let task = SecTaskCreateFromSelf(nil) else { return false }
        let value = SecTaskCopyValueForEntitlement(task, entitlementKey as CFString, nil)
        return (value as? Bool) == true
    }
}
