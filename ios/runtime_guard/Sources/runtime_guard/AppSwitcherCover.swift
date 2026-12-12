import UIKit

/// Covers the app with a blur while it is not active. iOS takes the
/// picture for the app switcher after the app stops being active, so the
/// picture shows the blur.
///
/// The cover also shows for a short time when the user opens Control
/// Center or the notifications, and during a Face ID prompt: iOS makes the
/// app inactive then too.
final class AppSwitcherCover {
  static let shared = AppSwitcherCover()

  private var isEnabled = false
  private var isObserving = false
  private var covers: [UIView] = []

  /// Called on the main thread, like each host call.
  func setEnabled(_ enabled: Bool) {
    isEnabled = enabled
    if enabled { observe() } else { hide() }
  }

  private func observe() {
    guard !isObserving else { return }
    isObserving = true
    let center = NotificationCenter.default
    // An app with scenes gets the scene notices, an app with no scenes the app notices.
    for name in [UIScene.willDeactivateNotification, UIApplication.willResignActiveNotification] {
      center.addObserver(self, selector: #selector(show), name: name, object: nil)
    }
    for name in [UIScene.didActivateNotification, UIApplication.didBecomeActiveNotification] {
      center.addObserver(self, selector: #selector(hide), name: name, object: nil)
    }
  }

  @objc func show() {
    guard isEnabled, covers.isEmpty else { return }
    for window in UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).flatMap(\.windows) {
      let cover = UIVisualEffectView(effect: UIBlurEffect(style: .systemThickMaterial))
      cover.frame = window.bounds
      cover.autoresizingMask = [.flexibleWidth, .flexibleHeight]
      window.addSubview(cover)
      covers.append(cover)
    }
  }

  @objc func hide() {
    covers.forEach { $0.removeFromSuperview() }
    covers.removeAll()
  }

  /// The covers that are on screen now. For tests.
  var coverCount: Int { covers.count }
}
