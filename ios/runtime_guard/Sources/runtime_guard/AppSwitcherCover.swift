import UIKit

/// Covers each window of the app with a blur while it is not active. iOS takes the
/// picture for the app switcher after the app stops being active, so the
/// picture shows the blur.
///
/// The cover also shows for a short time when the user opens Control
/// Center or the notifications, and during a Face ID prompt: iOS makes the
/// app inactive then too.
final class AppSwitcherCover {
  static let shared = AppSwitcherCover()

  /// Who asked for the cover. An app can have more than one Flutter engine,
  /// and the end of one must not remove the cover that another one asked for.
  private var owners: Set<ObjectIdentifier> = []
  private var isObserving = false
  private var getsSceneNotices = false
  /// Weak, so that a window that the user closes takes its cover with it.
  private let covers = NSHashTable<UIView>.weakObjects()

  /// Called on the main thread, like each host call.
  func setEnabled(_ enabled: Bool, for owner: AnyObject) {
    if enabled {
      owners.insert(ObjectIdentifier(owner))
      observe()
    } else {
      owners.remove(ObjectIdentifier(owner))
      if owners.isEmpty { removeCovers { _ in true } }
    }
  }

  private func observe() {
    guard !isObserving else { return }
    isObserving = true
    let center = NotificationCenter.default
    // iOS 27 sends the scene notices also to an app with no scene life cycle.
    // The app notices are for a system that does not.
    for name in [UIScene.willDeactivateNotification, UIApplication.willResignActiveNotification] {
      center.addObserver(self, selector: #selector(show), name: name, object: nil)
    }
    for name in [UIScene.didActivateNotification, UIApplication.didBecomeActiveNotification] {
      center.addObserver(self, selector: #selector(hide), name: name, object: nil)
    }
  }

  @objc private func show(_ notice: Notification) {
    let windows = windows(of: notice)
    guard !owners.isEmpty else { return }
    for window in windows where !covers.allObjects.contains(where: { $0.superview === window }) {
      let cover = UIVisualEffectView(effect: UIBlurEffect(style: .systemThickMaterial))
      cover.frame = window.bounds
      cover.autoresizingMask = [.flexibleWidth, .flexibleHeight]
      window.addSubview(cover)
      covers.add(cover)
    }
  }

  @objc private func hide(_ notice: Notification) {
    let windows = windows(of: notice)
    // A window that the app took out of its scene gets no notice of its own.
    removeCovers { cover in windows.contains { $0 === cover.superview } || cover.window?.windowScene == nil }
  }

  /// The windows that become active or inactive. A scene notice is about
  /// the windows of its scene. An app notice is about all windows, but it
  /// does not tell which ones, so it counts only in an app that gets no
  /// scene notice: with two windows, the app is active while one of them
  /// is not.
  private func windows(of notice: Notification) -> [UIWindow] {
    if let scene = notice.object as? UIScene {
      getsSceneNotices = true
      return (scene as? UIWindowScene)?.windows ?? []
    }
    guard !getsSceneNotices else { return [] }
    return UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.flatMap(\.windows)
  }

  private func removeCovers(where matches: (UIView) -> Bool) {
    for cover in covers.allObjects where matches(cover) {
      cover.removeFromSuperview()
      covers.remove(cover)
    }
  }

  /// The covers that are on screen now. For tests.
  var coverCount: Int { covers.allObjects.count }
}
