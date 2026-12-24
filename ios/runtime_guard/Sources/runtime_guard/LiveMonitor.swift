import CallKit
import UIKit

/// Listeners for threats that are events, not a state that a scan can
/// read: screenshot, screen recording or mirroring, ongoing call and
/// clock change.
///
/// All methods run on the main thread. Only the deinit can run on another one.
final class LiveMonitor {
  private typealias TraitRegistration = (scene: UIWindowScene, registration: Any)

  private let emit: (CheckResultMessage) -> Void
  private let onClockChanged: () -> Void
  /// Readable for tests.
  private(set) var observers: [NSObjectProtocol] = []
  private var traitRegistrations: [TraitRegistration] = []
  private var lastCaptureState: CheckState?
  private var callObserver: CXCallObserver?
  private var callDelegate: CallDelegate?
  private var lastCallState: Bool?

  init(emit: @escaping (CheckResultMessage) -> Void, onClockChanged: @escaping () -> Void) {
    self.emit = emit
    self.onClockChanged = onClockChanged
  }

  deinit {
    observers.forEach(NotificationCenter.default.removeObserver)
    // A check that still runs can keep the last reference, so this can be
    // another thread. UIKit needs the main thread.
    let registrations = traitRegistrations
    guard !registrations.isEmpty else { return }
    DispatchQueue.main.async { Self.unregister(registrations) }
  }

  func start(threats: Set<Threat>) {
    stop()
    if threats.contains(.screenshot) {
      observe(UIApplication.userDidTakeScreenshotNotification) { [weak self] in
        self?.emit(result(.screenshot, .detected, ["screenshot_taken"]))
      }
    }
    if threats.contains(.screenRecording) {
      observe(UIScreen.capturedDidChangeNotification) { [weak self] in self?.reportCapture() }
      onMainActor { self.observeSceneCaptureState() }
      // A scene that connects later gets its own observer.
      observe(UIScene.didActivateNotification) { [weak self] in
        guard let self = self else { return }
        self.onMainActor { self.observeSceneCaptureState() }
        self.reportCapture()
      }
      // A closed window must not stay in memory.
      observe(UIScene.didDisconnectNotification) { [weak self] scene in
        self?.traitRegistrations.removeAll { $0.scene === scene }
      }
      reportCapture()
    }
    if threats.contains(.timeSpoofing) {
      observe(.NSSystemClockDidChange) { [weak self] in self?.onClockChanged() }
    }
    if threats.contains(.ongoingCall) {
      // The observer needs no permission. It also sees calls of other apps
      // that use the system call screen.
      let delegate = CallDelegate { [weak self] in self?.reportCall() }
      let observer = CXCallObserver()
      observer.setDelegate(delegate, queue: .main)
      callDelegate = delegate
      callObserver = observer
      // The system can leave out a change while it suspends the app.
      observe(UIApplication.didBecomeActiveNotification) { [weak self] in self?.reportCall() }
      reportCall()
    }
  }

  func stop() {
    observers.forEach(NotificationCenter.default.removeObserver)
    observers = []
    onMainActor { Self.unregister(self.traitRegistrations) }
    traitRegistrations = []
    lastCaptureState = nil
    callObserver = nil
    callDelegate = nil
    lastCallState = nil
  }

  /// All methods of this class run on the main thread, so the main actor
  /// is already the current one.
  private func onMainActor(_ work: @MainActor () -> Void) {
    MainActor.assumeIsolated(work)
  }

  @MainActor
  private static func unregister(_ registrations: [TraitRegistration]) {
    guard #available(iOS 17.0, *) else { return }
    for entry in registrations {
      if let registration = entry.registration as? UITraitChangeRegistration {
        entry.scene.unregisterForTraitChanges(registration)
      }
    }
  }

  /// From iOS 17 the capture state is a trait of each window scene.
  @MainActor
  private func observeSceneCaptureState() {
    guard #available(iOS 17.0, *) else { return }
    for scene in windowScenes() where !traitRegistrations.contains(where: { $0.scene === scene }) {
      let registration = scene.registerForTraitChanges([UITraitSceneCaptureState.self]) {
        [weak self] (_: UIWindowScene, _: UITraitCollection) in
        self?.reportCapture()
      }
      traitRegistrations.append((scene, registration))
    }
  }

  private func windowScenes() -> [UIWindowScene] {
    UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
  }

  private func observe(_ name: Notification.Name, _ handler: @escaping () -> Void) {
    observe(name) { (_: AnyObject?) in handler() }
  }

  /// [handler] gets the object that sent the notification.
  private func observe(_ name: Notification.Name, _ handler: @escaping (AnyObject?) -> Void) {
    observers.append(
      NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) {
        handler($0.object as AnyObject?)
      })
  }

  /// Reports a change of the capture state. Several observers can report
  /// the same change, so an equal state is sent one time only.
  private func reportCapture() {
    let message: CheckResultMessage
    switch isScreenCaptured() {
    case .some(true): message = result(.screenRecording, .detected, ["screen_captured"])
    case .some(false): message = result(.screenRecording, .clean)
    case .none: message = result(.screenRecording, .unknown, ["no_window_scene"])
    }
    guard message.state != lastCaptureState else { return }
    lastCaptureState = message.state
    emit(message)
  }

  /// Returns nil when no window scene exists yet, so the state is not known.
  private func isScreenCaptured() -> Bool? {
    let all = windowScenes()
    guard !all.isEmpty else { return nil }
    // A window in the background can keep an old state.
    let visible = all.filter { $0.activationState == .foregroundActive || $0.activationState == .foregroundInactive }
    let scenes = visible.isEmpty ? all : visible
    return scenes.contains { scene in
      if #available(iOS 17.0, *) {
        let state = scene.traitCollection.sceneCaptureState
        // An unspecified state says nothing, so the screen gives the answer.
        if state != .unspecified { return state == .active }
      }
      return scene.screen.isCaptured
    }
  }

  /// Reports the call state when it changes.
  private func reportCall() {
    let inCall = callObserver?.calls.contains { !$0.hasEnded } ?? false
    guard inCall != lastCallState else { return }
    lastCallState = inCall
    emit(inCall ? result(.ongoingCall, .detected, ["call_active"]) : result(.ongoingCall, .clean))
  }
}

/// The system keeps only a weak reference to the delegate of a call observer.
private final class CallDelegate: NSObject, CXCallObserverDelegate {
  private let onChange: () -> Void

  init(onChange: @escaping () -> Void) {
    self.onChange = onChange
  }

  func callObserver(_ callObserver: CXCallObserver, callChanged call: CXCall) {
    onChange()
  }
}
