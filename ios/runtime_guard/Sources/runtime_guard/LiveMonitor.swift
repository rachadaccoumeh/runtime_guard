import UIKit

/// Listeners for threats that are events, not a state that a scan can
/// read: screenshot, screen recording or mirroring, and clock change.
///
/// All methods run on the main thread.
final class LiveMonitor {
  private let emit: (CheckResultMessage) -> Void
  private let onClockChanged: () -> Void
  private var observers: [NSObjectProtocol] = []
  private var traitRegistrations: [(scene: UIWindowScene, registration: Any)] = []
  private var lastCaptureState: CheckState?

  init(emit: @escaping (CheckResultMessage) -> Void, onClockChanged: @escaping () -> Void) {
    self.emit = emit
    self.onClockChanged = onClockChanged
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
      reportCapture()
    }
    if threats.contains(.timeSpoofing) {
      observe(.NSSystemClockDidChange) { [weak self] in self?.onClockChanged() }
    }
    if threats.contains(.ongoingCall) {
      emit(result(.ongoingCall, .notSupported, ["not_available"]))
    }
  }

  func stop() {
    observers.forEach(NotificationCenter.default.removeObserver)
    observers = []
    onMainActor { self.removeSceneObservers() }
    lastCaptureState = nil
  }

  /// All methods of this class run on the main thread, so the main actor
  /// is already the current one.
  private func onMainActor(_ work: @MainActor () -> Void) {
    MainActor.assumeIsolated(work)
  }

  @MainActor
  private func removeSceneObservers() {
    if #available(iOS 17.0, *) {
      for entry in traitRegistrations {
        if let registration = entry.registration as? UITraitChangeRegistration {
          entry.scene.unregisterForTraitChanges(registration)
        }
      }
    }
    traitRegistrations = []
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
    observers.append(
      NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { _ in handler() })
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
    let scenes = windowScenes()
    guard !scenes.isEmpty else { return nil }
    if #available(iOS 17.0, *) {
      return scenes.contains { $0.traitCollection.sceneCaptureState == .active }
    }
    return scenes.contains { $0.screen.isCaptured }
  }
}
