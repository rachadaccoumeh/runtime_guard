import UIKit

/// Listeners for threats that are events, not a state that a scan can
/// read: screenshot, screen recording or mirroring, and clock change.
///
/// All methods run on the main thread.
final class LiveMonitor {
  private let emit: (CheckResultMessage) -> Void
  private let onClockChanged: () -> Void
  private var observers: [NSObjectProtocol] = []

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
  }

  private func observe(_ name: Notification.Name, _ handler: @escaping () -> Void) {
    observers.append(
      NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { _ in handler() })
  }

  private func reportCapture() {
    let captured = isScreenCaptured()
    emit(result(.screenRecording, captured ? .detected : .clean, captured ? ["screen_captured"] : []))
  }

  private func isScreenCaptured() -> Bool {
    let windowScenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
    if #available(iOS 17.0, *) {
      return windowScenes.contains { $0.traitCollection.sceneCaptureState == .active }
    }
    return windowScenes.contains { $0.screen.isCaptured }
  }
}
