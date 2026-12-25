import Flutter
import UIKit

/// Connects the Dart API to the native checks and listeners.
public class RuntimeGuardPlugin: NSObject, FlutterPlugin, RuntimeGuardHostApi {
  private let flutterApi: RuntimeGuardFlutterApi
  private var lastConfig: NativeConfigMessage?
  /// Goes up at each stop. A live check that started before it must not send
  /// its result to a new configuration. Only the main thread uses it.
  private var monitorRun = 0
  /// The time check uses the Keychain, so it runs off the main thread. One
  /// at a time: an older result must not come after a newer one.
  private let timeQueue = DispatchQueue(label: "dev.runtimeguard.time", qos: .userInitiated)
  private lazy var liveMonitor = LiveMonitor(
    emit: { [weak self] in self?.send($0) },
    onClockChanged: { [weak self] in self?.recheckTime() })

  init(messenger: FlutterBinaryMessenger) {
    flutterApi = RuntimeGuardFlutterApi(binaryMessenger: messenger)
  }

  public static func register(with registrar: FlutterPluginRegistrar) {
    let instance = RuntimeGuardPlugin(messenger: registrar.messenger())
    RuntimeGuardHostApiSetup.setUp(binaryMessenger: registrar.messenger(), api: instance)
    // Without this, detachFromEngine does not run.
    registrar.publish(instance)
  }

  /// A native app can go on after its Flutter engine ends. Then nothing can
  /// remove the cover or stop the listeners any more.
  public func detachFromEngine(for registrar: FlutterPluginRegistrar) {
    RuntimeGuardHostApiSetup.setUp(binaryMessenger: registrar.messenger(), api: nil)
    monitorRun += 1
    liveMonitor.stop()
    AppSwitcherCover.shared.setEnabled(false, for: self)
  }

  /// On the main actor, because the clock listener reads `lastConfig` there.
  @MainActor
  func runChecks(threats: [Threat], config: NativeConfigMessage) async throws -> [CheckResultMessage] {
    // Only the clock listener reads it. A check of its own (RuntimeGuardSecrets) must not replace it.
    if threats.contains(.timeSpoofing) { lastConfig = config }
    // A second call changes nothing.
    if config.iosDenyDebugger { DebugCheck.denyAttach() }
    // The checks read files and system state, so they run off the main thread.
    return await Task.detached(priority: .userInitiated) {
      var results: [CheckResultMessage] = []
      for threat in threats {
        results.append(await CheckRegistry.run(threat, config: config))
      }
      return results
    }.value
  }

  func startMonitoring(threats: [Threat]) throws {
    liveMonitor.start(threats: Set(threats))
  }

  func stopMonitoring() throws {
    monitorRun += 1
    liveMonitor.stop()
  }

  /// Takes the time at once, and writes it off the main thread.
  func setTrustedTime(serverEpochMilliseconds: Int64) throws {
    TimeCheck.setTrustedTime(serverEpochMilliseconds: serverEpochMilliseconds)
    timeQueue.async { TimeCheck.saveTrustedTime() }
  }

  // iOS has no public API for these three protections.

  func setScreenCaptureBlocked(blocked: Bool) throws -> Bool { false }

  func setOverlayWindowsBlocked(blocked: Bool) throws -> Bool { false }

  func setScreenControlBlocked(blocked: Bool) throws -> Bool { false }

  func setAppSwitcherCovered(covered: Bool) throws -> Bool {
    AppSwitcherCover.shared.setEnabled(covered, for: self)
    return true
  }

  func copySensitive(text: String, expiryMilliseconds: Int64) throws -> Bool {
    UIPasteboard.general.setItems(
      [["public.utf8-plain-text": text]],
      options: [
        .localOnly: true,
        .expirationDate: Date(timeIntervalSinceNow: Double(expiryMilliseconds) / 1000),
      ])
    return true
  }

  func resetDeviceBinding() async throws {
    try await Task.detached(priority: .userInitiated) {
      // Both run, also when the first one fails.
      let deviceId = Result { try DeviceIdCheck.reset() }
      try DeviceBindingCheck.reset()
      try deviceId.get()
    }.value
  }

  func installSource() async throws -> InstallSourceMessage {
    await Task.detached(priority: .userInitiated) { await InstallSourceReader.read() }.value
  }

  func deviceId(existingId: String?) async throws -> DeviceIdMessage {
    await Task.detached(priority: .userInitiated) { DeviceIdReader.read(existingId: existingId) }.value
  }

  /// iOS shows an app no other app.
  func installedApp(packageName: String) async throws -> InstalledAppMessage? { nil }

  func appSigners() async throws -> [String] {
    await Task.detached(priority: .userInitiated) { AppIdentity.appIdentifierPrefix().map { [$0] } ?? [] }.value
  }

  func closeApp() throws {
    exit(0)
  }

  private func recheckTime() {
    guard let config = lastConfig else { return }
    let run = monitorRun
    timeQueue.async { [weak self] in
      let result = TimeCheck.check(config: config)
      DispatchQueue.main.async {
        guard let self, self.monitorRun == run else { return }
        self.send(result)
      }
    }
  }

  private func send(_ result: CheckResultMessage) {
    Task { @MainActor in
      try? await flutterApi.onResult(result: result)
    }
  }
}
