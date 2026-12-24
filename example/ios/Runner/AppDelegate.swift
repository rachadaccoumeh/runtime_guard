import CoreLocation
import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private let locationReader = LocationReader()

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    let channel = FlutterMethodChannel(
      name: "runtime_guard_example/location",
      binaryMessenger: engineBridge.applicationRegistrar.messenger()
    )
    channel.setMethodCallHandler { [locationReader] call, result in
      if call.method == "read" {
        locationReader.read(result)
      } else {
        result(FlutterMethodNotImplemented)
      }
    }
  }
}

/// The example reads one location, as an app with a check-in does. The
/// package itself never asks for a permission and never requests a
/// location: that is the work of the app.
final class LocationReader: NSObject, CLLocationManagerDelegate {
  private let manager = CLLocationManager()
  private var pendingReply: FlutterResult?

  override init() {
    super.init()
    manager.delegate = self
  }

  func read(_ result: @escaping FlutterResult) {
    guard pendingReply == nil else { return result("A location read is in progress.") }
    pendingReply = result
    continueRead(status: CLLocationManager.authorizationStatus())
  }

  func locationManager(_ manager: CLLocationManager, didChangeAuthorization status: CLAuthorizationStatus) {
    // The system also calls this when the manager is made: then no read waits.
    if pendingReply != nil, status != .notDetermined { continueRead(status: status) }
  }

  func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
    guard let location = locations.last else { return }
    reply(
      String(
        format: "%.5f, %.5f (accuracy %.0f m, delegate: %@, stored: %@)",
        location.coordinate.latitude, location.coordinate.longitude, location.horizontalAccuracy,
        mark(of: location), mark(of: CLLocationManager().location)))
  }

  func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
    reply("No location: \(error.localizedDescription)")
  }

  private func continueRead(status: CLAuthorizationStatus) {
    switch status {
    case .notDetermined: manager.requestWhenInUseAuthorization()
    case .authorizedWhenInUse, .authorizedAlways: manager.requestLocation()
    default: reply("The location permission is off.")
    }
  }

  /// The package reads the stored location of a new manager, and an app reads
  /// the location of the delegate. The marks of the two can be different.
  private func mark(of location: CLLocation?) -> String {
    guard let location else { return "no location" }
    guard #available(iOS 15.0, *), let source = location.sourceInformation else { return "no source information" }
    return source.isSimulatedBySoftware ? "simulated" : "not simulated"
  }

  private func reply(_ text: String) {
    pendingReply?(text)
    pendingReply = nil
  }
}
