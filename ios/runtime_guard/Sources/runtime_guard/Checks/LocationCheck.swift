import CoreLocation
import Foundation

/// Finds a simulated location in the last location that the system holds.
///
/// Computer tools that change the location of an iPhone use the location
/// simulation service of the developer tools. Two signals show it:
/// - the system mark for a location from software simulation (iOS 15+);
/// - the fixed values that such a location has, because the service
///   sends only the position: no altitude, no speed, no course, and an
///   accuracy of exactly 5 meters.
///
/// A third signal, see `LocationSelfTest`, shows a tweak or an injected
/// library that replaces methods of the location classes.
///
/// The check never asks for a permission and never starts the location
/// service: the first two signals work only when the app already has a
/// location permission and the system holds a recent location.
///
/// Limits: a tool that adds false altitude and speed values, a hook on
/// the location callbacks of the app and a hardware simulator are not
/// found. A location
/// from Xcode also reports "detected". A location from CarPlay or an
/// external receiver is not a threat and gives no signal.
enum LocationCheck {
  private static let maximumAgeSeconds: TimeInterval = 5 * 60
  private static let simulatedHorizontalAccuracy: CLLocationAccuracy = 5

  static func check() async -> CheckResultMessage {
    // A location manager must be made on a thread that has a run loop.
    let (isPermitted, location): (Bool, CLLocation?) = await MainActor.run {
      let manager = CLLocationManager()
      let isPermitted = isAuthorized(manager)
      return (isPermitted, isPermitted ? manager.location : nil)
    }
    let hookSignals = LocationSelfTest.isLocationClassHooked() ? ["location_class_hooked"] : []
    guard isPermitted else { return withoutLocation(hookSignals, reason: "no_location_permission") }
    guard let location = location, -location.timestamp.timeIntervalSinceNow <= maximumAgeSeconds else {
      return withoutLocation(hookSignals, reason: "no_recent_location")
    }
    return verdict(.locationSpoofing, signals: hookSignals + signals(location))
  }

  /// With no location to judge, only the signals that need none count.
  private static func withoutLocation(_ signals: [String], reason: String) -> CheckResultMessage {
    signals.isEmpty ? result(.locationSpoofing, .unknown, [reason]) : verdict(.locationSpoofing, signals: signals)
  }

  static func signals(_ location: CLLocation) -> [String] {
    var signals: [String] = []
    if #available(iOS 15.0, *), location.sourceInformation?.isSimulatedBySoftware == true {
      signals.append("simulated_location")
    }
    if hasSimulatedValues(location) { signals.append("simulated_values") }
    return signals
  }

  /// A real satellite location with this accuracy also has an altitude.
  static func hasSimulatedValues(_ location: CLLocation) -> Bool {
    location.horizontalAccuracy == simulatedHorizontalAccuracy
      && location.altitude == 0
      && location.verticalAccuracy < 0
      && location.speed < 0
      && location.course < 0
  }

  private static func isAuthorized(_ manager: CLLocationManager) -> Bool {
    let status: CLAuthorizationStatus
    if #available(iOS 14.0, *) {
      status = manager.authorizationStatus
    } else {
      status = CLLocationManager.authorizationStatus()
    }
    return status == .authorizedWhenInUse || status == .authorizedAlways
  }
}
