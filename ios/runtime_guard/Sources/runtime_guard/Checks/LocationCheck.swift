import CoreLocation
import Foundation

/// Finds a simulated location in the last location that the system holds.
///
/// Many computer tools that change the location of an iPhone use the location
/// simulation service of the developer tools and get its mark. Developers
/// report tools that do not get it, so no mark is not proof. Two signals show
/// the service:
/// - the system mark for a location from software simulation (iOS 15+);
/// - the fixed values that such a location has when it does not move: no
///   altitude, no speed, no course, and an accuracy of exactly 5 meters. A
///   moving route on the simulator has a speed, so only the mark shows it.
///
/// A third signal, see `LocationSelfTest`, shows a tweak or an injected
/// library that replaces methods of the location classes.
///
/// A fourth signal is an option of the app: the system mark for a
/// location from an external accessory (iOS 15+). CarPlay and a satellite
/// receiver set it, so it is honest in most cases. A tool that sends
/// false positions as an accessory gets this mark and no other one.
///
/// The check never asks for a permission and never starts the location
/// service: the first two signals work only when the app already has a
/// location permission and the system holds a recent location.
///
/// Limits: a tool that gets no mark and gives one other value than the
/// fixed ones, a hook on the location callbacks of the app, a tweak in the
/// location process of the system and a hardware simulator are not found.
/// A location from Xcode also reports "detected". A location from CarPlay or an
/// external receiver gives a signal only when the app asks for it.
enum LocationCheck {
  private static let maximumAgeSeconds: TimeInterval = 5 * 60
  private static let simulatedHorizontalAccuracy: CLLocationAccuracy = 5

  /// The location service can answer late, and these reads wait for it. So
  /// they must not run on the main thread. A run loop is only necessary for
  /// the calls of a delegate, and this check has none.
  private static let queue = DispatchQueue(label: "runtime_guard.location", qos: .userInitiated)

  static func check(isAccessoryThreat: Bool) async -> CheckResultMessage {
    let (isPermitted, location) = await lastLocation()
    let hookSignals = LocationSelfTest.isLocationClassHooked() ? ["location_class_hooked"] : []
    guard isPermitted else { return withoutLocation(hookSignals, reason: "no_location_permission") }
    guard let location = location, -location.timestamp.timeIntervalSinceNow <= maximumAgeSeconds else {
      return withoutLocation(hookSignals, reason: "no_recent_location")
    }
    return verdict(.locationSpoofing, signals: hookSignals + signals(location, isAccessoryThreat: isAccessoryThreat))
  }

  private static func lastLocation() async -> (isPermitted: Bool, location: CLLocation?) {
    await withCheckedContinuation { continuation in
      queue.async {
        let manager = CLLocationManager()
        let isPermitted = isAuthorized(manager)
        continuation.resume(returning: (isPermitted, isPermitted ? manager.location : nil))
      }
    }
  }

  /// With no location to judge, only the signals that need none count.
  private static func withoutLocation(_ signals: [String], reason: String) -> CheckResultMessage {
    signals.isEmpty ? result(.locationSpoofing, .unknown, [reason]) : verdict(.locationSpoofing, signals: signals)
  }

  static func signals(_ location: CLLocation, isAccessoryThreat: Bool) -> [String] {
    var signals: [String] = []
    if #available(iOS 15.0, *), let source = location.sourceInformation {
      signals += sourceSignals(source, isAccessoryThreat: isAccessoryThreat)
    }
    if hasSimulatedValues(location) { signals.append("simulated_values") }
    return signals
  }

  /// The two source marks of the system are separate: a location can have
  /// none, one or both. A location that a test makes by hand does not keep
  /// the accessory mark, so this function takes the marks themselves.
  @available(iOS 15.0, *)
  static func sourceSignals(_ source: CLLocationSourceInformation, isAccessoryThreat: Bool) -> [String] {
    var signals: [String] = []
    if source.isSimulatedBySoftware { signals.append("simulated_location") }
    if isAccessoryThreat && source.isProducedByAccessory { signals.append("accessory_location") }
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
