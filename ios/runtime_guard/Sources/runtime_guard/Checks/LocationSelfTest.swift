import CoreLocation
import Foundation
import ObjectiveC

/// Finds a hook on the location classes inside this process.
///
/// A tweak or an injected library that changes positions replaces
/// methods of the location classes. Two tests show it:
/// - a location made with known values must give the same values back;
/// - the code of each watched method must be in a system library.
///
/// The system never changes these values and never moves these methods,
/// so a clean device cannot fail the tests.
///
/// Limit: a hook on the location callbacks of the app, or a change
/// outside this process, is not found.
enum LocationSelfTest {
  private static let systemLibraryPart = "/System/Library/"

  static func isLocationClassHooked() -> Bool {
    hasChangedValues() || watchedMethods.contains { isReplaced($0.type, $0.selector) }
  }

  static func hasChangedValues() -> Bool {
    let coordinate = CLLocationCoordinate2D(latitude: 12.345678, longitude: -98.765432)
    let probe = CLLocation(
      coordinate: coordinate, altitude: 123.5, horizontalAccuracy: 7.5, verticalAccuracy: 9.5,
      course: 45.5, speed: 3.5, timestamp: Date(timeIntervalSince1970: 1_000_000))
    return probe.coordinate.latitude != coordinate.latitude
      || probe.coordinate.longitude != coordinate.longitude
      || probe.altitude != 123.5
      || probe.horizontalAccuracy != 7.5
      || probe.course != 45.5
      || probe.speed != 3.5
  }

  /// True when the code of the method is not in a system library. Code
  /// that belongs to no library at all is replaced code too: a system
  /// method always has an owner. A method that this system version does
  /// not have gives no signal.
  static func isReplaced(_ type: AnyClass, _ selector: Selector) -> Bool {
    guard let method = class_getInstanceMethod(type, selector) else { return false }
    guard let path = codeOwner(UnsafeRawPointer(method_getImplementation(method))) else { return true }
    return !isSystemLibrary(path)
  }

  /// A simulator has its system libraries below a longer path.
  static func isSystemLibrary(_ path: String) -> Bool {
    path.contains(systemLibraryPart)
  }

  /// The code of the watched methods. A method that this system version
  /// does not have is not in the list.
  static var watched: [(name: String, address: UnsafeRawPointer)] {
    watchedMethods.compactMap { type, selector in
      class_getInstanceMethod(type, selector)
        .map { (NSStringFromSelector(selector), UnsafeRawPointer(method_getImplementation($0))) }
    }
  }

  private static var watchedMethods: [(type: AnyClass, selector: Selector)] {
    var methods: [(type: AnyClass, selector: Selector)] = [
      (CLLocation.self, #selector(getter: CLLocation.coordinate)),
      (CLLocation.self, #selector(getter: CLLocation.altitude)),
      (CLLocation.self, #selector(getter: CLLocation.horizontalAccuracy)),
      (CLLocation.self, #selector(getter: CLLocation.speed)),
      (CLLocation.self, #selector(getter: CLLocation.course)),
      (CLLocation.self, #selector(getter: CLLocation.timestamp)),
      (CLLocationManager.self, #selector(getter: CLLocationManager.location)),
    ]
    if #available(iOS 15.0, *) {
      methods.append((CLLocation.self, #selector(getter: CLLocation.sourceInformation)))
    }
    return methods
  }
}
