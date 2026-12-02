import CFNetwork
import Foundation
import NetworkExtension

/// Proxy and Wi-Fi security of the active network.
enum NetworkCheck {
  /// Limit: a transparent proxy and a proxy inside a VPN are not visible.
  static func proxy() -> CheckResultMessage {
    guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else {
      return result(.proxy, .unknown, ["proxy_settings_unavailable"])
    }
    var signals: [String] = []
    if isOn(settings[kCFNetworkProxiesHTTPEnable as String]) { signals.append("http_proxy") }
    if isOn(settings[kCFNetworkProxiesProxyAutoConfigEnable as String]) { signals.append("automatic_proxy") }
    return verdict(.proxy, signals: signals)
  }

  /// The system gives the Wi-Fi details only to an app that has the
  /// "Access Wi-Fi Information" capability and one more condition, for
  /// example precise location permission. Without them the result is
  /// "unknown".
  static func wifi() async -> CheckResultMessage {
    guard #available(iOS 15.0, *) else { return result(.unsecureWifi, .notSupported, ["needs_ios_15"]) }
    guard let network = await NEHotspotNetwork.fetchCurrent() else {
      return result(.unsecureWifi, .unknown, ["wifi_details_unavailable"])
    }
    switch network.securityType {
    case .open: return result(.unsecureWifi, .detected, ["open_network"])
    case .WEP: return result(.unsecureWifi, .detected, ["wep_network"])
    case .personal, .enterprise: return result(.unsecureWifi, .clean)
    case .unknown: return result(.unsecureWifi, .unknown, ["security_type_unavailable"])
    @unknown default: return result(.unsecureWifi, .unknown, ["security_type_unavailable"])
    }
  }

  private static func isOn(_ value: Any?) -> Bool {
    (value as? NSNumber)?.intValue == 1
  }
}
