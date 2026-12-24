import CFNetwork
import Foundation
import Network
import NetworkExtension

/// Proxy, VPN and Wi-Fi security of the active network.
enum NetworkCheck {
  /// Interface name starts that tunnels use.
  private static let tunnelInterfacePrefixes = ["utun", "ipsec", "ppp", "tap", "tun"]

  /// A heuristic: the system has no interface that reports a VPN. It
  /// looks for a tunnel interface in the proxy settings of the system.
  ///
  /// Limits: some VPNs leave no such entry, and some system services
  /// that are not a VPN add one.
  static func vpn() -> CheckResultMessage {
    guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else {
      return result(.systemVPN, .unknown, ["proxy_settings_unavailable"])
    }
    let scoped = settings["__SCOPED__"] as? [String: Any] ?? [:]
    let hasTunnel = scoped.keys.contains { name in tunnelInterfacePrefixes.contains(where: name.hasPrefix) }
    return verdict(.systemVPN, signals: hasTunnel ? ["tunnel_interface"] : [])
  }

  /// Limit: a transparent proxy and a proxy inside a VPN are not visible.
  static func proxy() -> CheckResultMessage {
    guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else {
      return result(.proxy, .unknown, ["proxy_settings_unavailable"])
    }
    return verdict(.proxy, signals: proxySignals(settings))
  }

  static func proxySignals(_ settings: [String: Any]) -> [String] {
    var signals: [String] = []
    if isOn(settings[kCFNetworkProxiesHTTPEnable as String]) { signals.append("http_proxy") }
    // A VPN app can set these two alone. Their constants exist only on macOS.
    if isOn(settings["HTTPSEnable"]) { signals.append("https_proxy") }
    if isOn(settings["SOCKSEnable"]) { signals.append("socks_proxy") }
    if isOn(settings[kCFNetworkProxiesProxyAutoConfigEnable as String]) { signals.append("automatic_proxy") }
    return signals
  }

  /// The system gives the Wi-Fi details only to an app that has the
  /// "Access Wi-Fi Information" capability and one more condition, for
  /// example precise location permission. Without them the result is
  /// "unknown".
  static func wifi() async -> CheckResultMessage {
    guard #available(iOS 15.0, *) else { return result(.unsecureWifi, .notSupported, ["needs_ios_15"]) }
    // A device that is not on Wi-Fi has no unsecure Wi-Fi.
    if await !isOnWifi() { return result(.unsecureWifi, .clean) }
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

  /// Reads the current network path one time.
  private static func isOnWifi() async -> Bool {
    await withCheckedContinuation { continuation in
      let monitor = NWPathMonitor()
      monitor.pathUpdateHandler = { path in
        // The handler can run again after cancel(). Only the first call resumes.
        guard monitor.pathUpdateHandler != nil else { return }
        monitor.pathUpdateHandler = nil
        monitor.cancel()
        continuation.resume(returning: path.usesInterfaceType(.wifi))
      }
      monitor.start(queue: DispatchQueue(label: "runtime_guard.network_path"))
    }
  }

  private static func isOn(_ value: Any?) -> Bool {
    (value as? NSNumber)?.intValue == 1
  }
}
