import Foundation

/// Finds the developer disk image of a computer on this device.
///
/// A computer mounts this image before it can debug an app or simulate a
/// location. A restart of the device removes it. The check does not read
/// the Developer Mode setting: the system has no public value for it.
///
/// Limit: a developer or a tester has this image for an honest reason.
enum DeveloperImageCheck {
  /// Where the system mounts the image: iOS 17 and later, then earlier versions.
  private static let mountPoints = ["/System/Developer", "/Developer"]

  /// Folders that exist at a mount point only while the image is mounted.
  private static let imageFolders = ["usr", "Library"]

  enum PathState {
    case present, absent, unreadable
  }

  static func check() -> CheckResultMessage {
    // A simulator and an app on a Mac use the files of the Mac, so they give no device result.
    if Runtime.isSimulator { return result(.devMode, .notSupported, ["simulator"]) }
    if Runtime.isOnMac { return result(.devMode, .notSupported, [Runtime.onMacReason]) }
    let paths = mountPoints.flatMap { mountPoint in imageFolders.map { "\(mountPoint)/\($0)" } }
    return verdict(paths.map(pathState))
  }

  static func verdict(_ states: [PathState]) -> CheckResultMessage {
    runtime_guard.verdict(
      .devMode,
      signals: states.contains(.present) ? ["developer_image_mounted"] : [],
      unreadable: states.contains(.unreadable) ? ["developer_image_unreadable"] : []
    )
  }

  /// A path that the system refuses to show is not "absent".
  static func pathState(_ path: String) -> PathState {
    if access(path, F_OK) == 0 { return .present }
    return errno == ENOENT ? .absent : .unreadable
  }
}
