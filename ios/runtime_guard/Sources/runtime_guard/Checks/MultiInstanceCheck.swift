import Foundation
import MachO

/// The app runs inside a host app that can run other apps with no install.
///
/// Such a host gives the app a home folder below its own folder. It also
/// loads the app as a library, so it changes the header of the program.
///
/// Limit: a host that gives a false home path and repairs the full header
/// is not found.
enum MultiInstanceCheck {
  static func check() -> CheckResultMessage {
    // A simulator and a Mac use other folders.
    if Runtime.isSimulator { return result(.multiInstance, .notSupported, ["simulator"]) }
    if Runtime.isOnMac { return result(.multiInstance, .notSupported, [Runtime.onMacReason]) }
    return verdict(
      isInsideOtherApp: isInsideOtherApp(NSHomeDirectory()), isLibrary: mainProgramHeader().flatMap(isLibrary))
  }

  /// Nil is a source that gave no answer.
  static func verdict(isInsideOtherApp: Bool?, isLibrary: Bool?) -> CheckResultMessage {
    var signals: [String] = []
    if isInsideOtherApp == true { signals.append("data_folder_inside_other_app") }
    if isLibrary == true { signals.append("main_program_is_library") }
    var unreadable: [String] = []
    if isInsideOtherApp == nil { unreadable.append("data_folder_unknown_form") }
    if isLibrary == nil { unreadable.append("main_program_unreadable") }
    return runtime_guard.verdict(.multiInstance, signals: signals, unreadable: unreadable)
  }

  /// The system gives `<volume>/Containers/Data/<kind>/<id>`. A host makes
  /// `<its own folder>/Data/Application/<id>`, so the end is the same and
  /// the full path decides. The volume is not compared, because a device
  /// of a company can have more than one.
  ///
  /// Nil for each other form: an app can set its own home folder.
  static func isInsideOtherApp(_ homePath: String) -> Bool? {
    let folders = homePath.split(separator: "/")
    guard let root = folders.firstIndex(of: "Containers") else { return nil }
    let path = folders[(root + 1)...]
    if path.count == 3, path.first == "Data" { return false }
    return path.count > 3 && path.suffix(3).starts(with: ["Data", "Application"]) ? true : nil
  }

  /// The header of the loaded program of the app. The first image can be
  /// the host, so the path decides.
  static func mainProgramHeader() -> UnsafeRawPointer? {
    guard let program = Bundle.main.executablePath.map(HookCheck.withoutPrivatePrefix) else { return nil }
    let index = (0..<_dyld_image_count()).first { index in
      _dyld_get_image_name(index).map { HookCheck.withoutPrivatePrefix(String(cString: $0)) } == program
    }
    return index.flatMap { _dyld_get_image_header($0) }.map { UnsafeRawPointer($0) }
  }

  /// True when the file type is not a program, or when the header has the
  /// identifier of a library. A linker never writes this identifier into a
  /// program. Nil when the header cannot be read.
  ///
  /// A host also makes the empty first segment smaller. That is no sign
  /// here, because a linker option of an honest app does the same.
  static func isLibrary(_ start: UnsafeRawPointer) -> Bool? {
    let header = start.load(as: mach_header_64.self)
    guard header.magic == MH_MAGIC_64 else { return nil }
    if header.filetype != UInt32(MH_EXECUTE) { return true }
    var offset = MemoryLayout<mach_header_64>.size
    let end = offset + Int(header.sizeofcmds)
    let commandSize = MemoryLayout<load_command>.size
    for _ in 0..<header.ncmds {
      guard offset + commandSize <= end else { return nil }
      let command = start.load(fromByteOffset: offset, as: load_command.self)
      if command.cmd == UInt32(LC_ID_DYLIB) { return true }
      guard Int(command.cmdsize) >= commandSize, offset + Int(command.cmdsize) <= end else { return nil }
      offset += Int(command.cmdsize)
    }
    return false
  }
}
