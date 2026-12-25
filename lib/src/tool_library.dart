/// The most names in one result. The names of libraries show which programs a person has.
const int maxNames = 10;

/// True when [name] is a file name of Frida, a tool that changes a running app:
/// `frida-agent` or `frida-gadget`, also with `lib` before it and with a version or a
/// processor behind it.
///
/// A tool with another name passes. A name that only contains such a word is no sign.
bool isToolLibrary(String name) =>
    RegExp(r'^(lib)?frida-?(agent|gadget)(-[a-z0-9_.-]+)?\.(dll|dylib|so)$', caseSensitive: false).hasMatch(name);
