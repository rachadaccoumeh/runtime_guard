import 'dart:js_interop';

/// The name of a storage item of this app. Two apps can be in two folders of one web
/// site. `Uri.base` is the address of the open page, which can change with each page of
/// the app.
String pageKey(String name) => 'runtime_guard_$name:${Uri.parse(baseAddress).resolve('.').path}';

/// Reads the value [name] of this app from the storage that all its tabs share.
/// Null when there is none, and in a browser with the storage turned off.
String? readPageValue(String name) {
  try {
    return _storage.getItem(pageKey(name));
  } on Object {
    return null;
  }
}

/// Saves the value [name]. It throws when the storage is full or turned off.
void writePageValue(String name, String value) => _storage.setItem(pageKey(name), value);

/// True when the browser refuses its storage to this page. It uses one setting for
/// `localStorage` and for the databases.
bool get isPageStorageOff {
  try {
    // A release build leaves out a read whose value nobody uses, so this is a call.
    _storage.getItem('');
    return false;
  } on Object {
    return true;
  }
}

/// The `<base href>` of the app as a full address.
@JS('document.baseURI')
external String get baseAddress;

@JS('localStorage')
external _Storage get _storage;

extension type _Storage(JSObject _) implements JSObject {
  external String? getItem(String key);
  external void setItem(String key, String value);
}
