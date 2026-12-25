import 'dart:async';

/// The clipboard of one desktop system. It removes the last sensitive text of
/// this app after its time, and never a text that came later.
///
/// The number is the count of changes that the system keeps for its clipboard. No
/// Flutter import, so that tool/soak can compile it.
abstract class SensitiveClipboard {
  int? _number;
  Timer? _timer;

  /// Copies [text] with the marks of the system. Gives the number of the
  /// clipboard after it, 0 when nobody can remove the text later, and null when
  /// nothing is copied.
  FutureOr<int?> write(String text);

  /// Empties the clipboard when it still has [number]. Gives false when it has
  /// another text, and null when it cannot be opened now.
  FutureOr<bool?> empty(int number);

  /// Copies [text] and removes it after [expiry].
  Future<bool> copy(String text, Duration expiry) async {
    // The systems end a text at a zero, so only a part of the secret would be there.
    if (text.contains('\x00')) return false;
    final number = await write(text);
    if (number == null) return false;
    _keep(number == 0 ? null : number, expiry);
    return true;
  }

  /// Removes the text now. False when it is not there or cannot be removed.
  Future<bool> clear() async {
    final number = _number;
    if (number == null) return false;
    final isRemoved = await empty(number);
    // A new copy can come while this one waits for the clipboard.
    if (isRemoved != null && _number == number) _keep(null, Duration.zero);
    return isRemoved ?? false;
  }

  void _keep(int? number, Duration time) {
    _timer?.cancel();
    _number = number;
    _timer = number == null ? null : Timer(time, _expire);
  }

  Future<void> _expire() async {
    final number = _number;
    await clear();
    // Another program has the clipboard open.
    if (number != null && _number == number) _keep(number, const Duration(seconds: 1));
  }
}
