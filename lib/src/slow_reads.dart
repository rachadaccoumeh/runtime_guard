import 'dart:async';
import 'dart:isolate';

/// Runs the reads that can wait for a disk, the registry or a service of the
/// system, one at a time in a helper isolate, so the window goes on.
///
/// A read of the own process, a window call and a clipboard call are short or
/// need the main thread: they stay in the main isolate.
///
/// Dart cannot stop a native call. So the time limit ends only the wait, and a
/// read that still runs is never started a second time.
class SlowReads {
  /// The one queue of the app.
  static final SlowReads shared = SlowReads();

  /// The reads that run or wait, in the order of their start.
  final Map<Object, Future<Object?>> _active = {};

  /// Gives the answer of [read]. When a read with the same [key] did not end
  /// yet, gives the answer of that one: a read that depends on a value of the
  /// configuration needs the value in its key.
  ///
  /// [read] runs in another isolate, so make it in a static or top-level function:
  /// another closure can hold an object that cannot go there. Never use a leaf
  /// call for a native call that can wait: it also stops the main isolate.
  ///
  /// Throws a [TimeoutException] after [limit], which includes the wait for the
  /// reads before this one, and each error of [read].
  Future<T> run<T>(Object key, FutureOr<T> Function() read, {required Duration limit}) {
    final active = _active[key] ??= _start<T>(_active.values.lastOrNull, key, read);
    return (active as Future<T>).timeout(limit);
  }

  Future<T> _start<T>(Future<Object?>? before, Object key, FutureOr<T> Function() read) async {
    try {
      await before;
    } on Object {
      // The caller of that read has the error.
    }
    try {
      return await Isolate.run(read);
    } finally {
      _active.remove(key);
    }
  }
}
