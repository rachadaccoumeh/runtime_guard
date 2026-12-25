import 'dart:async';
import 'dart:isolate';

/// Runs the reads that can wait for a disk, the registry or a service of the
/// system, one at a time in a helper isolate, so the window goes on.
///
/// A clock, a window call and a clipboard call are short or need the main
/// thread: they stay in the main isolate.
///
/// Dart cannot stop a native call. So the time limit ends only the wait, and a
/// read that still runs is never started a second time. A read that hangs, for
/// example on a network disk that is gone, stops the next reads only for [turn].
class SlowReads {
  /// Creates a queue. Only a test gives [turn].
  SlowReads({this.turn = const Duration(seconds: 5)});

  /// The one queue of the app.
  static final SlowReads shared = SlowReads();

  /// The longest time that a read keeps the next one waiting.
  final Duration turn;

  /// Each read that hangs holds a thread, so a fourth one gets no turn: the next
  /// reads then wait until one of them ends.
  static const int _maxOverdue = 3;

  /// The most reads that wait when no read gets a turn. An app can make many short ones,
  /// so there is no limit before that.
  static const int _maxActive = 50;

  /// The reads that run or wait.
  final Map<Object, _Read> _active = {};
  int _overdue = 0;

  /// Ends when the last read of the queue ended or had its [turn].
  Future<void> _last = Future.value();

  /// Gives false when no read runs, and true when one still runs after one second. The end of the
  /// app then waits for it with no limit, because Dart cannot stop a native call: only `exit`
  /// ends the process at once.
  Future<bool> isHanging() async {
    const limit = Duration(seconds: 1);
    final waited = Stopwatch()..start();
    while (_active.isNotEmpty) {
      if (waited.elapsed > limit || _active.values.any((read) => read.age.elapsed > limit)) return true;
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    return false;
  }

  /// Gives the answer of [read]. When a read with the same [key] did not end
  /// yet, gives the answer of that one: a read that depends on a value of the
  /// configuration needs the value in its key.
  ///
  /// [read] runs in another isolate, so make it in a static or top-level function:
  /// another closure can hold an object that cannot go there. Never use a leaf
  /// call for a native call that can wait: it also stops the main isolate.
  ///
  /// Throws a [TimeoutException] after [limit], which includes the wait for the
  /// reads before this one, and each error of [read]. The exception comes at once
  /// when a read with this [key] already runs for longer than [limit].
  Future<T> run<T>(Object key, FutureOr<T> Function() read, {required Duration limit}) async {
    var active = _active[key];
    if (active == null ? _overdue == _maxOverdue && _active.length >= _maxActive : active.age.elapsed > limit) {
      throw TimeoutException('An earlier read did not end', limit);
    }
    if (active == null) {
      final age = Stopwatch();
      active = _active[key] = (answer: _start<T>(key, read, age), age: age);
    }
    // Another caller of the same read can want a wider type.
    return await active.answer.timeout(limit) as T;
  }

  Future<T> _start<T>(Object key, FutureOr<T> Function() read, Stopwatch age) async {
    final before = _last;
    final ended = Completer<void>();
    _last = ended.future;
    await before;
    age.start();
    var isOverdue = false;
    // Again and again: an earlier read that hangs can end later, and this one then gives its place.
    final timer = Timer.periodic(turn, (timer) {
      if (_overdue == _maxOverdue) return;
      timer.cancel();
      _overdue++;
      isOverdue = true;
      ended.complete();
    });
    try {
      return await Isolate.run(read);
    } finally {
      timer.cancel();
      if (isOverdue) {
        _overdue--;
      } else {
        ended.complete();
      }
      _active.remove(key);
    }
  }
}

/// The age counts from the start of the read, and not from its place in the queue.
typedef _Read = ({Future<Object?> answer, Stopwatch age});
