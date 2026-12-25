/// The system call that fails, for the fault tests. A release build ignores it.
String? failingSystemCall;

/// Runs [call], a call of the system function [name]. [failure] is what the
/// system gives for an error.
///
/// Use it for each system function that can fail, so that
/// `test/system_fault_test.dart` can fail each one and look at the answer.
T systemCall<T>(String name, T failure, T Function() call) {
  var isFailing = false;
  assert(() {
    isFailing = name == failingSystemCall;
    return true;
  }());
  return isFailing ? failure : call();
}
