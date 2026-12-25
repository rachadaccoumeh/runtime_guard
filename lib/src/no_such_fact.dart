/// A fact that this system or this computer does not have. The answer then has no key for
/// it, because null means a failed read.
class NoSuchFact implements Exception {
  /// Creates the exception.
  const NoSuchFact();
}
