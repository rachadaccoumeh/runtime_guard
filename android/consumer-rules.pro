# The native library finds its method by the class and method name.
-keepclasseswithmembernames class dev.runtimeguard.runtime_guard.checks.NativeMemory { native <methods>; }
-keepclasseswithmembernames class dev.runtimeguard.runtime_guard.checks.NativeLoader { native <methods>; }
# Do not add a rule that keeps dev.runtimeguard.runtime_guard.checks.ObfuscationCanary:
# the obfuscation check needs the code shrinker to rename that class.
