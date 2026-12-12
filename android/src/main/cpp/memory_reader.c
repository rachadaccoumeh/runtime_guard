// Reads memory of this process. A release app cannot open /proc/self/mem (the
// process is not dumpable), but process_vm_readv on the own process is allowed.
// A bad address gives an error, not a crash.
#define _GNU_SOURCE
#include <jni.h>
#include <sys/uio.h>
#include <unistd.h>

JNIEXPORT jint JNICALL
Java_dev_runtimeguard_runtime_1guard_checks_NativeMemory_read(
    JNIEnv *env, jclass type, jlong address, jbyteArray buffer, jint offset, jint length) {
  if (offset < 0 || length <= 0 || offset + length > (*env)->GetArrayLength(env, buffer)) return -1;
  jbyte *bytes = (*env)->GetPrimitiveArrayCritical(env, buffer, NULL);
  if (bytes == NULL) return -1;
  struct iovec local = {bytes + offset, (size_t)length};
  struct iovec remote = {(void *)(uintptr_t)address, (size_t)length};
  ssize_t read = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
  (*env)->ReleasePrimitiveArrayCritical(env, buffer, bytes, 0);
  return (jint)read;
}
