import 'dart:ffi';
import 'dart:io';

// What this process holds. The fault tests and tool/soak use it, so it imports
// no Flutter library. Each value moves a little while Dart starts and ends threads.

/// The open handles (Windows) or the open files (macOS, Linux).
int openHandles() => Platform.isWindows
    ? _numberAt(8, 0, (block) => _handleCount(_currentProcess(), block.cast())) & 0xffffffff
    : Platform.isMacOS
        // `PROC_PIDLISTFDS`, 8 bytes for each file. A listing of /dev/fd can stop
        // with an error, because it also has the file of the listing.
        ? _withBlock(_maxFiles * 8, (block) => _processInfo(pid, 1, 0, block, _maxFiles * 8)) ~/ 8
        : Directory('/dev/fd').listSync(followLinks: false).length;

const _maxFiles = 8192;

/// The memory that belongs only to this process, in bytes.
///
/// The resident memory is not enough: on macOS it almost hid a leak of 554 MiB.
int privateMemory() {
  // `phys_footprint` of `rusage_info_v0`, behind 16 bytes and 7 numbers.
  if (Platform.isMacOS) return _numberAt(96, 72, (block) => _resourceUse(pid, 0, block));
  // `PrivateUsage`, the last field of `PROCESS_MEMORY_COUNTERS_EX`.
  if (Platform.isWindows) return _numberAt(80, 72, (block) => _memoryInfo(_currentProcess(), block, 80));
  final line = File('/proc/self/smaps_rollup').readAsLinesSync().firstWhere((line) => line.startsWith('Private_Dirty:'));
  return int.parse(RegExp(r'\d+').stringMatch(line)!) * 1024;
}

/// Calls [read] with a block of [size] bytes and gives the number at [offset].
int _numberAt(int size, int offset, int Function(Pointer<Uint8> block) read) => _withBlock(size, (block) {
      final answer = read(block);
      if (Platform.isWindows ? answer == 0 : answer != 0) throw StateError('no usage: $answer');
      return (block + offset).cast<Int64>().value;
    });

int _withBlock(int size, int Function(Pointer<Uint8> block) read) {
  final block = allocate(size);
  try {
    return read(block);
  } finally {
    release(block);
  }
}

/// Memory with zeros of the C library or of Windows.
Pointer<Uint8> allocate(int bytes) => Platform.isWindows ? _localAlloc(0x0040, bytes) : _calloc(1, bytes);

/// Frees the memory of [allocate].
void release(Pointer<Uint8> block) => Platform.isWindows ? _localFree(block) : _free(block);

final _process = DynamicLibrary.process();
final _kernel32 = DynamicLibrary.open('kernel32.dll');

final _calloc = _process.lookupFunction<Pointer<Uint8> Function(Size, Size), Pointer<Uint8> Function(int, int)>('calloc');
final _free = _process.lookupFunction<Void Function(Pointer<Uint8>), void Function(Pointer<Uint8>)>('free');
final _resourceUse = _process
    .lookupFunction<Int Function(Int, Int, Pointer<Uint8>), int Function(int, int, Pointer<Uint8>)>('proc_pid_rusage');
final _processInfo = _process.lookupFunction<Int Function(Int, Int, Uint64, Pointer<Uint8>, Int),
    int Function(int, int, int, Pointer<Uint8>, int)>('proc_pidinfo');

final _localAlloc =
    _kernel32.lookupFunction<Pointer<Uint8> Function(Uint32, Size), Pointer<Uint8> Function(int, int)>('LocalAlloc');
final _localFree =
    _kernel32.lookupFunction<Pointer<Void> Function(Pointer<Uint8>), Pointer<Void> Function(Pointer<Uint8>)>('LocalFree');
final _currentProcess = _kernel32.lookupFunction<IntPtr Function(), int Function()>('GetCurrentProcess');
final _handleCount = _kernel32
    .lookupFunction<Int32 Function(IntPtr, Pointer<Uint32>), int Function(int, Pointer<Uint32>)>('GetProcessHandleCount');
final _memoryInfo = _kernel32.lookupFunction<Int32 Function(IntPtr, Pointer<Uint8>, Uint32),
    int Function(int, Pointer<Uint8>, int)>('K32GetProcessMemoryInfo');

/// A Windows program with its signature in the file. Edge is a part of Windows.
final String signedProgram = [
  r'C:\Program Files\PowerShell\7\pwsh.exe',
  r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
].firstWhere((path) => File(path).existsSync());
