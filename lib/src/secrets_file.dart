// Pure Dart: the asset transformer in bin/ runs this file without Flutter.
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

/// "RGS1": the format of the file that [sealSecrets] writes.
const List<int> _magic = [0x52, 0x47, 0x53, 0x31];
const int _nonceLength = 12;
const int _keyLength = 32;
const int _headerLength = 4 + _nonceLength + _keyLength;

/// The key of each file is stored mixed with this mask. This stops a
/// search for known key text in the app file. It is not a secret: the
/// package code is public.
const List<int> _mask = [
  0x9e, 0x37, 0x79, 0xb9, 0x7f, 0x4a, 0x7c, 0x15, 0xf3, 0x9c, 0xc0, 0x60, 0x5c, 0xed, 0xc8, 0x34, //
  0x10, 0x82, 0x27, 0x6b, 0xf3, 0xa2, 0x72, 0x37, 0xd1, 0x5a, 0x3c, 0x9e, 0x6b, 0xe5, 0x2f, 0x8d,
];

final RegExp _keyName = RegExp(r'^[A-Za-z_][A-Za-z0-9_]*$');

/// Reads `KEY=value` lines. Empty lines and lines that start with `#` are
/// skipped. One pair of `"` or `'` around a value is removed.
///
/// Throws a [FormatException] with the line number. The message never
/// contains a value.
Map<String, String> parseEnv(String text) {
  final values = <String, String>{};
  final lines = const LineSplitter().convert(text);
  for (var i = 0; i < lines.length; i++) {
    final line = lines[i].trim();
    if (line.isEmpty || line.startsWith('#')) continue;
    final equals = line.indexOf('=');
    final key = equals < 0 ? '' : line.substring(0, equals).trim();
    if (!_keyName.hasMatch(key)) {
      throw FormatException('Line ${i + 1}: a line must be KEY=value, with a key of letters, digits and _.');
    }
    if (values.containsKey(key)) throw FormatException('Line ${i + 1}: $key is in the file 2 times.');
    values[key] = _unquote(line.substring(equals + 1).trim());
  }
  return values;
}

String _unquote(String value) {
  final quoted = value.length >= 2 &&
      (value.startsWith('"') && value.endsWith('"') || value.startsWith("'") && value.endsWith("'"));
  return quoted ? value.substring(1, value.length - 1) : value;
}

/// Encrypts [values] with ChaCha20 and a new random key.
Uint8List sealSecrets(Map<String, String> values, {Random? random}) {
  final source = random ?? Random.secure();
  List<int> randomBytes(int length) => List.generate(length, (_) => source.nextInt(256));
  final key = randomBytes(_keyLength);
  final nonce = randomBytes(_nonceLength);
  return Uint8List.fromList([
    ..._magic,
    ...nonce,
    for (var i = 0; i < _keyLength; i++) key[i] ^ _mask[i],
    ...chacha20(key, nonce, utf8.encode(jsonEncode(values))),
  ]);
}

/// Decrypts a file from [sealSecrets]. Throws a [FormatException] when
/// the file is not such a file.
Map<String, String> openSecrets(Uint8List file) {
  if (file.length < _headerLength || !isSealed(file)) {
    throw const FormatException('Not a runtime_guard secrets file.');
  }
  final nonce = file.sublist(4, 4 + _nonceLength);
  final key = [for (var i = 0; i < _keyLength; i++) file[4 + _nonceLength + i] ^ _mask[i]];
  final text = utf8.decode(chacha20(key, nonce, file.sublist(_headerLength)));
  final values = jsonDecode(text);
  if (values is! Map<String, dynamic>) throw const FormatException('Not a runtime_guard secrets file.');
  return values.map((key, value) => MapEntry(key, value as String));
}

/// True when [file] starts as a file from [sealSecrets]. The first 4 bytes are
/// sufficient.
bool isSealed(Uint8List file) {
  if (file.length < _magic.length) return false;
  for (var i = 0; i < _magic.length; i++) {
    if (file[i] != _magic[i]) return false;
  }
  return true;
}

const int _word = 0xffffffff;

/// ChaCha20 of RFC 8439, with the block counter starting at [counter].
/// The same call encrypts and decrypts.
Uint8List chacha20(List<int> key, List<int> nonce, List<int> data, {int counter = 1}) {
  assert(key.length == _keyLength && nonce.length == _nonceLength);
  final keyData = ByteData.sublistView(Uint8List.fromList(key));
  final nonceData = ByteData.sublistView(Uint8List.fromList(nonce));
  final state = <int>[
    0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, //
    for (var i = 0; i < 8; i++) keyData.getUint32(i * 4, Endian.little),
    counter,
    for (var i = 0; i < 3; i++) nonceData.getUint32(i * 4, Endian.little),
  ];
  final output = Uint8List(data.length);
  final block = ByteData(64);
  for (var offset = 0; offset < data.length; offset += 64) {
    final working = List.of(state);
    for (var round = 0; round < 10; round++) {
      _quarterRound(working, 0, 4, 8, 12);
      _quarterRound(working, 1, 5, 9, 13);
      _quarterRound(working, 2, 6, 10, 14);
      _quarterRound(working, 3, 7, 11, 15);
      _quarterRound(working, 0, 5, 10, 15);
      _quarterRound(working, 1, 6, 11, 12);
      _quarterRound(working, 2, 7, 8, 13);
      _quarterRound(working, 3, 4, 9, 14);
    }
    for (var i = 0; i < 16; i++) {
      block.setUint32(i * 4, (working[i] + state[i]) & _word, Endian.little);
    }
    for (var i = 0; i < 64 && offset + i < data.length; i++) {
      output[offset + i] = data[offset + i] ^ block.getUint8(i);
    }
    state[12] = (state[12] + 1) & _word;
  }
  return output;
}

void _quarterRound(List<int> s, int a, int b, int c, int d) {
  s[a] = (s[a] + s[b]) & _word;
  s[d] = _rotateLeft(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) & _word;
  s[b] = _rotateLeft(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) & _word;
  s[d] = _rotateLeft(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) & _word;
  s[b] = _rotateLeft(s[b] ^ s[c], 7);
}

int _rotateLeft(int value, int count) => ((value << count) | (value >> (32 - count))) & _word;
