import 'dart:io';
import 'dart:typed_data';

/// True when the program or library [file] has a certificate table. This does
/// not verify the signature. Throws a [FormatException] for another file or a
/// file that is cut.
bool hasCertificateTable(File file) {
  final input = file.openSync();
  try {
    ByteData read(int offset, int length) {
      input.setPositionSync(offset);
      final bytes = input.readSync(length);
      if (bytes.length < length) throw const FormatException('the file is cut or is not a program.');
      return ByteData.sublistView(bytes);
    }

    final start = read(0x3c, 4).getUint32(0, Endian.little);
    final header = read(start, 26);
    // The tables of a 64-bit program start 16 bytes later.
    final tables = switch (header.getUint16(24, Endian.little)) { 0x10b => 96, 0x20b => 112, _ => 0 };
    if (read(0, 2).getUint16(0) != 0x4d5a || header.getUint32(0) != 0x50450000 || tables == 0) {
      throw const FormatException('the file is cut or is not a program.');
    }
    if (read(start + 24 + tables - 4, 4).getUint32(0, Endian.little) <= 4) return false;
    final table = read(start + 24 + tables + 4 * 8, 8);
    final size = table.getUint32(4, Endian.little);
    if (size == 0) return false;
    final address = table.getUint32(0, Endian.little);
    final certificate = read(address, 8);
    final length = certificate.getUint32(0, Endian.little);
    // 2 is the type of each Authenticode signature.
    if (length <= 8 || length > size || certificate.getUint16(6, Endian.little) != 2) {
      throw const FormatException('the certificate table is broken.');
    }
    read(address + size - 1, 1);
    return true;
  } finally {
    input.closeSync();
  }
}
