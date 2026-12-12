import 'dart:convert';
import 'dart:math';

import 'package:flutter_test/flutter_test.dart';
import 'package:runtime_guard/src/secrets_file.dart';

List<int> _hex(String text) => [
      for (var i = 0; i < text.length; i += 2) int.parse(text.substring(i, i + 2), radix: 16),
    ];

void main() {
  test('ChaCha20 gives the RFC 8439 test vector (2.4.2)', () {
    final key = List.generate(32, (i) => i);
    final nonce = _hex('000000000000004a00000000');
    const text = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
        'sunscreen would be it.';
    final expected = _hex('6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b'
        'f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8'
        '07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736'
        '5af90bbf74a35be6b40b8eedf2785e42874d');

    expect(chacha20(key, nonce, utf8.encode(text)), expected);
    expect(utf8.decode(chacha20(key, nonce, expected)), text);
  });

  test('a sealed file opens to the same values and hides them', () {
    const values = {'MAPS_KEY': 'AIzaSyExampleValue', 'EMPTY': ''};
    final file = sealSecrets(values, random: Random(1));

    expect(openSecrets(file), values);
    expect(latin1.decode(file, allowInvalid: true), isNot(contains('AIza')));
    expect(latin1.decode(file, allowInvalid: true), isNot(contains('MAPS_KEY')));
  });

  test('each build makes a new key', () {
    expect(sealSecrets(const {'A': 'b'}), isNot(sealSecrets(const {'A': 'b'})));
  });

  test('a file of an other kind does not open', () {
    expect(() => openSecrets(utf8.encode('MAPS_KEY=abc')), throwsFormatException);
  });

  test('reads KEY=value lines', () {
    expect(
      parseEnv('# comment\n\nMAPS_KEY=abc=1\n  TOKEN = "x y" \nSINGLE=\'q\'\nEMPTY=\n'),
      {'MAPS_KEY': 'abc=1', 'TOKEN': 'x y', 'SINGLE': 'q', 'EMPTY': ''},
    );
  });

  test('a wrong line stops the build with its number and never with its value', () {
    expect(
      () => parseEnv('A=1\nthis-is-secret\n'),
      throwsA(isA<FormatException>()
          .having((e) => e.message, 'message', allOf(contains('Line 2'), isNot(contains('secret'))))),
    );
    expect(
      () => parseEnv('A=1\nA=2\n'),
      throwsA(isA<FormatException>().having((e) => e.message, 'message', contains('2 times'))),
    );
  });
}
