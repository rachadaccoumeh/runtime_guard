import 'dart:ffi';

import 'macos_native.dart';
import 'system_call.dart';

// Reads the way to the internet, the proxy settings and the protection of the Wi-Fi of the
// Mac. The rules are in macos_network_rules.dart. No Flutter import, so that tool/soak can
// compile it. No call sends anything.

/// The names of the interfaces that the traffic uses, for the short and for the long
/// addresses. Null in the list: the Mac has no such route. An empty name: the value has
/// another form. Null for a failed read.
List<String?>? readMacRoutes() => withMacMemory((memory) {
      final name = memory.text('runtime_guard');
      final store = memory.own(
        systemCall('SCDynamicStoreCreate', nullptr, () => _openStore(nullptr, name, nullptr, nullptr)),
      );
      if (store == nullptr) return null;
      return [
        for (final key in const ['State:/Network/Global/IPv4', 'State:/Network/Global/IPv6'])
          switch (memory.own(_valueOf(store, memory.text(key)))) {
            final value when value == nullptr => null,
            final value => macText(macValue(value, 'PrimaryInterface')) ?? '',
          },
      ];
    });

Pointer<Void> _valueOf(Pointer<Void> store, Pointer<Void> key) =>
    systemCall('SCDynamicStoreCopyValue', nullptr, () => _copyValue(store, key));

/// The proxy settings that are on. The names of the servers are not read.
typedef MacProxy = ({bool isWeb, bool isSocks, bool isAutomatic});

/// Reads the proxy settings. Null for a failed read: in a restricted process macOS gives
/// an empty list and no error, and a normal list always has some values.
MacProxy? readMacProxy() => withMacMemory((memory) {
      final settings = memory.own(systemCall('CFNetworkCopySystemProxySettings', nullptr, () => _copyProxySettings()));
      if (macEntryCount(settings) == 0) return null;
      // macOS leaves out a setting that nobody changed.
      bool isOn(String key) => switch (macValue(settings, key)) {
            final value when value == nullptr => false,
            final value => (macNumber(value) ?? (throw StateError('$key is not a number'))) != 0,
          };
      return (
        isWeb: isOn('HTTPEnable') || isOn('HTTPSEnable'),
        isSocks: isOn('SOCKSEnable'),
        isAutomatic: isOn('ProxyAutoConfigEnable') || isOn('ProxyAutoDiscoveryEnable'),
      );
    });

/// The number of macOS for the protection of the present Wi-Fi network, or null when macOS
/// shows no Wi-Fi interface. **That is not "no Wi-Fi":** a restricted process gets it too.
/// It does not read the name of the network.
int? readMacWifiSecurity() => withAutoreleasePool(() {
      openFramework('CoreWLAN');
      final client = macGet(macClass('CWWiFiClient'), macSelector('sharedWiFiClient'));
      final interface = macGet(client, macSelector('interface'));
      return interface == nullptr ? null : macGetNumber(interface, macSelector('security'));
    });

final DynamicLibrary _configuration = openFramework('SystemConfiguration');

final _openStore = _configuration.lookupFunction<
    Pointer<Void> Function(Pointer<Void> allocator, Pointer<Void> name, Pointer<Void> callback, Pointer<Void> context),
    Pointer<Void> Function(Pointer<Void> allocator, Pointer<Void> name, Pointer<Void> callback,
        Pointer<Void> context)>('SCDynamicStoreCreate');

final _copyValue = _configuration.lookupFunction<Pointer<Void> Function(Pointer<Void> store, Pointer<Void> key),
    Pointer<Void> Function(Pointer<Void> store, Pointer<Void> key)>('SCDynamicStoreCopyValue');

final _copyProxySettings = openFramework('CFNetwork')
    .lookupFunction<Pointer<Void> Function(), Pointer<Void> Function()>('CFNetworkCopySystemProxySettings');
