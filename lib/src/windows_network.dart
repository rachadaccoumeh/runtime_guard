import 'dart:ffi';

import 'network_route.dart';
import 'system_call.dart';
import 'windows_native.dart';

// Reads the way to the internet and the proxy settings of the Windows computer. The rules
// are in windows_network_rules.dart. No Flutter import, so that tool/soak can compile it.
// No call sends anything.

/// The answer of Windows for one address: the status, and the number of the adapter when
/// the status is 0.
typedef WindowsRoute = ({int status, int index});

/// One network adapter. It has a second number for the long addresses. [type] and
/// [tunnel] are numbers of a public list.
typedef WindowsAdapter = ({int index, int longIndex, int type, int tunnel});

/// The routes for the two kinds of an address, and all adapters. Null for a failed list.
typedef WindowsRoutes = ({List<WindowsRoute> routes, List<WindowsAdapter>? adapters});

/// Asks Windows which adapter the traffic uses.
WindowsRoutes readWindowsRoutes() => (routes: [_route(2), _route(23, isLong: true)], adapters: _adapters());

WindowsRoute _route(int family, {bool isLong = false}) => withMemory((memory) {
      final bytes = documentAddress(family, isLong: isLong);
      final address = memory<Uint8>(bytes.length)..asTypedList(bytes.length).setAll(0, bytes);
      final index = memory<Uint32>(sizeOf<Uint32>());
      final status = systemCall('GetBestInterfaceEx', -1, () => _bestAdapter(address, index));
      return (status: status, index: index.value);
    });

List<WindowsAdapter>? _adapters() {
  var bytes = 16 << 10;
  // The list can grow between two calls.
  for (var i = 0; i < 3; i++) {
    final (:status, :size, :adapters) = withMemory((memory) {
      final list = memory<_Adapter>(bytes);
      final size = memory<Uint32>(sizeOf<Uint32>())..value = bytes;
      final status =
          systemCall('GetAdaptersAddresses', -1, () => _listAdapters(_allFamilies, _noAddresses, nullptr, list, size));
      return (status: status, size: size.value, adapters: status == 0 ? _collect(list) : null);
    });
    if (status != _tooSmall) return adapters;
    bytes = size;
  }
  return null;
}

/// Null for an adapter with an unknown form.
List<WindowsAdapter>? _collect(Pointer<_Adapter> list) {
  final adapters = <WindowsAdapter>[];
  for (var next = list; next != nullptr; next = next.ref.next) {
    final adapter = next.ref;
    if (adapter.size < sizeOf<_Adapter>()) return null;
    adapters.add((
      index: adapter.index,
      longIndex: adapter.longIndex,
      type: adapter.type,
      tunnel: adapter.tunnel,
    ));
  }
  return adapters;
}

/// The proxy settings of the user.
typedef WindowsUserProxy = ({bool isSet, bool isAutomatic});

/// [user] is null for a failed read and also for a user with no settings. [isComputerSet]
/// is null for a failed read.
typedef WindowsProxy = ({WindowsUserProxy? user, bool? isComputerSet});

/// Reads only if a proxy is set, and never its address.
WindowsProxy readWindowsProxy() => (user: _userProxy(), isComputerSet: _isComputerProxySet());

WindowsUserProxy? _userProxy() => withMemory((memory) {
      final settings = memory<_UserProxy>(sizeOf<_UserProxy>());
      if (systemCall('WinHttpGetIEProxyConfigForCurrentUser', 0, () => _readUserProxy(settings)) == 0) return null;
      final (:server, :script, :exceptions) =
          (server: settings.ref.server, script: settings.ref.script, exceptions: settings.ref.exceptions);
      final answer = (isSet: _hasText(server), isAutomatic: _hasText(script));
      [server, script, exceptions].forEach(_free);
      return answer;
    });

bool? _isComputerProxySet() => withMemory((memory) {
      final settings = memory<_ComputerProxy>(sizeOf<_ComputerProxy>());
      if (systemCall('WinHttpGetDefaultProxyConfiguration', 0, () => _readComputerProxy(settings)) == 0) return null;
      [settings.ref.server, settings.ref.exceptions].forEach(_free);
      return settings.ref.kind == _namedProxy;
    });

bool _hasText(Pointer<Uint16> text) => text != nullptr && text.value != 0;

void _free(Pointer<Uint16> text) {
  if (text != nullptr) globalFree(text.cast());
}

/// The size of the structures, for a test.
({int adapter, int userProxy, int computerProxy}) get windowsNetworkSizes =>
    (adapter: sizeOf<_Adapter>(), userProxy: sizeOf<_UserProxy>(), computerProxy: sizeOf<_ComputerProxy>());

/// The start of `IP_ADAPTER_ADDRESSES_LH`.
final class _Adapter extends Struct {
  @Uint32()
  external int size;
  @Uint32()
  external int index;
  external Pointer<_Adapter> next;
  // The name, 4 lists of addresses, the DNS suffix, the description and the friendly name.
  @Array(8)
  external Array<Pointer<Void>> texts;
  @Array(8)
  external Array<Uint8> hardwareAddress;
  @Uint32()
  external int hardwareAddressSize;
  @Uint32()
  external int flags;
  @Uint32()
  external int packetSize;
  @Uint32()
  external int type;
  @Int32()
  external int status;
  @Uint32()
  external int longIndex;
  @Array(16)
  external Array<Uint32> zones;
  external Pointer<Void> firstPrefix;
  @Uint64()
  external int sendSpeed;
  @Uint64()
  external int receiveSpeed;
  external Pointer<Void> firstNameServer;
  external Pointer<Void> firstGateway;
  @Uint32()
  external int metric;
  @Uint32()
  external int longMetric;
  @Uint64()
  external int localId;
  external Pointer<Void> addressServer;
  // A number of 32 bits, then 4 empty bytes.
  @Uint64()
  external int addressServerSize;
  @Uint32()
  external int compartment;
  @Array(4)
  external Array<Uint32> network;
  @Uint32()
  external int connection;
  @Uint32()
  external int tunnel;
}

/// `WINHTTP_CURRENT_USER_IE_PROXY_CONFIG`
final class _UserProxy extends Struct {
  @Int32()
  external int searches;
  external Pointer<Uint16> script;
  external Pointer<Uint16> server;
  external Pointer<Uint16> exceptions;
}

/// `WINHTTP_PROXY_INFO`
final class _ComputerProxy extends Struct {
  @Uint32()
  external int kind;
  external Pointer<Uint16> server;
  external Pointer<Uint16> exceptions;
}

const int _allFamilies = 0; // AF_UNSPEC
const int _noAddresses = 0x0F; // GAA_FLAG_SKIP_ UNICAST, ANYCAST, MULTICAST and DNS_SERVER
const int _tooSmall = 111; // ERROR_BUFFER_OVERFLOW
const int _namedProxy = 3; // WINHTTP_ACCESS_TYPE_NAMED_PROXY

final DynamicLibrary _iphlpapi = openSystemLibrary('iphlpapi.dll');
final DynamicLibrary _winhttp = openSystemLibrary('winhttp.dll');

final _bestAdapter = _iphlpapi.lookupFunction<Uint32 Function(Pointer<Uint8> address, Pointer<Uint32> index),
    int Function(Pointer<Uint8> address, Pointer<Uint32> index)>('GetBestInterfaceEx');

final _listAdapters = _iphlpapi.lookupFunction<
    Uint32 Function(Uint32 family, Uint32 flags, Pointer<Void> reserved, Pointer<_Adapter> list, Pointer<Uint32> size),
    int Function(int family, int flags, Pointer<Void> reserved, Pointer<_Adapter> list,
        Pointer<Uint32> size)>('GetAdaptersAddresses');

final _readUserProxy = _winhttp.lookupFunction<Int32 Function(Pointer<_UserProxy>), int Function(Pointer<_UserProxy>)>(
  'WinHttpGetIEProxyConfigForCurrentUser',
);

final _readComputerProxy = _winhttp
    .lookupFunction<Int32 Function(Pointer<_ComputerProxy>), int Function(Pointer<_ComputerProxy>)>(
  'WinHttpGetDefaultProxyConfiguration',
);
