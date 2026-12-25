/// The start of the names that virtual machines give as the hardware, from the list of
/// systemd. Oracle Corporation is not here: it also has real servers with this name.
const Map<String, String> _names = {
  'KVM': 'kvm',
  'OpenStack': 'openstack',
  'KubeVirt': 'kubevirt',
  'QEMU': 'qemu',
  'VMware': 'vmware',
  'VMW': 'vmware',
  'innotek GmbH': 'virtualbox',
  'VirtualBox': 'virtualbox',
  'Xen': 'xen',
  'Bochs': 'bochs',
  'Parallels': 'parallels',
  'BHYVE': 'bhyve',
  'Hyper-V': 'hyper_v',
  'Apple Virtualization': 'apple',
  'Google Compute Engine': 'cloud',
  'Alibaba Cloud ECS': 'cloud',
};

/// The type of a virtual machine of Amazon, for example `t3.large`.
final RegExp _amazonMachine = RegExp(r'^[a-z][a-z0-9-]*\.(?!metal)');

/// The name of the virtual machine in the hardware names [values], or null. A virtual
/// machine that has the names of a real computer is not found.
String? virtualMachineIn(List<String> values) {
  for (final MapEntry(key: start, value: name) in _names.entries) {
    if (values.any((value) => value.startsWith(start))) return name;
  }
  // The real servers of Amazon have a type as `m5.metal`.
  if (values.any((value) => value.startsWith('Amazon EC2')) && values.any(_amazonMachine.hasMatch)) return 'cloud';
  // The same company makes real computers, so one of the two is not enough.
  return values.contains('Microsoft Corporation') && values.contains('Virtual Machine') ? 'hyper_v' : null;
}
