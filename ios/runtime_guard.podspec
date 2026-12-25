Pod::Spec.new do |s|
  s.name             = 'runtime_guard'
  s.version          = '0.4.0'
  s.summary          = 'Runtime application self-protection checks for Flutter apps.'
  s.description      = 'Runtime application self-protection checks for Flutter apps on Android and iOS.'
  s.homepage         = 'https://github.com/rachadaccoumeh/runtime_guard'
  s.license          = { :type => 'MIT', :file => '../LICENSE' }
  s.author           = 'runtime_guard'
  s.source           = { :path => '.' }
  s.source_files     = 'runtime_guard/Sources/runtime_guard/**/*.swift'
  s.resource_bundles = { 'runtime_guard_privacy' => ['runtime_guard/Sources/runtime_guard/PrivacyInfo.xcprivacy'] }
  s.dependency 'Flutter'
  s.platform         = :ios, '13.0'
  s.swift_version    = '5.0'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES', 'EXCLUDED_ARCHS[sdk=iphonesimulator*]' => 'i386' }
end
