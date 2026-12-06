require 'json'
require 'yaml'
require 'open3'

edition = ARGV.first
abort 'Expected a Mihomo or Rust edition' unless %w[mihomo rust].include?(edition)

platform = 'src-tauri/gen/apple'
base = JSON.parse(File.read('src-tauri/tauri.conf.json'))
overlay = edition == 'rust' ? JSON.parse(File.read('src-tauri/tauri.rust.conf.json')) : base
host_id = overlay.fetch('identifier')
tunnel_id = "#{host_id}.#{edition}"
version = edition == 'rust' ? JSON.parse(File.read('src-tauri/tauri.rust.mobile.conf.json')).fetch('version') : base.fetch('version')

project = YAML.safe_load(File.read("#{platform}/project.yml"))
targets = project.fetch('targets')
host = targets.fetch('billow_iOS')
group_id = host.fetch('entitlements').fetch('properties').fetch('com.apple.security.application-groups').fetch(0)
tunnel = edition == 'rust' ? 'BillowRust' : 'BillowMihomo'
kernel_version = if edition == 'rust'
  metadata, status = Open3.capture2('cargo', 'metadata', '--no-deps', '--format-version', '1',
                                    '--manifest-path', 'native-kernel/Cargo.toml')
  abort 'Could not read the Rust kernel version' unless status.success?
  JSON.parse(metadata).fetch('packages').find { |pkg| pkg.fetch('name') == 'billow-kernel' }.fetch('version')
else
  JSON.parse(File.read('tool/ios/mihomo-ios.json')).fetch('version')
end
targets.fetch(tunnel).fetch('info').fetch('properties')['BillowKernelVersion'] = kernel_version
targets.delete(edition == 'rust' ? 'BillowMihomo' : 'BillowRust')
host.fetch('dependencies').reject! { |dep| dep.key?('target') && dep['target'] != tunnel }
host.fetch('info').fetch('properties')['CFBundleDisplayName'] = overlay.fetch('productName')
host.fetch('settings').fetch('base')['PRODUCT_NAME'] = overlay.fetch('productName')
host.fetch('settings').fetch('base')['BILLOW_EDITION'] = edition

[[host, host_id], [targets.fetch(tunnel), tunnel_id]].each do |target, id|
  settings = target.fetch('settings').fetch('base')
  settings.merge!(
    'PRODUCT_BUNDLE_IDENTIFIER' => id, 'MARKETING_VERSION' => version,
    'CURRENT_PROJECT_VERSION' => version, 'CODE_SIGNING_ALLOWED' => 'NO'
  )
  target.fetch('info').fetch('properties')['BillowAppGroup'] = group_id
  target.fetch('entitlements').fetch('properties')['com.apple.security.application-groups'] = [group_id]
end

File.write("#{platform}/project.release.json", JSON.pretty_generate(project))
