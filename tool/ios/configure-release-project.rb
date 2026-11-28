require 'json'
require 'yaml'

edition = ARGV.first
abort 'Expected a Mihomo or Rust edition' unless %w[mihomo rust].include?(edition)

platform = 'src-tauri/gen/apple'
base = JSON.parse(File.read('src-tauri/tauri.conf.json'))
overlay = edition == 'rust' ? JSON.parse(File.read('src-tauri/tauri.rust.conf.json')) : base
host_id = overlay.fetch('identifier')
group_id = "group.#{host_id}"
tunnel_id = "#{host_id}.#{edition}"
version = edition == 'rust' ? JSON.parse(File.read('src-tauri/tauri.rust.mobile.conf.json')).fetch('version') : base.fetch('version')

project = YAML.safe_load(File.read("#{platform}/project.yml"))
targets = project.fetch('targets')
host = targets.fetch('billow_iOS')
tunnel = edition == 'rust' ? 'BillowRust' : 'BillowMihomo'
targets.delete(edition == 'rust' ? 'BillowMihomo' : 'BillowRust')
host.fetch('dependencies').reject! { |dep| dep.key?('target') && dep['target'] != tunnel }
host.fetch('info').fetch('properties')['CFBundleDisplayName'] = overlay.fetch('productName')
host.fetch('settings').fetch('base')['PRODUCT_NAME'] = overlay.fetch('productName')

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
