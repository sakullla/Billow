export default {
  '代理端口、局域网、DNS 与嗅探': 'Proxy ports, LAN, DNS, and sniffing',
  '设置托管分流': 'Set up managed routing',
  '查看 Peer': 'View peers',
  '待接入': 'Not in profile',
  '待填写密钥': 'Needs auth key',
  '填写入网密钥': 'Add auth key',
  'Mihomo 内核不支持浏览器授权，请为该节点填写入网密钥（auth-key），或切换到 Billow Rust 内核。':
    'The Mihomo kernel does not support browser sign-in. Add an auth key to this node or switch to the Billow Rust kernel.',
  '启动内核后节点与托管分流即生效。Mihomo 内核通过入网密钥认证，不提供浏览器授权与 Peer 拓扑。':
    'Start the kernel to activate the node and managed routing. Mihomo authenticates with an auth key and has no browser sign-in or peer topology.',
  '已接入': 'Connected',
  '节点已在运行配置中，通过入网密钥接入 Tailnet；托管分流、MagicDNS 与官方共存均可使用。':
    'The node is in the running config and joins the tailnet with its auth key. Managed routing, MagicDNS, and coexistence are available.',
  '设备已在线，可查看 Peer 拓扑并托管 Tailnet 分流。': 'This device is online. View peers or set up managed tailnet routing.',
  '接入当前配置': 'Add to current profile',
  '待检查': 'Not checked',
  '尚未读取到该节点的 Tailscale 状态，刷新后即可查看授权与连接情况。':
    'This node’s Tailscale status has not been read yet. Refresh to see its sign-in and connection state.',
  '手动配置': 'Manual setup',
  '接入进度': 'Setup progress',
  '需要先新建一个 Tailscale 节点，托管分流与 MagicDNS 会指向该节点。':
    'Create a Tailscale node first. Managed routing and MagicDNS route through it.',
}
