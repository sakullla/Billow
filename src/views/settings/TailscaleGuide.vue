<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import Icon from '../../components/Icon.vue'
import Modal from '../../components/Modal.vue'
import SelectField from '../../components/SelectField.vue'
import type { TailscaleLogin } from '../../lib/backend'
import Segmented from '../../components/Segmented.vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import { locale, tr } from '../../lib/i18n'
import { openExternal } from '../../lib/links'
import { useSettingsSave } from '../../lib/settings/save'
import { useStore } from '../../lib/store'
import { useServerMode } from '../../lib/webSession'

const store = useStore()
const nodeTemplate = `name: Tailscale
type: tailscale
hostname: billow
auth-key: ""
udp: true
accept-routes: false`
const server = useServerMode()
const { save } = useSettingsSave()
const bi = (zh: string, en: string) => locale.value === 'en' ? en : zh
const snap = store.snapshot
const mobile = computed(() => store.isIos.value || store.isAndroid.value)
const editable = computed(() => server.value || (!mobile.value && !snap.value.packet_tunnel))
const proxy = computed(() => snap.value.settings.system_proxy)
const saved = computed(() => editable.value ? proxy.value.tailscale_bypass || '' : '')
const open = ref(false)
const mode = ref<'outbound' | 'client'>('outbound')
const modes = computed(() => [
  { id: 'outbound' as const, label: bi('内置节点', 'Built-in node') },
  { id: 'client' as const, label: bi('官方客户端', 'Official app') },
])
const scope = ref<'device' | 'network'>('device')
const peer = ref('')
const busy = computed(() => Boolean(store.busy.settings || store.busy['customNodes:import'] || store.busy['customNodes:overlay']))
const error = ref('')
const address = computed(() => peer.value.trim())
const valid = computed(() => {
  const parts = address.value.split('.')
  return parts.length === 4 && parts[0] === '100' && Number(parts[1]) >= 64 && Number(parts[1]) <= 127
    && parts.every(part => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255)
})
const network = computed(() => scope.value === 'network')
const draft = computed(() => network.value ? 'network' : valid.value ? address.value : '')
const status = computed(() => {
  if (!saved.value) return bi('设置指南', 'Setup guide')
  return saved.value === 'network' ? bi('整个网段', 'Full range') : saved.value
})
const options = computed(() => [
  { id: 'device' as const, label: bi('单台设备', 'One device') },
  { id: 'network' as const, label: bi('整个网段', 'Full range') },
])

const rust = computed(() => (snap.value.running_engine ?? store.displayedKernel.value.id) === 'rust')
const custom = computed(() => snap.value.custom_nodes.nodes.filter(n => n.protocol === 'tailscale'))
const included = computed(() => snap.value.custom_profile_active || snap.value.custom_nodes.overlay_enabled)
const catalog = computed(() => snap.value.node_catalog)
const nodes = computed(() => {
  const names = new Set<string>()
  if (open.value && mode.value === 'outbound' && rust.value) {
    for (const group of catalog.value) {
      for (const node of group.nodes) {
        if (node.node_type.toLowerCase() === 'tailscale') names.add(node.name)
      }
    }
    if (included.value) {
      for (const node of custom.value) {
        if (node.enabled) names.add(node.name)
      }
    }
  }
  return Array.from(names, value => ({ label: value, value }))
})
const selected = ref('')
const node = computed(() => nodes.value.find(n => n.value === selected.value)?.value ?? nodes.value[0]?.value ?? '')
const canAdd = computed(() => rust.value && !node.value && !custom.value.length)
async function addNode() {
  if (busy.value || !canAdd.value) return
  const result = await store.importCustomNodes(nodeTemplate)
  if (result?.imported[0]) selected.value = result.imported[0].name
}

const login = ref<TailscaleLogin>()
const loginBusy = ref(false)
const loginError = ref('')
let revision = 0
watch([node, () => snap.value.active_id, () => snap.value.kernel_running, () => snap.value.packet_controller_ready, open, mode], () => {
  revision++
  login.value = undefined
  loginError.value = ''
  loginBusy.value = false
}, { flush: 'sync' })

async function authorize(action: 'start' | 'open' | 'check') {
  if (loginBusy.value || !node.value || !snap.value.kernel_running) return
  const current = revision
  loginBusy.value = true
  loginError.value = ''
  try {
    const pending = login.value?.status === 'pending' ? login.value : undefined
    if (action === 'open' && pending?.auth_url) {
      await openExternal(pending.auth_url)
      return
    }
    const result = await store.tailscaleLogin(node.value, action === 'check', action === 'open' ? pending?.origin : undefined)
    if (current !== revision) return
    if (result.status === 'pending') {
      const url = new URL(result.auth_url ?? result.origin)
      if (url.protocol !== 'https:' || url.username || url.password || url.origin !== result.origin) throw new Error()
      if (action === 'check') {
        loginError.value = bi('尚未确认授权，请在浏览器完成登录后再试。', 'Approval is pending. Finish signing in and check again.')
      }
    }
    login.value = result
  } catch (cause) {
    if (current !== revision) return
    const code = cause instanceof Error ? cause.message : String(cause)
    if (code === 'node_unavailable') loginError.value = bi('请检查当前配置是否已启用该节点，且节点名称唯一。', 'Check that the node is enabled and has a unique name.')
    else if (code === 'kernel_unavailable') loginError.value = bi('请先启动 Rust 内核。', 'Start the Rust kernel first.')
    else if (code === 'login_timeout') loginError.value = bi('等待超时，请完成浏览器授权后重试。', 'Request timed out. Finish signing in and try again.')
    else if (action === 'open') loginError.value = bi('无法打开浏览器，请重新获取登录地址。', 'Unable to open the browser. Request a new login link.')
    else loginError.value = bi('授权失败，请检查控制服务器、入网密钥和设备审批状态。', 'Check the control server, auth key and device approval settings.')
  } finally {
    if (current === revision) loginBusy.value = false
  }
}

function copyTemplate() {
  void store.copyText(nodeTemplate, bi('已复制节点模板', 'Node template copied'))
}

function showGuide() {
  mode.value = saved.value ? 'client' : 'outbound'
  scope.value = saved.value === 'network' ? 'network' : 'device'
  peer.value = saved.value === 'network' ? '' : saved.value
  error.value = ''
  open.value = true
}

async function apply(value: string) {
  if (busy.value || !editable.value) return
  error.value = ''
  const result = await save({ system_proxy: { ...proxy.value, tailscale_bypass: value } }, { quiet: true })
  if (!result || saved.value !== value) {
    error.value = store.lastRunError.value ?? bi('未能应用。请检查版本和当前配置后重试。', 'Could not apply. Check the version and configuration, then retry.')
    return
  }
  if (!value) {
    open.value = false
    store.toast(bi('已移除共存规则', 'Coexistence rules removed'))
  }
}

function openDocs() {
  void openExternal('https://tailscale.com/kb/1105/other-vpns').catch(() => store.toast(bi('无法打开浏览器', 'Unable to open browser'), 'error'))
}
</script>

<template>
  <SettingsRow
    nav title="Tailscale" setting="tailscale" :value="status" icon="network"
    :description="bi('使用内置节点，或设置与官方客户端共存', 'Use a built-in node or connect alongside the official app')"
    @open="showGuide"
  />
  <Modal :open="open" title="Tailscale" :before-close="() => !busy" @close="open = false">
    <div class="tail-guide" data-testid="tailscale-guide">
      <Segmented v-model="mode" block :options="modes" :disabled="busy" :label="bi('连接方式', 'Connection method')" />
      <template v-if="mode === 'outbound'">
        <section v-if="rust && node" class="tail-preview" data-testid="tailscale-login">
          <strong>{{ bi('设备授权', 'Device authorization') }}</strong>
          <SelectField v-if="nodes.length > 1" :model-value="node" :options="nodes" :sheet="mobile" :disabled="loginBusy"
            :label="bi('选择 Tailscale 节点', 'Select a Tailscale node')" @update:model-value="selected = String($event)" />
          <span v-else class="mono">{{ node }}</span>
          <p v-if="!snap.kernel_running">{{ bi('请先启动 Rust 内核，再回来登录。', 'Start the Rust kernel, then return here to sign in.') }}</p>
          <p v-else-if="snap.packet_controller_ready === false" role="status">{{ bi('正在等待 VPN 扩展的控制器就绪…', 'Waiting for the VPN extension controller…') }}</p>
          <p v-else-if="login?.status === 'authorized'" role="status">{{ bi('设备已获授权，可以验证连接了。', 'Device authorized. You can now test the connection.') }}</p>
          <template v-else-if="login?.status === 'pending'">
            <p>{{ bi('请核对登录网站，授权完成后回到这里确认。', 'Check the site before signing in, then return to confirm.') }}</p>
            <b class="mono">{{ login.origin }}</b>
            <div>
              <button class="btn sm" type="button" data-testid="tailscale-open" :disabled="loginBusy" @click="authorize('open')">{{ bi('打开浏览器', 'Open browser') }}</button>
              <button class="btn primary sm" type="button" data-testid="tailscale-check" :disabled="loginBusy" @click="authorize('check')">{{ bi('确认授权', 'Check approval') }}</button>
            </div>
          </template>
          <button v-else class="btn primary sm" type="button" data-testid="tailscale-start" :disabled="loginBusy" @click="authorize('start')">{{ bi('登录或检查授权', 'Sign in or check status') }}</button>
          <p v-if="loginBusy" role="status">{{ bi('正在联系控制服务器…', 'Contacting the control server…') }}</p>
          <p v-if="loginError" class="field-error" role="alert">{{ loginError }}</p>
        </section>
        <section v-else-if="rust && custom.length" class="tail-preview">
          <strong>{{ bi('启用已有节点', 'Enable an existing node') }}</strong>
          <p v-if="!custom.some(n => n.enabled)">{{ bi('请先在「自建节点」中启用 Tailscale 节点。', 'Enable a Tailscale node in Custom nodes first.') }}</p>
          <template v-else-if="!included && snap.active_id">
            <p>{{ bi('当前订阅未包含自建节点。开启叠加后，所有已启用的自建节点都会加入当前配置。', 'Your subscription excludes custom nodes. Enabling the overlay adds all enabled custom nodes to this profile.') }}</p>
            <button class="btn sm" type="button" :disabled="busy" data-testid="tailscale-overlay" @click="store.setCustomNodesOverlay(true)">{{ bi('叠加到当前订阅', 'Enable custom node overlay') }}</button>
          </template>
          <p v-else>{{ bi('请先在「配置」中选择一个订阅或纯自建节点。', 'Select a subscription or the custom profile in Profiles first.') }}</p>
        </section>
        <p v-if="saved" class="banner warn">{{ bi('共存规则仍在生效。请到「官方客户端」移除与节点重叠的地址。', 'Bypass rules are active. Remove overlapping rules in the Official app tab.') }}</p>
        <section v-if="!node" data-testid="tailscale-outbound">
          <strong>{{ bi('在 Billow 内连接设备', 'Connect inside Billow') }}</strong>
          <p v-if="canAdd">{{ bi('添加下方节点后，启用它并启动 Rust 内核，再回到这里用浏览器登录。', 'Add the node below, enable it and start the Rust kernel. Return here to sign in with your browser.') }}</p>
          <p v-else-if="rust">{{ bi('添加其他节点时，可复制模板到「自建节点」的 YAML 导入框。', 'To add another node, paste the template into the Custom nodes YAML importer.') }}</p>
          <p v-else>{{ bi('复制模板，粘贴到「自建节点」的 YAML 导入框。在 auth-key 的引号内填入入网密钥，再导入节点。', 'Paste this template into the Custom nodes YAML importer. Enter your key between the quotes after auth-key, then import the node.') }}</p>
          <pre class="tail-template mono">{{ nodeTemplate }}</pre>
          <p v-if="rust">{{ bi('使用入网密钥时，在导入前填写 auth-key。', 'To register with a key, fill in auth-key before importing.') }}</p>
          <p class="tail-note"><Icon name="lock" :size="14" /> {{ bi('请勿分享填好密钥的配置。', 'Keep the completed configuration private.') }}</p>
        </section>
        <section>
          <strong>{{ bi('验证连接', 'Verify the connection') }}</strong>
          <p>{{ bi('让目标流量走此节点，再用设备的 Tailscale IP 或 MagicDNS 名称访问。', 'Route traffic through this node, then connect by Tailscale IP or MagicDNS name.') }}</p>
          <p v-if="rust">{{ bi('同一局域网内会尝试加密直连。握手和无法直连的流量通过 DERP 中继。', 'Peers on the same LAN can connect directly. Handshakes and fallback traffic use DERP relays.') }}</p>
        </section>
        <details v-if="node" data-testid="tailscale-outbound">
          <summary>{{ bi('添加其他 Tailscale 节点', 'Add another Tailscale node') }}</summary>
          <p>{{ bi('把模板粘贴到「自建节点」的 YAML 导入框，修改节点名和设备名。使用入网密钥时请勿分享配置。', 'Paste this into the Custom nodes YAML importer and change the node name and hostname. Keep any auth key private.') }}</p>
          <pre class="tail-template mono">{{ nodeTemplate }}</pre>
          <button class="btn sm" type="button" data-testid="tailscale-copy-template" @click="copyTemplate">
            <Icon name="copy" :size="14" /> {{ bi('复制节点模板', 'Copy node template') }}
          </button>
        </details>
        <details>
          <summary>{{ bi('子网、出口节点与 DNS', 'Subnets, exit nodes and DNS') }}</summary>
          <p>{{ bi('访问子网时启用 accept-routes。访问公网时将 exit-node 设为已获批准的出口设备名或 IP。', 'Enable accept-routes for subnets. Set exit-node to the name or IP of an approved exit node for internet access.') }}</p>
          <p>{{ bi('若应用先解析域名，可在 DNS 的 nameserver-policy 中将 +.ts.net 指向 tailscale://Tailscale。末尾名称需与节点名一致。', 'For apps that resolve names first, map +.ts.net to tailscale://Tailscale in nameserver-policy. Use your node name after the slashes.') }}</p>
        </details>
      </template>
      <template v-else>
        <section>
          <strong>{{ server ? bi('先在软路由上登录', 'Sign in on the router') : bi('与官方客户端共存', 'Use the official app alongside Billow') }}</strong>
          <p v-if="!editable">
            {{ mobile
              ? bi('手机同时只能使用一个 VPN。先断开 Billow，再打开 Tailscale 并登录。返回 Billow 前先断开 Tailscale。', 'Your phone can run one VPN at a time. Disconnect Billow, then sign in to Tailscale. Disconnect Tailscale before returning to Billow.')
              : bi('此版本使用 macOS 系统 VPN。若两个隧道冲突，请断开 Billow 后再连接 Tailscale，或使用桌面 TUN 版本。', 'This build uses macOS system VPN. If tunnels conflict, disconnect Billow before connecting Tailscale or use the desktop TUN build.') }}
          </p>
          <p v-else>{{ server
            ? bi('规则作用于服务器。请先在运行 Billow 的主机上确认能访问目标设备。', 'These rules apply to the server. Check that the Billow host can reach the peer first.')
            : bi('在本机登录官方客户端，确认目标设备在线。这里无需填写密钥。', 'Sign in to the Tailscale app on this computer and check that your peer is online. No key is needed here.') }}</p>
        </section>
        <section v-if="editable">
          <strong>{{ bi('选择绕过 Billow 的范围', 'Choose what bypasses Billow') }}</strong>
          <Segmented v-model="scope" block :options="options" :disabled="busy" :label="bi('绕过范围', 'Bypass scope')" />
          <template v-if="!network">
            <input v-model="peer" class="input mono" data-testid="tailscale-peer" autocomplete="off" spellcheck="false"
              :aria-label="bi('目标设备的 Tailscale IPv4', 'Peer Tailscale IPv4')" :aria-invalid="Boolean(address && !valid)"
              :disabled="busy" :placeholder="bi('目标设备 IPv4，例如 100.80.12.34', 'Peer IPv4, e.g. 100.80.12.34')" />
            <p v-if="address && !valid" class="field-error" role="alert">{{ bi('请输入 100.64.0.0 至 100.127.255.255 之间的单个 IPv4 地址。', 'Enter one IPv4 address between 100.64.0.0 and 100.127.255.255.') }}</p>
          </template>
          <div class="tail-preview" aria-live="polite">
            <div><b>TUN</b><span class="mono">{{ network ? '100.64.0.0/10 · fd7a:115c:a1e0::/48' : valid ? address + '/32' : bi('仅此 IP', 'This IP only') }}</span></div>
            <div v-if="!server">
              <b>{{ tr('系统代理') }}</b>
              <span v-if="proxy.mode === 'pac'">{{ bi('PAC 脚本需手动配置', 'Edit your PAC script separately') }}</span>
              <span v-else-if="network">{{ store.isWindows.value ? '100.64.* – 100.127.* · *.ts.net' : bi('同上，另含 *.ts.net', 'Same ranges plus *.ts.net') }}</span>
              <span v-else>{{ valid ? address : bi('仅此 IP', 'This IP only') }}</span>
            </div>
          </div>
          <p v-if="network">{{ bi('该范围也包含运营商共享地址。若有冲突，请改用单台设备。', 'This includes carrier-grade NAT addresses. Choose one device if ranges overlap.') }}</p>
          <p v-if="snap.settings.kill_switch" class="banner warn">{{ bi('排除的流量可能绕过 Kill Switch 保护。', 'Excluded traffic may bypass Kill Switch protection.') }}</p>
          <p v-if="!snap.settings.tun.auto_route">{{ bi('自动路由已关闭，请同步检查主机路由表。', 'Auto-route is off. Check the host routing table too.') }}</p>
          <p v-if="saved && draft === saved" role="status">{{ bi('规则已保存。移除后会保留原有的绕过列表和路由。', 'Rules saved. Removing these rules keeps your original bypass list and routes.') }}</p>
          <p v-if="!snap.tun && (server || !snap.system_proxy || proxy.mode === 'pac')">{{ bi('规则将在启用相应接管方式后生效。', 'Rules take effect when the corresponding mode is enabled.') }}</p>
        </section>
        <section>
          <strong>{{ bi('验证连接', 'Verify the connection') }}</strong>
          <p>{{ bi('先用目标 IP 打开服务，再试完整的 .ts.net 域名。仅域名失败时，检查 MagicDNS、系统 DNS 和 DNS 劫持。', 'Open the service by IP, then try its full .ts.net name. If only names fail, check MagicDNS, system DNS and DNS hijacking.') }}</p>
          <button v-if="editable && !network && valid" class="btn sm mono" type="button"
            @click="store.copyText('tailscale ping ' + address, bi('已复制验证命令', 'Check command copied'))">
            <Icon name="copy" :size="14" /> tailscale ping {{ address }}
          </button>
        </section>

        <button class="btn ghost sm" type="button" @click="openDocs">{{ bi('查看官方共存说明', 'Read the official coexistence guide') }}</button>
        <p v-if="error" class="field-error" role="alert">{{ error }}</p>
      </template>
    </div>
    <template #footer>
      <template v-if="mode === 'outbound'">
        <button v-if="node" class="btn" :class="login?.status === 'authorized' ? 'primary' : 'ghost'" type="button" @click="open = false">{{ tr('完成') }}</button>
        <button v-else class="btn" :class="canAdd ? 'ghost' : 'primary'" type="button" data-testid="tailscale-copy-template" @click="copyTemplate">
          <Icon name="copy" :size="14" /> {{ bi('复制节点模板', 'Copy node template') }}
        </button>
        <button v-if="canAdd" class="btn primary" type="button" data-testid="tailscale-add" :disabled="busy" @click="addNode">{{ bi('添加内置节点', 'Add built-in node') }}</button>
      </template>
      <template v-else>
        <button v-if="saved" class="btn ghost" type="button" data-testid="tailscale-remove" :disabled="busy" @click="apply('')">{{ bi('移除共存规则', 'Remove rules') }}</button>
        <button v-if="editable && (!saved || draft !== saved)" class="btn primary" type="button" data-testid="tailscale-apply" :disabled="busy || !draft" @click="apply(draft)">{{ bi('应用规则', 'Apply rules') }}</button>
        <button v-else class="btn primary" type="button" :disabled="busy" @click="open = false">{{ tr('完成') }}</button>
      </template>
    </template>
  </Modal>
</template>

<style scoped>
.tail-guide { display: grid; gap: 18px; font-size: var(--text-sm); line-height: 1.55; overflow-wrap: anywhere; }
.tail-guide section { display: grid; gap: 7px; min-width: 0; }
.tail-guide p { margin: 0; color: var(--text-2); }
.tail-template { margin: 4px 0; padding: 12px 14px; background: var(--surface-2); border-radius: 12px; line-height: 1.6; }
.tail-note { display: flex; align-items: center; gap: 6px; font-size: var(--text-xs); }
.tail-guide .field-error { color: var(--poor); }
.tail-guide .btn { justify-self: start; }
.tail-guide summary { cursor: pointer; color: var(--text-2); }
.tail-guide details p { margin-block: 8px; }
.tail-preview { background: var(--surface-2); border-radius: 12px; padding: 10px 12px; display: grid; gap: 6px; font-size: var(--text-xs); }
.tail-preview div { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 2px 10px; }
.tail-preview span { color: var(--text-2); }
</style>
