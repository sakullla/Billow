<script setup lang="ts">
import { computed, ref } from 'vue'
import Icon from '../../components/Icon.vue'
import Modal from '../../components/Modal.vue'
import Segmented from '../../components/Segmented.vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import { locale, tr } from '../../lib/i18n'
import { openExternal } from '../../lib/links'
import { useSettingsSave } from '../../lib/settings/save'
import { useStore } from '../../lib/store'
import { useServerMode } from '../../lib/webSession'

const store = useStore()
const server = useServerMode()
const { save } = useSettingsSave()
const bi = (zh: string, en: string) => locale.value === 'en' ? en : zh
const snap = store.snapshot
const mobile = computed(() => store.isIos.value || store.isAndroid.value)
const editable = computed(() => server.value || (!mobile.value && !snap.value.packet_tunnel))
const proxy = computed(() => snap.value.settings.system_proxy)
const saved = computed(() => editable.value ? proxy.value.tailscale_bypass || '' : '')
const open = ref(false)
const scope = ref<'device' | 'network'>('device')
const peer = ref('')
const busy = computed(() => Boolean(store.busy.settings))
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

function showGuide() {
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
    :description="editable ? bi('让已登录的 Tailscale 处理指定设备的流量', 'Route selected peers through your Tailscale client') : bi('了解如何切换 VPN 和访问设备', 'Switch VPNs and reach your devices')"
    @open="showGuide"
  />
  <Modal :open="open" title="Tailscale" :before-close="() => !busy" @close="open = false">
    <div class="tail-guide" data-testid="tailscale-guide">
      <section>
        <strong>{{ server ? bi('先在软路由上登录', 'Sign in on the router') : bi('先连接 Tailscale', 'Connect Tailscale first') }}</strong>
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
      <details>
        <summary>{{ bi('需要把 Tailscale 用作出站节点？', 'Use Tailscale as an outbound node?') }}</summary>
        <p>{{ store.displayedKernel.value.id === 'rust'
          ? bi('Billow Rust 暂不支持 Tailscale 出站。请使用已登录的官方客户端，或用 Mihomo 版导入节点。', 'Billow Rust does not support Tailscale outbound nodes yet. Use the official client or import a node in the Mihomo edition.')
          : bi('在自建节点中导入 type: tailscale 的 YAML。访问公网需配置出口节点。请勿分享含 auth-key 的配置。', 'Import type: tailscale YAML under custom nodes. Configure an exit node for internet traffic. Keep auth-key private.') }}</p>
        <button class="btn ghost sm" type="button" @click="openDocs">{{ bi('查看官方共存说明', 'Read the official coexistence guide') }}</button>
      </details>
      <p v-if="error" class="field-error" role="alert">{{ error }}</p>
    </div>
    <template #footer>
      <button v-if="saved" class="btn ghost" type="button" data-testid="tailscale-remove" :disabled="busy" @click="apply('')">{{ bi('移除共存规则', 'Remove rules') }}</button>
      <button v-if="editable && (!saved || draft !== saved)" class="btn primary" type="button" data-testid="tailscale-apply" :disabled="busy || !draft" @click="apply(draft)">{{ bi('应用规则', 'Apply rules') }}</button>
      <button v-else class="btn primary" type="button" :disabled="busy" @click="open = false">{{ tr('完成') }}</button>
    </template>
  </Modal>
</template>

<style scoped>
.tail-guide { display: grid; gap: 18px; font-size: var(--text-sm); line-height: 1.55; overflow-wrap: anywhere; }
.tail-guide section { display: grid; gap: 7px; min-width: 0; }
.tail-guide p { margin: 0; color: var(--text-2); }
.tail-guide .field-error { color: var(--poor); }
.tail-guide .btn { justify-self: start; }
.tail-guide summary { cursor: pointer; color: var(--text-2); }
.tail-guide details p { margin-block: 8px; }
.tail-preview { background: var(--surface-2); border-radius: 12px; padding: 10px 12px; display: grid; gap: 6px; font-size: var(--text-xs); }
.tail-preview div { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 2px 10px; }
.tail-preview span { color: var(--text-2); }
</style>
