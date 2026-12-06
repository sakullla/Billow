# Billow Rust 性能测试

对照版本、候选版和同平台 Mihomo 使用相同配置、节点和负载。比较有效吞吐、并行短请求首字节、失败恢复、CPU 与内存。每次完整校验端点收到的载荷，记录版本与构建摘要。结果保存在本地临时目录。

## 回环与受控网络

```sh
work=$(mktemp -d)
node tool/kernel-performance/benchmark.mjs --collect \
  --rust-013 "$RUST_013" --rust-014 "$RUST_014" \
  --origin "published release runtime" --out "$work/loopback.json"
sudo unshare -n python3 tool/kernel-performance/tls-wan.py \
  "$BILLOW_KERNEL" "$RUST_013" "$MIHOMO" \
  --rounds 3 --profiles local high-rtt loss outage \
  --protocols shadowsocks reality-vision anytls > "$work/tls-wan.json"
```

Linux 网络对照需要 iproute2、ethtool 和 OpenSSL，且必须使用独立网络命名空间。流量默认走 HTTP CONNECT，使用 `--direction upload` 复测长上传。大传输开始后按固定间隔发出短请求，断网场景则从链路恢复起计时。需要低频采样和真实系统 VPN 数据时，在同一款设备上完成锁屏、切网与恢复。iOS 的验收使用整个扩展的 [Physical Footprint](../../docs/testing/2026-11-23-ios-rust-extension-memory.md)。

## 原生 Smart

`smart-baseline.mjs` 测试多出口故障、持续慢传输和同站学习，`smart-udp-stream.mjs` 测试持续 UDP 流，`smart-jitter.mjs` 测试两条出口的独立与共同抖动。先采集原版对照，再用同环境候选运行。浏览器播放与长跑使用[持续负载工具](smart-client/README.md)。
