# 浏览器播放与持续代理负载

这两项测试在同一台 macOS ARM64 上运行。每轮都创建临时配置、独立内核进程和回环出口。`baseline-url.json` 与 `baseline-fixed.json` 分别记录原版 `url-test` 和固定 B 的实测，`frozen.json` 保存候选采样前确定的样本数、指标和对照文件摘要。[原始记录](../evidence/smart-client/)

## Chrome 播放

每轮先播放一段 5 秒的本地合成视频，再通过同一个内核从同一站点完整下载 8 次视频，最后用新浏览器配置再次播放。A 的轻量探测约 2 ms，B 约 35 ms。播放时，两个受控 SOCKS5 出口每次发 64 KiB，A 等待 330 ms 再发下一块，B 等待 7 ms。每轮结束后销毁内核和浏览器配置。三轮共包括 6 次播放及 24 次预热下载。[播放脚本](player.py)

`startupMs` 是页面开始执行到首次 `playing` 的耗时。`stallMs` 累加首次播放后每对 `waiting` 至下一次 `playing` 的间隔。原始记录保留超时、播放结局、完整事件序列和服务端按请求记录的实际出口。原始字段 `decodedFrames` 取自浏览器的 `getVideoPlaybackQuality().totalVideoFrames`，统计总帧数，包含丢弃帧。冷启动和学习后的三次结果分别报告。该负载观察桌面无界面 Chrome 的媒体时钟和缓冲事件，画面呈现、声音质量、真实 CDN 与移动端体验仍需相应设备和播放器采样。

从仓库根目录运行。指定待测 release 内核的绝对路径，并确保 macOS 自带的 `ps` 和 Python 3 可用。`player.py` 默认使用标准安装路径的 Google Chrome，也支持用 `BILLOW_TEST_CHROME` 指定。冻结对照使用 Chrome 158.0.8127.38、FFmpeg 9.0.2、libx264。

```sh
client=tool/kernel-performance/smart-client
work=$(mktemp -d)
kernel=/absolute/path/to/billow-kernel
cp tool/kernel-performance/evidence/smart-client/playback/input.mp4 "$work/test.mp4"
shasum -a 256 "$work/test.mp4"
python3 "$client/player.py" "$kernel" smart "$work/test.mp4" "$work/playback.json"
```

归档媒体共 1,746,868 字节，SHA-256 为 `67ef18e87cd47bfb182420a6a91799800166a4cf92edace2b5ec4c5fb3d46ad1`。原片由下列命令生成。在同一台机器重复编码时，H.264 码流摘要发生变化，因此复测使用归档视频。比较构建时，用结果中的 `binarySha256` 和 `mediaSha256` 核对身份。要重测对照，将策略参数改为 `url-test` 或 `fixed` 并使用冻结基线的原版 release 内核。[合成片源](../evidence/smart-client/playback/input.mp4)

```sh
ffmpeg -hide_banner -loglevel error -f lavfi -i testsrc2=size=640x360:rate=24 -t 5 \
  -c:v libx264 -pix_fmt yuv420p -threads 2 -preset veryfast \
  -b:v 2800k -minrate 2800k -maxrate 2800k -bufsize 512k \
  -x264-params nal-hrd=cbr -movflags +faststart "$work/generated.mp4"
```

## 持续请求

十个阶段各提交 240 个带唯一编号的请求，核对回包和接收端编号。负载覆盖 1,600 个一次性目标，另有 800 次访问分散在 7 个重复站点。每次成功或失败后等待 90 ms，每个阶段后等待 6 秒，负载前后各有 12 秒空闲期。每个阶段结束及休息后用 `ps` 记录**内核进程**的累计 CPU 时间和 RSS 字节数，同时记录临时配置目录内的状态文件数量、总字节数和健康探测。采样到的 RSS 最大值受取样间隔影响。约 5 分钟的一次运行可比较负载中的变化，生产长跑、移动耗电、后台唤醒与 iOS 扩展 Physical Footprint 仍需单独实测。[负载脚本](soak.py)

```sh
python3 "$client/soak.py" "$kernel" smart "$work/soak.json"
python3 "$client/verify.py" tool/kernel-performance/evidence/smart-macos-candidate.json
```

最后一条命令校验归档的两个原版对照摘要、脚本和内核摘要、请求收据及播放门槛，输出逐轮播放结果和资源样本摘要。复核新采样时，将整个 `evidence/smart-client` 复制到临时目录，把 `playback.json` 和 `soak.json` 分别放到副本的 `playback/candidate.json`、`soak/candidate.json`，再用 `--records` 指定副本并传入该轮真实构建清单。

## 60 波固定工作集

同一内核进程按冻结负载运行约 17 分钟。先在 40 波流量中积累站点，再用 20 波相同工作集检查资源有无继续增长。全程按业务编号核验收据，累计各出口的提交总数。每波另存进程活跃、静置 RSS/CPU、连接数、状态文件及历史行数。调度目标间隔 40 ms，客户端逐笔等待完整回执。[采样脚本](soak-extended.py) · [原版协议与两代对照](../evidence/smart-soak-extended/)

从仓库根目录复算，或直接采集一份新的 Smart 样本。两组准备阶段校正后的原版对照使用同一脚本，参数分别为 `fixed` 和 `url-test`。如需复现未添加控制器等待的最初两组对照，使用归档的 `original.py`。

```sh
base=tool/kernel-performance
python3 "$base/smart-client/verify-extended.py"
python3 "$base/smart-client/soak-extended.py" "$KERNEL" smart /tmp/billow-soak-run.json
python3 "$base/smart-client/verify-extended.py" --candidate /tmp/billow-soak-run.json --candidate-sha256 "$KERNEL_SHA256"
```

`verify-extended.py` 核对原协议、脚本、两份初始对照的摘要，以及调整后脚本、两组重测对照和候选的身份、样本数与完整性。单文件预算以采样时全部状态文件字节总数作为上界。RSS 使用每个内核进程的 `ps`，末 20 个静置点的升降次数来自 19 次相邻比较；单次测得的增长不能证明泄漏，也不能代替 iOS 整个扩展的 Physical Footprint。
