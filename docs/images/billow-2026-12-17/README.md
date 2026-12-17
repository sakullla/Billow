# Billow 双端图标评审包

2026-12-17 · [产品需求与竞品对照](../../requirements/2026-12-17-cross-platform-experience.md)

![桌面、iOS、Android 图标与 16 枚功能图标的浅深色对照](preview.png)

## 交付内容

- [桌面圆角图标](brand/icon-desktop.png)、[iOS 满版图标](brand/icon.png)、Android [前景](brand/icon-android-fg.png) / [背景](brand/icon-android-bg.png) / [单色](brand/icon-android-mono.png) 源图分别适配各端的遮罩。预览中的系统圆角与 Android 圆形裁剪为示意。
- [品牌原稿](brand/icon-source.png)、[透明波浪](brand/mark.png)和[应用内标志](brand/brand-mark.svg)来自同一张 AI 原稿。缩小后保留单个浪尖和内侧浅色弧线。
- [功能图标原稿](function-icons.png)已切分为 [16 个独立 SVG](icons/)，均采用 24 × 24 视图框。浅色预览采用默认色，深色预览使用 #ECEEFC 和 #9894FF。应用中的 [Icon 组件](../../../src/components/Icon.vue)读取这组 SVG 的两层路径，主色跟随文字，辅色使用主题强调色或入口指定的 `--icon-accent`。
- 桌面、iOS、Android、托盘和网页图标已从同一品牌原稿生成。以下 Vite 演示截图保留改动前的界面，便于对照 [Android 设置](before-settings.png)、[Android GEO](before-geo-android-light.png) 和 [Windows GEO](before-geo-windows-light.png)。

| 场景 | 对应图标，按原稿每行从左到右 |
| --- | --- |
| 设置 | [网络与 DNS](icons/network.svg) · [应用访问控制](icons/apps.svg) · [节点与测速](icons/bolt.svg) · [通用](icons/sliders.svg) |
| 设置与工具 | [外观与首页](icons/sun.svg) · [内核与备份](icons/cpu.svg) · [关于](icons/info.svg) · [工具与诊断、连接](icons/activity.svg) |
| 手机底栏与桌面导航 | [首页](icons/home.svg) · [代理](icons/globe.svg) · [配置](icons/layers.svg) · [设置](icons/settings.svg) |
| 桌面与工具 | [规则](icons/route.svg) · [资源](icons/database.svg) · [日志](icons/terminal.svg) · [启停](icons/power.svg) |

## 生成与复查

在 Billow 根目录运行。使用 Python 3.11+ 和 Pillow，矢量描摹还需 NumPy。沿用 Rillight 的 Responses 调用方式，使用本机 Codex 配置中的当前服务、Responses 模型及该服务已有的凭据。此次图像模型为 `gpt-image-2.6`，质量为 high。[品牌提示词](prompts/brand.txt)与[功能图标提示词](prompts/function-icons.txt)均已保留。品牌提示词的首行仅记录模型，实际请求正文见生成脚本的 PROMPT。

```powershell
python tool/generate_app_icons.py --check
python tool/generate_app_icons.py --dry-run --output .ui-shots/brand-candidate.png
python tool/generate_app_icons.py --output .ui-shots/brand-candidate.png
python tool/generate_app_icons.py --prompt-file docs/images/billow-2026-12-17/prompts/function-icons.txt --output .ui-shots/icons-candidate.png
python tool/split_function_icons.py .ui-shots/icons-candidate.png .ui-shots/icons-candidate
python -m unittest discover -s tool -p test_image_tools.py
```

`--check` 只查模型列表，`--dry-run` 只预览请求。两条单独带 `--output` 的生成命令会向配置的服务提交设计描述并可能产生费用。已有同名文件默认拒绝覆盖。服务即便未开放模型列表，也可以直接用 `--output` 调用 Responses。模型可能返回与请求尺寸不同的图像，工具保留原始比例并报告实际尺寸。重新生图后需要核对 4 × 4 的顺序和图形含义，切图工具会拒绝空白、截断或缺色的图标。

使用 `--prompt-file` 生成整套应用图标时，请省略 `--output` 并使用方形尺寸。默认情况下，只要原稿、提示词或任何一个派生文件已存在，脚本就会在提交请求前退出。若需替换已有文件，显式传入 `--force`。生成成功后，实际使用的模型和提示词保存在 `assets/icon-prompt.txt`。离线重建保留原稿和提示词。

## 离线重建

仓库中的 [应用原稿](../../../assets/icon-source.png)与本目录的 [品牌原稿](brand/icon-source.png)一致。下列前两条命令会覆盖正式派生资源。最后一条将功能图标输出到新的预览目录，方便同 [应用正在使用的 SVG](icons/) 逐一核对。

```powershell
python -B tool/generate_app_icons.py --reuse-source --force
npm run icons
python tool/split_function_icons.py docs/images/billow-2026-12-17/function-icons.png .ui-shots/icons-rebuilt
```
