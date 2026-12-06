# Smart 播放与持续负载

使用同一份合成视频和同一台机器，比较候选内核的 `smart`、`url-test` 和 `fixed`。播放脚本使用 Chrome，采集起播、中途等待和实际出口。持续请求脚本核对唯一业务编号，记录活跃及静置的内核进程 CPU、RSS 和连接数。

```sh
tool=tool/kernel-performance/smart-client
work=$(mktemp -d)
ffmpeg -hide_banner -loglevel error -f lavfi -i testsrc2=size=640x360:rate=24 \
  -t 5 -c:v libx264 -pix_fmt yuv420p -movflags +faststart "$work/test.mp4"
python3 "$tool/player.py" "$BILLOW_KERNEL" smart "$work/test.mp4" "$work/playback.json"
python3 "$tool/soak.py" "$BILLOW_KERNEL" smart "$work/soak.json"
python3 "$tool/soak.py" "$BILLOW_KERNEL" smart "$work/soak-extended.json" --extended
```

常规测试执行 2,400 次请求。扩展测试执行 14,400 次请求，先连续访问新站点，再复访同一批站点。两档都记录静置时的连接数、内存和历史文件大小。请求失败、重复投递或到达数不足时，脚本返回非零状态。
