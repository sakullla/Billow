### 问题修复

- **修复 Android「应用访问控制」列表行排版错位**：为应用信息区域补齐弹性收缩与单行省略样式，修复短包名勾选框偏中、长包名（如 `com.google.android.projection.gearhead`）溢出裁切或把右侧勾选框挤出屏幕的问题，并修复触屏点击后的行悬浮底色粘滞。
- **锁定移动端页面禁止意外左右滚动**：为根容器与移动端主滚动容器增加横向滚动锁与 `overscroll-behavior-x: none`、`touch-action: pan-y` 及 Android WebView 横向滚动条禁用，同时保留分段控件、标签条与日志无换行等有意横向滚动区域的流畅滑动。
