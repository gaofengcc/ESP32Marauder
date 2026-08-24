# ESP32 Marauder · WiFi 管理帧抓包 / 入网探测工具

通过桌面程序的串口（Web Serial）连接无屏 ESP32 Marauder，支持两种互斥工作模式:

- **抓包监听**: 持续抓取 2.4G WiFi 空口帧，**全量实时写入磁盘**，并在本地识别、过滤、查看管理帧原始数据
- **入网探测**: 扫描周边 AP、连接 WiFi，并对局域网执行 Ping / ARP / 端口与服务扫描

## 功能概览

### 抓包监听 (默认)

- **串口直连**: 选择 COM 口连接已刷 Marauder 固件的开发板（波特率 **1500000**）
- **存储目录设置**: 全量抓包写入所选目录；默认文件名含串口名与开始时间，例如 `marauder_COM3_20260813_230155.pcap`
- **全量实时落盘**: 开始后持续监听并写入磁盘，直到「停止监听」；磁盘文件即全量缓存
- **列表从文件读取**: 过滤 / 事件表 / 详情 hex 均基于落盘文件，不再用内存堆全量帧
- **管理帧分析**: 识别信标 / 探测 / 认证 / 关联 / 解除认证等类型
- **展示过滤**（不丢磁盘数据）:
  - 勾选并填写后生效: 源 MAC、目的 MAC、SSID
  - 管理帧类型多选过滤
- **导出过滤 PCAP**: 按当前过滤从文件生成子集（标准 `.pcap`，用 Wireshark 打开）
- **全量文件**: 直接打开存储目录中的抓包文件即可
- **可选重连诊断预设**: 聚焦探测 / 认证 / 关联相关类型并给出简要结论文案

### 入网探测

- **模式互斥**: 与抓包监听不能同时进行；切换模式时会自动 `stopscan` / `stopscan -f`
- **AP 扫描**: `scanall` → 等待可配置时长 (默认 20s) → `stopscan` → `list -a` 填充 AP 下拉
- **连接 WiFi**: 从扫描列表选择 AP + 输入密码 → `join -a N -p pwd`（密码勿含空格）
- **连接状态**: 显示 IP / Gateway / Netmask / MAC
- **Ping 扫描**: `pingscan`，存活主机 IP 写入结果表
- **ARP 扫描**: `arpscan`；停止扫描后自动 `list -i` 刷新 IP 下拉
- **全端口扫描**: `portscan -a -t N`（需先 Ping 或 ARP 以填充 IP 列表）
- **服务扫描**: SSH / Telnet / DNS / HTTP / HTTPS / SMTP / RDP → `portscan -s <name>`
- **导出 CSV**: 探测结果可导出为 CSV
- **手动 CLI**: 底部命令行在入网模式下仍可用；发送手动命令会取消当前编排等待

> 说明: 本板混杂模式一般为管理帧 + 数据帧，控制帧通常不可见。落盘与列表刷新依赖桌面版（Electron / 打包 exe）。入网探测 v1 不改固件，仅支持出现在 `list -a` 中的 AP。

## 环境要求

- Windows 10 / 11（推荐使用打包好的 exe）
- 已刷 ESP32 Marauder 固件的开发板（无屏 headless 目标亦可，如 Multiboard S3 等）
- USB 串口驱动正常

开发调试另需：

- Node.js 18+（建议 20 LTS）

## 快速使用（Win10 一键）

### 抓包监听

1. 使用已构建产物:

   `dist/MarauderWifiMgmt-*-portable.exe`

   或在本目录执行 `start-win.bat`（若已有 portable 包会直接启动）。

2. 板子上电并插上 USB（Marauder CLI 使用 **USB CDC 口**，非下载 UART 口）。
3. 顶部选择 **抓包监听** → **选择目录**（全量抓包存储位置）→ **选择串口**。
4. 可选填写监听信道（1–13），点击 **开始抓包**。
5. 需要缩小列表时: 填写源/目的 MAC 或 SSID，并勾选对应的「启用…过滤」。
6. 点击事件行查看原始帧（从文件读取）；需要子集时点 **导出过滤 PCAP**。
7. 全量数据在存储目录的 `.pcap` 中，请用 **[Wireshark](https://www.wireshark.org/)** 打开。
8. **停止监听** 结束写入；**结束会话** 只取消当前文件引用，**不删除**磁盘文件。

### 入网探测

1. 连接串口后，顶部切换到 **入网探测**（会自动停止抓包相关任务）。
2. 点击 **扫描周边 AP**，等待倒计时结束，从下拉框选择目标 AP。
3. 输入 WiFi 密码（勿含空格），点击 **连接 WiFi**；成功后查看 IP / 网关等信息。
4. 点击 **Ping 扫描** 或 **ARP 扫描**；需要停止时点 **停止扫描**（ARP 停止后会刷新 IP 列表）。
5. 在 IP 下拉中选择主机，点击 **全端口扫描**；或使用 **服务扫描** 按钮（SSH / HTTP 等）。
6. 结果表支持 **导出探测 CSV**；完成后点 **断开 WiFi**（`stopscan -f`）。

**供电提示**: 连接 WiFi 与扫描时电流峰值较高，若串口出现 `BROWNOUT_RST` 复位，请换用更稳的 USB 供电或 Hub。

## 过滤规则（重要）

| 行为 | 说明 |
|------|------|
| 全量抓包 | 始终写入磁盘，不受过滤影响 |
| 前台列表 | 仅显示命中当前过滤条件的事件（从文件列举） |
| 启用方式 | **勾选 + 填写** 后才生效；只填不勾选不过滤 |
| 改过滤条件 | 只重绘列表，**不丢**磁盘数据 |
| 导出过滤 PCAP | 只导出当前过滤命中的帧 |
| 全量文件 | 存储目录中的原始 `.pcap` |
| 结束会话 | 结束引用，不删除磁盘文件 |

- **源 MAC**：对应帧 `addr2`（发送方）
- **目的 MAC**：对应帧 `addr1`（接收方）
- **SSID**：匹配帧内 SSID 字段（包含/忽略大小写）

## 开发与本地运行

```bash
cd web_serial
npm install
npm start
```

## 打包 Windows 可执行文件

```bash
cd web_serial
npm install
npm run dist:win
```

产物路径：

```text
dist/MarauderWifiMgmt-<version>-portable.exe
```

可选安装包：

```bash
npm run dist:win-nsis
```

国内网络可使用目录内 `.npmrc` 中的镜像配置；若 Electron 下载失败，可设置：

```bash
export ELECTRON_MIRROR=https://npmmirror.com/mirrors/electron/
export ELECTRON_BUILDER_BINARIES_MIRROR=https://npmmirror.com/mirrors/electron-builder-binaries/
```

## 目录结构

```text
web_serial/
├── index.html          # 页面 (模式切换 / 抓包 / 入网探测)
├── styles.css          # 样式
├── js/
│   ├── app.js          # 串口编排、界面、模式分流
│   ├── wifi_mgmt.js    # 802.11 管理帧解析
│   ├── pcap.js         # PCAP / [BUF/BEGIN] 旁路剥离
│   ├── serial_orchestrator.js   # CLI 命令队列与响应等待
│   ├── marauder_cli_parsers.js  # Marauder 串口输出解析
│   └── network_probe.js         # 入网探测状态机
├── electron/
│   ├── main.cjs        # Electron 主进程（菜单、串口、落盘 IPC）
│   ├── preload.cjs     # 预加载桥接
│   └── capture_store.cjs  # 实时落盘 / 从文件列举与导出
├── package.json
├── start-win.bat       # Windows 启动脚本
└── dist/               # 打包输出（构建后生成）
```

## 与固件的关系

工具通过串口发送 Marauder CLI，例如:

**抓包监听**

- `settings -s SavePCAP enable`
- `channel -s <信道>`（若填写了监听信道）
- `sniffraw -serial`（开始抓包，PCAP 经串口旁路输出）
- `stopscan`（停止）

**入网探测**

- `scanall` / `stopscan` / `list -a`（扫描并列出 AP）
- `join -a <index> -p <password>`（从列表连接）
- `pingscan` / `arpscan` / `portscan -a -t N` / `portscan -s ssh` 等
- `stopscan`（停止探测扫描）/ `stopscan -f`（断开 WiFi）

不修改固件逻辑；分析与过滤均在电脑端完成。串口波特率与固件一致: **1500000**。

## 板上自检 (入网探测)

1. 串口连接 → 切「入网探测」→ 扫描 AP → 列表有数据
2. 选 AP + 密码 → 连接成功显示 IP
3. Ping / ARP 结果入表; 停止 ARP 后 `list -i` 有 IP
4. 全端口 / SSH 扫描有 `IP: port` 输出
5. `stopscan` / 断开 / 切回抓包模式均正常
6. 抓包模式下 `sniffraw -serial` 不受入网逻辑影响

## 常见问题

**选不到串口？**  
检查 USB 线/驱动，关闭占用该 COM 的其它串口工具，再点「选择串口」。

**开始抓包后列表为空？**  
确认已设置存储目录；确认信道是否与目标 AP 一致；先取消所有过滤勾选；确认固件已运行且 `SavePCAP` 可用。

**过滤后事件变少，数据丢了吗？**  
没有。全量在磁盘文件中；看过滤提示中的「显示 x / 文件内 y」。

**详情里为什么是英文类型名？**  
详情区按协议原始名称与 hex dump 展示，便于对照抓包；列表菜单仍为中文。

**全量文件在哪？**  
开始抓包时写入你选择的存储目录，文件名形如 `marauder_COM3_20260813_230155.pcap`。

**导出的过滤文件打不开？**  
请确认扩展名为 `.pcap`，并用 Wireshark 打开。

**入网探测连不上 WiFi / 反复复位？**  
确认密码正确且不含空格; 尽量靠近 AP; 使用稳定 USB 供电避免 BROWNOUT; 可先手动发 `stopscan` 再连接。

**全端口扫描提示 IP 列表为空？**  
需先运行 Ping 或 ARP 扫描并停止，以便固件填充 `ipList`。

## 许可

随 ESP32 Marauder 工程使用；请遵守对应开源许可与当地法律法规，仅用于自有网络与授权环境的排障分析。
