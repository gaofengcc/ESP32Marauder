# ESP32 Marauder · Web 管理页 / WiFi 管理帧抓包 / 入网探测工具

本分支在 ESP32 Marauder 固件基础上增加了基于 Electron + Web Serial 的桌面管理页，适用于无屏 ESP32 Marauder 的串口抓包、过滤、导出和局域网探测。

> 说明: 这里的“Web”指桌面端 Web Serial 管理页，不是固件内置网页服务。

详细使用、开发与打包说明见 [web_serial/README.md](web_serial/README.md)。

## 主要能力

- **抓包监听**: 持续抓取 2.4G WiFi 空口帧，实时写入磁盘并在本地解析管理帧
- **入网探测**: 扫描周边 AP、连接 WiFi，并执行 Ping / ARP / 端口 / 服务扫描
- **文件化查看**: 过滤、事件表、详情 hex 都基于落盘文件，不依赖内存堆全量保存
- **导出能力**: 可按当前过滤导出 `.pcap`，探测结果可导出 CSV
- **Windows 运行**: 提供 `start-win.bat` 和打包版 exe，便于直接使用

## 快速开始

1. 直接使用打包版:

   `web_serial/dist/MarauderWifiMgmt-*-portable.exe`

   或在 `web_serial/` 目录执行 `start-win.bat`

2. 开发调试:

   ```bash
   cd web_serial
   npm install
   npm start
   ```

3. 连接开发板:

   - 使用 USB CDC 口
   - 串口波特率固定为 `1500000`

## 常用流程

**抓包监听**

- 选择串口
- 选择存储目录
- 需要时设置信道
- 点击开始抓包

**入网探测**

- 选择串口后切换到入网探测
- 扫描周边 AP
- 选择 AP 并输入密码
- 执行 Ping / ARP / 端口 / 服务扫描

## 目录提示

- `esp32_marauder/`: 固件源码
- `web_serial/`: Web 管理页源码
- `installer/`: 打包与安装配置
- `tools/`: 辅助脚本和测试
- `pictures/`: 项目图片

## 与固件的关系

桌面端通过 Marauder CLI 与固件交互，核心命令包括:

- `scanall` / `stopscan` / `list -a`
- `join -a <index> -p <password>`
- `pingscan` / `arpscan` / `portscan`
- `sniffraw -serial`

管理页本身不改变抓包逻辑，只负责串口编排、展示、落盘和导出。

## 打包

```bash
cd web_serial
npm install
npm run dist:win
```

可选安装包:

```bash
npm run dist:win-nsis
```

## 许可

随 ESP32 Marauder 工程使用；请遵守对应开源许可与当地法律法规，仅用于自有网络与授权环境的排障分析。
