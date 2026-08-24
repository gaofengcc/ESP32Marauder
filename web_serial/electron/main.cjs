const { app, BrowserWindow, session, ipcMain, Menu, shell } = require("electron");
const path = require("path");
const captureStore = require("./capture_store.cjs");

/** @type {((portId: string) => void) | null} */
let pendingSerialCallback = null;

/**
 * @param {Electron.IpcMainInvokeEvent} event
 * @returns {Electron.BrowserWindow|null}
 */
function windowFromEvent(event) {
  return BrowserWindow.fromWebContents(event.sender);
}

/**
 * 注册抓包落盘相关 IPC.
 * 运行上下文: Electron 主进程.
 */
function setupCaptureIpc() {
  ipcMain.handle("capture:chooseSaveDir", async (event) => {
    return captureStore.chooseSaveDir(windowFromEvent(event));
  });
  ipcMain.handle("capture:getSaveDir", async () => {
    return { dir: captureStore.getSaveDir(), path: captureStore.getCapturePath() };
  });
  ipcMain.handle("capture:start", async (_event, opts) => {
    return captureStore.startCaptureFile(opts || {});
  });
  ipcMain.handle("capture:append", async (_event, bytes) => {
    return captureStore.appendCaptureBytes(bytes);
  });
  ipcMain.handle("capture:stop", async () => {
    return captureStore.stopCaptureFile();
  });
  ipcMain.handle("capture:list", async (_event, filter, options) => {
    return captureStore.listFrames(filter || {}, options || {});
  });
  ipcMain.handle("capture:readRaw", async (_event, fileOffset, byteLen) => {
    return captureStore.readFrameRaw(fileOffset, byteLen);
  });
  ipcMain.handle("capture:exportFiltered", async (event, filter) => {
    return captureStore.exportFilteredPcap(windowFromEvent(event), filter || {});
  });
  ipcMain.handle("capture:clearSession", async () => {
    return captureStore.clearSession();
  });
}

/**
 * 安装中文应用菜单 (替换默认 File/Edit 英文菜单).
 * 运行上下文: Electron 主进程.
 */
function setupChineseMenu() {
  const isMac = process.platform === "darwin";
  const template = [
    ...(isMac
      ? [
          {
            label: app.name,
            submenu: [
              { role: "about", label: "关于" },
              { type: "separator" },
              { role: "services", label: "服务" },
              { type: "separator" },
              { role: "hide", label: "隐藏" },
              { role: "hideOthers", label: "隐藏其他" },
              { role: "unhide", label: "全部显示" },
              { type: "separator" },
              { role: "quit", label: "退出" },
            ],
          },
        ]
      : []),
    {
      label: "文件",
      submenu: [
        isMac
          ? { role: "close", label: "关闭窗口" }
          : { role: "quit", label: "退出" },
      ],
    },
    {
      label: "编辑",
      submenu: [
        { role: "undo", label: "撤销" },
        { role: "redo", label: "重做" },
        { type: "separator" },
        { role: "cut", label: "剪切" },
        { role: "copy", label: "复制" },
        { role: "paste", label: "粘贴" },
        { role: "delete", label: "删除" },
        { type: "separator" },
        { role: "selectAll", label: "全选" },
      ],
    },
    {
      label: "查看",
      submenu: [
        { role: "reload", label: "重新加载" },
        { role: "forceReload", label: "强制重新加载" },
        { role: "toggleDevTools", label: "开发者工具" },
        { type: "separator" },
        { role: "resetZoom", label: "实际大小" },
        { role: "zoomIn", label: "放大" },
        { role: "zoomOut", label: "缩小" },
        { type: "separator" },
        { role: "togglefullscreen", label: "切换全屏" },
      ],
    },
    {
      label: "窗口",
      submenu: [
        { role: "minimize", label: "最小化" },
        { role: "zoom", label: "缩放" },
        ...(isMac
          ? [
              { type: "separator" },
              { role: "front", label: "全部置于前面" },
            ]
          : [{ role: "close", label: "关闭" }]),
      ],
    },
    {
      label: "帮助",
      submenu: [
        {
          label: "使用说明",
          click: async () => {
            const win = BrowserWindow.getFocusedWindow();
            if (win) {
              win.webContents.executeJavaScript(
                'alert("1. 设置全量抓包存储目录\\n2. 选择串口连接设备\\n3. 开始抓包后实时写入磁盘\\n4. 列表从文件读取, 可导出当前过滤 PCAP 用 Wireshark 查看");'
              );
            }
          },
        },
        {
          label: "项目主页",
          click: async () => {
            await shell.openExternal(
              "https://github.com/justcallmekoko/ESP32Marauder"
            );
          },
        },
      ],
    },
  ];

  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

/**
 * 创建主窗口.
 * 运行上下文: Electron 主进程.
 */
function createWindow() {
  const win = new BrowserWindow({
    width: 1280,
    height: 860,
    minWidth: 960,
    minHeight: 640,
    title: "ESP32 Marauder - WiFi 管理帧分析",
    webPreferences: {
      preload: path.join(__dirname, "preload.cjs"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  win.loadFile(path.join(__dirname, "..", "index.html"));
}

/**
 * 格式化串口显示名, 优先 COMx / tty 名.
 * @param {{portId:string, portName?:string, displayName?:string}} port
 */
function formatPortLabel(port) {
  const name = port.portName || "";
  const disp = port.displayName || "";
  if (name && disp && name !== disp) {
    return `${name}  ·  ${disp}`;
  }
  return name || disp || port.portId;
}

/**
 * 放行 Web Serial, 并由页面 UI 选择串口 (绝不静默自动选).
 */
function setupSerialPermissions() {
  session.defaultSession.setPermissionRequestHandler(
    (_webContents, permission, callback) => {
      callback(permission === "serial");
    }
  );

  session.defaultSession.setDevicePermissionHandler((details) => {
    return details.deviceType === "serial";
  });

  ipcMain.on("serial-port-chosen", (_event, portId) => {
    if (pendingSerialCallback) {
      const cb = pendingSerialCallback;
      pendingSerialCallback = null;
      cb(typeof portId === "string" ? portId : "");
    }
  });

  session.defaultSession.on(
    "select-serial-port",
    (event, portList, webContents, callback) => {
      event.preventDefault();

      if (pendingSerialCallback) {
        pendingSerialCallback("");
        pendingSerialCallback = null;
      }

      const ports = (portList || []).map((p) => ({
        portId: p.portId,
        portName: p.portName || "",
        displayName: p.displayName || "",
        label: formatPortLabel(p),
      }));

      if (ports.length === 0) {
        webContents.send("serial-port-picker", []);
        pendingSerialCallback = callback;
        return;
      }

      pendingSerialCallback = callback;
      webContents.send("serial-port-picker", ports);
    }
  );
}

app.whenReady().then(() => {
  setupChineseMenu();
  setupSerialPermissions();
  setupCaptureIpc();
  createWindow();
  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createWindow();
    }
  });
});

app.on("before-quit", () => {
  try {
    captureStore.stopCaptureFile();
  } catch (_) {
    /* ignore */
  }
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") {
    app.quit();
  }
});
