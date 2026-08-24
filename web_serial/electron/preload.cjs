const { contextBridge, ipcRenderer } = require("electron");

/**
 * 向页面暴露串口选择与抓包落盘桥接.
 * 运行上下文: Electron preload.
 */
contextBridge.exposeInMainWorld("marauderDesktop", {
  isElectron: true,
  /**
   * 监听主进程下发的串口列表, 需展示选择 UI.
   * @param {(ports: Array<{portId:string, portName:string, displayName:string, label:string}>) => void} cb
   */
  onSerialPortPicker(cb) {
    ipcRenderer.on("serial-port-picker", (_event, ports) => {
      cb(ports || []);
    });
  },
  /**
   * 用户选定串口后回传 portId; 传空字符串表示取消.
   * @param {string} portId
   */
  chooseSerialPort(portId) {
    ipcRenderer.send("serial-port-chosen", portId || "");
  },
  /** 选择全量抓包存储目录 */
  chooseSaveDir() {
    return ipcRenderer.invoke("capture:chooseSaveDir");
  },
  /** 查询当前存储目录与抓包文件路径 */
  getSaveDir() {
    return ipcRenderer.invoke("capture:getSaveDir");
  },
  /**
   * 开始落盘 (新建 pcap 文件).
   * @param {{portName:string, listenChannel?:string}} opts
   */
  startCaptureFile(opts) {
    return ipcRenderer.invoke("capture:start", opts || {});
  },
  /**
   * 实时追加 PCAP 字节.
   * @param {Uint8Array|ArrayBuffer} bytes
   */
  appendCaptureBytes(bytes) {
    return ipcRenderer.invoke("capture:append", bytes);
  },
  /** 停止写入并关闭文件句柄 (保留路径供列表/导出) */
  stopCaptureFile() {
    return ipcRenderer.invoke("capture:stop");
  },
  /**
   * 从落盘文件列举帧摘要.
   * @param {object} filter
   * @param {{limit?:number}} options
   */
  listFrames(filter, options) {
    return ipcRenderer.invoke("capture:list", filter || {}, options || {});
  },
  /**
   * 按文件偏移读取一帧原始字节.
   * @param {number} fileOffset
   * @param {number} byteLen
   */
  readFrameRaw(fileOffset, byteLen) {
    return ipcRenderer.invoke("capture:readRaw", fileOffset, byteLen);
  },
  /**
   * 导出当前过滤命中的 PCAP.
   * @param {object} filter
   */
  exportFilteredPcap(filter) {
    return ipcRenderer.invoke("capture:exportFiltered", filter || {});
  },
  /** 结束会话引用 (不删除磁盘文件) */
  clearCaptureSession() {
    return ipcRenderer.invoke("capture:clearSession");
  },
});
