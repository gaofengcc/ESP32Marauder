/**
 * 入网探测: AP 扫描、join、Ping/ARP/Port 编排.
 */

import {
  parseApLine,
  parseIpListLine,
  parseNetworkInfoLine,
  parseProbeResultLine,
} from "./marauder_cli_parsers.js";

/** @typedef {"idle"|"scanningAp"|"connecting"|"connected"|"probing"} ProbePhase */

/**
 * @param {object} deps
 * @param {(line:string)=>Promise<void>} deps.writeLine
 * @param {import("./serial_orchestrator.js").SerialOrchestrator} deps.orchestrator
 * @param {(msg:string, cls?:string)=>void} deps.log
 */
export function createNetworkProbe(deps) {
  const { writeLine, orchestrator, log } = deps;

  /** @type {ProbePhase} */
  let phase = "idle";
  /** @type {Array<{index:number, channel:number, ssid:string, rssi:number}>} */
  let apList = [];
  /** @type {Array<{index:number, ip:string}>} */
  let ipList = [];
  /** @type {{ip:string, gateway:string, netmask:string, mac:string, ssid:string}} */
  let connectedInfo = {
    ip: "",
    gateway: "",
    netmask: "",
    mac: "",
    ssid: "",
  };
  /** @type {Array<{time:string, kind:string, ip:string, port:string, note:string}>} */
  let probeResults = [];
  /** @type {string} */
  let statusText = "未连接";
  /** @type {((s:object)=>void)|null} */
  let uiCallback = null;
  /** @type {string} */
  let activeProbeKind = "";

  function notify() {
    if (uiCallback) {
      uiCallback(getSnapshot());
    }
  }

  function setPhase(next) {
    phase = next;
    notify();
  }

  function setStatus(text) {
    statusText = text;
    notify();
  }

  function resetConnectedInfo() {
    connectedInfo = {
      ip: "",
      gateway: "",
      netmask: "",
      mac: "",
      ssid: "",
    };
  }

  function getSnapshot() {
    return {
      phase,
      statusText,
      apList: apList.slice(),
      ipList: ipList.slice(),
      connectedInfo: { ...connectedInfo },
      probeResults: probeResults.slice(),
      activeProbeKind,
    };
  }

  function addProbeResult(kind, ip, port, note) {
    probeResults.push({
      time: new Date().toLocaleTimeString(),
      kind,
      ip: ip || "",
      port: port != null ? String(port) : "",
      note: note || "",
    });
    if (probeResults.length > 5000) {
      probeResults = probeResults.slice(-4000);
    }
    notify();
  }

  /**
   * 串口逐行处理 (探测结果 + 连接信息).
   * @param {string} line
   */
  function onLine(line) {
    const info = parseNetworkInfoLine(line);
    if (info) {
      if (info.kind === "connect_failed") {
        setStatus("连接失败");
        setPhase("idle");
        resetConnectedInfo();
        return;
      }
      if (info.kind === "ip") {
        connectedInfo.ip = info.value || "";
      } else if (info.kind === "gateway") {
        connectedInfo.gateway = info.value || "";
      } else if (info.kind === "netmask") {
        connectedInfo.netmask = info.value || "";
      } else if (info.kind === "mac") {
        connectedInfo.mac = info.value || "";
        if (phase === "connecting" && connectedInfo.ip) {
          setPhase("connected");
          setStatus(`已连接 ${connectedInfo.ip}`);
        }
      }
      notify();
    }

    if (phase === "probing") {
      const pr = parseProbeResultLine(line);
      if (pr) {
        if (pr.type === "port") {
          addProbeResult("port", pr.ip, pr.port, "");
        } else if (pr.type === "host") {
          const kind = activeProbeKind || "host";
          addProbeResult(kind, pr.ip, "", "");
        }
      }
    }
  }

  /**
   * @param {number} scanDurationMs
   */
  async function scanAps(scanDurationMs = 20000) {
    if (phase === "probing" || phase === "connecting") {
      throw new Error("当前状态不可扫描 AP");
    }
    setPhase("scanningAp");
    setStatus("正在扫描周边 AP...");
    apList = [];
    notify();

    await orchestrator.send(writeLine, "stopscan", { timeoutMs: 5000 });
    await sleep(300);
    await orchestrator.send(writeLine, "scanall", {
      waitFor: "Scanning for APs",
      timeoutMs: 8000,
    });

    const sec = Math.max(5, Math.ceil(scanDurationMs / 1000));
    for (let i = sec; i > 0; i -= 1) {
      setStatus(`扫描 AP 中... ${i}s`);
      await sleep(1000);
    }

    await orchestrator.send(writeLine, "stopscan", { timeoutMs: 8000 });
    await sleep(400);

    const lines = await orchestrator.send(writeLine, "list -a", {
      collectLines: /^\[\d+\]\[CH:/,
      endWhen: /selected/,
      untilIdleMs: 400,
      timeoutMs: 8000,
    });

    apList = [];
    for (const ln of lines || []) {
      const ap = parseApLine(ln);
      if (ap) {
        apList.push(ap);
      }
    }
    apList.sort((a, b) => a.index - b.index);

    setPhase("idle");
    if (!apList.length) {
      setStatus("扫描完成, 未发现 AP");
      log("未发现 AP, 可重试或靠近路由器", "sys");
    } else {
      setStatus(`扫描完成, 发现 ${apList.length} 个 AP`);
      log(`AP 列表 ${apList.length} 条`, "sys");
    }
    notify();
    return apList.slice();
  }

  /**
   * @param {number} apIndex
   * @param {string} password
   */
  async function joinAp(apIndex, password) {
    if (phase === "scanningAp" || phase === "probing") {
      throw new Error("请先停止当前任务");
    }
    const ap = apList.find((a) => a.index === apIndex);
    if (!ap) {
      throw new Error("请先扫描 AP 并选择有效项");
    }
    if (!password) {
      throw new Error("请输入 WiFi 密码");
    }
    if (/\s/.test(password)) {
      throw new Error("密码不能含空格 (Marauder CLI 限制)");
    }

    setPhase("connecting");
    setStatus(`正在连接 ${ap.ssid}...`);
    resetConnectedInfo();
    connectedInfo.ssid = ap.ssid;
    notify();

    await orchestrator.send(writeLine, "stopscan", { timeoutMs: 5000 });
    await sleep(300);

    const cmd = `join -a ${apIndex} -p ${password}`;
    try {
      await orchestrator.send(writeLine, cmd, {
        waitFor: /IP address:|Could not connect to WiFi network/,
        timeoutMs: 20000,
      });
    } catch (err) {
      setPhase("idle");
      setStatus("连接超时或失败");
      throw err;
    }

    if (!connectedInfo.ip) {
      setPhase("idle");
      setStatus("连接失败");
      throw new Error("未能获取 IP, 请检查密码或信号");
    }

    setPhase("connected");
    setStatus(`已连接 ${connectedInfo.ip}`);
    log(`已连接 ${ap.ssid} / ${connectedInfo.ip}`, "sys");
    notify();
    return { ...connectedInfo };
  }

  async function refreshIpList() {
    const lines = await orchestrator.send(writeLine, "list -i", {
      collectLines: /^\[\d+\]\s+\d+\.\d+\.\d+\.\d+$/,
      endWhen: /^# list -i/,
      untilIdleMs: 500,
      timeoutMs: 8000,
    });
    ipList = [];
    for (const ln of lines || []) {
      const item = parseIpListLine(ln);
      if (item) {
        ipList.push(item);
      }
    }
    ipList.sort((a, b) => a.index - b.index);
    notify();
    return ipList.slice();
  }

  async function startPingScan() {
    ensureConnectedIdle();
    probeResults = [];
    activeProbeKind = "ping";
    setPhase("probing");
    setStatus("Ping 扫描中...");
    await orchestrator.send(writeLine, "pingscan", {
      waitFor: "Starting Ping Scan",
      timeoutMs: 8000,
    });
    notify();
  }

  async function startArpScan() {
    ensureConnectedIdle();
    probeResults = [];
    activeProbeKind = "arp";
    setPhase("probing");
    setStatus("ARP 扫描中...");
    await orchestrator.send(writeLine, "arpscan", {
      waitFor: "Starting ARP Scan",
      timeoutMs: 8000,
    });
    notify();
  }

  async function stopProbeScan() {
    if (phase !== "probing") {
      return;
    }
    await orchestrator.send(writeLine, "stopscan", { timeoutMs: 8000 });
    activeProbeKind = "";
    setPhase("connected");
    setStatus(`已连接 ${connectedInfo.ip || ""}`.trim());
    try {
      await refreshIpList();
    } catch (_) {
      /* ignore */
    }
    log("已停止探测扫描", "sys");
  }

  /**
   * @param {number} ipIndex
   */
  async function startPortScanAll(ipIndex) {
    ensureConnectedIdle();
    if (!ipList.length) {
      throw new Error("IP 列表为空, 请先运行 Ping 或 ARP 扫描");
    }
    const item = ipList.find((x) => x.index === ipIndex);
    if (!item) {
      throw new Error("无效 IP 索引");
    }
    activeProbeKind = "port";
    setPhase("probing");
    setStatus(`全端口扫描 ${item.ip}...`);
    await orchestrator.send(writeLine, `portscan -a -t ${ipIndex}`, {
      waitFor: /Starting|Selected:/,
      timeoutMs: 8000,
    });
    notify();
  }

  /**
   * @param {string} service ssh|telnet|dns|http|https|smtp|rdp
   */
  async function startServiceScan(service) {
    ensureConnectedIdle();
    const name = (service || "").toLowerCase();
    activeProbeKind = `svc-${name}`;
    setPhase("probing");
    setStatus(`${name.toUpperCase()} 服务扫描中...`);
    await orchestrator.send(writeLine, `portscan -s ${name}`, {
      waitFor: /Starting|port scan/i,
      timeoutMs: 8000,
    });
    notify();
  }

  function ensureConnectedIdle() {
    if (phase !== "connected") {
      throw new Error("请先连接 WiFi");
    }
  }

  /**
   * @param {{disconnect?:boolean}} opts
   */
  async function stopAll(opts = {}) {
    orchestrator.cancel();
    try {
      if (opts.disconnect) {
        await orchestrator.send(writeLine, "stopscan -f", { timeoutMs: 8000 });
      } else if (phase === "probing") {
        await orchestrator.send(writeLine, "stopscan", { timeoutMs: 8000 });
      } else {
        await orchestrator.send(writeLine, "stopscan", { timeoutMs: 5000 });
      }
    } catch (_) {
      /* ignore */
    }
    activeProbeKind = "";
    apList = [];
    ipList = [];
    probeResults = [];
    resetConnectedInfo();
    setPhase("idle");
    setStatus("未连接");
    notify();
  }

  function clearResults() {
    probeResults = [];
    notify();
  }

  function onUiChange(cb) {
    uiCallback = cb;
  }

  return {
    onLine,
    scanAps,
    joinAp,
    refreshIpList,
    startPingScan,
    startArpScan,
    stopProbeScan,
    startPortScanAll,
    startServiceScan,
    stopAll,
    clearResults,
    onUiChange,
    getSnapshot,
    getPhase: () => phase,
  };
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

/**
 * 导出探测结果为 CSV 文本.
 * @param {Array<{time:string, kind:string, ip:string, port:string, note:string}>} rows
 */
export function probeResultsToCsv(rows) {
  const header = "time,kind,ip,port,note\n";
  const body = (rows || [])
    .map((r) =>
      [r.time, r.kind, r.ip, r.port, r.note]
        .map((c) => `"${String(c).replace(/"/g, '""')}"`)
        .join(",")
    )
    .join("\n");
  return header + body;
}
