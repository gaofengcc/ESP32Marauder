import {
  MGMT_SUBTYPES,
  FRAME_TYPE,
  buildReconnectVerdict,
  normalizeMac,
} from "./wifi_mgmt.js";
import { SerialPcapExtractor } from "./pcap.js";
import { SerialOrchestrator, LineBuffer } from "./serial_orchestrator.js";
import { createNetworkProbe, probeResultsToCsv } from "./network_probe.js";

const BAUD = 1500000;

const state = {
  port: null,
  reader: null,
  keepReading: false,
  appMode: "capture",
  capturing: false,
  channel: "",
  portName: "",
  saveDir: "",
  capturePath: "",
  /** 当前列表页帧摘要 (无 raw, 来自磁盘) */
  listedFrames: [],
  listMeta: {
    totalInFile: 0,
    totalMatched: 0,
    fileSize: 0,
  },
  counts: Object.create(null),
};

const orchestrator = new SerialOrchestrator();
const lineBuffer = new LineBuffer();

const els = {};
let refreshTimer = null;
let refreshInFlight = false;
let pendingRefresh = false;

function $(id) {
  return document.getElementById(id);
}

function bindEls() {
  [
    "btnConnect",
    "btnDisconnect",
    "btnStart",
    "btnStop",
    "btnClear",
    "btnDownloadFiltered",
    "btnChooseDir",
    "btnSend",
    "connStatus",
    "inputChannel",
    "chkMacSrc",
    "chkMacDst",
    "chkSsid",
    "inputMacSrc",
    "inputMacDst",
    "inputSsid",
    "chkReconnect",
    "subtypeFilters",
    "statBar",
    "verdict",
    "frameTableBody",
    "frameDetail",
    "logView",
    "cliInput",
    "serialSupport",
    "portModal",
    "portList",
    "btnPortCancel",
    "storagePath",
    "captureFileHint",
    "filterHint",
    "modeCapture",
    "modeNetwork",
    "networkPanel",
    "inputScanSec",
    "selectAp",
    "inputWifiPassword",
    "selectIp",
    "btnScanAp",
    "btnJoinWifi",
    "btnDisconnectWifi",
    "networkStatus",
    "networkInfo",
    "btnPingScan",
    "btnArpScan",
    "btnStopProbe",
    "btnPortScanAll",
    "btnExportProbe",
    "btnClearProbe",
    "probeTableBody",
  ].forEach((id) => {
    els[id] = $(id);
  });
}

function isElectron() {
  return !!(window.marauderDesktop && window.marauderDesktop.isElectron);
}

/**
 * 展示串口列表供用户点选.
 * @param {Array<{portId:string, label:string, portName?:string}>} ports
 */
function showPortPicker(ports) {
  els.portList.innerHTML = "";
  if (!ports.length) {
    const empty = document.createElement("p");
    empty.className = "modal-empty";
    empty.textContent =
      "未检测到串口. 请检查 USB 连接、驱动, 以及是否被其它串口工具占用.";
    els.portList.appendChild(empty);
  } else {
    ports.forEach((p) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "port-item";
      btn.textContent = p.label || p.portName || p.portId;
      btn.addEventListener("click", () => {
        state.portName = p.portName || p.label || p.portId || "port";
        hidePortPicker();
        if (isElectron()) {
          window.marauderDesktop.chooseSerialPort(p.portId);
        }
      });
      els.portList.appendChild(btn);
    });
  }
  els.portModal.classList.remove("hidden");
  els.portModal.setAttribute("aria-hidden", "false");
}

function hidePortPicker() {
  els.portModal.classList.add("hidden");
  els.portModal.setAttribute("aria-hidden", "true");
  if (document.activeElement && document.activeElement.blur) {
    document.activeElement.blur();
  }
}

function cancelPortPicker() {
  hidePortPicker();
  if (isElectron()) {
    window.marauderDesktop.chooseSerialPort("");
  }
}

function portLabelFromInfo(port) {
  try {
    const info = port.getInfo ? port.getInfo() : {};
    if (info.usbVendorId != null) {
      const vid = info.usbVendorId.toString(16).padStart(4, "0");
      const pid = (info.usbProductId || 0).toString(16).padStart(4, "0");
      return `USB ${vid}:${pid}`;
    }
  } catch (_) {
    /* ignore */
  }
  return "已选串口";
}

function log(text, cls = "") {
  const line = document.createElement("div");
  if (cls) {
    line.className = cls;
  }
  line.textContent = text;
  els.logView.appendChild(line);
  els.logView.scrollTop = els.logView.scrollHeight;
}

function setStatus(text, ok) {
  els.connStatus.textContent = text;
  els.connStatus.dataset.state = ok ? "ok" : "off";
}

function selectedSubtypes() {
  const boxes = els.subtypeFilters.querySelectorAll(
    'input[type=checkbox]:not([value="data"])'
  );
  const set = new Set();
  let anyChecked = false;
  let total = 0;
  boxes.forEach((b) => {
    total += 1;
    if (b.checked) {
      const n = Number(b.value);
      if (!Number.isNaN(n)) {
        set.add(n);
      }
      anyChecked = true;
    }
  });
  if (!anyChecked) {
    return [-1];
  }
  if (set.size >= total) {
    return null;
  }
  return [...set];
}

/**
 * @returns {{value:string, invalid:boolean}}
 */
function parseMacField(el) {
  const raw = (el?.value || "").trim();
  if (!raw) {
    return { value: "", invalid: false };
  }
  const mac = normalizeMac(raw);
  return { value: mac || "", invalid: mac === null };
}

/**
 * @returns {object}
 */
function currentFilter() {
  const srcEnabled = !!(els.chkMacSrc && els.chkMacSrc.checked);
  const dstEnabled = !!(els.chkMacDst && els.chkMacDst.checked);
  const ssidEnabled = !!(els.chkSsid && els.chkSsid.checked);

  const src = srcEnabled
    ? parseMacField(els.inputMacSrc)
    : { value: "", invalid: false };
  const dst = dstEnabled
    ? parseMacField(els.inputMacDst)
    : { value: "", invalid: false };
  const ssidRaw = ssidEnabled ? (els.inputSsid.value || "").trim() : "";

  const srcMac = srcEnabled && src.value ? src.value : "";
  const dstMac = dstEnabled && dst.value ? dst.value : "";
  const ssid = ssidEnabled && ssidRaw ? ssidRaw : "";

  return {
    srcMac,
    dstMac,
    ssid,
    subtypes: selectedSubtypes(),
    types: null,
    macInvalid:
      (srcEnabled && !!(els.inputMacSrc.value || "").trim() && src.invalid) ||
      (dstEnabled && !!(els.inputMacDst.value || "").trim() && dst.invalid),
    srcEnabled,
    dstEnabled,
    ssidEnabled,
  };
}

/**
 * 供主进程过滤的纯 JSON 条件.
 */
function filterForIpc() {
  const filter = currentFilter();
  const showData = $("show_data")?.checked;
  return {
    srcMac: filter.macInvalid ? "" : filter.srcMac,
    dstMac: filter.macInvalid ? "" : filter.dstMac,
    ssid: filter.ssid,
    subtypes: filter.subtypes,
    types: null,
    hideData: !showData,
  };
}

function frameChannelText(f) {
  if (f.channel != null && f.channel !== "") {
    return String(f.channel);
  }
  if (f.listenChannel) {
    return String(f.listenChannel);
  }
  if (state.channel) {
    return String(state.channel);
  }
  return "-";
}

function renderSubtypeFilters() {
  const prefer = new Set([0, 1, 2, 3, 4, 5, 8, 10, 11, 12, 13]);
  const frag = document.createDocumentFragment();
  Object.keys(MGMT_SUBTYPES)
    .map(Number)
    .sort((a, b) => a - b)
    .forEach((sub) => {
      if (!prefer.has(sub) && MGMT_SUBTYPES[sub] === "保留") {
        return;
      }
      const id = `sub_${sub}`;
      const label = document.createElement("label");
      label.className = "chip";
      label.innerHTML = `<input type="checkbox" id="${id}" value="${sub}" checked> <span>${MGMT_SUBTYPES[sub]}</span>`;
      frag.appendChild(label);
    });
  const dataLabel = document.createElement("label");
  dataLabel.className = "chip";
  dataLabel.innerHTML =
    '<input type="checkbox" id="show_data" value="data" checked> <span>数据帧 / EAPOL握手</span>';
  frag.appendChild(dataLabel);
  els.subtypeFilters.appendChild(frag);
}

function applyReconnectPreset(on) {
  const joinLeave = new Set([0, 1, 2, 3, 4, 5, 10, 11, 12]);
  els.subtypeFilters.querySelectorAll("input[type=checkbox]").forEach((b) => {
    if (b.value === "data") {
      b.checked = !on;
      return;
    }
    const n = Number(b.value);
    b.checked = on ? joinLeave.has(n) : true;
  });
  scheduleRefreshFromFile();
  updateVerdict();
}

function renderStats() {
  const entries = Object.entries(state.counts).sort((a, b) => b[1] - a[1]);
  if (!entries.length) {
    els.statBar.textContent = "尚无帧";
    return;
  }
  els.statBar.innerHTML = entries
    .slice(0, 12)
    .map(
      ([k, v]) =>
        `<span class="stat"><b>${v}</b> ${k.replace(/</g, "&lt;")}</span>`
    )
    .join("");
}

function renderFilterHint() {
  const el = els.filterHint;
  if (!el) {
    return;
  }
  const filter = currentFilter();
  const shown = state.listMeta.totalMatched;
  const total = state.listMeta.totalInFile;
  const parts = [];
  if (filter.macInvalid) {
    el.textContent = `已勾选的 MAC 格式无效 (该条件未生效) · 显示 ${shown} / 文件内 ${total}`;
    el.className = "filter-hint bad";
    return;
  }
  if (filter.srcMac) {
    parts.push(`源=${filter.srcMac}`);
  } else if (filter.srcEnabled) {
    parts.push("源MAC已勾选但未填写");
  }
  if (filter.dstMac) {
    parts.push(`目的=${filter.dstMac}`);
  } else if (filter.dstEnabled) {
    parts.push("目的MAC已勾选但未填写");
  }
  if (filter.ssid) {
    parts.push(`SSID含"${filter.ssid}"`);
  } else if (filter.ssidEnabled) {
    parts.push("SSID已勾选但未填写");
  }
  const sizeKb = (state.listMeta.fileSize / 1024).toFixed(1);
  if (filter.srcMac || filter.dstMac || filter.ssid) {
    el.textContent = `展示过滤已生效: ${parts.join(", ")} · 显示 ${shown} / 文件内 ${total} · ${sizeKb} KB`;
    el.className = "filter-hint ok";
  } else {
    el.textContent = `未勾选生效过滤 · 显示 ${shown} / 文件内 ${total} · ${sizeKb} KB (勾选并填写后才过滤)`;
    el.className = "filter-hint";
  }
}

function renderTable() {
  const body = els.frameTableBody;
  body.innerHTML = "";
  const list = state.listedFrames;
  list.forEach((f) => {
    const tr = document.createElement("tr");
    tr.tabIndex = 0;
    tr.innerHTML = `
      <td>${f.index}</td>
      <td>${f.subtypeName || f.typeName}</td>
      <td>${escapeHtml(frameChannelText(f))}</td>
      <td>${f.addr2 || "-"}</td>
      <td>${f.addr1 || "-"}</td>
      <td>${f.ssid ? escapeHtml(f.ssid) : "-"}</td>
      <td>${f.statusText || f.reasonText || "-"}</td>`;
    tr.addEventListener("click", () => showDetail(f));
    body.appendChild(tr);
  });
  renderFilterHint();
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

const RAW_TYPE = ["Management", "Control", "Data", "Extension"];
const RAW_MGMT_SUBTYPE = {
  0: "Association Request",
  1: "Association Response",
  2: "Reassociation Request",
  3: "Reassociation Response",
  4: "Probe Request",
  5: "Probe Response",
  6: "Timing Advertisement",
  8: "Beacon",
  9: "ATIM",
  10: "Disassociation",
  11: "Authentication",
  12: "Deauthentication",
  13: "Action",
  14: "Action No Ack",
};

/**
 * @param {Uint8Array} bytes
 */
function formatHexDump(bytes) {
  const lines = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const chunk = bytes.slice(i, i + 16);
    const hex = [...chunk]
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(" ")
      .padEnd(16 * 3 - 1, " ");
    const ascii = [...chunk]
      .map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : "."))
      .join("");
    lines.push(`${i.toString(16).padStart(4, "0")}  ${hex}  |${ascii}|`);
  }
  return lines.join("\n");
}

/**
 * 点击事件后从文件读取原始数据并展示.
 */
async function showDetail(f) {
  if (!isElectron()) {
    els.frameDetail.textContent = "详情读取需要桌面版 (Electron).";
    return;
  }
  els.frameDetail.textContent = "正在从文件读取原始帧...";
  try {
    const rawArr = await window.marauderDesktop.readFrameRaw(
      f.fileOffset,
      f.inclLen
    );
    const raw = rawArr instanceof Uint8Array ? rawArr : new Uint8Array(rawArr);
    const fc0 = raw.length > 0 ? raw[0] : 0;
    const fc1 = raw.length > 1 ? raw[1] : 0;
    const fc = fc0 | (fc1 << 8);
    const type = f.type;
    const subtype = f.subtype;
    const typeName = RAW_TYPE[type] || String(type);
    const subtypeName =
      type === FRAME_TYPE.MGMT
        ? RAW_MGMT_SUBTYPE[subtype] || `subtype ${subtype}`
        : `subtype ${subtype}`;

    const header = [
      `#${f.index}  ${typeName}/${subtypeName}`,
      `len=${raw.length}`,
      `fc=0x${fc.toString(16).padStart(4, "0")} (raw ${fc0
        .toString(16)
        .padStart(2, "0")} ${fc1.toString(16).padStart(2, "0")})`,
      `type=${type} subtype=${subtype}`,
      `addr1=${f.addr1}`,
      `addr2=${f.addr2}`,
      `addr3=${f.addr3}`,
      `file_offset=${f.fileOffset}`,
    ];
    if (f.ssid) {
      header.push(`ssid=${f.ssid}`);
    }
    if (f.channel != null) {
      header.push(`ds_param_channel=${f.channel}`);
    }
    if (f.status != null) {
      header.push(`status=${f.status}`);
    }
    if (f.reason != null) {
      header.push(`reason=${f.reason}`);
    }

    els.frameDetail.textContent = `${header.join("\n")}\n\n--- raw frame (${raw.length} bytes) ---\n${formatHexDump(raw)}`;
  } catch (err) {
    els.frameDetail.textContent = `读取失败: ${err.message || String(err)}`;
  }
}

async function updateVerdict() {
  if (!els.chkReconnect.checked) {
    els.verdict.className = "verdict";
    els.verdict.textContent =
      "全量实时写入磁盘; 过滤只影响列表. 勾选「重连诊断预设」可生成结论文案.";
    return;
  }
  if (!isElectron() || !state.capturePath) {
    els.verdict.className = "verdict";
    els.verdict.textContent = "尚无抓包文件, 无法生成诊断结论.";
    return;
  }
  try {
    const filter = filterForIpc();
    const res = await window.marauderDesktop.listFrames(
      {
        srcMac: filter.srcMac,
        dstMac: filter.dstMac,
        ssid: filter.ssid,
        subtypes: null,
        hideData: true,
      },
      { limit: 3000 }
    );
    const frames = (res.frames || []).filter((f) => f.type === FRAME_TYPE.MGMT);
    const v = buildReconnectVerdict(frames, filter.ssid);
    els.verdict.className = `verdict ${v.level}`;
    els.verdict.textContent = v.text;
  } catch (err) {
    els.verdict.className = "verdict";
    els.verdict.textContent = `诊断失败: ${err.message || String(err)}`;
  }
}

function updateStorageUi() {
  if (els.storagePath) {
    els.storagePath.textContent = state.saveDir || "未设置";
  }
  if (els.captureFileHint) {
    els.captureFileHint.textContent = state.capturePath
      ? `当前文件: ${state.capturePath}`
      : "当前文件: 尚未开始抓包";
  }
}

async function refreshSaveDir() {
  if (!isElectron()) {
    return;
  }
  try {
    const res = await window.marauderDesktop.getSaveDir();
    state.saveDir = res.dir || "";
    if (res.path) {
      state.capturePath = res.path;
    }
    updateStorageUi();
  } catch (_) {
    /* ignore */
  }
}

async function chooseSaveDir() {
  if (!isElectron()) {
    alert("设置存储目录需要桌面版 (Electron / 打包 exe).");
    return;
  }
  const res = await window.marauderDesktop.chooseSaveDir();
  if (res && res.ok) {
    state.saveDir = res.dir || "";
    updateStorageUi();
    log(`存储目录: ${state.saveDir}`, "sys");
  }
}

/**
 * 从磁盘文件刷新列表 (节流).
 */
function scheduleRefreshFromFile() {
  if (refreshTimer) {
    return;
  }
  refreshTimer = setTimeout(() => {
    refreshTimer = null;
    refreshFromFile().catch((e) => log(`刷新列表失败: ${e.message}`, "err"));
  }, 400);
}

async function refreshFromFile() {
  if (!isElectron()) {
    return;
  }
  if (!state.capturePath && !state.capturing) {
    state.listedFrames = [];
    state.listMeta = { totalInFile: 0, totalMatched: 0, fileSize: 0 };
    state.counts = Object.create(null);
    renderTable();
    renderStats();
    return;
  }
  if (refreshInFlight) {
    pendingRefresh = true;
    return;
  }
  refreshInFlight = true;
  try {
    const res = await window.marauderDesktop.listFrames(filterForIpc(), {
      limit: 500,
    });
    state.listedFrames = res.frames || [];
    state.listMeta = {
      totalInFile: res.totalInFile || 0,
      totalMatched: res.totalMatched || 0,
      fileSize: res.fileSize || 0,
    };
    if (res.path) {
      state.capturePath = res.path;
      updateStorageUi();
    }
    state.counts = res.counts || Object.create(null);
    renderTable();
    renderStats();
  } finally {
    refreshInFlight = false;
    if (pendingRefresh) {
      pendingRefresh = false;
      scheduleRefreshFromFile();
    }
  }
}

const extractor = new SerialPcapExtractor();

const networkProbe = createNetworkProbe({
  writeLine,
  orchestrator,
  log,
});

lineBuffer.onLine = (line) => {
  const trimmed = (line || "").trim();
  if (!trimmed) {
    return;
  }
  log(trimmed, "rx");
  orchestrator.onLine(trimmed);
  networkProbe.onLine(trimmed);
};

extractor.onText = (text) => {
  if (!text || state.appMode !== "capture") {
    return;
  }
  log(text, "rx");
};

extractor.onPcapChunk = (chunk) => {
  if (state.appMode !== "capture" || !state.capturing || !isElectron()) {
    return;
  }
  // 拷贝一份再跨进程传递, 避免底层缓冲被后续读取覆盖
  const copy =
    chunk instanceof Uint8Array
      ? chunk.slice(0)
      : new Uint8Array(chunk);
  window.marauderDesktop
    .appendCaptureBytes(copy)
    .then(() => {
      scheduleRefreshFromFile();
    })
    .catch((err) => {
      log(`落盘失败: ${err.message || String(err)}`, "err");
    });
};

async function writeLine(line) {
  if (!state.port || !state.port.writable) {
    throw new Error("串口未连接");
  }
  const writer = state.port.writable.getWriter();
  try {
    await writer.write(new TextEncoder().encode(`${line}\n`));
    log(`> ${line}`, "tx");
  } finally {
    writer.releaseLock();
  }
}

function applyModeVisibility() {
  const capture = state.appMode === "capture";
  document.querySelectorAll(".capture-only").forEach((el) => {
    el.classList.toggle("hidden", !capture);
  });
  document.querySelectorAll(".network-only").forEach((el) => {
    el.classList.toggle("hidden", capture);
  });
  if (els.modeCapture) {
    els.modeCapture.checked = capture;
  }
  if (els.modeNetwork) {
    els.modeNetwork.checked = !capture;
  }
  updateModeButtons();
}

function updateModeButtons() {
  const connected = !!state.port;
  const capture = state.appMode === "capture";
  const snap = networkProbe.getSnapshot();
  const phase = snap.phase;

  if (els.btnStart) {
    els.btnStart.disabled = !connected || !capture || state.capturing;
  }
  if (els.btnStop) {
    els.btnStop.disabled = !capture || !state.capturing;
  }
  if (els.btnChooseDir) {
    els.btnChooseDir.disabled = !capture;
  }
  if (els.btnDownloadFiltered) {
    els.btnDownloadFiltered.disabled = !capture || !state.capturePath;
  }

  const scanningAp = phase === "scanningAp";
  const connecting = phase === "connecting";
  const probing = phase === "probing";
  const busy = scanningAp || connecting || probing;

  if (els.btnScanAp) {
    els.btnScanAp.disabled =
      !connected || capture || busy || state.capturing;
  }
  if (els.btnJoinWifi) {
    els.btnJoinWifi.disabled =
      !connected || capture || busy || !els.selectAp?.value;
  }
  if (els.btnDisconnectWifi) {
    els.btnDisconnectWifi.disabled =
      !connected || capture || phase === "idle";
  }
  if (els.btnPingScan) {
    els.btnPingScan.disabled = !connected || capture || phase !== "connected";
  }
  if (els.btnArpScan) {
    els.btnArpScan.disabled = !connected || capture || phase !== "connected";
  }
  if (els.btnStopProbe) {
    els.btnStopProbe.disabled = !connected || capture || phase !== "probing";
  }
  if (els.btnPortScanAll) {
    els.btnPortScanAll.disabled =
      !connected ||
      capture ||
      phase !== "connected" ||
      !els.selectIp?.value;
  }
  document.querySelectorAll(".btn-svc").forEach((btn) => {
    btn.disabled = !connected || capture || phase !== "connected";
  });
  if (els.btnExportProbe) {
    els.btnExportProbe.disabled = snap.probeResults.length === 0;
  }
  if (els.btnClearProbe) {
    els.btnClearProbe.disabled = snap.probeResults.length === 0;
  }
}

function renderNetworkUi(snap) {
  if (!snap) {
    snap = networkProbe.getSnapshot();
  }
  if (els.networkStatus) {
    els.networkStatus.textContent = snap.statusText || "未连接";
    els.networkStatus.className = "verdict network-status";
    if (snap.phase === "connected" || snap.phase === "probing") {
      els.networkStatus.classList.add("ok");
    } else if (snap.phase === "connecting" || snap.phase === "scanningAp") {
      els.networkStatus.classList.add("warn");
    } else if (snap.statusText.includes("失败")) {
      els.networkStatus.classList.add("bad");
    }
  }
  if (els.networkInfo) {
    const c = snap.connectedInfo || {};
    if (c.ip) {
      els.networkInfo.textContent = `SSID: ${c.ssid || "-"} | IP: ${c.ip} | GW: ${c.gateway || "-"} | Mask: ${c.netmask || "-"} | MAC: ${c.mac || "-"}`;
    } else {
      els.networkInfo.textContent = "IP / Gateway / Netmask / MAC";
    }
  }
  if (els.selectAp) {
    const prev = els.selectAp.value;
    els.selectAp.innerHTML = "";
    if (!snap.apList.length) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "请先扫描 AP";
      els.selectAp.appendChild(opt);
    } else {
      snap.apList.forEach((ap) => {
        const opt = document.createElement("option");
        opt.value = String(ap.index);
        opt.textContent = `[${ap.index}] CH${ap.channel} ${ap.ssid} (${ap.rssi})`;
        els.selectAp.appendChild(opt);
      });
      if (prev && snap.apList.some((a) => String(a.index) === prev)) {
        els.selectAp.value = prev;
      }
    }
  }
  if (els.selectIp) {
    const prevIp = els.selectIp.value;
    els.selectIp.innerHTML = "";
    if (!snap.ipList.length) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "请先 Ping/ARP";
      els.selectIp.appendChild(opt);
    } else {
      snap.ipList.forEach((item) => {
        const opt = document.createElement("option");
        opt.value = String(item.index);
        opt.textContent = `[${item.index}] ${item.ip}`;
        els.selectIp.appendChild(opt);
      });
      if (prevIp && snap.ipList.some((x) => String(x.index) === prevIp)) {
        els.selectIp.value = prevIp;
      }
    }
  }
  if (els.probeTableBody) {
    const body = els.probeTableBody;
    body.innerHTML = "";
    const rows = snap.probeResults.slice(-300).reverse();
    rows.forEach((r) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>${escapeHtml(r.time)}</td>
        <td>${escapeHtml(r.kind)}</td>
        <td>${escapeHtml(r.ip)}</td>
        <td>${escapeHtml(r.port || "-")}</td>
        <td>${escapeHtml(r.note || "-")}</td>`;
      body.appendChild(tr);
    });
  }
  updateModeButtons();
}

async function switchAppMode(next) {
  if (next === state.appMode) {
    return;
  }
  if (next === "network") {
    if (state.capturing) {
      await stopCapture();
    }
    extractor.reset();
    lineBuffer.reset();
    orchestrator.cancel();
  } else {
    await networkProbe.stopAll({ disconnect: true });
    lineBuffer.reset();
    orchestrator.cancel();
    extractor.reset();
  }
  state.appMode = next;
  applyModeVisibility();
  renderNetworkUi();
  log(next === "network" ? "已切换到入网探测模式" : "已切换到抓包监听模式", "sys");
}

function downloadTextFile(filename, text) {
  const blob = new Blob([text], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

networkProbe.onUiChange(renderNetworkUi);

async function connect() {
  if (!("serial" in navigator)) {
    alert(
      "当前环境不支持 Web Serial. 请使用打包的 exe, 或 Chrome/Edge 打开本页."
    );
    return;
  }
  try {
    const port = await navigator.serial.requestPort();
    await port.open({ baudRate: BAUD });
    state.port = port;
    state.keepReading = true;
    if (!state.portName) {
      state.portName = portLabelFromInfo(port);
    }
    const label = state.portName || portLabelFromInfo(port);
    setStatus(`已连接 · ${label} · ${BAUD}`, true);
    els.btnConnect.disabled = true;
    els.btnDisconnect.disabled = false;
    updateModeButtons();
    log(`串口已打开: ${label}, ${BAUD} 8N1`, "sys");
    readLoop();
  } catch (err) {
    if (isElectron()) {
      cancelPortPicker();
    }
    const msg = err && err.message ? err.message : String(err);
    if (/No port selected|User cancelled|canceled/i.test(msg)) {
      log("已取消串口选择", "sys");
      return;
    }
    throw err;
  }
}

async function disconnect() {
  if (state.capturing) {
    await stopCapture();
  }
  if (state.appMode === "network") {
    try {
      await networkProbe.stopAll({ disconnect: true });
    } catch (_) {
      /* ignore */
    }
  }
  orchestrator.cancel();
  state.keepReading = false;
  try {
    if (state.reader) {
      await state.reader.cancel().catch(() => {});
    }
  } catch (_) {
    /* ignore */
  }
  try {
    if (state.port) {
      await state.port.close();
    }
  } catch (_) {
    /* ignore */
  }
  state.port = null;
  state.reader = null;
  setStatus("未连接", false);
  els.btnConnect.disabled = false;
  els.btnDisconnect.disabled = true;
  state.capturing = false;
  updateModeButtons();
}

async function readLoop() {
  while (state.port && state.keepReading && state.port.readable) {
    state.reader = state.port.readable.getReader();
    try {
      while (true) {
        const { value, done } = await state.reader.read();
        if (done) {
          break;
        }
        if (value) {
          if (state.appMode === "capture") {
            extractor.push(value);
          } else {
            lineBuffer.push(value);
          }
        }
      }
    } catch (err) {
      if (state.keepReading) {
        log(`读取错误: ${err.message}`, "err");
      }
    } finally {
      try {
        state.reader.releaseLock();
      } catch (_) {
        /* ignore */
      }
      state.reader = null;
    }
  }
}

async function startCapture() {
  if (state.appMode !== "capture") {
    alert("请先切换到抓包监听模式.");
    return;
  }
  if (!isElectron()) {
    alert("实时落盘抓包需要桌面版 (打包 exe / npm start).");
    return;
  }
  if (!state.saveDir) {
    await chooseSaveDir();
    if (!state.saveDir) {
      alert("请先选择全量抓包存储目录.");
      return;
    }
  }

  const preFilter = currentFilter();
  if (preFilter.macInvalid) {
    log("提示: 源/目的 MAC 格式无效, 展示过滤未生效; 文件仍全量写入", "sys");
  }
  const ch = (els.inputChannel.value || "").trim();
  state.channel = ch;

  try {
    const started = await window.marauderDesktop.startCaptureFile({
      portName: state.portName || "port",
      listenChannel: ch,
    });
    state.capturePath = started.path || "";
    updateStorageUi();
    log(`全量写入: ${state.capturePath}`, "sys");
  } catch (err) {
    log(`创建抓包文件失败: ${err.message || String(err)}`, "err");
    alert(err.message || String(err));
    return;
  }

  state.capturing = true;
  updateModeButtons();
  extractor.reset();
  state.listedFrames = [];
  state.counts = Object.create(null);
  state.listMeta = { totalInFile: 0, totalMatched: 0, fileSize: 0 };
  renderTable();
  renderStats();

  try {
    await writeLine("settings -s SavePCAP enable");
    await sleep(200);
    if (ch) {
      await writeLine(`channel -s ${ch}`);
      await sleep(200);
    }
    await writeLine("sniffraw -serial");
    log("已开始全量持续监听并实时落盘", "sys");
    els.verdict.className = "verdict ok";
    els.verdict.textContent =
      "正在全量落盘监听... 过滤只影响下方列表, 文件帧数见过滤提示.";
    scheduleRefreshFromFile();
  } catch (err) {
    log(`启动失败: ${err.message}`, "err");
    state.capturing = false;
    updateModeButtons();
    try {
      await window.marauderDesktop.stopCaptureFile();
    } catch (_) {
      /* ignore */
    }
  }
}

async function stopCapture() {
  try {
    await writeLine("stopscan");
    log("已停止监听", "sys");
  } catch (err) {
    log(`停止失败: ${err.message}`, "err");
  }
  state.capturing = false;
  updateModeButtons();
  if (isElectron()) {
    try {
      await window.marauderDesktop.stopCaptureFile();
    } catch (_) {
      /* ignore */
    }
  }
  await refreshFromFile();
  updateVerdict();
}

async function clearSession() {
  const tip = state.capturePath
    ? `将结束当前会话显示 (文件仍保留在磁盘):\n${state.capturePath}\n确定?`
    : "将清空当前会话显示. 确定?";
  if (!window.confirm(tip)) {
    return;
  }
  if (state.capturing) {
    await stopCapture();
  }
  if (isElectron()) {
    try {
      await window.marauderDesktop.clearCaptureSession();
    } catch (_) {
      /* ignore */
    }
  }
  state.capturePath = "";
  state.listedFrames = [];
  state.counts = Object.create(null);
  state.listMeta = { totalInFile: 0, totalMatched: 0, fileSize: 0 };
  extractor.reset();
  els.frameTableBody.innerHTML = "";
  els.frameDetail.textContent = "点击事件查看原始帧数据 (hex dump)";
  els.logView.innerHTML = "";
  updateStorageUi();
  renderStats();
  renderTable();
  updateVerdict();
  log("已结束会话 (磁盘文件未删除)", "sys");
}

async function exportFiltered() {
  if (!isElectron()) {
    alert("导出需要桌面版.");
    return;
  }
  if (!state.capturePath) {
    alert("还没有抓包文件, 请先开始抓包.");
    return;
  }
  try {
    const res = await window.marauderDesktop.exportFilteredPcap(filterForIpc());
    if (res && res.canceled) {
      log("已取消导出", "sys");
      return;
    }
    if (res && res.ok) {
      log(`已导出过滤 PCAP ${res.count} 帧: ${res.path}`, "sys");
    }
  } catch (err) {
    alert(err.message || String(err));
  }
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function init() {
  bindEls();
  renderSubtypeFilters();
  updateVerdict();
  renderStats();
  updateStorageUi();
  applyModeVisibility();
  renderNetworkUi();

  if (!("serial" in navigator)) {
    els.serialSupport.textContent =
      "串口功能不可用: 请运行打包的 exe, 或用 Chrome/Edge 通过本地网页打开.";
    els.serialSupport.classList.add("bad");
  } else {
    els.serialSupport.textContent = isElectron()
      ? "桌面版 · 点击「选择串口」连接设备"
      : "浏览器模式不支持落盘, 请使用打包 exe";
    els.serialSupport.classList.add(isElectron() ? "ok" : "bad");
  }

  if (isElectron()) {
    window.marauderDesktop.onSerialPortPicker((ports) => {
      showPortPicker(ports);
    });
    refreshSaveDir();
  }

  els.btnPortCancel.addEventListener("click", () => cancelPortPicker());
  els.portModal.addEventListener("click", (ev) => {
    if (ev.target === els.portModal) {
      cancelPortPicker();
    }
  });

  els.btnChooseDir.addEventListener("click", () =>
    chooseSaveDir().catch((e) => alert(e.message || String(e)))
  );
  els.btnConnect.addEventListener("click", () =>
    connect().catch((e) => alert(e.message || String(e)))
  );
  els.btnDisconnect.addEventListener("click", () => disconnect());
  els.btnStart.addEventListener("click", () => startCapture());
  els.btnStop.addEventListener("click", () => stopCapture());
  els.btnClear.addEventListener("click", () => clearSession());
  els.btnDownloadFiltered.addEventListener("click", () => exportFiltered());

  els.modeCapture?.addEventListener("change", () => {
    if (els.modeCapture.checked) {
      switchAppMode("capture").catch((e) => alert(e.message || String(e)));
    }
  });
  els.modeNetwork?.addEventListener("change", () => {
    if (els.modeNetwork.checked) {
      switchAppMode("network").catch((e) => alert(e.message || String(e)));
    }
  });

  els.btnScanAp?.addEventListener("click", () => {
    const sec = Number(els.inputScanSec?.value) || 20;
    const ms = Math.max(5000, Math.min(120000, sec * 1000));
    networkProbe
      .scanAps(ms)
      .catch((e) => {
        log(e.message || String(e), "err");
        alert(e.message || String(e));
      });
  });
  els.btnJoinWifi?.addEventListener("click", () => {
    const idx = Number(els.selectAp?.value);
    const pwd = els.inputWifiPassword?.value || "";
    networkProbe
      .joinAp(idx, pwd)
      .catch((e) => {
        log(e.message || String(e), "err");
        alert(e.message || String(e));
      });
  });
  els.btnDisconnectWifi?.addEventListener("click", () => {
    networkProbe
      .stopAll({ disconnect: true })
      .catch((e) => log(e.message || String(e), "err"));
  });
  els.btnPingScan?.addEventListener("click", () => {
    networkProbe.startPingScan().catch((e) => alert(e.message || String(e)));
  });
  els.btnArpScan?.addEventListener("click", () => {
    networkProbe.startArpScan().catch((e) => alert(e.message || String(e)));
  });
  els.btnStopProbe?.addEventListener("click", () => {
    networkProbe.stopProbeScan().catch((e) => alert(e.message || String(e)));
  });
  els.btnPortScanAll?.addEventListener("click", () => {
    const idx = Number(els.selectIp?.value);
    networkProbe.startPortScanAll(idx).catch((e) => alert(e.message || String(e)));
  });
  document.querySelectorAll(".btn-svc").forEach((btn) => {
    btn.addEventListener("click", () => {
      const svc = btn.getAttribute("data-svc");
      networkProbe.startServiceScan(svc).catch((e) => alert(e.message || String(e)));
    });
  });
  els.btnExportProbe?.addEventListener("click", () => {
    const csv = probeResultsToCsv(networkProbe.getSnapshot().probeResults);
    const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
    downloadTextFile(`marauder_probe_${stamp}.csv`, csv);
    log("已导出探测 CSV", "sys");
  });
  els.btnClearProbe?.addEventListener("click", () => {
    networkProbe.clearResults();
  });
  els.selectAp?.addEventListener("change", () => updateModeButtons());
  els.selectIp?.addEventListener("change", () => updateModeButtons());

  els.btnSend.addEventListener("click", () => {
    const v = els.cliInput.value.trim();
    if (!v) {
      return;
    }
    if (state.appMode === "network") {
      orchestrator.cancel();
    }
    writeLine(v)
      .then(() => {
        els.cliInput.value = "";
      })
      .catch((e) => alert(e.message));
  });
  els.cliInput.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      els.btnSend.click();
    }
  });
  els.cliInput.addEventListener("click", () => {
    els.cliInput.focus();
  });
  hidePortPicker();
  els.chkReconnect.addEventListener("change", () => {
    applyReconnectPreset(els.chkReconnect.checked);
  });
  els.subtypeFilters.addEventListener("change", () => {
    scheduleRefreshFromFile();
    updateVerdict();
  });
  const onFilterInput = () => {
    scheduleRefreshFromFile();
    updateVerdict();
  };
  [
    els.chkMacSrc,
    els.chkMacDst,
    els.chkSsid,
    els.inputMacSrc,
    els.inputMacDst,
    els.inputSsid,
  ].forEach((el) => {
    if (!el) {
      return;
    }
    el.addEventListener("input", onFilterInput);
    el.addEventListener("change", onFilterInput);
  });

  window.addEventListener("beforeunload", () => {
    if (state.port) {
      disconnect();
    }
  });
}

init();
