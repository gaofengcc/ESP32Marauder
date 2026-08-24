/**
 * 全量抓包实时落盘, 列表/过滤/详情以磁盘文件为准.
 * 写入时增量解析建索引 (与文件内容一致), 避免每次全文件扫描.
 * 运行上下文: Electron 主进程.
 */
const fs = require("fs");
const path = require("path");
const { dialog } = require("electron");

const PCAP_MAGIC = 0xa1b2c3d4;
const PCAP_MAGIC_SWAPPED = 0xd4c3b2a1;
const GLOBAL_HEADER_LEN = 24;
const RECORD_HEADER_LEN = 16;
const LINKTYPE_IEEE802_11 = 105;

const MGMT_SUBTYPES_ZH = {
  0: "关联请求",
  1: "关联响应",
  2: "重关联请求",
  3: "重关联响应",
  4: "探测请求",
  5: "探测响应",
  6: "定时通告",
  8: "信标",
  9: "ATIM",
  10: "解除关联",
  11: "认证",
  12: "解除认证",
  13: "动作帧",
  14: "动作帧(无确认)",
};

const TYPE_NAMES_ZH = {
  0: "管理帧",
  1: "控制帧",
  2: "数据帧",
  3: "扩展帧",
};

/** @type {string} */
let saveDir = "";
/** @type {string|null} */
let capturePath = null;
/** @type {number|null} */
let fd = null;
/** @type {string} */
let listenChannel = "";

/** 与文件内容同步的帧摘要索引 (不含 raw). */
let frameIndex = [];
/** 增量解析缓冲 (尚未凑齐的尾部). */
let parseBuf = Buffer.alloc(0);
let headerReady = false;
let littleEndian = true;
let linkType = LINKTYPE_IEEE802_11;
/** 当前 parseBuf 对应文件中的起始偏移. */
let parseFileBase = 0;

/**
 * @param {string} name
 */
function sanitizePortName(name) {
  const s = String(name || "port").trim() || "port";
  return s.replace(/[^\w.\-]+/g, "_");
}

/**
 * @param {Date} d
 */
function formatStamp(d) {
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}_${p(
    d.getHours()
  )}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

function getSaveDir() {
  return saveDir || "";
}

function getCapturePath() {
  return capturePath || "";
}

function isCapturingToFile() {
  return fd != null && !!capturePath;
}

function resetParserState() {
  frameIndex = [];
  parseBuf = Buffer.alloc(0);
  headerReady = false;
  littleEndian = true;
  linkType = LINKTYPE_IEEE802_11;
  parseFileBase = 0;
}

/**
 * @param {import('electron').BrowserWindow|null} win
 */
async function chooseSaveDir(win) {
  const result = await dialog.showOpenDialog(win || undefined, {
    title: "选择全量抓包存储目录",
    properties: ["openDirectory", "createDirectory"],
    defaultPath: saveDir || undefined,
  });
  if (result.canceled || !result.filePaths || !result.filePaths[0]) {
    return { ok: false, dir: saveDir };
  }
  saveDir = result.filePaths[0];
  return { ok: true, dir: saveDir };
}

/**
 * 开始一次抓包文件 (新建空文件, 串口 PCAP 流原样追加).
 * @param {{portName:string, listenChannel?:string}} opts
 */
function startCaptureFile(opts) {
  if (!saveDir) {
    throw new Error("请先设置全量抓包存储目录");
  }
  if (fd != null) {
    stopCaptureFile();
  }
  const portName = sanitizePortName(opts.portName || "port");
  const stamp = formatStamp(new Date());
  const fileName = `marauder_${portName}_${stamp}.pcap`;
  capturePath = path.join(saveDir, fileName);
  listenChannel = opts.listenChannel ? String(opts.listenChannel) : "";
  resetParserState();
  fd = fs.openSync(capturePath, "w");
  return {
    ok: true,
    path: capturePath,
    fileName,
    dir: saveDir,
  };
}

/**
 * 将新写入字节喂给增量解析器.
 * @param {Buffer} chunk
 * @param {number} fileOffset 该 chunk 在文件中的起始偏移
 */
function feedParser(chunk, fileOffset) {
  if (!chunk || chunk.length === 0) {
    return;
  }
  if (parseBuf.length === 0) {
    parseFileBase = fileOffset;
    parseBuf = Buffer.from(chunk);
  } else {
    parseBuf = Buffer.concat([parseBuf, chunk]);
  }
  consumeParseBuf();
}

function readU32(buf, off) {
  return littleEndian ? buf.readUInt32LE(off) : buf.readUInt32BE(off);
}

function consumeParseBuf() {
  while (true) {
    if (!headerReady) {
      if (parseBuf.length < GLOBAL_HEADER_LEN) {
        return;
      }
      const magic = parseBuf.readUInt32LE(0);
      if (magic === PCAP_MAGIC) {
        littleEndian = true;
      } else if (magic === PCAP_MAGIC_SWAPPED) {
        littleEndian = false;
      } else {
        // 在噪声中找 magic
        const idx = findMagic(parseBuf);
        if (idx < 0) {
          if (parseBuf.length > 1024 * 1024) {
            const keep = 64;
            parseFileBase += parseBuf.length - keep;
            parseBuf = parseBuf.subarray(parseBuf.length - keep);
          }
          return;
        }
        parseFileBase += idx;
        parseBuf = parseBuf.subarray(idx);
        continue;
      }
      linkType = readU32(parseBuf, 20);
      parseFileBase += GLOBAL_HEADER_LEN;
      parseBuf = parseBuf.subarray(GLOBAL_HEADER_LEN);
      headerReady = true;
      continue;
    }

    if (parseBuf.length < RECORD_HEADER_LEN) {
      return;
    }
    const tsSec = readU32(parseBuf, 0);
    const tsUsec = readU32(parseBuf, 4);
    const inclLen = readU32(parseBuf, 8);
    if (inclLen === 0 || inclLen > 65535) {
      // 流损坏, 丢 1 字节重同步
      parseFileBase += 1;
      parseBuf = parseBuf.subarray(1);
      headerReady = false;
      continue;
    }
    if (parseBuf.length < RECORD_HEADER_LEN + inclLen) {
      return;
    }
    const recordFileOffset = parseFileBase;
    const payloadOffset = recordFileOffset + RECORD_HEADER_LEN;
    const payload = parseBuf.subarray(
      RECORD_HEADER_LEN,
      RECORD_HEADER_LEN + inclLen
    );

    let frameBuf = payload;
    let frameFileOffset = payloadOffset;
    if (linkType === 127 && payload.length >= 4) {
      const rtLen = payload.readUInt16LE(2);
      if (rtLen < payload.length) {
        frameBuf = payload.subarray(rtLen);
        frameFileOffset = payloadOffset + rtLen;
      }
    }

    const summary = parseWifiSummary(frameBuf, {
      index: frameIndex.length,
      fileOffset: frameFileOffset,
      inclLen: frameBuf.length,
      tsSec,
      tsUsec,
    });
    summary.recordOffset = payloadOffset;
    summary.recordLen = inclLen;
    frameIndex.push(summary);

    const consumed = RECORD_HEADER_LEN + inclLen;
    parseFileBase += consumed;
    parseBuf = parseBuf.subarray(consumed);
  }
}

function findMagic(buf) {
  for (let i = 0; i + 4 <= buf.length; i += 1) {
    if (
      buf[i] === 0xa1 &&
      buf[i + 1] === 0xb2 &&
      buf[i + 2] === 0xc3 &&
      buf[i + 3] === 0xd4
    ) {
      return i;
    }
    if (
      buf[i] === 0xd4 &&
      buf[i + 1] === 0xc3 &&
      buf[i + 2] === 0xb2 &&
      buf[i + 3] === 0xa1
    ) {
      return i;
    }
  }
  return -1;
}

/**
 * 实时追加串口旁路 PCAP 字节.
 * @param {Uint8Array|ArrayBuffer|number[]} bytes
 */
function appendCaptureBytes(bytes) {
  if (fd == null) {
    throw new Error("当前没有打开的抓包文件");
  }
  const buf = Buffer.from(bytes);
  if (buf.length === 0) {
    return { ok: true, size: fs.fstatSync(fd).size, frameCount: frameIndex.length };
  }
  const fileOffset = fs.fstatSync(fd).size;
  fs.writeSync(fd, buf);
  feedParser(buf, fileOffset);
  return {
    ok: true,
    size: fs.fstatSync(fd).size,
    frameCount: frameIndex.length,
  };
}

function stopCaptureFile() {
  if (fd != null) {
    try {
      fs.fsyncSync(fd);
    } catch (_) {
      /* ignore */
    }
    try {
      fs.closeSync(fd);
    } catch (_) {
      /* ignore */
    }
  }
  fd = null;
  return { ok: true, path: capturePath || "", frameCount: frameIndex.length };
}

/**
 * @param {Buffer} payload
 * @param {object} meta
 */
function parseWifiSummary(payload, meta) {
  const result = {
    index: meta.index,
    fileOffset: meta.fileOffset,
    inclLen: meta.inclLen,
    tsSec: meta.tsSec,
    tsUsec: meta.tsUsec,
    length: payload.length,
    type: null,
    subtype: null,
    typeName: "未知",
    subtypeName: "未知",
    addr1: "",
    addr2: "",
    addr3: "",
    ssid: "",
    channel: null,
    listenChannel: listenChannel,
    status: null,
    reason: null,
    statusText: "",
    reasonText: "",
    recordOffset: 0,
    recordLen: 0,
  };

  if (payload.length < 2) {
    return result;
  }
  const fc = payload.readUInt16LE(0);
  const type = (fc >> 2) & 0x3;
  const subtype = (fc >> 4) & 0xf;
  result.type = type;
  result.subtype = subtype;
  result.typeName = TYPE_NAMES_ZH[type] || "未知";

  if (payload.length >= 24) {
    result.addr1 = macToString(payload, 4);
    result.addr2 = macToString(payload, 10);
    result.addr3 = macToString(payload, 16);
  }

  if (type === 0) {
    result.subtypeName = MGMT_SUBTYPES_ZH[subtype] || `管理帧(${subtype})`;
    const body = 24;
    try {
      if (subtype === 4 || subtype === 5 || subtype === 8) {
        let ieOff = body;
        if (subtype === 5 || subtype === 8) {
          ieOff = body + 12;
        }
        const ie = parseIes(payload, ieOff);
        result.ssid = ie.ssid;
        result.channel = ie.channel;
      } else if (subtype === 0) {
        const ie = parseIes(payload, body + 4);
        result.ssid = ie.ssid;
        result.channel = ie.channel;
      } else if (subtype === 2) {
        const ie = parseIes(payload, body + 10);
        result.ssid = ie.ssid;
        result.channel = ie.channel;
      } else if (subtype === 1 || subtype === 3) {
        if (body + 6 <= payload.length) {
          result.status = payload.readUInt16LE(body + 2);
          result.statusText = String(result.status);
        }
      } else if (subtype === 11) {
        if (body + 6 <= payload.length) {
          result.status = payload.readUInt16LE(body + 4);
          result.statusText = String(result.status);
        }
      } else if (subtype === 10 || subtype === 12) {
        if (body + 2 <= payload.length) {
          result.reason = payload.readUInt16LE(body);
          result.reasonText = String(result.reason);
        }
      }
    } catch (_) {
      /* ignore parse errors */
    }
  } else if (type === 1) {
    result.subtypeName = `控制帧(${subtype})`;
  } else if (type === 2) {
    result.subtypeName = subtype & 0x8 ? "QoS数据" : "数据帧";
    let snap = 24;
    const toFrom = (fc >> 8) & 0x3;
    if (toFrom === 3) {
      snap += 6;
    }
    if (subtype & 0x8) {
      snap += 2;
    }
    if (snap + 8 <= payload.length) {
      const ethertype = payload.readUInt16BE(snap + 6);
      if (ethertype === 0x888e) {
        result.subtypeName = "EAPOL握手";
      }
    }
  }
  return result;
}

function macToString(buf, offset) {
  if (buf.length < offset + 6) {
    return "";
  }
  const parts = [];
  for (let i = 0; i < 6; i += 1) {
    parts.push(buf[offset + i].toString(16).padStart(2, "0"));
  }
  return parts.join(":").toUpperCase();
}

function parseIes(buf, offset) {
  let ssid = "";
  let channel = null;
  let pos = offset;
  while (pos + 2 <= buf.length) {
    const id = buf[pos];
    const len = buf[pos + 1];
    pos += 2;
    if (pos + len > buf.length) {
      break;
    }
    if (id === 0) {
      let s = "";
      for (let i = 0; i < len; i += 1) {
        const c = buf[pos + i];
        s += c >= 32 && c < 127 ? String.fromCharCode(c) : ".";
      }
      ssid = s;
    } else if (id === 3 && len >= 1) {
      channel = buf[pos];
    }
    pos += len;
  }
  return { ssid, channel };
}

/**
 * 从磁盘完整扫描重建索引 (停止后或异常恢复用).
 * @param {string} filePath
 */
function scanPcapFile(filePath) {
  const frames = [];
  if (!filePath || !fs.existsSync(filePath)) {
    return frames;
  }
  const stat = fs.statSync(filePath);
  if (stat.size < GLOBAL_HEADER_LEN) {
    return frames;
  }
  const fdRead = fs.openSync(filePath, "r");
  try {
    const hdr = Buffer.alloc(GLOBAL_HEADER_LEN);
    fs.readSync(fdRead, hdr, 0, GLOBAL_HEADER_LEN, 0);
    const magic = hdr.readUInt32LE(0);
    let le = true;
    if (magic === PCAP_MAGIC) {
      le = true;
    } else if (magic === PCAP_MAGIC_SWAPPED) {
      le = false;
    } else {
      return frames;
    }
    const ru32 = (buf, off) => (le ? buf.readUInt32LE(off) : buf.readUInt32BE(off));
    const lt = ru32(hdr, 20);
    let offset = GLOBAL_HEADER_LEN;
    let index = 0;
    const recHdr = Buffer.alloc(RECORD_HEADER_LEN);
    while (offset + RECORD_HEADER_LEN <= stat.size) {
      fs.readSync(fdRead, recHdr, 0, RECORD_HEADER_LEN, offset);
      const tsSec = ru32(recHdr, 0);
      const tsUsec = ru32(recHdr, 4);
      const inclLen = ru32(recHdr, 8);
      if (inclLen === 0 || inclLen > 65535) {
        break;
      }
      if (offset + RECORD_HEADER_LEN + inclLen > stat.size) {
        break;
      }
      const payloadOffset = offset + RECORD_HEADER_LEN;
      const payload = Buffer.alloc(inclLen);
      fs.readSync(fdRead, payload, 0, inclLen, payloadOffset);

      let frameBuf = payload;
      let rawFileOffset = payloadOffset;
      if (lt === 127 && payload.length >= 4) {
        const rtLen = payload.readUInt16LE(2);
        if (rtLen < payload.length) {
          frameBuf = payload.subarray(rtLen);
          rawFileOffset = payloadOffset + rtLen;
        }
      }

      const summary = parseWifiSummary(frameBuf, {
        index,
        fileOffset: rawFileOffset,
        inclLen: frameBuf.length,
        tsSec,
        tsUsec,
      });
      summary.recordOffset = payloadOffset;
      summary.recordLen = inclLen;
      frames.push(summary);
      offset += RECORD_HEADER_LEN + inclLen;
      index += 1;
    }
  } finally {
    fs.closeSync(fdRead);
  }
  return frames;
}

function matchFilter(frame, filter = {}) {
  if (frame.type === 1) {
    return false;
  }
  if (
    filter.types &&
    filter.types.length > 0 &&
    !filter.types.includes(frame.type)
  ) {
    return false;
  }
  if (frame.type === 0) {
    const subs = filter.subtypes;
    if (Array.isArray(subs) && subs.length > 0) {
      if (subs.length === 1 && subs[0] === -1) {
        return false;
      }
      if (!subs.includes(frame.subtype)) {
        return false;
      }
    }
  }
  if (filter.srcMac) {
    if ((frame.addr2 || "").toUpperCase() !== filter.srcMac.toUpperCase()) {
      return false;
    }
  }
  if (filter.dstMac) {
    if ((frame.addr1 || "").toUpperCase() !== filter.dstMac.toUpperCase()) {
      return false;
    }
  }
  if (filter.ssid) {
    const want = filter.ssid.trim().toLowerCase();
    const got = (frame.ssid || "").trim().toLowerCase();
    const hasMac = !!(filter.srcMac || filter.dstMac);
    if (got) {
      if (got !== want && !got.includes(want) && !want.includes(got)) {
        return false;
      }
    } else if (!hasMac) {
      return false;
    }
  }
  if (filter.hideData && frame.type === 2) {
    return false;
  }
  return true;
}

function ensureIndexFromFile() {
  if (!capturePath || !fs.existsSync(capturePath)) {
    frameIndex = [];
    return;
  }
  // 正在写入时以增量索引为准; 已关闭则从文件重建保证一致
  if (fd == null) {
    frameIndex = scanPcapFile(capturePath);
  }
}

/**
 * 从当前抓包文件列举帧摘要 (数据源为落盘文件对应的索引).
 */
function listFrames(filter = {}, options = {}) {
  const limit = typeof options.limit === "number" ? options.limit : 500;
  const filePath = capturePath;
  if (!filePath || !fs.existsSync(filePath)) {
    return {
      ok: true,
      path: filePath || "",
      fileSize: 0,
      totalInFile: 0,
      totalMatched: 0,
      frames: [],
      counts: {},
    };
  }
  if (fd != null) {
    try {
      fs.fsyncSync(fd);
    } catch (_) {
      /* ignore */
    }
  } else {
    ensureIndexFromFile();
  }

  const all = frameIndex;
  const counts = Object.create(null);
  for (let i = 0; i < all.length; i += 1) {
    const f = all[i];
    const key = f.subtypeName || f.typeName || "未知";
    counts[key] = (counts[key] || 0) + 1;
  }
  const matched = all.filter((f) => matchFilter(f, filter));
  const slice = matched.slice(-limit);
  const st = fs.statSync(filePath);
  return {
    ok: true,
    path: filePath,
    fileSize: st.size,
    totalInFile: all.length,
    totalMatched: matched.length,
    frames: slice,
    counts,
  };
}

/**
 * 读取单帧 802.11 原始字节 (用于详情 hex dump / 过滤导出).
 */
function readFrameRaw(fileOffset, byteLen) {
  const filePath = capturePath;
  if (!filePath || !fs.existsSync(filePath)) {
    throw new Error("抓包文件不存在");
  }
  const len = Number(byteLen);
  const off = Number(fileOffset);
  if (!Number.isFinite(len) || len <= 0 || len > 65535) {
    throw new Error("无效帧长度");
  }
  if (!Number.isFinite(off) || off < 0) {
    throw new Error("无效帧偏移");
  }
  if (fd != null) {
    try {
      fs.fsyncSync(fd);
    } catch (_) {
      /* ignore */
    }
  }
  const buf = Buffer.alloc(len);
  const fdRead = fs.openSync(filePath, "r");
  try {
    fs.readSync(fdRead, buf, 0, len, off);
  } finally {
    fs.closeSync(fdRead);
  }
  return new Uint8Array(buf);
}

function writeU32LE(buf, off, value) {
  buf[off] = value & 0xff;
  buf[off + 1] = (value >>> 8) & 0xff;
  buf[off + 2] = (value >>> 16) & 0xff;
  buf[off + 3] = (value >>> 24) & 0xff;
}

/**
 * 按过滤条件从文件导出标准 PCAP (LINKTYPE 105).
 * @param {import('electron').BrowserWindow|null} win
 */
async function exportFilteredPcap(win, filter = {}) {
  const filePath = capturePath;
  if (!filePath || !fs.existsSync(filePath)) {
    throw new Error("没有可导出的抓包文件");
  }
  if (fd != null) {
    try {
      fs.fsyncSync(fd);
    } catch (_) {
      /* ignore */
    }
  } else {
    ensureIndexFromFile();
  }
  const matched = frameIndex.filter((f) => matchFilter(f, filter));
  if (!matched.length) {
    throw new Error("当前过滤条件下没有可导出的帧");
  }

  const defaultName = path.basename(filePath, ".pcap") + "_filtered.pcap";
  const save = await dialog.showSaveDialog(win || undefined, {
    title: "导出过滤后的 PCAP (可用 Wireshark 打开)",
    defaultPath: path.join(saveDir || path.dirname(filePath), defaultName),
    filters: [{ name: "PCAP", extensions: ["pcap"] }],
  });
  if (save.canceled || !save.filePath) {
    return { ok: false, canceled: true };
  }

  let payloadBytes = 0;
  const raws = [];
  for (const f of matched) {
    const raw = Buffer.from(readFrameRaw(f.fileOffset, f.inclLen));
    raws.push({ raw, tsSec: f.tsSec || 0, tsUsec: f.tsUsec || 0 });
    payloadBytes += RECORD_HEADER_LEN + raw.length;
  }
  const out = Buffer.alloc(GLOBAL_HEADER_LEN + payloadBytes);
  writeU32LE(out, 0, PCAP_MAGIC);
  out.writeUInt16LE(2, 4);
  out.writeUInt16LE(4, 6);
  writeU32LE(out, 8, 0);
  writeU32LE(out, 12, 0);
  writeU32LE(out, 16, 65535);
  writeU32LE(out, 20, LINKTYPE_IEEE802_11);
  let off = GLOBAL_HEADER_LEN;
  for (const item of raws) {
    writeU32LE(out, off, item.tsSec >>> 0);
    writeU32LE(out, off + 4, item.tsUsec >>> 0);
    writeU32LE(out, off + 8, item.raw.length >>> 0);
    writeU32LE(out, off + 12, item.raw.length >>> 0);
    item.raw.copy(out, off + RECORD_HEADER_LEN);
    off += RECORD_HEADER_LEN + item.raw.length;
  }
  fs.writeFileSync(save.filePath, out);
  return {
    ok: true,
    path: save.filePath,
    count: matched.length,
  };
}

/**
 * 清空当前会话对文件的引用 (不删除磁盘上的全量 pcap).
 */
function clearSession() {
  stopCaptureFile();
  capturePath = null;
  resetParserState();
  return { ok: true };
}

module.exports = {
  chooseSaveDir,
  getSaveDir,
  getCapturePath,
  isCapturingToFile,
  startCaptureFile,
  appendCaptureBytes,
  stopCaptureFile,
  listFrames,
  readFrameRaw,
  exportFilteredPcap,
  clearSession,
};
