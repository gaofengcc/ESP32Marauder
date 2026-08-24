/**
 * 802.11 管理帧解析 (链路类型 105, 无 Radiotap).
 * 纯函数模块, 供页面与单测复用.
 */

export const MGMT_SUBTYPES = {
  0: "关联请求",
  1: "关联响应",
  2: "重关联请求",
  3: "重关联响应",
  4: "探测请求",
  5: "探测响应",
  6: "定时通告",
  7: "保留",
  8: "信标",
  9: "ATIM",
  10: "解除关联",
  11: "认证",
  12: "解除认证",
  13: "动作帧",
  14: "动作帧(无确认)",
  15: "保留",
};

export const FRAME_TYPE = {
  MGMT: 0,
  CTRL: 1,
  DATA: 2,
  EXT: 3,
};

export const TYPE_NAMES = {
  0: "管理帧",
  1: "控制帧",
  2: "数据帧",
  3: "扩展帧",
};

/**
 * @param {Uint8Array|number[]} bytes
 * @returns {string}
 */
export function macToString(bytes, offset = 0) {
  if (!bytes || bytes.length < offset + 6) {
    return "";
  }
  const parts = [];
  for (let i = 0; i < 6; i += 1) {
    parts.push(bytes[offset + i].toString(16).padStart(2, "0"));
  }
  return parts.join(":").toUpperCase();
}

/**
 * @param {DataView} view
 * @param {number} offset
 * @param {number} end
 * @returns {{ssid: string, channel: number|null, ies: Array<{id:number,len:number}>}}
 */
function parseIes(view, offset, end) {
  let ssid = "";
  let channel = null;
  const ies = [];
  let pos = offset;
  while (pos + 2 <= end) {
    const id = view.getUint8(pos);
    const len = view.getUint8(pos + 1);
    pos += 2;
    if (pos + len > end) {
      break;
    }
    ies.push({ id, len });
    if (id === 0) {
      const chars = [];
      for (let i = 0; i < len; i += 1) {
        const c = view.getUint8(pos + i);
        chars.push(c >= 32 && c < 127 ? String.fromCharCode(c) : ".");
      }
      ssid = chars.join("");
    } else if (id === 3 && len >= 1) {
      channel = view.getUint8(pos);
    }
    pos += len;
  }
  return { ssid, channel, ies };
}

function reasonName(code) {
  const map = {
    1: "未指定",
    2: "认证失效",
    3: "离开导致解除认证",
    4: "空闲超时",
    5: "AP 过载",
    6: "未认证却发 Class2",
    7: "未关联却发 Class3",
    8: "离开导致解除关联",
    9: "关联前未认证",
    15: "四次握手超时",
  };
  return map[code] || `原因码 ${code}`;
}

function statusName(code) {
  const map = {
    0: "成功",
    1: "未指定失败",
    10: "无法支持全部能力",
    12: "关联被拒绝",
    13: "算法不支持",
    15: "认证序号被拒",
    16: "挑战失败",
    17: "认证超时",
    18: "AP 无法接纳该终端",
  };
  return map[code] || `状态码 ${code}`;
}

/**
 * 解析单帧 802.11 字节.
 * @param {Uint8Array} frame
 * @param {{tsSec?: number, tsUsec?: number, index?: number}} meta
 */
export function parseWifiFrame(frame, meta = {}) {
  if (!(frame instanceof Uint8Array)) {
    frame = new Uint8Array(frame);
  }
  const result = {
    index: meta.index ?? 0,
    tsSec: meta.tsSec ?? 0,
    tsUsec: meta.tsUsec ?? 0,
    length: frame.length,
    type: null,
    typeName: "未知",
    subtype: null,
    subtypeName: "未知",
    addr1: "",
    addr2: "",
    addr3: "",
    ssid: "",
    channel: null,
    status: null,
    statusText: "",
    reason: null,
    reasonText: "",
    authAlgo: null,
    authSeq: null,
    summary: "",
    raw: frame,
  };

  if (frame.length < 2) {
    result.summary = "帧过短/截断";
    return result;
  }

  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const fc = view.getUint16(0, true);
  const type = (fc >> 2) & 0x3;
  const subtype = (fc >> 4) & 0xf;
  result.type = type;
  result.subtype = subtype;
  result.typeName = TYPE_NAMES[type] || "未知";

  if (frame.length < 24) {
    result.summary = `${result.typeName}(截断)`;
    return result;
  }

  result.addr1 = macToString(frame, 4);
  result.addr2 = macToString(frame, 10);
  result.addr3 = macToString(frame, 16);

  if (type === FRAME_TYPE.MGMT) {
    result.subtypeName = MGMT_SUBTYPES[subtype] || `管理帧(${subtype})`;
    const body = 24;
    try {
      if (subtype === 4 || subtype === 5 || subtype === 8) {
        // 探测请求体直接跟 IE; 信标/探测响应有 12 字节固定头
        let ieOff = body;
        if (subtype === 5 || subtype === 8) {
          ieOff = body + 12;
        }
        const ie = parseIes(view, ieOff, frame.length);
        result.ssid = ie.ssid;
        result.channel = ie.channel;
      } else if (subtype === 0) {
        const ie = parseIes(view, body + 4, frame.length);
        result.ssid = ie.ssid;
        result.channel = ie.channel;
      } else if (subtype === 2) {
        const ie = parseIes(view, body + 10, frame.length);
        result.ssid = ie.ssid;
        result.channel = ie.channel;
      } else if (subtype === 1 || subtype === 3) {
        if (body + 6 <= frame.length) {
          result.status = view.getUint16(body + 2, true);
          result.statusText = statusName(result.status);
        }
        const ie = parseIes(view, body + 6, frame.length);
        result.ssid = ie.ssid;
        result.channel = ie.channel;
      } else if (subtype === 11) {
        if (body + 6 <= frame.length) {
          result.authAlgo = view.getUint16(body, true);
          result.authSeq = view.getUint16(body + 2, true);
          result.status = view.getUint16(body + 4, true);
          result.statusText = statusName(result.status);
        }
      } else if (subtype === 10 || subtype === 12) {
        if (body + 2 <= frame.length) {
          result.reason = view.getUint16(body, true);
          result.reasonText = reasonName(result.reason);
        }
      }
    } catch (err) {
      result.summary = `解析错误: ${err.message}`;
    }
  } else if (type === FRAME_TYPE.CTRL) {
    result.subtypeName = `控制帧(${subtype})`;
  } else if (type === FRAME_TYPE.DATA) {
    // EAPOL 常在 LLC/SNAP 之后, 偏移随 QoS/Addr4 变化
    result.subtypeName = subtype & 0x8 ? "QoS数据" : "数据帧";
    let snap = 24;
    const toFrom = ((fc >> 8) & 0x3);
    if (toFrom === 3) {
      snap += 6;
    }
    if (subtype & 0x8) {
      snap += 2;
    }
    if (snap + 8 <= frame.length) {
      const ethertype = view.getUint16(snap + 6, false);
      if (ethertype === 0x888e) {
        result.subtypeName = "EAPOL握手";
      }
    }
  }

  const parts = [result.subtypeName || result.typeName];
  if (result.addr2) {
    parts.push(result.addr2);
  }
  if (result.addr1) {
    parts.push("->", result.addr1);
  }
  if (result.ssid) {
    parts.push(`SSID="${result.ssid}"`);
  }
  if (result.statusText) {
    parts.push(result.statusText);
  }
  if (result.reasonText) {
    parts.push(result.reasonText);
  }
  result.summary = parts.join(" ");
  return result;
}

/**
 * 规范化 MAC: 支持 AA:BB:.. / AA-BB-.. / AABBCCDDEEFF.
 * @param {string} s
 * @returns {string} 成功返回大写冒号格式; 空输入返回 ""; 非法返回 null
 */
export function normalizeMac(s) {
  const raw = (s || "").trim();
  if (!raw) {
    return "";
  }
  const hex = raw
    .toUpperCase()
    .replace(/[^0-9A-F]/g, "");
  if (hex.length !== 12) {
    return null;
  }
  const parts = [];
  for (let i = 0; i < 12; i += 2) {
    parts.push(hex.slice(i, i + 2));
  }
  return parts.join(":");
}

/**
 * @param {object} frame
 * @param {{mac?: string, srcMac?: string, dstMac?: string, ssid?: string, subtypes?: Set<number>|null, types?: Set<number>|null}} filter
 */
export function frameMatchesFilter(frame, filter = {}) {
  if (filter.types && filter.types.size > 0 && !filter.types.has(frame.type)) {
    return false;
  }
  if (
    frame.type === FRAME_TYPE.MGMT &&
    filter.subtypes &&
    filter.subtypes.size > 0 &&
    !filter.subtypes.has(frame.subtype)
  ) {
    return false;
  }
  // 兼容旧字段 mac: 匹配任一地址
  if (filter.mac) {
    const mac = filter.mac.toUpperCase();
    const hit =
      frame.addr1 === mac || frame.addr2 === mac || frame.addr3 === mac;
    if (!hit) {
      return false;
    }
  }
  // 源 MAC = addr2, 目的 MAC = addr1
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
    const hasMacFilter = !!(filter.mac || filter.srcMac || filter.dstMac);
    if (got) {
      if (got !== want && !got.includes(want) && !want.includes(got)) {
        return false;
      }
    } else if (!hasMacFilter) {
      return false;
    }
  }
  return true;
}

/**
 * 重连诊断结论文案 (可选预设).
 * @param {Array<object>} frames 已按 MAC 过滤的管理帧
 * @param {string} expectSsid
 */
export function buildReconnectVerdict(frames, expectSsid = "") {
  const mgmt = frames.filter((f) => f.type === FRAME_TYPE.MGMT);
  if (mgmt.length === 0) {
    return {
      level: "warn",
      text: "未观测到目标相关管理帧. 可能未发连接请求, 或信道/距离不对.",
    };
  }
  const probes = mgmt.filter((f) => f.subtype === 4);
  const auths = mgmt.filter((f) => f.subtype === 11);
  const assocs = mgmt.filter((f) => f.subtype === 0 || f.subtype === 2);
  const leaves = mgmt.filter((f) => f.subtype === 10 || f.subtype === 12);

  if (probes.length && !auths.length && !assocs.length) {
    const ssids = [...new Set(probes.map((p) => p.ssid).filter(Boolean))];
    if (expectSsid && ssids.length && !ssids.includes(expectSsid)) {
      return {
        level: "bad",
        text: `仅有 Probe Request, 且 SSID 与期望不符 (见到: ${ssids.join(", ")}).`,
      };
    }
    return {
      level: "warn",
      text: "仅有 Probe Request, 未见 Auth/Assoc. 设备在搜网但可能未发起关联.",
    };
  }
  if (auths.length || assocs.length) {
    return {
      level: "ok",
      text: `已观测到连接流程帧: Auth=${auths.length}, Assoc/Reassoc=${assocs.length}, Probe=${probes.length}, Deauth/Disassoc=${leaves.length}.`,
    };
  }
  if (leaves.length) {
    return {
      level: "warn",
      text: `见到 Deauth/Disassoc=${leaves.length}, 未见完整 Join 流程.`,
    };
  }
  return {
    level: "info",
    text: `已抓到 ${mgmt.length} 条管理帧, 详见列表.`,
  };
}
