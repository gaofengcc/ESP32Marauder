/**
 * Marauder CLI 串口输出行解析.
 */

const RE_AP =
  /^\[(\d+)\]\[CH:(\d+)\]\s+(.+)\s+(-?\d+)(?:\s+\(selected\))?$/;
const RE_IP_LIST = /^\[(\d+)\]\s+(\d+\.\d+\.\d+\.\d+)$/;
const RE_IP_ONLY = /^(\d+\.\d+\.\d+\.\d+)$/;
const RE_PORT_OPEN = /^(\d+\.\d+\.\d+\.\d+):\s+(\d+)$/;
const RE_ECHO = /^#/;

/**
 * 是否应忽略的 CLI 噪声行.
 * @param {string} line
 */
export function isIgnorableLine(line) {
  const t = (line || "").trim();
  if (!t) {
    return true;
  }
  if (RE_ECHO.test(t)) {
    return true;
  }
  if (t === "Settings" || t.startsWith("Name:") || t.startsWith("Type:")) {
    return true;
  }
  if (t.startsWith("Value:") || t.startsWith("---")) {
    return true;
  }
  return false;
}

/**
 * @param {string} line
 * @returns {{index:number, channel:number, ssid:string, rssi:number}|null}
 */
export function parseApLine(line) {
  const m = (line || "").trim().match(RE_AP);
  if (!m) {
    return null;
  }
  return {
    index: Number(m[1]),
    channel: Number(m[2]),
    ssid: m[3].trim(),
    rssi: Number(m[4]),
  };
}

/**
 * @param {string} line
 * @returns {{index:number, ip:string}|null}
 */
export function parseIpListLine(line) {
  const m = (line || "").trim().match(RE_IP_LIST);
  if (!m) {
    return null;
  }
  return { index: Number(m[1]), ip: m[2] };
}

/**
 * @param {string} line
 * @returns {{kind:string, value?:string}|null}
 */
export function parseNetworkInfoLine(line) {
  const t = (line || "").trim();
  if (t.startsWith("IP address:")) {
    return { kind: "ip", value: t.slice("IP address:".length).trim() };
  }
  if (t.startsWith("Gateway:")) {
    return { kind: "gateway", value: t.slice("Gateway:".length).trim() };
  }
  if (t.startsWith("Netmask:")) {
    return { kind: "netmask", value: t.slice("Netmask:".length).trim() };
  }
  if (t.startsWith("MAC:")) {
    return { kind: "mac", value: t.slice("MAC:".length).trim() };
  }
  if (t.includes("Could not connect to WiFi network")) {
    return { kind: "connect_failed" };
  }
  if (t.includes("There are no saved WiFi credentials")) {
    return { kind: "no_credentials" };
  }
  if (t.includes("You did not provide the proper args")) {
    return { kind: "bad_args" };
  }
  return null;
}

/**
 * @param {string} line
 * @returns {{type:string, ip?:string, port?:number, note?:string}|null}
 */
export function parseProbeResultLine(line) {
  const t = (line || "").trim();
  if (!t || isIgnorableLine(t)) {
    return null;
  }
  if (
    t.startsWith("IP address:") ||
    t.startsWith("Gateway:") ||
    t.startsWith("Netmask:") ||
    t.startsWith("MAC:") ||
    t.startsWith("Starting") ||
    t.startsWith("Stopping") ||
    t.startsWith("Connecting") ||
    t.startsWith("Scanning for APs") ||
    t.startsWith("Using SSID:") ||
    t.startsWith("Selected:") ||
    t.startsWith("Checking IP:") ||
    t.startsWith("Scan complete") ||
    t.startsWith("> ")
  ) {
    return null;
  }

  const portM = t.match(RE_PORT_OPEN);
  if (portM) {
    return {
      type: "port",
      ip: portM[1],
      port: Number(portM[2]),
    };
  }

  const ipM = t.match(RE_IP_ONLY);
  if (ipM) {
    return { type: "host", ip: ipM[1] };
  }
  return null;
}

/**
 * 将文本块按行拆分 (保留非空 trim 行).
 * @param {string} text
 * @returns {string[]}
 */
export function splitLines(text) {
  return text
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
}
