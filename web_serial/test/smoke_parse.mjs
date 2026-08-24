import {
  parseWifiFrame,
  buildReconnectVerdict,
  FRAME_TYPE,
  frameMatchesFilter,
  normalizeMac,
} from "../js/wifi_mgmt.js";
import { PcapStreamParser } from "../js/pcap.js";

function assert(cond, msg) {
  if (!cond) {
    throw new Error(msg);
  }
}

// 最小 Probe Request: FC=0x0040, addrs, seq, IE SSID="test"
const probe = new Uint8Array([
  0x40, 0x00, 0x00, 0x00,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
  0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
  0x00, 0x00,
  0x00, 0x04, 0x74, 0x65, 0x73, 0x74,
]);

const f = parseWifiFrame(probe, { index: 0 });
assert(f.type === FRAME_TYPE.MGMT, "type mgmt");
assert(f.subtype === 4, "subtype probe");
assert(f.addr2 === "11:22:33:44:55:66", "addr2");
assert(f.ssid === "test", "ssid");

const verdict = buildReconnectVerdict([f], "test");
assert(verdict.level === "warn", "probe-only verdict");

// 合成 PCAP: global + one record
const parser = new PcapStreamParser();
let got = null;
parser.setFrameHandler((fr) => {
  got = fr;
});
const global = new Uint8Array(24);
new DataView(global.buffer).setUint32(0, 0xa1b2c3d4, true);
new DataView(global.buffer).setUint16(4, 2, true);
new DataView(global.buffer).setUint16(6, 4, true);
new DataView(global.buffer).setUint32(16, 4096, true);
new DataView(global.buffer).setUint32(20, 105, true);
const rec = new Uint8Array(16 + probe.length);
new DataView(rec.buffer).setUint32(8, probe.length, true);
new DataView(rec.buffer).setUint32(12, probe.length, true);
rec.set(probe, 16);
parser.push(global);
parser.push(rec);
assert(got && got.ssid === "test", "pcap parse");

assert(normalizeMac("112233445566") === "11:22:33:44:55:66", "mac plain");
assert(normalizeMac("11-22-33-44-55-66") === "11:22:33:44:55:66", "mac dash");
assert(
  frameMatchesFilter(f, { mac: "11:22:33:44:55:66" }) === true,
  "mac hit"
);
assert(
  frameMatchesFilter(f, { mac: "AA:BB:CC:DD:EE:FF" }) === false,
  "mac miss"
);
assert(frameMatchesFilter(f, { ssid: "test" }) === true, "ssid hit");
assert(frameMatchesFilter(f, { ssid: "other" }) === false, "ssid miss");

console.log("smoke_parse OK");
