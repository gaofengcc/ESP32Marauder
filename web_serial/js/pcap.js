/**
 * 增量解析 libpcap (little-endian, LINKTYPE_IEEE802_11 = 105).
 */

import { parseWifiFrame } from "./wifi_mgmt.js";

const PCAP_MAGIC = 0xa1b2c3d4;
const PCAP_MAGIC_SWAPPED = 0xd4c3b2a1;
const GLOBAL_HEADER_LEN = 24;
const RECORD_HEADER_LEN = 16;

export class PcapStreamParser {
  constructor() {
    this._buf = new Uint8Array(0);
    this._ready = false;
    this._le = true;
    this._linkType = null;
    this._frames = [];
    this._onFrame = null;
  }

  /**
   * @param {(frame: object) => void} cb
   */
  setFrameHandler(cb) {
    this._onFrame = cb;
  }

  reset() {
    this._buf = new Uint8Array(0);
    this._ready = false;
    this._le = true;
    this._linkType = null;
    this._frames = [];
  }

  get frames() {
    return this._frames;
  }

  get linkType() {
    return this._linkType;
  }

  get byteLength() {
    return this._totalBytes || 0;
  }

  /**
   * @param {Uint8Array} chunk
   */
  push(chunk) {
    if (!chunk || chunk.length === 0) {
      return;
    }
    this._totalBytes = (this._totalBytes || 0) + chunk.length;
    const merged = new Uint8Array(this._buf.length + chunk.length);
    merged.set(this._buf, 0);
    merged.set(chunk, this._buf.length);
    this._buf = merged;
    this._consume();
  }

  /**
   * 返回迄今累积的完整 PCAP 字节 (含全局头). 若尚未见到全局头则返回 null.
   * @param {Uint8Array} rawAll 外部完整原始流
   */
  static ensureDownloadBlob(rawAll) {
    if (!rawAll || rawAll.length < GLOBAL_HEADER_LEN) {
      return null;
    }
    return new Blob([rawAll], { type: "application/vnd.tcpdump.pcap" });
  }

  _u32(view, off) {
    return view.getUint32(off, this._le);
  }

  _consume() {
    const view = new DataView(
      this._buf.buffer,
      this._buf.byteOffset,
      this._buf.byteLength
    );

    if (!this._ready) {
      if (this._buf.length < GLOBAL_HEADER_LEN) {
        return;
      }
      const magic = view.getUint32(0, true);
      if (magic === PCAP_MAGIC) {
        this._le = true;
      } else if (magic === PCAP_MAGIC_SWAPPED) {
        this._le = false;
      } else {
        // 可能还在文本噪声中, 尝试搜索 magic
        const idx = this._findMagic(this._buf);
        if (idx < 0) {
          if (this._buf.length > 1024 * 1024) {
            this._buf = this._buf.slice(this._buf.length - 64);
          }
          return;
        }
        this._buf = this._buf.slice(idx);
        return this._consume();
      }
      this._linkType = this._u32(
        new DataView(this._buf.buffer, this._buf.byteOffset, this._buf.byteLength),
        20
      );
      this._buf = this._buf.slice(GLOBAL_HEADER_LEN);
      this._ready = true;
    }

    while (this._buf.length >= RECORD_HEADER_LEN) {
      const dv = new DataView(
        this._buf.buffer,
        this._buf.byteOffset,
        this._buf.byteLength
      );
      const tsSec = this._u32(dv, 0);
      const tsUsec = this._u32(dv, 4);
      const inclLen = this._u32(dv, 8);
      const origLen = this._u32(dv, 12);
      if (inclLen > 65535 || inclLen === 0) {
        // 流损坏, 丢弃一个字节后重同步
        this._buf = this._buf.slice(1);
        this._ready = false;
        return this._consume();
      }
      if (this._buf.length < RECORD_HEADER_LEN + inclLen) {
        return;
      }
      const payload = this._buf.slice(
        RECORD_HEADER_LEN,
        RECORD_HEADER_LEN + inclLen
      );
      this._buf = this._buf.slice(RECORD_HEADER_LEN + inclLen);

      // LINKTYPE_IEEE802_11 = 105; 若带 radiotap(127) 则跳过 radiotap 头
      let frameBytes = payload;
      if (this._linkType === 127 && payload.length >= 4) {
        const rtLen = new DataView(
          payload.buffer,
          payload.byteOffset,
          payload.byteLength
        ).getUint16(2, true);
        if (rtLen < payload.length) {
          frameBytes = payload.slice(rtLen);
        }
      }

      const parsed = parseWifiFrame(frameBytes, {
        tsSec,
        tsUsec,
        index: this._frames.length,
        origLen,
      });
      this._frames.push(parsed);
      if (this._onFrame) {
        this._onFrame(parsed);
      }
    }
  }

  _findMagic(buf) {
    for (let i = 0; i + 4 <= buf.length; i += 1) {
      if (
        buf[i] === 0xd4 &&
        buf[i + 1] === 0xc3 &&
        buf[i + 2] === 0xb2 &&
        buf[i + 3] === 0xa1
      ) {
        return i;
      }
      if (
        buf[i] === 0xa1 &&
        buf[i + 1] === 0xb2 &&
        buf[i + 2] === 0xc3 &&
        buf[i + 3] === 0xd4
      ) {
        return i;
      }
    }
    return -1;
  }
}

/**
 * 按帧列表重建标准 PCAP (LINKTYPE_IEEE802_11 = 105), 可用 Wireshark 打开.
 * @param {Array<{raw: Uint8Array, tsSec?: number, tsUsec?: number}>} frames
 * @returns {Uint8Array}
 */
export function buildPcapFromFrames(frames) {
  const list = Array.isArray(frames) ? frames : [];
  let payloadBytes = 0;
  for (const f of list) {
    const raw = f?.raw;
    const len = raw ? raw.length : 0;
    payloadBytes += RECORD_HEADER_LEN + len;
  }
  const out = new Uint8Array(GLOBAL_HEADER_LEN + payloadBytes);
  const view = new DataView(out.buffer);
  // 全局头: magic, v2.4, thiszone, sigfigs, snaplen, network=105
  view.setUint32(0, PCAP_MAGIC, true);
  view.setUint16(4, 2, true);
  view.setUint16(6, 4, true);
  view.setUint32(8, 0, true);
  view.setUint32(12, 0, true);
  view.setUint32(16, 65535, true);
  view.setUint32(20, 105, true);

  let off = GLOBAL_HEADER_LEN;
  let i = 0;
  for (const f of list) {
    const raw =
      f.raw instanceof Uint8Array ? f.raw : new Uint8Array(f.raw || []);
    const len = raw.length;
    const tsSec =
      typeof f.tsSec === "number" && f.tsSec > 0 ? f.tsSec : Math.floor(Date.now() / 1000);
    const tsUsec =
      typeof f.tsUsec === "number" ? f.tsUsec : (i * 1000) % 1000000;
    view.setUint32(off, tsSec >>> 0, true);
    view.setUint32(off + 4, tsUsec >>> 0, true);
    view.setUint32(off + 8, len >>> 0, true);
    view.setUint32(off + 12, len >>> 0, true);
    out.set(raw, off + RECORD_HEADER_LEN);
    off += RECORD_HEADER_LEN + len;
    i += 1;
  }
  return out;
}

export const MARK_BEGIN = "[BUF/BEGIN]";
export const MARK_CLOSE = "[BUF/CLOSE]";

/**
 * 从串口字节流中剥离 Marauder PCAP 旁路块.
 */
export class SerialPcapExtractor {
  constructor() {
    this._pending = new Uint8Array(0);
    this._inPcap = false;
    this._textDecoder = new TextDecoder();
    this.onText = null;
    this.onPcapChunk = null;
  }

  reset() {
    this._pending = new Uint8Array(0);
    this._inPcap = false;
  }

  /**
   * @param {Uint8Array} chunk
   */
  push(chunk) {
    const merged = new Uint8Array(this._pending.length + chunk.length);
    merged.set(this._pending, 0);
    merged.set(chunk, this._pending.length);
    this._pending = merged;
    this._pump();
  }

  _indexOfAscii(buf, ascii, from = 0) {
    const needle = new TextEncoder().encode(ascii);
    outer: for (let i = from; i + needle.length <= buf.length; i += 1) {
      for (let j = 0; j < needle.length; j += 1) {
        if (buf[i + j] !== needle[j]) {
          continue outer;
        }
      }
      return i;
    }
    return -1;
  }

  _pump() {
    while (this._pending.length > 0) {
      if (!this._inPcap) {
        const begin = this._indexOfAscii(this._pending, MARK_BEGIN);
        if (begin < 0) {
          // 保留可能的半截标记
          const keep = Math.min(this._pending.length, MARK_BEGIN.length - 1);
          const textPart = this._pending.slice(0, this._pending.length - keep);
          if (textPart.length && this.onText) {
            this.onText(this._textDecoder.decode(textPart, { stream: true }));
          }
          this._pending = this._pending.slice(this._pending.length - keep);
          return;
        }
        if (begin > 0 && this.onText) {
          this.onText(
            this._textDecoder.decode(this._pending.slice(0, begin), {
              stream: true,
            })
          );
        }
        this._pending = this._pending.slice(begin + MARK_BEGIN.length);
        this._inPcap = true;
      } else {
        const end = this._indexOfAscii(this._pending, MARK_CLOSE);
        if (end < 0) {
          // 保留半截 close 标记
          const keep = Math.min(this._pending.length, MARK_CLOSE.length - 1);
          const data = this._pending.slice(0, this._pending.length - keep);
          if (data.length) {
            // 全量以磁盘为准, 不再在内存累积 PCAP
            if (this.onPcapChunk) {
              this.onPcapChunk(data);
            }
          }
          this._pending = this._pending.slice(this._pending.length - keep);
          return;
        }
        const data = this._pending.slice(0, end);
        if (data.length) {
          if (this.onPcapChunk) {
            this.onPcapChunk(data);
          }
        }
        this._pending = this._pending.slice(end + MARK_CLOSE.length);
        this._inPcap = false;
      }
    }
  }
}
