/**
 * 串口 CLI 命令队列与响应等待.
 */

/**
 * @typedef {object} SendOptions
 * @property {RegExp|string} [waitFor]
 * @property {RegExp} [collectLines]
 * @property {RegExp} [endWhen]
 * @property {number} [untilIdleMs]
 * @property {number} [timeoutMs]
 */

export class SerialOrchestrator {
  constructor() {
    /** @type {(line:string)=>void|null} */
    this._lineHandler = null;
    /** @type {Promise<void>} */
    this._chain = Promise.resolve();
    /** @type {object|null} */
    this._pending = null;
    /** @type {ReturnType<typeof setTimeout>|null} */
    this._idleTimer = null;
  }

  /**
   * 注册逐行回调 (除 wait 收集外也会触发).
   * @param {(line:string)=>void} cb
   */
  attach(cb) {
    this._lineHandler = cb;
  }

  /**
   * 取消当前等待.
   */
  cancel() {
    if (this._pending) {
      const p = this._pending;
      this._pending = null;
      if (this._idleTimer) {
        clearTimeout(this._idleTimer);
        this._idleTimer = null;
      }
      p.reject(new Error("命令已取消"));
    }
  }

  /**
   * @param {object} job
   */
  _finishCollect(job) {
    if (this._idleTimer) {
      clearTimeout(this._idleTimer);
      this._idleTimer = null;
    }
    if (this._pending === job) {
      this._pending = null;
      job.resolve(job.collected.slice());
    }
  }

  /**
   * @param {object} job
   * @param {number} ms
   */
  _armIdleFinish(job, ms) {
    if (this._idleTimer) {
      clearTimeout(this._idleTimer);
    }
    this._idleTimer = setTimeout(() => {
      if (job.collectRe) {
        this._finishCollect(job);
      } else {
        this._idleTimer = null;
        if (this._pending === job) {
          this._pending = null;
          job.resolve("");
        }
      }
    }, ms);
  }

  /**
   * 处理一行串口文本.
   * @param {string} line
   */
  onLine(line) {
    const trimmed = (line || "").trim();
    if (!trimmed) {
      return;
    }
    if (this._lineHandler) {
      this._lineHandler(trimmed);
    }
    if (!this._pending) {
      return;
    }
    const job = this._pending;

    if (job.collectRe && job.collectRe.test(trimmed)) {
      job.collected.push(trimmed);
      if (!job.endWhen && !job.waitFor && job.untilIdleMs > 0) {
        this._armIdleFinish(job, job.untilIdleMs);
      }
    }

    if (job.endWhen && job.endWhen.test(trimmed)) {
      const idle = job.untilIdleMs > 0 ? job.untilIdleMs : 200;
      this._armIdleFinish(job, idle);
      return;
    }

    if (job.waitFor) {
      const ok =
        typeof job.waitFor === "string"
          ? trimmed.includes(job.waitFor)
          : job.waitFor.test(trimmed);
      if (!ok) {
        return;
      }
      if (job.collectRe) {
        const idle = job.untilIdleMs > 0 ? job.untilIdleMs : 200;
        this._armIdleFinish(job, idle);
      } else {
        this._pending = null;
        if (this._idleTimer) {
          clearTimeout(this._idleTimer);
          this._idleTimer = null;
        }
        job.resolve(trimmed);
      }
    }
  }

  /**
   * 入队发送命令.
   * @param {(line:string)=>Promise<void>} writeFn
   * @param {string} line
   * @param {SendOptions} [opts]
   * @returns {Promise<string|string[]>}
   */
  send(writeFn, line, opts = {}) {
    const run = async () => {
      const timeoutMs = opts.timeoutMs ?? 15000;
      let resolve;
      let reject;
      const promise = new Promise((res, rej) => {
        resolve = res;
        reject = rej;
      });

      const needsWait =
        opts.waitFor || opts.collectLines || opts.endWhen;

      if (needsWait) {
        this._pending = {
          waitFor: opts.waitFor || null,
          collectRe: opts.collectLines || null,
          endWhen: opts.endWhen || null,
          untilIdleMs: opts.untilIdleMs ?? (opts.collectLines ? 400 : 0),
          collected: [],
          resolve,
          reject,
        };
        setTimeout(() => {
          if (this._pending && this._pending.reject === reject) {
            this._pending = null;
            if (this._idleTimer) {
              clearTimeout(this._idleTimer);
              this._idleTimer = null;
            }
            reject(new Error(`命令超时: ${line}`));
          }
        }, timeoutMs);
      } else {
        await writeFn(line);
        return undefined;
      }

      await writeFn(line);
      return promise;
    };

    this._chain = this._chain.then(run, run);
    return this._chain;
  }
}

/**
 * network 模式下 UTF-8 行缓冲.
 */
export class LineBuffer {
  constructor() {
    this._decoder = new TextDecoder();
    this._carry = "";
    /** @type {(line:string)=>void|null} */
    this.onLine = null;
  }

  reset() {
    this._carry = "";
  }

  /**
   * @param {Uint8Array} chunk
   */
  push(chunk) {
    const text = this._decoder.decode(chunk, { stream: true });
    const merged = this._carry + text;
    const parts = merged.split("\n");
    this._carry = parts.pop() || "";
    for (const part of parts) {
      const line = part.replace(/\r$/, "");
      if (this.onLine) {
        this.onLine(line);
      }
    }
  }

  flush() {
    if (this._carry && this.onLine) {
      this.onLine(this._carry.replace(/\r$/, ""));
      this._carry = "";
    }
  }
}
