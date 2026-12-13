// One-owner Worker client for the Zakura external-circuit prover.
//
// Byte buffers are transferred (the caller relinquishes ownership) and a stale
// reply from a terminated Worker is ignored.
export class ZakuraExternalWorker {
  #url;
  #worker;
  #pending;
  #next = 1;

  constructor(url = new URL("./worker.mjs", import.meta.url)) {
    this.#url = url;
  }

  #start() {
    const worker = new Worker(this.#url, { type: "module" });
    this.#worker = worker;
    worker.onmessage = ({ data }) => {
      const pending = this.#pending;
      if (this.#worker !== worker || pending?.id !== data.id) return;
      if (data.phase === "proving") {
        pending.onStarted?.();
        return;
      }
      this.#pending = undefined;
      if (data.fatal) this.cancel();
      if (data.error) {
        pending.reject(Object.assign(new Error(data.error), { metrics: data.metrics }));
      } else {
        pending.resolve({ ...data.value, metrics: data.metrics });
      }
    };
    worker.onerror = worker.onmessageerror = () => {
      if (this.#worker === worker) this.cancel("WorkerFailed");
    };
    return worker;
  }

  request(op, fields = {}, onStarted) {
    if (this.#pending) return Promise.reject(new Error("WorkerBusy"));
    if (onStarted !== undefined && typeof onStarted !== "function") {
      return Promise.reject(new Error("InvalidCallback"));
    }
    const transfer = [];
    for (const value of Object.values(fields)) {
      if (!ArrayBuffer.isView(value)) continue;
      if (!(value instanceof Uint8Array) || !(value.buffer instanceof ArrayBuffer)
          || value.byteLength !== value.buffer.byteLength || transfer.includes(value.buffer)) {
        return Promise.reject(new Error("InvalidBuffer"));
      }
      transfer.push(value.buffer);
    }
    const worker = this.#worker ?? this.#start();
    const id = this.#next++;
    return new Promise((resolve, reject) => {
      this.#pending = { id, resolve, reject, onStarted };
      try {
        worker.postMessage({ ...fields, id, op }, transfer);
      } catch (error) {
        this.#pending = undefined;
        reject(error);
      }
    });
  }

  cancel(reason = "Cancelled") {
    this.#worker?.terminate();
    this.#worker = undefined;
    const pending = this.#pending;
    this.#pending = undefined;
    pending?.reject(new Error(reason));
  }
}
