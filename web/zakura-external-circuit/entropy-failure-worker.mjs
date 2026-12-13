// Test harness for Web Crypto failure in a real Worker.
//
// `import` is hoisted, so the shared worker (and its wasm) initialise first.
// `break-entropy` then replaces `crypto.getRandomValues`; the getrandom
// wasm_js backend reads it lazily, so the next proving attempt must fail
// closed.  A handle is prepared through the same Worker *before* the break,
// because prepared handles are process-local to one wasm instance.
import "./worker.mjs";

const forward = self.onmessage;

self.onmessage = async (event) => {
  const { id, op } = event.data ?? {};
  if (op !== "break-entropy") {
    return forward(event);
  }
  const started = performance.now();
  try {
    Object.defineProperty(globalThis.crypto, "getRandomValues", {
      configurable: true,
      value() {
        throw new DOMException("fixture", "OperationError");
      },
    });
    self.postMessage({
      id,
      value: { broken: true },
      metrics: { elapsedMs: performance.now() - started, brokenEntropy: true },
    });
  } catch (error) {
    self.postMessage({
      id,
      error: String(error?.stack ?? error),
      fatal: false,
      metrics: { elapsedMs: performance.now() - started },
    });
  }
};
