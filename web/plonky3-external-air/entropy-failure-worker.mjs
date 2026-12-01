// Test harness for Web Crypto failure in a real Worker.
//
// `import` is hoisted, so the worker module and its wasm initialise before the
// override runs. Avoid top-level `await` so the module body stays synchronous.
import "./worker.mjs";

Object.defineProperty(globalThis.crypto, "getRandomValues", {
  configurable: true,
  value() {
    throw new DOMException("fixture", "OperationError");
  },
});
