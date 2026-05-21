# QKD-Chat: Enterprise-Grade BB84 Quantum Key Distribution & AES-GCM Simulation

An enterprise-grade, decoupling-compliant cryptographic simulation implementing the **BB84 Quantum Key Distribution (QKD) Protocol** paired with authenticated symmetric **AES-GCM encryption** via the native Web Crypto API. This module is built with an aggressive threat-modeling layout, featuring state-machine encapsulation, strict memory zeroization, typed-buffer key handling, and complete isolation of security primitives from the presentation layer.

## Architectural Security Blueprint

Unlike standard academic prototypes that mix interface logic with cryptographic execution, this project implements a production-oriented **Separation of Concerns (SoC)** framework split across standalone functional boundaries:

1. **`qkd-core.js` (The Cryptographic Module):** A pure computational engine exporting `QKDChatCore`. It contains zero DOM awareness, no `document` calls, no `alert()` calls, and no browser layout manipulation. Security state is encapsulated in private class fields such as `#state`, `#sharedKey`, `#cryptoKey`, `#sensitiveBuffers`, `#stateListeners`, and `#logListeners`.
2. **`ui-controller.js` (The Presentation Layer):** Instantiates the core module, registers event listeners through `onStateChange()` and `onLog()`, manages DOM node insertion via safe `.textContent` patterns, and prevents cleartext leakage of raw key material by displaying only session-level metadata.

The UI controller securely composes the module as follows:

```js
import { QKDChatCore, QKD_STATES } from "./qkd-core.js";

const qkdApp = new QKDChatCore();

qkdApp.onStateChange((state) => {
  const ready = state === QKD_STATES.KEY_DERIVED;
  // UI controls are enabled only after the cryptographic state machine
  // reaches KEY_DERIVED. Raw key material is never requested by the view.
});

qkdApp.onLog((entry) => {
  // Telemetry is rendered by the UI layer using textContent,
  // while the cryptographic module remains DOM-independent.
  console.log(entry.type, entry.message);
});
```

---

## Core Cryptographic Features

### 1. Quantum State Simulation & BB84 Sifting

* **Cryptographic Randomness:** Standard pseudo-random `Math.random()` loops are replaced with cryptographically secure random number generation through the Web Crypto provider (`globalThis.crypto` by default, or an injected `cryptoProvider`).
* **State Mapping:** Alice initializes random `Uint8Array` bit buffers and basis buffers. Basis value `0` maps to Rectilinear (`+`), and basis value `1` maps to Diagonal (`X`).
* **Sifting Sequence:** Bob executes measurements using independent randomized bases. Public basis agreement drops non-matching coordinates, yielding a baseline key efficiency of approximately 50%.

### 2. Intrusion Detection System (IDS) & QBER Sampling

* **Eve Intercept-Resend Modeling:** The engine simulates an active eavesdropper intercepting quantum states. If Eve measures using mismatched bases, quantum state collapse injects the expected statistical error variance into sifted coordinates.
* **Deterministic Thresholding:** The core engine pulls an explicit **30% public sample subset** of the sifted key to calculate the **Quantum Bit Error Rate (QBER)**. If the error cross-section breaches the strict **11%** security margin, a `QberThresholdExceededError` is raised and the `abort()` lifecycle branch executes.

### 3. Explicit Lifecycle State Machine

The exported `QKD_STATES` object defines the complete lifecycle contract used by `QKDChatCore`:

* `IDLE`
* `SIFTING`
* `SAMPLING_QBER`
* `KEY_DERIVED`
* `COMPROMISED`
* `ENCRYPTING`

Out-of-sequence operations are rejected with `InvalidProtocolStateError`. Additional domain-specific exceptions include:

* `QberThresholdExceededError`
* `AuthenticationTagError`
* `KeyDerivationError`
* `ProtocolSecurityError`

### 4. Web Crypto API AES-GCM Integration

* **Privacy Amplification:** Unrevealed sifted bits are packed from `Uint8Array` bit material and processed through a SHA-256 digest wrapper before AES key import.
* **Authenticated Encryption:** The resulting digest initializes an `AES-GCM` key using `crypto.subtle.importKey`. Messages utilize a unique **96-bit Initialization Vector (IV)** per transmission block paired with a **128-bit authentication tag** to maintain strict payload integrity.
* **Integrity Failure Isolation:** AES-GCM decrypt failures are normalized into `AuthenticationTagError` rather than exposing raw browser exception semantics to callers.

### 5. Memory Hygiene & Zeroization Boundaries

To mitigate long-lived memory exposure, the `abort()` and `reset()` lifecycle methods actively sanitize tracked key buffers and intermediate typed arrays. Temporary arrays, bit buffers, and tracked key material are overwritten through `.fill(0)` before references are released for garbage collection.

Raw key material is not rendered into the UI. The presentation layer uses `getKeyMetadata()` to display abstracted session information, such as the number of unrevealed secret bits and the active `KEY_DERIVED` status, without exposing `#sharedKey`.

---

## File Structure

* `index.html` - Application entry point utilizing modern modular script attachment.
* `style.css` - Visual presentation layout.
* `qkd-core.js` - Encapsulated BB84 execution logic, state machine, zeroization routines, custom exceptions, and Web Crypto AES-GCM pipeline.
* `ui-controller.js` - Decoupled UI state handlers, session-based telemetry rendering, chat grouping, and safe `.textContent` DOM updates.

## Local Verification & Deployment

Because the Web Crypto API enforces secure-context rules in modern browsers, the AES-GCM primitives should be tested from a secure domain or localhost instance. Run a local static server inside the root directory:

```bash
# Python 3
python -m http.server 8080
```

Open `http://localhost:8080` inside a modern browser context.

For static syntax verification:

```bash
node --check qkd-core.js
node --check ui-controller.js
```
