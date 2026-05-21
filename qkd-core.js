export const QKD_STATES = Object.freeze({
  IDLE: "IDLE",
  SIFTING: "SIFTING",
  SAMPLING_QBER: "SAMPLING_QBER",
  KEY_DERIVED: "KEY_DERIVED",
  COMPROMISED: "COMPROMISED",
  ENCRYPTING: "ENCRYPTING",
});

export class InvalidProtocolStateError extends Error {
  constructor(message) {
    super(message);
    this.name = "InvalidProtocolStateError";
  }
}

export class QberThresholdExceededError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = "QberThresholdExceededError";
    this.details = details;
  }
}

export class AuthenticationTagError extends Error {
  constructor(message = "AES-GCM authentication tag verification failed.") {
    super(message);
    this.name = "AuthenticationTagError";
  }
}

export class KeyDerivationError extends Error {
  constructor(message = "AES key derivation failed.") {
    super(message);
    this.name = "KeyDerivationError";
  }
}

export class ProtocolSecurityError extends Error {
  constructor(message) {
    super(message);
    this.name = "ProtocolSecurityError";
  }
}

const DEFAULT_CONFIG = Object.freeze({
  qubitCount: 512,
  eveInterceptRate: 0.5,
  qberSampleRate: 0.3,
  qberAbortThreshold: 0.11,
  minSecretBits: 128,
  aesGcmIvBytes: 12,
  aesGcmTagBits: 128,
  logQubitLimit: 40,
});

export class QKDChatCore {
  #config;
  #cryptoProvider;
  #state = QKD_STATES.IDLE;
  #cryptoKey = null;
  #sharedKey = null;
  #sensitiveBuffers = new Set();
  #stateListeners = new Set();
  #logListeners = new Set();
  #lastSessionMetadata = null;

  constructor(options = {}) {
    this.#config = Object.freeze({ ...DEFAULT_CONFIG, ...options });
    this.#cryptoProvider = options.cryptoProvider ?? globalThis.crypto;

    if (!this.#cryptoProvider?.getRandomValues || !this.#cryptoProvider?.subtle) {
      throw new KeyDerivationError("Web Crypto API is unavailable in this runtime.");
    }
  }

  get state() {
    return this.#state;
  }

  get isReady() {
    return this.#state === QKD_STATES.KEY_DERIVED && this.#cryptoKey !== null;
  }

  getKeyMetadata() {
    if (!this.isReady || !this.#lastSessionMetadata) {
      return null;
    }

    return {
      secretBits: this.#lastSessionMetadata.secretBits,
      qber: this.#lastSessionMetadata.qber,
      sampledBits: this.#lastSessionMetadata.sampledBits,
      sampledErrors: this.#lastSessionMetadata.sampledErrors,
      label: `AES-GCM key derived (${this.#lastSessionMetadata.secretBits} secret bits)`,
    };
  }

  onStateChange(listener) {
    this.#stateListeners.add(listener);
    listener(this.#state);
    return () => this.#stateListeners.delete(listener);
  }

  onLog(listener) {
    this.#logListeners.add(listener);
    return () => this.#logListeners.delete(listener);
  }

  async establishSession({ simulateIntruder = false } = {}) {
    this.#assertState([QKD_STATES.IDLE, QKD_STATES.KEY_DERIVED, QKD_STATES.COMPROMISED], "establish a QKD session");
    this.reset({ emitState: false });
    this.#transition(QKD_STATES.SIFTING);

    const tempBuffers = [];

    try {
      const aliceBits = this.#trackTemp(new Uint8Array(this.#config.qubitCount), tempBuffers);
      const aliceBases = this.#trackTemp(new Uint8Array(this.#config.qubitCount), tempBuffers);
      const bobBases = this.#trackTemp(new Uint8Array(this.#config.qubitCount), tempBuffers);
      const bobBits = this.#trackTemp(new Uint8Array(this.#config.qubitCount), tempBuffers);
      let interceptedCount = 0;

      this.#fillRandomBits(aliceBits);
      this.#fillRandomBits(aliceBases);
      this.#fillRandomBits(bobBases);

      for (let i = 0; i < this.#config.qubitCount; i++) {
        let transitBit = aliceBits[i];
        let transitBasis = aliceBases[i];
        let intercepted = false;

        if (simulateIntruder && this.#randomUnitInterval() < this.#config.eveInterceptRate) {
          const eveBasis = this.#getSecureBit();
          transitBit = this.#measureQubit(transitBit, transitBasis, eveBasis);
          transitBasis = eveBasis;
          intercepted = true;
          interceptedCount++;
        }

        bobBits[i] = this.#measureQubit(transitBit, transitBasis, bobBases[i]);

        if (i < this.#config.logQubitLimit) {
          this.#emitLog({
            type: "qubit",
            message: `Qubit ${i + 1}: Alice basis ${this.#basisLabel(aliceBases[i])}, Bob basis ${this.#basisLabel(bobBases[i])}${intercepted ? ", Eve intercepted" : ""}`,
          });
        }
      }

      const sifted = this.#siftKeys(aliceBits, aliceBases, bobBits, bobBases, tempBuffers);
      this.#transition(QKD_STATES.SAMPLING_QBER);

      const qberResult = this.#sampleQberAndExtractSecret(sifted, tempBuffers);
      const qberPercent = qberResult.qber * 100;

      this.#emitLog({ type: "metric", message: `Transmitted qubits: ${this.#config.qubitCount}` });
      this.#emitLog({ type: "metric", message: `Eve intercepted: ${interceptedCount}` });
      this.#emitLog({ type: "metric", message: `Sifted bits: ${sifted.length}` });
      this.#emitLog({
        type: "metric",
        message: `Public QBER sample: ${qberResult.sampledBits} bits, ${qberResult.sampledErrors} errors`,
      });
      this.#emitLog({ type: "metric", message: `Estimated QBER: ${qberPercent.toFixed(2)}%` });

      if (qberResult.qber > this.#config.qberAbortThreshold) {
        const error = new QberThresholdExceededError(
          `QBER ${qberPercent.toFixed(2)}% exceeds the ${(this.#config.qberAbortThreshold * 100).toFixed(2)}% threshold.`,
          {
            qber: qberResult.qber,
            sampledBits: qberResult.sampledBits,
            sampledErrors: qberResult.sampledErrors,
          },
        );
        this.abort(error.message);
        throw error;
      }

      if (!this.#buffersEqual(qberResult.aliceSecret, qberResult.bobSecret)) {
        this.abort("Unrevealed sifted keys do not match after QBER sampling.");
        throw new ProtocolSecurityError("Unrevealed sifted keys do not match after QBER sampling.");
      }

      if (qberResult.aliceSecret.length < this.#config.minSecretBits) {
        this.abort(`Only ${qberResult.aliceSecret.length} secret bits remain after sampling.`);
        throw new ProtocolSecurityError(`At least ${this.#config.minSecretBits} secret bits are required.`);
      }

      this.#sharedKey = this.#trackSensitive(qberResult.aliceSecret.slice());
      this.#cryptoKey = await this.#deriveAesKey(this.#sharedKey);
      this.#lastSessionMetadata = {
        secretBits: this.#sharedKey.length,
        qber: qberResult.qber,
        sampledBits: qberResult.sampledBits,
        sampledErrors: qberResult.sampledErrors,
      };

      this.#transition(QKD_STATES.KEY_DERIVED);
      this.#emitLog({ type: "status", message: "Verified AES-GCM session key is ready." });

      return this.getKeyMetadata();
    } catch (error) {
      if (!(error instanceof QberThresholdExceededError) && !(error instanceof ProtocolSecurityError)) {
        this.abort(error instanceof Error ? error.message : "Unexpected QKD session failure.");
      }
      throw error;
    } finally {
      this.#zeroBuffers(tempBuffers);
    }
  }

  async encrypt(message) {
    this.#assertState([QKD_STATES.KEY_DERIVED], "encrypt a message");
    this.#transition(QKD_STATES.ENCRYPTING);

    const iv = new Uint8Array(this.#config.aesGcmIvBytes);
    const plaintext = new TextEncoder().encode(message);

    try {
      this.#cryptoProvider.getRandomValues(iv);
      const encrypted = await this.#cryptoProvider.subtle.encrypt(
        { name: "AES-GCM", iv, tagLength: this.#config.aesGcmTagBits },
        this.#cryptoKey,
        plaintext,
      );

      return {
        iv: this.#bytesToBase64(iv),
        ciphertext: this.#bytesToBase64(new Uint8Array(encrypted)),
      };
    } finally {
      plaintext.fill(0);
      this.#transition(QKD_STATES.KEY_DERIVED);
    }
  }

  async decrypt(payload) {
    this.#assertState([QKD_STATES.KEY_DERIVED], "decrypt a message");
    this.#transition(QKD_STATES.ENCRYPTING);

    const iv = this.#base64ToBytes(payload.iv);
    const ciphertext = this.#base64ToBytes(payload.ciphertext);

    try {
      const plaintext = await this.#cryptoProvider.subtle.decrypt(
        { name: "AES-GCM", iv, tagLength: this.#config.aesGcmTagBits },
        this.#cryptoKey,
        ciphertext,
      );
      const plaintextBytes = new Uint8Array(plaintext);

      try {
        return new TextDecoder().decode(plaintextBytes);
      } finally {
        plaintextBytes.fill(0);
      }
    } catch (error) {
      throw new AuthenticationTagError();
    } finally {
      iv.fill(0);
      ciphertext.fill(0);
      this.#transition(QKD_STATES.KEY_DERIVED);
    }
  }

  abort(reason = "Session aborted.") {
    this.#zeroizeAll();
    this.#transition(QKD_STATES.COMPROMISED);
    this.#emitLog({ type: "abort", message: reason });
  }

  reset({ emitState = true } = {}) {
    this.#zeroizeAll();
    this.#state = QKD_STATES.IDLE;

    if (emitState) {
      this.#emitState();
    }
  }

  #deriveAesKey(secretBits) {
    const packedSecret = this.#packBits(secretBits);

    return this.#cryptoProvider.subtle
      .digest("SHA-256", packedSecret)
      .then(async (digest) => {
        const digestBytes = new Uint8Array(digest);

        try {
          return await this.#cryptoProvider.subtle.importKey(
            "raw",
            digestBytes,
            { name: "AES-GCM" },
            false,
            ["encrypt", "decrypt"],
          );
        } finally {
          digestBytes.fill(0);
          packedSecret.fill(0);
        }
      })
      .catch((error) => {
        packedSecret.fill(0);
        throw new KeyDerivationError(error instanceof Error ? error.message : "AES key derivation failed.");
      });
  }

  #siftKeys(aliceBits, aliceBases, bobBits, bobBases, tempBuffers) {
    const aliceSifted = this.#trackTemp(new Uint8Array(aliceBits.length), tempBuffers);
    const bobSifted = this.#trackTemp(new Uint8Array(aliceBits.length), tempBuffers);
    let length = 0;

    for (let i = 0; i < aliceBits.length; i++) {
      if (aliceBases[i] === bobBases[i]) {
        aliceSifted[length] = aliceBits[i];
        bobSifted[length] = bobBits[i];
        length++;
      }
    }

    if (length === 0) {
      throw new ProtocolSecurityError("No matching bases were available after sifting.");
    }

    return {
      alice: aliceSifted,
      bob: bobSifted,
      length,
    };
  }

  #sampleQberAndExtractSecret(sifted, tempBuffers) {
    const sampleSize = Math.max(1, Math.floor(sifted.length * this.#config.qberSampleRate));
    const secretLength = sifted.length - sampleSize;
    const sampleMask = this.#trackTemp(new Uint8Array(sifted.length), tempBuffers);
    const sampleIndexes = this.#trackTemp(new Uint16Array(sifted.length), tempBuffers);

    if (secretLength <= 0) {
      throw new ProtocolSecurityError("QBER sample consumed all sifted bits.");
    }

    for (let i = 0; i < sifted.length; i++) {
      sampleIndexes[i] = i;
    }

    for (let i = sifted.length - 1; i > 0; i--) {
      const j = this.#getSecureRandomInt(i + 1);
      const current = sampleIndexes[i];
      sampleIndexes[i] = sampleIndexes[j];
      sampleIndexes[j] = current;
    }

    for (let i = 0; i < sampleSize; i++) {
      sampleMask[sampleIndexes[i]] = 1;
    }

    let sampledErrors = 0;
    let secretOffset = 0;
    const aliceSecret = this.#trackTemp(new Uint8Array(secretLength), tempBuffers);
    const bobSecret = this.#trackTemp(new Uint8Array(secretLength), tempBuffers);

    for (let i = 0; i < sifted.length; i++) {
      if (sampleMask[i] === 1) {
        if (sifted.alice[i] !== sifted.bob[i]) {
          sampledErrors++;
        }
      } else {
        aliceSecret[secretOffset] = sifted.alice[i];
        bobSecret[secretOffset] = sifted.bob[i];
        secretOffset++;
      }
    }

    return {
      qber: sampledErrors / sampleSize,
      sampledBits: sampleSize,
      sampledErrors,
      aliceSecret,
      bobSecret,
    };
  }

  #fillRandomBits(buffer) {
    this.#cryptoProvider.getRandomValues(buffer);

    for (let i = 0; i < buffer.length; i++) {
      buffer[i] &= 1;
    }
  }

  #measureQubit(preparedBit, preparedBasis, measurementBasis) {
    return preparedBasis === measurementBasis ? preparedBit : this.#getSecureBit();
  }

  #packBits(bits) {
    const packed = new Uint8Array(Math.ceil(bits.length / 8));

    for (let i = 0; i < bits.length; i++) {
      packed[Math.floor(i / 8)] |= bits[i] << (7 - (i % 8));
    }

    return packed;
  }

  #getSecureBit() {
    const value = new Uint8Array(1);
    this.#cryptoProvider.getRandomValues(value);
    return value[0] & 1;
  }

  #getSecureRandomInt(maxExclusive) {
    if (!Number.isInteger(maxExclusive) || maxExclusive <= 0) {
      throw new RangeError("Invalid secure random bound.");
    }

    const randomValue = new Uint32Array(1);
    const limit = Math.floor(0x100000000 / maxExclusive) * maxExclusive;
    this.#cryptoProvider.getRandomValues(randomValue);
    let value = randomValue[0];

    while (value >= limit) {
      this.#cryptoProvider.getRandomValues(randomValue);
      value = randomValue[0];
    }

    return value % maxExclusive;
  }

  #randomUnitInterval() {
    return this.#getSecureRandomInt(1_000_000) / 1_000_000;
  }

  #buffersEqual(left, right) {
    if (left.length !== right.length) {
      return false;
    }

    let difference = 0;
    for (let i = 0; i < left.length; i++) {
      difference |= left[i] ^ right[i];
    }
    return difference === 0;
  }

  #trackSensitive(buffer) {
    this.#sensitiveBuffers.add(buffer);
    return buffer;
  }

  #trackTemp(buffer, tempBuffers) {
    tempBuffers.push(buffer);
    return buffer;
  }

  #zeroBuffers(buffers) {
    for (const buffer of buffers) {
      this.#zeroBuffer(buffer);
    }
  }

  #zeroizeAll() {
    for (const buffer of this.#sensitiveBuffers) {
      this.#zeroBuffer(buffer);
    }

    this.#sensitiveBuffers.clear();
    this.#sharedKey = null;
    this.#cryptoKey = null;
    this.#lastSessionMetadata = null;
  }

  #zeroBuffer(buffer) {
    if (buffer?.fill) {
      buffer.fill(0);
    }
  }

  #basisLabel(basis) {
    return basis === 0 ? "+" : "X";
  }

  #bytesToBase64(bytes) {
    let binary = "";

    for (const byte of bytes) {
      binary += String.fromCharCode(byte);
    }

    return btoa(binary);
  }

  #base64ToBytes(base64) {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }

    return bytes;
  }

  #assertState(allowedStates, operation) {
    if (!allowedStates.includes(this.#state)) {
      throw new InvalidProtocolStateError(`Cannot ${operation} while protocol state is ${this.#state}.`);
    }
  }

  #transition(nextState) {
    this.#state = nextState;
    this.#emitState();
  }

  #emitState() {
    for (const listener of this.#stateListeners) {
      listener(this.#state);
    }
  }

  #emitLog(entry) {
    for (const listener of this.#logListeners) {
      listener(entry);
    }
  }
}
