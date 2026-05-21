import {
  AuthenticationTagError,
  InvalidProtocolStateError,
  QberThresholdExceededError,
  QKDChatCore,
  QKD_STATES,
} from "./qkd-core.js";

const qkdApp = new QKDChatCore();
let simulateIntruder = false;
let activeSessionLog = null;
let sessionCounter = 0;
let activeSimulationSession = 0;
let verifiedSession = null;
let activeChatSection = null;

const elements = {
  toggleIntruderBtn: document.getElementById("toggleIntruderBtn"),
  simulateQKDBtn: document.getElementById("simulateQKDBtn"),
  intruderStatus: document.getElementById("intruderStatus"),
  key1: document.getElementById("key1"),
  key2: document.getElementById("key2"),
  msg1: document.getElementById("msg1"),
  msg2: document.getElementById("msg2"),
  send1: document.getElementById("send1"),
  send2: document.getElementById("send2"),
  qubitLog: document.getElementById("qubitLog"),
  chatHistory: document.getElementById("chatHistory"),
};

function setText(element, value) {
  element.textContent = value;
}

function appendSection(container, title, lines) {
  const section = document.createElement("section");
  const heading = document.createElement("strong");
  heading.textContent = title;
  section.appendChild(heading);

  for (const line of lines) {
    const row = document.createElement("div");
    row.textContent = line;
    section.appendChild(row);
  }

  section.appendChild(document.createElement("hr"));
  container.prepend(section);
}

function createChatSessionSection(sessionNumber) {
  const section = document.createElement("section");
  const heading = document.createElement("strong");
  heading.textContent = `SESSION ${sessionNumber} MESSAGES`;
  section.appendChild(heading);
  section.appendChild(document.createElement("hr"));
  elements.chatHistory.prepend(section);
  return section;
}

function appendMessageToSession(sessionNumber, lines) {
  if (!activeChatSection || verifiedSession !== sessionNumber) {
    activeChatSection = createChatSessionSection(sessionNumber);
  }

  const messageBlock = document.createElement("div");
  const heading = document.createElement("strong");
  heading.textContent = "Message";
  messageBlock.appendChild(heading);

  for (const line of lines) {
    const row = document.createElement("div");
    row.textContent = line;
    messageBlock.appendChild(row);
  }

  messageBlock.appendChild(document.createElement("hr"));
  activeChatSection.insertBefore(messageBlock, activeChatSection.children[1]);
}

function renderState(state) {
  const ready = state === QKD_STATES.KEY_DERIVED;
  const busy = state === QKD_STATES.SIFTING || state === QKD_STATES.SAMPLING_QBER || state === QKD_STATES.ENCRYPTING;
  const metadata = qkdApp.getKeyMetadata();
  const keyLabel = ready && metadata && verifiedSession
    ? `Session ${verifiedSession}: ${metadata.label}`
    : "No verified key";

  setText(elements.key1, `Device 1 session: ${keyLabel}`);
  setText(elements.key2, `Device 2 session: ${keyLabel}`);

  elements.send1.disabled = !ready || busy;
  elements.send2.disabled = !ready || busy;
  elements.simulateQKDBtn.disabled = busy;
}

function describeError(error) {
  if (error instanceof QberThresholdExceededError) {
    return error.message;
  }

  if (error instanceof AuthenticationTagError) {
    return "Message authentication failed. Ciphertext was rejected.";
  }

  if (error instanceof InvalidProtocolStateError) {
    return error.message;
  }

  return error instanceof Error ? error.message : "Unexpected security operation failure.";
}

function handleCoreLog(entry) {
  const line = entry.type === "qubit" ? entry.message : `${entry.type.toUpperCase()}: ${entry.message}`;

  if (activeSessionLog) {
    activeSessionLog.push(line);
    return;
  }

  appendSection(elements.qubitLog, "SESSION EVENT", [line]);
}

async function simulateQKD() {
  sessionCounter++;
  activeSimulationSession = sessionCounter;
  verifiedSession = null;
  activeChatSection = null;
  activeSessionLog = [`Starting BB84 key establishment for session ${activeSimulationSession}.`];

  try {
    const metadata = await qkdApp.establishSession({ simulateIntruder });
    verifiedSession = activeSimulationSession;
    activeSessionLog.push(
      "QKD session verified.",
      `QBER: ${(metadata.qber * 100).toFixed(2)}%`,
      `Secret material: ${metadata.secretBits} unrevealed bits`,
    );
  } catch (error) {
    const message = describeError(error);
    activeSessionLog.push(`SECURITY EVENT: ${message}`);
    alert(message);
  } finally {
    appendSection(elements.qubitLog, `SESSION ${activeSimulationSession}`, activeSessionLog);
    activeSessionLog = null;
    activeSimulationSession = 0;
    renderState(qkdApp.state);
  }
}

async function sendMessage(fromDevice) {
  const input = fromDevice === 1 ? elements.msg1 : elements.msg2;
  const otherDevice = fromDevice === 1 ? 2 : 1;
  const message = input.value.trim();

  if (!message) {
    return;
  }

  try {
    const encrypted = await qkdApp.encrypt(message);
    const decrypted = await qkdApp.decrypt(encrypted);

    appendMessageToSession(verifiedSession, [
      `Device ${fromDevice}: ${message}`,
      `AES-GCM IV: ${encrypted.iv}`,
      `AES-GCM ciphertext and tag: ${encrypted.ciphertext}`,
      `Device ${otherDevice} decrypted: ${decrypted}`,
    ]);

    input.value = "";
  } catch (error) {
    const messageText = describeError(error);
    appendSection(elements.chatHistory, "MESSAGE REJECTED", [messageText]);
    alert(messageText);
  }
}

elements.toggleIntruderBtn.addEventListener("click", () => {
  simulateIntruder = !simulateIntruder;
  setText(elements.intruderStatus, simulateIntruder ? "ON" : "OFF");
});

elements.simulateQKDBtn.addEventListener("click", simulateQKD);
elements.send1.addEventListener("click", () => sendMessage(1));
elements.send2.addEventListener("click", () => sendMessage(2));

qkdApp.onStateChange(renderState);
qkdApp.onLog(handleCoreLog);

renderState(qkdApp.state);
