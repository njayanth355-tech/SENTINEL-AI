async function loadDashboard() {
  const button = document.getElementById("refresh-btn");
  const health = document.getElementById("health-value");
  const message = document.getElementById("overview-message");
  button.disabled = true;
  button.innerHTML = "↻ <span>Loading</span>";

  try {
    const response = await fetch("/api/dashboard");
    if (!response.ok) throw new Error("Dashboard request failed.");
    const data = await response.json();
    document.getElementById("packets-value").textContent = data.packets.toLocaleString();
    document.getElementById("alerts-value").textContent = data.alerts;
    document.getElementById("devices-value").textContent = data.devices;
    health.textContent = data.health;
    document.getElementById("health-summary").textContent = data.health;
    document.getElementById("updated-at").textContent = data.updated_at;
    document.getElementById("nav-alert-count").textContent = data.alerts;
    message.textContent = "";
  } catch (error) {
    console.error(error);
    health.textContent = "Unavailable";
    document.getElementById("health-summary").textContent = "Unavailable";
    message.textContent = "Unable to load the security overview. Please try again.";
  } finally {
    button.disabled = false;
    button.innerHTML = "↻ <span>Refresh</span>";
  }
}

document.getElementById("refresh-btn").addEventListener("click", loadDashboard);
loadDashboard();
setInterval(loadDashboard, 30000);

const systemMonitorFields = [
  {
    key: "bytes_received",
    totalId: "system-bytes-received",
    deltaId: "system-delta-bytes-received",
    format: formatByteCount
  },
  {
    key: "bytes_sent",
    totalId: "system-bytes-sent",
    deltaId: "system-delta-bytes-sent",
    format: formatByteCount
  },
  {
    key: "packets_received",
    totalId: "system-packets-received",
    deltaId: "system-delta-packets-received",
    format: formatPacketCount
  },
  {
    key: "packets_sent",
    totalId: "system-packets-sent",
    deltaId: "system-delta-packets-sent",
    format: formatPacketCount
  }
];

let systemMonitorRequestInFlight = false;

function isCounterValue(value) {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

function formatByteCount(value) {
  if (!isCounterValue(value)) return "Unavailable";

  const units = ["B", "KB", "MB", "GB", "TB"];
  let amount = value;
  let unitIndex = 0;
  while (amount >= 1024 && unitIndex < units.length - 1) {
    amount /= 1024;
    unitIndex += 1;
  }

  return `${amount.toFixed(unitIndex === 0 ? 0 : 2)} ${units[unitIndex]}`;
}

function formatPacketCount(value) {
  return isCounterValue(value) ? value.toLocaleString() : "Unavailable";
}

function setSystemMonitorStatus(state, label) {
  const status = document.getElementById("system-monitor-status");
  status.dataset.state = state.toLowerCase();
  status.textContent = label;
}

function renderSystemInterfaces(interfaces) {
  const list = document.getElementById("system-interfaces");
  list.replaceChildren();

  const names = interfaces.filter((name) => typeof name === "string" && name.trim());
  if (!names.length) {
    const item = document.createElement("li");
    item.textContent = "No interfaces available";
    list.appendChild(item);
    return;
  }

  names.forEach((name) => {
    const item = document.createElement("li");
    item.className = "system-interface";
    item.textContent = name;
    list.appendChild(item);
  });
}

function renderSystemMonitorData(data) {
  const resets = new Set(data.counter_resets);

  systemMonitorFields.forEach((field) => {
    document.getElementById(field.totalId).textContent = field.format(data.totals[field.key]);

    const deltaElement = document.getElementById(field.deltaId);
    if (isCounterValue(data.delta[field.key])) {
      deltaElement.textContent = field.format(data.delta[field.key]);
    } else if (resets.has(field.key)) {
      deltaElement.textContent = "Unavailable (counter reset)";
    } else {
      deltaElement.textContent = "Baseline pending";
    }
  });

  renderSystemInterfaces(data.interfaces);

  const timestamp = new Date(data.timestamp);
  document.getElementById("system-last-updated").textContent = Number.isNaN(timestamp.getTime())
    ? data.timestamp
    : timestamp.toLocaleString();
}

async function loadSystemMonitor() {
  if (systemMonitorRequestInFlight) return;
  systemMonitorRequestInFlight = true;

  const controller = new AbortController();
  const timeoutId = window.setTimeout(() => controller.abort(), 7000);
  const message = document.getElementById("system-monitor-message");

  try {
    const response = await fetch("/api/monitoring/system", { signal: controller.signal });
    if (!response.ok) {
      setSystemMonitorStatus("Error", "Error");
      message.textContent = "The system monitoring endpoint returned an error.";
      return;
    }

    const data = await response.json();
    if (
      !data ||
      typeof data.timestamp !== "string" ||
      !Array.isArray(data.interfaces) ||
      !data.totals ||
      !data.delta ||
      !Array.isArray(data.counter_resets) ||
      !Array.isArray(data.errors)
    ) {
      throw new Error("The system monitoring response has an invalid format.");
    }

    renderSystemMonitorData(data);
    if (data.errors.length) {
      setSystemMonitorStatus("Error", "Error");
      const details = data.errors.filter((error) => typeof error === "string");
      message.textContent = details.length
        ? details.join(" ")
        : "Some system network counters could not be collected.";
    } else {
      setSystemMonitorStatus("Connected", "Connected");
      message.textContent = "";
    }
  } catch (error) {
    console.error("System network monitoring request failed.", error);
    if (error instanceof TypeError || error.name === "AbortError") {
      setSystemMonitorStatus("Disconnected", "Disconnected");
      message.textContent = "System monitoring is unreachable. Retrying automatically.";
    } else {
      setSystemMonitorStatus("Error", "Error");
      message.textContent = "Unable to read system monitoring data. Retrying automatically.";
    }
  } finally {
    window.clearTimeout(timeoutId);
    systemMonitorRequestInFlight = false;
  }
}

loadSystemMonitor();
setInterval(loadSystemMonitor, 2000);
