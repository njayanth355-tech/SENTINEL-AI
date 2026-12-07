function appendDeviceCell(row, value) {
  const cell = document.createElement("td");
  cell.textContent = value;
  row.appendChild(cell);
}

function renderDevices(devices) {
  const body = document.getElementById("devices-body");
  body.replaceChildren();

  devices.forEach((device) => {
    const row = document.createElement("tr");
    appendDeviceCell(row, device.name);
    appendDeviceCell(row, device.ip);
    appendDeviceCell(row, device.type);

    const statusCell = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = `device-badge${device.status === "Idle" ? " idle" : ""}`;
    badge.textContent = device.status;
    statusCell.appendChild(badge);
    row.appendChild(statusCell);

    appendDeviceCell(row, device.last_seen);
    body.appendChild(row);
  });
}

async function loadDevices() {
  const message = document.getElementById("devices-message");
  try {
    const response = await fetch("/api/devices");
    if (!response.ok) throw new Error("Device inventory request failed.");
    const data = await response.json();
    if (
      !data ||
      !Array.isArray(data.devices) ||
      !Number.isFinite(data.total) ||
      !Number.isFinite(data.online)
    ) {
      throw new Error("Device inventory response has an invalid format.");
    }

    document.getElementById("device-total").textContent = data.total.toLocaleString();
    document.getElementById("device-online").textContent = data.online.toLocaleString();
    document.getElementById("device-idle").textContent = Math.max(0, data.total - data.online).toLocaleString();
    renderDevices(data.devices);
    message.textContent = data.devices.length
      ? ""
      : "No devices are currently available in the demo inventory.";
  } catch (error) {
    console.error("Device inventory request failed.", error);
    document.getElementById("devices-body").replaceChildren();
    message.textContent = "Unable to load the demo inventory. Please try again.";
  }
}

loadDevices();