let selectedEventId = null;
let eventsRequestInFlight = false;
let eventsRefreshQueued = false;
const $ = (id) => document.getElementById(id);

function esc(value) {
  return String(value).replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  }[character]));
}

async function loadEvents() {
  if (eventsRequestInFlight) {
    eventsRefreshQueued = true;
    return;
  }
  eventsRequestInFlight = true;

  try {
    const params = new URLSearchParams({
      q: $("search-input").value.trim(),
      severity: $("severity-filter").value,
      status: $("status-filter").value,
      origin: $("origin-filter").value
    });
    const response = await fetch(`/api/events?${params}`);
    if (!response.ok) throw new Error("Unable to load security events.");
    const data = await response.json();

    $("events-body").innerHTML = data.events.length
      ? data.events.map((event) => {
        const isAnomaly = event.origin === "anomaly";
        const originLabel = isAnomaly ? "Local detection" : "Demo";
        const originClass = isAnomaly ? "origin-anomaly" : "origin-demo";
        const condition = isAnomaly
          ? (event.condition_active ? "Ongoing" : "Cleared")
          : "—";
        const source = event.source_label || event.source_ip || "—";
        return `<tr>
          <td>${esc(event.event_code)}</td>
          <td>${esc(event.time)}</td>
          <td>${esc(event.title)}</td>
          <td>${esc(source)}</td>
          <td><span class="severity ${esc(event.severity)}">${esc(event.severity)}</span></td>
          <td><span class="status">${esc(event.status)}</span></td>
          <td><span class="event-origin ${originClass}">${originLabel}</span></td>
          <td>${condition}</td>
          <td><button class="table-action" data-id="${event.id}">View details</button></td>
        </tr>`;
      }).join("")
      : '<tr><td colspan="9" class="loading">No events match these filters.</td></tr>';

    $("total-events").textContent = data.total;
    $("results-label").textContent =
      `Showing ${data.total} event${data.total === 1 ? "" : "s"}`;

    const allResponse = await fetch("/api/events");
    if (!allResponse.ok) throw new Error("Unable to refresh event counts.");
    const all = await allResponse.json();
    const events = all.events;
    $("open-count").textContent = events.filter((event) => event.status !== "Resolved").length;
    $("high-count").textContent = events.filter(
      (event) => event.severity === "High" || event.severity === "Critical"
    ).length;
    $("investigating-count").textContent =
      events.filter((event) => event.status === "Investigating").length;
    $("resolved-count").textContent =
      events.filter((event) => event.status === "Resolved").length;
    $("nav-alert-count").textContent =
      events.filter((event) => event.status !== "Resolved").length;
  } catch (error) {
    console.error("Security event refresh failed.", error);
    $("events-body").innerHTML =
      '<tr><td colspan="9" class="loading">Unable to load events. Retrying shortly.</td></tr>';
  } finally {
    eventsRequestInFlight = false;
    if (eventsRefreshQueued) {
      eventsRefreshQueued = false;
      loadEvents();
    }
  }
}

async function openEvent(id) {
  $("events-message").textContent = "";
  try {
    const response = await fetch(`/api/events/${id}`);
    if (!response.ok) throw new Error("Unable to load event details.");
    const event = await response.json();
    selectedEventId = id;
    $("modal-title").textContent = `${event.event_code} · ${event.title}`;

    const evidence = event.evidence
      ? `<span class="event-evidence">${esc(JSON.stringify(event.evidence, null, 2))}</span>`
      : "—";
    const details = [
      ["Origin", event.origin === "anomaly" ? "Local anomaly detection" : "Seeded demo"],
      ["Rule ID", esc(event.rule_id || "—")],
      ["Severity", `<span class="severity ${esc(event.severity)}">${esc(event.severity)}</span>`],
      ["Status", esc(event.status)],
      ["Detection condition", event.origin === "anomaly"
        ? (event.condition_active ? "Ongoing" : "Cleared")
        : "—"],
      ["Source", esc(event.source_label || event.source_ip || "—")],
      ["Created", esc(event.created_at)],
      ["Last updated", esc(event.updated_at)],
      ["Last observed", esc(event.last_seen_at || "—")],
      ["Description", esc(event.description)],
      ["Evidence", evidence]
    ];
    $("event-details").innerHTML = details
      .map(([label, value]) => `<div class="detail-item"><small>${label}</small><strong>${value}</strong></div>`)
      .join("");

    $("modal-status").value = event.status;
    $("save-message").textContent = "";
    $("event-modal").classList.add("open");
    $("event-modal").setAttribute("aria-hidden", "false");
  } catch (error) {
    console.error("Security event detail request failed.", error);
    $("events-message").textContent = "Unable to load event details. Please try again.";
  }
}

async function saveStatus() {
  if (!selectedEventId) return;
  $("save-status").disabled = true;
  $("save-message").textContent = "Saving…";

  try {
    const response = await fetch(`/api/events/${selectedEventId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status: $("modal-status").value })
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Could not save status.");
    $("save-message").textContent = "Saved successfully";
    await loadEvents();
    setTimeout(closeModal, 500);
  } catch (error) {
    $("save-message").textContent = error.message;
  } finally {
    $("save-status").disabled = false;
  }
}

function closeModal() {
  $("event-modal").classList.remove("open");
  $("event-modal").setAttribute("aria-hidden", "true");
  selectedEventId = null;
}

let debounce;
["search-input", "severity-filter", "status-filter", "origin-filter"].forEach((id) => {
  $(id).addEventListener(id === "search-input" ? "input" : "change", () => {
    clearTimeout(debounce);
    debounce = setTimeout(loadEvents, 180);
  });
});

$("clear-filters").addEventListener("click", () => {
  $("search-input").value = "";
  $("severity-filter").value = "";
  $("status-filter").value = "";
  $("origin-filter").value = "";
  loadEvents();
});
$("events-body").addEventListener("click", (event) => {
  const button = event.target.closest("[data-id]");
  if (button) openEvent(button.dataset.id);
});
$("modal-close").addEventListener("click", closeModal);
$("event-modal").addEventListener("click", (event) => {
  if (event.target === $("event-modal")) closeModal();
});
$("save-status").addEventListener("click", saveStatus);
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") closeModal();
});

loadEvents();
setInterval(loadEvents, 10000);
