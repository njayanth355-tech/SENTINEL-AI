async function loadReportSummary() {
  const message = document.getElementById("report-message");
  try {
    const response = await fetch("/api/events");
    if (!response.ok) throw new Error("Report summary request failed.");
    const data = await response.json();
    if (!data || !Array.isArray(data.events)) {
      throw new Error("Report summary response has an invalid format.");
    }

    const events = data.events;
    document.getElementById("report-events").textContent = events.length.toLocaleString();
    document.getElementById("report-open").textContent = events
      .filter((event) => event.status !== "Resolved").length.toLocaleString();
    document.getElementById("report-resolved").textContent = events
      .filter((event) => event.status === "Resolved").length.toLocaleString();
    message.textContent = events.length ? "" : "No security events are currently recorded.";
  } catch (error) {
    console.error("Report summary request failed.", error);
    message.textContent = "Unable to load the report summary. Please try again.";
  }
}

loadReportSummary();