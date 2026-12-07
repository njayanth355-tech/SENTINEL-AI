const trafficCharts = {};
const trafficColors = {
  cyan: "#39d7d0",
  blue: "#758cff",
  muted: "#8292a6",
  grid: "rgba(130,146,166,.08)"
};

function chartOptions() {
  return {
    responsive: true,
    maintainAspectRatio: false,
    interaction: { intersect: false, mode: "index" },
    plugins: {
      legend: { labels: { color: trafficColors.muted, boxWidth: 10, font: { size: 10 } } },
      tooltip: { enabled: true }
    },
    scales: {
      x: {
        ticks: { color: trafficColors.muted, maxTicksLimit: 10 },
        grid: { color: trafficColors.grid }
      },
      y: {
        beginAtZero: true,
        ticks: { color: trafficColors.muted },
        grid: { color: trafficColors.grid }
      }
    }
  };
}

function replaceChart(id, config) {
  if (trafficCharts[id]) trafficCharts[id].destroy();
  trafficCharts[id] = new Chart(document.getElementById(id), config);
}

function clearTrafficCharts() {
  Object.keys(trafficCharts).forEach((id) => {
    trafficCharts[id].destroy();
    delete trafficCharts[id];
  });
}

function renderTrafficCharts(samples) {
  const labels = samples.map(sample => sample.time);
  const inbound = samples.reduce((total, sample) => total + sample.inbound, 0);
  const outbound = samples.reduce((total, sample) => total + sample.outbound, 0);
  const lineOptions = chartOptions();
  lineOptions.plugins.legend = { display: false };

  replaceChart("traffic-detail-chart", {
    type: "line",
    data: {
      labels,
      datasets: [{
        label: "Packets",
        data: samples.map(sample => sample.packets),
        borderColor: trafficColors.cyan,
        backgroundColor: "rgba(57,215,208,.10)",
        fill: true,
        tension: .35,
        pointRadius: 2,
        borderWidth: 2
      }]
    },
    options: lineOptions
  });

  replaceChart("traffic-direction-chart", {
    type: "bar",
    data: {
      labels,
      datasets: [
        { label: "Inbound", data: samples.map(sample => sample.inbound), backgroundColor: trafficColors.cyan, borderRadius: 3 },
        { label: "Outbound", data: samples.map(sample => sample.outbound), backgroundColor: trafficColors.blue, borderRadius: 3 }
      ]
    },
    options: chartOptions()
  });

  replaceChart("traffic-mix-chart", {
    type: "pie",
    data: {
      labels: ["Inbound", "Outbound"],
      datasets: [{
        data: [inbound, outbound],
        backgroundColor: [trafficColors.cyan, trafficColors.blue],
        borderColor: "#111a27",
        borderWidth: 3
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { position: "bottom", labels: { color: trafficColors.muted, padding: 18, font: { size: 10 } } },
        tooltip: { enabled: true }
      }
    }
  });
}

async function loadTraffic() {
  const button = document.getElementById("traffic-refresh");
  const message = document.getElementById("traffic-message");
  button.disabled = true;
  button.innerHTML = "↻ <span>Loading</span>";
  message.textContent = "";

  try {
    const response = await fetch("/api/traffic");
    if (!response.ok) throw new Error("Traffic data request failed.");
    const data = await response.json();
    if (
      !data ||
      !Number.isFinite(data.total) ||
      !Number.isFinite(data.average) ||
      !Array.isArray(data.samples)
    ) {
      throw new Error("Traffic data response has an invalid format.");
    }
    document.getElementById("traffic-total").textContent = data.total.toLocaleString();
    document.getElementById("traffic-average").textContent = data.average.toLocaleString();
    document.getElementById("traffic-source").textContent = data.source;
    if (!data.samples.length) {
      clearTrafficCharts();
      message.textContent = "No traffic samples are currently available.";
      return;
    }
    renderTrafficCharts(data.samples);
  } catch (error) {
    console.error(error);
    message.textContent = "Unable to load traffic analytics. Please try again.";
  } finally {
    button.disabled = false;
    button.innerHTML = "↻ <span>Refresh</span>";
  }
}

document.getElementById("traffic-refresh").addEventListener("click", loadTraffic);
loadTraffic();
