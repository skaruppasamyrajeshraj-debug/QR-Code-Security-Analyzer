/* ============================================================
   QRShield AI — Frontend Script
   ============================================================ */

// ---------------------------------------------------------------
// Utility helpers
// ---------------------------------------------------------------
const $ = (sel, ctx = document) => ctx.querySelector(sel);
const show = el => el && el.classList.remove("hidden");
const hide = el => el && el.classList.add("hidden");

// ---------------------------------------------------------------
// Tab switching (index page)
// ---------------------------------------------------------------
document.querySelectorAll(".tab-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".tab-content").forEach(c => c.classList.remove("active"));

    btn.classList.add("active");
    const target = document.getElementById("tab-" + btn.dataset.tab);
    if (target) target.classList.add("active");
  });
});

// ---------------------------------------------------------------
// File input + drag-and-drop (index page)
// ---------------------------------------------------------------
const dropZone   = document.getElementById("drop-zone");
const fileInput  = document.getElementById("qr_image");
const fileLabel  = document.getElementById("file-name");
const previewWrap = document.getElementById("preview-wrapper");
const previewImg  = document.getElementById("preview-img");

function handleFile(file) {
  if (!file) return;
  if (fileLabel) fileLabel.textContent = file.name;

  if (previewWrap && previewImg) {
    const reader = new FileReader();
    reader.onload = e => {
      previewImg.src = e.target.result;
      show(previewWrap);
    };
    reader.readAsDataURL(file);
  }
}

if (fileInput) {
  fileInput.addEventListener("change", () => handleFile(fileInput.files[0]));
}

if (dropZone) {
  dropZone.addEventListener("click", () => fileInput && fileInput.click());

  dropZone.addEventListener("dragover", e => {
    e.preventDefault();
    dropZone.classList.add("dragover");
  });

  dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragover"));

  dropZone.addEventListener("drop", e => {
    e.preventDefault();
    dropZone.classList.remove("dragover");
    const file = e.dataTransfer.files[0];
    if (file && fileInput) {
      // Assign to file input via DataTransfer
      const dt = new DataTransfer();
      dt.items.add(file);
      fileInput.files = dt.files;
      handleFile(file);
    }
  });
}

// ---------------------------------------------------------------
// Display scan result
// ---------------------------------------------------------------
function displayResult(data) {
  const card         = document.getElementById("result-card");
  const iconEl       = document.getElementById("result-icon");
  const titleEl      = document.getElementById("result-title");
  const urlEl        = document.getElementById("result-url");
  const threatBadge  = document.getElementById("threat-badge");
  const confBadge    = document.getElementById("confidence-badge");
  const infoPred     = document.getElementById("info-prediction");
  const infoThreat   = document.getElementById("info-threat");
  const infoConf     = document.getElementById("info-confidence");
  const infoCat      = document.getElementById("info-category");
  const infoCatItem  = document.getElementById("info-category-item");
  const progressFill = document.getElementById("progress-fill");
  const progressPct  = document.getElementById("progress-pct");

  if (!card) return;

  const isMalicious = data.is_malicious;
  const confidence  = (data.confidence * 100).toFixed(1);
  const level       = (data.threat_level || "LOW").toUpperCase();

  // Icon & title
  iconEl.innerHTML = isMalicious
    ? '<i class="fa-solid fa-skull-crossbones"></i>'
    : '<i class="fa-solid fa-shield-check"></i>';
  iconEl.className = "result-icon " + (isMalicious ? "malicious" : "safe");

  titleEl.textContent = data.prediction;
  titleEl.className   = isMalicious ? "malicious" : "safe";

  urlEl.textContent = data.url;

  // Badges
  const levelClass = { LOW: "badge-low", MEDIUM: "badge-medium", HIGH: "badge-high" }[level] || "badge-low";
  threatBadge.textContent = "Threat: " + level;
  threatBadge.className   = "badge " + levelClass;

  confBadge.textContent = "Confidence: " + confidence + "%";

  // Info grid
  infoPred.textContent  = data.prediction;
  infoPred.style.color  = isMalicious ? "var(--red)" : "var(--green)";
  infoThreat.textContent = level;
  infoConf.textContent   = confidence + "%";

  if (data.category) {
    infoCat.textContent = data.category;
    show(infoCatItem);
  } else {
    hide(infoCatItem);
  }

  // Progress bar
  progressFill.style.width = confidence + "%";
  progressFill.style.background = isMalicious
    ? "linear-gradient(90deg, #b91c1c, var(--red))"
    : "linear-gradient(90deg, #15803d, var(--green))";
  if (progressPct) progressPct.textContent = confidence + "%";

  show(card);
}

// ---------------------------------------------------------------
// QR form submission
// ---------------------------------------------------------------
const qrForm = document.getElementById("qr-form");
if (qrForm) {
  qrForm.addEventListener("submit", async e => {
    e.preventDefault();
    const loading    = document.getElementById("loading");
    const resultCard = document.getElementById("result-card");
    const errorCard  = document.getElementById("error-card");
    const errorMsg   = document.getElementById("error-msg");

    if (!fileInput || !fileInput.files[0]) {
      if (errorMsg) errorMsg.textContent = "Please select a QR code image first.";
      if (errorCard) show(errorCard);
      return;
    }

    hide(resultCard);
    hide(errorCard);
    show(loading);

    const formData = new FormData(qrForm);

    try {
      const res  = await fetch("/scan", { method: "POST", body: formData });
      const data = await res.json();

      hide(loading);

      if (!res.ok || data.error) {
        if (errorMsg) errorMsg.textContent = data.error || "An error occurred.";
        if (errorCard) show(errorCard);
      } else {
        displayResult(data);
      }
    } catch (err) {
      hide(loading);
      if (errorMsg) errorMsg.textContent = "Network error: " + err.message;
      if (errorCard) show(errorCard);
    }
  });
}

// ---------------------------------------------------------------
// URL scan button
// ---------------------------------------------------------------
const urlScanBtn = document.getElementById("url-scan-btn");
if (urlScanBtn) {
  urlScanBtn.addEventListener("click", async () => {
    const input     = document.getElementById("url-input");
    const loading   = document.getElementById("loading");
    const resultCard = document.getElementById("result-card");
    const errorCard  = document.getElementById("error-card");
    const errorMsg   = document.getElementById("error-msg");

    const url = input ? input.value.trim() : "";
    if (!url) {
      if (errorMsg) errorMsg.textContent = "Please enter a URL to analyse.";
      if (errorCard) show(errorCard);
      return;
    }

    hide(resultCard);
    hide(errorCard);
    show(loading);

    try {
      const res  = await fetch("/scan_url", {
        method:  "POST",
        headers: { "Content-Type": "application/json" },
        body:    JSON.stringify({ url }),
      });
      const data = await res.json();

      hide(loading);

      if (!res.ok || data.error) {
        if (errorMsg) errorMsg.textContent = data.error || "An error occurred.";
        if (errorCard) show(errorCard);
      } else {
        displayResult(data);
      }
    } catch (err) {
      hide(loading);
      if (errorMsg) errorMsg.textContent = "Network error: " + err.message;
      if (errorCard) show(errorCard);
    }
  });

  // Allow Enter key in URL input
  const urlInput = document.getElementById("url-input");
  if (urlInput) {
    urlInput.addEventListener("keydown", e => {
      if (e.key === "Enter") urlScanBtn.click();
    });
  }
}

// ---------------------------------------------------------------
// Dashboard Charts (only runs on dashboard page)
// ---------------------------------------------------------------
if (typeof STATS !== "undefined") {
  // Chart.js global defaults
  Chart.defaults.color = "#8b949e";
  Chart.defaults.borderColor = "#30363d";
  Chart.defaults.font.family = "'Segoe UI', system-ui, sans-serif";

  // ----- PIE CHART -----
  const pieCtx = document.getElementById("pieChart");
  if (pieCtx) {
    new Chart(pieCtx, {
      type: "doughnut",
      data: {
        labels: ["Safe", "Malicious"],
        datasets: [{
          data: [STATS.safe, STATS.malicious],
          backgroundColor: ["rgba(63,185,80,0.8)", "rgba(248,81,73,0.8)"],
          borderColor:     ["#3fb950", "#f85149"],
          borderWidth: 2,
          hoverOffset: 6,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { position: "bottom", labels: { padding: 16, font: { size: 12 } } },
          tooltip: {
            callbacks: {
              label: ctx => {
                const total = ctx.dataset.data.reduce((a, b) => a + b, 0);
                const pct   = total ? ((ctx.raw / total) * 100).toFixed(1) : 0;
                return ` ${ctx.label}: ${ctx.raw} (${pct}%)`;
              },
            },
          },
        },
      },
    });
  }

  // ----- BAR CHART -----
  const barCtx = document.getElementById("barChart");
  if (barCtx) {
    const cats   = STATS.categories;
    const labels = Object.keys(cats);
    const values = Object.values(cats);
    const colors = ["rgba(248,81,73,0.8)", "rgba(188,140,255,0.8)",
                    "rgba(210,153,34,0.8)", "rgba(88,166,255,0.8)"];

    new Chart(barCtx, {
      type: "bar",
      data: {
        labels,
        datasets: [{
          label: "Count",
          data: values,
          backgroundColor: colors.slice(0, labels.length),
          borderColor:     colors.slice(0, labels.length).map(c => c.replace("0.8", "1")),
          borderWidth: 1,
          borderRadius: 6,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          y: {
            beginAtZero: true,
            ticks: { stepSize: 1 },
            grid: { color: "rgba(48,54,61,0.6)" },
          },
          x: { grid: { display: false } },
        },
      },
    });
  }

  // ----- LINE CHART -----
  const lineCtx = document.getElementById("lineChart");
  if (lineCtx) {
    new Chart(lineCtx, {
      type: "line",
      data: {
        labels: STATS.dailyLabels,
        datasets: [
          {
            label: "Safe",
            data:  STATS.dailySafe,
            borderColor: "#3fb950",
            backgroundColor: "rgba(63,185,80,0.1)",
            tension: 0.4,
            fill: true,
            pointBackgroundColor: "#3fb950",
            pointRadius: 4,
          },
          {
            label: "Malicious",
            data:  STATS.dailyMalicious,
            borderColor: "#f85149",
            backgroundColor: "rgba(248,81,73,0.1)",
            tension: 0.4,
            fill: true,
            pointBackgroundColor: "#f85149",
            pointRadius: 4,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: "index", intersect: false },
        plugins: {
          legend: { position: "top", labels: { font: { size: 12 }, padding: 16 } },
        },
        scales: {
          y: {
            beginAtZero: true,
            ticks: { stepSize: 1 },
            grid: { color: "rgba(48,54,61,0.6)" },
          },
          x: { grid: { display: false } },
        },
      },
    });
  }
}
