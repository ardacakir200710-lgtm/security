const SOURCES = ["OpenSSH", "Apache", "Linux", "HDFS", "Windows"];
const state = {};
const elements = {
  sourceCards: document.querySelector("#sourceCards"),
  eventRows: document.querySelector("#eventRows"),
  banList: document.querySelector("#banList"),
  toast: document.querySelector("#toast"),
  run: document.querySelector("#runAnalysis"),
  drawer: document.querySelector("#drawerBackdrop"),
};

SOURCES.forEach(title => {
  elements.sourceCards.insertAdjacentHTML("beforeend", `
    <article class="source-card">
      <div class="source-head">
        <strong>${title}</strong><span class="badge" id="badge-${title}">BEKLİYOR</span>
      </div>
      <div class="progress"><i id="bar-${title}"></i></div>
      <div class="source-stats">
        <div><small>Satır</small><strong id="line-${title}">0</strong></div>
        <div><small>Şüpheli</small><strong id="sus-${title}">0</strong></div>
        <div><small>ML</small><strong id="ml-${title}">0</strong></div>
      </div>
    </article>
  `);
});

function escapeHtml(value) {
  return String(value ?? "-").replace(/[&<>\"']/g, character => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[character]);
}

function showToast(message) {
  elements.toast.textContent = message;
  elements.toast.classList.add("show");
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => elements.toast.classList.remove("show"), 3200);
}

function renderSource(title, result) {
  state[title] = result;
  document.querySelector(`#badge-${title}`).textContent = "TAMAMLANDI";
  document.querySelector(`#bar-${title}`).style.width = "100%";
  document.querySelector(`#line-${title}`).textContent = result.parsed.toLocaleString("tr-TR");
  document.querySelector(`#sus-${title}`).textContent = Object.values(result.suspicious)
    .reduce((sum, count) => sum + count, 0).toLocaleString("tr-TR");
  document.querySelector(`#ml-${title}`).textContent = result.ml_anomaly_count.toLocaleString("tr-TR");
  updateTotals();
  renderEvents();
  renderRecommendations();
}

function updateTotals() {
  const results = Object.values(state);
  document.querySelector("#metricParsed").textContent = results
    .reduce((sum, result) => sum + (result.parsed || 0), 0).toLocaleString("tr-TR");
  document.querySelector("#metricSuspicious").textContent = results
    .reduce((sum, result) => sum + Object.values(result.suspicious || {})
      .reduce((inner, count) => inner + count, 0), 0).toLocaleString("tr-TR");
  document.querySelector("#metricAnomalies").textContent = results
    .reduce((sum, result) => sum + (result.ml_anomaly_count || 0), 0).toLocaleString("tr-TR");
}

function renderEvents() {
  const details = Object.values(state)
    .flatMap(result => result.suspicious_details || [])
    .sort((left, right) => String(right.timestamp).localeCompare(String(left.timestamp)));
  document.querySelector("#eventCount").textContent = `${details.length} OLAY`;
  elements.eventRows.innerHTML = details.length
    ? details.map(item => `
      <tr tabindex="0" data-event='${JSON.stringify(item).replaceAll("'", "&#39;")}'>
        <td>${escapeHtml(item.timestamp)}</td>
        <td>${escapeHtml(item.source)}</td>
        <td class="event-name">${escapeHtml(item.event)}</td>
        <td class="ip">${escapeHtml(item.ip)}</td>
        <td>${escapeHtml(item.username)}</td>
        <td>${escapeHtml(item.port)}</td>
      </tr>`).join("")
    : '<tr><td colspan="6" class="empty">Şüpheli davranış bulunamadı</td></tr>';
}

function renderRecommendations() {
  document.querySelectorAll(".ml-recommendation").forEach(node => node.remove());
  const recommendations = Object.values(state)
    .flatMap(result => result.ban_recommendations || [])
    .sort((left, right) => right.score - left.score);
  if (!recommendations.length) return;
  elements.banList.insertAdjacentHTML("afterbegin", `
    <div class="recommendation ml-recommendation">
      ML ban önerileri: ${recommendations.slice(0, 5).map(item =>
        `<strong class="ip">${escapeHtml(item.ip)}</strong> (%${Math.round(item.score * 100)} ${escapeHtml(item.confidence)})`
      ).join(", ")}
    </div>
  `);
}

async function loadBans() {
  const result = await (await fetch("/api/bans")).json();
  document.querySelector("#metricBans").textContent = result.count.toLocaleString("tr-TR");
  elements.banList.innerHTML = result.count
    ? result.items.map(item => `
      <div class="ban-row">
        <div>
          <strong class="ip">${escapeHtml(item.ip)}</strong>
          <button class="button button-danger" data-unban="${escapeHtml(item.ip)}">Kaldır</button>
        </div>
        <small>${escapeHtml(item.reason)} • ${escapeHtml(item.banned_at)}</small>
      </div>`).join("")
    : '<div class="empty">Aktif uygulama banı yok</div>';
  renderRecommendations();
}

async function unban(ip) {
  const result = await (await fetch(`/api/bans/${encodeURIComponent(ip)}`, { method: "DELETE" })).json();
  showToast(result.accepted ? "Ban kaldırıldı" : "Ban bulunamadı");
  loadBans();
}

async function ban(ip, reason) {
  const result = await (await fetch(`/api/bans/${encodeURIComponent(ip)}?reason=${encodeURIComponent(reason)}`, { method: "POST" })).json();
  showToast(result.accepted ? "IP banlandı" : "Ban işlemi başarısız");
  closeDrawer();
  loadBans();
}

function openDrawer(item) {
  document.querySelector("#drawerTitle").textContent = `${item.event || "Olay"} • ${item.ip || "IP yok"}`;
  document.querySelector("#drawerSubtitle").textContent = `${item.source || "-"} / Log satırı ${item.line || "-"}`;
  document.querySelector("#drawerBody").innerHTML = `
    <div class="detail-grid">
      ${[
        ["Kaynak", item.source], ["Servis", item.service], ["IP Adresi", item.ip],
        ["Zaman", item.timestamp], ["Kullanıcı", item.username], ["Port", item.port],
      ].map(([label, value]) => `<div class="detail"><small>${label}</small><strong>${escapeHtml(value)}</strong></div>`).join("")}
    </div>
    <div class="message">${escapeHtml(item.message)}</div>
    ${item.ip ? `<div class="recommendation">Bu olay kural tabanlı şüphelidir.<br><button class="button button-danger" data-ban-ip="${escapeHtml(item.ip)}" data-ban-event="${escapeHtml(item.event)}" style="margin-top:9px">Bu IP'yi Banla</button></div>` : ""}
  `;
  elements.drawer.classList.add("open");
  elements.drawer.setAttribute("aria-hidden", "false");
}

function closeDrawer() {
  elements.drawer.classList.remove("open");
  elements.drawer.setAttribute("aria-hidden", "true");
}

document.querySelector("#refreshBans").addEventListener("click", loadBans);
document.querySelector("#closeDrawer").addEventListener("click", closeDrawer);
elements.drawer.addEventListener("click", event => {
  if (event.target === elements.drawer) closeDrawer();
});
document.querySelectorAll("[data-scroll]").forEach(button => {
  button.addEventListener("click", () => document.querySelector(`#${button.dataset.scroll}`).scrollIntoView({ behavior: "smooth" }));
});
elements.eventRows.addEventListener("click", event => {
  const row = event.target.closest("[data-event]");
  if (row) openDrawer(JSON.parse(row.dataset.event));
});
elements.eventRows.addEventListener("keydown", event => {
  if (event.key === "Enter") {
    const row = event.target.closest("[data-event]");
    if (row) openDrawer(JSON.parse(row.dataset.event));
  }
});
elements.banList.addEventListener("click", event => {
  const unbanButton = event.target.closest("[data-unban]");
  if (unbanButton) unban(unbanButton.dataset.unban);
  const banButton = event.target.closest("[data-ban-ip]");
  if (banButton) ban(banButton.dataset.banIp, `Manuel SOC banı: ${banButton.dataset.banEvent}`);
});
elements.run.addEventListener("click", async () => {
  elements.run.disabled = true;
  const result = await (await fetch("/api/analyze", { method: "POST" })).json();
  showToast(result.accepted ? "Analiz başlatıldı" : result.message);
});

const stream = new EventSource("/api/events");
stream.onopen = () => showToast("Canlı bağlantı aktif");
stream.onmessage = event => {
  const data = JSON.parse(event.data);
  if (data.type === "progress") {
    document.querySelector(`#badge-${data.title}`).textContent = "ANALİZ";
    document.querySelector(`#bar-${data.title}`).style.width = `${data.line / data.total * 100}%`;
    document.querySelector(`#line-${data.title}`).textContent = data.parsed.toLocaleString("tr-TR");
  } else if (data.type === "source_complete") {
    renderSource(data.title, data.result);
  } else if (data.type === "analysis_complete") {
    elements.run.disabled = false;
    document.querySelector("#analysisStatus").textContent = "GÜNCEL";
    showToast("Tüm kaynaklar tamamlandı");
  }
};

loadBans();
