const SOURCES = ["OpenSSH", "Apache", "Linux", "HDFS", "Windows"];
const state = {};
let renderedReports = [];
let analysisHadErrors = false;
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
  document.querySelector(`#sus-${title}`).textContent = (result.security_report || [])
    .reduce((sum, item) => sum + Number(item.count || 0), 0).toLocaleString("tr-TR");
  document.querySelector(`#ml-${title}`).textContent = result.ml_anomaly_count.toLocaleString("tr-TR");
  updateTotals();
  renderEvents();
  renderRecommendations();
}

function updateTotals() {
  const results = Object.values(state);
  const uniqueIps = new Set(results.flatMap(result =>
    (result.security_report || []).map(item => item.ip).filter(Boolean)
  ));
  document.querySelector("#metricParsed").textContent = results
    .reduce((sum, result) => sum + (result.parsed || 0), 0).toLocaleString("tr-TR");
  document.querySelector("#metricSuspicious").textContent = uniqueIps.size.toLocaleString("tr-TR");
  document.querySelector("#metricAnomalies").textContent = results
    .reduce((sum, result) => sum + (result.ml_anomaly_count || 0), 0).toLocaleString("tr-TR");
}

function attackLabel(type) {
  const labels = {
    BRUTE_FORCE: "Brute-force",
    FORBIDDEN_ACCESS: "Yasak erişim",
    failed_login: "Başarısız giriş",
    authentication_failure: "Kimlik doğrulama hatası",
    invalid_user: "Geçersiz kullanıcı",
    hdfs_exception: "HDFS hatası",
    http_unauthorized: "Yetkisiz HTTP isteği",
    http_internal_error: "HTTP sunucu hatası",
    http_unavailable: "HTTP hizmet dışı",
    pam_authentication_failures: "PAM kimlik doğrulama hatası",
    process_crash: "İşlem çökmesi",
    out_of_memory: "Bellek yetersizliği",
    windows_failure: "Windows başarısız işlemi",
    windows_error: "Windows hatası",
    windows_access_denied: "Windows erişim reddi",
    windows_audit_failure: "Windows denetim hatası",
    windows_operation_failed: "Windows işlem hatası",
  };
  return labels[type] || String(type).replaceAll("_", " ");
}

function attackSummary(item) {
  if (item.type === "BRUTE_FORCE") {
    return `Brute-force: ${item.count} başarısız giriş (${item.attempts_in_window}/${item.window_seconds} sn eşiği)`;
  }
  return `${attackLabel(item.type)}: ${item.count} olay`;
}

function buildIpReports() {
  const byIp = new Map();
  Object.values(state).forEach(result => {
    (result.security_report || []).forEach(item => {
      const reportKey = item.ip || [item.source, item.service, item.type].join("|");
      if (!byIp.has(reportKey)) {
        byIp.set(reportKey, { ip: item.ip, entries: [], latest: item.timestamp || "" });
      }
      const report = byIp.get(reportKey);
      report.entries.push(item);
      if (String(item.timestamp || "") > report.latest) report.latest = item.timestamp || "";
    });
  });
  return [...byIp.values()].sort((left, right) => right.latest.localeCompare(left.latest));
}

function renderEvents() {
  renderedReports = buildIpReports();
  document.querySelector("#eventCount").textContent = `${renderedReports.length} RAPOR`;
  elements.eventRows.innerHTML = renderedReports.length
    ? renderedReports.map((report, index) => {
      const totals = new Map();
      report.entries.forEach(item => {
        totals.set(item.type, (totals.get(item.type) || 0) + Number(item.count || 0));
      });
      const summary = [...totals].map(([type, count]) =>
        `${attackLabel(type)}: ${count} ${type === "BRUTE_FORCE" || type === "failed_login" ? "başarısız giriş" : "olay"}`
      ).join(" • ");
      const sources = [...new Set(report.entries.map(item => item.source))].join(", ");
      return `
        <tr tabindex="0" data-report-index="${index}">
          <td class="ip">${escapeHtml(report.ip || "IP belirtilmedi")}</td>
          <td class="event-name report-summary">${escapeHtml(summary)}</td>
          <td>${escapeHtml(sources)}</td>
          <td>${escapeHtml(report.latest)}</td>
        </tr>`;
    }).join("")
    : '<tr><td colspan="4" class="empty">Şüpheli davranış bulunamadı</td></tr>';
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
  document.querySelector("#drawerTitle").textContent = `Güvenlik özeti • ${item.ip || "IP belirtilmedi"}`;
  document.querySelector("#drawerSubtitle").textContent = `${item.entries.length} bulgu, ${new Set(item.entries.map(entry => entry.source)).size} kaynak`;
  document.querySelector("#drawerBody").innerHTML = `
    <div class="report-details">
      ${item.entries.map(entry => `
        <article class="report-detail">
          <strong>${escapeHtml(attackLabel(entry.type))}</strong>
          <div class="detail-grid">
            ${[
              ["Kaynak", entry.source], ["Servis", entry.service],
              ["Olay özeti", attackSummary(entry)], ["Son bulgu", entry.timestamp],
            ].map(([label, value]) => `<div class="detail"><small>${label}</small><strong>${escapeHtml(value)}</strong></div>`).join("")}
          </div>
          ${entry.message ? `<div class="message">${escapeHtml(entry.message)}</div>` : ""}
        </article>`).join("")}
    </div>
    ${item.ip
      ? `<div class="recommendation">Bu IP'yi engellemek için:<br><button class="button button-danger" data-ban-ip="${escapeHtml(item.ip)}" style="margin-top:9px">Bu IP'yi Banla</button></div>`
      : '<div class="recommendation">IP bilgisi bulunmadığından bu bulgu için ban uygulanamaz.</div>'}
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
  const row = event.target.closest("[data-report-index]");
  if (row) openDrawer(renderedReports[Number(row.dataset.reportIndex)]);
});
elements.eventRows.addEventListener("keydown", event => {
  if (event.key === "Enter") {
    const row = event.target.closest("[data-report-index]");
    if (row) openDrawer(renderedReports[Number(row.dataset.reportIndex)]);
  }
});
elements.banList.addEventListener("click", event => {
  const unbanButton = event.target.closest("[data-unban]");
  if (unbanButton) unban(unbanButton.dataset.unban);
  const banButton = event.target.closest("[data-ban-ip]");
  if (banButton) ban(banButton.dataset.banIp, "Manuel SOC banı: güvenlik raporu");
});
elements.run.addEventListener("click", async () => {
  elements.run.disabled = true;
  try {
    const response = await fetch("/api/analyze", { method: "POST" });
    if (!response.ok) throw new Error(`Sunucu ${response.status} yanıtı verdi`);
    const result = await response.json();
    if (!result.accepted) elements.run.disabled = false;
    showToast(result.accepted ? "Analiz başlatıldı" : result.message);
  } catch (error) {
    elements.run.disabled = false;
    showToast(`Analiz başlatılamadı: ${error.message}`);
  }
});

const stream = new EventSource("/api/events");
stream.onopen = () => showToast("Canlı bağlantı aktif");
stream.onmessage = event => {
  const data = JSON.parse(event.data);
  if (data.type === "analysis_start") {
    analysisHadErrors = false;
    Object.keys(state).forEach(title => delete state[title]);
    SOURCES.forEach(title => {
      document.querySelector(`#badge-${title}`).textContent = "BEKLİYOR";
      document.querySelector(`#bar-${title}`).style.width = "0%";
      document.querySelector(`#line-${title}`).textContent = "0";
      document.querySelector(`#sus-${title}`).textContent = "0";
      document.querySelector(`#ml-${title}`).textContent = "0";
    });
    updateTotals();
    renderEvents();
    renderRecommendations();
    document.querySelector("#analysisStatus").textContent = "ANALİZ";
    elements.run.disabled = true;
  } else if (data.type === "progress") {
    document.querySelector(`#badge-${data.title}`).textContent = "ANALİZ";
    document.querySelector(`#bar-${data.title}`).style.width = `${data.line / data.total * 100}%`;
    document.querySelector(`#line-${data.title}`).textContent = data.parsed.toLocaleString("tr-TR");
  } else if (data.type === "source_complete") {
    renderSource(data.title, data.result);
  } else if (data.type === "source_error") {
    analysisHadErrors = true;
    document.querySelector(`#badge-${data.title}`).textContent = "HATA";
    showToast(`${data.title} kaynağı okunamadı: ${data.error}`);
  } else if (data.type === "analysis_complete") {
    elements.run.disabled = false;
    document.querySelector("#analysisStatus").textContent = analysisHadErrors ? "KISMİ HATA" : "GÜNCEL";
    showToast(analysisHadErrors ? "Bazı kaynaklar okunamadı" : "Tüm kaynaklar tamamlandı");
  } else if (data.type === "analysis_busy") {
    elements.run.disabled = false;
    showToast("Analiz zaten çalışıyor");
  }
};

async function loadStatus() {
  try {
    const response = await fetch("/api/status");
    if (!response.ok) throw new Error(`Sunucu ${response.status} yanıtı verdi`);
    const result = await response.json();
    Object.entries(result.sources || {}).forEach(([title, sourceResult]) => renderSource(title, sourceResult));
    if (result.running) {
      elements.run.disabled = true;
      document.querySelector("#analysisStatus").textContent = "ANALİZ";
    } else if (Object.keys(result.sources || {}).length) {
      document.querySelector("#analysisStatus").textContent = "GÜNCEL";
    }
  } catch (error) {
    showToast(`Sonuçlar yüklenemedi: ${error.message}`);
  }
}

loadStatus();
loadBans();
