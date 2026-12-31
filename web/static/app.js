// Panelin tarayıcıda çalışan kodu. state: kaynak adı -> son analiz sonucu.
const state = {};
const sourceCards = new Map();
let renderedReports = [];
// Kayıtlı banlar; bunlar tekrar önerilmez.
let bannedIps = new Set();
let drawerReturnFocus = null;

// Sık kullanılan HTML öğeleri; "#ad", index.html içindeki id="ad" öğesini bulur.
const elements = {
  sourceCards: document.querySelector("#sourceCards"),
  eventRows: document.querySelector("#eventRows"),
  eventCount: document.querySelector("#eventCount"),
  eventSourceFilter: document.querySelector("#eventSourceFilter"),
  eventStartFilter: document.querySelector("#eventStartFilter"),
  eventEndFilter: document.querySelector("#eventEndFilter"),
  clearEventFilters: document.querySelector("#clearEventFilters"),
  banList: document.querySelector("#banList"),
  recommendationList: document.querySelector("#recommendationList"),
  toast: document.querySelector("#toast"),
  run: document.querySelector("#runAnalysis"),
  analysisStatus: document.querySelector("#analysisStatus"),
  drawer: document.querySelector("#drawerBackdrop"),
  drawerTitle: document.querySelector("#drawerTitle"),
  drawerSubtitle: document.querySelector("#drawerSubtitle"),
  drawerBody: document.querySelector("#drawerBody"),
  closeDrawer: document.querySelector("#closeDrawer"),
  metricSources: document.querySelector("#metricSources"),
  metricParsed: document.querySelector("#metricParsed"),
  metricSuspicious: document.querySelector("#metricSuspicious"),
  metricAnomalies: document.querySelector("#metricAnomalies"),
  metricBans: document.querySelector("#metricBans"),
  incidentList: document.querySelector("#incidentList"),
  refreshIncidents: document.querySelector("#refreshIncidents"),
  auditList: document.querySelector("#auditList"),
  modelRegistryList: document.querySelector("#modelRegistryList"),
  retrainFeedback: document.querySelector("#retrainFeedback"),
};

// Sunucudan gelen olay adlarının ekranda gösterilecek Türkçe karşılıkları.
const ATTACK_LABELS = {
  BRUTE_FORCE: "Brute-force",
  forbidden_access: "Yasak erişim",
  failed_login: "Başarısız giriş",
  invalid_user: "Geçersiz kullanıcı",
  ssh_reconnaissance: "Ters DNS uyuşmazlığı + şüpheli SSH denemesi",
  pam_authentication_failures: "PAM kimlik doğrulama hatası",
  hdfs_exception: "HDFS hatası",
  http_unauthorized: "Yetkisiz HTTP isteği",
  http_internal_error: "HTTP sunucu hatası",
  http_unavailable: "HTTP hizmet dışı",
  process_crash: "İşlem çökmesi",
  out_of_memory: "Bellek yetersizliği",
  windows_failure: "Windows başarısız işlemi",
  windows_error: "Windows hatası",
  windows_access_denied: "Windows erişim reddi",
  windows_audit_failure: "Windows denetim hatası",
};

/* ---------- Yardımcılar ---------- */

// Log mesajlarını saldırgan yazabilir. Özel karakterler çevrilmezse mesajın içindeki
// HTML/JavaScript panelde çalışırdı (XSS).
function escapeHtml(value) {
  return String(value ?? "-").replace(/[&<>"']/g, character => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[character]);
}

function formatNumber(value) {
  return Number(value || 0).toLocaleString("tr-TR");
}

// Listedeki her öğeden bir sayı alıp toplar.
function sumBy(items, getValue) {
  return items.reduce((sum, item) => sum + Number(getValue(item) || 0), 0);
}

// Sağ altta kısa süre görünen bildirim.
function showToast(message) {
  elements.toast.textContent = message;
  elements.toast.classList.add("show");
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => elements.toast.classList.remove("show"), 3200);
}

// Sunucuya istek atar, JSON yanıtı döndürür; hata kodu gelirse Error fırlatır.
async function request(url, options) {
  const response = await fetch(url, options);
  const body = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = typeof body?.detail === "string" ? body.detail : `Sunucu ${response.status} yanıtı verdi`;
    throw new Error(detail);
  }
  return body;
}

/* ---------- Log kaynakları ---------- */

// Kaynak kartları sunucudan gelen listeye göre bir kez oluşturulur.
function createSourceCards(titles) {
  if (sourceCards.size) return;
  elements.metricSources.textContent = formatNumber(titles.length);
  elements.eventSourceFilter.innerHTML = '<option value="">Tüm log türleri</option>' +
    titles.map(title => `<option value="${escapeHtml(title)}">${escapeHtml(title)}</option>`).join("");
  titles.forEach(title => {
    const card = document.createElement("article");
    card.className = "source-card";
    card.innerHTML = `
      <div class="source-head">
        <strong>${escapeHtml(title)}</strong><span class="badge" data-field="badge"></span>
      </div>
      <div class="progress"><i data-field="bar"></i></div>
      <div class="source-stats">
        <div><small>Satır</small><strong data-field="lines"></strong></div>
        <div><small>Şüpheli</small><strong data-field="suspicious"></strong></div>
        <div><small>ML</small><strong data-field="anomalies"></strong></div>
      </div>`;
    elements.sourceCards.append(card);
    const field = name => card.querySelector(`[data-field="${name}"]`);
    sourceCards.set(title, {
      badge: field("badge"), bar: field("bar"), lines: field("lines"),
      suspicious: field("suspicious"), anomalies: field("anomalies"),
    });
    updateCard(title, {});
  });
}

// Kartın alanlarını yazar; verilmeyen değerler varsayılana (0, "BEKLİYOR") döner.
function updateCard(title, { badge = "BEKLİYOR", percent = 0, lines = 0, suspicious = 0, anomalies = 0 }) {
  const card = sourceCards.get(title);
  if (!card) return;
  card.badge.textContent = badge;
  card.bar.style.width = `${percent}%`;
  card.lines.textContent = formatNumber(lines);
  card.suspicious.textContent = formatNumber(suspicious);
  card.anomalies.textContent = formatNumber(anomalies);
}

// Tamamlanan kaynağın sonucunu saklar ve kartını günceller.
function setSourceResult(title, result) {
  state[title] = result;
  updateCard(title, {
    badge: "TAMAMLANDI",
    percent: 100,
    lines: result.parsed,
    suspicious: sumBy(result.security_report, item => item.count),
    anomalies: result.ml_anomaly_count,
  });
}

function resetSources() {
  Object.keys(state).forEach(title => delete state[title]);
  sourceCards.forEach((_, title) => updateCard(title, {}));
}

// Üstteki toplamları, olay tablosunu ve ML önerilerini state'ten yeniden çizer.
function renderResults() {
  const results = Object.values(state);
  const uniqueIps = new Set(results.flatMap(result => result.security_report.map(item => item.ip).filter(Boolean)));
  elements.metricParsed.textContent = formatNumber(sumBy(results, result => result.parsed));
  elements.metricSuspicious.textContent = formatNumber(uniqueIps.size);
  elements.metricAnomalies.textContent = formatNumber(sumBy(results, result => result.ml_anomaly_count));
  renderEvents();
  renderRecommendations();
}

/* ---------- Şüpheli davranışlar ---------- */

function attackLabel(type) {
  return ATTACK_LABELS[type] || String(type).replaceAll("_", " ");
}

function riskLabel(score) {
  if (score >= 80) return "KRİTİK";
  if (score >= 60) return "YÜKSEK";
  if (score >= 40) return "ORTA";
  return "DÜŞÜK";
}

function mitreHtml(items = []) {
  return items.length
    ? items.map(item => `<span class="mitre-tag" title="${escapeHtml(item.tactic)}">${escapeHtml(item.id)} · ${escapeHtml(item.name)}</span>`).join("")
    : '<span class="muted">MITRE eşleşmesi yok</span>';
}

function countText(type, count) {
  return `${formatNumber(count)} ${type === "BRUTE_FORCE" ? "başarısız giriş" : "olay"}`;
}

function attackSummary(item) {
  const text = countText(item.type, item.count);
  return item.type === "BRUTE_FORCE"
    ? `${text} (${item.window_seconds} sn içinde en fazla ${item.attempts_in_window})`
    : text;
}

// Aynı adrese ait bulguları tek raporda toplar; en son görülen en üsttedir.
function buildReports() {
  const reports = new Map();
  const selectedSource = elements.eventSourceFilter.value;
  const start = elements.eventStartFilter.value.replace("T", " ");
  const end = elements.eventEndFilter.value.replace("T", " ");
  Object.values(state).flatMap(result => result.security_report).forEach(item => {
    if (selectedSource && item.source !== selectedSource) return;
    if (start && item.timestamp < start) return;
    if (end && item.timestamp > end) return;
    const address = item.ip || item.remote_host;
    const key = address || [item.source, item.type].join("|");
    if (!reports.has(key)) {
      reports.set(key, { ip: item.ip, address: address || "Adres belirtilmedi", entries: [], latest: "" });
    }
    const report = reports.get(key);
    report.entries.push(item);
    if (item.timestamp > report.latest) report.latest = item.timestamp;
  });
  return [...reports.values()].sort((left, right) => right.latest.localeCompare(left.latest));
}

async function loadIncidents() {
    try {
      const result = await request("/api/incidents");
      elements.incidentList.innerHTML = result.count
        ? result.items.map(item => `
          <article class="incident-card">
            <div class="incident-head">
              <strong>${escapeHtml(item.title)}</strong>
              <span class="risk-badge risk-${riskLabel(item.risk_score).toLowerCase()}">${formatNumber(item.risk_score)} · ${riskLabel(item.risk_score)}</span>
            </div>
            <p>${escapeHtml(item.description || "Açıklama yok")}</p>
            <div class="incident-meta">
              <span>${escapeHtml(item.address || "Adres yok")}</span>
              <span>${escapeHtml(item.severity)}</span>
              <span>${escapeHtml(item.assignee || "Atanmamış")}</span>
            </div>
            <div class="mitre-list">${mitreHtml(item.mitre)}</div>
            <div class="incident-controls">
              <select data-incident-status="${escapeHtml(item.id)}">
                ${["open", "investigating", "resolved", "closed"].map(status =>
                  `<option value="${status}" ${item.status === status ? "selected" : ""}>${status}</option>`).join("")}
              </select>
              <input data-incident-assignee="${escapeHtml(item.id)}" value="${escapeHtml(item.assignee)}" placeholder="Sorumlu">
              <input data-incident-note="${escapeHtml(item.id)}" placeholder="Not ekle">
              <button class="button" data-save-incident="${escapeHtml(item.id)}">Kaydet</button>
            </div>
            ${item.notes?.length ? `<ul class="incident-notes">${item.notes.map(note => `<li>${escapeHtml(note.text)} · ${escapeHtml(note.created_at)}</li>`).join("")}</ul>` : ""}
          </article>`).join("")
        : '<div class="empty">Incident bulunamadı</div>';
    } catch (error) {
      showToast(`Incidentlar yüklenemedi: ${error.message}`);
    }
}

async function createIncident(report) {
    const mitre = report.entries.flatMap(entry => entry.mitre || []);
    const params = new URLSearchParams({
      title: `${attackLabel(report.entries[0]?.type)} - ${report.address}`,
      description: report.entries.map(entry => `${entry.source}: ${entry.message}`).join("\n").slice(0, 5000),
      severity: report.entries[0]?.severity || "medium",
      risk_score: String(Math.max(...report.entries.map(entry => entry.risk_score || 0))),
      address: report.address,
      mitre: JSON.stringify(mitre),
    });
    try {
      await request(`/api/incidents?${params}`, { method: "POST" });
      showToast("Incident oluşturuldu");
      await loadIncidents();
    } catch (error) {
      showToast(`Incident oluşturulamadı: ${error.message}`);
    }
}

async function loadAuditAndModels() {
      try {
        const [audit, registry] = await Promise.all([request("/api/audit"), request("/api/model/registry")]);
        elements.auditList.innerHTML = audit.items.length
          ? audit.items.map(item => `
            <div class="audit-row"><strong>${escapeHtml(item.actor)}</strong>
            <span>${escapeHtml(item.action)} → ${escapeHtml(item.target)}</span>
            <small>${escapeHtml(item.created_at)}</small></div>`).join("")
          : '<div class="empty">Audit kaydı yok</div>';
        elements.modelRegistryList.innerHTML = registry.items.length
          ? registry.items.map(item => `
            <div class="audit-row"><strong>${escapeHtml(item.version)}</strong>
            <span>P: ${formatNumber(item.metrics.precision)} · R: ${formatNumber(item.metrics.recall)} · FP: ${formatNumber(item.metrics.false_positive_rate)}</span>
            <small>${escapeHtml(item.created_at)}</small></div>`).join("")
          : '<div class="empty">Model kaydı yok</div>';
      } catch (error) {
        showToast(`Model/audit verileri yüklenemedi: ${error.message}`);
      }
}

async function submitFeedback(label, report) {
      const entry = report.entries[0];
      const params = new URLSearchParams({
        label,
        log_type: entry.service,
        event: entry.type,
        message: entry.message,
        address: report.address,
        source: entry.source,
      });
      try {
        await request(`/api/feedback?${params}`, { method: "POST" });
        showToast(label === "unexpected" ? "Beklenmeyen davranış işaretlendi" : "Beklenen davranış işaretlendi");
      } catch (error) {
        showToast(`Geri bildirim kaydedilemedi: ${error.message}`);
      }
}

// Raporları tablo satırlarına çevirir. data-report-index, tıklanan satırı rapora bağlar.
function renderEvents() {
  renderedReports = buildReports();
  elements.eventCount.textContent = `${renderedReports.length} RAPOR`;
  if (!renderedReports.length) {
    elements.eventRows.innerHTML = '<tr class="empty-row"><td colspan="4" class="empty">Şüpheli davranış bulunamadı</td></tr>';
    return;
  }
  const recommendations = getRecommendations();
  elements.eventRows.innerHTML = renderedReports.map((report, index) => {
    const totals = new Map();
    report.entries.forEach(item => totals.set(item.type, (totals.get(item.type) || 0) + item.count));
    const summary = [...totals].map(([type, count]) => `${attackLabel(type)}: ${countText(type, count)}`).join(" • ");
    const sources = [...new Set(report.entries.map(item => item.source))].join(", ");
    return `
      <tr tabindex="0" data-report-index="${index}">
        <td class="ip">${escapeHtml(report.address)}${recommendations.has(report.ip) ? '<span class="recommend-tag">BAN ÖNERİLİYOR</span>' : ""}</td>
        <td class="event-name report-summary">${escapeHtml(summary)}</td>
        <td>${escapeHtml(sources)}</td>
        <td>${escapeHtml(report.latest)}</td>
      </tr>`;
  }).join("");
}

/* ---------- Banlar ---------- */

// Tüm kaynakların önerilerini IP başına birleştirir; zaten banlı IP'ler çıkarılır.
function getRecommendations() {
  const byIp = new Map();
  Object.values(state).flatMap(result => result.ban_recommendations).forEach(item => {
    if (bannedIps.has(item.ip)) return;
    const current = byIp.get(item.ip) || { ip: item.ip, confirmed: false, score: 0, reasons: [] };
    byIp.set(item.ip, {
      ip: item.ip,
      confirmed: current.confirmed || item.confirmed,
      score: Math.max(current.score, item.score),
      reasons: [...current.reasons, ...item.reasons],
    });
  });
  return byIp;
}

// Önerileri nedenleriyle listeler: önce kesin kural bulguları, sonra ML skoru yüksek olanlar.
function renderRecommendations() {
  const items = [...getRecommendations().values()]
    .sort((left, right) => right.confirmed - left.confirmed || right.score - left.score);
  elements.recommendationList.innerHTML = items.length
    ? `<h3>Ban önerileri (${formatNumber(items.length)})</h3>` + items.map(item => `
      <div class="ban-row">
        <div>
          <strong class="ip">${escapeHtml(item.ip)}</strong>
          <button class="button button-danger" data-ban-ip="${escapeHtml(item.ip)}">Banla</button>
        </div>
        <small>${item.reasons.map(escapeHtml).join(" • ")}</small>
      </div>`).join("")
    : "";
}

// Ban listesini sunucudan alıp çizer.
async function loadBans() {
  try {
    const result = await request("/api/bans");
    bannedIps = new Set(result.items.map(item => item.ip));
    elements.metricBans.textContent = formatNumber(result.count);
    elements.banList.innerHTML = result.count
      ? result.items.map(item => `
        <div class="ban-row">
          <div>
            <strong class="ip">${escapeHtml(item.ip)}</strong>
            <button class="button button-danger" data-unban="${escapeHtml(item.ip)}">Kaldır</button>
          </div>
          <small>${escapeHtml(item.reason)} • ${escapeHtml(new Date(item.banned_at).toLocaleString("tr-TR"))}</small>
        </div>`).join("")
      : '<div class="empty">Kayıtlı ban yok</div>';
    renderEvents();
    renderRecommendations();
  } catch (error) {
    showToast(`Banlar yüklenemedi: ${error.message}`);
  }
}

async function unban(ip) {
  try {
    await request(`/api/bans/${encodeURIComponent(ip)}`, { method: "DELETE" });
    showToast("Ban kaldırıldı");
  } catch (error) {
    showToast(`Ban kaldırılamadı: ${error.message}`);
  }
  await loadBans();
}

async function ban(ip, reason) {
  try {
    await request(`/api/bans/${encodeURIComponent(ip)}?reason=${encodeURIComponent(reason)}`, { method: "POST" });
    showToast("IP ban listesine eklendi");
    closeDrawer();
  } catch (error) {
    showToast(`Ban eklenemedi: ${error.message}`);
  }
  await loadBans();
}

/* ---------- Detay çekmecesi ---------- */

// Sağdan açılan detay panelini seçilen raporla doldurur.
function openDrawer(report) {
  elements.drawer.dataset.reportIndex = String(renderedReports.indexOf(report));
  const sourceCount = new Set(report.entries.map(entry => entry.source)).size;
  elements.drawerTitle.textContent = `Güvenlik özeti • ${report.address}`;
  elements.drawerSubtitle.textContent = `${report.entries.length} bulgu, ${sourceCount} kaynak`;
  const details = report.entries.map(entry => {
    const fields = [
      ["Kaynak", entry.source], ["Servis", entry.service],
      ["Olay özeti", attackSummary(entry)], ["Son bulgu", entry.timestamp],
      ["Risk puanı", `${entry.risk_score || 0} / 100 (${riskLabel(entry.risk_score || 0)})`],
    ].map(([label, value]) => `<div class="detail"><small>${label}</small><strong>${escapeHtml(value)}</strong></div>`);
    return `
      <article class="report-detail">
        <strong>${escapeHtml(attackLabel(entry.type))}</strong>
        <div class="detail-grid">${fields.join("")}</div>
        <div class="mitre-list">${mitreHtml(entry.mitre)}</div>
        ${entry.message ? `<div class="message">${escapeHtml(entry.message)}</div>` : ""}
      </article>`;
  }).join("");
  const reasons = getRecommendations().get(report.ip)?.reasons || [];
  const reasonList = reasons.length
    ? `<strong>Ban önerilme nedenleri</strong><ul class="reason-list">${reasons.map(reason => `<li>${escapeHtml(reason)}</li>`).join("")}</ul><br>`
    : "";
  const action = bannedIps.has(report.ip)
    ? "Bu IP zaten ban listesinde."
    : report.ip
    ? `${reasonList}Bu IP'yi ban listesine eklemek için:<br><button class="button button-danger ban-action" data-ban-ip="${escapeHtml(report.ip)}">Bu IP'yi Banla</button>`
    : "IP bilgisi bulunmadığından bu bulgu için ban uygulanamaz.";
  const incidentAction = `<br><button class="button incident-action" data-create-incident="${encodeURIComponent(report.address)}">Incident Oluştur</button>
    <button class="button" data-feedback="unexpected">Beklenmeyen</button>
    <button class="button" data-feedback="expected">Beklenen</button>`;
  elements.drawerBody.innerHTML = `
    <div class="report-details">${details}</div>
    <div class="recommendation">${action}${incidentAction}</div>`;
  // Panel kapanınca klavye odağı eski yerine dönebilsin diye saklanır.
  drawerReturnFocus = document.activeElement;
  elements.drawer.classList.add("open");
  elements.drawer.setAttribute("aria-hidden", "false");
  elements.closeDrawer.focus();
}

function closeDrawer() {
  if (!elements.drawer.classList.contains("open")) return;
  elements.drawer.classList.remove("open");
  drawerReturnFocus?.focus();
  elements.drawer.setAttribute("aria-hidden", "true");
}

/* ---------- Analiz durumu ---------- */

// Analiz sürerken düğmeyi kilitler ve durum etiketini yazar.
function setRunning(running, label) {
  elements.run.disabled = running;
  elements.analysisStatus.textContent = label;
}

function markSourceError(title) {
  updateCard(title, { badge: "HATA" });
}

// Sunucudaki güncel durumu baştan yükler.
async function loadStatus() {
  try {
    const status = await request("/api/status");
    createSourceCards(status.source_titles);
    resetSources();
    Object.entries(status.sources).forEach(([title, result]) => setSourceResult(title, result));
    Object.keys(status.errors).forEach(markSourceError);
    renderResults();
    const label = status.running ? "ANALİZ"
      : status.analysis_error ? "HATA"
      : Object.keys(status.errors).length ? "KISMİ HATA"
      : Object.keys(status.sources).length ? "GÜNCEL"
      : "BEKLİYOR";
    setRunning(status.running, label);
  } catch (error) {
    showToast(`Sonuçlar yüklenemedi: ${error.message}`);
  }
}

// Canlı akıştan gelen her olay türü için çalışacak fonksiyon.
const streamHandlers = {
  analysis_start() {
    resetSources();
    renderResults();
    setRunning(true, "ANALİZ");
  },
  progress(data) {
    updateCard(data.title, { badge: "ANALİZ", percent: data.percent, lines: data.parsed });
  },
  source_complete(data) {
    setSourceResult(data.title, data.result);
    renderResults();
  },
  source_error(data) {
    markSourceError(data.title);
    showToast(`${data.title} kaynağı analiz edilemedi: ${data.error}`);
  },
  async analysis_complete() {
    await loadStatus();
    showToast(elements.analysisStatus.textContent === "GÜNCEL"
      ? "Tüm kaynaklar tamamlandı" : "Bazı kaynaklar analiz edilemedi");
  },
  analysis_error(data) {
    setRunning(false, "HATA");
    showToast(`Analiz tamamlanamadı: ${data.error}`);
  },
  resync: loadStatus,
};

// EventSource bağlantı koparsa kendiliğinden yeniden bağlanır.
function connectStream() {
  const stream = new EventSource("/api/events");
  // Kopma sırasında kaçan olaylar için her (yeniden) bağlantıda durum baştan yüklenir.
  stream.onopen = loadStatus;
  stream.onmessage = event => {
    const data = JSON.parse(event.data);
    streamHandlers[data.type]?.(data);
  };
  stream.onerror = () => showToast("Canlı bağlantı koptu, yeniden deneniyor");
}

/* ---------- Olay dinleyicileri ---------- */

// Dinleyiciler satırlara değil kapsayıcı öğeye eklenir; içerik yeniden çizilse de çalışırlar.
function openReportFromEvent(event) {
  const row = event.target.closest("[data-report-index]");
  if (row) openDrawer(renderedReports[Number(row.dataset.reportIndex)]);
}

elements.eventRows.addEventListener("click", openReportFromEvent);
elements.eventRows.addEventListener("keydown", event => {
  if (event.key !== "Enter" && event.key !== " ") return;
  event.preventDefault();
  openReportFromEvent(event);
});
elements.eventSourceFilter.addEventListener("change", renderEvents);
elements.eventStartFilter.addEventListener("change", renderEvents);
elements.eventEndFilter.addEventListener("change", renderEvents);
elements.clearEventFilters.addEventListener("click", () => {
  elements.eventSourceFilter.value = "";
  elements.eventStartFilter.value = "";
  elements.eventEndFilter.value = "";
  renderEvents();
});
elements.banList.addEventListener("click", event => {
  const button = event.target.closest("[data-unban]");
  if (button) unban(button.dataset.unban);
});
elements.drawerBody.addEventListener("click", event => {
  const button = event.target.closest("[data-ban-ip]");
  if (button) ban(button.dataset.banIp, "Manuel SOC banı: güvenlik raporu");
  const incidentButton = event.target.closest("[data-create-incident]");
  if (incidentButton) createIncident(renderedReports[Number(elements.drawer.dataset.reportIndex)]);
  const feedbackButton = event.target.closest("[data-feedback]");
  if (feedbackButton) submitFeedback(feedbackButton.dataset.feedback, renderedReports[Number(elements.drawer.dataset.reportIndex)]);
});
elements.recommendationList.addEventListener("click", event => {
  const button = event.target.closest("[data-ban-ip]");
  if (!button) return;
  const reasons = getRecommendations().get(button.dataset.banIp)?.reasons || [];
  // Sunucu en fazla 200 karakterlik neden kabul eder.
  ban(button.dataset.banIp, `Öneri: ${reasons.join(" • ")}`.slice(0, 200));
});
elements.incidentList.addEventListener("click", async event => {
  const button = event.target.closest("[data-save-incident]");
  if (!button) return;
  const incidentId = button.dataset.saveIncident;
  const status = document.querySelector(`[data-incident-status="${CSS.escape(incidentId)}"]`).value;
  const assignee = document.querySelector(`[data-incident-assignee="${CSS.escape(incidentId)}"]`).value;
  const note = document.querySelector(`[data-incident-note="${CSS.escape(incidentId)}"]`).value;
  const params = new URLSearchParams({ status, assignee });
  if (note) params.set("note", note);
  try {
    await request(`/api/incidents/${encodeURIComponent(incidentId)}?${params}`, { method: "PATCH" });
    showToast("Incident güncellendi");
    await loadIncidents();
  } catch (error) {
    showToast(`Incident güncellenemedi: ${error.message}`);
  }
});
elements.refreshIncidents.addEventListener("click", loadIncidents);
elements.retrainFeedback.addEventListener("click", async () => {
  try {
    const result = await request("/api/model/feedback-retrain", { method: "POST" });
    showToast(`Human-feedback modeli eğitildi: ${Object.keys(result.metrics).length} log türü`);
    await loadAuditAndModels();
  } catch (error) {
    showToast(`Yeniden eğitim başarısız: ${error.message}`);
  }
});
elements.closeDrawer.addEventListener("click", closeDrawer);
elements.drawer.addEventListener("click", event => {
  if (event.target === elements.drawer) closeDrawer();
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape") closeDrawer();
});
document.querySelector("#refreshBans").addEventListener("click", loadBans);
document.querySelectorAll("[data-scroll]").forEach(button => {
  button.addEventListener("click", () => {
    const target = document.querySelector(`#${button.dataset.scroll}`);
    if (target) {
      target.scrollIntoView({ behavior: "smooth" });
    }
  });
});
document.querySelectorAll("[data-page]").forEach(button => {
  button.addEventListener("click", () => {
    const pageId = button.dataset.page;
    document.querySelectorAll("main").forEach(page => {
      page.hidden = page.id !== pageId;
    });
    document.querySelectorAll(".nav-item").forEach(item => item.classList.remove("active"));
    button.classList.add("active");
    if (pageId === "incidents") loadIncidents();
    if (pageId === "audit") loadAuditAndModels();
    if (pageId === "models") loadAuditAndModels();
    window.scrollTo({ top: 0, behavior: "smooth" });
  });
});
elements.run.addEventListener("click", async () => {
  elements.run.disabled = true;
  try {
    await request("/api/analyze", { method: "POST" });
    showToast("Analiz başlatıldı");
  } catch (error) {
    showToast(`Analiz başlatılamadı: ${error.message}`);
    await loadStatus();
    if (elements.analysisStatus.textContent !== "ANALİZ") elements.run.disabled = false;
  }
});

// Sayfa açılınca canlı bağlantı kurulur ve banlar yüklenir.
connectStream();
loadBans();
loadIncidents();
loadAuditAndModels();
