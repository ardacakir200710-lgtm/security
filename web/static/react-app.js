(() => {
  const h = React.createElement;
  const { useEffect, useMemo, useRef, useState } = React;

  async function request(url, options) {
    const response = await fetch(url, options);
    let body;
    try {
      body = await response.json();
    } catch {
      if (response.ok) throw new Error("Sunucu geçerli JSON döndürmedi");
    }
    if (!response.ok) throw new Error(body?.detail || `Sunucu ${response.status}`);
    if (body === null || typeof body !== "object") {
      throw new Error("Sunucu boş veya geçersiz yanıt döndürdü");
    }
    return body;
  }

  // Yerel saatte "YYYY-AA-GG SS:DD:ss" biçimine çevirir; tablo bu metne göre sıralanır.
  function formatLocalTimestamp(value) {
    const date = new Date(value);
    const pad = number => String(number).padStart(2, "0");
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} `
      + `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
  }

  function localizeIntervals(intervals) {
    return intervals?.map(({ start, minutes, count }) => {
      const end = new Date(new Date(start).getTime() + (minutes - 1) * 60000);
      return {
        interval: `${formatLocalTimestamp(start).slice(0, 16)} - ${formatLocalTimestamp(end).slice(11, 16)}`,
        count,
      };
    });
  }

  function historyIntervals(item) {
    return item.history_by_interval?.length
      ? item.history_by_interval
      : item.attempts_by_interval || [];
  }

  // Sunucu zamanları UTC gönderir; grafikler ve aktivite tablosu yerel saati gösterir.
  function localizeFinding(item) {
    return {
      ...item,
      timestamp: formatLocalTimestamp(item.timestamp),
      attempts_by_interval: localizeIntervals(item.attempts_by_interval),
      history_by_interval: localizeIntervals(item.history_by_interval),
      activities: item.activities?.map(activity => ({
        ...activity,
        timestamp: formatLocalTimestamp(activity.timestamp),
      })),
    };
  }

  const LOG_TYPES = [
    ["ssh", "OpenSSH"],
    ["apache", "Apache / Nginx"],
    ["auth", "Linux auth.log / secure"],
    ["linux", "Linux syslog"],
    ["journal", "journald (short-iso)"],
    ["windows", "Windows (CBS)"],
    ["hdfs", "HDFS"],
    ["android", "Android logcat"],
    ["bgl", "BlueGene/L"],
  ];

  const SEVERITY_RANK = { low: 0, medium: 1, high: 2, critical: 3 };

  // Şüpheli Davranışlar tablosunun kolonları; "required" olan gizlenemez.
  const REPORT_COLUMNS = [
    { key: "address", label: "IP / Adres", width: "19%", required: true },
    { key: "summary", label: "Tespit özeti", width: "28%" },
    { key: "source", label: "Kaynak", width: "13%" },
    { key: "severity", label: "Önem", width: "10%" },
    { key: "risk", label: "Risk", width: "8%" },
    { key: "timestamp", label: "Son alarm", width: "17%" },
  ];

  function loadHiddenColumns() {
    try {
      const saved = JSON.parse(localStorage.getItem("sentinel-hidden-columns"));
      return Array.isArray(saved) ? saved : [];
    } catch {
      return [];
    }
  }

  // Kural ve ML önerilerini IP başına birleştirir; zaten banlı IP'ler çıkarılır.
  function mergeBanRecommendations(recommendations, bannedAddresses) {
    const byIp = new Map();
    recommendations.forEach(item => {
      if (bannedAddresses.has(item.ip)) return;
      const current = byIp.get(item.ip) || { ip: item.ip, confirmed: false, ml: false, score: 0, reasons: [] };
      byIp.set(item.ip, {
        ip: item.ip,
        confirmed: current.confirmed || item.confirmed,
        ml: current.ml || !item.confirmed,
        score: Math.max(current.score, item.score),
        reasons: [...current.reasons, ...item.reasons],
      });
    });
    return [...byIp.values()].sort((left, right) =>
      Number(right.confirmed) - Number(left.confirmed)
      || Number(right.ml) - Number(left.ml) || right.score - left.score);
  }

  // Yalnızca ML'in işaretlediği adres banlanmadan önce incelenmelidir.
  function recommendationLevel(item) {
    if (item.confirmed && item.ml) return { label: "Kural + ML · Yüksek güven", severity: "critical" };
    if (item.confirmed) return { label: "Kural · Kesin eşik", severity: "high" };
    return { label: "Yalnızca ML · İncele", severity: "medium" };
  }

  function formatMetrics(metrics) {
    if (metrics.precision == null) {
      return metrics.evaluation === "insufficient_data"
        ? `Ölçülemedi: her sınıfta en az 2 farklı mesaj gerekir (${metrics.samples} örnek)`
        : "Precision / Recall ölçülmedi";
    }
    return `P: ${metrics.precision} · R: ${metrics.recall} · FP: ${metrics.false_positive_rate}`
      + (metrics.samples ? ` · ${metrics.samples} örnek` : "");
  }

  function feedbackOpinion(opinion) {
    if (!opinion) return null;
    const confidence = opinion.is_unexpected ? opinion.probability : 1 - opinion.probability;
    return h("span", { className: "feedback-opinion" },
      `Geri bildirim modeli: ${opinion.is_unexpected ? "beklenmeyen" : "beklenen"} (%${Math.round(confidence * 100)})`);
  }

  function Panel(title, subtitle, content, actions) {
    return h("article", { className: "panel" },
      h("header", { className: "panel-header" },
        h("div", null, h("h2", null, title), subtitle && h("p", null, subtitle)),
        actions || null),
      content);
  }

  function TelemetryPage() {
    const [summary, setSummary] = useState({});
    const [agents, setAgents] = useState([]);
    const [events, setEvents] = useState([]);
    const [agentFilter, setAgentFilter] = useState("");
    const [protocolFilter, setProtocolFilter] = useState("");
    const [severityFilter, setSeverityFilter] = useState("");
    const [searchFilter, setSearchFilter] = useState("");
    const [debouncedSearchFilter, setDebouncedSearchFilter] = useState("");
    const [autoRefresh, setAutoRefresh] = useState(true);
    const [error, setError] = useState("");

    useEffect(() => {
      const timer = window.setTimeout(
        () => setDebouncedSearchFilter(searchFilter),
        250,
      );
      return () => window.clearTimeout(timer);
    }, [searchFilter]);

    useEffect(() => {
      let active = true;
      let inFlight = false;
      const controller = new AbortController();
      async function refresh() {
        if (inFlight) return;
        inFlight = true;
        try {
          const query = new URLSearchParams({ limit: "250" });
          if (agentFilter) query.set("agent_id", agentFilter);
          if (severityFilter) query.set("severity", severityFilter);
          if (debouncedSearchFilter) query.set("search", debouncedSearchFilter);
          const networkQuery = new URLSearchParams(query);
          networkQuery.set("event_type", "network");
          if (protocolFilter) networkQuery.set("protocol", protocolFilter);
          const logQuery = new URLSearchParams(query);
          logQuery.set("event_type", "log_line");
          const [nextSummary, nextAgents, nextNetworkEvents, nextLogEvents] = await Promise.all([
            request("/api/telemetry/summary", { signal: controller.signal }),
            request("/api/telemetry/agents", { signal: controller.signal }),
            request(`/api/telemetry/events?${networkQuery}`, { signal: controller.signal }),
            request(`/api/telemetry/events?${logQuery}`, { signal: controller.signal }),
          ]);
          if (active) {
            setSummary(nextSummary);
            setAgents(nextAgents.items);
            setEvents([...nextNetworkEvents.items, ...nextLogEvents.items].sort(
              (left, right) => new Date(right.timestamp).getTime() - new Date(left.timestamp).getTime(),
            ));
            setError("");
          }
        } catch (requestError) {
          if (active && requestError.name !== "AbortError") {
            setError(`Canlı telemetri alınamadı: ${requestError.message}`);
          }
        } finally {
          inFlight = false;
        }
      }
      refresh();
      const timer = autoRefresh ? window.setInterval(refresh, 4000) : null;
      return () => {
        active = false;
        controller.abort();
        if (timer) window.clearInterval(timer);
      };
    }, [agentFilter, autoRefresh, debouncedSearchFilter, protocolFilter, severityFilter]);

    const networkEvents = events.filter(item => item.event_type === "network");
    const logEvents = events.filter(item => item.event_type === "log_line");
    const alertItems = events.flatMap(item => (item.alerts || []).map(alert => ({
      ...alert,
      protocol: item.protocol,
      process_name: item.process_name,
      remote_ip: item.remote_ip,
    })));
    const formatTime = value => value ? new Date(value).toLocaleString("tr-TR") : "—";
    const formatNumber = value => Number(value || 0).toLocaleString("tr-TR");
    const refreshControl = h(
      "label",
      { className: "telemetry-refresh" },
      h("input", {
        type: "checkbox",
        checked: autoRefresh,
        onChange: event => setAutoRefresh(event.target.checked),
      }),
      "4 sn otomatik yenile",
    );
    const agentRows = agents.map(agent => h(
      "tr",
      { key: agent.agent_id },
      h("td", null, agent.hostname),
      h("td", null, agent.os),
      h("td", null, h(
        "span",
        { className: `agent-status ${agent.online ? "online" : "offline"}` },
        agent.status,
      )),
      h("td", null, formatTime(agent.last_seen)),
      h("td", null, formatNumber(agent.event_count)),
    ));
    const agentBody = agentRows.length
      ? agentRows
      : h("tr", null, h("td", { colSpan: 5, className: "empty" }, "Henüz ajan heartbeat'i alınmadı"));
    const agentTable = h(
      "div",
      { className: "table-scroll" },
      h(
        "table",
        { className: "report-table telemetry-agent-table" },
        h("thead", null, h("tr", null,
          h("th", null, "Hostname"),
          h("th", null, "İşletim Sistemi"),
          h("th", null, "Durum"),
          h("th", null, "Son Görülme"),
          h("th", null, "Olay"),
        )),
        h("tbody", null, agentBody),
      ),
    );
    const filters = h(
      "div",
      { className: "event-filters telemetry-filters" },
      h("label", null, "Ajan", h("select", {
        value: agentFilter,
        onChange: event => setAgentFilter(event.target.value),
      },
      h("option", { value: "" }, "Tüm ajanlar"),
      ...agents.map(agent => h("option", { key: agent.agent_id, value: agent.agent_id }, agent.agent_id)))),
      h("label", null, "Protokol", h("select", {
        value: protocolFilter,
        onChange: event => setProtocolFilter(event.target.value),
      },
      h("option", { value: "" }, "Tümü"),
      h("option", { value: "TCP" }, "TCP"),
      h("option", { value: "UDP" }, "UDP"))),
      h("label", null, "Seviye", h("select", {
        value: severityFilter,
        onChange: event => setSeverityFilter(event.target.value),
      },
      h("option", { value: "" }, "Tüm seviyeler"),
      ...["critical", "high", "medium", "low"].map(value => h("option", { key: value, value }, value)))),
      h("label", null, "Metin ara", h("input", {
        type: "search",
        value: searchFilter,
        maxLength: 200,
        placeholder: "IP, host, süreç…",
        onChange: event => setSearchFilter(event.target.value),
      })),
    );
    const networkRows = networkEvents.map((item, index) => h(
      "tr",
      { key: `${item.agent_id}-${item.timestamp}-${index}` },
      h("td", null, formatTime(item.timestamp)),
      h("td", null, `${item.agent_id} / ${item.hostname}`),
      h("td", { className: "ip" }, `${item.local_ip}:${item.local_port ?? "—"}`),
      h("td", { className: "ip" }, `${item.remote_ip}:${item.remote_port ?? "—"}`),
      h("td", null, item.protocol),
      h("td", null, `${item.process_name || "—"} / ${item.pid ?? "—"}`),
      h("td", null, item.status || "—"),
      h("td", null, h(
        "span",
        { className: `severity-badge severity-${item.severity}` },
        item.severity,
      )),
    ));
    const networkBody = networkRows.length
      ? networkRows
      : h("tr", null, h(
        "td",
        { colSpan: 8, className: "empty" },
        error ? "Veri bağlantısı kurulamadı." : "Filtrelerle eşleşen ağ olayı bulunamadı.",
      ));
    const networkTable = h(
      "div",
      { className: "table-scroll" },
      h(
        "table",
        { className: "report-table telemetry-network-table" },
        h("thead", null, h("tr", null,
          h("th", null, "Zaman"),
          h("th", null, "Ajan / Host"),
          h("th", null, "Kaynak IP:Port"),
          h("th", null, "Hedef IP:Port"),
          h("th", null, "Protokol"),
          h("th", null, "Süreç / PID"),
          h("th", null, "Durum"),
          h("th", null, "Seviye"),
        )),
        h("tbody", null, networkBody),
      ),
    );
    const logRows = logEvents.map((item, index) => h(
      "tr",
      { key: `${item.agent_id}-${item.timestamp}-${index}` },
      h("td", null, formatTime(item.timestamp)),
      h("td", null, `${item.hostname} / ${item.agent_id}`),
      h("td", null, item.source || item.log_type),
      h("td", null, item.event_name || item.process_name || item.log_type),
      h("td", null, h(
        "span",
        { className: `severity-badge severity-${item.severity}` },
        item.severity,
      )),
      h("td", { title: item.line || item.message }, item.message || item.line),
    ));
    const logBody = logRows.length
      ? logRows
      : h("tr", null, h(
        "td",
        { colSpan: 6, className: "empty" },
        error ? "Canlı loglar alınamadı." : "Henüz canlı sistem logu alınmadı.",
      ));
    const logTable = h(
      "div",
      { className: "table-scroll" },
      h(
        "table",
        { className: "report-table telemetry-log-table" },
        h("thead", null, h("tr", null,
          h("th", null, "Zaman"),
          h("th", null, "Ajan / Host"),
          h("th", null, "Kaynak"),
          h("th", null, "Olay / Süreç"),
          h("th", null, "Seviye"),
          h("th", null, "Mesaj"),
        )),
        h("tbody", null, logBody),
      ),
    );
    const alertRows = alertItems.map(alert => h(
      "article",
      { className: "telemetry-alert", key: alert.id },
      h("div", null,
        h("strong", null, alert.type),
        h("span", { className: `severity-badge severity-${alert.severity}` }, alert.severity)),
      h("p", null, alert.message),
      h("small", null, `${alert.hostname} · ${alert.agent_id} · ${formatTime(alert.timestamp)}${alert.ip || alert.remote_ip ? ` · ${alert.ip || alert.remote_ip}` : ""}`),
    ));
    const alertList = h(
      "div",
      { className: "telemetry-alert-list" },
      alertRows.length
        ? alertRows
        : h("div", { className: "empty" }, error ? "Uyarılar yüklenemedi." : "Telemetri uyarısı yok"),
    );

    return h(
      "div",
      { className: "telemetry-page" },
      h("header", { className: "page-header" },
        h("div", null,
          h("p", { className: "breadcrumb" }, "Sentinel SOC / Canlı Telemetri"),
          h("h1", null, "Canlı Telemetri"),
          h("p", { className: "page-description" }, "Endpoint ajanlarından gelen log ve ağ akışı")),
        refreshControl),
      error && h("div", { className: "telemetry-error", role: "alert" }, error),
      h("section", { className: "metrics telemetry-metrics" },
        h("article", { className: "metric" }, h("span", null, "Aktif Ajan"), h("strong", null, formatNumber(summary.active_agents))),
        h("article", { className: "metric" }, h("span", null, "Telemetri Olayı"), h("strong", null, formatNumber(summary.total_events))),
        h("article", { className: "metric" }, h("span", null, "Telemetri Uyarısı"), h("strong", null, formatNumber(summary.telemetry_alerts))),
        h("article", { className: "metric" }, h("span", null, "Son Güncelleme"), h("strong", { className: "telemetry-last-updated" }, formatTime(summary.last_updated)))),
      Panel("Bağlı Ajanlar", "Heartbeat üzerinden çevrimiçi durumu", agentTable),
      Panel(
        "Canlı Sistem Logları",
        "auth.log, journald ve servis loglarından alınan yeni kayıtlar",
        logTable,
        h("span", { className: "badge" }, `${logEvents.length} LOG KAYDI`),
      ),
      Panel(
        "Endpoint Ağ Telemetrisi",
        "Endpoint'lerin canlı ağ bağlantıları",
        h("div", null, filters, networkTable),
        h("span", { className: "badge" }, `${networkEvents.length} AĞ OLAYI`),
      ),
      Panel("Telemetri Alarm Akışı", "Endpoint ve log satırı telemetrisinden üretilen uyarılar", alertList),
    );
  }

  function OverviewLiveLogs({ onOpenTelemetry }) {
    const [summary, setSummary] = useState({});
    const [items, setItems] = useState([]);
    const [error, setError] = useState("");

    useEffect(() => {
      let active = true;
      let inFlight = false;
      const controller = new AbortController();
      async function refresh() {
        if (inFlight) return;
        inFlight = true;
        try {
          const [nextSummary, nextEvents] = await Promise.all([
            request("/api/telemetry/summary", { signal: controller.signal }),
            request("/api/telemetry/events?event_type=log_line&limit=8", {
              signal: controller.signal,
            }),
          ]);
          if (active) {
            setSummary(nextSummary);
            setItems(nextEvents.items);
            setError("");
          }
        } catch (requestError) {
          if (active && requestError.name !== "AbortError") {
            setError(`Canlı log analizi alınamadı: ${requestError.message}`);
          }
        } finally {
          inFlight = false;
        }
      }

      refresh();
      const timer = window.setInterval(refresh, 4000);
      return () => {
        active = false;
        controller.abort();
        window.clearInterval(timer);
      };
    }, []);

    const formatTime = value => value ? new Date(value).toLocaleString("tr-TR") : "—";
    const rows = items.map((item, index) => {
      const alertTypes = (item.alerts || []).map(alert => alert.type).join(", ");
      return h("tr", { key: `${item.agent_id}-${item.timestamp}-${index}` },
        h("td", null, formatTime(item.timestamp)),
        h("td", null, `${item.hostname} / ${item.source || item.log_type}`),
        h("td", null, item.event_name || "log_line"),
        h("td", null, h(
          "span",
          { className: `severity-badge severity-${item.severity}` },
          item.severity,
        )),
        h("td", { className: alertTypes ? "overview-live-alert" : "" },
          alertTypes || "Kural uyarısı yok"),
        h("td", { title: item.line || item.message }, item.message || item.line),
      );
    });
    const body = rows.length
      ? rows
      : h("tr", null, h("td", {
        colSpan: 6,
        className: "empty",
      }, error ? "Canlı loglar şu anda yüklenemiyor." : "Henüz canlı sistem logu alınmadı."));
    const table = h("div", { className: "table-scroll" },
      h("table", { className: "report-table overview-live-log-table" },
        h("thead", null, h("tr", null,
          h("th", null, "Zaman"),
          h("th", null, "Host / Kaynak"),
          h("th", null, "Analiz"),
          h("th", null, "Seviye"),
          h("th", null, "Tespit"),
          h("th", null, "Kayıt"))),
        h("tbody", null, body)));
    const content = h("div", null,
      error && h("div", { className: "telemetry-error", role: "alert" }, error),
      h("div", { className: "overview-live-meta" },
        h("span", null, `Toplam ${Number(summary.total_events || 0).toLocaleString("tr-TR")} olay`),
        h("span", null, `${Number(summary.telemetry_alerts || 0).toLocaleString("tr-TR")} telemetri uyarısı`),
        h("span", null, `Son telemetri: ${formatTime(summary.last_updated)}`)),
      table);

    return Panel(
      "Anlık Canlı Log Analizleri",
      "Ajanlardan alınan son kayıtlar · 4 saniyede bir yenilenir",
      content,
      h("button", {
        className: "button",
        onClick: onOpenTelemetry,
      }, "Tüm telemetriyi aç"),
    );
  }

  function LogSources({ sources, onChanged, onMessage }) {
    const emptyForm = { title: "", log_type: LOG_TYPES[0][0], path: "" };
    const [form, setForm] = useState(emptyForm);
    const [open, setOpen] = useState(false);
    const [saving, setSaving] = useState(false);
    const [error, setError] = useState("");
    const update = key => event => setForm({ ...form, [key]: event.target.value });

    async function submit(event) {
      event.preventDefault();
      setSaving(true);
      setError("");
      try {
        const result = await request("/api/sources", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(form),
        });
        setForm(emptyForm);
        setOpen(false);
        onMessage(`${result.item.title} eklendi; dosyaya yazılan yeni satırlar izleniyor`);
        await onChanged();
      } catch (requestError) {
        setError(requestError.message);
      } finally {
        setSaving(false);
      }
    }

    async function remove(item) {
      if (!window.confirm(`"${item.title}" artık izlenmesin mi? Geçmiş olay ve bulgular korunur.`)) return;
      try {
        await request(`/api/sources/${encodeURIComponent(item.id)}`, { method: "DELETE" });
        onMessage(`${item.title} kaldırıldı`);
        await onChanged();
      } catch (requestError) {
        onMessage(requestError.message);
      }
    }

    const cards = sources.map(item => h("article", { className: "metric", key: item.title },
      h("div", { className: "source-head" },
        h("span", null, item.title),
        item.custom && h("button", {
          type: "button",
          className: "source-remove",
          "aria-label": `${item.title} kaynağını kaldır`,
          title: "Kaynağı kaldır",
          onClick: () => remove(item),
        }, "×")),
      h("strong", null, item.event_count.toLocaleString("tr-TR")),
      h("small", { className: "source-note", title: item.path || undefined },
        item.last_seen
          ? `Son kayıt ${new Date(item.last_seen).toLocaleString("tr-TR")}`
          : "Henüz yeni kayıt yok"),
      item.unmatched_count > 0 && h("small", { className: "source-note source-warning" },
        `${item.unmatched_count.toLocaleString("tr-TR")} satır tanınmadı`),
      item.simulated && h("small", { className: "source-tag" }, "SİMÜLASYON"),
      item.custom && h("small", { className: "source-tag source-tag-custom" }, "EKLENEN")));

    return h("section", { className: "source-section", "aria-label": "Log kaynakları" },
      h("div", { className: "source-toolbar" },
        h("p", null, "Kaynak başına okunan canlı kayıt sayısı"),
        h("button", {
          type: "button",
          className: "button",
          "aria-expanded": open,
          onClick: () => { setOpen(!open); setError(""); },
        }, open ? "Vazgeç" : "+ Log Kaynağı Ekle")),
      open && h("form", { className: "source-form", onSubmit: submit },
        h("label", null, "Ad", h("input", {
          value: form.title, maxLength: 60, required: true, autoFocus: true,
          placeholder: "Web sunucum", onChange: update("title"),
        })),
        h("label", null, "Log türü", h("select", { value: form.log_type, onChange: update("log_type") },
          LOG_TYPES.map(([value, label]) => h("option", { key: value, value }, label)))),
        h("label", { className: "source-path" }, "Dosya yolu", h("input", {
          value: form.path, maxLength: 1024, required: true, spellCheck: false,
          placeholder: "/var/log/nginx/access.log", onChange: update("path"),
        })),
        h("button", { className: "button button-primary", disabled: saving }, saving ? "Ekleniyor…" : "Ekle"),
        h("p", { className: "source-help" },
          "Dosya Sentinel'in çalıştığı bilgisayarda olmalıdır. Yalnızca eklendikten sonra yazılan satırlar okunur."),
        error && h("div", { className: "telemetry-error source-error", role: "alert" }, error)),
      h("div", { className: "metrics" }, cards));
  }

  function AttemptChart({ intervals, finding }) {
    const [hoveredIndex, setHoveredIndex] = useState(null);
    const ordered = [...intervals].sort((left, right) => left.interval.localeCompare(right.interval));
    const width = 640;
    const height = 250;
    const left = 58;
    const right = 624;
    const top = 20;
    const bottom = 195;
    const maxAttempts = Math.max(1, ...ordered.map(item => item.count));
    const times = ordered.map(item => Date.parse(`${item.interval.slice(0, 16).replace(" ", "T")}:00`));
    const minTime = Math.min(...times);
    const maxTime = Math.max(...times);
    const points = ordered.map((item, index) => {
      const x = minTime === maxTime
        ? left + (right - left) / 2
        : left + (times[index] - minTime) / (maxTime - minTime) * (right - left);
      const y = bottom - item.count / maxAttempts * (bottom - top);
      return { ...item, x, y };
    });
    const labelStep = Math.max(1, Math.ceil((points.length - 1) / 4));
    const labelIndexes = new Set([0, points.length - 1]);
    for (let index = labelStep; index < points.length - 1; index += labelStep) {
      labelIndexes.add(index);
    }
    const yTicks = [...new Set([0, 0.25, 0.5, 0.75, 1].map(fraction => Math.round(maxAttempts * fraction)))];
    const hoveredPoint = hoveredIndex === null ? null : points[hoveredIndex];
    const tooltipRows = hoveredPoint && [
      ["Saldırı türü", finding.type],
      ["Kaynak", finding.source],
      ["Servis", finding.service],
      ["Önem", finding.severity],
      ["IP / adres", finding.ip || finding.remote_host],
      ["Zaman aralığı", hoveredPoint.interval],
      ["Bu aralıktaki kayıt", hoveredPoint.count],
      ["Toplam kayıt", finding.count],
      ["Log", finding.message],
    ].filter(([, value]) => value !== null && value !== undefined && String(value).trim());
    return h("div", { className: "attempt-timeline" },
      h("strong", null, "Geçmiş davranışlar · 5 dakikalık aralıklar"),
      h("p", { className: "attempt-chart-caption" }, "X: zaman · Y: kayıt sayısı"),
      h("div", { className: "attempt-chart-scroll" },
        h("div", { className: "attempt-chart-stage", onMouseLeave: () => setHoveredIndex(null) },
          h("svg", {
            className: "attempt-chart",
            viewBox: `0 0 ${width} ${height}`,
            role: "group",
            "aria-label": "Geçmiş beş dakikalık aralıklara göre davranış kayıtları çizgi grafiği",
          },
          ...yTicks.map(value => {
            const y = bottom - value / maxAttempts * (bottom - top);
            return h("g", { key: `tick-${value}` },
              h("line", { className: "attempt-chart-grid", x1: left, y1: y, x2: right, y2: y }),
              h("text", { x: left - 9, y: y + 4, textAnchor: "end" }, value));
          }),
          h("line", { className: "attempt-chart-axis", x1: left, y1: top, x2: left, y2: bottom }),
          h("line", { className: "attempt-chart-axis", x1: left, y1: bottom, x2: right, y2: bottom }),
          h("polyline", {
            className: "attempt-chart-line",
            fill: "none",
            points: points.map(point => `${point.x},${point.y}`).join(" "),
          }),
          ...points.flatMap((point, index) => [
            h("g", {
              key: `point-${point.interval}`,
              onMouseEnter: () => setHoveredIndex(index),
            },
            h("circle", {
              className: "attempt-chart-hitarea",
              cx: point.x,
              cy: point.y,
              r: 9,
              tabIndex: 0,
              role: "button",
              "aria-label": `${finding.type}, ${point.interval}, ${point.count} kayıt`,
              onFocus: () => setHoveredIndex(index),
              onBlur: () => setHoveredIndex(null),
            }),
            h("circle", { className: "attempt-chart-point", cx: point.x, cy: point.y, r: 4 })),
            labelIndexes.has(index) && h("text", {
              className: "attempt-chart-x-label",
              key: `label-${point.interval}`,
              x: point.x,
              y: bottom + 20,
              textAnchor: "middle",
            }, point.interval.slice(5, 16)),
          ])),
          hoveredPoint && h("div", {
            className: "attempt-chart-tooltip",
            role: "tooltip",
            style: {
              left: `${Math.min(74, Math.max(26, hoveredPoint.x / width * 100))}%`,
              top: `${Math.min(32, Math.max(4, hoveredPoint.y / height * 100 - 18))}%`,
            },
          }, tooltipRows.map(([label, value]) => h("div", { key: label },
            h("strong", null, `${label}: `), String(value)))))));
  }

  function DetailsDrawer({ report, onClose, onBanned, onChanged, bannedAddresses, recommendation, closing }) {
    const [opened, setOpened] = useState(false);
    const [givenFeedback, setGivenFeedback] = useState({});
    const [incidentState, setIncidentState] = useState("idle");
    const [expandedActivity, setExpandedActivity] = useState(null);

    useEffect(() => {
      setOpened(false);
      setExpandedActivity(null);
      setGivenFeedback({});
      setIncidentState("idle");
      const timer = window.setTimeout(() => setOpened(true), 60);
      return () => window.clearTimeout(timer);
    }, [report]);

    if (!report) return null;

    async function sendFeedback(item, index, label) {
      try {
        const query = new URLSearchParams({
          label,
          log_type: item.service,
          event: item.type,
          message: String(item.message || "").slice(0, 5000),
          address: String(report.address).slice(0, 100),
          source: item.source,
        });
        await request(`/api/feedback?${query}`, { method: "POST" });
        setGivenFeedback(previous => ({ ...previous, [index]: label }));
        onChanged?.("Geri bildirim kaydedildi; sonraki analizde kullanılacak");
      } catch (error) {
        onChanged?.(`Geri bildirim kaydedilemedi: ${error.message}`);
      }
    }

    async function createIncident() {
      setIncidentState("saving");
      try {
        const mitre = new Map(report.entries.flatMap(item => item.mitre || []).map(tag => [tag.id, tag]));
        const query = new URLSearchParams({
          title: `${report.summary} - ${report.address}`.slice(0, 200),
          description: report.entries.map(item => `${item.source}: ${item.message || item.type}`).join("\n").slice(0, 5000),
          severity: report.severity,
          risk_score: String(report.risk),
          address: String(report.address).slice(0, 100),
          mitre: JSON.stringify([...mitre.values()]),
        });
        await request(`/api/incidents?${query}`, { method: "POST" });
        setIncidentState("created");
        onChanged?.("Incident oluşturuldu");
      } catch (error) {
        setIncidentState("idle");
        onChanged?.(`Incident oluşturulamadı: ${error.message}`);
      }
    }

    const modalState = closing ? "closing" : opened ? "open" : "entering";
    return h("div", { className: `drawer-backdrop ${modalState}`, onClick: event => {
      if (event.target === event.currentTarget) onClose();
    } },
      h("section", { className: `drawer ${closing ? "closing" : opened ? "open" : "entering"}`, role: "dialog", "aria-modal": "true" },
        h("header", null,
          h("button", { className: "icon-button", onClick: onClose, "aria-label": "Detayı kapat" }, "×"),
          h("h2", null, `Güvenlik özeti • ${report.address}`),
          h("p", null, `${report.entries.length} bulgu · ${report.source}`)),
        h("div", { className: "report-details" },
          report.entries.map((item, index) => h("article", { className: "report-detail", key: `${item.type}-${index}` },
            h("strong", null, item.type),
            h("div", { className: "detail-grid" },
              h("div", { className: "detail" }, h("small", null, "Kaynak"), h("strong", null, item.source)),
              h("div", { className: "detail" }, h("small", null, "Servis"), h("strong", null, item.service)),
              h("div", { className: "detail" }, h("small", null, "Önem"), h("strong", null, item.severity)),
              h("div", { className: "detail" }, h("small", null, "Risk"), h("strong", null, `${item.risk_score || 0} / 100`)),
              h("div", { className: "detail" }, h("small", null, "Son bulgu"), h("strong", null, item.timestamp)),
              item.attempts_by_interval?.length > 0 && h("div", { className: "detail" },
                h("small", null, "Toplam başarısız giriş"), h("strong", null, item.count))),
            historyIntervals(item).length > 0 && h(AttemptChart, {
              intervals: historyIntervals(item),
              finding: item,
            }),
            item.activities?.length > 0 && h("div", { className: "activity-table-section" },
              h("button", {
                className: "button",
                type: "button",
                "aria-expanded": expandedActivity === index,
                "aria-controls": `activity-table-${index}`,
                onClick: () => setExpandedActivity(expandedActivity === index ? null : index),
              }, expandedActivity === index ? "Aktivite tablosunu gizle" : "Aktivite tablosunu göster"),
              expandedActivity === index && h("div", {
                className: "table-scroll",
                id: `activity-table-${index}`,
              }, h("table", { className: "activity-table" },
                h("thead", null, h("tr", null,
                  h("th", null, "Zaman"),
                  h("th", null, "Kullanıcı"),
                  h("th", null, "Deneme"),
                  h("th", null, "Log mesajı"))),
                h("tbody", null, item.activities.map((activity, activityIndex) =>
                  h("tr", { key: `${activity.timestamp}-${activityIndex}` },
                    h("td", null, activity.timestamp),
                    h("td", null, activity.username || "-"),
                    h("td", null, activity.attempts),
                    h("td", null, activity.message))))))),
            h("div", { className: "mitre-list" },
              (item.mitre || []).map(tag => h("span", { className: "mitre-tag", key: tag.id }, `${tag.id} · ${tag.name}`))),
            item.message && h("div", { className: "message" }, item.message),
            h("div", { className: "feedback-actions" },
              h("span", null, "Bu davranış:"),
              [["expected", "Beklenen"], ["unexpected", "Beklenmeyen"]].map(([label, text]) => h("button", {
                key: label,
                type: "button",
                className: `button ${givenFeedback[index] === label ? "selected" : ""}`,
                "aria-pressed": givenFeedback[index] === label,
                disabled: givenFeedback[index] === label,
                onClick: () => sendFeedback(item, index, label),
              }, text)),
              feedbackOpinion(item.feedback)))),
        ),
        h("div", { className: "recommendation" },
          h("strong", null, "İşlemler"),
          h("p", null, report.address),
          recommendation && h("div", null,
            h("strong", null, recommendation.confirmed ? "Ban önerilme nedenleri" : "İnceleme nedenleri (ban için kural kanıtı yok)"),
            h("ul", { className: "reason-list" },
              recommendation.reasons.map((reason, index) => h("li", { key: index }, reason))))),
        h("div", { className: "drawer-actions" },
          h("button", {
            className: "button incident-action",
            type: "button",
            disabled: incidentState !== "idle",
            onClick: createIncident,
          }, incidentState === "created" ? "Incident oluşturuldu" : "Incident Oluştur"),
          h("button", { className: "button button-danger", disabled: bannedAddresses?.has(report.address), onClick: async () => {
            try {
              const item = await request(`/api/bans/${encodeURIComponent(report.address)}?reason=${encodeURIComponent("SOC güvenlik raporu")}`, { method: "POST" });
              window.alert(`${item.item.ip} ban listesine eklendi`);
              onBanned?.();
              onClose();
            } catch (error) {
              window.alert(error.message);
            }
          } }, bannedAddresses?.has(report.address) ? "Zaten Banlı" : "Bu IP'yi Banla"))),
      );
  }

  function BarChart(title, items) {
    const max = Math.max(1, ...items.map(item => item.value));
    const bars = items.map(item =>
      h("div", { className: "bar-row", key: item.label },
        h("span", null, item.label),
        h("div", { className: "bar-track" }, h("i", { style: { width: `${item.value / max * 100}%` } })),
        h("strong", null, item.value)));
    return Panel(title, null, h("div", { className: "bar-chart" }, bars));
  }

  function App() {
    const [theme, setTheme] = useState(localStorage.getItem("sentinel-theme") || "dark");
    const [page, setPage] = useState("overview");
    const [status, setStatus] = useState({ sources: {}, finding_opinions: [] });
    const [logSources, setLogSources] = useState([]);
    const [logMode, setLogMode] = useState("");
    const [ruleRecommendations, setRuleRecommendations] = useState([]);
    const [liveFindings, setLiveFindings] = useState([]);
    const [incidents, setIncidents] = useState([]);
    const [audit, setAudit] = useState([]);
    const [models, setModels] = useState([]);
    const [notificationSettings, setNotificationSettings] = useState({
      severities: ["critical", "high"],
      sources: [],
      webhook_enabled: false,
      webhook_configured: false,
    });
    const [browserNotificationsEnabled, setBrowserNotificationsEnabled] = useState(
      () => localStorage.getItem("sentinel-browser-notifications") === "true",
    );
    const [incidentDrafts, setIncidentDrafts] = useState({});
    const [notificationSaving, setNotificationSaving] = useState(false);
    const [mlAnomalies, setMlAnomalies] = useState([]);
    const [search, setSearch] = useState("");
    const [source, setSource] = useState("");
    const [severity, setSeverity] = useState("");
    const [address, setAddress] = useState("");
    const [dateFrom, setDateFrom] = useState("");
    const [dateTo, setDateTo] = useState("");
    const [hiddenColumns, setHiddenColumns] = useState(loadHiddenColumns);
    const [toast, setToast] = useState("");
    const [selectedReport, setSelectedReport] = useState(null);
    const [analysisProgress, setAnalysisProgress] = useState(0);
    const [analysisRunning, setAnalysisRunning] = useState(false);
    const analysisCounts = useRef({ done: 0, total: 1 });
    const liveFindingsRequest = useRef({ loading: false, stale: false });
    const notificationSettingsRef = useRef(notificationSettings);
    const browserNotificationsEnabledRef = useRef(browserNotificationsEnabled);
    const notificationsReadyRef = useRef(false);
    notificationSettingsRef.current = notificationSettings;
    browserNotificationsEnabledRef.current = browserNotificationsEnabled;

    const [modalClosing, setModalClosing] = useState(false);
    const [sortKey, setSortKey] = useState("timestamp");
    const [sortDirection, setSortDirection] = useState("desc");
    const [pageNumber, setPageNumber] = useState(1);
    const [bannedAddresses, setBannedAddresses] = useState(new Set());
    const [banItems, setBanItems] = useState([]);

    useEffect(() => {
      document.documentElement.dataset.theme = theme;
      localStorage.setItem("sentinel-theme", theme);
    }, [theme]);

    useEffect(() => {
      if (!toast) return undefined;
      const timer = window.setTimeout(() => setToast(""), 4000);
      return () => window.clearTimeout(timer);
    }, [toast]);

    useEffect(() => {
      localStorage.setItem("sentinel-hidden-columns", JSON.stringify(hiddenColumns));
    }, [hiddenColumns]);

    async function loadStatus() {
      try {
        const nextStatus = await request("/api/status");
        setStatus(nextStatus);
        setMlAnomalies(Object.values(nextStatus.sources || {}).flatMap(result =>
          (result.ml_anomalies || []).map(item => ({
            ...item,
            source: result.title,
          })),
        ).sort((left, right) => right.score - left.score));
      } catch (error) {
        setToast(error.message);
      }
    }

    async function loadSources() {
      try {
        const result = await request("/api/sources");
        setLogSources(result.items);
        setLogMode(result.log_mode);
      } catch (error) {
        setToast(error.message);
      }
    }

    // Kaynak sayaçları yalnızca Genel Bakış açıkken yenilenir.
    useEffect(() => {
      if (page !== "overview") return undefined;
      loadSources();
      const timer = window.setInterval(loadSources, 4000);
      return () => window.clearInterval(timer);
    }, [page]);

    // Art arda gelen SSE olayları tek isteğe iner; istek sürerken gelen olay
    // kaybolmaz, bitince bir kez daha yüklenir.
    async function loadLiveFindings() {
      const state = liveFindingsRequest.current;
      if (state.loading) {
        state.stale = true;
        return;
      }
      state.loading = true;
      try {
        do {
          state.stale = false;
          const result = await request("/api/telemetry/findings");
          setLiveFindings(result.items.map(localizeFinding));
          setRuleRecommendations(result.ban_recommendations);
        } while (state.stale);
      } catch (error) {
        setToast(error.message);
      } finally {
        state.loading = false;
      }
    }

    async function loadOperations() {
      try {
        const [incidentData, auditData, modelData] = await Promise.all([
          request("/api/incidents"),
          request("/api/audit"),
          request("/api/model/registry"),
        ]);
        setIncidents(incidentData.items);
        setAudit(auditData.items);
        setModels(modelData.items);
      } catch (error) {
        setToast(error.message);
      }
    }

    async function loadNotificationSettings() {
      try {
        const settings = await request("/api/notifications/settings");
        setNotificationSettings(settings);
        notificationsReadyRef.current = true;
      } catch (error) {
        setToast(`Bildirim ayarları alınamadı: ${error.message}`);
      }
    }

    async function saveNotificationSettings() {
      setNotificationSaving(true);
      try {
        const saved = await request("/api/notifications/settings", {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            severities: notificationSettings.severities,
            sources: notificationSettings.sources,
            webhook_enabled: notificationSettings.webhook_enabled,
          }),
        });
        setNotificationSettings(saved);
        setToast("Bildirim tercihleri kaydedildi");
      } catch (error) {
        setToast(`Bildirim tercihleri kaydedilemedi: ${error.message}`);
      } finally {
        setNotificationSaving(false);
      }
    }

    async function toggleBrowserNotifications(enabled) {
      if (!enabled) {
        localStorage.setItem("sentinel-browser-notifications", "false");
        setBrowserNotificationsEnabled(false);
        return;
      }
      if (!("Notification" in window) || !window.isSecureContext) {
        setToast("Tarayıcı bildirimi için desteklenen tarayıcı ve güvenli bağlantı gerekir");
        return;
      }
      try {
        const permission = await window.Notification.requestPermission();
        if (permission !== "granted") {
          setToast("Tarayıcı bildirim izni verilmedi");
          return;
        }
        localStorage.setItem("sentinel-browser-notifications", "true");
        setBrowserNotificationsEnabled(true);
        setToast("Tarayıcı bildirimleri etkin");
      } catch (error) {
        setToast(`Tarayıcı bildirimi açılamadı: ${error.message}`);
      }
    }

    function showBrowserAlerts(alerts) {
      if (
        !browserNotificationsEnabledRef.current
        || !notificationsReadyRef.current
        || !("Notification" in window)
        || window.Notification.permission !== "granted"
      ) return;
      const settings = notificationSettingsRef.current;
      alerts
        .filter(alert => settings.severities.includes(alert.severity))
        .filter(alert => !settings.sources.length || settings.sources.includes(alert.source))
        .forEach(alert => {
          try {
            new window.Notification(`${alert.severity.toUpperCase()} · ${alert.type}`, {
              body: `${alert.source} · ${alert.hostname}`,
              tag: alert.id,
            });
          } catch (error) {
            setToast(`Tarayıcı bildirimi gösterilemedi: ${error.message}`);
          }
        });
    }

    function updateIncidentDraft(incidentId, field, value) {
      setIncidentDrafts(previous => ({
        ...previous,
        [incidentId]: { ...previous[incidentId], [field]: value },
      }));
    }

    async function updateIncident(item, changes) {
      try {
        await request(`/api/incidents/${encodeURIComponent(item.id)}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(changes),
        });
        await loadOperations();
        setToast("Incident güncellendi");
        return true;
      } catch (error) {
        setToast(`Incident güncellenemedi: ${error.message}`);
        return false;
      }
    }

    useEffect(() => {
      if (page !== "notifications") return;
      loadSources();
      loadNotificationSettings();
    }, [page]);

    async function loadBans() {
      try {
        const result = await request("/api/bans");
        setBanItems(result.items);
        setBannedAddresses(new Set(result.items.map(item => item.ip)));
      } catch (error) {
        setToast(error.message);
      }
    }

    useEffect(() => {
      loadStatus();
      loadOperations();
      loadBans();
      loadNotificationSettings();
      const stream = new EventSource("/api/events");
      stream.onopen = () => {
        loadStatus();
        loadLiveFindings();
      };
      stream.onmessage = event => {
        const data = JSON.parse(event.data);
        if (data.type === "telemetry_findings") {
          showBrowserAlerts(data.new_alerts || []);
          loadLiveFindings();
        }
        if (data.type === "resync") {
          loadStatus();
          loadLiveFindings();
        }
        if (data.type === "analysis_start") {
          setAnalysisRunning(true);
          setAnalysisProgress(0);
          analysisCounts.current = { done: 0, total: Math.max(1, data.total) };
        }
        if (data.type === "source_complete" || data.type === "source_error") {
          const counts = analysisCounts.current;
          counts.done += 1;
          setAnalysisProgress(Math.min(100, Math.round(counts.done / counts.total * 100)));
        }
        if (data.type === "analysis_complete") loadStatus();
        if (data.type === "analysis_error") {
          setToast(`ML analizi başarısız: ${data.error}`);
          loadStatus();
        }
        if (data.type === "analysis_complete" || data.type === "analysis_error") {
          setAnalysisProgress(100);
          window.setTimeout(() => setAnalysisRunning(false), 450);
        }
      };
      return () => stream.close();
    }, []);

    const reports = useMemo(() => {
      const grouped = new Map();
      const opinions = new Map((status.finding_opinions || []).map(item =>
        [`${item.service}\n${item.message}`, item.feedback]));
      liveFindings.forEach(finding => {
        const item = { ...finding, feedback: opinions.get(`${finding.service}\n${finding.message}`) };
        const key = item.ip || item.remote_host || "Adres belirtilmedi";
        if (!grouped.has(key)) grouped.set(key, { address: key, entries: [], timestamp: "" });
        const report = grouped.get(key);
        report.entries.push(item);
        if (item.timestamp > report.timestamp) report.timestamp = item.timestamp;
      });
      return [...grouped.values()].map(report => {
        const highestRiskEntry = report.entries.reduce((highest, item) =>
          (item.risk_score || 0) > (highest.risk_score || 0) ? item : highest);
        return {
          ...report,
          summary: [...new Set(report.entries.map(item => item.type))].join(", "),
          source: [...new Set(report.entries.map(item => item.source))].join(", "),
          severity: highestRiskEntry?.severity || "low",
          risk: Math.max(...report.entries.map(item => item.risk_score || 0)),
        };
      });
    }, [status.finding_opinions, liveFindings]);

    const banRecommendations = useMemo(
      () => mergeBanRecommendations([
        ...ruleRecommendations,
        ...Object.values(status.sources).flatMap(result => result.ban_recommendations || []),
      ], bannedAddresses),
      [ruleRecommendations, status.sources, bannedAddresses],
    );
    const recommendationByIp = new Map(banRecommendations.map(item => [item.ip, item]));

    // Sonradan kaldırılan kaynakların geçmiş bulguları da filtrelenebilir.
    const reportSources = [...new Set([
      ...logSources.map(item => item.title),
      ...liveFindings.map(item => item.source),
    ])];

    const filteredReports = reports.filter(report => {
      const haystack = `${report.address} ${report.summary} ${report.source}`.toLowerCase();
      return (!search || haystack.includes(String(search).toLowerCase()))
        && (!source || report.entries.some(item => item.source === source))
        && (!severity || report.severity === severity)
        && (!address || String(report.address).toLowerCase().includes(String(address).toLowerCase()))
        // Zamanlar "YYYY-AA-GG SS:DD:ss" biçimindedir; ilk 10 karakter gündür.
        && ((!dateFrom && !dateTo) || report.entries.some(item => {
          const day = item.timestamp.slice(0, 10);
          return (!dateFrom || day >= dateFrom) && (!dateTo || day <= dateTo);
        }));
    }).sort((left, right) => {
      const sortValue = report => sortKey === "severity" ? SEVERITY_RANK[report.severity] ?? -1 : report[sortKey] ?? "";
      const leftValue = sortValue(left);
      const rightValue = sortValue(right);
      const comparison = typeof leftValue === "number"
        ? leftValue - rightValue
        : String(leftValue).localeCompare(String(rightValue));
      return sortDirection === "asc" ? comparison : -comparison;
    });
    useEffect(() => setPageNumber(1), [search, source, severity, address, dateFrom, dateTo, sortKey, sortDirection]);
    const pageCount = Math.max(1, Math.ceil(filteredReports.length / 10));
    const visibleColumns = REPORT_COLUMNS.filter(column => column.required || !hiddenColumns.includes(column.key));

    function sortBy(key) {
      if (sortKey === key) {
        setSortDirection(sortDirection === "asc" ? "desc" : "asc");
        return;
      }
      setSortKey(key);
      // Zaman ve riskte önce en yeni/en yüksek, metinlerde alfabetik sıra beklenir.
      setSortDirection(["severity", "risk", "timestamp"].includes(key) ? "desc" : "asc");
    }

    async function banRecommended(item) {
      try {
        const query = new URLSearchParams({ reason: `Öneri: ${item.reasons.join(" • ")}`.slice(0, 200) });
        await request(`/api/bans/${encodeURIComponent(item.ip)}?${query}`, { method: "POST" });
        setToast(`${item.ip} ban listesine eklendi`);
        await Promise.all([loadBans(), loadOperations()]);
      } catch (error) {
        setToast(`Ban eklenemedi: ${error.message}`);
      }
    }
    const visibleReports = filteredReports.slice((pageNumber - 1) * 10, pageNumber * 10);

    async function analyze() {
      setAnalysisRunning(true);
      setAnalysisProgress(0);
      try {
        await request("/api/analyze", { method: "POST" });
        setToast("ML analizi başlatıldı");
      } catch (error) {
        setAnalysisRunning(false);
        setToast(error.message);
      }
    }

    function AnalysisProgressRing() {
      const radius = 25;
      const circumference = 2 * Math.PI * radius;
      const offset = circumference - (analysisProgress / 100) * circumference;
      return h("div", { className: "analysis-progress", "aria-label": `Analiz ilerlemesi yüzde ${analysisProgress}` },
        h("svg", { viewBox: "0 0 60 60" },
          h("circle", { className: "analysis-progress-track", cx: "30", cy: "30", r: radius }),
          h("circle", {
            className: "analysis-progress-value",
            cx: "30", cy: "30", r: radius,
            style: { strokeDasharray: circumference, strokeDashoffset: offset },
          })),
        h("strong", null, `${Math.round(analysisProgress)}%`));
    }

    function openReport(report) {
      setModalClosing(false);
      setSelectedReport(report);
    }

    function closeReport() {
      if (modalClosing) return;
      setModalClosing(true);
      window.setTimeout(() => {
        setSelectedReport(null);
        setModalClosing(false);
      }, 280);
    }

    const navButtons = [
      ["overview", "◫ Genel Bakış"],
      ["telemetry", "◉ Canlı Telemetri"],
      ["bans", "⊘ IP Ban Yönetimi"],
      ["incidents", "! Alert / Incident"],
      ["audit", "≡ Audit Log"],
      ["models", "◇ Model Kayıtları"],
      ["notifications", "♧ Bildirim Tercihleri"],
    ].map(([key, label]) => h("button", {
      key,
      className: `nav-item ${page === key ? "active" : ""}`,
      onClick: () => setPage(key),
    }, label));

    const sidebar = h("aside", { className: "sidebar" },
      h("a", { className: "brand", href: "/" },
        h("span", { className: "brand-mark" }, "S"),
        h("span", null, "Sentinel SOC", h("small", null, "Security Operations"))),
      h("nav", null,
        h("p", { className: "nav-label" }, "Monitoring"),
        navButtons[0],
        navButtons[1],
        navButtons[2],
        h("p", { className: "nav-label" }, "Operations"),
        navButtons.slice(3)),
      h("button", {
        className: "theme-toggle",
        onClick: () => setTheme(theme === "dark" ? "light" : "dark"),
      }, theme === "dark" ? "☀ Açık Tema" : "☾ Karanlık Tema"),
      h("button", {
        className: "theme-toggle logout-button",
        onClick: async () => {
          try {
            await request("/api/auth/logout", { method: "POST" });
            window.location.replace("/login");
          } catch (error) {
            window.alert(error.message);
          }
        },
      }, "Çıkış"));

    let content;
    if (page === "overview") {
      const filterControls = h("div", { className: "event-filters" },
        h("input", { placeholder: "Arama", value: search, onChange: event => {
          setPageNumber(1);
          setSearch(event.target.value);
        } }),
        h("select", { value: source, onChange: event => {
          setPageNumber(1);
          setSource(event.target.value);
        } },
          h("option", { value: "" }, "Tüm kaynaklar"),
          ...reportSources.map(title => h("option", { key: title, value: title }, title))),
        h("select", { value: severity, onChange: event => {
          setPageNumber(1);
          setSeverity(event.target.value);
        } },
          h("option", { value: "" }, "Tüm önemler"),
          ...["critical", "high", "medium", "low"].map(value => h("option", { key: value, value }, value))),
        h("input", { placeholder: "Adres", value: address, onChange: event => {
          setPageNumber(1);
          setAddress(event.target.value);
        } }),
        h("label", null, "Başlangıç", h("input", {
          type: "date", value: dateFrom, max: dateTo || undefined,
          onChange: event => setDateFrom(event.target.value),
        })),
        h("label", null, "Bitiş", h("input", {
          type: "date", value: dateTo, min: dateFrom || undefined,
          onChange: event => setDateTo(event.target.value),
        })));

      const columnPicker = h("div", { className: "column-picker", role: "group", "aria-label": "Tablo kolonları" },
        h("span", null, "Kolonlar:"),
        REPORT_COLUMNS.filter(column => !column.required).map(column => h("label", { key: column.key },
          h("input", {
            type: "checkbox",
            checked: !hiddenColumns.includes(column.key),
            onChange: () => setHiddenColumns(previous => previous.includes(column.key)
              ? previous.filter(key => key !== column.key)
              : [...previous, column.key]),
          }),
          ` ${column.label}`)));

      const reportCell = (report, key) => {
        if (key === "address") {
          return h("td", { key, className: "ip" }, report.address,
            recommendationByIp.has(report.address) && h("span", {
              className: `recommend-tag report-tag${recommendationByIp.get(report.address).confirmed ? "" : " recommend-tag-review"}`,
            }, recommendationByIp.get(report.address).confirmed ? "BAN ÖNERİLİYOR" : "İNCELE"));
        }
        if (key === "summary") return h("td", { key, className: "event-name", title: report.summary }, report.summary);
        if (key === "severity") {
          return h("td", { key }, h("span", { className: `severity-badge severity-${report.severity}` }, report.severity));
        }
        if (key === "risk") return h("td", { key }, h("strong", null, report.risk));
        return h("td", { key }, report[key]);
      };

      const table = h("div", { className: "table-scroll" },
        h("table", { className: "report-table" },
          h("thead", null, h("tr", null,
            visibleColumns.map(column => h("th", {
              key: column.key,
              style: { width: column.width },
              "aria-sort": sortKey !== column.key ? "none" : sortDirection === "asc" ? "ascending" : "descending",
            }, h("button", { type: "button", className: "sort-button", onClick: () => sortBy(column.key) },
              column.label,
              h("span", { "aria-hidden": "true" }, sortKey !== column.key ? " ↕" : sortDirection === "asc" ? " ↑" : " ↓")))),
            h("th", { style: { width: "100px" } }, ""))),
          h("tbody", null, visibleReports.length ? visibleReports.map(report =>
            h("tr", {
              key: report.address,
              tabIndex: 0,
              onClick: () => openReport(report),
              onKeyDown: event => {
                if (event.target === event.currentTarget && (event.key === "Enter" || event.key === " ")) {
                  event.preventDefault();
                  openReport(report);
                }
              },
            },
              visibleColumns.map(column => reportCell(report, column.key)),
              h("td", null, h("button", { className: "button table-detail-button", onClick: event => {
                event.stopPropagation();
                openReport(report);
              } }, "Detay")))) : h("tr", { className: "empty-row" },
            h("td", { colSpan: visibleColumns.length + 1, className: "empty" }, "Filtrelerle eşleşen bulgu yok")))));

      content = h("div", null,
        h("header", { className: "page-header" },
          h("div", null,
            h("p", { className: "breadcrumb" }, "Sentinel SOC / Genel Bakış"),
            h("h1", null, "Güvenlik Operasyon Merkezi"),
            h("p", { className: "page-description" }, "Canlı log kaynakları için gerçek zamanlı tehdit görünürlüğü")),
          analysisRunning
            ? h(AnalysisProgressRing)
            : h("button", { className: "button button-primary", onClick: analyze }, "ML Analizini Başlat")),
        logMode === "simulated" && h("div", { className: "simulation-note", role: "note" },
          h("strong", null, "Simülasyon modu"),
          " SİMÜLASYON etiketli kaynakların kayıtları sentetiktir. Eklediğiniz kaynaklar gerçek dosyaları izler; "
            + "simülatörü kapatmak için SENTINEL_LOG_MODE=system ile başlatın."),
        h(LogSources, { sources: logSources, onChanged: loadSources, onMessage: setToast }),
        Panel("Şüpheli Davranışlar", "Canlı log bulguları · yeni bulgular anında eklenir",
          h("div", null,
            filterControls,
            columnPicker,
            table,
            h("div", { className: "pagination" },
              h("button", { className: "button", disabled: pageNumber === 1, onClick: () => setPageNumber(pageNumber - 1) }, "Önceki"),
              h("span", null, `${pageNumber} / ${pageCount}`),
              h("button", { className: "button", disabled: pageNumber === pageCount, onClick: () => setPageNumber(pageNumber + 1) }, "Sonraki"))),
          h("span", { className: "badge" }, `${filteredReports.length} RAPOR`)),
        h(OverviewLiveLogs, { onOpenTelemetry: () => setPage("telemetry") }),
        h("section", { className: "dashboard-grid" },
          BarChart("Kaynaklara Göre Şüpheli Davranış", reportSources.map(title => ({
            label: title,
            value: reports.filter(report => report.entries.some(item => item.source === title)).length,
          }))),
          BarChart("Önem Dağılımı", ["critical", "high", "medium", "low"].map(label => ({
            label,
            value: reports.filter(report => report.severity === label).length,
          })))));
    } else if (page === "telemetry") {
      content = h(TelemetryPage);
    } else if (page === "incidents") {
      const statusLabels = {
        open: "Açık",
        investigating: "İncelemede",
        resolved: "Çözüldü",
        closed: "Kapalı",
      };
      const historyDetails = details => Object.entries(details || {}).map(([key, value]) => {
        if (key === "status") {
          return `Durum: ${statusLabels[value.from] || value.from} → ${statusLabels[value.to] || value.to}`;
        }
        if (key === "assignee") return `Atanan kişi: ${value.from || "yok"} → ${value.to || "yok"}`;
        if (key === "note") return "İş notu eklendi";
        if (key === "evidence") return "Kanıt eklendi";
        if (key === "description") return "Açıklama değiştirildi";
        if (key === "title") return `Başlık: ${value}`;
        return `${key}: ${JSON.stringify(value)}`;
      }).join(" · ");
      const incidentCards = incidents.map(item => {
        const draft = incidentDrafts[item.id] || {};
        const notes = item.notes || [];
        const evidence = item.evidence || [];
        const history = item.history || [];
        return h("article", { className: "incident-card", key: item.id },
          h("div", { className: "incident-head" },
            h("strong", null, item.title),
            h("span", { className: `risk-badge risk-${item.severity === "critical" ? "kritik" : item.severity === "high" ? "yüksek" : item.severity === "medium" ? "orta" : "düşük"}` },
              `${item.severity} · Risk ${item.risk_score}`)),
          h("div", { className: "incident-meta" },
            `Oluşturuldu ${formatLocalTimestamp(item.created_at)} · Güncellendi ${formatLocalTimestamp(item.updated_at)}`),
          item.description && h("p", null, item.description),
          item.address && h("p", null, `Adres: ${item.address}`),
          h("div", { className: "mitre-list" },
            (item.mitre || []).map(tag => h("span", { className: "mitre-tag", key: tag.id }, `${tag.id} ${tag.name}`))),
          h("div", { className: "incident-controls" },
            h("label", null, "Durum",
              h("select", {
                value: item.status,
                onChange: event => updateIncident(item, { status: event.target.value }),
              }, Object.entries(statusLabels).map(([value, label]) => h("option", { key: value, value }, label)))),
            h("form", { className: "incident-assignee-form", onSubmit: async event => {
              event.preventDefault();
              await updateIncident(item, { assignee: draft.assignee ?? item.assignee ?? "" });
            } },
            h("label", null, "Atanan kişi",
              h("input", {
                value: draft.assignee ?? item.assignee ?? "",
                maxLength: 100,
                placeholder: "Kullanıcı adı",
                onChange: event => updateIncidentDraft(item.id, "assignee", event.target.value),
              })),
            h("button", { className: "button", type: "submit" }, "Ata"))),
          h("form", { className: "incident-entry-form", onSubmit: async event => {
            event.preventDefault();
            const note = (draft.note || "").trim();
            if (note && await updateIncident(item, { note })) updateIncidentDraft(item.id, "note", "");
          } },
          h("label", null, "İş notu",
            h("textarea", {
              value: draft.note || "",
              maxLength: 2000,
              rows: 2,
              onChange: event => updateIncidentDraft(item.id, "note", event.target.value),
            })),
          h("button", { className: "button", type: "submit", disabled: !(draft.note || "").trim() }, "Not ekle")),
          notes.length > 0 && h("div", { className: "incident-notes" },
            h("strong", null, "Notlar"),
            notes.map((note, index) => h("p", { key: `${note.created_at}-${index}` },
              h("span", null, `${note.actor || "panel"} · ${formatLocalTimestamp(note.created_at)}`),
              h("br"),
              note.text))),
          h("form", { className: "incident-entry-form", onSubmit: async event => {
            event.preventDefault();
            const value = (draft.evidence || "").trim();
            if (value && await updateIncident(item, { evidence: value })) updateIncidentDraft(item.id, "evidence", "");
          } },
          h("label", null, "Kanıt / referans (metin veya URL)",
            h("textarea", {
              value: draft.evidence || "",
              maxLength: 2000,
              rows: 2,
              onChange: event => updateIncidentDraft(item.id, "evidence", event.target.value),
            })),
          h("button", { className: "button", type: "submit", disabled: !(draft.evidence || "").trim() }, "Kanıt ekle")),
          evidence.length > 0 && h("div", { className: "incident-evidence" },
            h("strong", null, "Kanıtlar"),
            evidence.map((entry, index) => h("p", { key: `${entry.created_at}-${index}` },
              h("span", null, `${entry.actor || "panel"} · ${formatLocalTimestamp(entry.created_at)}`),
              h("br"),
              entry.text))),
          h("details", { className: "incident-history" },
            h("summary", null, `Olay geçmişi (${history.length})`),
            h("div", null, history.slice(-25).reverse().map((entry, index) => h("div", {
              className: "incident-history-entry",
              key: `${entry.created_at}-${index}`,
            },
            h("strong", null, entry.action === "created" ? "Incident oluşturuldu" : "Incident güncellendi"),
            h("span", null, `${entry.actor || "panel"} · ${formatLocalTimestamp(entry.created_at)}`),
            historyDetails(entry.details) && h("small", null, historyDetails(entry.details)))))));
      });
      content = Panel("Alert / Incident Yönetimi", "Atama, durum, notlar, kanıtlar ve son olay geçmişi",
        h("div", { className: "incident-list" }, incidentCards.length
          ? incidentCards
          : h("div", { className: "empty" }, "Henüz incident yok")));
    } else if (page === "notifications") {
      const availableSources = [...new Set([
        ...logSources.map(item => item.title),
        "Endpoint Telemetry",
      ])];
      const severityLabels = [
        ["critical", "Kritik"],
        ["high", "Yüksek"],
        ["medium", "Orta"],
        ["low", "Düşük"],
      ];
      const preferenceFilters = h("div", { className: "notification-preferences" },
        h("label", { className: "notification-option" },
          h("input", {
            type: "checkbox",
            checked: notificationSettings.webhook_enabled,
            disabled: !notificationSettings.webhook_configured,
            onChange: event => setNotificationSettings(previous => ({
              ...previous,
              webhook_enabled: event.target.checked,
            })),
          }),
          "Sunucu webhook bildirimlerini etkinleştir"),
        h("p", { className: "page-description" },
          notificationSettings.webhook_configured
            ? "Webhook URL sunucu ortamında tanımlı; adres ve gizli bilgiler panelde gösterilmez."
            : "Webhook kullanmak için sunucuda SENTINEL_ALERT_WEBHOOK_URL değişkenini HTTPS adresiyle ayarlayın."),
        h("fieldset", null,
          h("legend", null, "Bildirim önemleri"),
          severityLabels.map(([value, label]) => h("label", { className: "notification-option", key: value },
            h("input", {
              type: "checkbox",
              checked: notificationSettings.severities.includes(value),
              onChange: event => setNotificationSettings(previous => ({
                ...previous,
                severities: event.target.checked
                  ? [...previous.severities, value]
                  : previous.severities.filter(item => item !== value),
              })),
            }),
            label))),
        h("fieldset", null,
          h("legend", null, "Kaynaklar (boş seçim tüm kaynaklar demektir)"),
          availableSources.length
            ? availableSources.map(title => h("label", { className: "notification-option", key: title },
              h("input", {
                type: "checkbox",
                checked: notificationSettings.sources.includes(title),
                onChange: event => setNotificationSettings(previous => ({
                  ...previous,
                  sources: event.target.checked
                    ? [...previous.sources, title]
                    : previous.sources.filter(item => item !== title),
                })),
              }),
              title))
            : h("p", { className: "empty" }, "Henüz log kaynağı yok"),
          h("button", {
            className: "button",
            type: "button",
            onClick: () => setNotificationSettings(previous => ({ ...previous, sources: [] })),
          }, "Tüm kaynaklar")),
        h("button", {
          className: "button button-primary",
          type: "button",
          disabled: notificationSaving,
          onClick: saveNotificationSettings,
        }, notificationSaving ? "Kaydediliyor…" : "Tercihleri kaydet"));
      content = h("div", null,
        h("header", { className: "page-header" },
          h("div", null,
            h("p", { className: "breadcrumb" }, "Sentinel SOC / Bildirimler"),
            h("h1", null, "Bildirim Tercihleri"),
            h("p", { className: "page-description" }, "Önem ve log kaynağına göre alarm bildirimlerini filtreleyin")),
          h("button", { className: "button", onClick: loadNotificationSettings }, "Yenile")),
        Panel("Tarayıcı Bildirimleri", "Bildirim izni yalnızca bu tarayıcıda saklanır",
          h("div", { className: "notification-settings" },
            h("p", null, !("Notification" in window)
              ? "Bu tarayıcı masaüstü bildirimlerini desteklemiyor."
              : `Tarayıcı izni: ${window.Notification.permission}`),
            h("button", {
              className: "button",
              type: "button",
              disabled: !("Notification" in window),
              onClick: () => toggleBrowserNotifications(!browserNotificationsEnabled),
            }, browserNotificationsEnabled ? "Tarayıcı bildirimlerini kapat" : "Tarayıcı bildirimlerini aç"))),
        Panel("Webhook ve Filtreler", "Webhook sunucu ortam değişkeninden yapılandırılır; tercihler paneldeki kullanıcılarla paylaşılır",
          h("div", { className: "notification-settings" }, preferenceFilters)));
    } else if (page === "audit") {
      const auditRows = audit.map(item =>
        h("div", { className: "audit-row", key: item.id },
          h("strong", null, item.actor),
          h("span", null, `${item.action} → ${item.target}`),
          h("small", null, item.created_at)));
      content = Panel("Audit Log", "Ban, incident, feedback ve model işlemleri", h("div", { className: "audit-list" }, auditRows));
    } else if (page === "models") {
      const modelRows = (models.length ? models : [{
        id: "active-model-v8",
        version: "isolationforest-v8",
        metrics: {},
        created_at: "Aktif",
      }]).map(item =>
        h("div", { className: "audit-row", key: item.id },
          h("strong", null, item.version),
          h("span", null, formatMetrics(item.metrics)),
          h("small", null, item.created_at),
          item.status === "active" && h("span", { className: "badge" }, "AKTİF")));
      const anomalySummary = h("section", { className: "metrics ml-metrics" },
        h("article", { className: "metric" }, h("span", null, "ML Anomali"), h("strong", null, mlAnomalies.length)),
        h("article", { className: "metric" }, h("span", null, "Yüksek Risk"), h("strong", null, mlAnomalies.filter(item => item.risk_level === "high").length)),
        h("article", { className: "metric" }, h("span", null, "Ban Önerisi"), h("strong", null, banRecommendations.length)),
        h("article", { className: "metric" }, h("span", null, "Model Versiyonu"), h("strong", null, "8")));
      const anomalyRows = mlAnomalies.slice(0, 50).map((item, index) =>
        h("div", { className: "ml-anomaly-row", key: `${item.timestamp}-${index}` },
          h("div", null,
            h("strong", null, item.event || "bilinmeyen olay"),
            h("span", { className: `severity-badge severity-${item.risk_level}` }, item.risk_level)),
          h("small", null, `${item.source} · ${item.timestamp} · skor ${item.score}`),
          h("p", null, item.message),
          h("small", null, item.reason),
          feedbackOpinion(item.feedback)));
      const trainingRows = Object.values(status.sources).map(({ title, training }) =>
        h("div", { className: "audit-row", key: title },
          h("strong", null, title),
          h("span", null, training.ready
            ? `${training.rows} kayıtla eğitildi`
            : `Veri toplanıyor: ${training.rows}/${training.required_rows} kayıt, `
              + `${training.span_minutes}/${training.required_minutes} dakika`),
          h("small", null, training.ready ? "HAZIR" : "ÖNERİ ÜRETMEZ")));
      content = h("div", null,
        anomalySummary,
        Panel("Kaynaklara Göre Eğitim", "Yeterli canlı kaydı olmayan kaynak için ML önerisi üretilmez",
          h("div", null,
            status.analysis_error && h("div", { className: "telemetry-error", role: "alert" },
              `Son analiz başarısız: ${status.analysis_error}`),
            h("div", { className: "audit-list" }, trainingRows.length
              ? trainingRows
              : h("div", { className: "empty" }, "Kaynak eğitim durumunu görmek için ML kaynak analizini başlatın."))),
          h("button", {
            className: "button",
            disabled: analysisRunning,
            onClick: analyze,
          }, analysisRunning ? "ML analizi sürüyor…" : "Kaynak ML Analizini Başlat")),
        Panel("Model Kayıtları", "Versiyon ve Precision / Recall / false-positive kayıtları",
          h("div", { className: "audit-list" }, modelRows)),
        Panel("ML Anomali Tahminleri", "IsolationForest tarafından bulunan nadir davranışlar",
          h("div", { className: "ml-anomaly-list" }, anomalyRows.length ? anomalyRows : h("div", { className: "empty" }, "ML anomali bulunamadı")),
          h("button", { className: "button", onClick: async () => {
            try {
              const result = await request("/api/model/feedback-retrain", { method: "POST" });
              setToast(`Geri bildirim modeli ölçüldü: ${Object.keys(result.metrics).length} servis; sonraki analizde kullanılacak`);
              await loadOperations();
            } catch (error) {
              setToast(error.message);
            }
          } }, "Human Feedback ile Yeniden Eğit")));
    } else if (page === "bans") {
      const recommendationRows = banRecommendations.map(item =>
        h("div", { className: "ban-row", key: item.ip },
          h("div", null,
            h("span", null,
              h("strong", { className: "ip" }, item.ip),
              h("span", { className: `severity-badge severity-${recommendationLevel(item).severity} recommendation-kind` },
                recommendationLevel(item).label)),
            h("button", { className: "button button-danger", onClick: () => banRecommended(item) }, "Banla")),
          h("ul", { className: "reason-list" },
            item.reasons.map((reason, index) => h("li", { key: index }, reason)))));
      const banRows = banItems.map(item =>
        h("tr", { key: item.ip },
          h("td", { className: "ip" }, item.ip),
          h("td", null, item.reason),
          h("td", null, item.banned_at),
          h("td", null, h("button", {
            className: "button button-danger",
            onClick: async () => {
              try {
                await request(`/api/bans/${encodeURIComponent(item.ip)}`, { method: "DELETE" });
                setToast(`${item.ip} ban kaldırıldı`);
                await loadBans();
              } catch (error) {
                setToast(error.message);
              }
            },
          }, "Banı Kaldır"))));
      content = h("div", null,
        h("header", { className: "page-header" },
          h("div", null,
            h("p", { className: "breadcrumb" }, "Sentinel SOC / Ban Yönetimi"),
            h("h1", null, "IP Ban Yönetimi"),
            h("p", { className: "page-description" }, "Banlı IP kayıtları ve kaldırma işlemleri")),
          h("button", { className: "button", onClick: loadBans }, "Yenile")),
        h("div", { className: "ban-recommendations" },
          Panel("Ban Önerileri", "Kural bulguları önce gelir; yalnızca ML'in işaretledikleri incelenmelidir",
            h("div", { className: "ban-list" }, recommendationRows.length
              ? recommendationRows
              : h("div", { className: "empty" }, "Bekleyen öneri yok")),
            h("span", { className: "badge" }, `${banRecommendations.length} ÖNERİ`))),
        Panel("Banlı IP'ler", `${banItems.length} aktif kayıt`,
          h("div", { className: "table-scroll" },
            h("table", { className: "report-table ban-table" },
              h("thead", null, h("tr", null,
                h("th", null, "IP"),
                h("th", null, "Sebep"),
                h("th", null, "Ban tarihi"),
                h("th", null, ""))),
              h("tbody", null, banRows.length ? banRows : h("tr", null,
                h("td", { colSpan: 4, className: "empty" }, "Banlı IP bulunamadı")))))));
    } else {
      content = Panel("Sayfa Bulunamadı", null, h("p", { style: { padding: "16px" } }, "Seçilen sayfa bulunamadı."));
    }

    return h("div", { className: "app-shell" },
      sidebar,
      h("main", null, content),
      h(DetailsDrawer, {
        report: selectedReport,
        onClose: closeReport,
        onBanned: async () => {
          setToast("IP ban listesine eklendi");
          await loadBans();
        },
        onChanged: async message => {
          setToast(message);
          await loadOperations();
        },
        bannedAddresses,
        recommendation: selectedReport && recommendationByIp.get(selectedReport.address),
        closing: modalClosing,
      }),
      toast ? h("button", {
        type: "button",
        className: "toast show",
        onClick: () => setToast(""),
        "aria-label": "Bildirimi kapat",
      }, toast) : null);
  }

  ReactDOM.createRoot(document.getElementById("root")).render(h(App));
})();
