/* Strona sprawy: werdykt integralnosci, KPI, wykresy, ustalenia, os czasu, tabele artefaktow. */
"use strict";

(function () {
  const { el, clear, api, toast, fmtTime, fmtNumber, levelBadge, paginate, renderPager } = window.FT;
  const caseId = document.body.dataset.caseId;

  // Kolejnosc i kolory zrodel sa stale (kolor nalezy do zrodla, nie do pozycji) - paleta sprawdzona walidatorem CVD
  const SOURCES = [
    { key: "USB", color: "#338ced" },
    { key: "Task", color: "#e76624" },
    { key: "WMI", color: "#00a888" },
    { key: "Prefetch", color: "#d28e05" },
    { key: "Browser", color: "#e24d8b" },
  ];
  const SOURCE_COLOR = Object.fromEntries(SOURCES.map((s) => [s.key, s.color]));
  const CHART = { surface: "#151a21", grid: "#262d36", axis: "#3a434e", ink: "#e6edf3", ink2: "#9aa7b4" };

  // Kolumny pokazywane dla znanych artefaktow (reszta danych jest w JSON/CSV w paczce)
  const COLUMNS = {
    usb_devices: ["Vendor", "Product", "SerialNumber", "DriveLetter", "VolumeName", "FirstInstallUtc", "LastConnectedUtc", "LastRemovedUtc", "LastConnectedSource"],
    usb_partition_events: ["TimeCreatedUtc", "Action", "Manufacturer", "Model", "SerialNumber", "CapacityBytes", "IsUsb"],
    scheduled_tasks: ["RiskLevel", "TaskPath", "Source", "Hidden", "TreeHasSD", "Actions", "ActionsFromRegistry", "UserId", "CreatedUtc", "LastRunUtc", "RiskReasons"],
    wmi_persistence: ["RiskLevel", "Namespace", "Type", "FilterName", "ConsumerType", "ConsumerName", "Payload", "Query", "KnownGood", "RiskReasons"],
    prefetch: ["RiskLevel", "ExecutableName", "RunCount", "LastRunUtc", "ExecutablePath", "LastRunTimesUtc", "FormatVersion", "RiskReasons"],
    browser_history: ["VisitTimeUtc", "Browser", "User", "Profile", "Transition", "Title", "Url", "VisitCount"],
  };
  const ARTIFACT_LABELS = {
    usb_devices: "USB devices", usb_partition_events: "USB events", scheduled_tasks: "Scheduled tasks",
    wmi_persistence: "WMI persistence", prefetch: "Prefetch", browser_history: "Browser history",
  };

  Chart.defaults.color = CHART.ink2;
  Chart.defaults.font.family = 'system-ui, -apple-system, "Segoe UI", sans-serif';
  Chart.defaults.borderColor = CHART.grid;

  // ------------------------------------------------------------ werdykt

  function renderVerdict(v) {
    const box = document.getElementById("verdict");
    clear(box);
    const variants = {
      VERIFIED: { cls: "verdict verdict-ok mb-6", icon: "✔", title: "VERIFIED - evidence integrity confirmed" },
      TAMPERED: { cls: "verdict verdict-bad mb-6", icon: "✖", title: "TAMPERED - evidence integrity NOT confirmed" },
      ERROR: { cls: "verdict verdict-error mb-6", icon: "!", title: "ERROR - package could not be verified" },
    };
    const variant = variants[v.verdict] || variants.ERROR;
    box.className = variant.cls;

    const c = v.counts || {};
    const facts = [
      `Signature: ${v.signatureValid ? "valid" : "INVALID"}${v.signer ? " · " + v.signer : ""}`,
      `Files: ${fmtNumber(c.Ok)}/${fmtNumber(c.Total)} OK` + (c.Modified || c.Missing || c.Unexpected ? ` · ${c.Modified} modified, ${c.Missing} missing, ${c.Unexpected} unexpected` : ""),
      `Archive hash: ${v.archiveHash || "n/a"}`,
    ];
    box.append(
      el("div", { class: "verdict-icon", "aria-hidden": "true" }, variant.icon),
      el("div", { class: "min-w-0" }, [
        el("div", { class: "verdict-title" }, variant.title),
        el("div", { class: "mt-1 flex flex-wrap gap-x-5 gap-y-1 text-sm text-ink-2" }, facts.map((f) => el("span", null, f))),
      ])
    );
  }

  // ------------------------------------------------------------ KPI

  function renderKpis(k, counts) {
    const box = clear(document.getElementById("kpis"));
    const tiles = [
      { label: "Findings", value: (counts.High || 0) + (counts.Medium || 0) + (counts.Low || 0), sub: `${counts.High || 0} high · ${counts.Medium || 0} medium · ${counts.Low || 0} low` },
      { label: "USB devices", value: k.usbDevices, sub: `${fmtNumber(k.usbEvents)} connection events` },
      { label: "Scheduled tasks", value: k.tasks, sub: `${k.tasksFlagged} flagged · ${k.tasksHidden} hidden` },
      { label: "WMI subscriptions", value: k.wmi, sub: `${k.wmiSuspicious} suspicious` },
      { label: "Prefetch programs", value: k.prefetch, sub: `${fmtNumber(k.executions)} executions` },
      { label: "Browser visits", value: k.browserVisits, sub: "most recent per profile" },
    ];
    for (const t of tiles) {
      box.append(el("div", { class: "kpi" }, [
        el("div", { class: "kpi-label" }, t.label),
        el("div", { class: "kpi-value tabular-nums" }, fmtNumber(t.value)),
        el("div", { class: "kpi-sub" }, t.sub),
      ]));
    }
  }

  // ------------------------------------------------------------ wykresy

  const CHART_WINDOW_DAYS = 30;

  // Okno wykresu: 30 dni konczace sie w dniu zbierania (typowe okno triage).
  // Starsze zdarzenia (np. daty utworzenia wbudowanych zadan) zostaja na osi czasu ponizej.
  function renderActivityChart(events, collectedUtc) {
    const canvas = document.getElementById("chart-activity");
    const note = document.getElementById("chart-activity-note");
    if (!events.length) {
      canvas.replaceWith(el("p", { class: "py-20 text-center text-ink-2" }, "No timestamped events in this package."));
      return;
    }
    const endIso = (collectedUtc || events[events.length - 1].t).slice(0, 10);
    const end = new Date(endIso + "T00:00:00Z");
    const labels = [];
    for (let i = CHART_WINDOW_DAYS - 1; i >= 0; i--) {
      const d = new Date(end);
      d.setUTCDate(d.getUTCDate() - i);
      labels.push(d.toISOString().slice(0, 10));
    }
    const index = Object.fromEntries(labels.map((l, i) => [l, i]));
    const counts = Object.fromEntries(SOURCES.map((s) => [s.key, new Array(labels.length).fill(0)]));
    let outside = 0;
    for (const e of events) {
      const i = index[e.t.slice(0, 10)];
      if (i !== undefined && counts[e.src]) counts[e.src][i] += 1;
      else outside += 1;
    }
    note.textContent = outside
      ? `${labels[0]} to ${labels[labels.length - 1]}. ${fmtNumber(outside)} events outside this window are listed in the super-timeline.`
      : `${labels[0]} to ${labels[labels.length - 1]}.`;

    const datasets = SOURCES.filter((s) => counts[s.key].some((n) => n > 0)).map((s) => ({
      label: s.key,
      data: counts[s.key],
      backgroundColor: s.color,
      borderColor: CHART.surface, // 2px przerwa w kolorze tla miedzy segmentami
      borderWidth: 2,
      borderRadius: 4,
      borderSkipped: false,
      maxBarThickness: 22,
      stack: "events",
    }));

    new Chart(canvas, {
      type: "bar",
      data: { labels, datasets },
      options: {
        maintainAspectRatio: false,
        interaction: { mode: "index", intersect: false },
        plugins: {
          legend: { position: "top", align: "start", labels: { usePointStyle: true, pointStyle: "rectRounded", boxWidth: 10, color: CHART.ink } },
          tooltip: {
            backgroundColor: "#0b0f14", borderColor: CHART.axis, borderWidth: 1, padding: 10,
            titleColor: CHART.ink, bodyColor: CHART.ink,
            filter: (item) => item.parsed.y > 0,
            callbacks: { title: (items) => items[0].label },
          },
        },
        scales: {
          x: { stacked: true, grid: { display: false }, border: { color: CHART.axis }, ticks: { maxRotation: 0, autoSkipPadding: 16 } },
          y: { stacked: true, beginAtZero: true, grid: { color: CHART.grid }, border: { display: false }, ticks: { precision: 0 }, title: { display: true, text: "events" } },
        },
      },
    });
  }

  function renderProgramsChart(programs) {
    const canvas = document.getElementById("chart-programs");
    if (!programs.length) {
      canvas.replaceWith(el("p", { class: "py-20 text-center text-ink-2" }, "No Prefetch data in this package."));
      return;
    }
    new Chart(canvas, {
      type: "bar",
      data: {
        labels: programs.map((p) => p.name),
        datasets: [{ label: "Run count", data: programs.map((p) => p.runCount), backgroundColor: SOURCE_COLOR.Prefetch, borderRadius: 4, borderSkipped: "start", maxBarThickness: 16 }],
      },
      options: {
        indexAxis: "y",
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false }, // jedna seria - legenda zbedna
          tooltip: {
            backgroundColor: "#0b0f14", borderColor: CHART.axis, borderWidth: 1, padding: 10,
            callbacks: {
              label: (ctx) => ` ${fmtNumber(ctx.parsed.x)} runs`,
              afterLabel: (ctx) => {
                const p = programs[ctx.dataIndex];
                return [`Risk: ${p.level}`, p.path].filter(Boolean);
              },
            },
          },
        },
        scales: {
          x: { beginAtZero: true, grid: { color: CHART.grid }, border: { display: false }, ticks: { precision: 0 } },
          y: { grid: { display: false }, border: { color: CHART.axis }, ticks: { color: CHART.ink } },
        },
      },
    });
  }

  // ------------------------------------------------------------ ustalenia

  function renderFindings(findings, counts) {
    const countBox = clear(document.getElementById("finding-counts"));
    for (const level of ["High", "Medium", "Low"]) {
      const badge = levelBadge(level);
      badge.append(` ${counts[level] || 0}`);
      countBox.append(badge);
    }

    const box = clear(document.getElementById("findings"));
    if (!findings.length) {
      box.append(el("p", { class: "text-ink-2" }, "No suspicious items were flagged by the heuristics."));
      return;
    }
    for (const f of findings.slice(0, 60)) {
      box.append(el("article", { class: `finding finding-${f.level}` }, [
        el("div", { class: "flex flex-wrap items-center gap-2" }, [
          levelBadge(f.level),
          el("span", { class: "badge badge-muted" }, [el("span", { class: "chip-dot", style: `background:${SOURCE_COLOR[f.source] || "#9aa7b4"}` }), f.source]),
          el("span", { class: "text-xs text-ink-2 tabular-nums" }, `score ${f.score}`),
          f.time ? el("span", { class: "ml-auto text-xs text-ink-2 tabular-nums" }, fmtTime(f.time) + " UTC") : null,
        ]),
        el("h3", { class: "mt-2 break-all font-medium" }, f.title || "(unnamed)"),
        f.detail ? el("code", { class: "mt-2 block max-h-24 overflow-auto break-all rounded bg-page/70 p-2 font-mono text-xs text-ink-2" }, f.detail) : null,
        el("ul", { class: "mt-2 list-inside list-disc space-y-0.5 text-sm text-ink-2" }, (f.reasons || []).map((r) => el("li", null, r))),
      ]));
    }
    if (findings.length > 60) box.append(el("p", { class: "text-sm text-ink-2" }, `…and ${findings.length - 60} more (see Artifacts tables).`));
  }

  // ------------------------------------------------------------ os czasu

  const timelineState = { events: [], filtered: [], page: 1, sources: new Set(SOURCES.map((s) => s.key)) };

  function setupTimeline(events) {
    timelineState.events = events;
    const chips = clear(document.getElementById("source-chips"));
    for (const s of SOURCES) {
      const count = events.filter((e) => e.src === s.key).length;
      const chip = el("button", { type: "button", class: "chip", "aria-pressed": "true" }, [
        el("span", { class: "chip-dot", style: `background:${s.color}` }), `${s.key} `, el("span", { class: "tabular-nums text-ink-2" }, fmtNumber(count)),
      ]);
      chip.addEventListener("click", () => {
        const on = chip.getAttribute("aria-pressed") === "true";
        chip.setAttribute("aria-pressed", on ? "false" : "true");
        chip.classList.toggle("opacity-50", on);
        if (on) timelineState.sources.delete(s.key); else timelineState.sources.add(s.key);
        applyTimelineFilters();
      });
      chips.append(chip);
    }
    for (const id of ["timeline-search", "timeline-from", "timeline-to", "only-risky"]) {
      document.getElementById(id).addEventListener("input", applyTimelineFilters);
    }
    applyTimelineFilters();
  }

  function applyTimelineFilters() {
    const query = document.getElementById("timeline-search").value.trim().toLowerCase();
    const from = document.getElementById("timeline-from").value;
    const to = document.getElementById("timeline-to").value;
    const onlyRisky = document.getElementById("only-risky").checked;
    timelineState.filtered = timelineState.events.filter((e) =>
      timelineState.sources.has(e.src) &&
      (!from || e.t.slice(0, 10) >= from) &&
      (!to || e.t.slice(0, 10) <= to) &&
      (!onlyRisky || (e.level && e.level !== "Info")) &&
      (!query || `${e.kind} ${e.title} ${e.detail}`.toLowerCase().includes(query)));
    timelineState.page = 1;
    renderTimelinePage();
  }

  function renderTimelinePage() {
    const state = paginate(timelineState.filtered, timelineState.page, 50);
    const body = clear(document.getElementById("timeline-body"));
    for (const e of state.slice) {
      body.append(el("tr", null, [
        el("td", { class: "whitespace-nowrap tabular-nums text-ink-2" }, fmtTime(e.t)),
        el("td", null, el("span", { class: "inline-flex items-center gap-2" }, [el("span", { class: "chip-dot", style: `background:${SOURCE_COLOR[e.src]}` }), e.src])),
        el("td", { class: "whitespace-nowrap" }, [e.kind, e.level && e.level !== "Info" ? el("span", { class: "ml-2" }, levelBadge(e.level)) : null]),
        el("td", { class: "cell-wrap font-medium" }, e.title),
        el("td", { class: "cell-wrap text-ink-2" }, e.detail),
      ]));
    }
    if (!state.slice.length) body.append(el("tr", null, el("td", { colspan: "5", class: "py-8 text-center text-ink-2" }, "No events match the filters.")));
    document.getElementById("timeline-count").textContent = `${fmtNumber(timelineState.filtered.length)} of ${fmtNumber(timelineState.events.length)} events`;
    renderPager(document.getElementById("timeline-pager"), state, (p) => { timelineState.page = p; renderTimelinePage(); });
  }

  // ------------------------------------------------------------ artefakty

  const artifactState = { name: null, rows: [], filtered: [], page: 1, cache: {} };

  function cellValue(value) {
    if (value === null || value === undefined || value === "") return "";
    if (Array.isArray(value)) return value.map((v) => (typeof v === "object" ? JSON.stringify(v) : String(v))).join("; ");
    if (typeof value === "object") return JSON.stringify(value);
    return String(value);
  }

  function setupArtifacts(artifacts) {
    const tabs = clear(document.getElementById("artifact-tabs"));
    const list = artifacts.filter((a) => a && a.name);
    if (!list.length) {
      tabs.append(el("p", { class: "py-3 text-ink-2" }, "This package lists no artifacts."));
      return;
    }
    for (const a of list) {
      const tab = el("button", { type: "button", class: "tab", role: "tab", "aria-selected": "false", dataset: { name: a.name } },
        [ARTIFACT_LABELS[a.name] || a.name, el("span", { class: "ml-1.5 text-xs text-ink-2 tabular-nums" }, fmtNumber(a.records))]);
      tab.addEventListener("click", () => loadArtifact(a.name));
      tabs.append(tab);
    }
    document.getElementById("artifact-search").addEventListener("input", () => { artifactState.page = 1; filterArtifact(); });
    loadArtifact(list[0].name);
  }

  async function loadArtifact(name) {
    document.querySelectorAll("#artifact-tabs .tab").forEach((t) => t.setAttribute("aria-selected", String(t.dataset.name === name)));
    artifactState.name = name;
    try {
      if (!artifactState.cache[name]) artifactState.cache[name] = await api(`/api/cases/${caseId}/artifacts/${name}`);
      artifactState.rows = artifactState.cache[name];
    } catch (err) {
      artifactState.rows = [];
      toast(`Cannot load ${name}: ${err.message}`, true);
    }
    artifactState.page = 1;
    filterArtifact();
  }

  function filterArtifact() {
    const query = document.getElementById("artifact-search").value.trim().toLowerCase();
    artifactState.filtered = query ? artifactState.rows.filter((r) => JSON.stringify(r).toLowerCase().includes(query)) : artifactState.rows;
    renderArtifactPage();
  }

  // "LastConnectedUtc" -> "Last connected (UTC)", "RiskLevel" -> "Risk level"
  function columnLabel(key) {
    const utc = /Utc$/.test(key);
    const words = key.replace(/Utc$/, "").replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2");
    const label = words.charAt(0) + words.slice(1).toLowerCase();
    return utc ? `${label} (UTC)` : label;
  }

  function isTimeColumn(key) {
    return /Utc$/.test(key);
  }

  function renderArtifactPage() {
    const table = document.getElementById("artifact-table");
    const head = clear(table.querySelector("thead"));
    const body = clear(table.querySelector("tbody"));
    const rows = artifactState.rows;
    const columns = COLUMNS[artifactState.name] || (rows[0] ? Object.keys(rows[0]).slice(0, 10) : []);

    head.append(el("tr", null, columns.map((c) => el("th", { class: "whitespace-nowrap" }, columnLabel(c)))));
    const state = paginate(artifactState.filtered, artifactState.page, 50);
    for (const row of state.slice) {
      body.append(el("tr", null, columns.map((c) => {
        if (c === "RiskLevel") return el("td", null, levelBadge(row[c] || "Info"));
        if (isTimeColumn(c) && typeof row[c] === "string") {
          return el("td", { class: "whitespace-nowrap tabular-nums text-ink-2" }, fmtTime(row[c]));
        }
        const text = isTimeColumn(c) && Array.isArray(row[c]) ? row[c].map(fmtTime).join("\n") : cellValue(row[c]);
        const shown = text.length > 300 ? text.slice(0, 300) + "…" : text;
        return el("td", { class: "cell-wrap", title: text.length > 300 ? text : null }, shown);
      })));
    }
    if (!state.slice.length) body.append(el("tr", null, el("td", { colspan: String(Math.max(columns.length, 1)), class: "py-8 text-center text-ink-2" }, "No rows.")));
    document.getElementById("artifact-count").textContent = `${fmtNumber(artifactState.filtered.length)} of ${fmtNumber(rows.length)} rows`;
    renderPager(document.getElementById("artifact-pager"), state, (p) => { artifactState.page = p; renderArtifactPage(); });
  }

  // ------------------------------------------------------------ informacje o zbieraniu

  function renderInfo(container, pairs) {
    clear(container);
    for (const [label, value] of pairs) {
      container.append(el("dt", null, label), el("dd", null, value === null || value === undefined || value === "" ? "—" : String(value)));
    }
  }

  function renderCollection(c) {
    renderInfo(document.getElementById("case-info"), [
      ["Case ID", c.caseId], ["Examiner", c.examiner], ["Host", c.host], ["OS", [c.os, c.osBuild].filter(Boolean).join(" · build ")],
      ["Time zone", c.timeZone], ["Collected (UTC)", fmtTime(c.startedUtc)], ["Duration", c.durationSec != null ? `${c.durationSec} s` : null],
      ["Administrator", c.isAdministrator === true ? "yes" : c.isAdministrator === false ? "NO - limited collection" : null],
      ["PowerShell", c.powerShell], ["Tool version", c.toolVersion],
    ]);
    const icons = { Success: ["✔", "badge badge-ok"], Partial: ["▲", "badge badge-warning"], Failed: ["✖", "badge badge-critical"], Skipped: ["–", "badge badge-muted"] };
    const body = clear(document.getElementById("steps-body"));
    for (const s of c.steps || []) {
      const [icon, cls] = icons[s.Status] || icons.Skipped;
      const warnings = [].concat(s.Warnings || []);
      body.append(el("tr", null, [
        el("td", { class: "font-medium" }, s.Name),
        el("td", null, el("span", { class: cls }, `${icon} ${s.Status}`)),
        el("td", { class: "text-right tabular-nums" }, fmtNumber(s.Records)),
        el("td", { class: "text-right tabular-nums text-ink-2" }, `${fmtNumber(s.DurationMs)} ms`),
        el("td", { class: "cell-wrap text-xs text-ink-2" }, s.Error || warnings.join(" · ")),
      ]));
    }
  }

  function renderIntegrity(v) {
    renderInfo(document.getElementById("integrity-info"), [
      ["Verdict", v.verdict], ["Signer", v.signer], ["Thumbprint", v.thumbprint], ["Signed (UTC)", fmtTime(v.signingTimeUtc)],
      ["Trust", v.trust], ["Archive hash", v.archiveHash], ["Package SHA-256", v.packageSha256],
    ]);
    const list = clear(document.getElementById("integrity-problems"));
    if (v.signatureError) list.append(el("li", { class: "text-[#ff8a8a]" }, `✖ ${v.signatureError}`));
    for (const p of v.problems || []) list.append(el("li", { class: "text-status-warning" }, `▲ ${p}`));
    if (!list.childNodes.length) list.append(el("li", { class: "text-status-good" }, "✔ No integrity problems detected."));
  }

  // ------------------------------------------------------------ start

  async function main() {
    try {
      const [summary, timeline] = await Promise.all([api(`/api/cases/${caseId}/summary`), api(`/api/cases/${caseId}/timeline`)]);
      renderVerdict(summary.verification);
      renderKpis(summary.kpis, summary.findingCounts);
      renderActivityChart(timeline, summary.case.startedUtc);
      renderProgramsChart(summary.topPrograms);
      renderFindings(summary.findings, summary.findingCounts);
      setupTimeline(timeline);
      setupArtifacts(summary.case.artifacts || []);
      renderCollection(summary.case);
      renderIntegrity(summary.verification);
    } catch (err) {
      toast(`Cannot load case: ${err.message}`, true);
    }
  }

  main();
})();
