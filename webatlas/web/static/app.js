/* WebAtlas console.
   Security note: everything shown here can come from crawled websites, so text is always set with
   textContent / createElement - never innerHTML - and links only accept http(s) addresses. */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const POLL_MS = 900;
  const PAGE_SIZE = 200;

  const PRESETS = {
    quick: { max_depth: 1, max_pages: 25, max_minutes: 3, max_doc_checks: 200 },
    standard: { max_depth: 2, max_pages: 100, max_minutes: 10, max_doc_checks: 1000 },
    deep: { max_depth: 3, max_pages: 500, max_minutes: 30, max_doc_checks: 5000 },
  };
  // Limits that can be switched off with their "No limit" box (sent to the server as null).
  const LIFTABLE = ["max_depth", "max_pages", "max_minutes", "max_doc_checks"];
  const NUMBER_FIELDS = ["max_depth", "max_pages", "max_minutes", "max_doc_checks", "per_host_delay", "concurrency"];
  const BOOL_FIELDS = ["use_sitemaps", "include_subdomains", "include_offsite_documents", "download_documents",
    "render_js", "respect_robots", "passive_scan", "recon", "self_heal"];
  // How each document was confirmed (see webatlas/detect.py).
  const DETECTED = {
    "content-type": "Content type",
    "content-disposition": "Download name",
    "magic-bytes": "File signature",
    "extension": "File extension",
    "extension-unverified": "Not confirmed",
  };
  const DETECTED_HELP = {
    "content-type": "The server's Content-Type header says it's this kind of file.",
    "content-disposition": "The server sent it as a download with this file name.",
    "magic-bytes": "The first bytes of the file match this format, whatever the link says.",
    "extension": "The server gave no useful type, so the file extension was used.",
    "extension-unverified": "Listed from its link only: the limit on files to confirm was reached.",
  };
  const TYPE_GROUPS = {
    pdf: "pdf", doc: "word", docx: "word", odt: "word", rtf: "word", txt: "word", "office-legacy": "word",
    xls: "sheet", xlsx: "sheet", ods: "sheet", csv: "sheet",
    ppt: "slides", pptx: "slides", odp: "slides",
    zip: "archive", rar: "archive", "7z": "archive", epub: "archive",
  };
  const TYPE_LABEL = { "office-legacy": "OFFICE" };

  /* ---------------------------------------------------------------- state */

  let info = { render_available: false, defaults: {} };
  let aiInfo = { available: false };
  let scan = null;          // current scan state
  let pollTimer = 0;
  let pollToken = 0;
  let renderQueued = false;
  const atlas = new window.Atlas($("atlas"), {
    tooltip: $("tooltip"),
    onSelectPage: (url) => setPageFilter(url),
    onSelectDocument: (doc) => focusDocument(doc),
  });

  function newScanState(id) {
    return {
      id, target: "", status: "", summary: {}, maxPages: 0,
      documents: [], pages: [], issues: [], events: [],
      cursors: { events: 0, documents: 0, pages: 0, issues: 0, findings: 0 },
      filter: { q: "", types: new Set(), page: null }, docLimit: PAGE_SIZE, pageLimit: PAGE_SIZE,
      typeCounts: new Map(),   // kept up to date as documents arrive, instead of recounting
      findings: [], findingLimit: PAGE_SIZE, sevFilter: new Set(), analysis: {},
      ai: {}, asking: false,
      revealSecrets: false, revealedRows: new Set(),
      security: [], securityCounts: {}, active: {}, securitySig: "",
      recon: [], reconCounts: {}, osint: {}, reconSig: "",
    };
  }

  /* ---------------------------------------------------------------- helpers */

  async function api(path, opts = {}) {
    const init = { headers: {}, ...opts };
    if (opts.body !== undefined) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(opts.body);
    }
    let res;
    try {
      res = await fetch(path, init);
    } catch (e) {
      throw new Error("Can't reach the WebAtlas server. Is it still running?");
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  }

  function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else node.setAttribute(k, v === true ? "" : v);
    }
    for (const c of children) if (c !== null && c !== undefined) node.append(c);
    return node;
  }

  function safeUrl(u) {
    try { const p = new URL(u); return p.protocol === "http:" || p.protocol === "https:" ? p.href : null; }
    catch (e) { return null; }
  }

  function link(url, text, cls) {
    const href = safeUrl(url);
    if (!href) return el("span", { class: cls, text });
    return el("a", { class: cls, href, title: url, target: "_blank", rel: "noopener noreferrer", text });
  }

  function hostOf(u) { try { return new URL(u).hostname.replace(/^www\./, ""); } catch (e) { return u; } }
  function shortPath(u) {
    try {
      const p = new URL(u);
      const rootHost = scan ? hostOf(scan.target) : "";
      const prefix = p.hostname.replace(/^www\./, "") === rootHost ? "" : p.hostname;
      return prefix + (p.pathname + p.search || "/");
    } catch (e) { return u; }
  }

  function duration(sec) {
    sec = Math.round(sec || 0);
    if (sec < 60) return `${sec}s`;
    const m = Math.floor(sec / 60), s = sec % 60;
    return m < 60 ? `${m}m ${String(s).padStart(2, "0")}s` : `${Math.floor(m / 60)}h ${m % 60}m`;
  }

  function ago(iso) {
    const t = Date.parse(iso);
    if (!t) return "";
    const s = (Date.now() - t) / 1000;
    if (s < 60) return "just now";
    if (s < 3600) return `${Math.floor(s / 60)} min ago`;
    if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
    return new Date(t).toLocaleDateString(undefined, { day: "numeric", month: "short" });
  }

  function fmt(n) { return (n || 0).toLocaleString(); }

  let toastTimer = 0;
  function toast(msg) {
    const t = $("toast");
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.hidden = true; }, 5000);
  }

  function store(key, value) { try { localStorage.setItem(key, JSON.stringify(value)); } catch (e) { /* private mode */ } }
  function load(key) { try { return JSON.parse(localStorage.getItem(key)); } catch (e) { return null; } }

  /* ---------------------------------------------------------------- settings */

  function lifted(f) { return LIFTABLE.includes(f) && $(`${f}_off`).checked; }

  function readSettings() {
    const v = (id) => $(id).value;
    const s = {};
    for (const f of NUMBER_FIELDS) {
      if (lifted(f)) { s[f] = null; continue; }
      const n = Number(v(f));
      if (v(f) !== "" && Number.isFinite(n)) s[f] = n;
    }
    for (const f of BOOL_FIELDS) s[f] = $(f).checked;
    const out = { ...s, max_duration: s.max_minutes === null ? null : (s.max_minutes || 10) * 60 };
    delete out.max_minutes;
    return out;
  }

  function syncLimitInputs() {
    for (const f of LIFTABLE) $(f).disabled = lifted(f);
    const s = readSettings();
    const warn = [];
    if (s.max_depth === null || s.max_pages === null) {
      warn.push("Without a depth or page limit, a large site can mean thousands of pages and hours of crawling.");
    }
    if (s.max_duration === null) warn.push("With no time limit, the scan runs until it's finished or you stop it.");
    if (s.max_doc_checks === null) warn.push("Every file is confirmed with its own request, which slows big scans.");
    if (warn.length) warn.push("Requests stay polite, and Stop keeps everything found so far.");
    $("limitWarning").textContent = warn.join(" ");
    $("limitWarning").hidden = warn.length === 0;
  }

  function applyPreset(name) {
    const p = PRESETS[name];
    if (!p) return;
    for (const [k, v] of Object.entries(p)) $(k).value = v;
    for (const f of LIFTABLE) $(`${f}_off`).checked = false;
    syncLimitInputs();
    updatePresetSummary();
  }

  function updatePresetSummary() {
    const s = readSettings();
    const depth = s.max_depth === null ? "Follows every link on the site" :
      s.max_depth === 0 ? "Reads only the start pages" :
      `Follows links ${s.max_depth} ${s.max_depth === 1 ? "step" : "steps"} deep`;
    const pages = s.max_pages === null ? "reads every page it finds" : `reads up to ${fmt(s.max_pages)} pages`;
    const time = s.max_duration === null ? "runs until it's done or you stop it" :
      `stops after ${Math.round(s.max_duration / 60)} minutes`;
    $("presetSummary").textContent = `${depth}, ${pages}, ${time}.`;
  }

  function saveSettings() {
    const preset = document.querySelector("input[name=preset]:checked").value;
    const values = {};
    for (const f of NUMBER_FIELDS) values[f] = $(f).value;
    for (const f of BOOL_FIELDS) values[f] = $(f).checked;
    const off = LIFTABLE.filter(lifted);
    store("webatlas.settings", { preset, values, off });
  }

  function initSettings() {
    const d = info.defaults || {};
    $("per_host_delay").value = d.per_host_delay ?? 0.5;
    $("concurrency").value = d.concurrency ?? 4;
    for (const f of BOOL_FIELDS) $(f).checked = !!d[f];
    applyPreset("standard");

    const saved = load("webatlas.settings");
    if (saved && saved.values) {
      for (const f of NUMBER_FIELDS) if (saved.values[f] !== undefined && saved.values[f] !== "") $(f).value = saved.values[f];
      for (const f of BOOL_FIELDS) if (typeof saved.values[f] === "boolean") $(f).checked = saved.values[f];
      const radio = document.querySelector(`input[name=preset][value="${saved.preset}"]`);
      if (radio) radio.checked = true;
      for (const f of LIFTABLE) $(`${f}_off`).checked = Array.isArray(saved.off) && saved.off.includes(f);
    }
    syncLimitInputs();
    if (!info.render_available) {
      $("render_js").checked = false;
      $("render_js").disabled = true;
      const t = $("renderToggle");
      t.classList.add("unavailable");
      t.title = 'Install it with: pip install "webatlas[render]" && playwright install chromium';
      t.querySelector("span").textContent = "Use a browser for JavaScript pages (not installed)";
    }
    updatePresetSummary();

    document.querySelectorAll("input[name=preset]").forEach((r) => r.addEventListener("change", () => {
      if (r.value !== "custom") applyPreset(r.value);
      saveSettings();
    }));
    for (const f of LIFTABLE) {
      $(`${f}_off`).addEventListener("change", () => {
        document.querySelector("input[name=preset][value=custom]").checked = true;
        syncLimitInputs();
        updatePresetSummary();
        saveSettings();
        if (!$(`${f}_off`).checked) $(f).focus();
      });
    }
    for (const f of [...NUMBER_FIELDS, ...BOOL_FIELDS]) {
      $(f).addEventListener("input", () => {
        if (NUMBER_FIELDS.includes(f) && f in PRESETS.standard) {
          document.querySelector("input[name=preset][value=custom]").checked = true;
        }
        updatePresetSummary();
        saveSettings();
      });
    }
    $("settingsToggle").addEventListener("click", () => {
      const open = $("settings").hidden;
      $("settings").hidden = !open;
      $("settingsToggle").setAttribute("aria-expanded", String(open));
      $("settingsToggle").textContent = open ? "Hide settings" : "Adjust settings";
    });
  }

  /* ---------------------------------------------------------------- start / sections */

  function formError(msg) { $("formError").textContent = msg || ""; }

  function currentUrl() {
    const url = $("urlInput").value.trim();
    if (!url) { formError("Enter a website address to scan."); $("urlInput").focus(); return null; }
    formError("");
    return url;
  }

  async function startScan(seeds) {
    const url = currentUrl();
    if (!url) return;
    const btn = $("startBtn");
    btn.disabled = true;
    try {
      const { id } = await api("/api/scans", { method: "POST", body: { url, seeds: seeds || [], settings: readSettings() } });
      $("sectionsPanel").hidden = true;
      location.hash = `#/scan/${id}`;
      refreshHistory();
    } catch (e) {
      formError(e.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function chooseSections() {
    const url = currentUrl();
    if (!url) return;
    const btn = $("sectionsBtn");
    btn.disabled = true;
    btn.textContent = "Reading homepage…";
    try {
      const data = await api("/api/discover", { method: "POST", body: { url } });
      const list = $("sectionsList");
      list.replaceChildren();
      for (const s of data.sections) {
        const id = "sec-" + list.children.length;
        list.append(el("li", {}, el("label", { for: id },
          el("input", { type: "checkbox", id, value: s, checked: true }), el("span", { text: shortPathFor(s, data.url) }))));
      }
      const n = data.sections.length;
      $("sectionsNote").textContent = n
        ? `The homepage links to ${n} ${n === 1 ? "page" : "pages"} on this site` +
          (data.documents.length ? ` and ${data.documents.length} ${data.documents.length === 1 ? "file" : "files"}.` : ".") +
          " The scan starts from the ones you keep selected."
        : "The homepage has no links to other pages on this site. Start a normal scan instead; the sitemap may still list pages.";
      $("sectionsStart").disabled = n === 0;
      $("sectionsPanel").hidden = false;
      $("sectionsTitle").focus();
    } catch (e) {
      formError(e.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "Choose sections…";
    }
  }

  function shortPathFor(u, root) {
    try {
      const p = new URL(u), r = new URL(root);
      return (p.hostname === r.hostname ? "" : p.hostname) + p.pathname + p.search;
    } catch (e) { return u; }
  }

  /* ---------------------------------------------------------------- routing */

  function route() {
    const m = location.hash.match(/^#\/scan\/([a-f0-9]{6,32})$/);
    if (m) openScan(m[1]); else showIdle();
  }

  function stopPolling() { clearTimeout(pollTimer); pollToken += 1; }

  function showIdle() {
    stopPolling();
    scan = null;
    atlas.reset(null);
    $("scanHead").hidden = true;
    $("stats").hidden = true;
    $("progress").hidden = true;
    $("stoppedNote").hidden = true;
    $("mapNote").hidden = true;
    $("results").hidden = true;
    $("atlasEmpty").hidden = false;
    $("atlasCaption").hidden = true;
    document.querySelector(".panes").classList.add("idle");
    markHistory(null);
    document.title = "WebAtlas";
  }

  function openScan(id) {
    stopPolling();
    scan = newScanState(id);
    atlas.reset(null);
    for (const k of ["docRows", "pageRows", "issueRows", "findingRows", "activity", "typeChips", "sevSummary"])
      $(k).replaceChildren();
    $("sevSummary").dataset.key = "";
    $("docSearch").value = "";
    setPageFilter(null, false);
    $("scanHead").hidden = false;
    $("stats").hidden = false;
    $("results").hidden = false;
    $("atlasEmpty").hidden = true;
    $("atlasCaption").hidden = false;
    document.querySelector(".panes").classList.remove("idle");
    $("exportCsv").href = `/api/scans/${id}/export?format=csv`;
    $("exportJson").href = `/api/scans/${id}/export?format=json`;
    resetDelete();
    markHistory(id);
    poll(pollToken);
  }

  /* ---------------------------------------------------------------- polling */

  async function poll(token) {
    if (!scan || token !== pollToken) return;
    const c = scan.cursors;
    let data;
    try {
      data = await api(`/api/scans/${scan.id}?events=${c.events}&documents=${c.documents}&pages=${c.pages}&issues=${c.issues}&findings=${c.findings}`);
    } catch (e) {
      if (token !== pollToken) return;
      if (/No scan/.test(e.message)) { toast("That scan no longer exists."); location.hash = "#/"; return; }
      toast(e.message);
      pollTimer = setTimeout(() => poll(token), POLL_MS * 3);
      return;
    }
    if (token !== pollToken) return;

    const first = !scan.target;
    scan.target = data.target;
    scan.maxPages = data.max_pages;
    scan.summary = data.summary || {};
    if (first) atlas.reset(data.target);

    scan.pages.push(...data.pages);
    scan.documents.push(...data.documents);
    scan.issues.push(...data.issues);
    scan.findings.push(...(data.findings || []));
    scan.analysis = data.analysis || {};
    scan.ai = data.ai || {};
    scan.indexable = data.indexable;
    // Security findings are deduplicated and low-volume, so the snapshot sends the whole set.
    scan.security = data.security || [];
    scan.securityCounts = data.security_counts || {};
    scan.active = data.active || {};
    scan.recon = data.recon || [];
    scan.reconCounts = data.recon_counts || {};
    scan.osint = data.osint || {};
    scan.diagnosis = data.diagnosis || null;
    renderDiagnosis();
    for (const d of data.documents) scan.typeCounts.set(d.doc_type, (scan.typeCounts.get(d.doc_type) || 0) + 1);
    scan.events.push(...data.events);
    if (scan.events.length > 1500) scan.events.splice(0, scan.events.length - 1500);
    // Document/page/issue/finding cursors are the id of the last row received (ids are global,
    // not per-scan), so the next poll asks for rows newer than that. Events are a count.
    if (data.pages.length) c.pages = data.pages[data.pages.length - 1].id;
    if (data.documents.length) c.documents = data.documents[data.documents.length - 1].id;
    if (data.issues.length) c.issues = data.issues[data.issues.length - 1].id;
    if (data.findings && data.findings.length) c.findings = data.findings[data.findings.length - 1].id;
    c.events = data.events_total;

    atlas.addPages(data.pages);
    atlas.addDocuments(data.documents);
    const statusChanged = scan.status !== data.status;
    scan.status = data.status;
    renderHeader(data);
    if (data.events.length) appendActivity(data.events);
    // Only rebuild the tables that actually received new rows.
    const analysisRunning = scan.analysis.running || scan.analysis.status === "running";
    const analysisChanged = scan.prevAnalysisStatus !== scan.analysis.status;
    scan.prevAnalysisStatus = scan.analysis.status;
    const aiRunning = scan.ai.running || scan.ai.status === "running";
    const aiChanged = scan.prevAiStatus !== scan.ai.status;
    scan.prevAiStatus = scan.ai.status;
    const osintRunning = scan.osint.running || scan.osint.status === "running";
    const osintChanged = scan.prevOsintStatus !== scan.osint.status;
    scan.prevOsintStatus = scan.osint.status;
    const activeRunning = scan.active.running || scan.active.status === "running";
    const activeChanged = scan.prevActiveStatus !== scan.active.status;
    scan.prevActiveStatus = scan.active.status;
    const changed = [];
    if (data.documents.length || first) changed.push("documents");
    if (data.pages.length || first) changed.push("pages");
    if (data.issues.length || first) changed.push("issues");
    if ((data.findings && data.findings.length) || first || analysisChanged) changed.push("findings");
    if (first || aiChanged) changed.push("ask");
    // Security/recon are resent whole each poll; only re-render when the set (or any
    // occurrence count) actually changed, so a long scan doesn't churn the DOM.
    const secSig = listSignature(data.security);
    const recSig = listSignature(data.recon);
    if (secSig !== scan.securitySig || first || activeChanged) { scan.securitySig = secSig; changed.push("security"); }
    if (recSig !== scan.reconSig || first || osintChanged) { scan.reconSig = recSig; changed.push("recon"); }
    if (statusChanged) changed.push("documents", "pages", "issues");   // empty-state wording depends on status
    if (changed.length) scheduleRender(changed);

    if (data.status === "running" || analysisRunning || aiRunning || osintRunning || activeRunning) {
      pollTimer = setTimeout(() => poll(token), POLL_MS);
    }
    if (statusChanged && !first && data.status !== "running") {
      refreshHistory();
      const found = `${fmt(scan.documents.length)} ${scan.documents.length === 1 ? "document" : "documents"} found`;
      toast(data.status === "error" ? "The scan failed." :
        data.status === "stopped" ? `Scan stopped: ${found}.` : `Scan finished: ${found}.`);
    }
    if (analysisChanged && !analysisRunning && scan.analysis.status === "done") {
      refreshHistory();
      toast(`Analysis finished: ${fmt(scan.analysis.findings || 0)} findings in ${fmt(scan.analysis.analyzed || 0)} documents.`);
    }
    if (aiChanged && !aiRunning && scan.ai.status === "done") {
      const how = scan.ai.embed_kind === "model" ? "a model" : "the offline embedder";
      toast(`AI index ready: ${fmt(scan.ai.chunks || 0)} passages from ${fmt(scan.ai.indexed || 0)} documents (${how}).`);
    }
    if (osintChanged && !osintRunning && scan.osint.status === "done") {
      const subs = scan.reconCounts.subdomain || 0, wb = scan.reconCounts.wayback || 0;
      toast(`OSINT lookup finished: ${fmt(subs)} subdomains, ${fmt(wb)} archived URLs.`);
    }
    if (activeChanged && !activeRunning && scan.active.status === "done") {
      const n = scan.security.filter((f) => f.source === "active").length;
      toast(n ? `Active probe found ${fmt(n)} exposed path${n === 1 ? "" : "s"}.` : "Active probe found no exposed paths.");
    }
  }

  /* ---------------------------------------------------------------- header + stats */

  const STATUS_TEXT = { running: "Scanning", done: "Finished", stopped: "Stopped", error: "Failed",
    interrupted: "Interrupted (server restarted)" };

  function renderHeader(data) {
    const s = scan.summary;
    $("scanHost").textContent = hostOf(scan.target);
    document.title = `${hostOf(scan.target)} – WebAtlas`;
    const st = $("scanStatus");
    st.className = `status ${scan.status}`;
    st.textContent = STATUS_TEXT[scan.status] || scan.status;
    const started = new Date(data.started_at);
    $("scanWhen").textContent = isNaN(started) ? "" :
      `Started ${started.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}`;

    $("statDocs").textContent = fmt(scan.documents.length);
    $("statPages").textContent = fmt(scan.pages.length);
    $("statPagesOf").textContent = scan.maxPages ? ` / ${fmt(scan.maxPages)}` : "";
    $("statIssues").textContent = fmt(scan.issues.length);
    $("statRequests").textContent = fmt(s.requests);
    $("statTime").textContent = duration(s.elapsed);

    const running = scan.status === "running";
    $("progress").hidden = !running;
    $("progress").classList.toggle("open-ended", running && !scan.maxPages);
    if (running && scan.maxPages) {
      $("progressBar").style.width = `${Math.min(100, (scan.pages.length / scan.maxPages) * 100)}%`;
    }
    const mapNote = $("mapNote");
    mapNote.hidden = !atlas.truncated;
    if (atlas.truncated) {
      mapNote.textContent = `The map shows the first ${fmt(window.Atlas.MAX_MAP_PAGES)} pages and ` +
        `${fmt(window.Atlas.MAX_MAP_DOCS)} documents to stay fast. The tables and exports include everything.`;
    }
    const stop = $("stopBtn");
    stop.hidden = !running;
    if (!running) { stop.disabled = false; stop.textContent = "Stop scan"; }
    const analysisRunning = scan.analysis.running || scan.analysis.status === "running";
    $("deleteBtn").hidden = running || analysisRunning;
    const resume = $("resumeBtn");
    resume.hidden = !data.resumable || analysisRunning;
    if (data.resumable) { resume.disabled = false; resume.textContent = "Resume scan"; }

    const analyze = $("analyzeBtn");
    analyze.hidden = !data.analyzable || analysisRunning;
    if (!analyze.hidden) {
      analyze.disabled = false;
      analyze.textContent = scan.analysis.status === "done" || scan.analysis.status === "stopped"
        ? "Re-analyze documents" : "Analyze documents";
    }
    const stopAnalyze = $("stopAnalyzeBtn");
    stopAnalyze.hidden = !analysisRunning;
    if (analysisRunning) { stopAnalyze.disabled = false; stopAnalyze.textContent = "Stop analysis"; }
    $("countFindings").textContent = fmt(scan.analysis.findings || scan.findings.length);

    const aiRunning = scan.ai.running || scan.ai.status === "running";
    const index = $("indexBtn");
    index.hidden = !scan.indexable || analysisRunning || aiRunning;
    if (!index.hidden) {
      index.disabled = false;
      index.textContent = scan.ai.status === "done" ? "Rebuild AI index" : "Build AI index";
    }
    const stopIndex = $("stopIndexBtn");
    stopIndex.hidden = !aiRunning;
    if (aiRunning) { stopIndex.disabled = false; stopIndex.textContent = "Stop indexing"; }
    $("deleteBtn").hidden = running || analysisRunning || aiRunning;

    const note = $("stoppedNote");
    note.classList.toggle("error", scan.status === "error");
    if (scan.status === "error") {
      note.textContent = `The scan failed: ${data.error || "unknown error"}.`;
      note.hidden = false;
    } else if (scan.status === "interrupted") {
      note.textContent = "The server stopped while this scan was running. Everything it had found is saved below — " +
        "click Resume scan to continue from where it left off.";
      note.hidden = false;
    } else if (s.stopped_early && !running) {
      const why = s.stopped_early === "stopped by user" ? "You stopped this scan" :
        `This scan stopped early because the ${s.stopped_early.replace(/ reached$/, "")} was reached`;
      note.textContent = `${why}. The results below are everything it found up to that point.`;
      note.hidden = false;
    } else {
      note.hidden = true;
    }
    $("countDocs").textContent = fmt(scan.documents.length);
    $("countPages").textContent = fmt(scan.pages.length);
    $("countIssues").textContent = fmt(scan.issues.length);
  }

  /* ---------------------------------------------------------------- tables */

  const ALL_PARTS = ["documents", "pages", "issues", "findings"];
  const pendingParts = new Set();
  function scheduleRender(parts = ALL_PARTS) {
    for (const p of parts) pendingParts.add(p);
    if (renderQueued) return;
    renderQueued = true;
    requestAnimationFrame(() => {
      renderQueued = false;
      if (!scan) { pendingParts.clear(); return; }
      if (pendingParts.has("documents")) { renderChips(); renderDocuments(); }
      if (pendingParts.has("pages")) renderPages();
      if (pendingParts.has("issues")) renderIssues();
      if (pendingParts.has("findings")) renderFindings();
      if (pendingParts.has("ask")) renderAsk();
      if (pendingParts.has("security")) renderSecurity();
      if (pendingParts.has("recon")) renderRecon();
      pendingParts.clear();
    });
  }

  function typeBadge(t) {
    const group = TYPE_GROUPS[t] || "other";
    return el("span", { class: `type t-${group}`, text: TYPE_LABEL[t] || (t || "?").toUpperCase() });
  }

  function renderChips() {
    const wrap = $("typeChips");
    const sorted = [...scan.typeCounts.entries()].sort((a, b) => b[1] - a[1]);
    const key = sorted.map(([t, n]) => `${t}:${n}`).join(",") + "|" + [...scan.filter.types].join(",");
    if (wrap.dataset.key === key) return;
    wrap.dataset.key = key;
    wrap.replaceChildren(...sorted.map(([t, n]) => {
      const b = el("button", { type: "button", class: "chip", "aria-pressed": String(scan.filter.types.has(t)),
        text: `${TYPE_LABEL[t] || t.toUpperCase()} ${fmt(n)}` });
      b.addEventListener("click", () => {
        if (scan.filter.types.has(t)) scan.filter.types.delete(t); else scan.filter.types.add(t);
        scan.docLimit = PAGE_SIZE;
        scheduleRender(["documents"]);
      });
      return b;
    }));
  }

  function filteredDocuments() {
    const { q, types, page } = scan.filter;
    const needle = q.toLowerCase();
    return scan.documents.filter((d) =>
      (!types.size || types.has(d.doc_type)) &&
      (!page || d.source_page === page) &&
      (!needle || (d.title || "").toLowerCase().includes(needle) || (d.final_url || "").toLowerCase().includes(needle)));
  }

  function renderDocuments() {
    const rows = filteredDocuments();
    const shown = rows.slice(0, scan.docLimit);
    $("docRows").replaceChildren(...shown.map((d) => {
      const tr = el("tr", { "data-url": d.final_url },
        el("td", {}, typeBadge(d.doc_type)),
        el("td", {}, el("div", { class: "cell-title", text: d.title || "Untitled" }),
          link(d.final_url, shortPath(d.final_url), "cell-url")),
        el("td", {}, d.source_page ? link(d.source_page, shortPath(d.source_page), "cell-src")
          : el("span", { class: "cell-muted", text: "Sitemap" })),
        el("td", { class: d.detected_by === "extension-unverified" ? "cell-muted unverified" : "cell-muted",
          title: DETECTED_HELP[d.detected_by] || "", text: DETECTED[d.detected_by] || d.detected_by }));
      tr.addEventListener("click", (e) => {
        if (e.target.closest("a")) return;
        atlas.select(d.source_page || null);
      });
      return tr;
    }));
    const empty = $("docEmpty");
    if (!scan.documents.length) {
      empty.textContent = scan.status === "running" ? "No documents yet. They appear here as they're found."
        : scan.status === "stopped" ? "The scan was stopped before it found any documents."
        : "This scan found no documents. Try a deeper scan, or check the Issues tab for pages that failed.";
    } else if (!rows.length) {
      empty.textContent = "No documents match these filters.";
    } else {
      empty.textContent = "";
    }
    const more = $("docMore");
    more.hidden = rows.length <= shown.length;
    more.textContent = `Show more (${fmt(rows.length - shown.length)} left)`;
  }

  function renderPages() {
    const shown = scan.pages.slice(0, scan.pageLimit);
    $("pageRows").replaceChildren(...shown.map((p) => {
      const tr = el("tr", {},
        el("td", {}, el("div", { class: "cell-title", text: p.title || shortPath(p.url) }),
          link(p.url, shortPath(p.url), "cell-url")),
        el("td", {}, el("span", { class: "depth-pill", text: String(p.depth) })),
        el("td", { class: "num", text: fmt(p.links_found) }),
        el("td", { class: "num" }, String(p.documents_found),
          p.rendered ? el("span", { class: "page-flag", text: "rendered", title: "Read with a browser" }) : null));
      tr.addEventListener("click", (e) => {
        if (e.target.closest("a")) return;
        setPageFilter(p.url);
        atlas.select(p.url);
        selectTab("documents");
      });
      return tr;
    }));
    $("pageEmpty").textContent = scan.pages.length ? "" :
      scan.status === "running" ? "Reading the first pages…" : "No pages could be read.";
    const more = $("pageMore");
    more.hidden = scan.pages.length <= shown.length;
    more.textContent = `Show more (${fmt(scan.pages.length - shown.length)} left)`;
  }

  function renderIssues() {
    const shown = scan.issues.slice(0, 1000);
    $("issueRows").replaceChildren(...shown.map((i) => el("tr", {},
      el("td", {}, link(i.url, shortPath(i.url), "cell-url")),
      el("td", {}, i.reason, el("span", { class: "issue-kind",
        text: i.kind === "robots" ? "Skipped on purpose" : "Couldn't use this address" })))));
    $("issueEmpty").textContent = scan.issues.length ? "" : "No problems so far.";
  }

  const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
  const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };

  function renderFindings() {
    const a = scan.analysis || {};
    const sev = a.severity || {};
    // Severity summary chips (also act as filters).
    const present = SEV_ORDER.filter((s) => (sev[s] || 0) > 0);
    const summary = $("sevSummary");
    const key = present.map((s) => `${s}:${sev[s]}`).join(",") + "|" + [...scan.sevFilter].join(",");
    if (summary.dataset.key !== key) {
      summary.dataset.key = key;
      summary.replaceChildren(...present.map((s) => {
        const b = el("button", { type: "button", class: "sev-chip", "aria-pressed": String(scan.sevFilter.has(s)) },
          el("span", { class: `dotsev sev-${s}` }), document.createTextNode(`${SEV_LABEL[s]} ${fmt(sev[s])}`));
        b.addEventListener("click", () => {
          if (scan.sevFilter.has(s)) scan.sevFilter.delete(s); else scan.sevFilter.add(s);
          scan.findingLimit = PAGE_SIZE;
          scheduleRender(["findings"]);
        });
        return b;
      }));
    }

    // Analysis status note.
    const note = $("analysisNote");
    const running = a.running || a.status === "running";
    note.classList.toggle("running", running);
    if (running) note.textContent = `Analysing documents… ${fmt(a.analyzed || 0)} done, ${fmt(a.findings || 0)} findings so far.`;
    else if (a.status === "done") note.textContent = `Analysed ${fmt(a.analyzed || 0)} documents.`;
    else if (a.status === "stopped") note.textContent = `Analysis stopped after ${fmt(a.analyzed || 0)} documents.`;
    else if (a.status === "error") note.textContent = `Analysis failed: ${a.error || "unknown error"}.`;
    else note.textContent = "";

    // Most severe first (a hard-coded secret shouldn't sit below sixty "author name" notes);
    // within a severity, keep the order they were found in.
    const rows = (scan.sevFilter.size
      ? scan.findings.filter((f) => scan.sevFilter.has(f.severity))
      : [...scan.findings]).sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity));
    // A global reveal/hide toggle, shown only when there are secrets to reveal.
    const anySecret = scan.findings.some((f) => f.secret);
    const revealBtn = $("revealSecretsBtn");
    revealBtn.hidden = !anySecret;
    revealBtn.setAttribute("aria-pressed", String(scan.revealSecrets));
    revealBtn.textContent = scan.revealSecrets ? "Hide secrets" : "Reveal secrets";

    const shown = rows.slice(0, scan.findingLimit);
    $("findingRows").replaceChildren(...shown.map((f) => {
      const detailCell = el("td", {});
      if (f.secret) {
        const revealed = scan.revealSecrets || scan.revealedRows.has(f.id);
        detailCell.append(
          el("span", { class: "finding-detail" + (revealed ? " revealed" : ""),
            text: revealed ? f.secret : f.detail }));
        const toggle = el("button", { type: "button", class: "reveal-one",
          "aria-label": revealed ? "Hide value" : "Reveal value", text: revealed ? "Hide" : "Reveal" });
        toggle.addEventListener("click", () => {
          if (scan.revealedRows.has(f.id)) scan.revealedRows.delete(f.id);
          else scan.revealedRows.add(f.id);
          scheduleRender(["findings"]);
        });
        detailCell.append(toggle);
      } else {
        detailCell.append(el("span", { class: "finding-detail", text: f.detail }));
      }
      return el("tr", {},
        el("td", {}, el("span", { class: `sev-badge sev-${f.severity}`, text: SEV_LABEL[f.severity] || f.severity })),
        el("td", {}, el("div", { class: "cell-title", text: f.title }),
          f.count > 1 ? el("span", { class: "finding-count", text: `${f.count}×` }) : null),
        el("td", {}, link(f.url, shortPath(f.url), "cell-url")),
        detailCell);
    }));

    const empty = $("findingEmpty");
    if (!scan.findings.length) {
      empty.textContent = running ? "Analysing… findings appear here as documents are checked."
        : a.status === "done" || a.status === "stopped"
          ? "No leaks found in the documents analysed. That's a good result."
          : "Click “Analyze documents” to download the files found and check them for leaked "
            + "metadata, internal paths, emails and secrets.";
    } else if (!rows.length) {
      empty.textContent = "No findings match this severity filter.";
    } else {
      empty.textContent = "";
    }
    const more = $("findingMore");
    more.hidden = rows.length <= shown.length;
    more.textContent = `Show more (${fmt(rows.length - shown.length)} left)`;
  }

  /* --------------------------------------------------------- passive security */

  function renderSecurity() {
    const counts = scan.securityCounts || {};
    const items = scan.security || [];
    $("countSecurity").textContent = fmt(items.length);

    const present = SEV_ORDER.filter((s) => (counts[s] || 0) > 0);
    const summary = $("secSummary");
    summary.replaceChildren(...present.map((s) =>
      el("span", { class: "sev-chip static" },
        el("span", { class: `dotsev sev-${s}` }), document.createTextNode(`${SEV_LABEL[s]} ${fmt(counts[s])}`))));

    const running = scan.status === "running";
    const note = $("securityNote");
    note.classList.toggle("running", running);
    if (running) note.textContent = "Checking each page's headers and content as it's crawled…";
    else if (items.length) note.textContent = "Passive checks only — no extra requests were sent to the site.";
    else note.textContent = "";

    const ordered = [...items].sort((a, b) =>
      SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity) || a.rule.localeCompare(b.rule));
    $("securityRows").replaceChildren(...ordered.map((f) => el("tr", {},
      el("td", {}, el("span", { class: `sev-badge sev-${f.severity}`, text: SEV_LABEL[f.severity] || f.severity })),
      el("td", {}, el("div", { class: "cell-title", text: f.title }),
        f.source === "active" ? el("span", { class: "src-tag", text: "active" }) : null,
        f.count > 1 ? el("span", { class: "finding-count", text: `${fmt(f.count)}×` }) : null),
      el("td", {}, f.example_url ? link(f.example_url, f.host || shortPath(f.example_url), "cell-url")
        : document.createTextNode(f.host || "")),
      el("td", {}, el("span", { class: "finding-detail prose", text: f.detail })))));

    const empty = $("securityEmpty");
    if (!items.length) {
      empty.textContent = running ? "Passive security checks run as pages are crawled."
        : "No passive security issues found in the pages crawled.";
    } else {
      empty.textContent = "";
    }
    renderActiveControls();
  }

  function renderActiveControls() {
    const active = scan.active || {};
    const activeRunning = active.running || active.status === "running";
    const confirm = $("activeConfirm");
    const btn = $("activeBtn"), stop = $("activeStopBtn"), status = $("activeStatus");
    btn.hidden = activeRunning;
    btn.disabled = !confirm.checked || scan.status === "running";
    stop.hidden = !activeRunning;
    status.classList.toggle("error", active.status === "error");
    if (activeRunning) status.textContent = "Probing for sensitive paths…";
    else if (active.status === "error") status.textContent = active.error || "failed";
    else if (active.status === "done") {
      const n = scan.security.filter((f) => f.source === "active").length;
      status.textContent = n ? `Found ${fmt(n)} exposed path${n === 1 ? "" : "s"}.` : "No exposed paths found.";
    } else status.textContent = "";
  }

  /* --------------------------------------------------------- passive recon */

  const RECON_LABEL = { tech: "Technology", endpoint: "Endpoint", subdomain: "Subdomain", wayback: "Archived URL" };
  const RECON_ORDER = ["tech", "endpoint", "subdomain", "wayback"];

  function renderRecon() {
    const items = scan.recon || [];
    const counts = scan.reconCounts || {};
    $("countRecon").textContent = fmt(items.length);

    const present = RECON_ORDER.filter((k) => (counts[k] || 0) > 0);
    $("reconSummary").replaceChildren(...present.map((k) =>
      el("span", { class: "sev-chip static" }, document.createTextNode(`${RECON_LABEL[k] || k}: ${fmt(counts[k])}`))));

    const running = scan.status === "running";
    const osint = scan.osint || {};
    const osintRunning = osint.running || osint.status === "running";
    const osintBtn = $("osintBtn"), osintStop = $("osintStopBtn");
    // OSINT queries external services (crt.sh, the Wayback Machine), so it's an explicit, opt-in action.
    osintBtn.hidden = running || osintRunning;
    if (!osintBtn.hidden) {
      osintBtn.disabled = false;
      osintBtn.textContent = osint.status === "done" ? "Refresh subdomains & archived URLs"
        : "Find subdomains & archived URLs";
    }
    osintStop.hidden = !osintRunning;

    const note = $("reconNote");
    note.classList.toggle("running", running || osintRunning);
    note.classList.toggle("error", osint.status === "error");
    if (osintRunning) note.textContent = "Querying certificate transparency (crt.sh) and the Wayback Machine…";
    else if (osint.status === "error") note.textContent = `OSINT lookup: ${osint.error || "failed"}`;
    else if (running) note.textContent = "Fingerprinting technologies and collecting endpoints as pages are crawled…";
    else if (items.length) note.textContent = "Passive recon from crawled pages; OSINT adds subdomains and archived URLs from public sources.";
    else note.textContent = "";

    const ordered = [...items].sort((a, b) =>
      RECON_ORDER.indexOf(a.kind) - RECON_ORDER.indexOf(b.kind) || b.count - a.count || a.name.localeCompare(b.name));
    $("reconRows").replaceChildren(...ordered.map((it) => el("tr", {},
      el("td", {}, el("span", { class: "recon-kind", text: RECON_LABEL[it.kind] || it.kind })),
      el("td", {}, it.kind === "endpoint" && it.example_url
        ? link(new URL(it.name, it.example_url).href, it.name, "cell-url")
        : el("span", { class: "cell-title", text: it.name }),
        it.count > 1 ? el("span", { class: "finding-count", text: `${fmt(it.count)}×` }) : null),
      el("td", {}, el("span", { class: "recon-cat", text: it.category || "" })),
      el("td", {}, el("span", { class: "finding-detail prose", text: it.detail || "" })))));

    $("reconEmpty").textContent = items.length ? ""
      : (running ? "Recon runs as pages are crawled." : "No technologies or endpoints detected in the pages crawled.");
  }

  function renderDiagnosis() {
    const banner = $("diagnosisBanner");
    const d = scan && scan.diagnosis;
    banner.hidden = !d;
    if (d) {
      $("diagnosisDetail").textContent = d.detail || "This crawl came back nearly empty.";
      $("diagnosisSuggestion").textContent = d.suggestion || "";
    }
  }

  async function onRunActive() {
    if (!$("activeConfirm").checked) return;
    const b = $("activeBtn");
    b.disabled = true;
    const id = scan.id;
    try {
      await api(`/api/scans/${id}/active`, { method: "POST", body: { confirm: true } });
      openScan(id);
    } catch (err) {
      toast(err.message);
      b.disabled = false;
    }
  }

  async function onStopActive() {
    const b = $("activeStopBtn");
    b.disabled = true;
    try { await api(`/api/scans/${scan.id}/active/stop`, { method: "POST", body: {} }); }
    catch (err) { toast(err.message); b.disabled = false; }
  }

  async function onRunOsint() {
    const b = $("osintBtn");
    b.disabled = true;
    b.textContent = "Starting…";
    const id = scan.id;
    try {
      await api(`/api/scans/${id}/osint`, { method: "POST", body: {} });
      openScan(id);   // re-open so polling follows the OSINT job
    } catch (err) {
      toast(err.message);
      b.disabled = false;
    }
  }

  async function onStopOsint() {
    const b = $("osintStopBtn");
    b.disabled = true;
    try { await api(`/api/scans/${scan.id}/osint/stop`, { method: "POST", body: {} }); }
    catch (err) { toast(err.message); b.disabled = false; }
  }

  /* ---------------------------------------------------------------- ask AI */

  function renderAsk() {
    const ai = scan.ai || {};
    const st = $("askStatus");
    const running = ai.running || ai.status === "running";
    const ready = ai.status === "done";
    st.className = "ask-status" + (running ? " running" : "") + (ai.status === "error" ? " error" : "");

    const modelLine = aiInfo.available
      ? `Model: ${aiInfo.model} at ${aiInfo.url}.`
      : "No answering model is configured, so answers fall back to passage search. "
        + "Start Ollama or set WEBATLAS_LLM_URL for generated answers.";

    if (running) {
      st.textContent = `Building the AI index… ${fmt(ai.indexed || 0)} documents, ${fmt(ai.chunks || 0)} passages so far.`;
    } else if (ai.status === "error") {
      st.textContent = `Indexing failed: ${ai.error || "unknown error"}.`;
    } else if (ready) {
      const how = ai.embed_kind === "model" ? "an embedding model" : "the built-in offline embedder";
      st.textContent = `Indexed ${fmt(ai.chunks || 0)} passages from ${fmt(ai.indexed || 0)} documents using ${how}. ${modelLine}`;
    } else if (scan.indexable) {
      st.textContent = `Build the AI index to ask questions about these documents. ${modelLine}`;
    } else {
      st.textContent = "Analyze the documents first — the AI index is built from their text.";
    }

    const input = $("askInput"), btn = $("askBtn");
    input.disabled = !ready || scan.asking;
    btn.disabled = !ready || scan.asking;
    input.placeholder = ready ? "Ask a question about these documents…"
      : "Build the AI index to ask questions";
  }

  async function onAsk(e) {
    e.preventDefault();
    if (!scan || scan.ai.status !== "done") return;
    const input = $("askInput");
    const question = input.value.trim();
    if (!question) return;
    scan.asking = true;
    renderAsk();
    const answer = $("askAnswer"), textEl = $("askText"), cites = $("askCitations");
    answer.hidden = false;
    textEl.textContent = "Thinking…";
    cites.replaceChildren();
    $("askCiteTitle").hidden = true;
    try {
      const res = await api(`/api/scans/${scan.id}/ask`, { method: "POST", body: { question } });
      textEl.textContent = res.answer || "";
      const list = res.citations || [];
      $("askCiteTitle").hidden = list.length === 0;
      cites.replaceChildren(...list.map((c, i) => el("li", {},
        el("span", { class: "cite-num", text: `[${i + 1}]` }),
        link(c.url, c.title || shortPath(c.url), "cite-link"),
        el("span", { class: "cite-score", text: `match ${(c.score * 100).toFixed(0)}%` }),
        el("p", { class: "cite-snippet", text: c.snippet }))));
    } catch (err) {
      textEl.textContent = "";
      toast(err.message);
    } finally {
      scan.asking = false;
      renderAsk();
    }
  }

  async function onBuildIndex() {
    const b = $("indexBtn");
    b.disabled = true;
    b.textContent = "Starting…";
    const id = scan.id;
    try {
      await api(`/api/scans/${id}/index`, { method: "POST", body: {} });
      selectTab("ask");
      openScan(id);            // re-open so polling follows the indexing job
    } catch (err) {
      toast(err.message);
      b.disabled = false;
      b.textContent = "Build AI index";
    }
  }

  async function onStopIndex() {
    const b = $("stopIndexBtn");
    b.disabled = true;
    b.textContent = "Stopping…";
    try { await api(`/api/scans/${scan.id}/index/stop`, { method: "POST", body: {} }); }
    catch (err) { toast(err.message); b.disabled = false; b.textContent = "Stop indexing"; }
  }

  function eventText(e) {
    switch (e.type) {
      case "page": return `Read ${shortPath(e.url)} (${e.links} links, ${e.documents} files)`;
      case "document": return `Found ${(e.doc_type || "file").toUpperCase()}: ${e.title}`;
      case "failure": return `Couldn't use ${shortPath(e.url)}: ${e.reason}`;
      case "skipped": return `Skipped ${shortPath(e.url)} because robots.txt disallows it`;
      case "info": return e.message.charAt(0).toUpperCase() + e.message.slice(1);
      case "done": return `Finished: ${e.pages} pages, ${e.documents} documents`;
      case "analysis_finding": return `${shortPath(e.url)}: ${e.count} finding${e.count === 1 ? "" : "s"} (${e.top})`;
      case "analysis_skip": return `Couldn't analyse ${shortPath(e.url)}: ${e.reason}`;
      case "analysis_done": return `Analysis ${e.status}: ${e.findings} findings in ${e.analyzed} documents`;
      default: return e.type;
    }
  }

  function appendActivity(events) {
    const list = $("activity");
    const frag = document.createDocumentFragment();
    for (const e of events) {
      frag.prepend(el("li", { class: `k-${e.type}` }, el("time", { text: duration(e.t) }), el("span", { text: eventText(e) })));
    }
    list.prepend(frag);
    while (list.children.length > 800) list.lastElementChild.remove();
  }

  function setPageFilter(url, rerender = true) {
    if (!scan) return;
    scan.filter.page = url || null;
    $("pageFilterNote").hidden = !url;
    if (url) $("pageFilterName").textContent = shortPath(url);
    scan.docLimit = PAGE_SIZE;
    if (url) selectTab("documents");
    if (rerender) scheduleRender(["documents"]);
  }

  function focusDocument(doc) {
    selectTab("documents");
    $("docSearch").value = doc.title || doc.final_url;
    scan.filter.q = $("docSearch").value;
    scheduleRender(["documents"]);
  }

  /* ---------------------------------------------------------------- tabs */

  const TABS = ["documents", "pages", "findings", "security", "recon", "ask", "issues", "activity"];
  function selectTab(name, focus = false) {
    for (const t of TABS) {
      const tab = $(`tab-${t}`), on = t === name;
      tab.setAttribute("aria-selected", String(on));
      tab.tabIndex = on ? 0 : -1;
      $(`panel-${t}`).hidden = !on;
      if (on && focus) tab.focus();
      if (on) tab.scrollIntoView({ block: "nearest", inline: "nearest" });
    }
  }

  // When the tab strip is wider than its pane, fade the edge that has more tabs behind it.
  function syncTabOverflow() {
    const bar = document.querySelector(".tabs");
    if (!bar) return;
    bar.classList.toggle("more-left", bar.scrollLeft > 2);
    bar.classList.toggle("more-right", bar.scrollLeft + bar.clientWidth < bar.scrollWidth - 2);
  }

  function initTabs() {
    const bar = document.querySelector(".tabs");
    bar.addEventListener("scroll", syncTabOverflow, { passive: true });
    if ("ResizeObserver" in window) {
      // Watch the strip and each tab: a count growing ("Findings 71") changes the overflow too.
      const ro = new ResizeObserver(syncTabOverflow);
      ro.observe(bar);
      TABS.forEach((t) => ro.observe($(`tab-${t}`)));
    }
    TABS.forEach((t, i) => {
      const tab = $(`tab-${t}`);
      tab.addEventListener("click", () => selectTab(t));
      tab.addEventListener("keydown", (e) => {
        const dir = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
        if (e.key === "Home") { e.preventDefault(); selectTab(TABS[0], true); }
        else if (e.key === "End") { e.preventDefault(); selectTab(TABS[TABS.length - 1], true); }
        else if (dir) { e.preventDefault(); selectTab(TABS[(i + dir + TABS.length) % TABS.length], true); }
      });
    });
  }

  /* ---------------------------------------------------------------- history */

  async function refreshHistory() {
    let data;
    try { data = await api("/api/scans"); } catch (e) { return; }
    const list = $("history");
    list.replaceChildren(...data.scans.map((s) => {
      const docs = s.summary && s.summary.documents !== undefined ? fmt(s.summary.documents) : "";
      const a = el("a", { href: `#/scan/${s.id}`, title: s.target },
        el("span", { class: `dot ${s.status}`, title: STATUS_TEXT[s.status] || s.status }),
        el("span", { class: "host", text: hostOf(s.target) }),
        el("span", { class: "when", text: s.status === "running" ? "Scanning now" :
          `${ago(s.started_at)}${docs ? `, ${docs} ${s.summary.documents === 1 ? "document" : "documents"}` : ""}` }));
      a.dataset.id = s.id;
      return el("li", {}, a);
    }));
    $("historyEmpty").hidden = data.scans.length > 0;
    markHistory(scan && scan.id);
  }

  function markHistory(id) {
    document.querySelectorAll("#history a").forEach((a) => {
      if (a.dataset.id === id) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    });
  }

  /* ---------------------------------------------------------------- stop / delete */

  let deleteArmed = 0;
  function resetDelete() {
    clearTimeout(deleteArmed);
    deleteArmed = 0;
    const b = $("deleteBtn");
    b.textContent = "Delete";
    b.className = "btn btn-quiet";
  }

  async function onDelete() {
    const b = $("deleteBtn");
    if (!deleteArmed) {
      b.textContent = "Confirm delete";
      b.className = "btn btn-confirm";
      deleteArmed = setTimeout(resetDelete, 4000);
      return;
    }
    resetDelete();
    try {
      await api(`/api/scans/${scan.id}`, { method: "DELETE", body: {} });
      toast("Scan deleted.");
      location.hash = "#/";
      refreshHistory();
    } catch (e) { toast(e.message); }
  }

  async function onStop() {
    const b = $("stopBtn");
    b.disabled = true;
    b.textContent = "Stopping…";
    try { await api(`/api/scans/${scan.id}/stop`, { method: "POST", body: {} }); }
    catch (e) { toast(e.message); b.disabled = false; b.textContent = "Stop scan"; }
  }

  async function onResume() {
    const b = $("resumeBtn");
    b.disabled = true;
    b.textContent = "Resuming…";
    const id = scan.id;
    try {
      await api(`/api/scans/${id}/resume`, { method: "POST", body: {} });
      openScan(id);            // re-open so polling restarts from the live job
      refreshHistory();
    } catch (e) {
      toast(e.message);
      b.disabled = false;
      b.textContent = "Resume scan";
    }
  }

  async function onAnalyze() {
    const b = $("analyzeBtn");
    b.disabled = true;
    b.textContent = "Starting…";
    const id = scan.id;
    try {
      await api(`/api/scans/${id}/analyze`, { method: "POST", body: {} });
      selectTab("findings");
      openScan(id);            // re-open so polling follows the analysis
    } catch (e) {
      toast(e.message);
      b.disabled = false;
      b.textContent = "Analyze documents";
    }
  }

  async function onStopAnalysis() {
    const b = $("stopAnalyzeBtn");
    b.disabled = true;
    b.textContent = "Stopping…";
    try { await api(`/api/scans/${scan.id}/analyze/stop`, { method: "POST", body: {} }); }
    catch (e) { toast(e.message); b.disabled = false; b.textContent = "Stop analysis"; }
  }

  /* ---------------------------------------------------------------- wiring */

  function bind() {
    $("scanForm").addEventListener("submit", (e) => { e.preventDefault(); startScan(); });
    $("sectionsBtn").addEventListener("click", chooseSections);
    $("sectionsStart").addEventListener("click", () => {
      const seeds = [...$("sectionsList").querySelectorAll("input:checked")].map((i) => i.value);
      if (!seeds.length) { formError("Select at least one section, or start a normal scan."); return; }
      startScan(seeds);
    });
    $("sectionsCancel").addEventListener("click", () => { $("sectionsPanel").hidden = true; });
    $("sectionsAll").addEventListener("click", () => $("sectionsList").querySelectorAll("input").forEach((i) => { i.checked = true; }));
    $("sectionsNone").addEventListener("click", () => $("sectionsList").querySelectorAll("input").forEach((i) => { i.checked = false; }));
    $("newScanBtn").addEventListener("click", () => { location.hash = "#/"; $("urlInput").focus(); });
    $("themeToggle").addEventListener("click", toggleTheme);
    $("stopBtn").addEventListener("click", onStop);
    $("resumeBtn").addEventListener("click", onResume);
    $("analyzeBtn").addEventListener("click", onAnalyze);
    $("stopAnalyzeBtn").addEventListener("click", onStopAnalysis);
    $("indexBtn").addEventListener("click", onBuildIndex);
    $("stopIndexBtn").addEventListener("click", onStopIndex);
    $("askForm").addEventListener("submit", onAsk);
    $("deleteBtn").addEventListener("click", onDelete);
    $("zoomIn").addEventListener("click", () => atlas.zoom(1.3));
    $("zoomOut").addEventListener("click", () => atlas.zoom(1 / 1.3));
    $("zoomFit").addEventListener("click", () => atlas.fit());
    $("clearPageFilter").addEventListener("click", () => { atlas.select(null); setPageFilter(null); });
    let searchTimer = 0;
    $("docSearch").addEventListener("input", () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        if (!scan) return;
        scan.filter.q = $("docSearch").value.trim();
        scan.docLimit = PAGE_SIZE;
        scheduleRender(["documents"]);
      }, 150);
    });
    $("docMore").addEventListener("click", () => { scan.docLimit += PAGE_SIZE; scheduleRender(["documents"]); });
    $("pageMore").addEventListener("click", () => { scan.pageLimit += PAGE_SIZE; scheduleRender(["pages"]); });
    $("findingMore").addEventListener("click", () => { scan.findingLimit += PAGE_SIZE; scheduleRender(["findings"]); });
    $("revealSecretsBtn").addEventListener("click", () => {
      scan.revealSecrets = !scan.revealSecrets;
      scan.revealedRows.clear();   // the global toggle takes over from per-row choices
      scheduleRender(["findings"]);
    });
    $("osintBtn").addEventListener("click", onRunOsint);
    $("osintStopBtn").addEventListener("click", onStopOsint);
    $("activeBtn").addEventListener("click", onRunActive);
    $("activeStopBtn").addEventListener("click", onStopActive);
    $("activeConfirm").addEventListener("change", () => {
      if (scan) renderActiveControls();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !$("sectionsPanel").hidden) $("sectionsPanel").hidden = true;
    });
    window.addEventListener("hashchange", route);
    // Keep "x min ago" fresh in the sidebar.
    setInterval(refreshHistory, 60000);
  }

  // A cheap fingerprint of a findings list: which items are there and how often each occurs.
  // (A bare length+sum would miss one finding being swapped for another with the same count.)
  function listSignature(items) {
    return (items || []).map((x) => `${x.rule || x.kind || ""}\u0001${x.host || ""}\u0001${x.title || x.name || ""}\u0001${x.version || ""}` +
      `\u0001${x.severity || ""}\u0001${x.source || ""}\u0001${x.detail || ""}\u0001${x.count || 0}`).join("\u0002");
  }

  const THEME_KEY = "webatlas.theme";
  function currentTheme() {
    return document.documentElement.dataset.theme
      || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  }
  function toggleTheme() {
    const next = currentTheme() === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem(THEME_KEY, next); } catch (e) { /* ignore */ }
    syncThemeToggle();
    atlas.applyTheme();
  }
  function syncThemeToggle() {
    $("themeToggle").setAttribute("aria-pressed", String(currentTheme() === "dark"));
  }

  async function init() {
    try { info = await api("/api/info"); } catch (e) { toast(e.message); }
    try { aiInfo = await api("/api/ai"); } catch (e) { /* AI is optional; panel shows offline mode */ }
    $("version").textContent = info.version ? `v${info.version}` : "";
    if (info.demo_url) {
      // `webatlas demo`: the sample site is served from memory, so say so and pre-fill it.
      $("version").after(el("span", { class: "demo-pill", text: "Demo",
        title: "Scanning a built-in sample site from memory. Nothing leaves this machine." }));
      if (!$("urlInput").value) $("urlInput").value = info.demo_url;
    }
    initSettings();
    initTabs();
    bind();
    // Follow the OS theme while no explicit choice is saved, so the canvas keeps pace.
    matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
      if (!document.documentElement.dataset.theme) { syncThemeToggle(); atlas.applyTheme(); }
    });
    syncThemeToggle();
    await refreshHistory();
    route();
  }

  init();
})();
