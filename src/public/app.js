// ============================================================================
// app.js -- core client application: state, API helper, dashboard,
// Hosted Sites & Proxy Hosts rendering, routing between views, dialogs (create/
// edit/icon/user/account/MFA), and every event listener for those areas. The
// remaining views (Streaming, Redirects, Access Lists, Administration panels)
// live in features.js and are invoked from here via window.renderExtendedViews.
// ============================================================================

// --- Shared DOM shortcut and app state ----------------------------------------
const $ = selector => document.querySelector(selector);
const state = { sites: [], proxies: [], redirects: [], streams: [], accessLists: [], groups: [], backups: [], settings: null, dashboard: null, certificates: null, readiness: null, logs: null, users: [], usersLoaded: false, user: null, config: null, view: "overview", loaded: false, pendingDelete: null, pendingReplace: null, editing: null, iconTarget: null, staleIcons: new Set(), passwordTarget: null, healthTimer: null, viewHealthTimer: null, updateCheckTimer: null, loadedVersion: null, updateAvailable: false, performanceErrorBreakdowns: {}, performanceTopPaths: {}, performancePoints: [], performanceCoords: [], search: { management: "", streaming: "", redirects: "", access: "", certificates: "", users: "", groups: "", apiTokens: "" }, backupStorageTimer: null };
// Generic client-side search filter shared by every list/search toolbar (Hosted/Proxy,
// Streaming, Redirects, Access Lists, Certificates, Users, Groups, API tokens). Matches
// against name-like fields only, per the settled design (no sort, name-only search).
function matchesSearch(term, ...fields) {
  if (!term) return true;
  const needle = term.trim().toLowerCase();
  if (!needle) return true;
  return fields.some(field => String(field ?? "").toLowerCase().includes(needle));
}

// One-time DOM patches: move the Access List field into the create/settings
// forms (features.js owns the Access List data, this file owns these forms).
document.querySelector("#create-form [name=domain]")?.closest("label")?.childNodes[0] && (document.querySelector("#create-form [name=domain]").closest("label").childNodes[0].textContent = "Primary domain ");
if (!document.querySelector("#create-form [name=accessListId]")) { const anchor = document.querySelector("#create-form [name=tls]")?.closest("label"); if (anchor) { const label = document.createElement("label"); label.innerHTML = '<span>Access List <span class="optional">Optional</span></span><select name="accessListId"><option value="">Public — no Access List</option></select><small>Protect this hosted site and all of its domains.</small>'; anchor.before(label); } }
if (!document.querySelector("#settings-access-list")) { const anchor = document.querySelector("#settings-form [name=domain]")?.closest("label"); if (anchor) { const label = document.createElement("label"); label.innerHTML = '<span>Access List <span class="optional">Optional</span></span><select id="settings-access-list" name="settingsAccessListId"><option value="">Public — no Access List</option></select><small>Protect this route and all of its domains.</small>'; anchor.after(label); } }
const proxyAccessLabel = document.querySelector("#proxy-form [name=accessListId]")?.closest("label"); const proxyTlsLabel = document.querySelector("#proxy-form [name=tls]")?.closest("label"); if (proxyAccessLabel && proxyTlsLabel) proxyTlsLabel.before(proxyAccessLabel);
const settingsAccessLabel = document.querySelector("#settings-access-list")?.closest("label"); const settingsTlsLabel = document.querySelector("#settings-form [name=tls]")?.closest("label"); if (settingsAccessLabel && settingsTlsLabel) settingsTlsLabel.before(settingsAccessLabel);
document.querySelector("#settings-advanced [name=accessListId]")?.closest("label")?.remove();

// --- API helper ------------------------------------------------------------------

async function api(url, options = {}) {
  const response = await fetch(url, options);
  if (response.status === 401) { showLogin(); throw new Error("Please sign in again."); }
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    const error = new Error(body.error || "Request failed.");
    if (body.detail) error.detail = body.detail;
    if (body.eventId) error.eventId = body.eventId;
    throw error;
  }
  return response.status === 204 ? null : response.json();
}

// Shared error presentation: friendly text always; a "Details" affordance opens the
// raw-detail popup only when the error actually carries that data (a gateway-validation
// failure does, a plain client-side check does not).
function showError(selector, error) {
  const el = typeof selector === "string" ? $(selector) : selector;
  if (!el) return;
  el.innerHTML = "";
  el.append(document.createTextNode(error?.message || String(error)));
  if (error?.detail) {
    const button = document.createElement("button");
    button.type = "button"; button.className = "error-detail-link"; button.textContent = "Details";
    button.addEventListener("click", event => { event.preventDefault(); openErrorDetail(error); });
    el.append(" ", button);
  }
}
function openErrorDetail(error) {
  $("#error-detail-text").textContent = error?.detail || error?.message || "No further detail is available.";
  $("#error-detail-dialog").showModal();
}

// --- Login/dashboard shell, toast, and small formatting helpers ------------------
function showLogin(message = "") { state.user = null; state.users = []; state.usersLoaded = false; state.view = "overview"; const form = $("#login-form"); form.reset(); form.elements.username.value = ""; form.elements.password.value = ""; $("#login").classList.remove("hidden"); $("#dashboard").classList.add("hidden"); $("#login-error").textContent = message; $("#mfa-login-form").reset(); $("#mfa-login-form").classList.add("hidden"); $("#login-form").classList.remove("hidden"); $("#mfa-login-error").textContent = ""; setTimeout(() => form.elements.username.focus(), 0); }
function showDashboard() { $("#login").classList.add("hidden"); $("#dashboard").classList.remove("hidden"); }
let toastHideTimer = null, toastPopoverTimer = null;
function toast(message, type = "success") {
  const el = $("#toast");
  const error = message instanceof Error ? message : null;
  el.innerHTML = "";
  el.append(document.createTextNode(error ? error.message : message));
  if (error?.detail) {
    const button = document.createElement("button");
    button.type = "button"; button.className = "error-detail-link"; button.textContent = "Details";
    button.addEventListener("click", event => { event.preventDefault(); openErrorDetail(error); });
    el.append(" ", button);
    type = "error";
  }
  el.classList.toggle("toast-error", type === "error");
  // Promote the toast into the top layer (same layer an open <dialog> uses) via the Popover
  // API. Without this, a toast fired while a modal dialog is open (e.g. the Certificate
  // detail popout's "Recheck now") renders BEHIND that dialog's own top-layer stacking and
  // gets visually blurred by its `::backdrop{backdrop-filter:blur(5px)}` — no z-index can fix
  // that, since z-index only orders elements within the same layer.
  clearTimeout(toastPopoverTimer);
  try { el.showPopover?.(); } catch { /* Popover API unsupported: falls back to prior in-flow behavior. */ }
  el.classList.add("show");
  clearTimeout(toastHideTimer);
  toastHideTimer = setTimeout(() => {
    el.classList.remove("show");
    toastPopoverTimer = setTimeout(() => { try { el.hidePopover?.(); } catch { /* already closed */ } }, 250);
  }, 2800);
}
function escapeHtml(value) { const el = document.createElement("div"); el.textContent = value ?? ""; return el.innerHTML; }
function publicUrl(item) { return item.domain ? `${item.tls === "http" ? "http" : "https"}://${item.domain}` : `${location.protocol}//${location.hostname}:${item.port}`; }

function formatBytes(value) {
  if (!Number.isFinite(value)) return "Unavailable";
  if (value < 1024) return `${value} B`;
  const units = ["KB", "MB", "GB", "TB"]; let size = value / 1024, unit = units[0];
  for (let index = 1; size >= 1024 && index < units.length; index++) { size /= 1024; unit = units[index]; }
  return `${size >= 10 ? size.toFixed(0) : size.toFixed(1)} ${unit}`;
}

function formatDuration(seconds) {
  if (!Number.isFinite(seconds)) return "Unavailable";
  const days = Math.floor(seconds / 86400), hours = Math.floor(seconds % 86400 / 3600), minutes = Math.floor(seconds % 3600 / 60);
  if (days) return `${days}d ${hours}h`; if (hours) return `${hours}h ${minutes}m`; return `${minutes}m`;
}

function formatTime(value) {
  if (!value) return "Just now";
  const date = new Date(value); return Number.isNaN(date.getTime()) ? "Recently" : date.toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}

function formatRelativeTime(value) {
  if (!value) return "Just now";
  const date = new Date(value); if (Number.isNaN(date.getTime())) return "Recently";
  const seconds = Math.round((Date.now() - date.getTime()) / 1000);
  if (seconds < 45) return "Just now";
  if (seconds < 90) return "1 minute ago";
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes} minutes ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours} hour${hours === 1 ? "" : "s"} ago`;
  const days = Math.round(hours / 24);
  if (days < 7) return `${days} day${days === 1 ? "" : "s"} ago`;
  return formatTime(value);
}

function certificateStatusLabel(status) { return ({ healthy:"Healthy", warning:"Renewal due soon", critical:"Renewal required urgently", expired:"Expired", pending:"Awaiting Caddy / ACME certificate", mismatch:"Certificate does not cover this domain" }[status] || String(status || "Unknown")).replaceAll("-", " "); }
function parseHeaderLines(value) { return String(value || "").split("\n").map(line => { const index = line.indexOf(":"); return index > 0 ? { name:line.slice(0,index).trim(), value:line.slice(index+1).trim() } : null; }).filter(Boolean); }
function monitoringChecked(form, kind) { const scope = kind === "proxy" ? "#settings-advanced" : "#settings-hosted-advanced"; return Boolean(form.querySelector(`${scope} [name="healthEnabled"]`)?.checked); }

// event.submitter is null on implicit form submission (e.g. pressing Enter in a field instead of
// clicking the button), which previously crashed every save handler below on `button.disabled = true`
// and silently dropped the whole save. Fall back to the form's actual submit button.
function resolveSubmitter(event) { return event.submitter || event.target.querySelector('button:not([type="button"])'); }
function scopedValue(form, scope, name, fallback = "") { return form.querySelector(`${scope} [name="${name}"]`)?.value || fallback; }

// #settings-form reuses field names (healthEnabled, healthPath, accessListId, compression, etc.) between the
// hidden site-scoped (#settings-hosted-advanced) and proxy-scoped (#settings-advanced) sections. form.elements.NAME
// resolves to a RadioNodeList when a name is duplicated, and assigning .value/.checked to a RadioNodeList of
// non-radio inputs silently does nothing — so every one of these fields must be read/written through its scope.
function setScoped(form, scope, name, value) { const el = form.querySelector(`${scope} [name="${name}"]`); if (!el) return; if (el.type === "checkbox") el.checked = Boolean(value); else el.value = value; }

// advancedFormBody -- reads the scoped or unscoped "advanced options" fields off
// a create/edit form and merges them into the outgoing request body.
function advancedFormBody(form, body, scoped) {
  // scoped = { scope, formEl } — pass this when `form` came from a shared form (like #settings-form) where
  // field names collide with another section, so every ambiguous field is read from its own scope instead of
  // trusting the unscoped FormData value (which can silently pick up the other section's field).
  const read = (name, fallback = "") => scoped ? scopedValue(scoped.formEl, scoped.scope, name, fallback) : (form.get(name) || fallback);
  const checked = (name) => scoped ? Boolean(scoped.formEl.querySelector(`${scoped.scope} [name="${name}"]`)?.checked) : form.has(name);
  body.domains = String(form.get("domainsText") || "").split(/[\n,]+/).map(value => value.trim()).filter(Boolean);
  body.hsts = form.has("hsts"); body.hstsSubdomains = checked("hstsSubdomains"); body.healthEnabled = checked("healthEnabled"); body.upstreamTlsInsecure = checked("upstreamTlsInsecure");
  body.accessListId = read("accessListId", body.accessListId || "");
  body.requestHeaders = parseHeaderLines(read("requestHeadersText")); body.responseHeaders = parseHeaderLines(read("responseHeadersText")); body.compression = read("compression", "automatic"); body.customConfig = read("customConfig");
  body.locations = String(form.get("customLocationsText") || "").split("\n").map(line => { const [path, target, behavior] = line.split("|").map(value => value.trim()); return path && target ? { path, target, stripPrefix:behavior.toLowerCase() === "strip" } : null; }).filter(Boolean);
  body.upstreams = String(form.get("upstreamsText") || "").split("\n").map(value => value.trim()).filter(Boolean); body.lbPolicy = read("lbPolicy", "random");
  body.healthPath = read("healthPath", "/"); body.healthMethod = read("healthMethod", "GET"); body.healthExpected = read("healthExpected", "200-499"); body.healthTimeoutSeconds = Number(read("healthTimeoutSeconds", "4")); body.healthRetries = Number(read("healthRetries", "0"));
  delete body.requestHeadersText; delete body.responseHeadersText; delete body.customLocationsText;
  return body;
}

// --- Proxy/Hosted settings dialog: submit handler ---------------------------------
// Single capture-path for monitoring settings: unchecked checkboxes must be sent as false.
document.addEventListener("submit", async event => {
  if (event.target?.id !== "settings-form" || !state.editing) return;
  event.preventDefault(); event.stopImmediatePropagation();
  const form = new FormData(event.target), button = resolveSubmitter(event);
  const certificate = form.get("certificateFile"), privateKey = form.get("privateKeyFile");
  let body = Object.fromEntries(form); delete body.certificateFile; delete body.privateKeyFile;
  if (state.editing.kind === "proxy") { body = advancedFormBody(form, body, { scope: "#settings-advanced", formEl: event.target }); body.accessListId = String(form.get("settingsAccessListId") || ""); delete body.settingsAccessListId; }
  else { const scope = "#settings-hosted-advanced"; body = { name: body.name, domain: body.domain, domains: String(form.get("domainsText") || "").split(/[\n,]+/).map(value => value.trim()).filter(Boolean), tls: body.tls, hsts: form.has("hsts"), accessListId: scopedValue(event.target, scope, "accessListId"), healthEnabled: monitoringChecked(event.target, "site"), healthPath: scopedValue(event.target, scope, "healthPath", "/"), healthMethod: scopedValue(event.target, scope, "healthMethod", "GET"), healthExpected: scopedValue(event.target, scope, "healthExpected", "200-499"), healthTimeoutSeconds: Number(scopedValue(event.target, scope, "healthTimeoutSeconds", "4")), healthRetries: Number(scopedValue(event.target, scope, "healthRetries", "0")), compression: scopedValue(event.target, scope, "compression", "automatic"), requestHeaders: parseHeaderLines(scopedValue(event.target, scope, "requestHeadersText")), responseHeaders: parseHeaderLines(scopedValue(event.target, scope, "responseHeadersText")), hstsSubdomains: event.target.querySelector(`${scope} [name="hstsSubdomains"]`)?.checked === true, customConfig: scopedValue(event.target, scope, "customConfig"), spaMode: event.target.querySelector(`${scope} [name="spaMode"]`)?.checked === true, keepDirectPortOpen: event.target.querySelector(`${scope} [name="keepDirectPortOpen"]`)?.checked === true, custom404: event.target.querySelector(`${scope} [name="custom404"]`)?.checked === true, cachePolicy: scopedValue(event.target, scope, "cachePolicy", "off") }; }
  const uploadCustom = state.editing.kind === "proxy" && body.tls === "custom" && certificate?.size && privateKey?.size;
  if (state.editing.kind === "proxy" && body.tls === "custom" && !uploadCustom) {
    const existing = state.proxies.find(item => item.id === state.editing.id);
    if (!existing?.certificatePath) { $("#settings-error").textContent = "Choose both the certificate and private key for Custom HTTPS."; return; }
  }
  button.disabled = true;
  try {
    const saved = await api(`/api/${state.editing.kind === "proxy" ? "proxies" : "sites"}/${state.editing.id}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    if (uploadCustom) { const files = new FormData(); files.append("certificate", certificate); files.append("privateKey", privateKey); await api(`/api/proxies/${state.editing.id}/certificate`, { method: "POST", body: files }); }
    $("#settings-dialog").close(); await refreshCurrentView(); toast(saved?.custom404Missing ? "Gateway settings applied, but this site has no 404.html, so visitors still see the default 404 page." : "Gateway settings applied.");
  }
  catch (error) { showError("#settings-error", error); }
  finally { button.disabled = false; }
}, true);


// --- Dashboard rendering ----------------------------------------------------------
function healthCopy(group, label) {
  if (!group.total) return "Nothing configured";
  if (group.errors) return `${group.errors} ${group.errors === 1 ? label.replace(/s$/, "") : label} need attention`;
  if (group.running) return `${group.running} running${group.disabled ? ` · ${group.disabled} disabled` : ""}`;
  return `${group.disabled} disabled`;
}

function probeClass(service) { return service.status === "ready" ? "running" : service.status === "error" ? "bad" : service.status === "checking" ? "warning" : "inactive"; }
function probeCopy(service, ready, error, unconfigured = "Not configured") {
  if (service.status === "checking") return "Checking again before reporting a problem";
  if (service.status === "unconfigured") return unconfigured;
  return service.status === "ready" ? ready : error;
}


function renderDashboardJobs(system) { const columns = document.querySelector("#dashboard-view .dashboard-columns"), health = columns?.firstElementChild; if (!columns) return; let panel = document.querySelector("#dashboard-jobs"); if (!panel) { panel = document.createElement("section"); panel.id = "dashboard-jobs"; panel.className = "dashboard-panel dashboard-jobs-panel"; columns.insertBefore(panel, columns.children[1] || null); } if (health && health.parentElement === columns) columns.parentElement.insertBefore(health, columns); panel.innerHTML = `<div class="panel-heading"><div><p class="eyebrow">Operations</p><h2>Scheduled jobs</h2></div></div><div class="dashboard-jobs-list">${(system.jobs || []).map(job => `<div class="dashboard-list-item"><span class="status-dot ${job.enabled ? "running" : "idle"}"></span><span><strong>${escapeHtml(job.name)}</strong><small>${job.enabled ? `Active · ${escapeHtml(job.schedule)}` : "Disabled"}</small></span></div>`).join("")}</div>`; }
// Dashboard tiles share one baseline accent (green) and switch to the existing
// --warning / --danger tokens when the thing they count is actually in trouble --
// the same mechanism the "Needs attention" chip already used.
const TILE_ACCENT_CLASSES = ["accent-green", "accent-blue", "accent-amber", "accent-purple", "accent-warning", "accent-danger"];
function setTileAccent(valueId, level) {
  const tile = $(valueId)?.closest(".metric-card, .metric-chip");
  if (!tile) return;
  tile.classList.remove(...TILE_ACCENT_CLASSES);
  tile.classList.add(level === "danger" ? "accent-danger" : level === "warning" ? "accent-warning" : "accent-green");
}
function applyTileAccents(data) {
  // One rule everywhere: a tile shows the worst severity of what it counts, never a proportion.
  // red ("danger") = broken and affecting traffic now; orange ("warning") = degraded or at risk;
  // green = fine. Disabled/paused items are not problems and never color a tile. Counts ("9 of 12
  // healthy") stay as detail text and do not drive the color.
  const level = (critical, warning = 0) => critical > 0 ? "danger" : warning > 0 ? "warning" : "green";
  setTileAccent("#dash-hosted-total", level(data.hosted?.errors || 0));
  const upstreams = data.upstreams || { total: 0, unhealthy: 0 };
  setTileAccent("#dash-proxy-total", level((data.proxies?.errors || 0) + (upstreams.unhealthy || 0)));
  const certificates = data.certificates || {};
  setTileAccent("#dash-tls-total", level((certificates.expired || 0) + (certificates.mismatch || 0) + (certificates.critical || 0), certificates.warning || 0));
  // Redirect hosts have no runtime failure state of their own, so they stay on the baseline.
  setTileAccent("#dash-redirect-total", "green");
  const streaming = data.streamingPorts || { total: 0, listening: 0 };
  setTileAccent("#dash-stream-total", level(streaming.total - streaming.listening));
  // Throughput is a rate, not a health signal: there is no "bad" value to react to.
  setTileAccent("#dash-throughput-total", "green");
}

function renderDashboard() {
  const data = state.dashboard; if (!data) return;
  if (data.system) renderDashboardJobsSafe(data.system);
  $("#dash-hosted-total").textContent = data.hosted.total;
  $("#dash-hosted-detail").textContent = healthCopy(data.hosted, "sites");
  $("#dash-proxy-total").textContent = data.proxies.total;
  $("#dash-proxy-detail").textContent = healthCopy(data.proxies, "routes");
  $("#dash-tls-total").textContent = data.certificates.total;
  $("#dash-tls-detail").textContent = data.certificates.total ? `${data.certificates.healthy} healthy · ${data.certificates.pending} not detected` : "No TLS domains";
  $("#dash-redirect-total").textContent = state.redirects?.length || 0;
  $("#dash-stream-total").textContent = state.streams?.length || 0;
  $("#dash-attention-total").textContent = data.attention.length;
  $("#dash-attention-detail").textContent = data.attention.length ? `${data.attention.length} item${data.attention.length === 1 ? "" : "s"} to review` : "No current issues";
  applyTileAccents(data);
  const attentionLevel = data.attention.some(item => item.severity !== "warning") ? "danger" : data.attention.length ? "warning" : "green";
  $("#dash-attention-chip").classList.remove(...TILE_ACCENT_CLASSES);
  $("#dash-attention-chip").classList.add(`accent-${attentionLevel}`);
  $("#dash-attention-icon").textContent = data.attention.length > 0 ? "!" : "✓";
  $("#dash-throughput-total").textContent = data.throughput?.liveRequests ?? 0;
  const panelStreaming = data.streamingPorts || { total: 0, listening: 0 }, panelUpstreams = data.upstreams || { total: 0, healthy: 0, unhealthy: 0 };
  const hasErrors = data.gateway.status === "error" || data.services.http.status === "error" || data.services.https.status === "error" || !data.services.storage.healthy || (panelStreaming.total > 0 && panelStreaming.listening !== panelStreaming.total) || (panelUpstreams.total > 0 && panelUpstreams.unhealthy > 0), isChecking = [data.gateway, data.services.http, data.services.https].some(service => service.status === "checking"), hasNothingRunning = !data.hosted.running && !data.proxies.running;
  const overall = $("#overall-health");
  overall.className = `health-badge ${hasErrors ? "error" : isChecking || hasNothingRunning ? "warning" : "healthy"}`;
  overall.textContent = hasErrors ? "Needs attention" : isChecking ? "Checking" : hasNothingRunning ? "Idle" : "Healthy";
  $("#health-panel").className = `dashboard-panel health-panel ${hasErrors ? "status-error" : isChecking || hasNothingRunning ? "status-warning" : "status-healthy"}`;
  $("#gateway-health-dot").className = `status-dot ${probeClass(data.gateway)}`;
  $("#gateway-health-copy").textContent = probeCopy(data.gateway, data.gateway.lastReload ? `Ready · reloaded ${formatTime(data.gateway.lastReload)}` : "Ready and responding", "Caddy is not responding");
  $("#http-health-dot").className = `status-dot ${probeClass(data.services.http)}`;
  $("#http-health-copy").textContent = probeCopy(data.services.http, "Ready and responding", "Not responding");
  $("#https-health-dot").className = `status-dot ${probeClass(data.services.https)}`;
  $("#https-health-copy").textContent = probeCopy(data.services.https, `Ready and responding · ${data.services.https.activeDomains} TLS domain${data.services.https.activeDomains === 1 ? "" : "s"}`, "Not responding", "Not configured · no TLS domains enabled");
  $("#storage-health-dot").className = `status-dot ${data.services.storage.healthy ? "running" : "bad"}`;
  $("#storage-health-copy").textContent = data.services.storage.healthy ? "Ready · /data is readable and writable" : "Permission error · check /data";
  const streaming = data.streamingPorts || { total: 0, listening: 0 };
  $("#streaming-health-dot").className = `status-dot ${!streaming.total ? "inactive" : streaming.listening === streaming.total ? "running" : "bad"}`;
  $("#streaming-health-copy").textContent = !streaming.total ? "No streaming hosts configured" : `${streaming.listening} of ${streaming.total} port${streaming.total === 1 ? "" : "s"} listening`;
  const upstreams = data.upstreams || { total: 0, healthy: 0, unhealthy: 0 };
  $("#upstream-health-dot").className = `status-dot ${!upstreams.total ? "inactive" : upstreams.unhealthy > 0 ? "bad" : "running"}`;
  $("#upstream-health-copy").textContent = !upstreams.total ? "No proxy hosts configured" : `${upstreams.healthy} of ${upstreams.total} healthy`;
  $("#health-checked").innerHTML = `<span class="live-dot" id="health-live-dot"></span>Last checked ${formatTime(data.checkedAt)}`;
  // Memory/Data/Storage/Version/Database/Public IP moved to the Administration > System tab's
  // Version panel -- the Dashboard's own Runtime/System panel is now the shared hero component
  // (see renderHeroPanel/refreshDashboardHero), which reads real container-scoped CPU/memory/
  // disk I/O/disk/network from /api/system/health instead of this endpoint's coarser numbers.
  $("#attention-panel").classList.toggle("is-clear", data.attention.length === 0);
  $("#dashboard-lower-columns").classList.toggle("attention-clear", data.attention.length === 0);
  // Each item's severity ("critical" or "warning", set server-side -- see the attention.push()
  // calls in server.js) now drives both the tile's border color and its status dot, instead of
  // every item rendering identically regardless of how serious the underlying condition actually
  // is. "bad" is the existing dot class that renders red (var(--danger)); "error" (despite the
  // name) renders amber (var(--warning)) -- see upstreamStateClass()'s "bad" card-alert border for
  // the same red/amber vocabulary already used elsewhere on the dashboard.
  const severityDot = item => item.severity === "warning" ? "warning" : "bad";
  const severityClass = item => `severity-${item.severity === "warning" ? "warning" : "critical"}`;
  $("#attention-list").innerHTML = data.attention.length ? data.attention.map(item => item.kind === "drift"
    ? `<div class="attention-tile drift-tile ${severityClass(item)}"><span class="status-dot ${severityDot(item)}"></span><span class="attention-copy"><strong>${escapeHtml(item.name)}</strong><small>${escapeHtml(item.message)}</small></span>${canAdmin() ? '<button type="button" class="button secondary" data-drift-resync>Resync now</button>' : ""}</div>`
    : `<${item.target ? "button" : "div"} class="attention-tile ${severityClass(item)} ${item.target ? "issue-link" : ""}" ${item.target ? `data-issue-target="${escapeHtml(item.target)}"` : ""}${item.kind === "dns" ? ` data-issue-domain="${escapeHtml(item.name)}"` : ""}><span class="status-dot ${severityDot(item)}"></span><span class="attention-copy"><strong>${escapeHtml(item.name)}</strong><small>${escapeHtml(item.message)}</small></span></${item.target ? "button" : "div"}>`
  ).join("") : '<div class="all-clear"><span class="status-dot running"></span><span>Everything looks good — no issues to review.</span></div>';
  $("#activity-list").innerHTML = data.activity.length ? data.activity.slice(0, 5).map(item => `<div class="activity-tile"><span class="activity-mark ${item.status === "error" ? "bad" : item.status === "warning" ? "warn" : ""}">${item.status === "error" || item.status === "warning" ? "!" : "✓"}</span><span class="activity-copy"><strong>${escapeHtml(item.message)}</strong><small title="${escapeHtml(formatTime(item.at))}">${escapeHtml(formatRelativeTime(item.at))}</small></span></div>`).join("") : '<p class="quiet-state">No recent activity.</p>';
}



// --- Card rendering helpers (icons, permissions) -----------------------------------
function initials(name) {
  const words = String(name || "").trim().split(/\s+/).map(word => word.replace(/[^a-z0-9]/gi, "")).filter(Boolean);
  if (!words.length) return "??";
  return (words.length > 1 ? words[0][0] + words[1][0] : words[0].slice(0, 2).padEnd(2, words[0][0])).toUpperCase();
}
function iconMarkup(item, kind) {
  const img = item.icon ? `<img src="${escapeHtml(item.icon)}" alt="" data-fallback="${escapeHtml(initials(item.name))}" onerror="this.onerror=null;this.replaceWith(document.createTextNode(this.dataset.fallback));">` : escapeHtml(initials(item.name));
  // A stale-icon badge only ever appears for a saved *mirror* reference (iconSlug set) whose
  // upstream file has since changed -- see findIconUpdates() server-side and the staleIcons
  // REFRESH_ENDPOINTS entry above. Never shown for custom-uploaded/URL icons, which have no
  // upstream to drift from. Clicking it re-runs the same save-from-slug path the picker uses.
  const stale = kind && item.iconSlug && state.staleIcons?.has(`${kind}:${item.id}`);
  const badge = stale ? `<button type="button" class="icon-update-badge" data-action="refresh-icon" title="A newer version of this icon is available upstream -- click to update" aria-label="Update available icon">!</button>` : "";
  return img + badge;
}
document.addEventListener('error', event => { const image = event.target; if (!(image instanceof HTMLImageElement) || !image.closest('.site-icon') || image.dataset.fallback) return; image.dataset.fallback = 'true'; const fallback = document.createElement('span'); fallback.textContent = initials(image.closest('[data-id]')?.querySelector('h2')?.textContent || '?'); image.replaceWith(fallback); }, true);
function canManage() { return ["administrator", "standard"].includes(state.user?.role); }
function canAdmin() { return state.user?.role === "administrator"; }


// --- Hosted Sites & Proxy Hosts: card templates ------------------------------------
function upstreamStateClass(enabled, upstream) {
  if (!enabled || upstream?.status === "unmonitored" || !upstream || upstream.status === "pending") return "idle";
  return upstream.status === "healthy" ? "" : "bad";
}
function hostedCard(site) {
  const status = site.status === "running" ? "running" : site.status === "error" ? "error" : "disabled";
  const upstreamState = upstreamStateClass(site.enabled, site.upstream);
  const upstream = !site.enabled ? "Monitoring paused" : site.upstream?.status === "unmonitored" ? "Monitoring disabled" : !site.upstream || site.upstream.status === "pending" ? "Upstream check pending" : site.upstream.status === "healthy" ? `Upstream ${site.upstream.httpStatus} · ${site.upstream.responseMs} ms` : `Upstream unavailable · ${escapeHtml(site.upstream.error || "check failed")}`;
  const menu = canManage() ? `<div class="menu-wrap"><button class="icon-button menu-button" aria-label="Site options" aria-expanded="false">•••</button><div class="menu"><button data-action="settings">Domain & TLS</button><button data-action="icon">Change icon</button><button data-action="caddy-config">View Caddy config</button><button data-action="replace">Replace files</button><button data-action="delete" class="danger-text">Delete site</button></div></div>` : "";
  const toggle = canManage() ? `<button class="toggle ${site.enabled ? "on" : ""}" data-action="toggle" aria-label="${site.enabled ? "Disable" : "Enable"} ${escapeHtml(site.name)}"><span></span></button>` : "";
  // Any card whose upstream is genuinely unreachable (not just paused/pending) gets a pulsing red
  // border to draw the eye -- a bad upstream previously only showed as a small red line of text
  // buried inside the card, with nothing about its outline or position in the grid standing out.
  return `<article class="site-card${upstreamState === "bad" ? " card-alert" : ""}" data-id="${site.id}" data-kind="hosted"><div class="card-top"><div class="site-icon">${iconMarkup(site, "sites")}</div>${menu}</div><h2>${escapeHtml(site.name)}</h2><p class="address">${escapeHtml(site.domain || `Port ${site.port}`)}</p>${site.domain ? `<p class="gateway-address ${site.tls !== "http" ? "secure" : ""}">${escapeHtml(publicUrl(site))}</p>` : ""}<p class="upstream-copy ${upstreamState}">${upstream}</p>${site.directPortRestricted ? '<p class="field-note">Direct LAN port is disabled while an Access List is assigned.</p>' : site.directPortFiltered ? '<p class="field-note">Direct LAN port is open; the Access List\'s network rules apply to it.</p>' : ""}<div class="card-footer"><span class="status-pill"><span class="status-dot ${status === "error" ? "bad" : status}"></span>${status === "error" ? "Needs attention" : status[0].toUpperCase() + status.slice(1)}</span><div class="card-actions">${toggle}<a class="launch" href="${publicUrl(site)}" target="_blank" rel="noopener" aria-label="Open ${escapeHtml(site.name)}">↗</a></div></div></article>`;
}
function proxyCard(proxy) {
  const status = proxy.status === "running" ? "running" : proxy.status === "error" ? "error" : "disabled";
  const upstreamState = upstreamStateClass(proxy.enabled, proxy.upstream);
  const upstream = !proxy.enabled ? "Monitoring paused" : proxy.upstream?.status === "unmonitored" ? "Monitoring disabled" : !proxy.upstream || proxy.upstream.status === "pending" ? "Upstream check pending" : proxy.upstream.status === "healthy" ? `Upstream ${proxy.upstream.httpStatus} · ${proxy.upstream.responseMs} ms` : `Upstream unavailable · ${escapeHtml(proxy.upstream.error || "check failed")}`;
  const menu = canManage() ? `<div class="menu-wrap"><button class="icon-button menu-button" aria-label="Proxy options" aria-expanded="false">•••</button><div class="menu"><button data-action="settings">Edit proxy</button><button data-action="icon">Change icon</button><button data-action="caddy-config">View Caddy config</button><button data-action="delete" class="danger-text">Delete proxy</button></div></div>` : "";
  const toggle = canManage() ? `<button class="toggle ${proxy.enabled ? "on" : ""}" data-action="toggle" aria-label="${proxy.enabled ? "Disable" : "Enable"} ${escapeHtml(proxy.name)}"><span></span></button>` : "";
  const access = proxy.accessListId ? (state.accessLists.find(item => item.id === proxy.accessListId)?.name || "Access List") : "Public · no Access List";
  return `<article class="site-card proxy${upstreamState === "bad" ? " card-alert" : ""}" data-id="${proxy.id}" data-kind="proxy"><div class="card-top"><div class="site-icon">${iconMarkup(proxy, "proxies")}</div>${menu}</div><h2>${escapeHtml(proxy.name)}</h2><p class="address">${escapeHtml(proxy.target)}</p><p class="gateway-address ${proxy.tls !== "http" ? "secure" : ""}">${escapeHtml(publicUrl(proxy))}</p><p class="upstream-copy ${upstreamState}">${upstream}</p><p class="access-summary">${escapeHtml(access)}</p><div class="card-footer"><span class="status-pill"><span class="status-dot ${status === "error" ? "bad" : status}"></span>${status === "error" ? "Needs attention" : status[0].toUpperCase() + status.slice(1)}</span><div class="card-actions">${toggle}<a class="launch" href="${publicUrl(proxy)}" target="_blank" rel="noopener" aria-label="Open ${escapeHtml(proxy.name)}">↗</a></div></div></article>`;
}


// --- Certificates view --------------------------------------------------------------
// A route whose DNS lookup is failing counts as needing attention even when its certificate is still valid.
function certDnsFailing(row) { const item = row?.readiness; return Boolean(item && item.enabled !== false && item.dns && !item.dns.healthy); }
const CERT_FILTERS = {
  healthy: (cert, row) => cert.status === "healthy" && !certDnsFailing(row),
  within30: cert => certDays(cert) != null && certDays(cert) > 0 && certDays(cert) <= certWindow("warningDays", 30),
  within7: cert => certDays(cert) != null && certDays(cert) > 0 && certDays(cert) <= certWindow("criticalDays", 7),
  attention: (cert, row) => ["warning", "critical", "expired", "mismatch"].includes(cert.status) || certDnsFailing(row),
  pending: cert => cert.status === "pending",
};
const CERT_STATUS_RANK = { expired: 0, mismatch: 1, critical: 2, warning: 3, healthy: 4, pending: 5 };
function certWindow(key, fallback) { return state.certificates?.thresholds?.[key] || fallback; }
function certDays(cert) { return cert.expiresAt && cert.daysRemaining != null ? cert.daysRemaining : null; }
function sortCertRows(rows, sort) {
  const dir = sort.dir === "desc" ? -1 : 1, byDomain = (a, b) => a.cert.domain.localeCompare(b.cert.domain);
  return rows.slice().sort((a, b) => {
    let x, y;
    if (sort.key === "days") { x = certDays(a.cert); y = certDays(b.cert); }
    else if (sort.key === "issuer") { x = (a.cert.issuer || "").toLowerCase() || null; y = (b.cert.issuer || "").toLowerCase() || null; }
    else if (sort.key === "status") { x = CERT_STATUS_RANK[a.cert.status] ?? 9; y = CERT_STATUS_RANK[b.cert.status] ?? 9; }
    else return dir * byDomain(a, b);
    if (x == null && y == null) return byDomain(a, b);
    if (x == null) return 1;
    if (y == null) return -1;
    const c = x < y ? -1 : x > y ? 1 : 0;
    return c ? dir * c : byDomain(a, b);
  });
}
function renderCertificates() {
  const data = state.certificates; if (!data) return;
  const certSearchInput = $("#certificate-search"); if (certSearchInput && document.activeElement !== certSearchInput) certSearchInput.value = state.search.certificates || "";
  $("#certificate-count").textContent = data.summary.total;
  $("#cert-healthy").textContent = data.summary.healthy; $("#cert-30").textContent = data.summary.within30Days; $("#cert-7").textContent = data.summary.within7Days; $("#cert-30-label").textContent = `Within ${certWindow("warningDays", 30)} days`; $("#cert-7-label").textContent = `Within ${certWindow("criticalDays", 7)} days`; $("#cert-warning").textContent = data.summary.warning + data.summary.critical + data.summary.expired + data.summary.mismatch; $("#cert-pending").textContent = data.summary.pending;
  const ageMinutes = (Date.now() - new Date(data.checkedAt).getTime()) / 60000, stale = ageMinutes > (data.thresholds?.staleMinutes || 10);
  $("#cert-last-checked").textContent = `Last checked ${formatTime(data.checkedAt)} · ${stale ? "data may be stale" : "current"}`;
  const routes = state.readiness?.routes || [];
  state.certRows = data.certificates.map(cert => ({ cert, readiness: routes.find(item => item.domain === cert.domain) || null }));
  // The Healthy and Needs attention counts include DNS failures, so this page agrees with the dashboard's Needs attention list.
  $("#cert-healthy").textContent = state.certRows.filter(row => CERT_FILTERS.healthy(row.cert, row)).length;
  $("#cert-warning").textContent = state.certRows.filter(row => CERT_FILTERS.attention(row.cert, row)).length;
  const certTerm = state.search.certificates;
  const certSort = state.certSort || { key: "days", dir: "asc" }, certFilter = CERT_FILTERS[state.certFilter] ? state.certFilter : null;
  const visibleCertRows = state.certVisibleRows = sortCertRows(state.certRows.filter(row => matchesSearch(certTerm, row.cert.domain) && (!certFilter || CERT_FILTERS[certFilter](row.cert, row))), certSort);
  document.querySelectorAll("#certificates-view [data-cert-sort]").forEach(btn => { const on = btn.dataset.certSort === certSort.key; btn.closest("th").setAttribute("aria-sort", on ? (certSort.dir === "asc" ? "ascending" : "descending") : "none"); btn.querySelector(".sort-arrow").textContent = on ? (certSort.dir === "asc" ? "▲" : "▼") : ""; });
  document.querySelectorAll("#certificates-view [data-cert-filter]").forEach(btn => { const on = btn.dataset.certFilter === certFilter; btn.classList.toggle("active", on); btn.setAttribute("aria-pressed", on ? "true" : "false"); });
  $("#certificate-list").innerHTML = !state.certRows.length ? '<tr><td colspan="7" class="quiet-state">No HTTPS domains are configured.</td></tr>' : !visibleCertRows.length ? `<tr><td colspan="7" class="quiet-state">${certFilter ? "No certificates match this filter." : "No matches."}</td></tr>` : visibleCertRows.map((row, index) => {
    const cert = row.cert, item = row.readiness;
    const routeDisabled = item?.enabled === false;
    const dnsOk = item && !routeDisabled ? item.dns.healthy : null;
    const tlsOk = item && !routeDisabled ? ["healthy", "warning", "critical", "not-configured"].includes(item.tls.status) : null;
    const dnsCell = routeDisabled ? `<span class="status-dot idle"></span>Route disabled` : item ? `<span class="status-dot ${dnsOk ? "running" : "bad"}"></span>${dnsOk ? "Resolved" : "Failed"}` : `<span class="status-dot idle"></span>—`;
    const tlsCell = routeDisabled ? `<span class="status-dot idle"></span>Route disabled` : item ? `<span class="status-dot ${tlsOk ? "running" : "bad"}"></span>${escapeHtml(item.tls.status.replaceAll("-", " "))}` : `<span class="status-dot idle"></span>—`;
    const upstreamCell = routeDisabled ? `<span class="status-dot idle"></span>Route disabled` : !item ? `<span class="status-dot idle"></span>—` : !item.upstream ? `<span class="status-dot idle"></span>Monitoring paused` : item.upstream.status === "unmonitored" ? `<span class="status-dot idle"></span>Monitoring disabled` : item.upstream.status === "pending" ? `<span class="status-dot idle"></span>Check pending` : item.upstream.status === "healthy" ? `<span class="status-dot running"></span>${item.upstream.httpStatus}` : `<span class="status-dot bad"></span>${escapeHtml(item.upstream.error || "Unavailable")}`;
    const statusLabel = cert.status === "mismatch" ? "Domain mismatch" : cert.status.charAt(0).toUpperCase() + cert.status.slice(1);
    return `<tr class="cert-table-row" data-index="${index}" tabindex="0"><td><strong>${escapeHtml(cert.domain)}</strong><br><small class="muted">${escapeHtml(cert.kind)} · ${escapeHtml(cert.source)}</small></td><td><span class="status-dot ${cert.status === "healthy" ? "running" : cert.status === "pending" ? "idle" : cert.status === "warning" ? "warning" : "bad"}"></span>${escapeHtml(statusLabel)}</td><td>${cert.expiresAt ? `${cert.daysRemaining} days` : "—"}</td><td title="${escapeHtml(cert.issuer || "")}">${escapeHtml(cert.issuer || "—")}</td><td>${dnsCell}</td><td>${tlsCell}</td><td title="${escapeHtml(upstreamCell.replace(/<[^>]+>/g, ""))}">${upstreamCell}</td></tr>`;
  }).join("");
}


// --- Certificate detail popup (deep fields for a single certificate row) ------------
function renderCertificateDetailBody(cert, item) {
  const banner = item?.diagnosis ? `<div class="readiness-diagnosis danger-text">${escapeHtml(item.diagnosis)}</div>` : "";
  const certRows = `<div><dt>Status</dt><dd>${escapeHtml(cert.status)}</dd></div><div><dt>Valid from</dt><dd>${cert.validFrom ? escapeHtml(formatTime(cert.validFrom)) : "—"}</dd></div><div><dt>Expires</dt><dd>${cert.expiresAt ? escapeHtml(formatTime(cert.expiresAt)) : "—"}</dd></div><div><dt>Issuer</dt><dd>${escapeHtml(cert.issuer || "—")}</dd></div><div><dt>Covered domains</dt><dd>${escapeHtml((cert.coveredNames || []).join(", ") || "—")}</dd></div><div><dt>Serial number</dt><dd>${escapeHtml(cert.serialNumber || "—")}</dd></div><div><dt>SHA-256 fingerprint</dt><dd>${escapeHtml(cert.fingerprint || "—")}</dd></div><div><dt>Last detected update</dt><dd>${cert.updatedAt ? escapeHtml(formatTime(cert.updatedAt)) : "—"}</dd></div>`;
  const divider = `<p class="eyebrow readiness-divider">Domain readiness</p>`;
  const readinessRows = item?.enabled === false ? "<div><dt>Domain readiness</dt><dd>This route is disabled, so DNS, TLS, and upstream checks are skipped.</dd></div>" : item ? `<div><dt>DNS</dt><dd>${item.dns.healthy ? `Resolved${item.dns.addresses.length ? ` · ${escapeHtml(item.dns.addresses.join(", "))}` : ""}` : `Failed${item.dns.error ? ` · ${escapeHtml(item.dns.error)}` : ""}${item.dns.hint ? `<br><span class="muted">${escapeHtml(item.dns.hint)}</span>` : ""}`}</dd></div><div><dt>Gateway ports</dt><dd>HTTP 80 ${item.ports.http ? "responding" : "not responding"} · HTTPS 443 ${item.ports.https === false ? "not responding" : "responding"}</dd></div><div><dt>TLS</dt><dd>${escapeHtml(item.tls.status.replaceAll("-", " "))}${item.tls.healthy === false ? `<br><span class="danger-text">${escapeHtml(item.tls.error || "Live handshake failed")}</span>` : ""}</dd></div>${item.upstream ? `<div><dt>Upstream</dt><dd>Expected ${escapeHtml(item.upstreamExpected || "200-499")} · received ${item.upstream.httpStatus ?? "no response"}${item.upstream.responseMs != null ? ` · ${item.upstream.responseMs} ms` : ""} · ${item.upstream.attempts || 1} attempt${(item.upstream.attempts || 1) === 1 ? "" : "s"}</dd></div>${item.upstream.error ? `<div><dt>Failure detail</dt><dd class="danger-text">${escapeHtml(item.upstream.error)}</dd></div>` : ""}` : "<div><dt>Upstream</dt><dd>No upstream health check configured.</dd></div>"}<div><dt>Last checked</dt><dd>${escapeHtml(formatTime(item.checkedAt || item.upstream?.checkedAt))}</dd></div>` : "<div><dt>Domain readiness</dt><dd>No readiness data available for this domain.</dd></div>";
  return banner + certRows + divider + readinessRows;
}

function openCertificateDetail(row) {
  const cert = row.cert, item = row.readiness;
  state.certDetailDomain = cert.domain;
  $("#cert-detail-title").textContent = cert.domain;
  $("#cert-detail-eyebrow").textContent = `${cert.kind} · ${cert.source}`;
  $("#cert-detail-body").innerHTML = renderCertificateDetailBody(cert, item);
  $("#certificate-detail-dialog").showModal();
}
$("#cert-detail-recheck")?.addEventListener("click", async event => {
  const button = event.currentTarget, domain = state.certDetailDomain; if (!domain) return;
  button.disabled = true; const originalText = button.textContent; button.textContent = "Checking…";
  try {
    const fresh = await api(`/api/readiness/${encodeURIComponent(domain)}/recheck`, { method: "POST" });
    const routes = state.readiness?.routes || [];
    const index = routes.findIndex(route => route.domain === domain);
    if (index === -1) routes.push(fresh); else routes[index] = fresh;
    if (state.readiness) state.readiness.routes = routes;
    const row = state.certRows?.find(entry => entry.cert.domain === domain);
    if (row) { row.readiness = fresh; $("#cert-detail-body").innerHTML = renderCertificateDetailBody(row.cert, fresh); }
    toast("Domain readiness rechecked.", "success");
  } catch (error) { toast(error.message, "error"); }
  finally { button.disabled = false; button.textContent = originalText; }
});
$("#certificates-view").addEventListener("click", event => {
  const sortBtn = event.target.closest("[data-cert-sort]"), filterBtn = event.target.closest("[data-cert-filter]");
  if (sortBtn) { const key = sortBtn.dataset.certSort, cur = state.certSort || { key: "days", dir: "asc" }; state.certSort = cur.key === key ? (cur.dir === "asc" ? { key, dir: "desc" } : null) : { key, dir: "asc" }; saveSortChoices(); renderCertificates(); }
  else if (filterBtn) { state.certFilter = state.certFilter === filterBtn.dataset.certFilter ? null : filterBtn.dataset.certFilter; renderCertificates(); }
});
$("#certificate-list").addEventListener("click", event => { const row = event.target.closest(".cert-table-row"); if (!row) return; const data = state.certVisibleRows?.[Number(row.dataset.index)]; if (data) openCertificateDetail(data); });
$("#certificate-list").addEventListener("keydown", event => { if (event.key !== "Enter" && event.key !== " ") return; const row = event.target.closest(".cert-table-row"); if (!row) return; event.preventDefault(); const data = state.certVisibleRows?.[Number(row.dataset.index)]; if (data) openCertificateDetail(data); });
$("#cert-options-menu").addEventListener("click", event => { const wrap = event.target.closest(".menu-wrap"); if (!wrap) return; if (event.target.closest(".menu-button")) { const opening = !wrap.classList.contains("menu-open"); closeMenus(); wrap.classList.toggle("menu-open", opening); wrap.querySelector(".menu-button").setAttribute("aria-expanded", String(opening)); return; } if (event.target.closest("#cert-threshold-trigger")) { closeMenus(); renderHealthSettings(); $("#health-settings-dialog").showModal(); } });


// --- Logs view: a single combined page (Access requests / Gateway events / Audit log). ------
// One type dropdown drives everything below it: which table is visible, what the cascading
// filter dropdown(s) mean, and what the search box searches. Each type keeps its own render
// function and table markup rather than one generic table, since the three shapes genuinely
// differ (access has domain/status, gateway has severity/category, audit has user/result).
const LOGS_TYPE_CONFIG = {
  access: { heading: "Access requests", description: "Requests handled by configured domains. Sensitive headers are never displayed.", filterALabel: "Domain", filterBLabel: "Response status", filterBOptions: '<option value="">All responses</option><option value="2">Successful · 2xx</option><option value="3">Redirects · 3xx</option><option value="4">Client errors · 4xx</option><option value="5">Server errors · 5xx</option>', searchPlaceholder: "Domain, path, IP or CIDR" },
  gateway: { heading: "Gateway events", description: "Configuration, certificate, and health events recorded by Site Gateway.", filterALabel: "Severity", filterAOptions: '<option value="">All severities</option><option value="ok">Normal</option><option value="warning">Warnings</option><option value="error">Errors</option>', filterBLabel: "Category", filterBOptions: '<option value="">All categories</option><option value="configuration">Configuration</option><option value="certificate">Certificates / TLS</option><option value="health">Upstream health</option><option value="authentication">Authentication</option><option value="backup">Backups</option><option value="system">System</option>', searchPlaceholder: "Search" },
  audit: { heading: "Audit log", description: "A history of Site Gateway configuration changes. Audit records cannot be edited or deleted.", filterALabel: "Result", filterAOptions: '<option value="">All results</option><option value="ok">Success</option><option value="error">Failed</option>', hideFilterB: true, searchPlaceholder: "Search" }
};
function currentLogsType() { return $("#logs-type") ? $("#logs-type").value : "access"; }
// Applies the chrome (heading, filter labels/options, search placeholder, which table shows)
// for the given type. Does not fetch or render rows -- callers do that afterward.
function applyLogsTypeChrome(type) {
  const config = LOGS_TYPE_CONFIG[type]; if (!config) return;
  $("#logs-heading").textContent = config.heading; $("#logs-description").textContent = config.description;
  document.querySelectorAll("[data-logs-panel]").forEach(panel => panel.classList.toggle("hidden", panel.dataset.logsPanel !== type));
  $("#logs-filter-a-wrap").firstChild.textContent = config.filterALabel;
  if (type === "access") { const selected = $("#logs-filter-a").value; $("#logs-filter-a").innerHTML = '<option value="">All domains</option>' + (state.logs?.hosts || []).map(host => `<option value="${escapeHtml(host)}">${escapeHtml(host)}</option>`).join(""); $("#logs-filter-a").value = selected; }
  else { const selected = $("#logs-filter-a").value; $("#logs-filter-a").innerHTML = config.filterAOptions; if ([...$("#logs-filter-a").options].some(option => option.value === selected)) $("#logs-filter-a").value = selected; }
  $("#logs-filter-b-wrap").classList.toggle("hidden", Boolean(config.hideFilterB));
  if (!config.hideFilterB) { $("#logs-filter-b-wrap").firstChild.textContent = config.filterBLabel; const selected = $("#logs-filter-b").value; $("#logs-filter-b").innerHTML = config.filterBOptions; if ([...$("#logs-filter-b").options].some(option => option.value === selected)) $("#logs-filter-b").value = selected; }
  $("#logs-search").placeholder = config.searchPlaceholder;
  // The Method filter only applies to access requests; its options are the methods actually present in the loaded entries.
  $("#logs-method-wrap").classList.toggle("hidden", type !== "access");
  if (type === "access") {
    const selected = $("#logs-method").value;
    const common = ["GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"];
    const unusual = [...new Set((state.logs?.entries || []).map(entry => entry.method).filter(method => method && !common.includes(method)))].sort();
    const methods = [...common, ...unusual];
    if (selected && !methods.includes(selected)) methods.push(selected);
    $("#logs-method").innerHTML = '<option value="">All methods</option>' + methods.map(method => `<option value="${escapeHtml(method)}">${escapeHtml(method)}</option>`).join("");
    $("#logs-method").value = selected;
  }
}
// IPv4/IPv6 parsing for the Logs "Client IP" search: an address or CIDR range (192.168.1.0/24) filters by network.
function parseIpValue(text) {
  const value = String(text || "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/^::ffff:(?=\d+\.)/, "");
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(value)) { const parts = value.split(".").map(Number); if (parts.some(part => part > 255)) return null; return { bits: 32, value: parts.reduce((total, part) => (total << 8n) + BigInt(part), 0n) }; }
  if (!/^[0-9a-f:]+$/.test(value) || !value.includes(":") || (value.match(/::/g) || []).length > 1) return null;
  const [head, tail] = value.split("::"), left = head ? head.split(":") : [], right = tail ? tail.split(":") : [];
  const groups = value.includes("::") ? [...left, ...Array(8 - left.length - right.length).fill("0"), ...right] : left;
  if (groups.length !== 8 || groups.some(group => !/^[0-9a-f]{1,4}$/.test(group))) return null;
  return { bits: 128, value: groups.reduce((total, group) => (total << 16n) + BigInt(parseInt(group, 16)), 0n) };
}
function ipSearchMatcher(text) {
  const [address, prefixText] = String(text || "").trim().split("/"), base = parseIpValue(address); if (!base) return null;
  const prefix = prefixText === undefined ? base.bits : Number(prefixText); if (!Number.isInteger(prefix) || prefix < 0 || prefix > base.bits) return null;
  const shift = BigInt(base.bits - prefix);
  return ip => { const other = parseIpValue(ip); return Boolean(other) && other.bits === base.bits && (other.value >> shift) === (base.value >> shift); };
}
function ipSortKey(ip) { const parsed = parseIpValue(ip); return parsed ? `${parsed.bits}-${parsed.value.toString().padStart(40, "0")}` : "~"; }
function renderLogsAccessAndGateway() {
  const data = state.logs; if (!data) return;
  const type = currentLogsType(); if (type !== "access" && type !== "gateway") return;
  const search = $("#logs-search").value.trim().toLowerCase();
  if (type === "access") {
    const statusClass = $("#logs-filter-b").value, host = $("#logs-filter-a").value;
    let entries = statusClass ? data.entries.filter(entry => String(entry.status || "").startsWith(statusClass)) : data.entries;
    const methodFilter = $("#logs-method").value;
    if (methodFilter) entries = entries.filter(entry => entry.method === methodFilter);
    if (host) entries = entries.filter(entry => entry.host === host);
    const ipMatcher = search ? ipSearchMatcher(search) : null;
    if (search) entries = entries.filter(entry => ipMatcher ? ipMatcher(entry.clientIp || entry.remoteIp) || ipMatcher(entry.remoteIp) : (entry.host || "").toLowerCase().includes(search) || (entry.uri || "").toLowerCase().includes(search) || (entry.clientIp || entry.remoteIp || "").toLowerCase().includes(search));
    const protectedHosts = new Set([...state.sites, ...state.proxies, ...state.redirects].filter(item => item.accessListId).flatMap(item => [item.domain, ...(item.domains || [])].filter(Boolean)));
    entries = sortTableRows("logs-access", entries, { time: entry => Date.parse(entry.at), host: entry => entry.host, ip: entry => ipSortKey(entry.clientIp || entry.remoteIp), status: entry => entry.status, duration: entry => entry.durationMs }); syncSortHeaders("logs-access");
    const errors = entries.filter(entry => entry.status >= 400).length, measured = entries.filter(entry => entry.durationMs != null), sortedDurations = measured.map(entry => entry.durationMs).sort((x, y) => x - y), average = sortedDurations.length ? sortedDurations[Math.floor((sortedDurations.length - 1) / 2)] : null, slowest = sortedDurations.length ? sortedDurations[Math.min(sortedDurations.length - 1, Math.floor(sortedDurations.length * 0.95))] : null;
    $("#log-summary").innerHTML = `${entries.length} request${entries.length === 1 ? "" : "s"} · ${errors} error response${errors === 1 ? "" : "s"} · ${average == null ? "no latency data" : `${average} ms median · ${slowest} ms slowest 5%`} · <span id="log-last-checked">Checked ${escapeHtml(formatTime(new Date().toISOString()))}</span>${data.bridgeNotice ? `<br><strong>Client IP note:</strong> every visitor appears as ${escapeHtml(data.bridgeNotice)}, which looks like Docker's bridge gateway rather than a real address. Run the container with host networking, or put the real address in front with Trusted proxies, so Client IP and IP-based Access Lists are reliable.` : ""}${data.directDropped ? `<br>${data.directDropped} direct-port visit${data.directDropped === 1 ? " was" : "s were"} not recorded because the write queue was full.` : ""}`;
    state.shownLogEntries = entries;
    $("#log-rows").innerHTML = entries.length ? entries.map((entry, index) => `<tr class="log-row" data-log-index="${index}" tabindex="0" role="button" aria-label="Show full request details" title="Click for full request details"><td>${escapeHtml(formatTime(entry.at))}</td><td>${escapeHtml(entry.host || "—")}${entry.via === "direct" ? '<span class="via-tag" title="Visited the site\'s direct LAN port, not through Caddy">Direct port</span>' : ""}</td><td class="ip-cell"${entry.clientIp && entry.remoteIp && entry.clientIp !== entry.remoteIp ? ` title="Delivered by ${escapeHtml(entry.remoteIp)}"` : ""}>${escapeHtml(entry.clientIp || entry.remoteIp || "—")}</td><td class="req-cell"><code>${escapeHtml(entry.method || "—")}</code></td><td><span class="http-status ${entry.status >= 500 ? "bad" : entry.status >= 400 ? "warn" : entry.status >= 300 ? "neutral" : ""}">${entry.status ?? "—"}</span>${entry.status === 403 && protectedHosts.has(entry.host) ? '<span class="via-tag blocked-tag" title="This domain has an Access List; a 403 here is normally a block">Blocked</span>' : ""}</td><td>${entry.durationMs == null ? "—" : `${entry.durationMs} ms`}</td></tr>`).join("") : '<tr><td colspan="6" class="quiet-state">No matching requests have been logged yet.</td></tr>';
  } else {
    const severity = $("#logs-filter-a").value, category = $("#logs-filter-b").value;
    // item.category now comes straight from the server's single classifyActivity() (storage.js),
    // computed once at write time -- no longer re-derived here by a second, independent regex.
    let activity = data.activity.filter(item => (!severity || item.status === severity) && (!category || item.category === category));
    if (search) activity = activity.filter(item => item.message.toLowerCase().includes(search));
    activity = sortTableRows("logs-gateway", activity, { time: item => Date.parse(item.at), severity: item => ({ error: 0, warning: 1 })[item.status] ?? 2, category: item => item.category, message: item => item.message }); syncSortHeaders("logs-gateway");
    $("#log-summary").innerHTML = `${activity.length} event${activity.length === 1 ? "" : "s"} · <span id="log-last-checked">Checked ${escapeHtml(formatTime(new Date().toISOString()))}</span>`;
    $("#gateway-log-list").innerHTML = activity.length ? activity.map(item => { const indicatorClass = item.status === "error" ? "bad" : item.status === "warning" ? "warning" : "running"; const severityLabel = item.status === "error" ? "Error" : item.status === "warning" ? "Warning" : "Normal"; return `<tr${item.id ? ` data-event-id="${item.id}"` : ""}><td>${escapeHtml(formatTime(item.at))}</td><td><span class="status-dot ${indicatorClass}"></span>${severityLabel}</td><td>${escapeHtml(item.category)}</td><td>${escapeHtml(item.message)}</td></tr>`; }).join("") : '<tr><td colspan="4" class="quiet-state">No matching gateway events. Try a different severity or category filter.</td></tr>';
  }
}
async function renderLogsAudit() {
  const result = $("#logs-filter-a").value, action = $("#logs-search").value;
  const records = sortTableRows("logs-audit", await api(`/api/audit?action=${encodeURIComponent(action)}&status=${encodeURIComponent(result)}`), { time: item => Date.parse(item.created_at), user: item => item.actor || "System", result: item => item.status, action: item => item.action }); syncSortHeaders("logs-audit");
  $("#log-summary").innerHTML = `${records.length} record${records.length === 1 ? "" : "s"} · <span id="log-last-checked">Checked ${escapeHtml(formatTime(new Date().toISOString()))}</span>`;
  $("#logs-audit-list").innerHTML = records.length ? records.map(item => { const failed = item.status === "error"; return `<tr><td>${escapeHtml(formatTime(item.created_at))}</td><td>${escapeHtml(item.actor || "System")}</td><td><span class="status-dot ${failed ? "bad" : "running"}"></span>${failed ? "Failed" : "Success"}</td><td>${escapeHtml(item.action)}</td></tr>`; }).join("") : '<tr><td colspan="4" class="quiet-state">No matching audit records.</td></tr>';
}
async function renderLogs() {
  const type = currentLogsType();
  if (type === "audit") { try { await renderLogsAudit(); } catch (error) { toast(error.message, "error"); } }
  else renderLogsAccessAndGateway();
}
// Audit is only ever offered as a type when the signed-in user is an administrator -- the
// same role check the standalone Audit log admin tab used before it was folded into this page.
// The API route (/api/audit) is independently gated server-side regardless of what this
// dropdown offers, so hiding the option here is a UX nicety on top of real enforcement, not
// the only thing standing in the way of a non-administrator seeing audit data.
function ensureLogsAuditOption() {
  const select = $("#logs-type"); if (!select) return;
  const hasOption = [...select.options].some(option => option.value === "audit");
  if (state.user?.role === "administrator" && !hasOption) select.insertAdjacentHTML("beforeend", '<option value="audit">Audit log</option>');
  else if (state.user?.role !== "administrator" && hasOption) { select.querySelector('option[value="audit"]').remove(); if (select.value === "audit") select.value = "access"; }
}
async function switchLogsType(type) {
  if (type === "audit") { applyLogsTypeChrome(type); try { await renderLogsAudit(); } catch (error) { toast(error.message, "error"); } }
  else { try { state.logs = await api(`/api/logs?host=${encodeURIComponent(type === "access" ? $("#logs-filter-a").value : "")}`); applyLogsTypeChrome(type); renderLogsAccessAndGateway(); } catch (error) { toast(error.message, "error"); } }
}


// --- Performance view: summary, request trend chart (hand-drawn SVG sparkline),
//     and the per-domain throughput table -----------------------------------------------
// Clock-boundary label spacing per selected range (hours -> minutes between labels).
const PERFORMANCE_LABEL_MINUTES = { 1: 15, 3: 30, 6: 60, 12: 120, 24: 180, 72: 720, 168: 1440 };
function formatChartTime(value, intervalMinutes) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  if (intervalMinutes >= 1440) return date.toLocaleDateString([], { month: "short", day: "numeric" });
  if (intervalMinutes >= 720) return date.toLocaleString([], { month: "short", day: "numeric", hour: "numeric" });
  return date.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
}
function formatLatency(ms) { return ms == null ? "—" : ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${ms} ms`; }

// --- Generic sortable table headings (Performance, Logs, Backup history) -------------------------
// A heading button carries data-sort-table / data-sort-key (and data-sort-first="desc" for columns that
// read best largest/newest first). Choices live in state.tableSort so they survive automatic re-renders.
// Rows with no value for the sorted column always go last; ties keep their original order.
function sortTableRows(table, rows, accessors) {
  const sort = state.tableSort?.[table]; if (!sort || !accessors[sort.key]) return rows;
  const dir = sort.dir === "desc" ? -1 : 1, empty = value => value == null || value === "" || Number.isNaN(value);
  return rows.map((row, index) => ({ row, index, value: accessors[sort.key](row) })).sort((a, b) => {
    if (empty(a.value) && empty(b.value)) return a.index - b.index;
    if (empty(a.value)) return 1; if (empty(b.value)) return -1;
    const order = typeof a.value === "string" || typeof b.value === "string" ? String(a.value).localeCompare(String(b.value)) : a.value - b.value;
    return order ? dir * order : a.index - b.index;
  }).map(entry => entry.row);
}
function syncSortHeaders(table) {
  const sort = state.tableSort?.[table];
  document.querySelectorAll(`[data-sort-table="${table}"]`).forEach(button => { const on = sort && sort.key === button.dataset.sortKey; button.closest("th").setAttribute("aria-sort", on ? (sort.dir === "asc" ? "ascending" : "descending") : "none"); button.querySelector(".sort-arrow").textContent = on ? (sort.dir === "asc" ? "▲" : "▼") : ""; });
}
// Sort choices are remembered per browser (never required: storage may be unavailable).
const SORT_STORAGE_KEY = "site-gateway.sort";
function saveSortChoices() { try { localStorage.setItem(SORT_STORAGE_KEY, JSON.stringify({ certs: state.certSort || null, tables: state.tableSort || {} })); } catch { /* storage unavailable */ } }
function loadSortChoices() {
  try {
    const saved = JSON.parse(localStorage.getItem(SORT_STORAGE_KEY) || "{}"), valid = sort => sort && typeof sort.key === "string" && (sort.dir === "asc" || sort.dir === "desc");
    if (valid(saved.certs) && ["domain", "status", "days", "issuer"].includes(saved.certs.key)) state.certSort = { key: saved.certs.key, dir: saved.certs.dir };
    for (const [table, sort] of Object.entries(saved.tables || {})) if (TABLE_SORT_RERENDER[table] && valid(sort) && /^[a-z0-9-]+$/.test(sort.key)) (state.tableSort = state.tableSort || {})[table] = { key: sort.key, dir: sort.dir };
  } catch { /* ignore unreadable saved choices */ }
}
const TABLE_SORT_RERENDER = { performance: () => renderPerformance(), "logs-access": () => renderLogsAccessAndGateway(), "logs-gateway": () => renderLogsAccessAndGateway(), "logs-audit": () => renderLogsAudit(), "backup-history": () => renderBackupHistory() };
loadSortChoices();
document.addEventListener("click", event => {
  const button = event.target.closest("[data-sort-table]"); if (!button) return;
  const table = button.dataset.sortTable, key = button.dataset.sortKey, current = state.tableSort?.[table], first = button.dataset.sortFirst === "desc" ? "desc" : "asc";
  // Click cycle: first direction, then the opposite, then back to the default order.
  const next = current && current.key === key ? (current.dir === first ? { key, dir: first === "asc" ? "desc" : "asc" } : null) : { key, dir: first };
  state.tableSort = { ...(state.tableSort || {}) }; if (next) state.tableSort[table] = next; else delete state.tableSort[table];
  saveSortChoices();
  TABLE_SORT_RERENDER[table]?.();
});

// Geometry shared by the chart renderer and the hover tooltip.
const PERFORMANCE_CHART = { left: 34, right: 8, top: 10, bottom: 20, width: 600, height: 140 };

function renderPerformance() {
  const data = state.performance; if (!data) return;
  const selected = $("#performance-host").value;
  $("#performance-host").innerHTML = '<option value="">All domains</option>' + data.hosts.map(host => `<option value="${escapeHtml(host)}">${escapeHtml(host)}</option>`).join("");
  $("#performance-host").value = selected;
  const label = selected ? escapeHtml(selected) : "all domains";
  $("#performance-summary").innerHTML = `${data.liveRequests} request${data.liveRequests === 1 ? "" : "s"} in the last minute across ${label} · <span id="performance-last-checked">Checked ${escapeHtml(formatTime(data.checkedAt))}</span>`;
  const rangeLabel = $("#performance-range").selectedOptions[0]?.textContent || "Last 6 hours";
  $("#performance-trend-title").textContent = `Requests · ${rangeLabel.toLowerCase()}${selected ? ` · ${selected}` : ""}`;
  const points = data.trend || [];
  state.performancePoints = points;
  const max = Math.max(1, ...points.map(point => point.count));
  const { left, right, top, bottom, width, height } = PERFORMANCE_CHART;
  const plotWidth = width - left - right, plotHeight = height - top - bottom;
  const xAt = index => left + (points.length > 1 ? (index / (points.length - 1)) * plotWidth : plotWidth);
  const yAt = count => top + plotHeight - (count / max) * plotHeight;
  const gridFractions = [0, 0.5, 1];
  const gridLines = gridFractions.map(fraction => {
    const y = (top + plotHeight * (1 - fraction)).toFixed(1);
    return `<line x1="${left}" y1="${y}" x2="${width - right}" y2="${y}" stroke="var(--line)" stroke-width="1" />`;
  }).join("");
  const leftPct = (left / width) * 100, plotWidthPct = (plotWidth / width) * 100, plotHeightPct = (plotHeight / height) * 100, topInsetPct = (top / height) * 100;
  // Each gridline gets its own rounded label, but when `max` is small (e.g. 1 request in the
  // window) two fractions can round to the same integer -- most commonly the 0.5 and 1
  // gridlines both reading "1". Rather than show a misleading duplicate, blank out a middle
  // label that collides with either endpoint; the gridline itself still renders.
  const axisValues = gridFractions.map(fraction => Math.round(max * fraction));
  const axisLabels = gridFractions.map((fraction, index) => {
    const isEndpoint = index === 0 || index === gridFractions.length - 1;
    const value = axisValues[index];
    const collidesWithEndpoint = !isEndpoint && (value === axisValues[0] || value === axisValues[gridFractions.length - 1]);
    const text = collidesWithEndpoint ? "" : value;
    const yPct = topInsetPct + plotHeightPct * (1 - fraction);
    return `<span class="axis-label" style="left:0;width:${(leftPct - 2).toFixed(2)}%;top:${yPct.toFixed(2)}%;text-align:right">${text}</span>`;
  }).join("");
  // Time axis: labels land on real clock boundaries scaled to the selected range, and the
  // true first and last sample are always labelled so the window's edges stay readable.
  const hours = Number($("#performance-range").value) || 6;
  const intervalMinutes = PERFORMANCE_LABEL_MINUTES[hours] || 60;
  const intervalMs = intervalMinutes * 60000;
  let timeLabels = "";
  if (points.length) {
    const candidates = new Set([0, points.length - 1]);
    const aligned = [];
    points.forEach((point, index) => { const time = new Date(point.at).getTime(); if (!Number.isNaN(time) && time % intervalMs === 0) aligned.push(index); });
    const stride = Math.max(1, Math.ceil(aligned.length / 8));
    aligned.forEach((index, position) => { if (position % stride === 0) candidates.add(index); });
    const ordered = [...candidates].sort((a, b) => a - b);
    timeLabels = ordered.map(index => {
      const leftEdge = leftPct + (points.length > 1 ? (index / (points.length - 1)) * plotWidthPct : plotWidthPct);
      const alignment = index === 0 ? "" : index === points.length - 1 ? " time-label-end" : " time-label-mid";
      return `<span class="time-label${alignment}" style="left:${leftEdge.toFixed(2)}%">${escapeHtml(formatChartTime(points[index].at, intervalMinutes))}</span>`;
    }).join("");
  }
  $("#performance-sparkline-labels").innerHTML = points.length ? `${axisLabels}${timeLabels}` : "";
  const coords = points.map((point, index) => [xAt(index), yAt(point.count)]);
  state.performanceCoords = coords;
  const smoothLine = coords.length < 2 ? "" : coords.reduce((d, point, index) => {
    if (index === 0) return `M${point[0].toFixed(1)},${point[1].toFixed(1)}`;
    const p0 = coords[index - 2 >= 0 ? index - 2 : index - 1];
    const p1 = coords[index - 1];
    const p2 = point;
    const p3 = coords[index + 1] || point;
    const cp1x = p1[0] + (p2[0] - p0[0]) / 6, cp1y = p1[1] + (p2[1] - p0[1]) / 6;
    const cp2x = p2[0] - (p3[0] - p1[0]) / 6, cp2y = p2[1] - (p3[1] - p1[1]) / 6;
    return `${d} C${cp1x.toFixed(1)},${cp1y.toFixed(1)} ${cp2x.toFixed(1)},${cp2y.toFixed(1)} ${p2[0].toFixed(1)},${p2[1].toFixed(1)}`;
  }, "");
  const baseline = (top + plotHeight).toFixed(1);
  const areaPath = coords.length ? `${smoothLine} L${coords[coords.length - 1][0].toFixed(1)},${baseline} L${coords[0][0].toFixed(1)},${baseline} Z` : "";
  $("#performance-sparkline").setAttribute("viewBox", `0 0 ${width} ${height}`);
  $("#performance-sparkline").innerHTML = points.length ? `${gridLines}<path d="${areaPath}" fill="var(--green)" opacity="0.12" stroke="none" /><path d="${smoothLine}" fill="none" stroke="var(--green)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" /><ellipse id="performance-hover-dot" class="hidden" cx="0" cy="0" rx="3" ry="3" fill="var(--green)" stroke="var(--panel)" stroke-width="1.5" />` : "";
  if (!points.length) $("#performance-sparkline-labels").innerHTML = '<span class="axis-label" style="left:0;width:100%;top:45%;text-align:center">No request data for this window yet.</span>';
  hidePerformanceTooltip();
  const routes = (data.routes || []).filter(route => !selected || route.host === selected);
  state.performanceErrorBreakdowns = {};
  state.performanceTopPaths = {};
  const countCell = count => `${count.toLocaleString()}`;
  const pathsCell = route => { if (!route.topPaths?.length) return "—"; state.performanceTopPaths[route.host] = route.topPaths; return `<button type="button" class="count-link-button neutral" data-paths-host="${escapeHtml(route.host)}">View</button>`; };
  // Requests are logged for any Host header Caddy ever saw, including ones with no matching
  // Hosted Site / Proxy Host / Redirect Host -- those fall through to the Default Site handler
  // instead of a real backend. Badge those rows so they read as log history, not live config.
  const configuredDomains = new Set([...state.sites, ...state.proxies, ...state.redirects].flatMap(item => [item.domain, ...(item.domains || [])]).filter(Boolean).map(domain => domain.toLowerCase()));
  const isUnconfigured = route => !configuredDomains.has((route.host || "").toLowerCase());
  const visibleRoutes = sortTableRows("performance", state.performanceHideUnconfigured ? routes.filter(route => !isUnconfigured(route)) : routes, { host: route => (route.host || "").toLowerCase(), hour: route => route.hourRequests, day: route => route.dayRequests, avg: route => route.dayAvgMs, p95: route => route.dayP95Ms, bytes: route => route.dayBytes || 0, visitors: route => route.dayVisitors || 0 });
  syncSortHeaders("performance");
  $("#performance-rows").innerHTML = visibleRoutes.length ? visibleRoutes.map(route => { const unconfigured = isUnconfigured(route); return `<tr class="${selected && route.host === selected ? "row-highlight" : ""}"><td title="${escapeHtml(route.host)}">${escapeHtml(route.host)}${unconfigured ? ' <span class="chip unconfigured-chip" title="No Hosted Site, Proxy Host, or Redirect Host currently matches this domain -- these requests hit the Default Site handler instead of a real backend.">Not configured</span>' : ""}</td><td>${countCell(route.hourRequests)}</td><td>${countCell(route.dayRequests)}</td><td>${formatLatency(route.dayAvgMs)}</td><td>${formatLatency(route.dayP95Ms)}</td><td>${route.dayBytes ? escapeHtml(formatBytes(route.dayBytes)) : "—"}</td><td>${(route.dayVisitors || 0).toLocaleString()}</td><td>${pathsCell(route)}</td></tr>`; }).join("") : `<tr><td colspan="8" class="quiet-state">${routes.length ? "No configured domains match the current filter — uncheck \u201cHide not configured\u201d to see them." : "No requests have been logged yet."}</td></tr>`;
  if (selected) $(`#performance-rows tr.row-highlight`)?.scrollIntoView({ block: "nearest" });
}

// --- Performance: hover tooltip on the request-trend chart -------------------------------
function hidePerformanceTooltip() {
  $("#performance-tooltip")?.classList.add("hidden");
  document.querySelector("#performance-hover-dot")?.classList.add("hidden");
}
function showPerformanceTooltip(event) {
  const svg = $("#performance-sparkline"), tooltip = $("#performance-tooltip"), points = state.performancePoints || [], coords = state.performanceCoords || [];
  if (!svg || !tooltip || !points.length || !coords.length) return;
  const rect = svg.getBoundingClientRect();
  if (!rect.width || !rect.height) return;
  const { left, right, width, height } = PERFORMANCE_CHART;
  const plotWidth = width - left - right;
  const viewX = ((event.clientX - rect.left) / rect.width) * width;
  const fraction = Math.min(1, Math.max(0, (viewX - left) / plotWidth));
  const index = Math.min(points.length - 1, Math.max(0, Math.round(fraction * (points.length - 1))));
  const point = points[index], coordinate = coords[index];
  const pixelX = (coordinate[0] / width) * rect.width;
  const pixelY = (coordinate[1] / height) * rect.height;
  tooltip.innerHTML = `<strong>${point.count.toLocaleString()} request${point.count === 1 ? "" : "s"}</strong><span class="tooltip-errors${point.errors ? "" : " none"}">${(point.errors || 0).toLocaleString()} error${point.errors === 1 ? "" : "s"}</span><br>${escapeHtml(formatTime(point.at))}`;
  tooltip.style.left = `${pixelX}px`;
  tooltip.style.top = `${pixelY}px`;
  tooltip.classList.remove("hidden");
  const dot = document.querySelector("#performance-hover-dot");
  if (dot) {
    // preserveAspectRatio="none" stretches the viewBox, so compensate to keep the dot round.
    dot.setAttribute("cx", coordinate[0].toFixed(1));
    dot.setAttribute("cy", coordinate[1].toFixed(1));
    dot.setAttribute("rx", (3.5 * (width / rect.width)).toFixed(2));
    dot.setAttribute("ry", (3.5 * (height / rect.height)).toFixed(2));
    dot.classList.remove("hidden");
  }
}
$("#performance-sparkline")?.addEventListener("mousemove", showPerformanceTooltip);
$("#performance-sparkline")?.addEventListener("mouseleave", hidePerformanceTooltip);



// --- Administration > Users view ---------------------------------------------------------
function renderUsers() {
  const counts = { administrator: 0, standard: 0, viewer: 0, disabled: 0, archived: 0 };
  state.users.forEach(user => { if (user.status === "active") counts[user.role] = (counts[user.role] || 0) + 1; else if (counts[user.status] !== undefined) counts[user.status] += 1; });
  const userSearchInput = $("#user-search"); if (userSearchInput && document.activeElement !== userSearchInput) userSearchInput.value = state.search.users || "";
  const summary = $("#user-summary-counts");
  if (summary) summary.innerHTML = [["Administrators", counts.administrator, "#62e6a7"], ["Standard Users", counts.standard, "#6ea8ff"], ["Viewers", counts.viewer, "#b58cff"], ["Disabled", counts.disabled, "#ff7185"], ["Archived", counts.archived, "#e6a04f"]].map(([label, count, color]) => `<div class="summary-row"><span class="status-dot" style="${count ? `background:${color}` : ""}"></span><strong>${count}</strong><span>${label}</span></div>`).join("");
  const userTerm = state.search.users;
  const visibleUsers = state.users.filter(user => matchesSearch(userTerm, user.displayName, user.username));
  $("#user-list").innerHTML = state.users.length ? (visibleUsers.length ? visibleUsers.map(user => {
    const isSelf = user.id === state.user?.id;
    const statusClass = user.status === "active" ? "running" : user.status === "disabled" ? "disabled" : "inactive";
    const roleAction = user.role === "administrator" ? "standard" : user.role === "standard" ? "viewer" : "administrator";
    const roleLabel = user.role === "administrator" ? "Administrator" : user.role === "viewer" ? "Viewer" : "Standard User";
    const lifecycle = user.status === "archived" ? `<button class="button secondary" data-user-action="status" data-value="active">Restore</button>` : `<button class="button secondary danger-text" data-user-action="status" data-value="archived">Archive</button>`;
    const statusToggle = user.status === "archived" ? "" : `<button class="toggle ${user.status === "active" ? "on" : ""}" data-user-action="status" data-value="${user.status === "active" ? "disabled" : "active"}" aria-label="${user.status === "active" ? "Disable" : "Enable"} ${escapeHtml(user.username)}"><span></span></button>`;
    const menu = `<div class="menu-wrap"><button class="icon-button menu-button" type="button" aria-label="User options" aria-expanded="false">•••</button><div class="menu"><button data-user-action="icon">Change icon</button>${!isSelf && user.mfaEnabled ? `<button data-user-action="mfa-disable">Disable 2FA</button>` : ""}${!isSelf ? `<button data-user-action="delete" class="danger-text">Delete</button>` : ""}</div></div>`;
    return `<article class="user-card" data-user-id="${user.id}"><div class="user-card-head"><div class="user-avatar">${escapeHtml(initials(user.displayName))}</div><div class="user-head-actions"><span class="status-pill"><span class="status-dot ${statusClass}"></span>${escapeHtml(user.status)}</span>${menu}</div></div><h2>${escapeHtml(user.displayName)}${isSelf ? ' <small>You</small>' : ""}</h2><p class="address">${escapeHtml(user.username)}</p><div class="user-meta"><span>${roleLabel}</span><span>${user.lastLoginAt ? `Last login ${escapeHtml(formatTime(user.lastLoginAt))}` : "Never signed in"}</span></div><div class="user-actions"><button class="button secondary" data-user-action="role" data-value="${roleAction}">Make ${roleAction === "administrator" ? "Administrator" : roleAction === "viewer" ? "Viewer" : "Standard"}</button><button class="button secondary" data-user-action="password">Reset password</button>${lifecycle}</div><div class="card-footer">${statusToggle}</div></article>`;
  }).join("") : '<p class="quiet-state">No matches.</p>') : state.usersLoaded ? '<p class="quiet-state">No users found.</p>' : '<p class="quiet-state">Loading users…</p>';
  document.querySelectorAll("#user-list .user-card").forEach(card => { card.style.position = "relative"; card.style.minHeight = "250px"; card.style.paddingBottom = "64px"; const head = card.querySelector(".user-card-head"), status = head?.querySelector(".status-pill"), footer = card.querySelector(".card-footer"); if (!head || !footer) return; if (status) footer.prepend(status); });
  document.querySelectorAll("#user-list .user-card").forEach(card => { const user = state.users.find(item => item.id === card.dataset.userId); const old = card.querySelector('[data-user-action="role"]'); if (!user || !old) return; const select = document.createElement("select"); select.className = "user-role-select"; select.setAttribute("aria-label", `Role for ${user.username}`); select.innerHTML = '<option value="administrator">Administrator</option><option value="standard">Standard User</option><option value="viewer">Viewer</option>'; select.value = user.role; select.addEventListener("change", async () => { try { await api(`/api/users/${user.id}`, { method:"PATCH", headers:{"Content-Type":"application/json"}, body:JSON.stringify({ role:select.value }) }); await loadFeatureView(); toast("User role updated."); } catch (error) { select.value = user.role; toast(error.message, "error"); } }); old.replaceWith(select); });
}


// --- Account panel (profile, MFA status) --------------------------------------------------
function renderAccount() {
  if (!state.user) return;
  $("#account-display-name").textContent = state.user.displayName || "—";
  $("#account-username").textContent = state.user.username || "—";
  $("#account-role").textContent = state.user.role === "administrator" ? "Administrator" : state.user.role === "viewer" ? "Viewer" : "Standard User";
  const enabled = Boolean(state.user.mfaEnabled);
  const pill = $("#account-mfa-status");
  pill.innerHTML = `<span class="status-dot ${enabled ? "running" : "inactive"}"></span>${enabled ? "On" : "Off"}`;
  $("#account-mfa-enable").classList.toggle("hidden", enabled);
  $("#account-mfa-disable").classList.toggle("hidden", !enabled);
  $("#account-mfa-recovery").classList.toggle("hidden", !enabled);
}


// --- View routing: what data to (re)load and what to show for state.view ------------------
async function loadFeatureView() {
  if (state.view === "certificates") { [state.certificates, state.readiness] = await Promise.all([api("/api/certificates"), api("/api/readiness")]); renderCertificates(); }
  if (state.view === "logs") { ensureLogsAuditOption(); const type = currentLogsType(); if (type === "audit") { applyLogsTypeChrome(type); try { await renderLogsAudit(); } catch (error) { toast(error.message, "error"); } } else { state.logs = await api(`/api/logs?host=${encodeURIComponent(type === "access" ? $("#logs-filter-a").value : "")}`); applyLogsTypeChrome(type); renderLogsAccessAndGateway(); } }
  if (state.view === "performance") { state.performance = await api(`/api/performance?host=${encodeURIComponent($("#performance-host").value)}&hours=${encodeURIComponent($("#performance-range").value || "6")}`); renderPerformance(); }
  if (state.view === "administration") { [state.users, state.settings, state.backups] = await Promise.all([api("/api/users"), api("/api/settings"), api("/api/backups")]); state.usersLoaded = true; renderUsers(); window.renderExtendedViews?.(); }
  if (["redirects","access","documentation"].includes(state.view)) window.renderExtendedViews?.();
  restoreAdminTab();
}
// render() -- the main view switcher. Shows/hides each top-level section based on
// state.view, and for the Hosted/Proxy "management" view, renders the card grid,
// empty state, and summary indicator bar directly.
function render() {
  const viewHash = state.view === "administration" ? `administration/${state.adminTab || "system"}` : state.view;
  if (location.hash !== `#${viewHash}`) history.pushState(null, "", `${location.pathname}${location.search}#${viewHash}`);
  $("#hosted-count").textContent = state.sites.length; $("#proxy-count").textContent = state.proxies.length; $("#streaming-count").textContent = state.streams.length; $("#redirect-count").textContent = state.redirects.length; $("#access-count").textContent = state.accessLists.length; $("#certificate-count").textContent = state.certificates?.summary.total || 0;
  document.querySelectorAll("nav [data-view], .aside-utilities [data-view]").forEach(button => button.classList.toggle("nav-active", button.dataset.view === state.view));
  const overview = state.view === "overview";
  $("#dashboard-view").classList.toggle("hidden", !overview);
  const management = state.view === "hosted" || state.view === "proxies";
  $("#management-view").classList.toggle("hidden", !management); const showManagementToolbar = management || state.view === "streaming" || state.view === "redirects" || state.view === "access"; $("#management-summary").classList.toggle("hidden", !showManagementToolbar); if (showManagementToolbar) { const searchKey = management ? "management" : state.view; const searchInput = $("#management-search"); if (searchInput && document.activeElement !== searchInput) searchInput.value = state.search[searchKey] || ""; }
  $("#certificates-view").classList.toggle("hidden", state.view !== "certificates"); $("#logs-view").classList.toggle("hidden", state.view !== "logs"); $("#performance-view").classList.toggle("hidden", state.view !== "performance"); $("#users-view").classList.toggle("hidden", state.view !== "administration"); $("#account-view").classList.toggle("hidden", state.view !== "account");
  if (state.view === "administration") { const adminTab = state.adminTab || "system"; document.querySelectorAll("[data-admin-tab]").forEach(item => item.classList.toggle("tab-active", item.dataset.adminTab === adminTab)); document.querySelectorAll("[data-admin-panel]").forEach(panel => panel.classList.toggle("hidden", panel.dataset.adminPanel !== adminTab)); }
  $("#streaming-view").classList.toggle("hidden", state.view !== "streaming"); $("#redirects-view").classList.toggle("hidden", state.view !== "redirects"); $("#access-view").classList.toggle("hidden", state.view !== "access"); $("#documentation-view").classList.toggle("hidden", state.view !== "documentation");
  const activeAdminTab = state.view === "administration" ? document.querySelector("[data-admin-tab].tab-active")?.dataset.adminTab : null;
  const adminUsersActive = activeAdminTab === "users", adminGroupsActive = activeAdminTab === "groups", adminApiActive = activeAdminTab === "api";
  $("#open-create").classList.toggle("hidden", !(management || adminUsersActive || adminGroupsActive || adminApiActive || ["streaming","redirects","access"].includes(state.view)) || !canManage()); $("#check-health").classList.toggle("hidden", state.view !== "certificates" || !canAdmin()); $("#refresh-logs").classList.toggle("hidden", state.view !== "logs");
  if (overview) {
    $("#page-title").textContent = "Dashboard";
    $("#page-subtitle").textContent = "Health, activity, and system status at a glance.";
    renderDashboard();
    return;
  }
  if (!management) {
    const headings = { certificates:["Certificates","Expiration, issuer, and certificate-detection status for automatic HTTPS."], logs:["Logs","Access requests, gateway events, and (for administrators) the audit log — pick a type, then filter and search within it."], performance:["Performance","Live and historical request throughput across your gateway."], administration:["Administration","Users, gateway defaults, backups, and updates."], streaming:["Streaming hosts","Forward raw TCP/UDP traffic on a specific port straight to another host and port."], redirects:["Redirect hosts","Send domains to a new destination with clear, predictable rules."], access:["Access Lists","Create reusable network and login protection for your hosts."], documentation:["Documentation","Plain-language guidance and real-world Site Gateway examples."], account:["My Account","Manage your profile, password, and two-factor authentication."] };
    const heading = headings[state.view] || ["Site Gateway",""]; $("#page-title").textContent = heading[0]; $("#page-subtitle").textContent = heading[1];
    $("#open-create").textContent = state.view === "administration" ? (adminGroupsActive ? "＋ Create group" : adminApiActive ? "＋ Create token" : "＋ Create user") : state.view === "streaming" ? "＋ New streaming host" : state.view === "redirects" ? "＋ New redirect host" : state.view === "access" ? "＋ New Access List" : $("#open-create").textContent;
    if (state.view === "streaming") $("#stream-empty").classList.toggle("hidden", !state.loaded || state.streams.length > 0);
    if (state.view === "streaming") { const items = state.streams; const running = items.filter(item => item.status === "running").length, disabled = items.filter(item => item.status === "disabled").length, errors = items.filter(item => item.status === "error").length; $("#running-count").textContent = running; $("#disabled-count").textContent = disabled; $("#error-count").textContent = errors; $("#running-label").textContent = running ? "Running" : "None running"; $("#disabled-label").textContent = disabled ? "Disabled" : "None disabled"; $("#error-label").textContent = errors ? "Needs attention" : "No issues"; $("#running-dot").className = `status-dot ${running ? "running" : "inactive"}`; $("#disabled-dot").className = `status-dot ${disabled ? "disabled" : "inactive"}`; $("#error-dot").className = `status-dot ${errors ? "bad" : "inactive"}`; $(".port-note").classList.add("hidden"); }
    if (state.view === "redirects") $("#redirect-empty .create-trigger").textContent = "Create a redirect host";
    if (state.view === "redirects") $("#redirect-empty").classList.toggle("hidden", !state.loaded || state.redirects.length > 0);
    if (state.view === "redirects") { const items = state.redirects; const running = items.filter(item => item.enabled !== false).length, disabled = items.length - running; $("#running-count").textContent = running; $("#disabled-count").textContent = disabled; $("#error-count").textContent = 0; $("#running-label").textContent = running ? "Running" : "None running"; $("#disabled-label").textContent = disabled ? "Disabled" : "None disabled"; $("#error-label").textContent = "No issues"; $("#running-dot").className = `status-dot ${running ? "running" : "inactive"}`; $("#disabled-dot").className = `status-dot ${disabled ? "disabled" : "inactive"}`; $("#error-dot").className = "status-dot inactive"; $(".port-note").classList.add("hidden"); }
    if (state.view === "certificates") renderCertificates(); else if (state.view === "administration") renderUsers(); else if (state.view === "logs") renderLogs(); else if (state.view === "performance") renderPerformance(); else if (state.view === "account") renderAccount();
    return;
  }
  const allItems = state.view === "hosted" ? state.sites : state.proxies;
  const managementTerm = state.search.management;
  const items = allItems.filter(item => matchesSearch(managementTerm, item.name, item.domain));
  $("#site-grid").innerHTML = items.length ? items.map(state.view === "hosted" ? hostedCard : proxyCard).join("") : (managementTerm ? '<p class="quiet-state">No matches.</p>' : "");
  $("#empty").classList.toggle("hidden", !state.loaded || allItems.length > 0);
  $("#empty .empty-icon").textContent = state.view === "hosted" ? "↗" : "⇌";
  $("#empty h2").textContent = state.view === "hosted" ? "Publish your first site" : "Create your first proxy host";
  $("#empty p").textContent = state.view === "hosted" ? "Upload a ZIP and optionally connect a domain with automatic HTTPS." : "Connect a domain to another container, application, or LAN service.";
  $("#page-title").textContent = state.view === "hosted" ? "Hosted sites" : "Proxy hosts";
  $("#page-subtitle").textContent = state.view === "hosted" ? "Upload and publish websites on a port or domain." : "Route domains securely to applications and containers.";
  $("#open-create").textContent = state.view === "hosted" ? "＋ New hosted site" : "＋ New proxy host";
  $("#open-create").classList.toggle("hidden", !canManage());
  $("#empty .create-trigger").textContent = state.view === "hosted" ? "Create a hosted site" : "Create a proxy host";
  $("#empty .create-trigger").disabled = false;
  $(".port-note").classList.toggle("hidden", state.view === "proxies");
  const running = items.filter(item => item.status === "running").length, disabled = items.filter(item => item.status === "disabled").length, errors = items.filter(item => item.status === "error").length;
  $("#running-count").textContent = running; $("#disabled-count").textContent = disabled; $("#error-count").textContent = errors;
  $("#running-label").textContent = running ? "Running" : "None running"; $("#disabled-label").textContent = disabled ? "Disabled" : "None disabled"; $("#error-label").textContent = errors ? "Needs attention" : "No issues";
  $("#running-dot").className = `status-dot ${running ? "running" : "inactive"}`; $("#disabled-dot").className = `status-dot ${disabled ? "disabled" : "inactive"}`; $("#error-dot").className = `status-dot ${errors ? "bad" : "inactive"}`;
}

// --- Data refresh helpers ------------------------------------------------------------------
// Each entry is the state key a call populates and the fetch that populates it. refresh() (the
// full, unscoped fetch) and refreshCurrentView() (the page-scoped fetch, see below) both build
// their request list from this single map, so adding a new piece of shared state only ever means
// adding one line here.
const REFRESH_ENDPOINTS = {
  sites: () => api("/api/sites"),
  proxies: () => api("/api/proxies"),
  redirects: () => api("/api/redirects"),
  streams: () => api("/api/streams"),
  accessLists: () => api("/api/access-lists"),
  groups: () => canAdmin() ? api("/api/groups") : Promise.resolve([]),
  dashboard: () => api("/api/dashboard"),
  certificates: () => api("/api/certificates"),
  // Which saved icon references (site/proxy) have drifted from their source's current mirrored
  // file -- see findIconUpdates() server-side. Never auto-applied (icons are frozen by design),
  // this only powers a visible "update available" badge with a manual one-click refresh.
  staleIcons: () => api("/api/icons/updates").then(result => new Set((result.items || []).map(entry => `${entry.kind}:${entry.id}`))).catch(() => new Set()),
};
// Which of the keys above each view actually renders. A view not listed here (certificates, logs,
// performance, administration, account, documentation) already loads its own data separately via
// loadFeatureView() and never called refresh() at all, so it isn't included. Overview intentionally
// lists everything: its attention list and the sidebar's per-section counts summarize the whole
// gateway, not one section of it, so a scoped fetch there would defeat the point of the page.
const VIEW_REFRESH_KEYS = {
  overview: Object.keys(REFRESH_ENDPOINTS),
  hosted: ["sites", "staleIcons"],
  proxies: ["proxies", "staleIcons"],
  streaming: ["streams"],
  redirects: ["redirects"],
  access: ["accessLists", "groups"],
};
async function refreshKeys(keys) {
  const results = await Promise.allSettled(keys.map(key => REFRESH_ENDPOINTS[key]()));
  results.forEach((result, index) => { if (result.status === "fulfilled") state[keys[index]] = result.value; });
}
function maybeRefreshPendingProxies() {
  const pending = state.proxies.filter(proxy => proxy.enabled !== false && !proxy.upstream).map(proxy => proxy.id);
  if (pending.length && !state.pendingProxyRefresh) { state.pendingProxyRefresh = true; refreshPendingProxies(pending).finally(() => { state.pendingProxyRefresh = false; }); }
}
// The original, unscoped refresh -- fetches every shared list plus the dashboard and certificate
// summaries in one pass. Kept for cases that genuinely need everything at once: first page load
// (boot()) and the Overview page, whose attention list and counts summarize the entire gateway.
async function refresh() { await refreshKeys(Object.keys(REFRESH_ENDPOINTS)); state.loaded = true; render(); window.renderExtendedViews?.(); maybeRefreshPendingProxies(); }
// The page-scoped refresh: fetches only the state a given view actually renders, instead of
// unconditionally re-fetching sites, proxies, redirects, streams, access lists, groups, the full
// dashboard snapshot, and certificates every single time -- regardless of which one page the user
// is looking at. This was the original, most direct cause behind "refreshing one page refetches
// the whole site": every action (create, edit, toggle, delete) and every manual refresh called the
// same all-8-endpoints refresh() no matter which view triggered it. Sidebar badge counts for
// sections other than the current view are not re-fetched by this path and can go briefly stale
// until the next full refresh() (a fresh page load, or a visit to Overview) -- an intentional
// trade for not fetching data the current page doesn't display.
async function refreshCurrentView() {
  const keys = VIEW_REFRESH_KEYS[state.view] || Object.keys(REFRESH_ENDPOINTS);
  await refreshKeys(keys);
  state.loaded = true; render(); window.renderExtendedViews?.();
  if (keys.includes("proxies")) maybeRefreshPendingProxies();
}
// Polls just /api/proxies for upstream health that wasn't ready yet on the last refresh() --
// e.g. right after a page load or a new proxy, before its first health check has completed.
// This used to call the full refresh() (all 8 endpoints, including two redundant certificate
// walks via /api/dashboard + /api/certificates), up to 3 times in a row -- meaning a single
// pending proxy could quietly trigger 3 extra full-app refetches over 6 seconds. Since all it
// actually needs is fresh upstream status, it now re-fetches only /api/proxies.
async function refreshPendingProxies(ids = []) {
  const pending = new Set(ids.map(String));
  for (const delay of [1000, 2000, 3000]) {
    if (!pending.size) return;
    await new Promise(resolve => setTimeout(resolve, delay));
    try {
      state.proxies = await api("/api/proxies");
      render();
      window.renderExtendedViews?.();
    } catch { /* Keep the last-known proxy list if this poll fails; the next delay tries again. */ }
    for (const proxy of state.proxies) if (pending.has(String(proxy.id)) && proxy.upstream) pending.delete(String(proxy.id));
  }
}
async function refreshDashboard() {
  $("#health-checked").innerHTML = '<span class="live-dot checking"></span>Checking services…';
  try { state.dashboard = await api("/api/dashboard"); renderDashboard(); }
  finally { /* no-op: the Live Health panel's own refresh icon was removed in favor of the page-level refresh button */ }
}
// Populates the Dashboard's hero panel (CPU/memory/disk I/O/disk/network/uptime) directly from
// /api/system/health, the same call and the same renderHeroPanel() the Administration > System
// tab's hero uses, so the two can never show different numbers for the same live stat again.
// Uptime uses sixthSlot: "uptime" here (the System tab uses the default "throughput" slot instead,
// since the Dashboard already has its own live-requests chip elsewhere -- see below). There's no
// separate ticker or anchor for Uptime anymore: formatDuration() only ever shows minute-level
// granularity, so refreshing it on this same 7s poll as everything else is all the precision the
// display needs, and it removes a whole class of ticker/anchor race-condition bugs for free.
async function refreshDashboardHero() {
  try {
    const health = await api("/api/system/health");
    window.renderHeroPanel?.("dashboard-hero", health, { sixthSlot: "uptime" });
    // /api/system/health already computes throughput.liveRequests (the hero just doesn't display
    // it here, since the Dashboard shows it in its own chip instead -- see sixthSlot above).
    // Reuse that number to keep the chip on the same 7s cadence as the hero, instead of leaving it
    // on the separate 30s refreshDashboard() timer, which was the actual bug being reported here.
    const throughputTotal = $("#dash-throughput-total"); if (throughputTotal && health.throughput) throughputTotal.textContent = health.throughput.liveRequests ?? 0;
  }
  catch { /* Hero keeps its last-known values if a poll fails -- same behavior as the System tab's own hero. */ }
}

// --- Boot: session check, initial routing, periodic health/update checks -------------------
function restoreAdminTab() { if (state.view === "administration") document.querySelector(`[data-admin-tab="${state.adminTab || "system"}"]`)?.click(); }
async function boot() {
  const requestedHash = location.hash.slice(1); state.adminTab = requestedHash.startsWith("administration/") ? requestedHash.split("/")[1] || "system" : "system"; if (requestedHash.startsWith("administration/")) history.replaceState(null, "", `${location.pathname}${location.search}#administration`);
  const session = await fetch("/api/session").then(response => response.json());
  $("#login-title").textContent = session.installationSetupPending ? "Welcome to Site Gateway" : "Welcome back";
  $("#login-copy").textContent = session.installationSetupPending ? "Sign in using the administrator credentials you configured during installation." : "Sign in to manage your sites.";
  if (!session.authenticated) return showLogin();
  if (session.setupRequired) { $("#login").classList.add("hidden"); $("#dashboard").classList.add("hidden"); $("#setup-form [name=username]").value = session.user.username; if (!$("#setup-dialog").open) $("#setup-dialog").showModal(); return; }
  state.view = location.hash.slice(1) || "overview"; state.users = []; state.usersLoaded = false; showDashboard(); state.user = session.user; $("#user-label").textContent = session.user?.displayName || session.username; document.querySelectorAll(".admin-only").forEach(element => element.classList.toggle("hidden", !canAdmin())); render(); state.config = await api("/api/config");
  $("#version-label").textContent = `v${state.config.version || "unknown"}`;
  if (!state.loadedVersion) state.loadedVersion = state.config.version;
  $("#port-range").textContent = `${state.config.minPort}–${state.config.maxPort}`; $("#port-help").textContent = `Direct LAN access range: ${state.config.minPort}–${state.config.maxPort}`;
  $("#create-form [name=port]").min = state.config.minPort; $("#create-form [name=port]").max = state.config.maxPort; await refresh(); if (state.view !== "overview") await loadFeatureView();
  if (!state.healthTimer) state.healthTimer = setInterval(() => { if (state.view === "overview" && !$("#dashboard").classList.contains("hidden")) refreshDashboard().catch(error => toast(error.message, "error")); }, 30000);
  // Hosted Sites / Proxy Hosts pages: unlike Overview, these pages have no periodic re-poll of
  // their own upstream health today -- only the one-time maybeRefreshPendingProxies() catch-up
  // for brand-new proxies that have never been checked. That leaves an already-flagged card's
  // stale state (e.g. a red card-alert border) stuck until the user navigates away and back or
  // hits the manual refresh button, even after the underlying upstream recovers and the
  // Dashboard's own attention list has already cleared via its own 30s timer above. This timer
  // closes that gap with the same page-scoped refreshCurrentView() the manual refresh button
  // uses, so a card's border/text updates live while the user is actually looking at the page.
  if (!state.viewHealthTimer) state.viewHealthTimer = setInterval(() => { if ((state.view === "proxies" || state.view === "hosted") && !$("#dashboard").classList.contains("hidden")) refreshCurrentView().catch(() => {}); }, 30000);
  if (!state.updateCheckTimer) state.updateCheckTimer = setInterval(() => { if (!$("#dashboard").classList.contains("hidden")) checkForUpdate().catch(() => {}); }, 60000);
  // Dashboard hero panel: one immediate load so it isn't sitting on dashes until the first
  // 3-second tick, then the same lightweight poll-while-visible pattern as the System tab's
  // hero uses, gated on the Dashboard actually being the visible view. Available to every
  // signed-in user, not just administrators -- /api/system/health is read-only and shows
  // nothing a standard user couldn't already infer from the Dashboard running slow or fast.
  if (state.view === "overview") refreshDashboardHero().catch(() => {});
  if (!state.dashboardHeroTimer) state.dashboardHeroTimer = setInterval(() => { if (state.view === "overview" && !$("#dashboard").classList.contains("hidden")) refreshDashboardHero().catch(() => {}); }, 3000);
}

async function checkForUpdate() {
  if (state.updateAvailable || !state.loadedVersion) return;
  const config = await api("/api/config");
  if (config.version && config.version !== state.loadedVersion) { state.updateAvailable = true; $("#update-banner").classList.remove("hidden"); }
}

// --- Update-available banner --------------------------------------------------------------
$("#update-banner-refresh").addEventListener("click", () => location.reload());
$("#update-banner-dismiss").addEventListener("click", () => { $("#update-banner").classList.add("hidden"); state.updateAvailable = false; });


// --- Login, MFA login, first-run setup, and logout -----------------------------------------
$("#login-form").addEventListener("submit", async event => { event.preventDefault(); $("#login-error").textContent = ""; try { const result = await api("/api/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(Object.fromEntries(new FormData(event.target))) }); if (result?.mfaRequired) { $("#login-form").classList.add("hidden"); $("#mfa-login-form").classList.remove("hidden"); $("#mfa-login-form [name=code]").focus(); return; } event.target.reset(); history.replaceState(null, "", `${location.pathname}${location.search}`); await boot(); } catch (error) { showError("#login-error", error); } });
$("#mfa-login-form").addEventListener("submit", async event => { event.preventDefault(); $("#mfa-login-error").textContent = ""; try { const response = await fetch("/api/login/mfa", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(Object.fromEntries(new FormData(event.target))) }); const body = await response.json().catch(() => ({})); if (!response.ok) throw new Error(body.error || "That code didn't match. Try again."); event.target.reset(); history.replaceState(null, "", `${location.pathname}${location.search}`); await boot(); } catch (error) { showError("#mfa-login-error", error); } });
$("#mfa-login-cancel").addEventListener("click", () => { $("#mfa-login-form").reset(); $("#mfa-login-error").textContent = ""; $("#mfa-login-form").classList.add("hidden"); $("#login-form").classList.remove("hidden"); $("#login-form").elements.password.value = ""; setTimeout(() => $("#login-form").elements.password.focus(), 0); });
$("#setup-form").addEventListener("submit", async event => { event.preventDefault(); $("#setup-error").textContent = ""; try { await api("/api/setup/admin", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(Object.fromEntries(new FormData(event.target))) }); $("#setup-dialog").close(); event.target.reset(); await boot(); showLogin("Administrator account saved. Sign in with your finalized credentials."); } catch (error) { showError("#setup-error", error); } });
$("#setup-dialog").addEventListener("cancel", event => event.preventDefault());
$("#logout").addEventListener("click", async () => { await fetch("/api/logout", { method: "POST" }); showLogin(); });

// --- Dashboard actions: run certificate check, download support report, jump to
//     an attention item's view -------------------------------------------------------------
$("#check-health").addEventListener("click", async event => { const button = event.currentTarget; button.disabled = true; button.textContent = "Checking…"; try { const result = await api("/api/health/check", { method:"POST" }); state.dashboard = result.dashboard; state.certificates = result.certificates; state.readiness = { routes:result.readiness }; renderCertificates(); toast("Certificate and domain checks completed."); } catch (error) { toast(error.message, "error"); } finally { button.disabled = false; button.textContent = "Run certificate check"; } });
$("#download-support")?.addEventListener("click", () => { location.href = "/api/support-report"; });
$("#attention-list").addEventListener("click", event => { const tile = event.target.closest("[data-issue-target]"), target = tile?.dataset.issueTarget, domain = tile?.dataset.issueDomain; if (target) { const [view, adminTab] = target.split("/"); state.view = view; if (view === "administration" && adminTab) state.adminTab = adminTab; render(); Promise.resolve(loadFeatureView()).then(() => { if (domain) { const row = state.certRows?.find(item => item.cert.domain === domain); if (row) openCertificateDetail(row); } }).catch(error => toast(error.message, "error")); } });
$("#attention-list").addEventListener("click", async event => {
  const button = event.target.closest("[data-drift-resync]");
  if (!button) return;
  button.disabled = true; button.textContent = "Resyncing…";
  try {
    await api("/api/gateway/resync", { method: "POST" });
    toast("Gateway configuration re-synced.");
    await refresh();
  } catch (error) { toast(error.message, "error"); button.disabled = false; button.textContent = "Resync now"; }
});

// --- Primary navigation (sidebar view switching) -------------------------------------------
function closeMenus() { document.querySelectorAll(".menu-open").forEach(card => { card.classList.remove("menu-open"); card.querySelector(".menu-button")?.setAttribute("aria-expanded", "false"); }); }
document.querySelectorAll("nav, .aside-utilities, .brand").forEach(nav => nav.addEventListener("click", event => { const button = event.target.closest("[data-view]"); if (button) { closeMenus(); state.view = button.dataset.view; render(); loadFeatureView().catch(error => toast(error.message, "error")); } }));
// The Needs attention tile jumps to its own panel further down the same page (the items inside
// that panel already link to whatever fixes them), so it carries data-scroll-to instead of the
// data-target the other tiles use to switch views.
$("#dashboard-view").addEventListener("click", event => {
  const trigger = event.target.closest("[data-scroll-to]"); if (!trigger) return;
  const panel = document.getElementById(trigger.dataset.scrollTo); if (!panel) return;
  panel.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
  panel.classList.remove("panel-flash"); void panel.offsetWidth; panel.classList.add("panel-flash");
  setTimeout(() => panel.classList.remove("panel-flash"), 1600);
});
$("#dashboard-view").addEventListener("click", event => { const target = event.target.closest("[data-target], [data-view]"); if (!target) return; state.view = target.dataset.target || target.dataset.view; render(); loadFeatureView().catch(error => toast(error.message, "error")); });

// --- Logs & Performance filter controls -----------------------------------------------------
$("#refresh-logs").addEventListener("click", () => loadFeatureView().catch(error => toast(error.message, "error")));
// Generic page-scoped refresh button, shown on every view except Logs (which already has its own
// "Refresh logs" button wired to loadFeatureView()). Uses refreshCurrentView() for the shared-list
// views (Overview, Hosted, Proxy Hosts, Streaming, Redirects, Access Lists) so it fetches only
// what that page renders, and falls back to loadFeatureView() for every other view (Certificates,
// Performance, Administration, Account, Documentation), which already load their own data scoped
// to themselves.
$("#refresh-view").addEventListener("click", async () => {
  const button = $("#refresh-view"); button.disabled = true; button.classList.add("spinning");
  try {
    if (state.view in VIEW_REFRESH_KEYS || state.view === "overview") await refreshCurrentView();
    else await loadFeatureView();
    toast("Refreshed.");
  } catch (error) { toast(error.message, "error"); }
  finally { button.disabled = false; button.classList.remove("spinning"); }
});
$("#logs-type").addEventListener("change", event => { switchLogsType(event.target.value).catch(error => toast(error.message, "error")); });
$("#logs-filter-a").addEventListener("change", () => { const type = currentLogsType(); if (type === "access") loadFeatureView().catch(error => toast(error.message, "error")); else renderLogs(); });
$("#performance-host").addEventListener("change", () => loadFeatureView().catch(error => toast(error.message, "error")));
$("#performance-range").addEventListener("change", () => loadFeatureView().catch(error => toast(error.message, "error")));

// --- Performance: themed error-breakdown popup, replacing the old hover tooltip ------------
function showErrorBreakdown(host, total, breakdown) {
  let dialog = document.querySelector("#error-breakdown-dialog");
  if (!dialog) { dialog = document.createElement("dialog"); dialog.id = "error-breakdown-dialog"; document.body.append(dialog); }
  // Client (4xx) and server (5xx) failures mean very different things, so they are grouped
  // and coloured separately instead of appearing as one flat red list.
  const client = breakdown.filter(item => Number(item.status) < 500), server = breakdown.filter(item => Number(item.status) >= 500);
  const rowsFor = (items, kind) => items.map(item => `<div class="error-breakdown-row ${kind}"><span>${escapeHtml(item.status)}</span><span>${item.count.toLocaleString()}</span></div>`).join("");
  const clientTotal = client.reduce((sum, item) => sum + item.count, 0), serverTotal = server.reduce((sum, item) => sum + item.count, 0);
  const sections = [
    client.length ? `<p class="error-breakdown-group">Client errors · 4xx · ${clientTotal.toLocaleString()}</p><div class="error-breakdown-list">${rowsFor(client, "client-error")}</div>` : "",
    server.length ? `<p class="error-breakdown-group">Server errors · 5xx · ${serverTotal.toLocaleString()}</p><div class="error-breakdown-list">${rowsFor(server, "server-error")}</div>` : ""
  ].join("");
  dialog.innerHTML = `<form method="dialog" class="dialog-card compact"><div class="dialog-heading"><div><p class="eyebrow">Performance · Last 24h</p><h2>${escapeHtml(host)}</h2></div></div><p class="muted">${total.toLocaleString()} error response${total === 1 ? "" : "s"} in the last 24 hours, by status code.</p>${sections || '<p class="quiet-state">No status codes recorded.</p>'}<div class="dialog-actions"><button value="cancel" class="button secondary">Close</button></div></form>`;
  dialog.showModal();
}
function showTopPaths(host, paths) {
  let dialog = document.querySelector("#top-paths-dialog");
  if (!dialog) { dialog = document.createElement("dialog"); dialog.id = "top-paths-dialog"; document.body.append(dialog); }
  const rows = paths.map(item => `<div class="top-paths-row"><span title="${escapeHtml(item.uri)}">${escapeHtml(item.uri)}</span><span>${item.count.toLocaleString()}</span></div>`).join("");
  dialog.innerHTML = `<form method="dialog" class="dialog-card compact"><div class="dialog-heading"><div><p class="eyebrow">Performance · Last 24h</p><h2>${escapeHtml(host)}</h2></div></div><p class="muted">The top 10 most requested paths on this domain in the last 24 hours.</p><div class="top-paths-list">${rows || '<div class="top-paths-row"><span>No requests recorded.</span><span>0</span></div>'}</div><div class="dialog-actions"><button value="cancel" class="button secondary">Close</button></div></form>`;
  dialog.showModal();
}
$("#performance-rows").addEventListener("click", event => {
  const errorButton = event.target.closest("[data-error-host]");
  if (errorButton) { const entry = state.performanceErrorBreakdowns[errorButton.dataset.errorHost]; if (entry) showErrorBreakdown(errorButton.dataset.errorHost, entry.total, entry.breakdown); return; }
  const pathsButton = event.target.closest("[data-paths-host]");
  if (pathsButton) { const paths = state.performanceTopPaths?.[pathsButton.dataset.pathsHost]; if (paths) showTopPaths(pathsButton.dataset.pathsHost, paths); }
});
$("#performance-hide-unconfigured").addEventListener("change", event => { state.performanceHideUnconfigured = event.target.checked; renderPerformance(); });
$("#logs-filter-b").addEventListener("change", renderLogs);
$("#logs-method").addEventListener("change", renderLogs);
let logsSearchTimer;
$("#logs-search").addEventListener("input", () => { clearTimeout(logsSearchTimer); logsSearchTimer = setTimeout(renderLogs, 300); });
let managementSearchTimer;
$("#management-search")?.addEventListener("input", event => {
  const key = state.view === "hosted" || state.view === "proxies" ? "management" : state.view;
  state.search[key] = event.target.value;
  clearTimeout(managementSearchTimer);
  managementSearchTimer = setTimeout(() => render(), 300);
});
let userSearchTimer;
$("#user-search")?.addEventListener("input", event => {
  state.search.users = event.target.value;
  clearTimeout(userSearchTimer);
  userSearchTimer = setTimeout(() => renderUsers(), 300);
});
let certSearchTimer;
$("#certificate-search")?.addEventListener("input", event => {
  state.search.certificates = event.target.value;
  clearTimeout(certSearchTimer);
  certSearchTimer = setTimeout(() => renderCertificates(), 300);
});

// --- "Create" dialog: opens the right create form/dialog for the current view --------------
function openCreate() {
  if (state.view === "administration" && state.adminTab === "groups") { openNewGroupEditor(); return; }
  if (state.view === "administration" && state.adminTab === "api") { openCreateApiTokenDialog(); return; }
  if (state.view === "administration") { $("#user-form").reset(); $("#user-error").textContent = ""; return $("#user-dialog").showModal(); }
  if (state.view === "streaming") { $("#stream-form").reset(); delete $("#stream-form").dataset.editing; $("#stream-title").textContent = "Create a streaming host"; $("#stream-form .button.primary").textContent = "Create streaming host"; $("#stream-error").textContent = ""; return $("#stream-dialog").showModal(); }
  if (state.view === "redirects") { $("#redirect-form").reset(); delete $("#redirect-form").dataset.editing; $("#redirect-error").textContent = ""; return $("#redirect-dialog").showModal(); }
  if (state.view === "access") { $("#access-form").reset(); delete $("#access-form").dataset.editing; $("#access-error").textContent = ""; $("#access-form .access-create-guidance")?.remove(); const assignmentSummary = $("#access-assignment-summary"); assignmentSummary?.classList.add("hidden"); if (assignmentSummary) assignmentSummary.innerHTML = ""; window.renderCredentialEditor?.([]); return $("#access-dialog").showModal(); }
  if (state.view === "proxies") { $("#proxy-form").reset(); $("#proxy-form").querySelectorAll("details").forEach(details => details.open = false); $("#custom-certificate-fields").classList.remove("custom-certificate-visible"); $("#proxy-error").textContent = ""; return $("#proxy-dialog").showModal(); }
  $("#create-form").reset(); $("#create-form").querySelectorAll("details").forEach(details => details.open = false); $("#create-error").textContent = ""; const used = new Set(state.sites.map(site => site.port)); let port = state.config.minPort; while (used.has(port)) port++; $("#create-form [name=port]").value = port; $("#create-dialog").showModal();
}
$("#open-create").addEventListener("click", openCreate);

// --- Global dialog/menu behavior (Escape to close menus, dialog close resets state) ---------
document.addEventListener("click", event => { if (event.target.closest(".create-trigger")) openCreate(); if (event.target.closest(".close-dialog")) event.target.closest("dialog").close(); if (!event.target.closest(".menu-wrap")) closeMenus(); });
document.addEventListener("keydown", event => { if (event.key === "Escape") closeMenus(); });
document.querySelectorAll("dialog").forEach(dialog => dialog.addEventListener("close", () => { closeMenus(); dialog.querySelectorAll('input[type="password"]').forEach(input => input.value = ""); }));

// --- Hosted Sites & Proxy Hosts: create form submit handlers --------------------------------
$("#create-form").addEventListener("submit", async event => { event.preventDefault(); const button = resolveSubmitter(event); button.disabled = true; button.textContent = "Publishing…"; $("#create-error").textContent = ""; try { const created = await api("/api/sites", { method: "POST", body: new FormData(event.target) }); $("#create-dialog").close(); await refreshCurrentView(); toast(created?.custom404Missing ? "Hosted site created, but it has no 404.html, so visitors will see the default 404 page." : "Hosted site created and gateway applied."); } catch (error) { showError("#create-error", error); } finally { button.disabled = false; button.textContent = "Create & publish"; } });
$("#proxy-form").addEventListener("submit", async event => { event.preventDefault(); const button = resolveSubmitter(event); button.disabled = true; button.textContent = "Publishing…"; $("#proxy-error").textContent = ""; const form = new FormData(event.target), certificate = form.get("certificateFile"), privateKey = form.get("privateKeyFile"), wantsCustom = form.get("tls") === "custom"; if (wantsCustom && (!certificate?.size || !privateKey?.size)) { $("#proxy-error").textContent = "Choose both the certificate and private key for Custom HTTPS."; button.disabled = false; button.textContent = "Create & publish"; return; } const body = advancedFormBody(form, Object.fromEntries(form)); delete body.certificateFile; delete body.privateKeyFile; if (wantsCustom) body.tls = "http"; try { const created = await api("/api/proxies", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }); if (wantsCustom) { const files = new FormData(); files.append("certificate", certificate); files.append("privateKey", privateKey); await api(`/api/proxies/${created.id}/certificate`, { method:"POST", body:files }); } $("#proxy-dialog").close(); await refreshCurrentView(); toast(wantsCustom ? "Proxy host created with its custom certificate." : "Proxy host created. Certificate provisioning runs automatically."); } catch (error) { showError("#proxy-error", error); } finally { button.disabled = false; button.textContent = "Create & publish"; } });


// --- Health-check field visibility polish for the create forms ------------------------------
function ensureHostedHealthFields() { [document.querySelector("#create-form details"), document.querySelector("#settings-hosted-advanced")].forEach(details => { if (!details || details.querySelector("[name=healthEnabled]")) return; const access = details.querySelector("[name=accessListId]")?.closest("label"); if (!access) return; access.insertAdjacentHTML("afterend", '<label>Health-check path<input name="healthPath" value="/"></label><label>Health-check method<select name="healthMethod"><option value="GET">GET — retrieve a response</option><option value="HEAD">HEAD — headers only</option></select></label><label>Expected status<input name="healthExpected" value="200-499"><small>Examples: 200, 200,204, or 200-399.</small></label><label>Timeout in seconds<input name="healthTimeoutSeconds" type="number" min="1" max="60" value="4"></label><label>Retries<input name="healthRetries" type="number" min="0" max="3" value="0"></label><label class="check-control"><input name="healthEnabled" type="checkbox" checked><span>Monitor this site</span></label>'); }); }
setInterval(ensureHostedHealthFields, 300);

// --- Hosted/Proxy edit ( "Domain & TLS" / "Edit proxy host" ) settings dialog ---------------
function openSettings(kind, id) {
  if (kind === "hosted") kind = "site";
  const item = (kind === "proxy" ? state.proxies : state.sites).find(value => value.id === id); if (!item) return; state.editing = { kind, id }; const form = $("#settings-form"); form.reset(); form.querySelectorAll("details").forEach(details => details.open = false);
  $("#settings-title").textContent = kind === "proxy" ? "Edit proxy host" : "Domain & TLS"; $("#settings-name-wrap").classList.remove("hidden"); $("#settings-target-wrap").classList.toggle("hidden", kind !== "proxy"); $("#settings-advanced").classList.toggle("hidden", kind !== "proxy"); $("#settings-hosted-advanced").classList.toggle("hidden", kind !== "site");
  form.elements.name.value = item.name || ""; form.elements.domain.value = item.domain || ""; form.elements.target.value = item.target || ""; form.elements.tls.value = item.tls || "automatic"; form.elements.hsts.checked = Boolean(item.hsts); if (form.elements.settingsAccessListId) form.elements.settingsAccessListId.value = item.accessListId || "";
  if (kind === "proxy") {
    const scope = "#settings-advanced";
    setScoped(form, scope, "accessListId", item.accessListId || ""); setScoped(form, scope, "healthPath", item.healthPath || "/"); setScoped(form, scope, "healthMethod", item.healthMethod || "GET"); setScoped(form, scope, "healthExpected", item.healthExpected || "200-499"); setScoped(form, scope, "healthTimeoutSeconds", item.healthTimeoutSeconds || 4); setScoped(form, scope, "healthEnabled", item.healthEnabled !== false); setScoped(form, scope, "compression", item.compression || "automatic");
    form.elements.customLocationsText.value = (item.locations || []).map(location => `${location.path} | ${location.target} | ${location.stripPrefix ? "strip" : "preserve"}`).join("\n");
    setScoped(form, scope, "requestHeadersText", (item.requestHeaders || []).map(header => `${header.name}: ${header.value}`).join("\n")); setScoped(form, scope, "responseHeadersText", (item.responseHeaders || []).map(header => `${header.name}: ${header.value}`).join("\n"));
    form.elements.upstreamTlsServerName.value = item.upstreamTlsServerName || ""; setScoped(form, scope, "upstreamTlsInsecure", Boolean(item.upstreamTlsInsecure)); setScoped(form, scope, "hstsSubdomains", Boolean(item.hstsSubdomains)); setScoped(form, scope, "customConfig", item.customConfig || ""); form.elements.upstreamsText.value = (item.upstreams || []).join("\n"); setScoped(form, scope, "lbPolicy", item.lbPolicy || "random");
  }
  if (kind === "site") {
    const scope = "#settings-hosted-advanced";
    $("#custom404-missing-note")?.classList.toggle("hidden", !item.custom404Missing); setScoped(form, scope, "spaMode", Boolean(item.spaMode)); setScoped(form, scope, "keepDirectPortOpen", Boolean(item.keepDirectPortOpen)); setScoped(form, scope, "custom404", Boolean(item.custom404)); setScoped(form, scope, "cachePolicy", item.cachePolicy || "off");
    setScoped(form, scope, "healthPath", item.healthPath || "/"); setScoped(form, scope, "healthMethod", item.healthMethod || "GET"); setScoped(form, scope, "healthExpected", item.healthExpected || "200-499"); setScoped(form, scope, "healthTimeoutSeconds", item.healthTimeoutSeconds || 4); setScoped(form, scope, "healthRetries", item.healthRetries || 0); setScoped(form, scope, "healthEnabled", item.healthEnabled !== false); setScoped(form, scope, "accessListId", item.accessListId || ""); setScoped(form, scope, "compression", item.compression || "automatic"); setScoped(form, scope, "requestHeadersText", (item.requestHeaders || []).map(header => `${header.name}: ${header.value}`).join("\n")); setScoped(form, scope, "responseHeadersText", (item.responseHeaders || []).map(header => `${header.name}: ${header.value}`).join("\n")); setScoped(form, scope, "hstsSubdomains", Boolean(item.hstsSubdomains)); setScoped(form, scope, "customConfig", item.customConfig || "");
  }
  $("#settings-error").textContent = ""; if (form.elements.domainsText) form.elements.domainsText.value = (item.domains || []).filter(domain => domain !== item.domain).join("\n"); $("#settings-dialog").showModal();
  document.querySelector("#settings-form .custom-certificate-fields")?.classList.toggle("custom-certificate-visible", kind === "proxy" && form.elements.tls.value === "custom");
}


// --- Hosted/Proxy card actions: toggle / edit / delete / replace files / change icon --------
$("#site-grid").addEventListener("click", async event => {
  const card = event.target.closest(".site-card"); if (!card) return; const action = event.target.closest("[data-action]")?.dataset.action, kind = card.dataset.kind;
  if (event.target.closest(".menu-button")) { const opening = !card.classList.contains("menu-open"); closeMenus(); card.classList.toggle("menu-open", opening); card.querySelector(".menu-button").setAttribute("aria-expanded", String(opening)); return; } if (!action) return;
  closeMenus();
  if (action === "toggle") { const toggleButton = event.target.closest(".toggle"), wasOn = toggleButton.classList.contains("on"); toggleButton.classList.toggle("on", !wasOn); toggleButton.disabled = true; const base = kind === "proxy" ? "proxies" : "sites"; try { await api(`/api/${base}/${card.dataset.id}/toggle`, { method: "POST" }); await refreshCurrentView(); toast("Status and gateway configuration updated."); } catch (error) { toggleButton.classList.toggle("on", wasOn); toggleButton.disabled = false; toast(error.message || "Could not update status.", "error"); } }
  if (action === "settings") openSettings(kind, card.dataset.id);
  if (action === "delete") { state.pendingDelete = { kind, id: card.dataset.id }; $("#confirm-title").textContent = kind === "proxy" ? "Delete this proxy host?" : "Delete this hosted site?"; $("#confirm-copy").textContent = kind === "proxy" ? "Its domain route will be removed from the gateway." : "Its route and uploaded files will be permanently removed."; $("#confirm-dialog").showModal(); }
  if (action === "replace") { state.pendingReplace = card.dataset.id; $("#replace-files").click(); }
  if (action === "icon") openIconPicker(kind, card.dataset.id);
  if (action === "refresh-icon") {
    const base = kind === "proxy" ? "proxies" : "sites";
    const target = (kind === "proxy" ? state.proxies : state.sites).find(entry => entry.id === card.dataset.id);
    if (target?.iconSlug) { try { await api(`/api/${base}/${card.dataset.id}/icon`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ slug: target.iconSlug }) }); await refreshCurrentView(); toast("Icon updated to the latest upstream version."); } catch (error) { toast(error.message || "Could not update the icon.", "error"); } }
  }
  if (action === "caddy-config") openCaddyConfig(kind === "proxy" ? "proxies" : "sites", card.dataset.id);
});

// --- Redirect card actions delegated from the site grid (menu open/close, edit/
//     icon/delete/toggle) ---------------------------------------------------------------------
document.querySelector("#redirect-list")?.addEventListener("click", event => {
  const card = event.target.closest(".redirect-card"); if (!card) return;
  if (event.target.closest(".menu-button")) { const opening = !card.classList.contains("menu-open"); closeMenus(); card.classList.toggle("menu-open", opening); card.querySelector(".menu-button")?.setAttribute("aria-expanded", String(opening)); return; }
  const action = event.target.closest("[data-redirect-action]")?.dataset.redirectAction; if (action === "icon") { closeMenus(); openIconPicker("redirect", card.dataset.redirectId); }
  if (action === "caddy-config") { closeMenus(); openCaddyConfig("redirects", card.dataset.redirectId); }
});

// --- "View Caddy config" popout --------------------------------------------------------------
// Two overlapping rectangles, inline so it inherits currentColor from .icon-button.
const COPY_ICON_SVG = '<svg class="copy-icon" viewBox="0 0 16 16" aria-hidden="true" focusable="false"><rect x="5.4" y="1.4" width="9.2" height="9.2" rx="1.8" fill="none" stroke="currentColor" stroke-width="1.4"></rect><rect x="1.4" y="5.4" width="9.2" height="9.2" rx="1.8" fill="none" stroke="currentColor" stroke-width="1.4"></rect></svg>';
function caddyConfigDialog() {
  let dialog = document.querySelector("#caddy-config-dialog");
  if (!dialog) { dialog = document.createElement("dialog"); dialog.id = "caddy-config-dialog"; document.body.append(dialog); }
  return dialog;
}
async function openCaddyConfig(kind, id) {
  const dialog = caddyConfigDialog();
  dialog.innerHTML = '<form method="dialog" class="dialog-card"><div class="dialog-heading"><div><p class="eyebrow">Gateway configuration</p><h2>Loading…</h2></div></div><p class="muted">Reading the deployed configuration for this route.</p><div class="dialog-actions"><button value="cancel" class="button secondary">Close</button></div></form>';
  if (!dialog.open) dialog.showModal();
  try {
    const result = await api(`/api/${kind}/${encodeURIComponent(id)}/caddy-config`);
    dialog.innerHTML = `<form method="dialog" class="dialog-card"><div class="dialog-heading"><div><p class="eyebrow">Gateway configuration</p><h2>${escapeHtml(result.name)}</h2></div><button type="button" class="icon-button" id="copy-caddy-config" aria-label="Copy configuration" title="Copy configuration">${COPY_ICON_SVG}</button></div><p class="muted">This is the exact block Site Gateway writes into the Caddyfile for this route, annotated with what each directive does.</p><pre class="caddy-config-pre">${escapeHtml(result.config)}</pre><div class="dialog-actions"><button value="cancel" class="button secondary">Close</button></div></form>`;
    dialog.querySelector("#copy-caddy-config").addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(result.config); toast("Configuration copied."); }
      catch { toast("Your browser blocked clipboard access.", "error"); }
    });
  } catch (error) {
    dialog.innerHTML = `<form method="dialog" class="dialog-card"><div class="dialog-heading"><div><p class="eyebrow">Gateway configuration</p><h2>Not available</h2></div></div><p class="muted">${escapeHtml(error.message)}</p><div class="dialog-actions"><button value="cancel" class="button secondary">Close</button></div></form>`;
  }
}
window.openCaddyConfig = openCaddyConfig;


// --- Delete confirmation dialog and replace-files handler ------------------------------------
$("#confirm-dialog").addEventListener("close", async () => { if ($("#confirm-dialog").returnValue === "confirm" && state.pendingDelete) { const base = state.pendingDelete.kind === "proxy" ? "proxies" : "sites"; await api(`/api/${base}/${state.pendingDelete.id}`, { method: "DELETE" }); await refreshCurrentView(); toast("Entry deleted and gateway updated."); } state.pendingDelete = null; });
$("#replace-files").addEventListener("change", async event => { if (!event.target.files[0] || !state.pendingReplace) return; const data = new FormData(); data.append("files", event.target.files[0]); try { await api(`/api/sites/${state.pendingReplace}/files`, { method: "POST", body: data }); toast("Site files updated."); } catch (error) { toast(error.message, "error"); } event.target.value = ""; state.pendingReplace = null; });


// --- Icon picker dialog: search, upload, URL, and reset-to-fallback -------------------------
function openIconPicker(kind, id) {
  state.iconTarget = { kind, id }; $("#icon-search").value = ""; $("#icon-url").value = ""; $("#icon-upload").value = ""; $("#icon-error").textContent = ""; $("#icon-results").innerHTML = '<p class="quiet-state">Enter at least two characters to search.</p>';
  renderIconReviewGate();
  $("#icon-dialog").showModal();
  if (!$("#icon-review-gate").classList.contains("hidden")) return; // Gated -- nothing else to load or focus yet.
  setTimeout(() => $("#icon-search").focus(), 0);
  loadIconMirrorStatus();
}
// Blocks the picker's functional controls (search/upload/URL/results) until an administrator has
// explicitly saved the Icon library storage setting at least once (state.config.iconLibraryReviewed,
// set server-side by PATCH /api/settings only when an iconLibrary save actually happens -- see
// renderIconLibraryPanel() in features.js). Administrators get a one-click link to the setting;
// Standard/Viewer users can't act on it themselves, so they're pointed at asking an administrator
// instead of being shown a settings link they have no access to use.
function renderIconReviewGate() {
  const gate = $("#icon-review-gate"), controls = $("#icon-picker-controls"), action = $("#icon-review-gate-action");
  const reviewed = state.config?.iconLibraryReviewed !== false; // Default to "not gated" if /api/config hasn't loaded yet.
  gate.classList.toggle("hidden", reviewed);
  controls.classList.toggle("hidden", !reviewed);
  $("#save-icon-url").classList.toggle("hidden", !reviewed);
  $("#reset-icon").classList.toggle("hidden", !reviewed);
  if (reviewed) return;
  if (canAdmin()) {
    $("#icon-review-gate-message").textContent = "Please review and set the icon library storage option in Administration → System before the icon picker can be used.";
    action.classList.remove("hidden");
  } else {
    $("#icon-review-gate-message").textContent = "An administrator needs to review the icon library storage setting in Administration → System before the icon picker can be used. Ask an administrator to open it and save a choice.";
    action.classList.add("hidden");
  }
}
$("#icon-review-gate-action").addEventListener("click", () => {
  $("#icon-dialog").close();
  location.hash = "#administration/system";
  state.view = "administration"; state.adminTab = "system";
  render(); loadFeatureView().catch(error => toast(error.message, "error"));
});

function iconMirrorStatusLine(source, info) {
  const label = { "dashboard-icons": "Dashboard Icons", "selfhst": "selfh.st Icons", "lucide": "Symbols" }[source] || source;
  const statusText = info.status === "running" ? "syncing\u2026" : info.status === "error" ? `sync failed${info.lastError ? ` (${info.lastError})` : ""}` : info.mirrored ? `${info.mirrored.toLocaleString()} icons mirrored` : "not yet mirrored";
  return `<span class="icon-mirror-source"><strong>${label}:</strong> ${statusText}${info.status !== "running" ? ` <button type="button" class="link-button" data-sync-source="${source}">Sync now</button>` : ""}</span>`;
}

let iconLibraryReady = true;

// The icon library search endpoint only sees icons that have actually completed a mirror sync
// (no live upstream fallback, no flat catalog file). On a brand-new install that means search is
// briefly unusable until the first sync finishes -- so gate the field and explain why instead of
// silently returning empty results, and re-check every few seconds until it's ready.
async function loadIconMirrorStatus() {
  const el = $("#icon-mirror-status");
  if (!el) return;
  try {
    const { sources } = await api("/api/icons/mirror/status");
    el.innerHTML = Object.entries(sources).map(([source, info]) => iconMirrorStatusLine(source, info)).join(" \u00b7 ");
    iconLibraryReady = Object.values(sources).some(info => info.mirrored > 0);
    $("#icon-search").disabled = !iconLibraryReady;
    if (!iconLibraryReady) {
      $("#icon-results").innerHTML = '<p class="quiet-state">Building the icon library for the first time \u2014 this can take a few minutes. Search will work once at least one source finishes syncing.</p>';
    } else if ($("#icon-search").value.trim().length < 2) {
      $("#icon-results").innerHTML = '<p class="quiet-state">Enter at least two characters to search.</p>';
    }
    // Keep polling as long as ANY source is still running, not just until search unlocks --
    // otherwise a source that's still syncing after the first one finishes gets stuck showing
    // "syncing..." in the status line until the dialog is closed and reopened.
    if (Object.values(sources).some(info => info.status === "running") && $("#icon-dialog").open) setTimeout(loadIconMirrorStatus, 4000);
  } catch { el.innerHTML = ""; }
}

$("#icon-mirror-status")?.addEventListener("click", async event => {
  const source = event.target.closest("[data-sync-source]")?.dataset.syncSource;
  if (!source) return;
  event.target.disabled = true;
  try { await api(`/api/icons/mirror/${source}/sync`, { method: "POST" }); toast("Icon mirror sync started."); setTimeout(loadIconMirrorStatus, 1500); }
  catch (error) { toast(error, "error"); }
});
let iconSearchTimer;
$("#icon-search").addEventListener("input", event => {
  clearTimeout(iconSearchTimer); const query = event.target.value.trim(); $("#icon-error").textContent = "";
  if (!iconLibraryReady) return;
  if (query.length < 2) { $("#icon-results").innerHTML = '<p class="quiet-state">Enter at least two characters to search.</p>'; return; }
  $("#icon-results").innerHTML = '<p class="quiet-state">Searching…</p>';
  iconSearchTimer = setTimeout(async () => {
    try {
      const results = await api(`/api/icons/search?q=${encodeURIComponent(query)}`);
      $("#icon-results").innerHTML = results.length ? results.map(icon => `<button type="button" class="icon-choice" data-slug="${escapeHtml(icon.slug)}"><img src="${escapeHtml(icon.preview)}" alt="" data-fallback="${escapeHtml(initials(icon.label))}" onerror="this.onerror=null;this.replaceWith(document.createTextNode(this.dataset.fallback));"><span>${escapeHtml(icon.label)}</span></button>`).join("") : '<p class="quiet-state">No matching icons found.</p>';
    } catch (error) { $("#icon-results").innerHTML = ""; showError("#icon-error", error); }
  }, 280);
});
async function refreshIconTargetView() { await refresh(); if (state.iconTarget?.kind === "tokens") await window.loadApiTokens?.(); }
async function saveIcon(slug) {
  if (!state.iconTarget) return; const base = state.iconTarget.kind === "proxy" ? "proxies" : state.iconTarget.kind === "redirect" ? "redirects" : state.iconTarget.kind === "streams" ? "streams" : state.iconTarget.kind === "access" ? "access-lists" : state.iconTarget.kind === "users" ? "users" : state.iconTarget.kind === "groups" ? "groups" : state.iconTarget.kind === "tokens" ? "tokens" : "sites";
  $("#icon-error").textContent = "";
  try {
    await api(`/api/${base}/${state.iconTarget.id}/icon`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ slug }) });
    $("#icon-dialog").close(); await refreshIconTargetView(); toast(slug ? "Icon saved locally." : "Two-letter fallback restored.");
  } catch (error) { showError("#icon-error", error); }
}
$("#icon-results").addEventListener("click", event => { const choice = event.target.closest("[data-slug]"); if (choice) saveIcon(choice.dataset.slug); });
$("#reset-icon").addEventListener("click", event => { event.preventDefault(); saveIcon(""); });
$("#icon-upload").addEventListener("change", async event => {
  const file = event.target.files[0]; if (!file || !state.iconTarget) return;
  const data = new FormData(); data.append("icon", file); $("#icon-error").textContent = "";
  try { const base = state.iconTarget.kind === "proxy" ? "proxies" : state.iconTarget.kind === "redirect" ? "redirects" : state.iconTarget.kind === "streams" ? "streams" : state.iconTarget.kind === "access" ? "access-lists" : state.iconTarget.kind === "users" ? "users" : state.iconTarget.kind === "groups" ? "groups" : state.iconTarget.kind === "tokens" ? "tokens" : "sites"; await api(`/api/${base}/${state.iconTarget.id}/icon`, { method: "POST", body: data }); $("#icon-dialog").close(); await refreshIconTargetView(); toast("Custom icon saved locally."); }
  catch (error) { showError("#icon-error", error); }
});
$("#save-icon-url").addEventListener("click", async () => {
  const value = $("#icon-url").value.trim(); if (!/^https:\/\//i.test(value)) { $("#icon-error").textContent = "Enter a trusted HTTPS image URL."; return; }
  if (!state.iconTarget) return; const base = state.iconTarget.kind === "proxy" ? "proxies" : state.iconTarget.kind === "redirect" ? "redirects" : state.iconTarget.kind === "streams" ? "streams" : state.iconTarget.kind === "access" ? "access-lists" : state.iconTarget.kind === "users" ? "users" : state.iconTarget.kind === "groups" ? "groups" : state.iconTarget.kind === "tokens" ? "tokens" : "sites";
  try { await api(`/api/${base}/${state.iconTarget.id}/icon`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: value }) }); $("#icon-dialog").close(); await refreshIconTargetView(); toast("Icon URL saved."); }
  catch (error) { showError("#icon-error", error); }
});

// --- User management: create, edit (role/status), password reset, delete --------------------
$("#user-form").addEventListener("submit", async event => {
  event.preventDefault(); const button = resolveSubmitter(event); button.disabled = true; $("#user-error").textContent = "";
  try {
    await api("/api/users", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(Object.fromEntries(new FormData(event.target))) });
    $("#user-dialog").close(); await loadFeatureView(); toast("User created.");
  } catch (error) { showError("#user-error", error); }
  finally { button.disabled = false; }
});

function themedUserConfirm(message, title = "Confirm action") { let dialog = document.querySelector("#user-confirm-dialog"); if (!dialog) { dialog = document.createElement("dialog"); dialog.id = "user-confirm-dialog"; document.body.append(dialog); } dialog.innerHTML = `<form method="dialog" class="dialog-card compact"><div class="dialog-heading"><div><p class="eyebrow">Administration</p><h2>${escapeHtml(title)}</h2></div></div><p class="muted">${escapeHtml(message)}</p><div class="dialog-actions"><button value="cancel" class="button secondary">Cancel</button><button value="confirm" class="button danger">Confirm</button></div></form>`; dialog.showModal(); return new Promise(resolve => dialog.addEventListener("close", () => resolve(dialog.returnValue === "confirm"), { once: true })); }
$("#user-list").addEventListener("click", async event => {
  const menuCard = event.target.closest(".user-card");
  if (menuCard && event.target.closest(".menu-button")) { const opening = !menuCard.classList.contains("menu-open"); closeMenus(); menuCard.classList.toggle("menu-open", opening); menuCard.querySelector(".menu-button")?.setAttribute("aria-expanded", String(opening)); return; }
  const button = event.target.closest("[data-user-action]"); if (!button) return;
  const card = button.closest("[data-user-id]"); const user = state.users.find(item => item.id === card?.dataset.userId); if (!user) return;
  if (button.dataset.userAction === "icon") { closeMenus(); openIconPicker("users", user.id); return; }
  if (button.dataset.userAction === "password") {
    closeMenus();
    state.passwordTarget = user.id; $("#password-form").reset(); $("#password-error").textContent = ""; $("#password-title").textContent = `Reset ${user.username} password`; $("#password-dialog").showModal(); return;
  }
  if (button.dataset.userAction === "mfa-disable") {
    closeMenus();
    if (!await themedUserConfirm(`Disable two-factor authentication for “${user.username}”? They’ll be able to sign in with just their password until they set it up again.`, "Disable 2FA")) return;
    button.disabled = true;
    try { await api(`/api/users/${user.id}/mfa/disable`, { method: "POST" }); await loadFeatureView(); toast("Two-factor authentication disabled."); } catch (error) { toast(error.message, "error"); } finally { button.disabled = false; }
    return;
  }
  if (button.dataset.userAction === "delete") {
    closeMenus();
    if (!await themedUserConfirm(`Permanently delete user “${user.username}”? This cannot be undone.`, "Delete user")) return;
    button.disabled = true;
    try { await api(`/api/users/${user.id}`, { method: "DELETE" }); await loadFeatureView(); toast("User deleted."); } catch (error) { toast(error.message, "error"); } finally { button.disabled = false; }
    return;
  }
  button.disabled = true;
  try {
    const body = button.dataset.userAction === "role" ? { role: button.dataset.value } : { status: button.dataset.value };
    await api(`/api/users/${user.id}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    await loadFeatureView(); toast("User updated.");
  } catch (error) { toast(error.message, "error"); }
  finally { button.disabled = false; }
});

$("#password-form").addEventListener("submit", async event => {
  event.preventDefault(); const button = resolveSubmitter(event); button.disabled = true; $("#password-error").textContent = "";
  try {
    await api(`/api/users/${state.passwordTarget}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password: new FormData(event.target).get("password") }) });
    $("#password-dialog").close(); state.passwordTarget = null; await loadFeatureView(); toast("Password reset.");
  } catch (error) { showError("#password-error", error); }
  finally { button.disabled = false; }
});

// --- Hash-based routing: back/forward and deep links (#view or #administration/tab) ---------
window.addEventListener("hashchange", () => {
  if (!state.user) return; // Not logged in yet; boot() handles initial routing.
  const requestedHash = location.hash.slice(1);
  state.adminTab = requestedHash.startsWith("administration/") ? requestedHash.split("/")[1] || "system" : "system";
  if (requestedHash.startsWith("administration/")) history.replaceState(null, "", `${location.pathname}${location.search}#administration`);
  state.view = location.hash.slice(1) || "overview";
  render();
  loadFeatureView().catch(error => toast(error.message, "error"));
});

boot().catch(error => toast(error.message, "error"));


// --- Proxy form: keep the upstream-TLS fields in sync with the target URL scheme ------------
function syncUpstreamTlsControls(form) {
  if (!form || !form.elements.target) return;
  const targets = [form.elements.target.value, form.elements.upstreamsText?.value || ""].join("\n").split(/\n+/).map(value => value.trim()).filter(Boolean);
  const https = targets.length > 0 && targets.every(value => /^https:\/\//i.test(value));
  const tlsName = form.elements.upstreamTlsServerName, tlsSkip = form.elements.upstreamTlsInsecure;
  [tlsName, tlsSkip].forEach(input => { if (!input) return; input.disabled = !https; input.closest("label")?.classList.toggle("control-disabled", !https); });
  if (tlsSkip && !https) tlsSkip.checked = false;
  const help = tlsSkip?.closest("label")?.querySelector("small");
  if (help) help.textContent = https ? "Use only for a trusted internal HTTPS service with a self-signed or hostname-mismatched certificate." : "Available only when the upstream uses HTTPS.";

  const lbPolicy = form.elements.lbPolicy;
  if (lbPolicy) { const poolTargets = String(form.elements.upstreamsText?.value || "").split("\n").map(value => value.trim()).filter(Boolean); const multi = poolTargets.length > 1; lbPolicy.disabled = !multi; lbPolicy.closest("label")?.classList.toggle("control-disabled", !multi); if (!multi) lbPolicy.value = "random"; }
}

document.addEventListener("input", event => { if (event.target.matches('#proxy-form [name="target"],#proxy-form [name="upstreamsText"],#settings-form [name="target"],#settings-form [name="upstreamsText"]')) syncUpstreamTlsControls(event.target.form); });
document.addEventListener("change", event => { if (event.target.matches('#proxy-form [name="target"],#proxy-form [name="upstreamsText"],#settings-form [name="target"],#settings-form [name="upstreamsText"]')) syncUpstreamTlsControls(event.target.form); });
document.querySelectorAll("#proxy-form,#settings-form").forEach(form => syncUpstreamTlsControls(form));

// --- Misc global click delegation (create triggers, generic [data-action] handlers) ---------
document.addEventListener("click", event => { if (event.target.closest(".create-trigger,[data-action=edit],[data-card-action=edit]")) setTimeout(() => { syncUpstreamTlsControls(document.querySelector("#proxy-form")); syncUpstreamTlsControls(document.querySelector("#settings-form")); }, 0); });
document.addEventListener("click", event => { const trigger = event.target.closest("[data-action=settings],[data-card-action=settings]"); if (!trigger) return; setTimeout(() => { const item = (state.editing?.kind === "proxy" ? state.proxies : state.sites).find(value => value.id === state.editing?.id); if (!item) return; const scope = state.editing.kind === "proxy" ? "#settings-advanced" : "#settings-hosted-advanced"; const checkbox = document.querySelector(`${scope} [name="healthEnabled"]`); if (checkbox) checkbox.checked = !(item.healthEnabled === false || String(item.healthEnabled).toLowerCase() === "false"); }, 0); });

// --- Access Lists: periodic live refresh while that view is open ----------------------------
setInterval(() => { if (state.view !== 'access') return; const items = state.accessLists || []; const enabled = items.filter(item => item.enabled !== false).length; const disabled = items.length - enabled; $('#running-count').textContent = enabled; $('#disabled-count').textContent = disabled; $('#error-count').textContent = 0; $('#running-label').textContent = enabled ? 'Enabled' : 'None enabled'; $('#disabled-label').textContent = disabled ? 'Disabled' : 'None disabled'; $('#error-label').textContent = 'No issues'; $('#running-dot').className = `status-dot ${enabled ? 'running' : 'inactive'}`; $('#disabled-dot').className = `status-dot ${disabled ? 'disabled' : 'inactive'}`; $('#error-dot').className = 'status-dot inactive'; $('.port-note').classList.add('hidden'); }, 500);

// Mirrors the same "Active/Disabled + Last run" format the Administration System panel uses
// (see renderSystemStatus in features.js), so the two don't show conflicting detail for the
// same job -- previously this tile only ever showed "Active · <schedule>" with no run info.
function renderDashboardJobsSafe(system) { const slot = document.querySelector("#dashboard-jobs-slot"); if (!slot) return; let panel = document.querySelector("#dashboard-jobs"); if (!panel) { panel = document.createElement("section"); panel.id = "dashboard-jobs"; panel.className = "dashboard-panel dashboard-jobs-panel"; slot.appendChild(panel); } panel.innerHTML = `<div class="panel-heading"><div><p class="eyebrow">Operations</p><h2>Scheduled jobs</h2></div></div><div class="health-grid">${(system.jobs || []).map(job => { const status = job.enabled ? `Active · ${escapeHtml(job.schedule)}` : "Disabled"; const lastRun = job.lastRunAt ? `Last run ${escapeHtml(formatTime(job.lastRunAt))}${job.lastStatus && job.lastStatus !== "ok" ? ` · ${escapeHtml(job.lastStatus)}` : ""}` : "No run recorded yet"; return `<div class="health-tile"><span class="status-dot ${job.enabled ? "running" : "idle"}"></span><span class="health-tile-copy"><strong>${escapeHtml(job.name)}</strong><small>${status} · ${lastRun}</small></span></div>`; }).join("")}</div>`; }


// --- Account: change password form ------------------------------------------------------------
$("#account-password-form").addEventListener("submit", async event => {
  event.preventDefault();
  $("#account-password-error").textContent = "";
  const form = event.target;
  const body = Object.fromEntries(new FormData(form));
  if (String(body.newPassword) !== String(body.confirmPassword)) { $("#account-password-error").textContent = "The new passwords do not match."; return; }
  try {
    await api("/api/account/password", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ currentPassword: body.currentPassword, newPassword: body.newPassword }) });
    form.reset(); toast("Password changed.");
  } catch (error) { showError("#account-password-error", error); }
});


// --- MFA: password re-confirmation dialog used before disabling MFA or
//     regenerating recovery codes --------------------------------------------------------------
let mfaPasswordResolve = null;
function requestMfaPassword(title, heading) {
  $("#mfa-password-title").textContent = title;
  $("#mfa-password-heading").textContent = heading;
  $("#mfa-password-error").textContent = "";
  $("#mfa-password-form").reset();
  $("#mfa-password-dialog").showModal();
  return new Promise(resolve => { mfaPasswordResolve = resolve; });
}
$("#mfa-password-form").addEventListener("submit", event => {
  event.preventDefault();
  const password = new FormData(event.target).get("password");
  $("#mfa-password-dialog").close();
  mfaPasswordResolve?.(password);
  mfaPasswordResolve = null;
});
$("#mfa-password-cancel").addEventListener("click", () => { $("#mfa-password-dialog").close(); mfaPasswordResolve?.(null); mfaPasswordResolve = null; });


// --- MFA: enable / setup / confirm flow --------------------------------------------------------
$("#account-mfa-enable").addEventListener("click", async () => {
  try {
    const result = await api("/api/account/mfa/setup", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    $("#mfa-setup-qr").innerHTML = result.qrSvg;
    $("#mfa-setup-secret").textContent = result.secret;
    $("#mfa-setup-error").textContent = "";
    $("#mfa-setup-confirm-form").reset();
    $("#mfa-setup-dialog").showModal();
  } catch (error) { toast(error.message, "error"); }
});
$("#mfa-setup-cancel").addEventListener("click", () => { $("#mfa-setup-dialog").close(); });
$("#mfa-setup-confirm-form").addEventListener("submit", async event => {
  event.preventDefault();
  $("#mfa-setup-error").textContent = "";
  try {
    const code = new FormData(event.target).get("code");
    const result = await api("/api/account/mfa/confirm", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code }) });
    $("#mfa-setup-dialog").close();
    state.user.mfaEnabled = true;
    renderAccount();
    $("#mfa-recovery-codes").textContent = result.recoveryCodes.join("\n");
    requestAnimationFrame(() => $("#mfa-recovery-dialog").showModal());
    toast("Two-factor authentication enabled.");
  } catch (error) { showError("#mfa-setup-error", error); }
});
$("#mfa-recovery-done").addEventListener("click", () => { $("#mfa-recovery-dialog").close(); });


// --- MFA: disable and regenerate recovery codes -------------------------------------------------
$("#account-mfa-disable").addEventListener("click", async () => {
  const password = await requestMfaPassword("Disable two-factor authentication", "Confirm your password to continue");
  if (!password) return;
  try {
    await api("/api/account/mfa/disable", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password }) });
    state.user.mfaEnabled = false;
    renderAccount();
    toast("Two-factor authentication disabled.");
  } catch (error) { toast(error.message, "error"); }
});
$("#account-mfa-recovery").addEventListener("click", async () => {
  const password = await requestMfaPassword("Regenerate recovery codes", "Confirm your password to continue");
  if (!password) return;
  try {
    const result = await api("/api/account/mfa/recovery-codes", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password }) });
    $("#mfa-recovery-codes").textContent = result.recoveryCodes.join("\n");
    requestAnimationFrame(() => $("#mfa-recovery-dialog").showModal());
    toast("Recovery codes regenerated. Your old codes no longer work.");
  } catch (error) { toast(error.message, "error"); }
});

// Clicking (or pressing Enter on) a row in Logs > Access requests opens the full details, since the table
// only has room for the request method.
function showLogDetail(entry) {
  const dialog = document.querySelector("#log-detail-dialog") || (() => { const d = document.createElement("dialog"); d.id = "log-detail-dialog"; document.body.append(d); return d; })();
  const row = (label, value) => `<dt>${label}</dt><dd>${value}</dd>`;
  const via = entry.via === "direct" ? " · direct LAN port (not through Caddy)" : "";
  const ip = entry.clientIp || entry.remoteIp || "—";
  const delivered = entry.clientIp && entry.remoteIp && entry.clientIp !== entry.remoteIp ? ` · delivered by ${escapeHtml(entry.remoteIp)}` : "";
  dialog.innerHTML = `<form method="dialog" class="dialog-card"><div class="dialog-heading"><div><p class="eyebrow">Access request</p><h2>${escapeHtml(entry.method || "Request")} ${entry.status ?? ""}</h2></div></div><dl class="log-detail">${row("Time", escapeHtml(formatTime(entry.at)))}${row("Domain", escapeHtml(entry.host || "—") + escapeHtml(via))}${row("Client IP", escapeHtml(ip) + delivered)}${row("Request", `<code>${escapeHtml(entry.method || "")} ${escapeHtml(entry.uri || "")}</code>`)}${row("Status", escapeHtml(String(entry.status ?? "—")))}${row("Duration", entry.durationMs == null ? "—" : `${entry.durationMs} ms`)}</dl><div class="dialog-actions"><button type="button" class="button secondary" id="log-detail-copy">Copy request</button><button value="cancel" class="button secondary">Close</button></div></form>`;
  dialog.querySelector("#log-detail-copy").addEventListener("click", async event => { try { await navigator.clipboard.writeText(`${entry.method || ""} ${entry.uri || ""}`.trim()); event.currentTarget.textContent = "Copied"; } catch { event.currentTarget.textContent = "Copy not available"; } });
  dialog.showModal();
}
document.addEventListener("click", event => {
  const row = event.target.closest("#log-rows .log-row"); if (!row) return;
  const entry = state.shownLogEntries?.[Number(row.dataset.logIndex)]; if (entry) showLogDetail(entry);
});
document.addEventListener("keydown", event => {
  if (event.key !== "Enter") return;
  const row = event.target.closest?.("#log-rows .log-row"); if (!row) return;
  const entry = state.shownLogEntries?.[Number(row.dataset.logIndex)]; if (entry) showLogDetail(entry);
});
