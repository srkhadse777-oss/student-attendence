(() => {
  "use strict";

  const STATUSES = ["Present", "Absent", "Late", "Excused"];
  const SVG_NS = "http://www.w3.org/2000/svg";

  const state = {
    user: null,
    session: null,
    csrfToken: null,
    backend: "NoSQL",
    currentView: "dashboard",
    coursesCache: [],
    attendanceSheet: { courseCode: "", date: todayIso(), rows: [], alreadySaved: false },
    reportsTab: "summary",
    securityTab: "users",
    nosqlCollection: "students",
    idleLockSeconds: 300,
    idleRemaining: 300,
    idleTimerId: null,
    lastActivityAt: Date.now(),
    demoBannerDismissed: false,
  };

  // ------------------------------------------------------------------ Helpers
  function todayIso() {
    const d = new Date();
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, "0");
    const day = String(d.getDate()).padStart(2, "0");
    return `${y}-${m}-${day}`;
  }

  function $(id) {
    return document.getElementById(id);
  }

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "className") {
          node.className = v;
        } else if (k === "text") {
          node.textContent = String(v);
        } else if (k.startsWith("on") && typeof v === "function") {
          node.addEventListener(k.slice(2).toLowerCase(), v);
        } else if (k === "value") {
          node.value = String(v);
        } else if (v === true) {
          node.setAttribute(k, "");
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      if (child instanceof Node) {
        node.appendChild(child);
      } else {
        node.appendChild(document.createTextNode(String(child)));
      }
    }
    return node;
  }

  function svgEl(tag, attrs, ...children) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== null && v !== undefined) node.setAttribute(k, String(v));
      }
    }
    for (const child of children) {
      if (child instanceof Node) node.appendChild(child);
      else if (child !== null && child !== undefined) {
        node.appendChild(document.createTextNode(String(child)));
      }
    }
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtDateTime(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return iso;
      return d.toLocaleString([], {
        year: "numeric",
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return iso;
    }
  }

  function fmtMMSS(seconds) {
    const s = Math.max(0, Math.floor(seconds));
    const mm = String(Math.floor(s / 60)).padStart(2, "0");
    const ss = String(s % 60).padStart(2, "0");
    return `${mm}:${ss}`;
  }

  function ratePillClass(rate) {
    if (rate === null || rate === undefined) return "pill-muted";
    if (rate >= 85) return "pill-success";
    if (rate >= 75) return "pill-warning";
    return "pill-danger";
  }

  function statusPillClass(status) {
    if (status === "Present" || status === "Active") return "pill-success";
    if (status === "Absent" || status === "Inactive" || status === "Locked") return "pill-danger";
    if (status === "Late") return "pill-warning";
    if (status === "Excused") return "pill-info";
    return "pill-muted";
  }

  function showToast(message, type = "default") {
    const container = $("toast-container");
    const cls = type === "default" ? "toast" : `toast toast-${type}`;
    const toast = el("div", { className: cls, text: message });
    container.appendChild(toast);
    setTimeout(() => {
      toast.remove();
    }, 3600);
  }

  function canWriteAcademics() {
    return state.user && (state.user.role === "admin" || state.user.role === "teacher");
  }

  function isAdmin() {
    return state.user && state.user.role === "admin";
  }

  // ------------------------------------------------------------------ API Client
  async function api(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = Object.assign({}, options.headers || {});
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (method !== "GET" && method !== "HEAD" && state.csrfToken) {
      headers["X-CSRF-Token"] = state.csrfToken;
    }

    const res = await fetch(path, {
      method,
      headers,
      credentials: "same-origin",
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });

    if (options.raw) {
      if (!res.ok) {
        const errData = await res.json().catch(() => ({ error: "Download failed." }));
        handleAuthError(res.status, errData);
        throw new Error(errData.error || "Download failed.");
      }
      return res;
    }

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      handleAuthError(res.status, data);
      const err = new Error(data.error || `Request failed (${res.status})`);
      err.status = res.status;
      err.code = data.code;
      err.data = data;
      throw err;
    }
    return data;
  }

  function handleAuthError(status, data) {
    if (status === 423 && data && data.code === "SESSION_LOCKED") {
      if (data.user) state.user = data.user;
      if (data.session) state.session = data.session;
      showLockOverlay("inactivity");
    } else if (status === 401 && data && (data.code === "UNAUTHENTICATED" || data.code === "SESSION_EXPIRED")) {
      clearSessionState();
      showLoginView(data.error || "Please sign in to continue.");
    } else if (status === 423 && data && data.code === "ACCOUNT_LOCKED" && state.user) {
      // Account got locked during unlock attempt -> return to login view
      clearSessionState();
      hideLockOverlay();
      showLoginView(data.error || "Account is locked due to failed attempts.");
    }
  }

  async function downloadFile(path, filename) {
    try {
      const res = await api(path, { raw: true });
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = el("a", { href: url, download: filename });
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast(`Downloaded ${filename}`, "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  // ------------------------------------------------------------------ Modal
  function openModal(title, contentNode, { wide = false } = {}) {
    $("modal-title").textContent = title;
    const dialog = $("modal-dialog");
    dialog.classList.toggle("modal-wide", wide);
    const body = $("modal-body");
    clearNode(body);
    body.appendChild(contentNode);
    $("modal-overlay").classList.remove("hidden");
  }

  function closeModal() {
    $("modal-overlay").classList.add("hidden");
    clearNode($("modal-body"));
  }

  function confirmAction(title, message, confirmLabel, onConfirm) {
    const errBox = el("div", { className: "alert alert-danger hidden" });
    const wrap = el(
      "div",
      null,
      errBox,
      el("p", { text: message }),
      el(
        "div",
        { className: "modal-actions" },
        el("button", { type: "button", className: "btn btn-outline", onClick: closeModal }, "Cancel"),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-danger-outline",
            onClick: async (ev) => {
              const btn = ev.currentTarget;
              btn.disabled = true;
              try {
                await onConfirm();
                closeModal();
              } catch (err) {
                errBox.textContent = err.message;
                errBox.classList.remove("hidden");
                btn.disabled = false;
              }
            },
          },
          confirmLabel
        )
      )
    );
    openModal(title, wrap);
  }

  // ------------------------------------------------------------------ Auth & Locks
  function clearSessionState() {
    state.user = null;
    state.session = null;
    state.csrfToken = null;
    state.coursesCache = [];
    stopIdleTimer();
  }

  function showLoginView(errorMsg = "") {
    $("app-view").classList.add("hidden");
    $("lock-overlay").classList.add("hidden");
    $("login-view").classList.remove("hidden");
    $("login-password").value = "";
    const alert = $("login-alert");
    if (errorMsg) {
      alert.textContent = errorMsg;
      alert.classList.remove("hidden");
    } else {
      alert.classList.add("hidden");
      alert.textContent = "";
    }
  }

  function showAppView() {
    $("login-view").classList.add("hidden");
    $("app-view").classList.remove("hidden");
    const u = state.user;
    $("user-fullname").textContent = u.full_name || u.username;
    $("user-role-badge").textContent = u.role;
    $("user-avatar").textContent = (u.full_name || u.username || "U").charAt(0).toUpperCase();
    $("sidebar-db-label").textContent = state.backend;

    document.querySelectorAll(".admin-only").forEach((node) => {
      node.classList.toggle("hidden", u.role !== "admin");
    });

    const isDemo = ["admin", "teacher", "viewer"].includes(u.username);
    $("demo-banner").classList.toggle("hidden", !isDemo || state.demoBannerDismissed);

    state.idleLockSeconds = (state.session && state.session.idle_lock_seconds) || 300;
    resetIdleTimer();
    startIdleTimer();

    if (state.session && state.session.locked) {
      showLockOverlay(state.session.lock_reason || "manual");
    } else {
      hideLockOverlay();
      navigate(state.currentView);
    }
  }

  function showLockOverlay(reason) {
    if (!state.user) return;
    $("lock-user-name").textContent = state.user.full_name || state.user.username;
    $("lock-user-role").textContent = state.user.role;
    $("lock-reason").textContent =
      reason === "inactivity"
        ? "Session was automatically locked due to inactivity. Re-enter your password to continue."
        : "Your session is manually locked. Re-enter your password to resume.";
    $("unlock-password").value = "";
    $("lock-alert").classList.add("hidden");
    $("lock-overlay").classList.remove("hidden");
    setTimeout(() => $("unlock-password").focus(), 40);
  }

  function hideLockOverlay() {
    $("lock-overlay").classList.add("hidden");
    $("unlock-password").value = "";
    $("lock-alert").classList.add("hidden");
  }

  function resetIdleTimer() {
    state.lastActivityAt = Date.now();
    state.idleRemaining = state.idleLockSeconds;
    updateIdlePill();
  }

  function updateIdlePill() {
    const pill = $("idle-timer-pill");
    if (!pill) return;
    pill.textContent = `Auto-lock: ${fmtMMSS(state.idleRemaining)}`;
    pill.classList.toggle("warn", state.idleRemaining <= 60);
  }

  function startIdleTimer() {
    stopIdleTimer();
    state.idleTimerId = setInterval(() => {
      if (!state.user || (state.session && state.session.locked)) return;
      const elapsed = Math.floor((Date.now() - state.lastActivityAt) / 1000);
      state.idleRemaining = Math.max(0, state.idleLockSeconds - elapsed);
      updateIdlePill();
      if (state.idleRemaining <= 0) {
        triggerLock("inactivity");
      }
    }, 1000);
  }

  function stopIdleTimer() {
    if (state.idleTimerId) {
      clearInterval(state.idleTimerId);
      state.idleTimerId = null;
    }
  }

  async function triggerLock(reason = "manual") {
    if (!state.user) return;
    try {
      const res = await api("/api/auth/lock", { method: "POST", body: { reason } });
      state.session = res.session;
      showLockOverlay(reason);
      showToast(reason === "inactivity" ? "Session auto-locked for security." : "Session locked.", "warning");
    } catch (err) {
      if (err.status !== 401) showToast(err.message, "error");
    }
  }

  async function triggerLogout() {
    try {
      await api("/api/auth/logout", { method: "POST" });
    } catch {
      // Clear client state even if session already expired
    }
    clearSessionState();
    hideLockOverlay();
    closeModal();
    showLoginView();
    showToast("You have been signed out safely.", "success");
  }

  function openChangePasswordModal() {
    const errBox = el("div", { className: "alert alert-danger hidden" });
    const curInput = el("input", { type: "password", id: "cp-current", required: true });
    const newInput = el("input", { type: "password", id: "cp-new", required: true });
    const cfmInput = el("input", { type: "password", id: "cp-confirm", required: true });

    const form = el(
      "form",
      {
        onSubmit: async (e) => {
          e.preventDefault();
          errBox.classList.add("hidden");
          if (newInput.value !== cfmInput.value) {
            errBox.textContent = "New password and confirmation do not match.";
            errBox.classList.remove("hidden");
            return;
          }
          try {
            await api("/api/auth/change-password", {
              method: "POST",
              body: { current_password: curInput.value, new_password: newInput.value },
            });
            closeModal();
            showToast("Password updated. Other active sessions were revoked.", "success");
          } catch (err) {
            errBox.textContent = err.message;
            errBox.classList.remove("hidden");
          }
        },
      },
      errBox,
      el("div", { className: "form-group" }, el("label", { for: "cp-current" }, "Current Password"), curInput),
      el(
        "div",
        { className: "form-group" },
        el("label", { for: "cp-new" }, "New Password"),
        newInput,
        el("small", { className: "text-muted text-sm" }, "Min 8 chars with uppercase, lowercase, digit & symbol.")
      ),
      el("div", { className: "form-group" }, el("label", { for: "cp-confirm" }, "Confirm New Password"), cfmInput),
      el(
        "div",
        { className: "modal-actions" },
        el("button", { type: "button", className: "btn btn-outline", onClick: closeModal }, "Cancel"),
        el("button", { type: "submit", className: "btn btn-primary" }, "Update Password")
      )
    );
    openModal("Change Password", form);
  }

  // ------------------------------------------------------------------ Navigation
  const VIEW_META = {
    dashboard: ["Dashboard", "Real-time attendance overview & NoSQL health"],
    attendance: ["Take Attendance", "Record daily attendance per course"],
    students: ["Students", "Manage student profiles & enrollment"],
    courses: ["Courses", "Manage classes, instructors & schedules"],
    reports: ["Records & Reports", "Filter attendance logs & export CSV"],
    nosql: ["NoSQL Explorer", "Inspect collections & run safe JSON queries"],
    security: ["Security & Users", "Manage accounts, unlocks & audit logs"],
  };

  function navigate(view) {
    if ((view === "nosql" || view === "security") && !isAdmin()) {
      view = "dashboard";
    }
    state.currentView = view;
    const meta = VIEW_META[view] || VIEW_META.dashboard;
    $("page-title").textContent = meta[0];
    $("page-subtitle").textContent = meta[1];

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-view") === view);
    });
    $("sidebar").classList.remove("open");
    $("sidebar-backdrop").classList.add("hidden");

    const container = $("view-container");
    clearNode(container);
    container.appendChild(el("div", { className: "empty-state", text: "Loading..." }));

    const loaders = {
      dashboard: renderDashboard,
      attendance: renderAttendanceView,
      students: renderStudentsView,
      courses: renderCoursesView,
      reports: renderReportsView,
      nosql: renderNoSqlView,
      security: renderSecurityView,
    };
    (loaders[view] || renderDashboard)(container).catch((err) => {
      if (err.status === 401 || (err.status === 423 && err.code === "SESSION_LOCKED")) return;
      clearNode(container);
      container.appendChild(el("div", { className: "alert alert-danger", text: err.message }));
    });
  }

  // ------------------------------------------------------------------ Dashboard View
  function buildTrendChart(trend) {
    const W = 560;
    const H = 220;
    const padL = 36;
    const padR = 16;
    const padT = 24;
    const padB = 38;
    const chartW = W - padL - padR;
    const chartH = H - padT - padB;
    const step = chartW / Math.max(trend.length, 1);
    const barW = Math.min(42, step * 0.56);

    const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart-svg", role: "img", "aria-label": "7-day attendance trend" });

    // Horizontal guide lines
    for (const pct of [0, 50, 100]) {
      const y = padT + chartH - (pct / 100) * chartH;
      svg.appendChild(
        svgEl("line", {
          x1: padL,
          y1: y,
          x2: W - padR,
          y2: y,
          stroke: "#e2e8f0",
          "stroke-dasharray": pct === 0 ? "" : "3 3",
        })
      );
      svg.appendChild(
        svgEl("text", { x: padL - 6, y: y + 4, "text-anchor": "end", class: "chart-label" }, `${pct}%`)
      );
    }

    trend.forEach((d, i) => {
      const cx = padL + i * step + step / 2;
      const x = cx - barW / 2;
      const barH = (Math.min(100, Math.max(0, d.rate)) / 100) * chartH;
      const y = padT + chartH - barH;

      svg.appendChild(svgEl("rect", { x, y: padT, width: barW, height: chartH, rx: 6, class: "chart-bar-bg" }));
      if (d.total > 0) {
        svg.appendChild(
          svgEl("rect", {
            x,
            y,
            width: barW,
            height: barH,
            rx: 6,
            class: d.rate < 75 ? "chart-bar-low" : "chart-bar-fg",
          })
        );
        svg.appendChild(
          svgEl("text", { x: cx, y: Math.max(12, y - 6), "text-anchor": "middle", class: "chart-value" }, `${d.rate}%`)
        );
      } else {
        svg.appendChild(svgEl("text", { x: cx, y: padT + chartH - 6, "text-anchor": "middle", class: "chart-label" }, "—"));
      }
      svg.appendChild(svgEl("text", { x: cx, y: H - 18, "text-anchor": "middle", class: "chart-label" }, d.label));
      svg.appendChild(
        svgEl("text", { x: cx, y: H - 5, "text-anchor": "middle", class: "chart-label" }, d.date.slice(5))
      );
    });

    return svg;
  }

  async function renderDashboard(container) {
    const data = await api("/api/dashboard");
    clearNode(container);
    const k = data.kpis;
    const tc = k.today_counts;
    const totalToday = Math.max(k.today_marked, 1);

    // KPI Row
    const kpiGrid = el(
      "div",
      { className: "kpi-grid" },
      el(
        "div",
        { className: "kpi-card" },
        el("div", { className: "kpi-label", text: "Total Students" }),
        el("div", { className: "kpi-value", text: String(k.total_students) }),
        el("div", { className: "kpi-meta", text: `${k.active_students} active · ${k.total_courses} courses` })
      ),
      el(
        "div",
        { className: "kpi-card" },
        el("div", { className: "kpi-label", text: "Today's Attendance" }),
        el("div", { className: "kpi-value", text: `${k.today_rate}%` }),
        el("div", { className: "kpi-meta", text: `${k.today_marked} records marked (${data.today})` })
      ),
      el(
        "div",
        { className: "kpi-card" },
        el("div", { className: "kpi-label", text: "Present / Absent Today" }),
        el("div", { className: "kpi-value", text: `${tc.Present} / ${tc.Absent}` }),
        el("div", { className: "kpi-meta", text: `Late: ${tc.Late} · Excused: ${tc.Excused}` })
      ),
      el(
        "div",
        { className: "kpi-card" },
        el("div", { className: "kpi-label", text: "Low-Attendance Alerts" }),
        el("div", { className: "kpi-value", text: String(k.low_attendance_count) }),
        el("div", { className: "kpi-meta", text: `${k.active_sessions} active session(s) · ${k.locked_accounts} locked` })
      )
    );

    // Chart + Breakdown
    const breakdownCard = el(
      "div",
      { className: "card" },
      el("div", { className: "card-header" }, el("h3", { text: "Today's Breakdown" }), el("span", { className: "pill pill-muted", text: data.today })),
      el(
        "div",
        { className: "card-padded breakdown-list" },
        ...[
          ["Present", tc.Present, "meter-success"],
          ["Absent", tc.Absent, "meter-danger"],
          ["Late", tc.Late, "meter-warning"],
          ["Excused", tc.Excused, "meter-info"],
        ].map(([label, val, meterCls]) =>
          el(
            "div",
            null,
            el(
              "div",
              { className: "breakdown-row-head" },
              el("span", { text: label }),
              el("span", { text: `${val} (${k.today_marked ? Math.round((val / totalToday) * 100) : 0}%)` })
            ),
            el("progress", { className: `meter ${meterCls}`, value: val, max: totalToday })
          )
        ),
        el(
          "div",
          { className: "mt-12" },
          el(
            "button",
            { type: "button", className: "btn btn-primary btn-sm btn-block", onClick: () => navigate("attendance") },
            "Take / Update Today's Attendance"
          )
        )
      )
    );

    const chartCard = el(
      "div",
      { className: "card" },
      el("div", { className: "card-header" }, el("h3", { text: "7-Day Attendance Rate" }), el("span", { className: "pill pill-primary", text: data.db_stats.backend })),
      el("div", { className: "card-padded" }, buildTrendChart(data.trend_7d))
    );

    // Low attendance alerts + recent activity
    const lowCard = el(
      "div",
      { className: "card" },
      el("div", { className: "card-header" }, el("h3", { text: "Low Attendance (< 75%)" })),
      data.low_attendance_alerts.length === 0
        ? el("div", { className: "empty-state", text: "All active students are above 75% attendance." })
        : el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              null,
              el("thead", null, el("tr", null, el("th", null, "ID"), el("th", null, "Student"), el("th", null, "Absences"), el("th", null, "Rate"))),
              el(
                "tbody",
                null,
                data.low_attendance_alerts.map((s) =>
                  el(
                    "tr",
                    null,
                    el("td", { className: "mono text-sm", text: s.student_id }),
                    el("td", { text: s.full_name }),
                    el("td", { text: String(s.absent) }),
                    el("td", null, el("span", { className: `pill ${ratePillClass(s.rate)}`, text: `${s.rate}%` }))
                  )
                )
              )
            )
          )
    );

    const actCard = el(
      "div",
      { className: "card" },
      el("div", { className: "card-header" }, el("h3", { text: "Recent Security & Activity" })),
      el(
        "div",
        { className: "card-padded" },
        data.recent_activity.length === 0
          ? el("div", { className: "text-muted text-sm", text: "No activity recorded yet." })
          : el(
              "ul",
              { className: "activity-list" },
              data.recent_activity.map((log) =>
                el(
                  "li",
                  { className: "activity-item" },
                  el(
                    "div",
                    null,
                    el("strong", { text: log.action }),
                    " — ",
                    el("span", { className: "text-muted", text: `${log.actor} · ${log.details}` })
                  ),
                  el("span", { className: "text-muted text-sm", text: fmtDateTime(log.timestamp) })
                )
              )
            )
      )
    );

    container.appendChild(kpiGrid);
    container.appendChild(el("div", { className: "grid-2" }, chartCard, breakdownCard));
    container.appendChild(el("div", { className: "grid-2-eq" }, lowCard, actCard));
  }

  // ------------------------------------------------------------------ Take Attendance View
  async function ensureCourses() {
    const res = await api("/api/courses");
    state.coursesCache = res.courses || [];
    return state.coursesCache;
  }

  async function renderAttendanceView(container) {
    const courses = await ensureCourses();
    if (!state.attendanceSheet.courseCode && courses.length > 0) {
      state.attendanceSheet.courseCode = courses[0].code;
    }

    const courseSelect = el(
      "select",
      { id: "att-course" },
      courses.map((c) =>
        el("option", { value: c.code, selected: c.code === state.attendanceSheet.courseCode }, `${c.code} — ${c.name}`)
      )
    );
    const dateInput = el("input", { type: "date", id: "att-date", value: state.attendanceSheet.date || todayIso() });
    const sheetHost = el("div");
    const tallyBar = el("div", { className: "toolbar-group" });

    function updateTally() {
      const counts = { Present: 0, Absent: 0, Late: 0, Excused: 0 };
      for (const r of state.attendanceSheet.rows) counts[r.status] = (counts[r.status] || 0) + 1;
      clearNode(tallyBar);
      tallyBar.appendChild(el("span", { className: "pill pill-success", text: `Present: ${counts.Present}` }));
      tallyBar.appendChild(el("span", { className: "pill pill-danger", text: `Absent: ${counts.Absent}` }));
      tallyBar.appendChild(el("span", { className: "pill pill-warning", text: `Late: ${counts.Late}` }));
      tallyBar.appendChild(el("span", { className: "pill pill-info", text: `Excused: ${counts.Excused}` }));
    }

    function paintSheet() {
      clearNode(sheetHost);
      const rows = state.attendanceSheet.rows;
      if (courses.length === 0) {
        sheetHost.appendChild(el("div", { className: "card empty-state", text: "No courses found. Add a course first." }));
        return;
      }
      if (rows.length === 0) {
        sheetHost.appendChild(el("div", { className: "card empty-state", text: "No active students enrolled." }));
        return;
      }

      const writable = canWriteAcademics();
      const tbody = el("tbody");
      rows.forEach((row) => {
        const group = el("div", { className: "status-group" });
        STATUSES.forEach((st) => {
          const btn = el(
            "button",
            {
              type: "button",
              disabled: !writable,
              className: `status-btn ${row.status === st ? `active-${st}` : ""}`,
              onClick: () => {
                row.status = st;
                paintSheet();
              },
            },
            st
          );
          group.appendChild(btn);
        });

        const remarksInput = el("input", {
          type: "text",
          placeholder: writable ? "Optional note..." : "—",
          value: row.remarks || "",
          disabled: !writable,
          onInput: (e) => {
            row.remarks = e.target.value;
          },
        });

        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { className: "mono text-sm", text: row.student_id }),
            el("td", null, el("strong", { text: row.full_name }), el("div", { className: "text-muted text-sm", text: row.department })),
            el("td", null, group),
            el("td", null, remarksInput)
          )
        );
      });

      const card = el(
        "div",
        { className: "card" },
        el(
          "div",
          { className: "card-header" },
          el(
            "div",
            { className: "toolbar-group" },
            el("h3", { text: `${state.attendanceSheet.courseCode} · ${state.attendanceSheet.date}` }),
            el(
              "span",
              {
                className: `pill ${state.attendanceSheet.alreadySaved ? "pill-success" : "pill-warning"}`,
                text: state.attendanceSheet.alreadySaved ? "Saved in NoSQL" : "Not saved yet",
              }
            )
          ),
          writable
            ? el(
                "div",
                { className: "toolbar-group" },
                el(
                  "button",
                  {
                    type: "button",
                    className: "btn btn-outline btn-xs",
                    onClick: () => {
                      rows.forEach((r) => (r.status = "Present"));
                      paintSheet();
                    },
                  },
                  "Mark All Present"
                ),
                el(
                  "button",
                  {
                    type: "button",
                    className: "btn btn-outline btn-xs",
                    onClick: () => {
                      rows.forEach((r) => (r.status = "Absent"));
                      paintSheet();
                    },
                  },
                  "Mark All Absent"
                )
              )
            : el("span", { className: "pill pill-muted", text: "Read-only role" })
        ),
        el(
          "div",
          { className: "table-wrap" },
          el("table", null, el("thead", null, el("tr", null, el("th", null, "Student ID"), el("th", null, "Name"), el("th", null, "Status"), el("th", null, "Remarks"))), tbody)
        ),
        el(
          "div",
          { className: "sticky-save-bar" },
          tallyBar,
          writable
            ? el(
                "button",
                {
                  type: "button",
                  className: "btn btn-success",
                  onClick: async (ev) => {
                    const btn = ev.currentTarget;
                    btn.disabled = true;
                    try {
                      const res = await api("/api/attendance/bulk", {
                        method: "POST",
                        body: {
                          course_code: state.attendanceSheet.courseCode,
                          date: state.attendanceSheet.date,
                          records: state.attendanceSheet.rows.map((r) => ({
                            student_ref_id: r.student_ref_id,
                            status: r.status,
                            remarks: r.remarks || "",
                          })),
                        },
                      });
                      state.attendanceSheet.alreadySaved = true;
                      paintSheet();
                      showToast(`Saved attendance for ${res.saved} student(s).`, "success");
                    } catch (err) {
                      showToast(err.message, "error");
                    } finally {
                      btn.disabled = false;
                    }
                  },
                },
                "Save Attendance to NoSQL"
              )
            : null
        )
      );
      updateTally();
      sheetHost.appendChild(card);
    }

    async function loadSheet() {
      const code = courseSelect.value;
      const dateVal = dateInput.value;
      if (!code || !dateVal) return;
      const data = await api(
        `/api/attendance/sheet?course_code=${encodeURIComponent(code)}&date=${encodeURIComponent(dateVal)}`
      );
      state.attendanceSheet = {
        courseCode: code,
        date: dateVal,
        rows: data.rows,
        alreadySaved: data.already_saved,
      };
      paintSheet();
    }

    clearNode(container);
    container.appendChild(
      el(
        "div",
        { className: "toolbar" },
        el(
          "div",
          { className: "toolbar-group" },
          courseSelect,
          dateInput,
          el("button", { type: "button", className: "btn btn-primary btn-sm", onClick: () => loadSheet().catch((e) => showToast(e.message, "error")) }, "Load Sheet")
        )
      )
    );
    container.appendChild(sheetHost);
    if (courses.length > 0) await loadSheet();
    else paintSheet();
  }

  // ------------------------------------------------------------------ Students View
  function openStudentModal(existing, onSaved) {
    const isEdit = Boolean(existing);
    const errBox = el("div", { className: "alert alert-danger hidden" });
    const fId = el("input", { type: "text", id: "stu-id", placeholder: "STU-1011", value: existing ? existing.student_id : "", required: true });
    const fName = el("input", { type: "text", id: "stu-name", placeholder: "Full Name", value: existing ? existing.full_name : "", required: true });
    const fEmail = el("input", { type: "email", id: "stu-email", placeholder: "student@school.edu", value: existing ? existing.email : "", required: true });
    const fDept = el("input", { type: "text", id: "stu-dept", placeholder: "Computer Science", value: existing ? existing.department : "", required: true });
    const fYear = el("input", { type: "text", id: "stu-year", placeholder: "2nd Year", value: existing ? existing.year : "1st Year", required: true });
    const fPhone = el("input", { type: "text", id: "stu-phone", placeholder: "+1-555-0199", value: existing ? existing.phone || "" : "" });
    const fStatus = el(
      "select",
      { id: "stu-status" },
      ["Active", "Inactive"].map((s) => el("option", { value: s, selected: (existing ? existing.status : "Active") === s }, s))
    );

    const form = el(
      "form",
      {
        onSubmit: async (e) => {
          e.preventDefault();
          errBox.classList.add("hidden");
          const payload = {
            student_id: fId.value.trim(),
            full_name: fName.value.trim(),
            email: fEmail.value.trim(),
            department: fDept.value.trim(),
            year: fYear.value.trim(),
            phone: fPhone.value.trim(),
            status: fStatus.value,
          };
          try {
            if (isEdit) {
              await api(`/api/students/${existing._id}`, { method: "PUT", body: payload });
              showToast("Student updated.", "success");
            } else {
              await api("/api/students", { method: "POST", body: payload });
              showToast("Student added to NoSQL database.", "success");
            }
            closeModal();
            onSaved();
          } catch (err) {
            errBox.textContent = err.message;
            errBox.classList.remove("hidden");
          }
        },
      },
      errBox,
      el(
        "div",
        { className: "form-grid" },
        el("div", { className: "form-group" }, el("label", { for: "stu-id" }, "Student ID"), fId),
        el("div", { className: "form-group" }, el("label", { for: "stu-name" }, "Full Name"), fName),
        el("div", { className: "form-group" }, el("label", { for: "stu-email" }, "Email"), fEmail),
        el("div", { className: "form-group" }, el("label", { for: "stu-dept" }, "Department"), fDept),
        el("div", { className: "form-group" }, el("label", { for: "stu-year" }, "Year / Term"), fYear),
        el("div", { className: "form-group" }, el("label", { for: "stu-phone" }, "Phone"), fPhone)
      ),
      el("div", { className: "form-group" }, el("label", { for: "stu-status" }, "Status"), fStatus),
      el(
        "div",
        { className: "modal-actions" },
        el("button", { type: "button", className: "btn btn-outline", onClick: closeModal }, "Cancel"),
        el("button", { type: "submit", className: "btn btn-primary" }, isEdit ? "Save Changes" : "Add Student")
      )
    );
    openModal(isEdit ? "Edit Student" : "Add New Student", form);
  }

  async function openStudentProfile(studentRefId) {
    try {
      const data = await api(`/api/students/${studentRefId}`);
      const s = data.student;
      const sum = data.summary;
      const content = el(
        "div",
        null,
        el(
          "div",
          { className: "kpi-grid mb-16" },
          el("div", { className: "kpi-card" }, el("div", { className: "kpi-label", text: "Rate" }), el("div", { className: "kpi-value", text: `${sum.rate}%` })),
          el("div", { className: "kpi-card" }, el("div", { className: "kpi-label", text: "Present" }), el("div", { className: "kpi-value", text: String(sum.present) })),
          el("div", { className: "kpi-card" }, el("div", { className: "kpi-label", text: "Absent" }), el("div", { className: "kpi-value", text: String(sum.absent) })),
          el("div", { className: "kpi-card" }, el("div", { className: "kpi-label", text: "Late/Exc." }), el("div", { className: "kpi-value", text: `${sum.late}/${sum.excused}` }))
        ),
        el("p", { className: "text-sm text-muted mb-16", text: `${s.student_id} · ${s.email} · ${s.department} (${s.year})` }),
        el("h4", { text: "Course Breakdown" }),
        data.per_course.length === 0
          ? el("p", { className: "text-muted text-sm", text: "No attendance recorded yet." })
          : el(
              "div",
              { className: "table-wrap mb-16" },
              el(
                "table",
                null,
                el("thead", null, el("tr", null, el("th", null, "Course"), el("th", null, "Total"), el("th", null, "P"), el("th", null, "A"), el("th", null, "L"), el("th", null, "E"), el("th", null, "Rate"))),
                el(
                  "tbody",
                  null,
                  data.per_course.map((c) =>
                    el(
                      "tr",
                      null,
                      el("td", { className: "mono", text: c.course_code }),
                      el("td", { text: String(c.total) }),
                      el("td", { text: String(c.Present) }),
                      el("td", { text: String(c.Absent) }),
                      el("td", { text: String(c.Late) }),
                      el("td", { text: String(c.Excused) }),
                      el("td", null, el("span", { className: `pill ${ratePillClass(c.rate)}`, text: `${c.rate}%` }))
                    )
                  )
                )
              )
            ),
        el("h4", { text: "Recent Attendance History" }),
        data.history.length === 0
          ? el("p", { className: "text-muted text-sm", text: "No history entries." })
          : el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                null,
                el("thead", null, el("tr", null, el("th", null, "Date"), el("th", null, "Course"), el("th", null, "Status"), el("th", null, "Remarks"))),
                el(
                  "tbody",
                  null,
                  data.history.slice(0, 15).map((r) =>
                    el(
                      "tr",
                      null,
                      el("td", { className: "mono text-sm", text: r.date }),
                      el("td", { text: r.course_code }),
                      el("td", null, el("span", { className: `pill ${statusPillClass(r.status)}`, text: r.status })),
                      el("td", { className: "text-muted text-sm", text: r.remarks || "—" })
                    )
                  )
                )
              )
            )
      );
      openModal(`Student Profile — ${s.full_name}`, content, { wide: true });
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function renderStudentsView(container) {
    const searchInput = el("input", { type: "text", placeholder: "Search ID, name, email..." });
    const statusFilter = el(
      "select",
      null,
      el("option", { value: "" }, "All Statuses"),
      el("option", { value: "Active" }, "Active"),
      el("option", { value: "Inactive" }, "Inactive")
    );
    const tableHost = el("div", { className: "card" });

    async function load() {
      const params = new URLSearchParams();
      if (searchInput.value.trim()) params.set("search", searchInput.value.trim());
      if (statusFilter.value) params.set("status", statusFilter.value);
      const res = await api(`/api/students?${params.toString()}`);
      clearNode(tableHost);
      if (res.students.length === 0) {
        tableHost.appendChild(el("div", { className: "empty-state", text: "No students match your search." }));
        return;
      }
      const tbody = el("tbody");
      res.students.forEach((s) => {
        const actions = el(
          "div",
          { className: "actions-cell" },
          el("button", { type: "button", className: "btn btn-outline btn-xs", onClick: () => openStudentProfile(s._id) }, "Profile")
        );
        if (canWriteAcademics()) {
          actions.appendChild(
            el("button", { type: "button", className: "btn btn-outline btn-xs", onClick: () => openStudentModal(s, load) }, "Edit")
          );
        }
        if (isAdmin()) {
          actions.appendChild(
            el(
              "button",
              {
                type: "button",
                className: "btn btn-danger-outline btn-xs",
                onClick: () =>
                  confirmAction(
                    "Delete Student",
                    `Delete ${s.full_name} (${s.student_id}) and all associated attendance records?`,
                    "Delete",
                    async () => {
                      await api(`/api/students/${s._id}`, { method: "DELETE" });
                      showToast("Student deleted.", "success");
                      await load();
                    }
                  ),
              },
              "Delete"
            )
          );
        }
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { className: "mono text-sm", text: s.student_id }),
            el("td", null, el("strong", { text: s.full_name }), el("div", { className: "text-muted text-sm", text: s.email })),
            el("td", { text: s.department }),
            el("td", { text: s.year }),
            el("td", null, el("span", { className: `pill ${statusPillClass(s.status)}`, text: s.status })),
            el(
              "td",
              null,
              el("span", {
                className: `pill ${ratePillClass(s.attendance_rate)}`,
                text: s.attendance_rate === null ? "No data" : `${s.attendance_rate}%`,
              })
            ),
            el("td", null, actions)
          )
        );
      });
      tableHost.appendChild(
        el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            null,
            el("thead", null, el("tr", null, el("th", null, "ID"), el("th", null, "Student"), el("th", null, "Department"), el("th", null, "Year"), el("th", null, "Status"), el("th", null, "Rate"), el("th", null, "Actions"))),
            tbody
          )
        )
      );
    }

    const rightBtns = el(
      "div",
      { className: "toolbar-group" },
      el("button", { type: "button", className: "btn btn-outline btn-sm", onClick: () => downloadFile("/api/students/export", "students_export.csv") }, "Export CSV")
    );
    if (canWriteAcademics()) {
      rightBtns.appendChild(
        el("button", { type: "button", className: "btn btn-primary btn-sm", onClick: () => openStudentModal(null, load) }, "+ Add Student")
      );
    }

    clearNode(container);
    container.appendChild(
      el(
        "div",
        { className: "toolbar" },
        el(
          "div",
          { className: "toolbar-group" },
          searchInput,
          statusFilter,
          el("button", { type: "button", className: "btn btn-outline btn-sm", onClick: () => load().catch((e) => showToast(e.message, "error")) }, "Filter")
        ),
        rightBtns
      )
    );
    container.appendChild(tableHost);
    searchInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") load();
    });
    statusFilter.addEventListener("change", () => load());
    await load();
  }

  // ------------------------------------------------------------------ Courses View
  function openCourseModal(existing, onSaved) {
    const isEdit = Boolean(existing);
    const errBox = el("div", { className: "alert alert-danger hidden" });
    const fCode = el("input", { type: "text", id: "crs-code", placeholder: "CS201", value: existing ? existing.code : "", required: true });
    const fName = el("input", { type: "text", id: "crs-name", placeholder: "Course Title", value: existing ? existing.name : "", required: true });
    const fInst = el("input", { type: "text", id: "crs-inst", placeholder: "Instructor Name", value: existing ? existing.instructor : "", required: true });
    const fSched = el("input", { type: "text", id: "crs-sched", placeholder: "Mon / Wed 10:00", value: existing ? existing.schedule || "" : "" });

    const form = el(
      "form",
      {
        onSubmit: async (e) => {
          e.preventDefault();
          errBox.classList.add("hidden");
          const payload = {
            code: fCode.value.trim(),
            name: fName.value.trim(),
            instructor: fInst.value.trim(),
            schedule: fSched.value.trim(),
          };
          try {
            if (isEdit) {
              await api(`/api/courses/${existing._id}`, { method: "PUT", body: payload });
              showToast("Course updated.", "success");
            } else {
              await api("/api/courses", { method: "POST", body: payload });
              showToast("Course created.", "success");
            }
            closeModal();
            onSaved();
          } catch (err) {
            errBox.textContent = err.message;
            errBox.classList.remove("hidden");
          }
        },
      },
      errBox,
      el("div", { className: "form-group" }, el("label", { for: "crs-code" }, "Course Code"), fCode),
      el("div", { className: "form-group" }, el("label", { for: "crs-name" }, "Course Name"), fName),
      el("div", { className: "form-group" }, el("label", { for: "crs-inst" }, "Instructor"), fInst),
      el("div", { className: "form-group" }, el("label", { for: "crs-sched" }, "Schedule"), fSched),
      el(
        "div",
        { className: "modal-actions" },
        el("button", { type: "button", className: "btn btn-outline", onClick: closeModal }, "Cancel"),
        el("button", { type: "submit", className: "btn btn-primary" }, isEdit ? "Save Changes" : "Create Course")
      )
    );
    openModal(isEdit ? "Edit Course" : "Add New Course", form);
  }

  async function renderCoursesView(container) {
    const grid = el("div", { className: "courses-grid" });

    async function load() {
      const courses = await ensureCourses();
      clearNode(grid);
      if (courses.length === 0) {
        grid.appendChild(el("div", { className: "card empty-state", text: "No courses yet." }));
        return;
      }
      courses.forEach((c) => {
        const footerRight = el("div", { className: "actions-cell" });
        footerRight.appendChild(
          el(
            "button",
            {
              type: "button",
              className: "btn btn-outline btn-xs",
              onClick: () => {
                state.attendanceSheet.courseCode = c.code;
                state.attendanceSheet.date = todayIso();
                navigate("attendance");
              },
            },
            "Take Attendance"
          )
        );
        if (isAdmin()) {
          footerRight.appendChild(
            el("button", { type: "button", className: "btn btn-outline btn-xs", onClick: () => openCourseModal(c, load) }, "Edit")
          );
          footerRight.appendChild(
            el(
              "button",
              {
                type: "button",
                className: "btn btn-danger-outline btn-xs",
                onClick: () =>
                  confirmAction(
                    "Delete Course",
                    `Delete ${c.code} (${c.name}) and all its attendance records?`,
                    "Delete",
                    async () => {
                      await api(`/api/courses/${c._id}`, { method: "DELETE" });
                      showToast("Course deleted.", "success");
                      await load();
                    }
                  ),
              },
              "Delete"
            )
          );
        }
        grid.appendChild(
          el(
            "div",
            { className: "card card-padded" },
            el("span", { className: "course-card-code mono", text: c.code }),
            el("h3", { className: "course-card-title", text: c.name }),
            el("div", { className: "course-card-meta", text: `Instructor: ${c.instructor}` }),
            el("div", { className: "course-card-meta", text: `Schedule: ${c.schedule || "TBD"}` }),
            el(
              "div",
              { className: "course-card-footer" },
              el("span", { className: "text-muted text-sm", text: `${c.total_sessions} session(s) · ${c.total_records} marks` }),
              footerRight
            )
          )
        );
      });
    }

    clearNode(container);
    const bar = el(
      "div",
      { className: "toolbar" },
      el("div", { className: "text-muted text-sm", text: "Courses stored in the `courses` NoSQL collection." }),
      isAdmin()
        ? el("button", { type: "button", className: "btn btn-primary btn-sm", onClick: () => openCourseModal(null, load) }, "+ Add Course")
        : null
    );
    container.appendChild(bar);
    container.appendChild(grid);
    await load();
  }

  // ------------------------------------------------------------------ Reports View
  async function renderReportsView(container) {
    const courses = await ensureCourses();
    const fCourse = el(
      "select",
      null,
      el("option", { value: "" }, "All Courses"),
      courses.map((c) => el("option", { value: c.code }, c.code))
    );
    const fStatus = el(
      "select",
      null,
      el("option", { value: "" }, "All Statuses"),
      STATUSES.map((s) => el("option", { value: s }, s))
    );
    const fFrom = el("input", { type: "date" });
    const fTo = el("input", { type: "date" });
    const fSearch = el("input", { type: "text", placeholder: "Search student..." });
    const host = el("div", { className: "card" });
    let lastData = null;

    function buildQueryString() {
      const p = new URLSearchParams();
      if (fCourse.value) p.set("course_code", fCourse.value);
      if (fStatus.value) p.set("status", fStatus.value);
      if (fFrom.value) p.set("from_date", fFrom.value);
      if (fTo.value) p.set("to_date", fTo.value);
      if (fSearch.value.trim()) p.set("search", fSearch.value.trim());
      return p.toString();
    }

    function paint() {
      clearNode(host);
      if (!lastData) return;
      if (state.reportsTab === "summary") {
        if (lastData.summary.length === 0) {
          host.appendChild(el("div", { className: "empty-state", text: "No matching attendance records." }));
          return;
        }
        host.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              null,
              el("thead", null, el("tr", null, el("th", null, "ID"), el("th", null, "Student"), el("th", null, "Total"), el("th", null, "Present"), el("th", null, "Absent"), el("th", null, "Late"), el("th", null, "Excused"), el("th", null, "Rate"))),
              el(
                "tbody",
                null,
                lastData.summary.map((r) =>
                  el(
                    "tr",
                    null,
                    el("td", { className: "mono text-sm", text: r.student_id }),
                    el("td", { text: r.student_name }),
                    el("td", { text: String(r.total) }),
                    el("td", { text: String(r.Present) }),
                    el("td", { text: String(r.Absent) }),
                    el("td", { text: String(r.Late) }),
                    el("td", { text: String(r.Excused) }),
                    el("td", null, el("span", { className: `pill ${ratePillClass(r.rate)}`, text: `${r.rate}%` }))
                  )
                )
              )
            )
          )
        );
      } else {
        if (lastData.records.length === 0) {
          host.appendChild(el("div", { className: "empty-state", text: "No matching attendance logs." }));
          return;
        }
        const writable = canWriteAcademics();
        host.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              null,
              el(
                "thead",
                null,
                el("tr", null, el("th", null, "Date"), el("th", null, "Course"), el("th", null, "Student"), el("th", null, "Status"), el("th", null, "Remarks"), el("th", null, "Marked By"), writable ? el("th", null, "Action") : null)
              ),
              el(
                "tbody",
                null,
                lastData.records.map((r) =>
                  el(
                    "tr",
                    null,
                    el("td", { className: "mono text-sm", text: r.date }),
                    el("td", { className: "mono text-sm", text: r.course_code }),
                    el("td", null, el("strong", { text: r.student_name }), el("div", { className: "text-muted text-sm mono", text: r.student_id })),
                    el("td", null, el("span", { className: `pill ${statusPillClass(r.status)}`, text: r.status })),
                    el("td", { className: "text-muted text-sm", text: r.remarks || "—" }),
                    el("td", { className: "text-sm", text: r.marked_by || "—" }),
                    writable
                      ? el(
                          "td",
                          null,
                          el(
                            "button",
                            {
                              type: "button",
                              className: "btn btn-danger-outline btn-xs",
                              onClick: () =>
                                confirmAction(
                                  "Delete Record",
                                  `Delete attendance entry for ${r.student_id} on ${r.date} (${r.course_code})?`,
                                  "Delete",
                                  async () => {
                                    await api(`/api/attendance/${r._id}`, { method: "DELETE" });
                                    showToast("Record deleted.", "success");
                                    await load();
                                  }
                                ),
                            },
                            "Delete"
                          )
                        )
                      : null
                  )
                )
              )
            )
          )
        );
      }
    }

    async function load() {
      const qs = buildQueryString();
      lastData = await api(`/api/attendance${qs ? `?${qs}` : ""}`);
      paint();
    }

    const tabSum = el("button", { type: "button", className: `tab-btn ${state.reportsTab === "summary" ? "active" : ""}` }, "Student Summary");
    const tabLog = el("button", { type: "button", className: `tab-btn ${state.reportsTab === "logs" ? "active" : ""}` }, "Detailed Logs");
    tabSum.addEventListener("click", () => {
      state.reportsTab = "summary";
      tabSum.classList.add("active");
      tabLog.classList.remove("active");
      paint();
    });
    tabLog.addEventListener("click", () => {
      state.reportsTab = "logs";
      tabLog.classList.add("active");
      tabSum.classList.remove("active");
      paint();
    });

    clearNode(container);
    container.appendChild(
      el(
        "div",
        { className: "toolbar" },
        el("div", { className: "tabs" }, tabSum, tabLog),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-outline btn-sm",
            onClick: () => downloadFile(`/api/attendance/export?${buildQueryString()}`, "attendance_report.csv"),
          },
          "Export Filtered CSV"
        )
      )
    );
    container.appendChild(
      el(
        "div",
        { className: "card card-padded mb-16" },
        el(
          "div",
          { className: "toolbar-group" },
          fCourse,
          fStatus,
          fFrom,
          fTo,
          fSearch,
          el("button", { type: "button", className: "btn btn-primary btn-sm", onClick: () => load().catch((e) => showToast(e.message, "error")) }, "Apply Filters")
        )
      )
    );
    container.appendChild(host);
    await load();
  }

  // ------------------------------------------------------------------ NoSQL Explorer (Admin)
  async function renderNoSqlView(container) {
    const stats = await api("/api/nosql/stats");
    const colNames = Object.keys(stats.collections || {});
    if (colNames.length > 0 && !colNames.includes(state.nosqlCollection)) {
      state.nosqlCollection = colNames[0];
    }

    const pillsHost = el("div", { className: "collection-pills" });
    const filterInput = el("textarea", { className: "mono", placeholder: '{\n  "status": "Absent"\n}' });
    filterInput.value = "{}";
    const limitSelect = el(
      "select",
      null,
      [10, 25, 50, 100].map((n) => el("option", { value: n, selected: n === 25 }, `Limit ${n}`))
    );
    const resultHost = el("div");
    const errBox = el("div", { className: "alert alert-danger hidden" });

    function renderPills() {
      clearNode(pillsHost);
      colNames.forEach((name) => {
        pillsHost.appendChild(
          el(
            "button",
            {
              type: "button",
              className: `col-pill ${state.nosqlCollection === name ? "active" : ""}`,
              onClick: () => {
                state.nosqlCollection = name;
                filterInput.value = "{}";
                renderPills();
                runQuery();
              },
            },
            `${name} (${stats.collections[name]})`
          )
        );
      });
    }

    async function runQuery() {
      errBox.classList.add("hidden");
      clearNode(resultHost);
      try {
        const res = await api("/api/nosql/query", {
          method: "POST",
          body: {
            collection: state.nosqlCollection,
            filter: filterInput.value,
            limit: Number(limitSelect.value),
          },
        });
        resultHost.appendChild(
          el(
            "div",
            { className: "text-muted text-sm mb-16" },
            `Showing ${res.returned} of ${res.total_matched} matching document(s) in '${res.collection}' (sensitive auth fields are redacted).`
          )
        );
        if (res.documents.length === 0) {
          resultHost.appendChild(el("div", { className: "card empty-state", text: "No documents matched this query." }));
          return;
        }
        const list = el("div", { className: "json-list" });
        res.documents.forEach((doc) => {
          list.appendChild(el("pre", { className: "json-doc", text: JSON.stringify(doc, null, 2) }));
        });
        resultHost.appendChild(list);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove("hidden");
      }
    }

    clearNode(container);
    container.appendChild(
      el(
        "div",
        { className: "kpi-grid" },
        el("div", { className: "kpi-card" }, el("div", { className: "kpi-label", text: "Engine" }), el("div", { className: "kpi-meta mt-12" }, el("strong", { text: stats.backend }))),
        el("div", { className: "kpi-card" }, el("div", { className: "kpi-label", text: "Storage" }), el("div", { className: "kpi-meta mt-12 mono", text: stats.storage })),
        el("div", { className: "kpi-card" }, el("div", { className: "kpi-label", text: "Collections" }), el("div", { className: "kpi-value", text: String(colNames.length) })),
        el("div", { className: "kpi-card" }, el("div", { className: "kpi-label", text: "Total Documents" }), el("div", { className: "kpi-value", text: String(stats.total_documents) }))
      )
    );
    container.appendChild(
      el(
        "div",
        { className: "card card-padded mb-16" },
        el(
          "div",
          { className: "toolbar" },
          el("h3", { text: "Collections" }),
          el("button", { type: "button", className: "btn btn-outline btn-sm", onClick: () => downloadFile("/api/nosql/export", "nosql_backup_sanitized.json") }, "Export Sanitized JSON Snapshot")
        ),
        pillsHost,
        errBox,
        el("div", { className: "form-group" }, el("label", null, "MongoDB-style JSON Query Filter ($eq, $ne, $in, $gte, $lte, $regex, $and, $or)"), filterInput),
        el(
          "div",
          { className: "toolbar" },
          el(
            "div",
            { className: "toolbar-group" },
            el("button", { type: "button", className: "btn btn-outline btn-xs", onClick: () => { filterInput.value = "{}"; } }, "Preset: All"),
            el("button", { type: "button", className: "btn btn-outline btn-xs", onClick: () => { state.nosqlCollection = "attendance"; filterInput.value = JSON.stringify({ status: "Absent" }, null, 2); renderPills(); } }, "Preset: Absent"),
            el("button", { type: "button", className: "btn btn-outline btn-xs", onClick: () => { state.nosqlCollection = "students"; filterInput.value = JSON.stringify({ full_name: { $regex: "a" } }, null, 2); renderPills(); } }, "Preset: Regex")
          ),
          el(
            "div",
            { className: "toolbar-group" },
            limitSelect,
            el("button", { type: "button", className: "btn btn-primary btn-sm", onClick: runQuery }, "Run Query")
          )
        )
      )
    );
    container.appendChild(resultHost);
    renderPills();
    await runQuery();
  }

  // ------------------------------------------------------------------ Security & Users (Admin)
  function openCreateUserModal(onSaved) {
    const errBox = el("div", { className: "alert alert-danger hidden" });
    const fUser = el("input", { type: "text", id: "u-user", placeholder: "jdoe", required: true });
    const fName = el("input", { type: "text", id: "u-name", placeholder: "Jane Doe", required: true });
    const fEmail = el("input", { type: "email", id: "u-email", placeholder: "jane@school.local", required: true });
    const fRole = el(
      "select",
      { id: "u-role" },
      ["viewer", "teacher", "admin"].map((r) => el("option", { value: r }, r))
    );
    const fPass = el("input", { type: "password", id: "u-pass", required: true });

    const form = el(
      "form",
      {
        onSubmit: async (e) => {
          e.preventDefault();
          errBox.classList.add("hidden");
          try {
            await api("/api/users", {
              method: "POST",
              body: {
                username: fUser.value.trim(),
                full_name: fName.value.trim(),
                email: fEmail.value.trim(),
                role: fRole.value,
                password: fPass.value,
              },
            });
            closeModal();
            showToast("User account created.", "success");
            onSaved();
          } catch (err) {
            errBox.textContent = err.message;
            errBox.classList.remove("hidden");
          }
        },
      },
      errBox,
      el(
        "div",
        { className: "form-grid" },
        el("div", { className: "form-group" }, el("label", { for: "u-user" }, "Username"), fUser),
        el("div", { className: "form-group" }, el("label", { for: "u-name" }, "Full Name"), fName),
        el("div", { className: "form-group" }, el("label", { for: "u-email" }, "Email"), fEmail),
        el("div", { className: "form-group" }, el("label", { for: "u-role" }, "Role"), fRole)
      ),
      el(
        "div",
        { className: "form-group" },
        el("label", { for: "u-pass" }, "Initial Password"),
        fPass,
        el("small", { className: "text-muted text-sm" }, "Min 8 chars with upper, lower, digit & special char.")
      ),
      el(
        "div",
        { className: "modal-actions" },
        el("button", { type: "button", className: "btn btn-outline", onClick: closeModal }, "Cancel"),
        el("button", { type: "submit", className: "btn btn-primary" }, "Create User")
      )
    );
    openModal("Create User Account", form);
  }

  async function renderSecurityView(container) {
    const host = el("div", { className: "card" });

    async function loadUsers() {
      const res = await api("/api/users");
      clearNode(host);
      host.appendChild(
        el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            null,
            el("thead", null, el("tr", null, el("th", null, "User"), el("th", null, "Role"), el("th", null, "Status"), el("th", null, "Failed Attempts"), el("th", null, "Last Login"), el("th", null, "Actions"))),
            el(
              "tbody",
              null,
              res.users.map((u) => {
                const actions = el("div", { className: "actions-cell" });
                if (u.is_locked || u.failed_attempts > 0) {
                  actions.appendChild(
                    el(
                      "button",
                      {
                        type: "button",
                        className: "btn btn-primary btn-xs",
                        onClick: async () => {
                          try {
                            await api(`/api/users/${u._id}/unlock`, { method: "POST" });
                            showToast(`Unlocked ${u.username}.`, "success");
                            await loadUsers();
                          } catch (err) {
                            showToast(err.message, "error");
                          }
                        },
                      },
                      "Unlock"
                    )
                  );
                }
                if (u._id !== state.user._id) {
                  actions.appendChild(
                    el(
                      "button",
                      {
                        type: "button",
                        className: "btn btn-outline btn-xs",
                        onClick: async () => {
                          try {
                            await api(`/api/users/${u._id}/status`, {
                              method: "POST",
                              body: { is_active: !u.is_active },
                            });
                            showToast(`${u.username} ${!u.is_active ? "activated" : "deactivated"}.`, "success");
                            await loadUsers();
                          } catch (err) {
                            showToast(err.message, "error");
                          }
                        },
                      },
                      u.is_active ? "Deactivate" : "Activate"
                    )
                  );
                }
                return el(
                  "tr",
                  null,
                  el("td", null, el("strong", { text: u.full_name }), el("div", { className: "text-muted text-sm mono", text: `${u.username} · ${u.email}` })),
                  el("td", null, el("span", { className: "pill pill-primary", text: u.role })),
                  el(
                    "td",
                    null,
                    u.is_locked
                      ? el("span", { className: "pill pill-danger", text: `Locked (${Math.ceil(u.lock_remaining_seconds / 60)}m)` })
                      : el("span", { className: `pill ${u.is_active ? "pill-success" : "pill-muted"}`, text: u.is_active ? "Active" : "Disabled" })
                  ),
                  el("td", { text: String(u.failed_attempts) }),
                  el("td", { className: "text-muted text-sm", text: fmtDateTime(u.last_login_at) }),
                  el("td", null, actions)
                );
              })
            )
          )
        )
      );
    }

    async function loadAudit() {
      const res = await api("/api/audit-logs?limit=120");
      clearNode(host);
      host.appendChild(
        el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            null,
            el("thead", null, el("tr", null, el("th", null, "Timestamp"), el("th", null, "Actor"), el("th", null, "Action"), el("th", null, "Target"), el("th", null, "Details"), el("th", null, "IP"))),
            el(
              "tbody",
              null,
              res.logs.map((l) => {
                const actCls = l.action.includes("LOCKED") || l.action.includes("FAILED")
                  ? "pill-danger"
                  : l.action.includes("LOGIN_SUCCESS") || l.action.includes("UNLOCKED")
                    ? "pill-success"
                    : "pill-muted";
                return el(
                  "tr",
                  null,
                  el("td", { className: "text-sm", text: fmtDateTime(l.timestamp) }),
                  el("td", { className: "mono text-sm", text: l.actor }),
                  el("td", null, el("span", { className: `pill ${actCls}`, text: l.action })),
                  el("td", { className: "mono text-sm", text: l.target }),
                  el("td", { className: "text-sm text-muted", text: l.details }),
                  el("td", { className: "mono text-sm", text: l.ip_address || "—" })
                );
              })
            )
          )
        )
      );
    }

    const tabUsers = el("button", { type: "button", className: `tab-btn ${state.securityTab === "users" ? "active" : ""}` }, "User Accounts");
    const tabAudit = el("button", { type: "button", className: `tab-btn ${state.securityTab === "audit" ? "active" : ""}` }, "Audit Logs");
    tabUsers.addEventListener("click", () => {
      state.securityTab = "users";
      tabUsers.classList.add("active");
      tabAudit.classList.remove("active");
      loadUsers().catch((e) => showToast(e.message, "error"));
    });
    tabAudit.addEventListener("click", () => {
      state.securityTab = "audit";
      tabAudit.classList.add("active");
      tabUsers.classList.remove("active");
      loadAudit().catch((e) => showToast(e.message, "error"));
    });

    clearNode(container);
    container.appendChild(
      el(
        "div",
        { className: "toolbar" },
        el("div", { className: "tabs" }, tabUsers, tabAudit),
        el(
          "div",
          { className: "toolbar-group" },
          el(
            "button",
            {
              type: "button",
              className: "btn btn-danger-outline btn-sm",
              onClick: () =>
                confirmAction(
                  "Sign Out All Devices",
                  "This will immediately revoke every active session for your account across all browsers and devices.",
                  "Sign Out All",
                  async () => {
                    await api("/api/auth/logout-all", { method: "POST" });
                    clearSessionState();
                    showLoginView("Signed out from all devices.");
                  }
                ),
            },
            "Logout All Devices"
          ),
          el("button", { type: "button", className: "btn btn-primary btn-sm", onClick: () => openCreateUserModal(loadUsers) }, "+ Create User")
        )
      )
    );
    container.appendChild(host);
    if (state.securityTab === "audit") await loadAudit();
    else await loadUsers();
  }

  // ------------------------------------------------------------------ Wiring & Init
  function wirePasswordToggle(btnId, inputId) {
    $(btnId).addEventListener("click", () => {
      const inp = $(inputId);
      const isPw = inp.type === "password";
      inp.type = isPw ? "text" : "password";
      $(btnId).textContent = isPw ? "Hide" : "Show";
    });
  }

  async function init() {
    wirePasswordToggle("toggle-login-pw", "login-password");
    wirePasswordToggle("toggle-unlock-pw", "unlock-password");

    // Demo credential quick-fill
    document.querySelectorAll(".demo-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        $("login-username").value = chip.getAttribute("data-user") || "";
        $("login-password").value = chip.getAttribute("data-pass") || "";
      });
    });

    // Login form
    $("login-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const alert = $("login-alert");
      const btn = $("login-submit");
      alert.classList.add("hidden");
      btn.disabled = true;
      try {
        const res = await api("/api/auth/login", {
          method: "POST",
          body: {
            username: $("login-username").value.trim(),
            password: $("login-password").value,
          },
        });
        state.user = res.user;
        state.session = res.session;
        state.csrfToken = res.csrf_token;
        state.backend = res.backend || "NoSQL";
        state.currentView = "dashboard";
        $("login-password").value = "";
        showAppView();
        showToast(`Welcome back, ${state.user.full_name}!`, "success");
      } catch (err) {
        alert.textContent = err.message;
        alert.classList.remove("hidden");
      } finally {
        btn.disabled = false;
      }
    });

    // Unlock form
    $("unlock-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const alert = $("lock-alert");
      const btn = $("unlock-submit");
      alert.classList.add("hidden");
      btn.disabled = true;
      try {
        const res = await api("/api/auth/unlock", {
          method: "POST",
          body: { password: $("unlock-password").value },
        });
        state.session = res.session;
        hideLockOverlay();
        resetIdleTimer();
        showToast("Session unlocked.", "success");
        navigate(state.currentView);
      } catch (err) {
        if (err.code !== "ACCOUNT_LOCKED") {
          alert.textContent = err.message;
          alert.classList.remove("hidden");
        }
      } finally {
        btn.disabled = false;
      }
    });

    // Navigation
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        const view = btn.getAttribute("data-view");
        if (view) navigate(view);
      });
    });

    // Mobile sidebar
    $("mobile-menu-btn").addEventListener("click", () => {
      $("sidebar").classList.toggle("open");
      $("sidebar-backdrop").classList.toggle("hidden");
    });
    $("sidebar-backdrop").addEventListener("click", () => {
      $("sidebar").classList.remove("open");
      $("sidebar-backdrop").classList.add("hidden");
    });

    // Lock / Logout / Change password buttons
    $("btn-lock-top").addEventListener("click", () => triggerLock("manual"));
    $("btn-lock-sidebar").addEventListener("click", () => triggerLock("manual"));
    $("btn-logout-top").addEventListener("click", () => triggerLogout());
    $("btn-logout-sidebar").addEventListener("click", () => triggerLogout());
    $("lock-signout-btn").addEventListener("click", () => triggerLogout());
    $("btn-change-pw").addEventListener("click", openChangePasswordModal);
    $("dismiss-demo-banner").addEventListener("click", () => {
      state.demoBannerDismissed = true;
      $("demo-banner").classList.add("hidden");
    });

    // Modal close
    $("modal-close").addEventListener("click", closeModal);
    $("modal-overlay").addEventListener("click", (e) => {
      if (e.target === $("modal-overlay")) closeModal();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !$("modal-overlay").classList.contains("hidden")) {
        closeModal();
      }
    });

    // Track activity to reset auto-lock timer
    ["mousemove", "keydown", "click", "scroll"].forEach((evName) => {
      window.addEventListener(
        evName,
        () => {
          if (state.user && !(state.session && state.session.locked)) {
            state.lastActivityAt = Date.now();
          }
        },
        { passive: true }
      );
    });

    // Backend badge on login screen
    try {
      const health = await api("/api/health");
      if (health.backend) {
        state.backend = health.ephemeral_storage
          ? `${health.backend} · Serverless /tmp`
          : health.backend;
        $("login-backend-pill").textContent = state.backend;
      }
    } catch {
      // Keep default label
    }

    // Restore active session if cookie is valid
    try {
      const me = await api("/api/auth/me");
      state.user = me.user;
      state.session = me.session;
      state.csrfToken = me.csrf_token;
      state.backend = me.backend || state.backend;
      showAppView();
    } catch {
      showLoginView();
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
