const PACKS = {
  social: ["x.com", "twitter.com", "instagram.com", "facebook.com", "tiktok.com", "threads.net"],
  video: ["youtube.com", "twitch.tv", "netflix.com", "kick.com"],
  shorts: ["kw:shorts", "kw:reels", "kw:tiktok"],
  gaming: ["store.steampowered.com", "epicgames.com", "roblox.com", "chess.com"],
  news: ["reddit.com", "news.ycombinator.com", "9gag.com"]
};

const COMMUNITY_PRESETS = {
  "stevenblack-porn": {
    name: "StevenBlack Adult / Porn",
    url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts"
  },
  "blp-porn": {
    name: "BlockListProject Porn",
    url: "https://raw.githubusercontent.com/blocklistproject/Lists/master/porn.txt"
  },
  "stevenblack-gambling": {
    name: "StevenBlack Gambling",
    url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-only/hosts"
  },
  "stevenblack-social": {
    name: "StevenBlack Social Media",
    url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social-only/hosts"
  }
};

const EXCEPTION_PRESETS = {
  spornic: ["spornic", "spornici", "spornica"],
  ass: [
    "class", "glass", "pass", "grass", "mass", "bass", "classic",
    "assistant", "assessment", "assignment", "password", "passport",
    "compass", "embassy", "assumption", "associate", "asset", "assert",
    "passage", "passenger"
  ]
};

let lastStatus = null;
let lastState = null;
let lastStateHash = "";
let allDiscoverableApps = [];
let activeAppPickerTargetId = "ilApps";
let appPickerFilter = "all";
let auditFilter = "all";
let pendingPromoteLockId = null;
let pendingReminderAction = null;

function withRuleSafetyReminder(actionFn) {
  if (localStorage.getItem("control-hide-rule-reminder") === "1") {
    actionFn();
    return;
  }
  pendingReminderAction = actionFn;
  document.getElementById("chkHideRuleReminder").checked = false;
  document.getElementById("ruleReminderModal").classList.remove("hidden");
}

document.getElementById("btnCancelReminder").onclick = () => {
  pendingReminderAction = null;
  document.getElementById("ruleReminderModal").classList.add("hidden");
};
document.getElementById("btnConfirmReminder").onclick = async () => {
  if (document.getElementById("chkHideRuleReminder").checked) {
    localStorage.setItem("control-hide-rule-reminder", "1");
  }
  const fn = pendingReminderAction;
  pendingReminderAction = null;
  document.getElementById("ruleReminderModal").classList.add("hidden");
  if (fn) await fn();
};

// Theme initialization
function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  localStorage.setItem("dl-theme", theme);
  const isLight = theme === "light";
  document.getElementById("iconSun").classList.toggle("hidden", !isLight);
  document.getElementById("iconMoon").classList.toggle("hidden", isLight);
  document.getElementById("themeLabel").textContent = isLight ? "Dark" : "Light";
}
applyTheme(localStorage.getItem("dl-theme") || "dark");
document.getElementById("btnTheme").onclick = () => {
  const cur = document.documentElement.getAttribute("data-theme") || "dark";
  applyTheme(cur === "dark" ? "light" : "dark");
};

const CONTROL_TOKEN = (document.querySelector('meta[name="control-token"]') || {}).content || "";

async function api(method, path, body) {
  const opts = {
    method,
    headers: {
      "X-DL-Client": "ui",
      "X-Control-Token": CONTROL_TOKEN
    }
  };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = data.detail ? `${data.error}: ${data.detail}` : `HTTP ${res.status}`;
    showToast(msg, true);
    throw new Error(msg);
  }
  return data;
}

function showToast(msg, isError = false) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.className = isError ? "toast error" : "toast";
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.add("hidden"), 5000);
}

function splitCsv(str) {
  return (str || "").split(",").map(s => s.trim()).filter(Boolean);
}

function fmtDuration(secs) {
  if (!secs || secs <= 0) return "00:00:00";
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const s = secs % 60;
  return [h, m, s].map(v => String(v).padStart(2, "0")).join(":");
}

function parseTimeToMin(hhmm) {
  const [h, m] = (hhmm || "00:00").split(":").map(Number);
  return (h || 0) * 60 + (m || 0);
}

function fmtMin(m) {
  return `${String(Math.floor(m / 60)).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`;
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function renderTargetPills(apps, domains, keywords) {
  const parts = [];
  for (const a of (apps || [])) {
    parts.push(`<span class="pill">app: ${escapeHtml(a.exe_name || a)}</span>`);
  }
  for (const d of (domains || [])) {
    parts.push(`<span class="pill">${escapeHtml(d.domain || d)}</span>`);
  }
  for (const k of (keywords || [])) {
    parts.push(`<span class="pill pill-kw">kw: ${escapeHtml(k.keyword || k)}</span>`);
  }
  return parts.length ? `<div class="target-pills">${parts.join("")}</div>` : "";
}

function formatRepeatBadge(s) {
  const r = s.repeat || { type: "weekly" };
  if (r.type === "always") return '<span class="pill pill-indef">ALWAYS ∞</span>';
  if (r.type === "daily") return '<span class="pill pill-repeat">Daily</span>';
  if (r.type === "interval_days") return `<span class="pill pill-repeat">Every ${r.every_n_days}d</span>`;
  if (r.type === "monthly") return `<span class="pill pill-repeat">Monthly (${(r.days_of_month || []).join(",")})</span>`;
  return '<span class="pill pill-repeat">Weekly</span>';
}

function userIsTypingInList() {
  const active = document.activeElement;
  return active && (active.hasAttribute("data-tighten-input") || active.hasAttribute("data-sc-tighten-input"));
}

function structuralStateHash(st) {
  // Exclude volatile per-second fields (remaining_secs, audit_log, usage counters) so
  // live 1s countdown updates NEVER wipe & rebuild Active Locks buttons mid-click.
  return JSON.stringify({
    is_locked: !!(lastStatus && lastStatus.snapshot && lastStatus.snapshot.is_locked),
    schedules: st.schedules,
    usage_limits: st.usage_limits,
    remote_lists: st.remote_lists,
    keyword_exceptions: st.keyword_exceptions,
    hardcore_defaults: st.hardcore_defaults,
    instant_locks: (st.instant_locks || []).map(l => ({
      id: l.id,
      name: l.name,
      indefinite: l.indefinite,
      hardcore: l.hardcore,
      apps: l.apps,
      domains: l.domains,
      keywords: l.keywords
    }))
  });
}

function updateLiveTimersInPlace(st) {
  for (const l of (st.instant_locks || [])) {
    if (l.indefinite) continue;
    const badge = document.querySelector(`[data-lock-timer="${l.id}"]`);
    if (badge) {
      badge.textContent = `${fmtDuration(l.remaining_secs)} left`;
    }
  }
}

async function refreshAll(forceRenderState = false) {
  try {
    const [status, state] = await Promise.all([
      api("GET", "/api/status"),
      api("GET", "/api/state")
    ]);
    lastStatus = status;
    lastState = state;
    renderStatus(status);

    const hash = structuralStateHash(state);
    if (forceRenderState || (hash !== lastStateHash && !userIsTypingInList())) {
      lastStateHash = hash;
      renderState(state);
    } else {
      updateLiveTimersInPlace(state);
      renderAudit(state.audit_log || []);
    }
  } catch (_) {}
}

function renderStatus(st) {
  document.getElementById("versionPill").textContent = `v${st.version}`;
  if (st.dev_bypass_enabled) {
    document.getElementById("devPill").classList.remove("hidden");
    document.getElementById("btnDevUnlock").classList.remove("hidden");
  }

  const snap = st.snapshot;
  const h = st.health;
  const hero = document.getElementById("heroBanner");
  const dot = document.getElementById("statusDot");
  const mark = document.getElementById("brandMark");
  const sideSt = document.getElementById("sidebarStatus");
  const sideTxt = document.getElementById("sidebarStatusText");
  const sideTimer = document.getElementById("sidebarTimer");
  const badge = document.getElementById("lockBadge");
  const title = document.getElementById("heroTitle");
  const sub = document.getElementById("heroSub");
  const timer = document.getElementById("countdownText");
  const pillsWrap = document.getElementById("heroPills");
  const standaloneNote = document.getElementById("standaloneNote");

  if (!h.elevated && !h.dry_run) {
    standaloneNote.classList.remove("hidden");
  } else {
    standaloneNote.classList.add("hidden");
  }

  if (snap.is_locked) {
    hero.classList.add("locked");
    dot.classList.add("locked");
    mark.classList.add("locked");
    sideSt.classList.add("locked");
    badge.textContent = snap.hardcore_active ? "LOCKED · HARDCORE" : "LOCKED · IMMUTABLE";
    sideTxt.textContent = "Locked";
    title.textContent = snap.active_lock_names.join(" · ") || "Lockout Active";
    sub.textContent = "One-way enforcement active — no edit, no snooze, no uninstall.";
    const tLabel = snap.has_indefinite_lock
      ? "∞ INDEFINITE"
      : (snap.max_remaining_secs > 0 ? fmtDuration(snap.max_remaining_secs) : "SCHEDULED");
    timer.textContent = tLabel;
    sideTimer.textContent = snap.has_indefinite_lock ? "∞" : (snap.max_remaining_secs > 0 ? fmtDuration(snap.max_remaining_secs) : "");
    const appsCount = st.blocked_apps_count ?? snap.blocked_apps.length;
    const domsCount = st.blocked_domains_count ?? snap.blocked_domains.length;
    const kwsCount = st.blocked_keywords_count ?? (snap.blocked_keywords || []).length;
    pillsWrap.innerHTML = [
      `<span class="pill">${appsCount.toLocaleString()} apps</span>`,
      `<span class="pill">${domsCount.toLocaleString()} domains</span>`,
      `<span class="pill pill-kw">${kwsCount.toLocaleString()} keywords</span>`
    ].join("");
  } else {
    hero.classList.remove("locked");
    dot.classList.remove("locked");
    mark.classList.remove("locked");
    sideSt.classList.remove("locked");
    badge.textContent = "UNLOCKED";
    sideTxt.textContent = "Unlocked";
    sideTimer.textContent = "";
    title.textContent = "Ready when you are";
    sub.textContent = "Rules and uninstall remain editable until a lockout begins.";
    timer.textContent = "--:--:--";
    pillsWrap.innerHTML = "";
  }

  document.getElementById("hWfp").textContent = h.wfp_status;
  document.getElementById("hDacl").textContent = h.dacl_status;
  document.getElementById("hWatchdog").textContent = h.watchdog_status;
  document.getElementById("hClock").textContent = st.clock_tampered ? "TAMPERED" : "Verified";
  document.getElementById("hDriver").textContent = h.kernel_driver_present
    ? (h.kernel_driver_version || "Loaded")
    : "Standby (WFP)";

  // Sync locked-state UI on Keyword Exceptions card so user immediately sees why adding is disabled while locked
  const exBanner = document.getElementById("exLockedBanner");
  if (exBanner) exBanner.classList.toggle("hidden", !snap.is_locked);
  const exInp = document.getElementById("exInput");
  const exBtn = document.getElementById("btnAddExceptions");
  if (exInp) exInp.disabled = !!snap.is_locked;
  if (exBtn) exBtn.disabled = !!snap.is_locked;
  document.querySelectorAll(".ex-preset-btn").forEach(b => {
    b.disabled = !!snap.is_locked;
  });
}

function renderState(st) {
  const isLockedNow = !!(lastStatus && lastStatus.snapshot && lastStatus.snapshot.is_locked);
  const delDisabledAttr = isLockedNow ? ' disabled title="Cannot delete while a lockout is active"' : "";
  // Active instant locks
  const ilWrap = document.getElementById("activeLocksList");
  document.getElementById("activeLocksCount").textContent = `${st.instant_locks.length} active`;
  ilWrap.innerHTML = "";
  if (!st.instant_locks.length) {
    ilWrap.innerHTML = `<div class="empty-state"><strong>No active instant locks</strong>Start a timed or indefinite lock on the left.</div>`;
  } else {
    for (const l of st.instant_locks) {
      const div = document.createElement("div");
      div.className = "rule-card";
      const timeBadge = l.indefinite
        ? '<span class="pill pill-indef">∞ INDEFINITE</span>'
        : `<span class="pill" data-lock-timer="${l.id}">${fmtDuration(l.remaining_secs)} left</span>`;
      const extendBtns = l.indefinite
        ? ""
        : `<div class="rule-actions">
             <button class="btn btn-ghost btn-sm" type="button" data-extend="${l.id}" data-mins="15">+15m</button>
             <button class="btn btn-ghost btn-sm" type="button" data-extend="${l.id}" data-mins="60">+1h</button>
             <button class="btn btn-ghost btn-sm" type="button" data-extend="${l.id}" data-mins="240">+4h</button>
             <button class="btn btn-danger-outline btn-sm" type="button" data-make-indef="${l.id}">∞ Make Indefinite</button>
           </div>`;
      div.innerHTML = `
        <div class="rule-top">
          <div class="rule-title">${escapeHtml(l.name)}${l.hardcore ? ' <span class="pill pill-indef">HARDCORE</span>' : ""}</div>
          ${timeBadge}
        </div>
        ${renderTargetPills(l.apps, l.domains, l.keywords)}
        ${extendBtns}
        <div class="tighten-row">
          <input type="text" data-tighten-input="${l.id}" placeholder="Tighten: add website or keyword (e.g. x.com, kw:shorts)" />
          <button class="btn btn-ghost btn-sm" type="button" data-tighten-btn="${l.id}">+ Add</button>
        </div>
      `;
      ilWrap.appendChild(div);
    }
  }

  // Schedules
  const scWrap = document.getElementById("schedulesList");
  document.getElementById("schedulesCount").textContent = `${st.schedules.length} rules`;
  scWrap.innerHTML = "";
  if (!st.schedules.length) {
    scWrap.innerHTML = `<div class="empty-state"><strong>No schedules yet</strong>Create a weekly, daily, interval, monthly, or always-on rule.</div>`;
  } else {
    for (const s of st.schedules) {
      const timeStr = (s.repeat && s.repeat.type === "always")
        ? "24/7 Permanent"
        : (s.all_day ? "All Day (24h)" : (s.windows || []).map(w => `${fmtMin(w.start_minute)} – ${fmtMin(w.end_minute)}`).join(", "));
      const div = document.createElement("div");
      div.className = "rule-card";
      div.innerHTML = `
        <div class="rule-top">
          <div class="rule-title">${escapeHtml(s.name)} ${formatRepeatBadge(s)}</div>
          <button class="btn btn-ghost btn-sm" data-del-sched="${s.id}"${delDisabledAttr}>Delete</button>
        </div>
        <div class="rule-sub">${timeStr}${s.hardcore ? " · Hardcore" : ""}</div>
        ${renderTargetPills(s.apps, s.domains, s.keywords)}
        <div class="tighten-row">
          <input type="text" data-sc-tighten-input="${s.id}" placeholder="Tighten: add website or keyword..." />
          <button class="btn btn-ghost btn-sm" data-sc-tighten-btn="${s.id}">+ Add</button>
        </div>
      `;
      scWrap.appendChild(div);
    }
    scWrap.querySelectorAll("[data-del-sched]").forEach(btn => {
      btn.onclick = async () => {
        await api("DELETE", `/api/schedules/${btn.dataset.delSched}`);
        showToast("Schedule deleted.");
        refreshAll(true);
      };
    });
    scWrap.querySelectorAll("[data-sc-tighten-btn]").forEach(btn => {
      btn.onclick = async () => {
        const id = btn.dataset.scTightenBtn;
        const sched = st.schedules.find(x => x.id === id);
        const inp = scWrap.querySelector(`[data-sc-tighten-input="${id}"]`);
        const entries = splitCsv(inp.value);
        if (!sched || !entries.length) return;
        const payload = {
          name: sched.name,
          enabled: sched.enabled,
          repeat: sched.repeat || { type: "weekly" },
          all_day: !!sched.all_day,
          days_mask: typeof sched.days === "number" ? sched.days : 127,
          windows: sched.windows || [],
          apps: sched.apps.map(a => a.exe_name),
          app_mode: sched.app_mode,
          domains: [...sched.domains.map(d => d.domain), ...entries],
          keywords: (sched.keywords || []).map(k => k.keyword),
          hardcore: sched.hardcore
        };
        await api("PUT", `/api/schedules/${id}`, payload);
        inp.value = "";
        showToast("Schedule tightened.");
        refreshAll(true);
      };
    });
  }

  // Usage limits
  const ulWrap = document.getElementById("limitsList");
  document.getElementById("limitsCount").textContent = `${st.usage_limits.length} rules`;
  ulWrap.innerHTML = "";
  if (!st.usage_limits.length) {
    ulWrap.innerHTML = `<div class="empty-state"><strong>No usage limits yet</strong>Cap daily minutes for distracting apps.</div>`;
  } else {
    for (const u of st.usage_limits) {
      const used = st.usage_seconds_by_rule[u.id] || 0;
      const pct = Math.min(100, Math.round((used / Math.max(1, u.daily_limit_secs)) * 100));
      const div = document.createElement("div");
      div.className = "rule-card";
      div.innerHTML = `
        <div class="rule-top">
          <div class="rule-title">${escapeHtml(u.name)}</div>
          <button class="btn btn-ghost btn-sm" data-del-limit="${u.id}"${delDisabledAttr}>Delete</button>
        </div>
        <div class="rule-sub">${Math.floor(used / 60)}m / ${Math.floor(u.daily_limit_secs / 60)}m used today (${pct}%)</div>
        <div class="progress-track"><div class="progress-fill ${pct >= 100 ? "exhausted" : ""}" style="width:${pct}%"></div></div>
        ${renderTargetPills(u.apps, u.domains, u.keywords)}
      `;
      ulWrap.appendChild(div);
    }
    ulWrap.querySelectorAll("[data-del-limit]").forEach(btn => {
      btn.onclick = async () => {
        await api("DELETE", `/api/usage-limits/${btn.dataset.delLimit}`);
        showToast("Usage limit deleted.");
        refreshAll(true);
      };
    });
  }

  // Community GitHub Lists
  const rlWrap = document.getElementById("remoteListsWrap");
  const lists = st.remote_lists || [];
  document.getElementById("remoteListsCount").textContent = `${lists.length} lists`;
  rlWrap.innerHTML = "";
  if (!lists.length) {
    rlWrap.innerHTML = `<div class="empty-state"><strong>No community lists subscribed</strong>Pick a preset or paste any GitHub raw/blob URL on the left.</div>`;
  } else {
    for (const r of lists) {
      const syncedStr = r.last_sync_utc
        ? `Synced ${new Date(r.last_sync_utc * 1000).toLocaleString()}`
        : "Syncing...";
      const errHtml = r.last_error
        ? `<div class="rule-sub" style="color:var(--danger)">Last sync error: ${escapeHtml(r.last_error)} (cached list preserved)</div>`
        : "";
      let pendingHtml = "";
      if (r.pending_update) {
        const p = r.pending_update;
        const headLabel = p.is_initial
          ? "Initial Preview — Awaiting Approval (Not Active Yet)"
          : "Pending Upstream Update — Review Diff Before Applying";
        const warnHtml = p.skipped_protected_count > 0
          ? `<div class="pending-warn">⚠ Blocked ${p.skipped_protected_count} essential site(s)/keyword(s) from upstream (${escapeHtml((p.skipped_protected_sample || []).join(", "))}) — this list may be vandalized!</div>`
          : "";
        const samplePills = [
          ...(p.added_domains_sample || []).map(d => `<span class="pill">+${escapeHtml(d)}</span>`),
          ...(p.added_keywords_sample || []).map(k => `<span class="pill pill-kw">+kw:${escapeHtml(k)}</span>`)
        ].join("");
        const moreCount = (p.added_domains_count - (p.added_domains_sample || []).length) +
          (p.added_keywords_count - (p.added_keywords_sample || []).length);
        const moreHtml = moreCount > 0 ? `<span class="pill">+${moreCount.toLocaleString()} more…</span>` : "";
        pendingHtml = `
          <div class="pending-box">
            <div class="pending-box-head">
              <span>${headLabel}</span>
              <span>+${(p.added_domains_count || 0).toLocaleString()} dom / +${(p.added_keywords_count || 0).toLocaleString()} kw</span>
            </div>
            <div class="rule-sub">Total after approval: ${(p.total_domains || 0).toLocaleString()} domains, ${(p.total_keywords || 0).toLocaleString()} keywords (${p.removed_domains_count || 0} domains removed upstream)</div>
            ${warnHtml}
            ${samplePills ? `<div class="pending-preview">${samplePills}${moreHtml}</div>` : ""}
            <div class="pending-actions">
              <button class="btn btn-primary btn-sm" type="button" data-approve-list="${r.id}">Approve &amp; Apply</button>
              <button class="btn btn-ghost btn-sm" type="button" data-reject-list="${r.id}">Reject Update</button>
            </div>
          </div>
        `;
      }
      const div = document.createElement("div");
      div.className = "rule-card";
      div.innerHTML = `
        <div class="rule-top">
          <div class="rule-title">
            ${escapeHtml(r.name)}
            ${r.always_on ? '<span class="pill pill-indef">ALWAYS ∞</span>' : '<span class="pill pill-repeat">With Locks</span>'}
          </div>
          <div style="display:flex;gap:6px">
            <button class="btn btn-ghost btn-sm" data-sync-list="${r.id}">Check Updates</button>
            <button class="btn btn-ghost btn-sm" data-del-list="${r.id}"${delDisabledAttr}>Delete</button>
          </div>
        </div>
        <div class="rule-sub">${escapeHtml(r.url)}</div>
        <div class="rule-sub">${syncedStr} · Every ${r.sync_interval_hours}h</div>
        ${errHtml}
        <div class="target-pills">
          <span class="pill">${(r.domain_count || 0).toLocaleString()} active domains</span>
          <span class="pill pill-kw">${(r.keyword_count || 0).toLocaleString()} active keywords</span>
        </div>
        ${pendingHtml}
      `;
      rlWrap.appendChild(div);
    }
    rlWrap.querySelectorAll("[data-sync-list]").forEach(btn => {
      btn.onclick = async () => {
        btn.disabled = true;
        btn.textContent = "Checking...";
        try {
          const res = await api("POST", `/api/lists/${btn.dataset.syncList}/sync`);
          if (res.status === "pending_review") {
            showToast("Update staged for review — inspect the diff and click Approve & Apply.");
          } else {
            showToast("List is already up to date.");
          }
          refreshAll(true);
        } finally {
          btn.disabled = false;
          btn.textContent = "Check Updates";
        }
      };
    });
    rlWrap.querySelectorAll("[data-approve-list]").forEach(btn => {
      btn.onclick = async () => {
        btn.disabled = true;
        try {
          const res = await api("POST", `/api/lists/${btn.dataset.approveList}/approve`);
          showToast(`Approved & active (${(res.domain_count || 0).toLocaleString()} domains, ${(res.keyword_count || 0).toLocaleString()} keywords).`);
          refreshAll(true);
        } finally {
          btn.disabled = false;
        }
      };
    });
    rlWrap.querySelectorAll("[data-reject-list]").forEach(btn => {
      btn.onclick = async () => {
        btn.disabled = true;
        try {
          await api("POST", `/api/lists/${btn.dataset.rejectList}/reject`);
          showToast("Pending update rejected — active list unchanged.");
          refreshAll(true);
        } finally {
          btn.disabled = false;
        }
      };
    });
    rlWrap.querySelectorAll("[data-del-list]").forEach(btn => {
      btn.onclick = async () => {
        await api("DELETE", `/api/lists/${btn.dataset.delList}`);
        showToast("Community list deleted.");
        refreshAll(true);
      };
    });
  }

  // Hardcore settings
  const hc = st.hardcore_defaults;
  document.getElementById("hcTaskMgr").checked = hc.block_task_manager;
  document.getElementById("hcRegedit").checked = hc.block_regedit;
  document.getElementById("hcServices").checked = hc.block_services_mmc;
  document.getElementById("hcSettings").checked = hc.block_settings_uninstall;
  document.getElementById("hcShells").checked = hc.block_shells;
  document.getElementById("hcDoh").checked = hc.block_doh_providers;
  document.getElementById("hcStrictIp").checked = hc.strict_ip_wfp;

  // Keyword exceptions
  const exWrap = document.getElementById("exceptionsList");
  const exs = st.keyword_exceptions || [];
  const goExBtn = document.getElementById("btnGoExceptions");
  if (goExBtn) goExBtn.textContent = `Keyword exceptions (${exs.length}) →`;
  if (!exs.length) {
    exWrap.innerHTML = `<span class="hint" style="margin-top:0">No keyword exceptions configured yet.</span>`;
  } else {
    exWrap.innerHTML = exs
      .map(w => `<span class="pill">${escapeHtml(w)}<button class="pill-remove" type="button" data-del-ex="${escapeHtml(w)}" title="Remove exception">×</button></span>`)
      .join("");
  }

  renderAudit(st.audit_log || []);
}

function renderAudit(entries) {
  const audWrap = document.getElementById("auditList");
  audWrap.innerHTML = "";
  const filtered = entries.filter(e => {
    if (auditFilter === "all") return true;
    if (auditFilter === "locks") return ["lock_started", "lock_extended", "lock_ended"].includes(e.kind);
    if (auditFilter === "blocks") return ["app_terminated", "keyword_blocked"].includes(e.kind);
    if (auditFilter === "tamper") return ["clock_tamper", "store_tamper", "mutation_denied"].includes(e.kind);
    return true;
  });

  if (!filtered.length) {
    audWrap.innerHTML = `<div class="empty-state"><strong>No events recorded</strong>Activity will appear here in real time.</div>`;
    return;
  }

  for (const e of filtered) {
    const div = document.createElement("div");
    const isTamper = ["clock_tamper", "store_tamper", "mutation_denied", "keyword_blocked"].includes(e.kind);
    const isLock = ["lock_started", "lock_extended", "lock_ended"].includes(e.kind);
    div.className = `audit-item ${isTamper ? "tamper" : (isLock ? "lock" : "")}`;
    const ts = new Date(e.timestamp_utc * 1000).toLocaleTimeString();
    div.innerHTML = `
      <span class="audit-time">${ts}</span>
      <span class="audit-kind">${escapeHtml(e.kind.replace(/_/g, " "))}</span>
      <span class="audit-msg">${escapeHtml(e.message)}</span>
    `;
    audWrap.appendChild(div);
  }
}

// Navigation tabs
document.querySelectorAll(".nav-item").forEach(btn => {
  btn.onclick = () => {
    document.querySelectorAll(".nav-item").forEach(x => x.classList.remove("active"));
    document.querySelectorAll(".view").forEach(v => v.classList.add("hidden"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.remove("hidden");
  };
});

// Audit filter chips
document.querySelectorAll("#auditFilters .chip").forEach(c => {
  c.onclick = () => {
    document.querySelectorAll("#auditFilters .chip").forEach(x => x.classList.remove("active"));
    c.classList.add("active");
    auditFilter = c.dataset.filter;
    if (lastState) renderAudit(lastState.audit_log || []);
  };
});

// Duration segmented presets (new locks always start on a timer)
function setActivePreset(el) {
  document.querySelectorAll(".segmented .seg-btn").forEach(b => b.classList.remove("active"));
  if (el) el.classList.add("active");
}
document.querySelectorAll("[data-mins]").forEach(b => {
  b.onclick = () => {
    setActivePreset(b);
    document.getElementById("ilMinutes").value = b.dataset.mins;
  };
});

// Repeat pattern UI toggles
function syncRepeatFormVisibility() {
  const mode = document.getElementById("scRepeat").value;
  const allDay = document.getElementById("scAllDay").checked;
  document.getElementById("scDaysWrap").classList.toggle("hidden", mode !== "weekly");
  document.getElementById("scIntervalWrap").classList.toggle("hidden", mode !== "interval_days");
  document.getElementById("scMonthlyWrap").classList.toggle("hidden", mode !== "monthly");
  document.getElementById("scAllDayWrap").classList.toggle("hidden", mode === "always");
  document.getElementById("scTimeWrap").classList.toggle("hidden", mode === "always" || allDay);
}
document.getElementById("scRepeat").onchange = syncRepeatFormVisibility;
document.getElementById("scAllDay").onchange = syncRepeatFormVisibility;
syncRepeatFormVisibility();

// Domain / keyword packs
document.querySelectorAll(".pack-btn").forEach(b => {
  b.onclick = () => {
    const inp = document.getElementById("ilDomains");
    const merged = new Set([...splitCsv(inp.value), ...(PACKS[b.dataset.pack] || [])]);
    inp.value = Array.from(merged).join(", ");
  };
});

// Start timed instant lock (wrapped with rule safety reminder)
document.getElementById("btnStartLock").onclick = () => {
  const payload = {
    name: document.getElementById("ilName").value.trim() || "Instant Lock",
    duration_minutes: Number(document.getElementById("ilMinutes").value),
    indefinite: false,
    apps: splitCsv(document.getElementById("ilApps").value),
    domains: splitCsv(document.getElementById("ilDomains").value),
    hardcore: document.getElementById("ilHardcore").checked
  };
  withRuleSafetyReminder(async () => {
    await api("POST", "/api/lock/instant", payload);
    showToast("Timed lock started — test your rules, then promote to ∞ Indefinite if desired.");
    await refreshAll(true);
  });
};

document.getElementById("btnCancelIndef").onclick = () => {
  pendingPromoteLockId = null;
  document.getElementById("confirmIndefModal").classList.add("hidden");
};
document.getElementById("btnConfirmIndef").onclick = async () => {
  const id = pendingPromoteLockId;
  pendingPromoteLockId = null;
  document.getElementById("confirmIndefModal").classList.add("hidden");
  if (!id) return;
  await api("POST", `/api/lock/instant/${id}/extend`, { make_indefinite: true });
  showToast("Promoted active lock to ∞ Indefinite.");
  await refreshAll(true);
};

// Add schedule (wrapped with rule safety reminder)
document.getElementById("btnAddSchedule").onclick = () => {
  const mode = document.getElementById("scRepeat").value;
  let mask = 0;
  document.querySelectorAll("#scDays input:checked").forEach(c => { mask |= Number(c.value); });

  let repeat = { type: mode };
  if (mode === "interval_days") {
    repeat = { type: "interval_days", every_n_days: Number(document.getElementById("scEveryN").value) || 2, anchor_epoch_day: 0 };
  } else if (mode === "monthly") {
    const days = splitCsv(document.getElementById("scMonthDays").value).map(Number).filter(n => n >= 1 && n <= 31);
    repeat = { type: "monthly", days_of_month: days };
  }

  const allDay = mode === "always" || document.getElementById("scAllDay").checked;
  const windows = allDay ? [] : [{
    start_minute: parseTimeToMin(document.getElementById("scStart").value),
    end_minute: parseTimeToMin(document.getElementById("scEnd").value)
  }];

  const payload = {
    name: document.getElementById("scName").value.trim(),
    enabled: true,
    repeat,
    all_day: allDay,
    days_mask: mask || 127,
    windows,
    apps: splitCsv(document.getElementById("scApps").value),
    domains: splitCsv(document.getElementById("scDomains").value),
    hardcore: document.getElementById("scHardcore").checked
  };
  withRuleSafetyReminder(async () => {
    await api("POST", "/api/schedules", payload);
    showToast("Schedule saved.");
    await refreshAll(true);
  });
};

// Add usage limit (wrapped with rule safety reminder)
document.getElementById("btnAddLimit").onclick = () => {
  const payload = {
    name: document.getElementById("ulName").value.trim(),
    enabled: true,
    daily_limit_minutes: Number(document.getElementById("ulMinutes").value),
    apps: splitCsv(document.getElementById("ulApps").value),
    domains: splitCsv(document.getElementById("ulDomains").value),
    lock_remainder_of_day: true,
    hardcore: document.getElementById("ulHardcore").checked
  };
  withRuleSafetyReminder(async () => {
    await api("POST", "/api/usage-limits", payload);
    showToast("Usage limit saved.");
    await refreshAll(true);
  });
};

// Community list presets & subscribe (wrapped with rule safety reminder)
document.querySelectorAll(".list-preset-btn").forEach(b => {
  b.onclick = () => {
    const p = COMMUNITY_PRESETS[b.dataset.listPreset];
    if (!p) return;
    document.getElementById("rlName").value = p.name;
    document.getElementById("rlUrl").value = p.url;
  };
});

document.getElementById("btnAddRemoteList").onclick = () => {
  const payload = {
    name: document.getElementById("rlName").value.trim(),
    url: document.getElementById("rlUrl").value.trim(),
    enabled: true,
    always_on: document.getElementById("rlAlwaysOn").checked,
    hardcore: document.getElementById("rlHardcore").checked,
    sync_interval_hours: Number(document.getElementById("rlInterval").value) || 12
  };
  withRuleSafetyReminder(async () => {
    await api("POST", "/api/lists", payload);
    showToast("Subscribed — syncing GitHub list in background...");
    await refreshAll(true);
  });
};

// Save hardcore
document.getElementById("btnSaveHardcore").onclick = async () => {
  const payload = {
    block_task_manager: document.getElementById("hcTaskMgr").checked,
    block_regedit: document.getElementById("hcRegedit").checked,
    block_services_mmc: document.getElementById("hcServices").checked,
    block_settings_uninstall: document.getElementById("hcSettings").checked,
    block_shells: document.getElementById("hcShells").checked,
    block_doh_providers: document.getElementById("hcDoh").checked,
    strict_ip_wfp: document.getElementById("hcStrictIp").checked
  };
  await api("PUT", "/api/hardcore", payload);
  showToast("Protection settings saved.");
  refreshAll(true);
};

// Keyword exceptions UI
document.getElementById("btnGoExceptions").onclick = () => {
  const navBtn = document.querySelector('.nav-item[data-tab="hardcore"]');
  if (navBtn) navBtn.click();
  setTimeout(() => {
    const inp = document.getElementById("exInput");
    if (inp) inp.focus();
  }, 50);
};

document.querySelectorAll(".ex-preset-btn").forEach(b => {
  b.onclick = async () => {
    const words = EXCEPTION_PRESETS[b.dataset.exPreset] || [];
    if (!words.length) return;
    await api("POST", "/api/keyword-exceptions", { exceptions: words });
    showToast(`Added ${words.length} keyword exception(s).`);
    await refreshAll(true);
  };
});

document.getElementById("btnAddExceptions").onclick = async () => {
  const inp = document.getElementById("exInput");
  const words = splitCsv(inp.value);
  if (!words.length) return;
  await api("POST", "/api/keyword-exceptions", { exceptions: words });
  inp.value = "";
  showToast(`Added ${words.length} keyword exception(s).`);
  await refreshAll(true);
};
document.getElementById("exInput").addEventListener("keydown", e => {
  if (e.key === "Enter") {
    e.preventDefault();
    document.getElementById("btnAddExceptions").click();
  }
});

document.getElementById("exceptionsList").addEventListener("click", async e => {
  const delBtn = e.target.closest("[data-del-ex]");
  if (!delBtn) return;
  const word = delBtn.dataset.delEx;
  await api("DELETE", `/api/keyword-exceptions/${encodeURIComponent(word)}`);
  showToast(`Removed exception "${word}".`);
  await refreshAll(true);
});

// Searchable Applications picker modal (Lockout, Schedules, & Usage Limits)
async function openAppPicker(targetInputId) {
  activeAppPickerTargetId = targetInputId || "ilApps";
  const list = document.getElementById("procList");
  list.innerHTML = `<div class="empty-state">Scanning installed &amp; running applications...</div>`;
  document.getElementById("procFilter").value = "";
  appPickerFilter = "all";
  document.querySelectorAll("#appPickerFilters .chip").forEach(c => {
    c.classList.toggle("active", c.dataset.appFilter === "all");
  });
  document.getElementById("procModal").classList.remove("hidden");
  setTimeout(() => document.getElementById("procFilter").focus(), 40);

  try {
    const data = await api("GET", "/api/apps");
    allDiscoverableApps = data.apps || [];
    renderAppPickerList("");
  } catch (_) {
    list.innerHTML = `<div class="empty-state">Failed loading applications.</div>`;
  }
}

document.querySelectorAll("[data-pick-apps-target]").forEach(btn => {
  btn.onclick = () => openAppPicker(btn.dataset.pickAppsTarget);
});

document.querySelectorAll("#appPickerFilters .chip").forEach(c => {
  c.onclick = () => {
    document.querySelectorAll("#appPickerFilters .chip").forEach(x => x.classList.remove("active"));
    c.classList.add("active");
    appPickerFilter = c.dataset.appFilter;
    renderAppPickerList(document.getElementById("procFilter").value);
  };
});

document.getElementById("btnCloseModal").onclick = () => {
  document.getElementById("procModal").classList.add("hidden");
};
document.getElementById("procModal").addEventListener("click", e => {
  if (e.target.id === "procModal") {
    document.getElementById("procModal").classList.add("hidden");
  }
});
document.addEventListener("keydown", e => {
  if (e.key === "Escape") {
    document.getElementById("procModal").classList.add("hidden");
  }
});
document.getElementById("procFilter").oninput = e => renderAppPickerList(e.target.value);

function renderAppPickerList(q) {
  const list = document.getElementById("procList");
  const inp = document.getElementById(activeAppPickerTargetId);
  const current = new Set(splitCsv(inp ? inp.value : "").map(s => s.toLowerCase()));
  document.getElementById("procSelectedCount").textContent = `${current.size} selected`;

  const needle = (q || "").trim().toLowerCase();
  const filtered = allDiscoverableApps.filter(app => {
    if (appPickerFilter === "installed" && !app.installed) return false;
    if (appPickerFilter === "running" && !app.running) return false;
    if (!needle) return true;
    return (
      (app.name || "").toLowerCase().includes(needle) ||
      (app.exe || "").toLowerCase().includes(needle)
    );
  });

  if (!filtered.length) {
    list.innerHTML = `<div class="empty-state"><strong>No matching applications</strong>Try another name or type any <code>.exe</code> directly in the field.</div>`;
    return;
  }

  list.innerHTML = "";
  for (const app of filtered) {
    const exeLower = (app.exe || "").toLowerCase();
    const isSelected = current.has(exeLower);
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = isSelected ? "app-row selected" : "app-row";
    btn.innerHTML = `
      <span class="app-check">${isSelected ? "✓" : ""}</span>
      <span class="app-info">
        <span class="app-name">${escapeHtml(app.name || app.exe)}</span>
        <span class="app-exe">${escapeHtml(app.exe)}</span>
      </span>
      ${app.running ? '<span class="running-badge">Running</span>' : ""}
    `;
    btn.onclick = () => {
      if (!inp) return;
      const set = new Set(splitCsv(inp.value).map(s => s.toLowerCase()));
      if (set.has(exeLower)) {
        set.delete(exeLower);
      } else {
        set.add(exeLower);
      }
      inp.value = Array.from(set).join(", ");
      renderAppPickerList(document.getElementById("procFilter").value);
    };
    list.appendChild(btn);
  }
}

document.getElementById("btnRefresh").onclick = () => refreshAll(true);
document.getElementById("btnDevUnlock").onclick = async () => {
  await api("POST", "/api/dev/unlock");
  showToast("DEV-BYPASS unlocked.");
  refreshAll(true);
};

// Persistent delegated click handler for Active Locks (+15m/+1h/+4h, ∞ Make Indefinite, & + Add tighten)
document.getElementById("activeLocksList").addEventListener("click", async e => {
  const indefBtn = e.target.closest("[data-make-indef]");
  if (indefBtn) {
    const id = indefBtn.dataset.makeIndef;
    const lock = (lastState && lastState.instant_locks || []).find(x => x.id === id);
    pendingPromoteLockId = id;
    const appsStr = lock ? lock.apps.map(a => a.exe_name).join(", ") || "none" : "none";
    const domsStr = lock ? lock.domains.map(d => d.domain).join(", ") || "none" : "none";
    const kwsStr = lock ? (lock.keywords || []).map(k => k.keyword).join(", ") || "none" : "none";
    document.getElementById("indefSummary").textContent =
      `Lock: ${lock ? lock.name : id} | Apps: ${appsStr} | Domains: ${domsStr} | Keywords: ${kwsStr}`;
    document.getElementById("confirmIndefModal").classList.remove("hidden");
    return;
  }

  const extendBtn = e.target.closest("[data-extend]");
  if (extendBtn) {
    const id = extendBtn.dataset.extend;
    const mins = Number(extendBtn.dataset.mins);
    extendBtn.disabled = true;
    try {
      await api("POST", `/api/lock/instant/${id}/extend`, { add_minutes: mins });
      showToast(`Lock extended (+${mins >= 60 ? `${mins / 60}h` : `${mins}m`}).`);
      await refreshAll(true);
    } finally {
      extendBtn.disabled = false;
    }
    return;
  }

  const tightenBtn = e.target.closest("[data-tighten-btn]");
  if (tightenBtn) {
    const id = tightenBtn.dataset.tightenBtn;
    const inp = document.querySelector(`[data-tighten-input="${id}"]`);
    const entries = splitCsv(inp ? inp.value : "");
    if (!entries.length) return;
    tightenBtn.disabled = true;
    try {
      await api("POST", `/api/lock/instant/${id}/tighten`, { domains: entries });
      if (inp) inp.value = "";
      showToast("Lock tightened (one-way).");
      await refreshAll(true);
    } finally {
      tightenBtn.disabled = false;
    }
  }
});

refreshAll(true);
setInterval(() => refreshAll(false), 1000);
