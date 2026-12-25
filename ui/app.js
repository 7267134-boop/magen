/* Magen 3.2 Unified — Local Dashboard Controller (100% Offline, 7-Tier Dynamic Calibration, Password Unlock) */
(function () {
  "use strict";

  const csrfMeta = document.querySelector('meta[name="magen-csrf"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";
  let unlockToken = "";
  let calibrationTiers = [];
  let calibrationCurve = [];
  // SCR-20261222-09 (HIGH-84): Track whether initial GET /api/config succeeded before permitting PUT /api/config.
  let configLoaded = false;
  let currentConfig = null;

  function apiHeaders(includeUnlock) {
    const h = { "Content-Type": "application/json", "Accept": "application/json" };
    if (csrfToken) h["X-Magen-Token"] = csrfToken;
    if (includeUnlock && unlockToken) h["X-Magen-Unlock"] = unlockToken;
    return h;
  }

  async function apiFetch(path, opts) {
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    return { status: res.status, ok: res.ok, data };
  }

  function findTierForIntensity(val) {
    for (const t of calibrationTiers) {
      if (Array.isArray(t.range) && val >= t.range[0] && val <= t.range[1]) return t;
    }
    return calibrationTiers[calibrationTiers.length - 1] || {
      tierIndex: 4, id: "religious_national", range: [45, 59],
      hebrewName: "דתי-לאומי מאוזן", description: ""
    };
  }

  function renderTierGrid(activeVal) {
    const grid = document.getElementById("tierGrid");
    if (!grid) return;
    grid.innerHTML = "";
    const activeTier = findTierForIntensity(activeVal);
    calibrationTiers.forEach((t) => {
      const card = document.createElement("div");
      card.className = "tier-card" + (t.id === activeTier.id ? " active" : "");
      card.innerHTML =
        `<div class="t-range">דרגה ${t.tierIndex} (${t.range[0]}–${t.range[1]})</div>` +
        `<div class="t-name">${escapeHtml(t.hebrewName)}</div>`;
      card.addEventListener("click", () => {
        const mid = Math.round((t.range[0] + t.range[1]) / 2);
        document.getElementById("intensitySlider").value = String(mid);
        updateIntensityUI(mid);
      });
      grid.appendChild(card);
    });
  }

  function renderCurveSvg(activeVal) {
    const svg = document.getElementById("curveSvg");
    if (!svg) return;
    const w = 420, h = 140, pad = 20;
    const pts = [];
    const lookupThr = (x) => {
      if (Array.isArray(calibrationCurve) && calibrationCurve.length > 0) {
        const idx = Math.max(0, Math.min(calibrationCurve.length - 1, Math.round(x)));
        const entry = calibrationCurve[idx];
        const v = entry && (entry.onnxBlockProbabilityThreshold ?? entry.calibratedModelThreshold0To100 / 100);
        if (typeof v === "number" && Number.isFinite(v)) return Math.max(0.05, Math.min(0.95, v));
      }
      return 0.85 - 0.745 * (x / 100);
    };
    for (let x = 0; x <= 100; x += 5) {
      const px = pad + (x / 100) * (w - 2 * pad);
      const thr = lookupThr(x);
      const py = pad + (1 - thr) * (h - 2 * pad);
      pts.push(`${px.toFixed(1)},${py.toFixed(1)}`);
    }
    const cx = pad + (activeVal / 100) * (w - 2 * pad);
    const cy = pad + (1 - lookupThr(activeVal)) * (h - 2 * pad);
    svg.innerHTML =
      `<polyline fill="none" stroke="#0f766e" stroke-width="3" points="${pts.join(" ")}" />` +
      `<circle cx="${cx.toFixed(1)}" cy="${cy.toFixed(1)}" r="6" fill="#115e59" />` +
      `<text x="${pad}" y="14" font-size="11" fill="#475569">0 (בסיסי)</text>` +
      `<text x="${w - 80}" y="14" font-size="11" fill="#475569">100 (מהדרין)</text>`;
  }

  function updateIntensityUI(val) {
    document.getElementById("intensityValue").textContent = String(val);
    const tier = findTierForIntensity(val);
    document.getElementById("tierNameBadge").textContent = `דרגה ${tier.tierIndex}/7 — ${tier.hebrewName}`;
    document.getElementById("tierDescription").textContent = tier.description || "";
    renderTierGrid(val);
    renderCurveSvg(val);
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;").replace(/</g, "&lt;")
      .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  async function loadAll() {
    const [calRes, cfgRes, statusRes, authRes] = await Promise.all([
      apiFetch("/api/calibration-profile", { headers: apiHeaders(false) }),
      apiFetch("/api/config", { headers: apiHeaders(false) }),
      apiFetch("/api/status", { headers: apiHeaders(false) }),
      apiFetch("/api/auth/status", { headers: apiHeaders(false) })
    ]);

    if (calRes.ok && Array.isArray(calRes.data.tiers)) {
      calibrationTiers = calRes.data.tiers;
    }
    if (calRes.ok && Array.isArray(calRes.data.curve0To100)) {
      calibrationCurve = calRes.data.curve0To100;
    }

    if (cfgRes.ok && cfgRes.data) {
      currentConfig = cfgRes.data;
      configLoaded = true;
      const saveBtn = document.getElementById("saveConfigBtn");
      if (saveBtn) saveBtn.disabled = false;
      document.getElementById("intensitySlider").value = String(currentConfig.intensity ?? 50);
      const diskMb = currentConfig.resources ? (currentConfig.resources.diskCacheMb ?? 1024) : 1024;
      document.getElementById("diskCacheSlider").value = String(diskMb);
      document.getElementById("diskCacheLabel").textContent = `${diskMb} MB`;
      document.getElementById("whitelistInput").value = (currentConfig.whitelist || []).join("\n");
      document.getElementById("blacklistInput").value = (currentConfig.blacklist || []).join("\n");
      updateIntensityUI(currentConfig.intensity ?? 50);
    }

    if (statusRes.ok) {
      const s = statusRes.data;
      document.getElementById("healthPill").textContent = `שירות ${s.status} · v${s.version}`;
      const hg = document.getElementById("healthGrid");
      hg.innerHTML = [
        ["L0 יירוט ורשת", s.interceptionMode || "WfpAndSystemProxy"],
        ["L0.5 מטמון מוצפן", s.configEncrypted ? "MGC2 AES-256-GCM פעיל" : "לא מוצפן"],
        ["אימות סיסמה", s.hasPassword ? "מוגן PBKDF2-600K" : "טרם הוגדרה סיסמה"],
        ["פרוטוקול שחזור", s.recoveryProtocol || "MAGEN-R2 (RSA-OAEP)"],
        ["שרשרת ביקורת HMAC", s.auditChainValid ? `תקינה (${s.auditChainCount} רשומות)` : `התראת חבלה: ${s.auditChainError}`]
      ].map(([k, v]) => `<div class="health-item"><strong>${escapeHtml(k)}</strong><span>${escapeHtml(v)}</span></div>`).join("");
    }

    if (authRes.ok) {
      document.getElementById("authStatusLine").textContent =
        authRes.data.hasPassword
          ? `סיסמה פעילה · נאמן רשום: ${authRes.data.maskedRecoveryEmail || "לא הוגדר"}`
          : "טרם הוגדרה סיסמת מגן במחשב זה.";
    }

    await loadAudit();
  }

  async function loadAudit() {
    const [chainRes, recentRes] = await Promise.all([
      apiFetch("/api/audit/chain?n=50", { headers: apiHeaders(false) }),
      apiFetch("/api/audit/recent?n=50", { headers: apiHeaders(false) })
    ]);

    if (chainRes.ok) {
      const banner = document.getElementById("auditChainBanner");
      banner.textContent = chainRes.data.valid
        ? `שרשרת ביקורת HMAC-SHA256 מאומתת ותקינה (${chainRes.data.totalCount} אירועים).`
        : `התראת חבלה בשרשרת הביקורת: ${chainRes.data.error}`;
      const body = document.getElementById("auditChainBody");
      body.innerHTML = (chainRes.data.entries || []).map((e) =>
        `<tr><td>${e.seq}</td><td>${escapeHtml(e.timestampUtc)}</td><td>${escapeHtml(e.category)}</td>` +
        `<td>${escapeHtml(e.action)}</td><td>${escapeHtml(e.detail)}</td><td><code>${escapeHtml((e.hmacSha256 || "").slice(0, 12))}…</code></td></tr>`
      ).join("") || `<tr><td colspan="6">אין אירועי ביקורת עדיין.</td></tr>`;
    }

    if (recentRes.ok && Array.isArray(recentRes.data)) {
      const body = document.getElementById("auditRecentBody");
      body.innerHTML = recentRes.data.map((r) =>
        `<tr><td>${escapeHtml(r.host)}</td><td>${escapeHtml(r.directive)}</td><td>${escapeHtml(r.reason)}</td><td>${escapeHtml(r.timestampUtc)}</td></tr>`
      ).join("") || `<tr><td colspan="4">אין חסימות אחרונות.</td></tr>`;
    }
  }

  async function saveConfig() {
    const statusEl = document.getElementById("saveStatus");
    if (!configLoaded || !currentConfig) {
      statusEl.className = "status-msg err";
      statusEl.textContent = "יש להמתין לטעינת ההגדרות מהשירות לפני שמירה.";
      return;
    }
    const intensity = Number(document.getElementById("intensitySlider").value);
    const diskCacheMb = Number(document.getElementById("diskCacheSlider").value);
    const whitelist = document.getElementById("whitelistInput").value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    const blacklist = document.getElementById("blacklistInput").value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);

    const payload = {
      intensity,
      failsafe: currentConfig.failsafe || "closed",
      resources: Object.assign({}, currentConfig.resources || { historyMb: 32, scoreCacheMb: 64, whitelistKb: 256, blacklistKb: 1024 }, { diskCacheMb }),
      updates: currentConfig.updates ? Object.assign({}, currentConfig.updates) : undefined,
      whitelist,
      blacklist
    };

    const res = await apiFetch("/api/config", {
      method: "PUT",
      headers: apiHeaders(true),
      body: JSON.stringify(payload)
    });

    if (res.status === 403 && res.data && res.data.requiresUnlock) {
      statusEl.className = "status-msg err";
      statusEl.textContent = "נדרש אימות סיסמת מגן להקלת מדיניות.";
      openUnlockModal();
      return;
    }

    if (res.ok) {
      currentConfig = payload;
      statusEl.className = "status-msg ok";
      statusEl.textContent = "המדיניות נשמרה והוצפנה ב-MGC2 בהצלחה!";
      await loadAudit();
    } else {
      statusEl.className = "status-msg err";
      statusEl.textContent = "שגיאה בשמירה: " + (res.data.error || res.status);
    }
  }

  function openUnlockModal() {
    document.getElementById("unlockError").textContent = "";
    document.getElementById("unlockPasswordInput").value = "";
    document.getElementById("unlockModal").classList.remove("hidden");
  }

  function closeUnlockModal() {
    document.getElementById("unlockModal").classList.add("hidden");
  }

  async function confirmUnlock() {
    const pw = document.getElementById("unlockPasswordInput").value;
    const errEl = document.getElementById("unlockError");
    const res = await apiFetch("/api/auth/unlock", {
      method: "POST",
      headers: apiHeaders(false),
      body: JSON.stringify({ password: pw })
    });
    if (res.ok && res.data.unlockToken) {
      unlockToken = res.data.unlockToken;
      const pill = document.getElementById("unlockPill");
      pill.textContent = "פתוח ל-5 דקות (בזיכרון בלבד)";
      pill.className = "pill pill-unlocked";
      closeUnlockModal();
      await loadAudit();
    } else {
      errEl.textContent = res.data.error || "סיסמה שגויה";
    }
  }

  // Event bindings
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach(b => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
    });
  });

  document.getElementById("intensitySlider").addEventListener("input", (e) => updateIntensityUI(Number(e.target.value)));
  document.getElementById("diskCacheSlider").addEventListener("input", (e) => {
    document.getElementById("diskCacheLabel").textContent = `${e.target.value} MB`;
  });
  const saveConfigBtnEl = document.getElementById("saveConfigBtn");
  if (saveConfigBtnEl) {
    saveConfigBtnEl.disabled = true;
    saveConfigBtnEl.addEventListener("click", saveConfig);
  }
  document.getElementById("refreshAuditBtn").addEventListener("click", loadAudit);
  document.getElementById("openUnlockBtn").addEventListener("click", openUnlockModal);
  document.getElementById("cancelUnlockBtn").addEventListener("click", closeUnlockModal);
  document.getElementById("confirmUnlockBtn").addEventListener("click", confirmUnlock);

  document.getElementById("runDryBtn").addEventListener("click", async () => {
    const url = document.getElementById("dryUrl").value.trim();
    const sample = document.getElementById("drySample").value;
    const res = await apiFetch("/api/diagnostics/dry-run", {
      method: "POST",
      headers: apiHeaders(false),
      body: JSON.stringify({ url, sample })
    });
    document.getElementById("dryOutput").textContent = JSON.stringify(res.data, null, 2);
  });

  document.getElementById("issueChallengeBtn").addEventListener("click", async () => {
    const res = await apiFetch("/api/auth/recovery/challenge", { method: "POST", headers: apiHeaders(false), body: "{}" });
    document.getElementById("challengeOut").value = res.ok ? res.data.challengeCode : (res.data.error || "שגיאה");
  });

  document.getElementById("verifyResetBtn").addEventListener("click", async () => {
    const msg = document.getElementById("recoveryMsg");
    const res = await apiFetch("/api/auth/recovery/verify", {
      method: "POST",
      headers: apiHeaders(false),
      body: JSON.stringify({
        challengeCode: document.getElementById("challengeOut").value.trim(),
        resetToken: document.getElementById("resetTokenInput").value.trim(),
        newPassword: document.getElementById("resetNewPassword").value
      })
    });
    msg.className = "status-msg " + (res.ok ? "ok" : "err");
    msg.textContent = res.ok ? "הסיסמה אופסה בהצלחה!" : (res.data.error || "אימות נכשל");
  });

  loadAll();
})();
