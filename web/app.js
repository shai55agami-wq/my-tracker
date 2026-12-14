/* AirTag Tracker - map page.
 * Downloads locations.json (encrypted), decrypts it in the browser with the
 * password (PBKDF2 + AES-GCM), and shows the tags on a map. */
(() => {
  "use strict";

  const DATA_URL = "locations.json";
  const STORE_KEY = "airtag-tracker-key-v1";
  const AUTO_REFRESH_MS = 2 * 60 * 1000;
  const COLORS = ["#2563eb", "#db2777", "#16a34a", "#ea580c", "#7c3aed", "#0891b2", "#ca8a04", "#dc2626"];

  const $ = (id) => document.getElementById(id);
  const state = {
    key: null,          // CryptoKey
    salt: null,         // base64 salt the key belongs to
    envelope: null,     // last fetched encrypted envelope
    data: null,         // decrypted payload
    rangeH: 0,          // history range (hours), 0 = none
    selected: null,     // selected tag id
    me: null,           // {lat, lon}
    fittedOnce: false,
  };

  // ------------------------------------------------------------------ utils
  const b64ToBytes = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const bytesToB64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b)));
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function timeAgo(tsSec) {
    const s = Math.max(0, Math.round(Date.now() / 1000 - tsSec));
    if (s < 60) return "ממש עכשיו";
    const m = Math.round(s / 60);
    if (m === 1) return "לפני דקה";
    if (m === 2) return "לפני 2 דקות";
    if (m < 60) return `לפני ${m} דק׳`;
    const h = Math.round(m / 60);
    if (h === 1) return "לפני שעה";
    if (h === 2) return "לפני שעתיים";
    if (h < 24) return `לפני ${h} שעות`;
    const d = Math.round(h / 24);
    if (d === 1) return "אתמול";
    if (d === 2) return "לפני יומיים";
    return `לפני ${d} ימים`;
  }

  function fmtDate(tsSec) {
    return new Date(tsSec * 1000).toLocaleString("he-IL", {
      weekday: "short", day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit",
    });
  }

  function distanceM(a, b) {
    const R = 6371000, r = Math.PI / 180;
    const dLat = (b.lat - a.lat) * r, dLon = (b.lon - a.lon) * r;
    const x = Math.sin(dLat / 2) ** 2 + Math.cos(a.lat * r) * Math.cos(b.lat * r) * Math.sin(dLon / 2) ** 2;
    return 2 * R * Math.asin(Math.sqrt(x));
  }
  const fmtDist = (m) => (m < 1000 ? `${Math.round(m)} מ׳` : `${(m / 1000).toFixed(m < 10000 ? 1 : 0)} ק״מ`);
  const initial = (name) => (String(name || "?").trim()[0] || "?").toUpperCase();

  // ------------------------------------------------------------------ crypto
  async function deriveKey(password, saltB64, iterations) {
    const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt: b64ToBytes(saltB64), iterations },
      base, { name: "AES-GCM", length: 256 }, true, ["decrypt"]);
  }

  async function decryptEnvelope(env, key) {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64ToBytes(env.iv) }, key, b64ToBytes(env.ct));
    return JSON.parse(new TextDecoder().decode(pt));
  }

  async function saveKey(key, salt) {
    const raw = await crypto.subtle.exportKey("raw", key);
    localStorage.setItem(STORE_KEY, JSON.stringify({ salt, key: bytesToB64(raw) }));
  }

  async function loadSavedKey() {
    try {
      const s = JSON.parse(localStorage.getItem(STORE_KEY) || "null");
      if (!s) return null;
      const key = await crypto.subtle.importKey("raw", b64ToBytes(s.key), "AES-GCM", true, ["decrypt"]);
      return { key, salt: s.salt };
    } catch { return null; }
  }

  // ------------------------------------------------------------------ data
  async function fetchEnvelope() {
    const r = await fetch(`${DATA_URL}?t=${Date.now()}`, { cache: "no-store" });
    if (!r.ok) throw new Error(r.status === 404 ? "עדיין אין נתונים. ודא/י שההרצה הראשונה ב־GitHub הסתיימה." : `שגיאה בטעינה (${r.status})`);
    return r.json();
  }

  // ------------------------------------------------------------------ lock screen
  function showLock(msg = "") {
    $("app").hidden = true;
    $("lock").hidden = false;
    $("lock-err").textContent = msg;
    setTimeout(() => $("pw").focus(), 50);
  }

  $("lock-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("unlock-btn");
    btn.disabled = true; btn.textContent = "פותח…"; $("lock-err").textContent = "";
    try {
      const env = state.envelope || (state.envelope = await fetchEnvelope());
      const key = await deriveKey($("pw").value, env.salt, env.iter);
      const data = await decryptEnvelope(env, key);
      state.key = key; state.salt = env.salt;
      if ($("remember").checked) await saveKey(key, env.salt);
      $("pw").value = "";
      openApp(data);
    } catch (err) {
      $("lock-err").textContent = err instanceof DOMException || err.name === "OperationError"
        ? "סיסמה שגויה" : (err.message || "שגיאה");
    } finally {
      btn.disabled = false; btn.textContent = "פתיחה";
    }
  });

  // ------------------------------------------------------------------ map
  let map, tagLayer, historyLayer, meLayer;
  const markers = new Map(); // tag id -> Leaflet marker

  function initMap() {
    if (map) return;
    map = L.map("map", { zoomControl: false, attributionControl: true }).setView([31.5, 34.9], 8);
    const street = L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
      maxZoom: 19, attribution: '© <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>',
    }).addTo(map);
    const sat = L.tileLayer("https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}", {
      maxZoom: 19, attribution: "Imagery © Esri",
    });
    L.control.layers({ "מפה": street, "לוויין": sat }, null, { position: "bottomleft" }).addTo(map);
    historyLayer = L.layerGroup().addTo(map);
    tagLayer = L.layerGroup().addTo(map);
    meLayer = L.layerGroup().addTo(map);
  }

  const latest = (t) => (t.history && t.history.length ? t.history[t.history.length - 1] : null);

  // Stable color per tag id (does not change when the list order changes);
  // collisions between the current tags are moved to the next free color.
  function assignColors(tags) {
    const used = new Set(), out = new Map();
    tags.forEach((t) => {
      let h = 0;
      for (const c of String(t.id)) h = (h * 31 + c.charCodeAt(0)) | 0;
      let i = Math.abs(h) % COLORS.length;
      for (let k = 0; k < COLORS.length && used.has(i); k++) i = (i + 1) % COLORS.length;
      used.add(i);
      out.set(t.id, COLORS[i]);
    });
    return out;
  }

  function tagPopup(t) {
    const p = latest(t);
    return `<b>${esc(t.name)}</b><br>${fmtDate(p[0])} (${timeAgo(p[0])})<br>דיוק ${p[3]} מ׳<br>
      <a target="_blank" rel="noopener" href="https://www.google.com/maps/search/?api=1&query=${p[1]},${p[2]}">פתיחה ב־Google Maps</a>`;
  }

  // Full render: status, list and map layers. Only call when the data, range or "me" changed.
  function render() {
    if (!state.data) return;
    renderStatus();
    renderList();
    renderMap();
  }

  // Light refresh of the time-dependent texts. Does not touch the map, so open popups stay open.
  function tick() {
    if (!state.data) return;
    renderStatus();
    renderList();
  }

  function renderStatus() {
    const data = state.data;
    const pill = $("status");
    const lastOk = data.last_success ? Date.parse(data.last_success) / 1000 : null;
    pill.className = "status-pill " + (data.error ? "bad" : lastOk && Date.now() / 1000 - lastOk < 3600 ? "ok" : "warn");
    pill.textContent = lastOk ? `נבדק מול אפל ${timeAgo(lastOk)}` : "עדיין לא נבדק מול אפל";

    const banner = $("error-banner");
    if (data.demo) {
      banner.innerHTML = "<b>מצב הדגמה</b>: אלה נתונים לדוגמה. אחרי ההגדרה ב־GitHub יופיעו כאן ה־AirTags האמיתיים שלך.";
      banner.hidden = false;
    } else if (data.error) {
      const needsSetup = /login|Unauthorized|2FA|LOGGED|Invalid/i.test(data.error);
      banner.innerHTML = `<b>הבדיקה האחרונה מול אפל נכשלה.</b> ${needsSetup
        ? "נראה שצריך להתחבר מחדש: הרץ/י שוב את ההגדרה ב־Mac (שלב 3 במדריך)."
        : "יתכן שזו תקלה זמנית, ננסה שוב בעוד כמה דקות."}<br><span class="small muted">${esc(data.error).slice(0, 200)}</span>`;
      banner.hidden = false;
    } else banner.hidden = true;
  }

  function renderList() {
    const data = state.data;
    const colors = assignColors(data.tags);
    const list = $("tag-list");
    list.innerHTML = "";
    data.tags.forEach((t) => {
      const p = latest(t);
      const li = document.createElement("li");
      li.className = "tag";
      let sub = "אין עדיין מיקום (ממתין לדיווח מהרשת של אפל)";
      if (p) {
        const age = Date.now() / 1000 - p[0];
        sub = `<span class="${age > 6 * 3600 ? "old" : ""}">${timeAgo(p[0])}</span> · דיוק ${p[3]} מ׳`;
        if (state.me) sub += ` · ${fmtDist(distanceM(state.me, { lat: p[1], lon: p[2] }))} ממך`;
      }
      li.innerHTML = `
        <div class="tag-dot" style="background:${colors.get(t.id)}">${esc(initial(t.name))}</div>
        <div class="tag-main"><div class="tag-name">${esc(t.name)}</div><div class="tag-sub">${sub}</div></div>
        <div class="tag-actions">${p ? `<a class="chip" target="_blank" rel="noopener" href="https://www.google.com/maps/dir/?api=1&destination=${p[1]},${p[2]}">ניווט</a>` : ""}</div>`;
      li.querySelector(".tag-main").addEventListener("click", () => focusTag(t.id));
      list.appendChild(li);
    });
    if (!data.tags.length) list.innerHTML = '<li class="tag muted">לא הוגדרו פריטים.</li>';
  }

  function renderMap() {
    const data = state.data;
    initMap();
    // Remember which tag's popup was open, to reopen it after rebuilding the layers.
    let openId = null;
    markers.forEach((m, id) => { if (m.isPopupOpen()) openId = id; });
    tagLayer.clearLayers();
    historyLayer.clearLayers();
    markers.clear();

    const colors = assignColors(data.tags);
    const bounds = [];
    const cutoff = Date.now() / 1000 - state.rangeH * 3600;

    data.tags.forEach((t) => {
      const color = colors.get(t.id);
      const p = latest(t);
      if (!p) return;
      const ll = [p[1], p[2]];
      bounds.push(ll);
      L.circle(ll, { radius: Math.max(p[3], 5), color, weight: 1, fillOpacity: 0.12 }).addTo(tagLayer);
      const icon = L.divIcon({
        className: "", iconSize: [36, 36], iconAnchor: [18, 18],
        html: `<div class="tag-marker" style="background:${color}">${esc(initial(t.name))}</div>`,
      });
      // Popup content is built when opened, so "x minutes ago" is always current.
      const marker = L.marker(ll, { icon, title: t.name }).bindPopup(() => tagPopup(t)).addTo(tagLayer);
      markers.set(t.id, marker);

      // history trail
      if (state.rangeH > 0) {
        const pts = t.history.filter((h) => h[0] >= cutoff);
        if (pts.length > 1) {
          L.polyline(pts.map((h) => [h[1], h[2]]), { color, weight: 3, opacity: 0.7 }).addTo(historyLayer);
          pts.slice(0, -1).forEach((h) => {
            L.circleMarker([h[1], h[2]], { radius: 4, color: "#fff", weight: 1, fillColor: color, fillOpacity: 1 })
              .bindPopup(`<b>${esc(t.name)}</b><br>${fmtDate(h[0])}<br>דיוק ${h[3]} מ׳`)
              .addTo(historyLayer);
            bounds.push([h[1], h[2]]);
          });
        }
      }
    });

    if (openId && markers.has(openId)) markers.get(openId).openPopup();

    if (!state.fittedOnce && bounds.length) {
      state.fittedOnce = true;
      fit(bounds);
    }
  }

  function fit(bounds) {
    const pad = { paddingTopLeft: [30, 80], paddingBottomRight: [30, Math.min(window.innerHeight * 0.45, 320)] };
    if (bounds.length === 1) map.setView(bounds[0], 16);
    else map.fitBounds(bounds, { ...pad, maxZoom: 17 });
  }

  function focusTag(id) {
    const t = state.data.tags.find((x) => x.id === id);
    const p = t && latest(t);
    if (!p) return;
    map.setView([p[1], p[2]], 17);
    const m = markers.get(id);
    if (m) m.openPopup();
  }

  // ------------------------------------------------------------------ app
  function openApp(data) {
    state.data = data;
    $("lock").hidden = true;
    $("app").hidden = false;
    initMap();
    setTimeout(() => map.invalidateSize(), 0);
    render();
  }

  async function refresh(manual = false) {
    const btn = $("btn-refresh");
    btn.classList.add("spin");
    try {
      const env = await fetchEnvelope();
      const unchanged = state.envelope && env.ct === state.envelope.ct;
      state.envelope = env;
      if (unchanged) { tick(); return; } // nothing new: keep the map (and any open popup) as is
      if (env.salt !== state.salt) {
        // password was changed on GitHub
        localStorage.removeItem(STORE_KEY);
        state.key = null;
        showLock("צריך להקליד שוב את הסיסמה (היא שונתה, או שההצפנה שודרגה).");
        return;
      }
      state.data = await decryptEnvelope(env, state.key);
      render();
    } catch (err) {
      if (manual) alert(err.message || "שגיאה ברענון");
    } finally {
      btn.classList.remove("spin");
    }
  }

  $("btn-refresh").addEventListener("click", () => refresh(true));

  $("btn-me").addEventListener("click", () => {
    if (!navigator.geolocation) return alert("הדפדפן לא תומך במיקום");
    navigator.geolocation.getCurrentPosition((pos) => {
      state.me = { lat: pos.coords.latitude, lon: pos.coords.longitude };
      meLayer.clearLayers();
      L.marker([state.me.lat, state.me.lon], { icon: L.divIcon({ className: "", iconSize: [18, 18], html: '<div class="me-marker"></div>' }) })
        .bindPopup("את/ה כאן").addTo(meLayer);
      const pts = state.data.tags.map(latest).filter(Boolean).map((p) => [p[1], p[2]]);
      fit([[state.me.lat, state.me.lon], ...pts]);
      renderList(); // only the distances changed
    }, () => alert("לא הצלחתי לקבל את המיקום שלך. בדוק/י שאישרת גישה למיקום."), { enableHighAccuracy: true, timeout: 15000 });
  });

  $("range").addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    [...$("range").children].forEach((x) => x.classList.toggle("on", x === b));
    state.rangeH = Number(b.dataset.h);
    render();
    if (state.rangeH > 0) {
      const cutoff = Date.now() / 1000 - state.rangeH * 3600;
      const pts = state.data.tags.flatMap((t) => t.history.filter((h) => h[0] >= cutoff).map((h) => [h[1], h[2]]));
      if (pts.length) fit(pts);
    }
  });

  $("sheet-handle").addEventListener("click", () => $("sheet").classList.toggle("collapsed"));

  $("btn-menu").addEventListener("click", () => {
    const d = state.data;
    $("menu-info").innerHTML = d ? `עדכון אחרון של הדף: ${fmtDate(Date.parse(d.generated) / 1000)}<br>
      בדיקה מוצלחת אחרונה מול אפל: ${d.last_success ? fmtDate(Date.parse(d.last_success) / 1000) : "—"}<br>
      מספר פריטים: ${d.tags.length}` : "";
    $("menu").showModal();
  });
  $("btn-close-menu").addEventListener("click", () => $("menu").close());
  $("btn-lock").addEventListener("click", () => {
    localStorage.removeItem(STORE_KEY);
    state.key = null; state.data = null;
    $("menu").close();
    showLock();
  });

  // auto refresh while visible
  setInterval(() => { if (state.key && document.visibilityState === "visible") refresh(); }, AUTO_REFRESH_MS);
  document.addEventListener("visibilitychange", () => { if (state.key && document.visibilityState === "visible") refresh(); });
  setInterval(() => { if (state.data && !$("app").hidden) tick(); }, 30000); // keep "x minutes ago" fresh

  // ------------------------------------------------------------------ boot
  // Demo mode: opened directly from the computer (double-click on index.html),
  // before GitHub is set up. Shows sample data so the app can be tried out.
  function demoData() {
    const now = Math.floor(Date.now() / 1000);
    const walk = (lat, lon, n, step) => Array.from({ length: n }, (_, k) => {
      const i = n - k;
      return [now - i * 1500 - 240, +(lat + Math.sin(i / 3) * step).toFixed(6), +(lon + Math.cos(i / 4) * step).toFixed(6), [6, 12, 25][i % 3]];
    });
    return {
      v: 1, demo: true, generated: new Date().toISOString(), last_success: new Date().toISOString(), error: null,
      tags: [
        { id: "d1", name: "מפתחות", history: walk(32.0809, 34.7806, 30, 0.004) },
        { id: "d2", name: "תיק", history: walk(32.0741, 34.7922, 20, 0.002) },
        { id: "d3", name: "ארנק", history: [] },
      ],
    };
  }

  (async function boot() {
    if (location.protocol === "file:") {
      openApp(demoData());
      return;
    }
    if (!window.crypto || !crypto.subtle) {
      showLock("הדפדפן לא תומך בהצפנה. פתח/י את הדף דרך https.");
      return;
    }
    try {
      state.envelope = await fetchEnvelope();
    } catch (err) {
      showLock(err.message);
      return;
    }
    const saved = await loadSavedKey();
    if (saved && saved.salt === state.envelope.salt) {
      try {
        const data = await decryptEnvelope(state.envelope, saved.key);
        state.key = saved.key; state.salt = saved.salt;
        openApp(data);
        return;
      } catch { /* fall through to lock */ }
    }
    showLock(saved ? "צריך להקליד שוב את הסיסמה (היא שונתה, או שההצפנה שודרגה)." : "");
  })();
})();
