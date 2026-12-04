(function () {
  "use strict";
  var NS = "http://www.w3.org/2000/svg";
  var holdMs = 2000, serverOffset = 0;          // performance.now() - server "now" at hello
  var holds = {};                                // id -> {el, start, ...}
  var paused = false, filter = "all", logMax = 300;
  var $ = function (id) { return document.getElementById(id); };
  var logEl = $("log"), listEl = $("holdList");

  function svg(tag, attrs) {
    var e = document.createElementNS(NS, tag);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    return e;
  }

  function ticks(g) {
    for (var i = 0; i < 40; i++) {
      var a = (i / 40) * Math.PI * 2, major = i % 10 === 0;
      var r1 = major ? 50 : 52, r2 = 56;
      var l = svg("line", { x1: 60 + Math.cos(a) * r1, y1: 60 + Math.sin(a) * r1,
                            x2: 60 + Math.cos(a) * r2, y2: 60 + Math.sin(a) * r2 });
      if (major) l.setAttribute("class", "major");
      g.appendChild(l);
    }
  }
  ticks($("idleTicks"));

  function makeDial() {
    var wrap = document.createElement("div");
    wrap.className = "dial-wrap";
    var s = svg("svg", { viewBox: "0 0 120 120", "class": "dial", "aria-hidden": "true" });
    var t = svg("g", { "class": "ticks" });
    ticks(t);
    var arc = svg("circle", { "class": "arc", cx: 60, cy: 60, r: 46 });
    var track = svg("circle", { "class": "track", cx: 60, cy: 60, r: 46 });
    var hand = svg("line", { "class": "hand", x1: 60, y1: 8, x2: 60, y2: 21 });
    s.appendChild(t); s.appendChild(track); s.appendChild(arc); s.appendChild(hand);
    var ms = document.createElement("div");
    ms.className = "ms";
    wrap.appendChild(s); wrap.appendChild(ms);
    return { wrap: wrap, svg: s, arc: arc, hand: hand, ms: ms };
  }

  function addHold(ev) {
    if (holds[ev.id]) return;
    var d = makeDial();
    var card = document.createElement("div");
    card.className = "hold";
    var body = document.createElement("div");
    body.className = "body";
    var cmd = document.createElement("div"); cmd.className = "cmd"; cmd.textContent = ev.cmd;
    var meta = document.createElement("div"); meta.className = "meta";
    meta.textContent = "Request " + ev.id + " from " + ev.client;
    var act = document.createElement("div"); act.className = "act";
    var btn = document.createElement("button");
    btn.type = "button"; btn.className = "revoke"; btn.textContent = "Revoke command";
    btn.addEventListener("click", function () { revoke(ev.id, btn); });
    act.appendChild(btn);
    body.appendChild(cmd); body.appendChild(meta); body.appendChild(act);
    card.appendChild(d.wrap); card.appendChild(body);
    listEl.appendChild(card);
    holds[ev.id] = { el: card, dial: d, start: ev.t + serverOffset };
  }

  function removeHold(id) {
    var h = holds[id];
    if (!h) return;
    delete holds[id];
    h.el.classList.add("leaving");
    setTimeout(function () { if (h.el.parentNode) h.el.parentNode.removeChild(h.el); }, 380);
  }

  function revoke(id, btn) {
    btn.disabled = true;
    fetch("/api/cancel/" + id, { method: "POST", headers: { "X-Cage": "1" } })
      .then(function (r) { if (!r.ok) btn.textContent = "Too late to revoke"; else btn.textContent = "Revoked"; })
      .catch(function () { btn.disabled = false; btn.textContent = "Revoke failed, retry"; });
  }

  var CIRC = 289;                                // 2 * pi * 46
  function frame() {
    var now = performance.now();
    for (var id in holds) {
      var h = holds[id], left = Math.max(0, holdMs - (now - h.start));
      var frac = left / holdMs;
      h.dial.arc.style.strokeDashoffset = String(CIRC * (1 - frac));
      h.dial.hand.setAttribute("transform", "rotate(" + (360 * (1 - frac)) + " 60 60)");
      h.dial.ms.textContent = "";
      var n = document.createElement("span");
      n.textContent = Math.ceil(left) + " ms";
      var s = document.createElement("small");
      s.textContent = left > 0 ? "until release" : "releasing";
      h.dial.ms.appendChild(n); h.dial.ms.appendChild(s);
      h.dial.svg.classList.toggle("late", left === 0);
    }
    requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);

  /* ---- log ---- */
  var LABEL = { hold: "Held", release: "Released", drop: "Dropped" };
  function logLine(ev) {
    if (filter !== "all" && ev.type !== filter) return;
    var empty = logEl.querySelector(".empty");
    if (empty) empty.remove();
    var li = document.createElement("li");
    var tm = document.createElement("time");
    tm.textContent = new Date().toLocaleTimeString([], { hour12: false });
    var b = document.createElement("span");
    var bd = document.createElement("span");
    bd.className = "badge " + ev.type; bd.textContent = LABEL[ev.type] || ev.type;
    b.appendChild(bd);
    var j = document.createElement("span"); j.className = "json"; j.textContent = JSON.stringify(ev);
    li.appendChild(tm); li.appendChild(b); li.appendChild(j);
    logEl.insertBefore(li, logEl.firstChild);
    while (logEl.children.length > logMax) logEl.removeChild(logEl.lastChild);
  }
  function emptyLog() {
    logEl.textContent = "";
    var li = document.createElement("li"); li.className = "empty";
    li.textContent = "Waiting for tool calls. Events appear here as they happen.";
    logEl.appendChild(li);
  }
  emptyLog();

  document.querySelectorAll(".chip[data-f]").forEach(function (c) {
    c.addEventListener("click", function () {
      document.querySelectorAll(".chip[data-f]").forEach(function (x) { x.classList.remove("on"); });
      c.classList.add("on"); filter = c.getAttribute("data-f"); emptyLog();
    });
  });
  $("pause").addEventListener("click", function () {
    paused = !paused;
    this.setAttribute("aria-pressed", String(paused));
    this.textContent = paused ? "Resume" : "Pause";
  });

  /* ---- stats ---- */
  var ROWS = [
    ["received", "Messages received", ""], ["inspected", "Inspected", ""], ["passed_through", "Passed through", ""],
    ["held", "Held", "warn"], ["released", "Released", "good"], ["dropped_malicious", "Blocked: malicious", "bad"],
    ["dropped_quarantine", "Blocked: quarantined", "bad"], ["dropped_rate_limit", "Blocked: rate limit", "bad"],
    ["dropped_malformed", "Blocked: malformed", ""], ["dropped_cancelled", "Revoked by operator", ""],
    ["dropped_disconnect", "Client left while held", ""], ["auth_failures", "Failed TCP logins", "bad"],
    ["release_early", "Early releases (must be 0)", "good"]
  ];
  var statEls = {};
  (function () {
    var dl = $("stats");
    ROWS.forEach(function (r) {
      var row = document.createElement("div"); row.className = "stat " + r[2];
      var dt = document.createElement("dt"); dt.textContent = r[1];
      var dd = document.createElement("dd"); dd.textContent = "0";
      row.appendChild(dt); row.appendChild(dd); dl.appendChild(row); statEls[r[0]] = dd;
    });
    var row = document.createElement("div"); row.className = "stat";
    var dt = document.createElement("dt"); dt.textContent = "Inspection avg / max";
    var dd = document.createElement("dd"); dd.textContent = "-";
    row.appendChild(dt); row.appendChild(dd); dl.appendChild(row); statEls._lat = dd;
  })();
  function setStats(s) {
    ROWS.forEach(function (r) { statEls[r[0]].textContent = String(s[r[0]]); });
    var avg = s.inspected ? s.inspect_ns_total / s.inspected / 1000 : 0;
    statEls._lat.textContent = avg.toFixed(1) + " / " + (s.inspect_ns_max / 1000).toFixed(1) + " µs";
  }

  /* ---- sessions / kill chain ---- */
  var sessEl = $("sessList");
  function renderSessions(list) {
    sessEl.textContent = "";
    list.forEach(function (x) {
      var li = document.createElement("li");
      if (x.quarantined) li.className = "q";
      var id = document.createElement("span"); id.className = "sid"; id.textContent = x.id;
      var ph = document.createElement("span"); ph.className = "badge phase"; ph.textContent = x.phase;
      var pips = document.createElement("span"); pips.className = "pips";
      pips.setAttribute("aria-hidden", "true");
      for (var i = 1; i <= 4; i++) {
        var p = document.createElement("i"); if (i <= x.phase_n) p.className = "on"; pips.appendChild(p);
      }
      var sc = document.createElement("span"); sc.className = "score"; sc.textContent = "threat " + x.score;
      li.appendChild(id); li.appendChild(pips); li.appendChild(ph); li.appendChild(sc);
      if (x.quarantined) {
        var q = document.createElement("span"); q.className = "badge quar"; q.textContent = "Quarantined";
        var b = document.createElement("button");
        b.type = "button"; b.className = "release-btn"; b.textContent = "Release Session";
        b.addEventListener("click", function () { releaseSession(x.id, b); });
        li.appendChild(q); li.appendChild(b);
      }
      sessEl.appendChild(li);
    });
  }
  function releaseSession(id, btn) {
    btn.disabled = true;
    fetch("/api/unban?client=" + encodeURIComponent(id), { method: "POST", headers: { "X-Cage": "1" } })
      .then(function (r) { btn.textContent = r.ok ? "Released" : "Not found"; })
      .catch(function () { btn.disabled = false; btn.textContent = "Release failed, retry"; });
  }

  /* ---- connection ---- */
  function setConn(state, text) {
    $("conn").className = "conn " + state;
    $("connText").textContent = text;
  }

  function handle(ev) {
    if (ev.type === "hold") addHold(ev);
    else if (ev.type === "release" || ev.type === "drop") removeHold(ev.id);
    if (!paused) logLine(ev);
  }

  var es = new EventSource("/events");
  es.addEventListener("hello", function (e) {
    var h = JSON.parse(e.data);
    holdMs = h.hold_ms; $("holdLabel").textContent = String(holdMs);
    serverOffset = performance.now() - h.now;
    for (var id in holds) removeHold(id);       // a reconnect replays history; rebuild from it
    setConn("live", "Live");
  });
  es.addEventListener("stats", function (e) { setStats(JSON.parse(e.data)); });
  es.addEventListener("sessions", function (e) { renderSessions(JSON.parse(e.data).sessions); });
  es.onmessage = function (e) { handle(JSON.parse(e.data)); };
  es.onerror = function () { setConn("down", "Disconnected. Retrying"); };
})();
