(function () {
  "use strict";
  var ui = window.auditUI, loading = false;
  var categories = ["frigate", "recordings", "streams"], cursors = {}, next = {};
  categories.forEach(function (kind) { cursors[kind] = [""]; });
  function updatePaging() {
    categories.forEach(function (kind) {
      ui.byID(kind + "-previous").disabled = loading || cursors[kind].length === 1;
      ui.byID(kind + "-next").disabled = loading || !next[kind];
      ui.byID(kind + "-page").textContent = "Page " + cursors[kind].length;
      var query = new URLSearchParams({type: kind, limit: "100"});
      var cursor = cursors[kind][cursors[kind].length - 1];
      if (cursor) { query.set("cursor", cursor); }
      ui.byID(kind + "-csv").href = "/audit/export.csv?" + query.toString();
    });
  }
  function render(data) {
    ui.byID("timezone").textContent = data.timezone; next = data.next || {};
    ui.renderRows("event-rows", data.events, 7, function (row, item) {
      ui.addCell(row, item.last_seen_at); ui.addCell(row, item.started_at); ui.addCell(row, item.kind); ui.addCell(row, item.camera); ui.addCell(row, item.actor); ui.addCell(row, item.details, "", true); ui.addExpected(row, item.expected);
    });
    ui.renderRows("recording-rows", data.recordings, 7, function (row, item) {
      ui.addCell(row, item.last_seen_at); ui.addCell(row, item.started_at); ui.addCell(row, item.kind); ui.addCell(row, item.camera); ui.addCell(row, item.actor); ui.addCell(row, item.protocol); ui.addCell(row, item.details, "", true);
    });
    ui.renderRows("stream-rows", data.stream_events, 7, function (row, item) {
      ui.addCell(row, item.live ? "live" : item.last_seen_at, item.live ? "ok" : ""); ui.addCell(row, item.started_at); ui.addCell(row, item.camera); ui.addCell(row, item.actor); ui.addCell(row, item.protocol); ui.addCell(row, item.user_agent, "ua", true); ui.addExpected(row, item.expected);
    });
    ui.byID("update-state").textContent = "updated " + new Date().toLocaleTimeString(); ui.byID("update-state").className = "";
  }
  async function refresh() {
    if (loading) { return; } loading = true; updatePaging(); ui.byID("refresh-button").disabled = true;
    try { var query = new URLSearchParams({limit: "100"});
      categories.forEach(function (kind) { var cursor = cursors[kind][cursors[kind].length - 1]; if (cursor) { query.set(kind + "_cursor", cursor); } });
      var response = await fetch("/audit/api/v1/history/dashboard?" + query.toString(), {cache: "no-store"}); if (!response.ok) { throw new Error("HTTP " + response.status); } render(await response.json()); return true; }
    catch (error) { ui.byID("update-state").textContent = "update failed"; ui.byID("update-state").className = "bad"; return false; }
    finally { loading = false; updatePaging(); ui.byID("refresh-button").disabled = false; }
  }
  categories.forEach(function (kind) {
    ["previous", "next"].forEach(function (direction) {
      ui.byID(kind + "-" + direction).addEventListener("click", async function () {
        if (loading) { return; }
        var previous = cursors[kind].slice();
        if (direction === "next" && next[kind]) { cursors[kind].push(next[kind]); }
        else if (direction === "previous" && cursors[kind].length > 1) { cursors[kind].pop(); }
        if (!await refresh()) { cursors[kind] = previous; updatePaging(); }
      });
    });
  });
  ui.byID("refresh-button").addEventListener("click", refresh);
  function refreshVisible() { if (!document.hidden) { refresh(); } }
  refreshVisible(); setInterval(refreshVisible, 30000); document.addEventListener("visibilitychange", refreshVisible);
}());
