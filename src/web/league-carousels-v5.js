/*
 * FMODD League Carousels 5 — presentation-only extension.
 * Uses the existing FM24 filteredMatches(), fixtureRow(), and market handlers.
 * No odds, wallet, settlement, refresh, or database changes.
 */
(() => {
  "use strict";
  const scrollPositions = new Map();
  let signature = "";
  let drag = null;
  let suppressClick = false;
  let overviewScrollTop = 0;
  let detailSignature = "";
  const originalRenderFixtures = renderFixtures;
  const chronological = (a, b) =>
    String(a.fixture_date || "").localeCompare(String(b.fixture_date || ""))
    || String(a.kickoff_time || "").localeCompare(String(b.kickoff_time || ""))
    || Number(b.competition_reputation || 0) - Number(a.competition_reputation || 0);
  function competitionKey(match) {
    const id = Number(match.competition_id);
    if (Number.isSafeInteger(id) && id > 0) return "comp:" + id;
    return "unidentified:" + String(match.competition_kind || "") + ":" + String(match.competition_name || "");
  }
  function competitionGroups(matches) {
    const buckets = new Map();
    for (const match of matches) {
      const key = competitionKey(match);
      if (!buckets.has(key)) {
        const friendly = ["friendly", "unconfirmed"].includes(match.competition_kind);
        buckets.set(key, {
          key, id:Number(match.competition_id) || 0,
          name:friendly ? uiText("betting.friendly") : (String(match.competition_name || "").trim() || uiText("betting.rail_competition")),
          reputation:Number(match.competition_reputation) || 0,
          matches:[],
        });
      }
      buckets.get(key).matches.push(match);
    }
    return [...buckets.values()].sort((a, b) =>
      Number(app.favoriteCompetitionIds.has(b.id)) - Number(app.favoriteCompetitionIds.has(a.id))
      || chronological(a.matches[0], b.matches[0])
      || b.reputation - a.reputation || a.name.localeCompare(b.name));
  }
  function saveScroll(root) {
    root.querySelectorAll("[data-league-carousel]").forEach((track) =>
      scrollPositions.set(track.dataset.leagueCarousel, track.scrollLeft));
  }
  function restoreScroll(root) {
    root.querySelectorAll("[data-league-carousel]").forEach((track) => {
      track.scrollLeft = scrollPositions.get(track.dataset.leagueCarousel) || 0;
    });
  }
  function renderMatchDetail() {
    const root = $("#fixtures");
    const match = filteredMatches().find((item) => matchKey(item) === app.selectedMatch);
    if (!match) {
      app.selectedMatch = null;
      detailSignature = "";
      return renderOverview();
    }
    const marketKey = matchKey(match);
    const sig = JSON.stringify([
      marketKey, app.pricingMode, Boolean(app.state?.betting_ready),
      match.fixture_date, match.kickoff_time, match.home?.name, match.away?.name,
      match.market_phase, match.casino_1x2, match.fair_1x2,
      match.odds_movement, match.historical_result,
      [...app.favoriteTeamIds].sort(), app.selections.map(keyOf).sort(),
    ]);
    root.hidden = false;
    $("#championship-content").hidden = true;
    if (root.classList.contains("league-carousel-detail") && detailSignature === sig) return;
    detailSignature = sig;
    root.classList.remove("league-carousel-overview", "detail-view");
    root.classList.add("league-carousel-detail");
    const competition = escapeHtml(String(match.competition_name || ""));
    root.innerHTML = `<div class="league-detail-navigation">
       <button type="button" class="league-detail-back" data-league-back>← Voltar aos campeonatos</button>
       <strong>${competition}</strong>
      </div>
      <section class="league-detail-match">
        ${fixtureRow(match)}
        <section class="inline-market" id="${fixtureMarketPanelId(marketKey)}" data-inline-market="${escapeHtml(marketKey)}" aria-busy="true"></section>
      </section>`;
    root.scrollTop = 0;
    renderIcons();
  }
  function renderOverview() {
    const root = $("#fixtures");
    const championship = $("#championship-content");
    const all = [...filteredMatches()].sort(chronological);
    const groups = competitionGroups(all);
    const sig = JSON.stringify([
      String(app.state?.data_scope_id || ""),
      Number(app.state?.data_version || 0), Boolean(app.state?.betting_ready),
      app.scope, app.selectedCompetition, app.selectedDate, app.search, app.pricingMode,
      [...app.favoriteCompetitionIds].sort(), [...app.favoriteTeamIds].sort(),
      app.selections.map(keyOf).sort(),
      all.map((match) => [
        matchKey(match), match.competition_id, match.competition_name,
        match.fixture_date, match.kickoff_time, match.home?.name, match.away?.name,
        match.home?.club_uid, match.away?.club_uid, match.market_phase,
        match.historical_result?.home_goals, match.historical_result?.away_goals,
        match.fair_1x2?.home, match.fair_1x2?.draw, match.fair_1x2?.away,
        match.casino_1x2?.home, match.casino_1x2?.draw, match.casino_1x2?.away,
        match.odds_movement?.home, match.odds_movement?.draw, match.odds_movement?.away,
      ]),
    ]);
    root.hidden = false;
    championship.hidden = true;
    root.classList.remove("detail-view", "league-carousel-detail");
    if (signature === sig && root.classList.contains("league-carousel-overview")) return;
    signature = sig;
    saveScroll(root);
    const title = app.selectedCompetition === "all"
      ? (app.scope === "world" ? uiText("betting.all_competitions") : uiText("betting.favorite_fixtures"))
      : app.selectedCompetition === "favorite_competitions_all"
        ? uiText("betting.group_favorites")
        : app.selectedCompetition === "friendly"
          ? uiText("betting.friendly")
          : (bettingDataIndex().competitionsById.get(Number(app.selectedCompetition))?.name || uiText("betting.rail_competition"));
    $("#event-title").textContent = title;
    $("#event-subtitle").textContent = app.selectedDate === "previous"
      ? uiText("betting.previous", {count:all.length})
      : uiText("betting.upcoming", {days:Number(output().odds_days || app.state?.settings?.odds_days || 7),count:all.length});
    root.innerHTML = groups.map((group) => {
      const key = escapeHtml(group.key), name = escapeHtml(group.name);
      return `<section class="league-carousel-group">
        <header class="league-carousel-heading">
          <div class="league-carousel-title"><strong title="${name}">${name}</strong><small>${uiText("betting.matches", {count:group.matches.length})}</small></div>
          <div class="league-carousel-nav">
            <button type="button" data-league-shift="-1" aria-label="Anterior" title="Anterior">‹</button>
            <button type="button" data-league-shift="1" aria-label="Seguinte" title="Seguinte">›</button>
          </div>
        </header>
        <div class="league-carousel-track" data-league-carousel="${key}" role="region" aria-label="${name}" tabindex="0">
          ${group.matches.map((match) => fixtureRow(match).replace("<time>", `<time>${escapeHtml(match.fixture_date || "")} · `)).join("")}
        </div>
      </section>`;
    }).join("") || `<div class="market-empty"><i data-lucide="calendar-x"></i><span>${uiText("betting.no_matches")}</span></div>`;
    root.classList.add("league-carousel-overview");
    root.scrollTop = overviewScrollTop;
    restoreScroll(root);
    renderIcons();
  }

  renderFixtures = function (...args) {
    if (app.selectedCompetition === "championship") {
      signature = "";
      $("#fixtures").classList.remove("league-carousel-overview");
      return originalRenderFixtures(...args);
    }
    if (!app.selectedMatch) return renderOverview();
    return renderMatchDetail();
  };

  function init() {
    const root = $("#fixtures");
    if (!root || root.dataset.leagueCarouselInstalled) return;
    root.dataset.leagueCarouselInstalled = "true";

    root.addEventListener("pointerdown", (event) => {
      const track = event.target.closest("[data-league-carousel]");
      if (!track || event.button !== 0 || event.pointerType !== "mouse") return;
      suppressClick = false;
      drag = {track, id:event.pointerId, startX:event.clientX, startScroll:track.scrollLeft, moved:false};
    }, true);
    root.addEventListener("pointermove", (event) => {
      if (!drag || drag.id !== event.pointerId) return;
      const delta = event.clientX - drag.startX;
      if (!drag.moved && Math.abs(delta) < 7) return;
      if (!drag.moved) { drag.moved = true; drag.track.classList.add("is-dragging"); }
      drag.track.scrollLeft = drag.startScroll - delta;
      scrollPositions.set(drag.track.dataset.leagueCarousel, drag.track.scrollLeft);
      event.preventDefault();
    }, true);
    function finishDrag() {
      if (!drag) return;
      suppressClick = drag.moved;
      drag.track.classList.remove("is-dragging");
      drag = null;
    }
    window.addEventListener("pointerup", finishDrag);
    window.addEventListener("pointercancel", finishDrag);
    root.addEventListener("click", (event) => {
      if (suppressClick) {
        suppressClick = false;
        event.preventDefault(); event.stopImmediatePropagation();
        return;
      }
      const shift = event.target.closest("[data-league-shift]");
      if (shift) {
        const track = shift.closest(".league-carousel-group")?.querySelector("[data-league-carousel]");
        if (track) track.scrollBy({left:Number(shift.dataset.leagueShift) * Math.max(220,track.clientWidth * .8),behavior:"smooth"});
        event.preventDefault(); event.stopImmediatePropagation();
        return;
      }
      const back = event.target.closest("[data-league-back]");
      if (back) {
        app.selectedMatch = null;
        signature = "";
        detailSignature = "";
        renderFixtures();
        renderInlineMarket();
        event.preventDefault(); event.stopImmediatePropagation();
        return;
      }
      if (root.classList.contains("league-carousel-detail") && event.target.closest(".fixture-detail-toggle")) {
        // The match is already open; do not invoke the legacy row transition.
        event.preventDefault(); event.stopImmediatePropagation();
        return;
      }
      const row = event.target.closest(".league-carousel-overview .fixture-row");
      if (!row || event.target.closest(".quick-choice, [data-team-card], [data-favorite-team], [data-selection]")) return;
      const selected = row.dataset.match;
      if (!selected) return;
      overviewScrollTop = root.scrollTop;
      app.selectedMatch = selected;
      detailSignature = "";
      renderFixtures();
      renderInlineMarket();
      const match = selectedMatch();
      if (match) loadMatchMarkets(match);
      event.preventDefault(); event.stopImmediatePropagation();
    }, true);
    root.addEventListener("scroll", (event) => {
      const track = event.target.closest?.("[data-league-carousel]");
      if (track) scrollPositions.set(track.dataset.leagueCarousel, track.scrollLeft);
      else if (event.target === root && root.classList.contains("league-carousel-overview")) overviewScrollTop = root.scrollTop;
    }, true);
    document.addEventListener("fmodd:localechange", () => { signature = ""; detailSignature = ""; });
    // The original boot may have started before this optional module loaded.
    if ($("#page-betting") && app.state?.data_scope_id && !app.selectedMatch) renderFixtures();
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init, {once:true});
  else init();
})();
