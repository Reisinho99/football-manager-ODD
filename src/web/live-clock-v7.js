/* Experimental FM24 native-session clock. No selected fixture mapping exists yet. */
(() => {
  "use strict";
  const pane = document.getElementById("fmodd-native-clock");
  if (!pane) return;
  const minute = pane.querySelector("[data-clock-minute]");
  const detail = pane.querySelector("[data-clock-detail]");
  const badge = pane.querySelector("[data-clock-state]");
  let controller = null;
  let previous = null;
  let lastChanged = 0;

  async function update() {
    if (document.visibilityState !== "visible") return;
    if (!document.getElementById("page-betting")?.classList.contains("active")) return;
    if (controller) return;
    controller = new AbortController();
    try {
      const response = await fetch("/api/live-match-clock", {
        cache: "no-store",
        signal: controller.signal,
      });
      if (!response.ok) throw new Error("unavailable");
      const data = await response.json();
      if (data.status !== "active" || !Number.isInteger(data.minute)) {
        minute.textContent = "—";
        badge.textContent = data.status === "busy" ? "A ler..." : "Sem partida";
        detail.textContent = "Relógio nativo FM24 · sem associação a jogos da lista";
        previous = null;
        return;
      }
      const signature = data.minute + ":" + data.simulation_minute + ":" + data.seconds_estimated;
      if (signature !== previous) lastChanged = Date.now();
      previous = signature;
      // Do not display tick-derived seconds as guaranteed official time.
      minute.textContent = String(data.minute).padStart(2, "0") + "'";
      const stable = Date.now() - lastChanged > 3000;
      badge.textContent = stable ? "Tempo parado" : "Sessão ativa";
      detail.textContent = Number.isInteger(data.seconds_estimated)
        ? "Simulação ≈ " + String(data.simulation_minute).padStart(2, "0") + ":" + String(data.seconds_estimated).padStart(2, "0")
          + " · segundos experimentais"
        : "Segundos indisponíveis";
      pane.dataset.live = "true";
    } catch (error) {
      minute.textContent = "—";
      badge.textContent = "Indisponível";
      detail.textContent = "O relógio não está acessível neste momento";
      previous = null;
    } finally {
      controller = null;
    }
  }
  window.setInterval(update, 1000);
  update();
})();
