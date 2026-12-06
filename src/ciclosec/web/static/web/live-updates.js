(() => {
  "use strict";

  const status = document.getElementById("page-live-status") ||
    document.getElementById("dashboard-live-sync");
  const isDashboard = Boolean(document.getElementById("dashboard-live-content"));
  const content = () => document.getElementById("page-live-content");
  const sidebar = document.querySelector(".sidebar[data-counts-url]");
  const countsStatus = document.getElementById("navigation-counts-status");
  let connection;
  let fallback;
  let pending = false;
  let dirty = false;
  let inFlight = false;
  let debounce;
  let initialFields = new Map();
  let countsInFlight = false;
  let countsPending = false;

  async function refreshNavigation() {
    if (!sidebar) return;
    if (countsInFlight) {
      countsPending = true;
      return;
    }
    countsInFlight = true;
    countsPending = false;
    try {
      const response = await fetch(sidebar.dataset.countsUrl, {
        credentials: "same-origin", cache: "no-store",
      });
      if (response.redirected && new URL(response.url).pathname === "/accounts/login/") {
        window.location.assign(response.url);
        return;
      }
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const counts = await response.json();
      const badges = sidebar.querySelectorAll("[data-navigation-count]");
      for (const badge of badges) {
        const value = counts[badge.dataset.navigationCount];
        if (!Number.isSafeInteger(value) || value < 0) throw new Error("Invalid navigation count");
      }
      for (const badge of badges) {
        const value = counts[badge.dataset.navigationCount];
        const link = badge.closest("a");
        const description = `${value} ${link.dataset.countDescription}`;
        badge.textContent = String(value);
        badge.title = description;
        if (badge.dataset.navigationCount === "running_scans") badge.hidden = value === 0;
        link.setAttribute("aria-label", `${link.dataset.countName} · ${description}`);
      }
      if (countsStatus) countsStatus.hidden = true;
    } catch (error) {
      console.error("No se pudieron actualizar los contadores de navegación.", error);
      if (countsStatus) countsStatus.hidden = false;
    } finally {
      countsInFlight = false;
      if (countsPending && document.visibilityState === "visible") void refreshNavigation();
    }
  }

  function fieldValue(field) {
    if (field.type === "checkbox" || field.type === "radio") return String(field.checked);
    if (field instanceof HTMLSelectElement && field.multiple) {
      return JSON.stringify(Array.from(field.selectedOptions, (option) => option.value));
    }
    return field.value;
  }

  function rememberFields() {
    initialFields = new Map();
    for (const field of content()?.querySelectorAll("input, select, textarea") || []) {
      initialFields.set(field, fieldValue(field));
    }
    dirty = false;
  }

  function checkDirty() {
    dirty = Array.from(initialFields).some(([field, initial]) => fieldValue(field) !== initial);
    if (!dirty && pending && !content()?.contains(document.activeElement)) scheduleRefresh();
  }

  function setStatus(message) {
    if (status) status.textContent = message;
  }

  async function refreshPage() {
    const current = content();
    if (!current || dirty || current.contains(document.activeElement)) {
      pending = true;
      setStatus("Actualización pendiente mientras editas o interactúas con la página.");
      return;
    }
    if (inFlight) {
      pending = true;
      return;
    }
    inFlight = true;
    pending = false;
    try {
      const response = await fetch(window.location.href, {
        credentials: "same-origin", cache: "no-store",
      });
      if (response.redirected && new URL(response.url).pathname === "/accounts/login/") {
        window.location.assign(response.url);
        return;
      }
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const parsed = new DOMParser().parseFromString(await response.text(), "text/html");
      const next = parsed.getElementById("page-live-content");
      if (!next) throw new Error("Missing live content");
      if (dirty || current.contains(document.activeElement)) {
        pending = true;
        return;
      }
      current.replaceWith(next);
      rememberFields();
      setStatus(fallback ? "Actualización de respaldo activa." : "Actualización en directo activa.");
    } catch (error) {
      console.error("No se pudieron actualizar los datos.", error);
      setStatus("No se pudieron actualizar los datos; se reintentará automáticamente.");
      startFallback();
    } finally {
      inFlight = false;
      if (pending && !dirty && !content()?.contains(document.activeElement)) scheduleRefresh();
    }
  }

  function scheduleRefresh() {
    if (document.visibilityState !== "visible") {
      pending = true;
      return;
    }
    clearTimeout(debounce);
    debounce = setTimeout(() => {
      void refreshNavigation();
      if (isDashboard) {
        document.dispatchEvent(new Event("ciclosec:changed"));
      } else {
        void refreshPage();
      }
    }, 250);
  }

  function startFallback() {
    if (fallback) return;
    setStatus("Conexión en directo interrumpida; actualización de respaldo activa.");
    if (status) status.dataset.liveMode = "fallback";
    fallback = setInterval(scheduleRefresh, 10_000);
    scheduleRefresh();
  }

  function connect() {
    if (!window.EventSource) {
      startFallback();
      return;
    }
    connection = new EventSource("/events/dashboard/");
    connection.addEventListener("ready", () => {
      if (fallback) clearInterval(fallback);
      fallback = undefined;
      if (status) status.dataset.liveMode = "live";
      setStatus("Actualización en directo activa.");
      scheduleRefresh();
    });
    connection.addEventListener("changed", scheduleRefresh);
    connection.addEventListener("reconnect", () => {
      connection.close();
      connect();
    });
    connection.onerror = startFallback;
  }

  if (!isDashboard) {
    rememberFields();
    document.addEventListener("input", (event) => {
      if (event.target instanceof Element && content()?.contains(event.target)) checkDirty();
    });
    document.addEventListener("change", (event) => {
      if (event.target instanceof Element && content()?.contains(event.target)) checkDirty();
    });
    document.addEventListener("reset", () => setTimeout(checkDirty, 0));
    document.addEventListener("focusout", () => {
      setTimeout(() => {
        if (pending && !dirty && !content()?.contains(document.activeElement)) scheduleRefresh();
      }, 0);
    });
  }
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") scheduleRefresh();
  });
  window.addEventListener("pagehide", () => connection?.close());
  window.addEventListener("pageshow", (event) => {
    if (event.persisted) connect();
  });
  connect();
})();
