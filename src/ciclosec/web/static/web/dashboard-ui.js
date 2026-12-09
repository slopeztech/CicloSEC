(() => {
  "use strict";

  const messages = document.getElementById("ui-translations").dataset;
  const formatMessage = (message, values) => message.replace(
    /\{(\w+)\}/g, (match, key) => Object.hasOwn(values, key) ? String(values[key]) : match,
  );
  const collator = new Intl.Collator(document.documentElement.lang, { numeric: true, sensitivity: "base" });
  let tabSequence = 0;
  let refreshQueued = false;

  const helpSelector = "details.card-help, details.context-help-panel, details.context-help";
  document.addEventListener("toggle", (event) => {
    const help = event.target;
    if (!(help instanceof HTMLDetailsElement) || !help.matches(helpSelector) || !help.open) return;
    document.querySelectorAll(helpSelector).forEach((other) => {
      if (other !== help && other.open) other.open = false;
    });
  }, true);

  const cardHelp = {
    "Panel de cobertura": "Resume el estado de los activos y permite acceder a sus datos y al resumen JSON.",
    "Cobertura efectiva": "Porcentaje de activos habilitados con un escaneo completo dentro de su ventana de frescura.",
    "En ejecución": "Muestra escaneos y sincronizaciones en curso, sin incluir tareas en cola. Los estados registrados pueden quedar desactualizados tras una interrupción.",
    "Tareas urgentes": "Muestra hasta cinco hallazgos históricos de riesgo alto o crítico sin cierre, aceptación de riesgo ni falso positivo, según los filtros activos.",
    "CVE publicados recientemente": "Agrupa los CVE locales con fecha de publicación conocida, diferenciando los relacionados con activos. No representa todos los CVE publicados.",
    "Hallazgos por severidad": "Distribución de vulnerabilidades históricas según los filtros activos; los resultados no necesariamente siguen vigentes.",
    "Acceso programático": "Accede a los recursos de consulta de la API y a la información de integración MCP.",
    "Activos registrados": "Muestra los activos visibles y su estado. Los operadores autorizados pueden solicitar escaneos cuando la configuración lo permita.",
    "Historial reciente": "Consulta las últimas ejecuciones visibles y abre cada escaneo para revisar su cobertura y resultados.",
    "Frescura de fuentes": "Resume el estado y el último éxito conocido de cada proveedor. La frescura no garantiza cobertura completa.",
    "Hallazgos recientes": "Consulta resultados históricos y abre el detalle para revisar evidencia y afectación. Una coincidencia de fuente no garantiza vigencia.",
    "Filtrar actividad": "Limita los datos mostrados mediante los filtros disponibles; limpiar los filtros recupera la vista general.",
    "Actualizar proveedores": "Solicita una actualización de las fuentes seleccionadas. La solicitud se procesa en segundo plano y no garantiza que haya finalizado.",
    "Estado de proveedores": "Compara frescura, fechas y cobertura por fuente. Abre un proveedor para consultar sus limitaciones e historial.",
    "Sincronizaciones recientes": "Consulta los últimos intentos registrados, su estado y el número de registros procesados o fallidos.",
    "Ejecuciones recientes": "Consulta el estado de cada ejecución y sus pasos. Una entrega incierta no se repite automáticamente.",
    "Capacidad global de escaneos": "Cuenta registros globales en cola y en ejecución; no verifica el estado actual del broker ni del worker.",
    "Información": "Consulta los datos y la configuración registrada de este activo.",
    "Autorización administrativa IP": "Revisa o modifica el alcance IP autorizado y consulta los eventos de autorización.",
    "Verificación de propiedad": "Genera un desafío DNS o HTTPS y comprueba la propiedad antes de realizar análisis del destino web.",
    "Documento OpenAPI": "Gestiona el documento OpenAPI asociado al activo y consulta su estado.",
    "Programación de escaneos": "Configura o desactiva la programación disponible para este activo. Requiere los servicios de ejecución correspondientes.",
    "Actividad reciente": "Consulta la actividad reciente asociada a este activo.",
    "Resultado": "Revisa los datos y la evidencia del hallazgo seleccionado.",
    "Riesgo explicado": "Consulta los factores disponibles que contribuyen a la evaluación del riesgo.",
    "Decisión efectiva": "Muestra la decisión aplicable al hallazgo según la evidencia y las revisiones registradas.",
    "Decisión humana": "Registra una revisión humana cuando tengas permisos y consulta sus implicaciones.",
    "Historial humano": "Consulta las decisiones humanas registradas y su trazabilidad.",
    "Procedencia y limitaciones": "Revisa el origen, frescura y cobertura efectiva de esta fuente; los datos parciales no implican cobertura completa.",
    "Último aviso": "Muestra la última incidencia registrada por el proveedor.",
    "Hay equivalencias OSV que requieren revisión": "Existen equivalencias que requieren revisión antes de considerarlas confirmadas.",
    "Historial de actualizaciones": "Consulta las últimas ejecuciones y sus resultados para esta fuente.",
    "Crear proyecto": "Registra un proyecto para organizar activos, versiones y permisos. La operación requiere confirmación.",
    "Proyectos": "Administra los proyectos y sus versiones, etiquetas y permisos mediante las secciones de cada uno.",
    "Etiquetas globales": "Crea, modifica o elimina etiquetas disponibles para clasificar proyectos.",
    "Asignar activos a proyectos": "Asigna activos a proyectos. Los activos con historial de escaneos no se pueden mover.",
    "Clasificar escaneos históricos": "Asigna versiones a escaneos recientes que aún no tengan una versión registrada.",
    "Proyecto": "Selecciona un proyecto autorizado para consultar y gestionar sus avisos privados.",
    "Nueva importación": "Importa un SBOM JSON sin ejecutar un escaneo. El archivo original puede contener información sensible.",
    "Importaciones": "Consulta el estado de las importaciones, cancela las pendientes o descarga los originales disponibles.",
    "Generar informe": "Selecciona un escaneo o un activo y período, el formato y los datos adicionales que deseas incluir.",
    "Informes generados": "Consulta el historial de metadatos de informes; regenerar crea un informe nuevo con los datos actuales.",
    "Evaluar un escaneo": "Solicita una evaluación de políticas para el escaneo seleccionado.",
    "Violaciones y revisiones": "Examina las violaciones y registra revisiones cuando tengas autorización.",
    "Evaluaciones recientes": "Consulta las evaluaciones de políticas registradas y sus resultados.",
    "Importar evidencia firmada": "Verifica e importa declaraciones VEX o VDR firmadas. La importación no modifica el triaje local.",
    "Emisores confiables por proyecto": "Gestiona las claves públicas autorizadas para verificar declaraciones de cada proyecto.",
    "Documentos recibidos": "Consulta la procedencia y la firma de los documentos VEX o VDR importados.",
    "Afirmaciones": "Revisa las afirmaciones y posibles conflictos. Su clasificación no cierra un hallazgo local.",
    "Exportar selección": "Exporta afirmaciones aceptadas y sin conflictos de la versión elegida; el documento generado no está firmado.",
    "Estado de aplicación": "Revisa la revisión deseada y las señales observadas de Beat. Una señal anterior no confirma que el servicio siga activo.",
    "Opciones disponibles": "Consulta y modifica las opciones autorizadas por grupo. Los cambios requieren confirmación y quedan registrados.",
    "Programación de inteligencia": "Configura la programación cargada por Beat. Los cambios no cancelan tareas iniciadas ni bloquean solicitudes manuales.",
    "API local": "Consulta los recursos disponibles para integrar CicloSec mediante su API.",
    "Servidor MCP": "Consulta las herramientas MCP y las operaciones habilitadas por la configuración.",
    "Capturar instantánea": "Calcula métricas con el último escaneo observado por activo en el alcance seleccionado.",
    "Datos del activo": "Registra los datos del activo y su fuente autorizada. Guarda ambos apartados en una sola operación.",
  };

  function enhanceCard(card) {
    if (card.dataset.cardEnhanced === "true") return;
    const sectionHeading = card.querySelector(":scope > .section-heading");
    let heading = sectionHeading?.querySelector("h1, h2, h3, h4") ||
      card.querySelector(":scope > h1, :scope > h2, :scope > h3, :scope > h4");
    if (card.dataset.cardTitle) {
      heading = document.createElement(card.matches(".option-card") ? "h3" : "h2");
      heading.textContent = card.dataset.cardTitle;
      card.prepend(heading);
    }
    if (!heading) return;

    const title = heading.textContent.trim();
    const description = card.dataset.cardHelp || cardHelp[title] ||
      card.querySelector(":scope > .field-help, :scope > .panel-subtitle")?.textContent.trim();
    if (!description) return;
    card.dataset.cardEnhanced = "true";
    let header = sectionHeading;
    const headerActions = header ? Array.from(header.querySelectorAll(":scope > a")) : [];
    if (!header) {
      header = document.createElement("header");
      heading.before(header);
      header.append(heading);
    }
    header.classList.add("card-header");
    const help = document.createElement("details");
    help.className = "card-help";
    const summary = document.createElement("summary");
    summary.setAttribute("aria-label", `${document.body.dataset.helpLabel}: ${title}`);
    summary.title = `${document.body.dataset.helpLabel}: ${title}`;
    const icon = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    icon.classList.add("icon");
    icon.setAttribute("aria-hidden", "true");
    use.setAttribute("href", "#icon-help");
    icon.append(use);
    summary.append(icon);
    const content = document.createElement("div");
    content.className = "card-help__content";
    content.textContent = description;
    help.append(summary, content);
    header.append(help);

    if (!card.matches("form")) {
      const actions = [
        ...headerActions,
        ...card.querySelectorAll(":scope > a.button, :scope > button.button"),
      ];
      if (actions.length) {
        const footer = document.createElement("footer");
        footer.className = "card-footer";
        footer.append(...actions);
        card.append(footer);
      }
    }
  }

  function enhanceCardForms(root) {
    root.querySelectorAll(".panel form, form.panel, form.option-card").forEach((form) => {
      if (form.closest("td, th, .form-actions") || form.classList.contains("schedule-form") || form.dataset.cardActionsEnhanced === "true") return;
      const existing = form.querySelector(":scope > .form-actions");
      if (existing) existing.classList.add("card-footer");
      const actions = Array.from(form.querySelectorAll(":scope > button.button, :scope > a.button"));
      if (actions.length) {
        const footer = document.createElement("div");
        footer.className = "card-footer";
        footer.append(...actions);
        form.append(footer);
      }
      form.dataset.cardActionsEnhanced = "true";
    });
  }

  const sidebarToggle = document.querySelector(".sidebar-toggle");
  if (sidebarToggle) {
    let collapsed = window.matchMedia("(max-width: 760px)").matches;
    try {
      const saved = window.localStorage.getItem("ciclosec-sidebar-collapsed");
      if (saved !== null) collapsed = saved === "true";
    } catch (error) {
      // The menu still works when storage is unavailable.
    }
    const renderSidebar = () => {
      document.body.classList.toggle("sidebar-collapsed", collapsed);
      document.body.classList.toggle("sidebar-expanded", !collapsed);
      sidebarToggle.setAttribute("aria-expanded", String(!collapsed));
      const label = collapsed ? sidebarToggle.dataset.expandLabel : sidebarToggle.dataset.collapseLabel;
      sidebarToggle.setAttribute("aria-label", label);
      sidebarToggle.title = label;
      sidebarToggle.querySelector(".nav-label").textContent = label;
      document.querySelectorAll(".sidebar-nav .nav-link, .logout-button").forEach((link) => {
        link.title = collapsed ? link.getAttribute("aria-label") : "";
      });
    };
    sidebarToggle.hidden = false;
    renderSidebar();
    sidebarToggle.addEventListener("click", () => {
      collapsed = !collapsed;
      renderSidebar();
      try {
        window.localStorage.setItem("ciclosec-sidebar-collapsed", String(collapsed));
      } catch (error) {
        // The current page still retains the selection.
      }
    });
  }

  function readTabIndex(key, fallback) {
    try {
      const saved = window.sessionStorage.getItem(key);
      return saved === null ? fallback : Number.parseInt(saved, 10);
    } catch (error) {
      return fallback;
    }
  }

  function saveTabIndex(key, index) {
    try {
      window.sessionStorage.setItem(key, String(index));
    } catch (error) {
      // Session storage is optional; the tabs remain usable without it.
    }
  }

  function enhanceTabs(root) {
    const panels = Array.from(root.querySelectorAll(":scope > [data-tab-panel]"));
    if (panels.length < 2) return;
    if (root.dataset.tabsEnhanced === "true") {
      const currentTabs = root.querySelector(":scope > .content-tab-list");
      if (currentTabs && currentTabs.children.length === panels.length) {
        const selected = Array.from(currentTabs.children).findIndex(
          (button) => button.getAttribute("aria-selected") === "true",
        );
        const selectedIndex = selected >= 0 ? selected : 0;
        panels.forEach((panel, index) => {
          const button = currentTabs.children[index];
          panel.id = button.getAttribute("aria-controls");
          panel.setAttribute("role", "tabpanel");
          panel.setAttribute("aria-labelledby", button.id);
          panel.tabIndex = 0;
          panel.hidden = index !== selectedIndex;
        });
        return;
      }
      currentTabs?.remove();
      root.dataset.tabsEnhanced = "false";
    }

    root.dataset.tabsEnhanced = "true";
    const groupKey = `${window.location.pathname}:${root.dataset.tabKey || `tabs-${tabSequence}`}`;
    const tabList = document.createElement("div");
    tabList.className = "content-tab-list";
    tabList.setAttribute("role", "tablist");
    tabList.setAttribute("aria-label", root.dataset.tabsLabel || messages.sections);
    const requestedIndex = root.dataset.initialTab
      ? panels.findIndex((panel) => panel.dataset.tabId === root.dataset.initialTab)
      : -1;
    const initialIndex = requestedIndex >= 0 ? requestedIndex : readTabIndex(groupKey, 0);
    const selectedIndex = Number.isInteger(initialIndex) && initialIndex >= 0 && initialIndex < panels.length
      ? initialIndex
      : 0;
    tabSequence += 1;

    function activate(index, moveFocus) {
      panels.forEach((panel, panelIndex) => {
        const selected = panelIndex === index;
        panel.hidden = !selected;
        const button = tabList.children[panelIndex];
        button.setAttribute("aria-selected", String(selected));
        button.tabIndex = selected ? 0 : -1;
      });
      saveTabIndex(groupKey, index);
      if (moveFocus) tabList.children[index].focus();
    }

    panels.forEach((panel, index) => {
      const title = panel.dataset.tabTitle ||
        panel.querySelector("h2, h3, h4")?.textContent.trim() ||
        formatMessage(messages.section, { number: index + 1 });
      const button = document.createElement("button");
      const panelId = `dashboard-panel-${tabSequence}-${index}`;
      const buttonId = `dashboard-tab-${tabSequence}-${index}`;
      const iconName = panel.dataset.tabIcon;

      button.type = "button";
      button.className = "content-tab";
      button.id = buttonId;
      button.setAttribute("role", "tab");
      button.setAttribute("aria-controls", panelId);
      button.setAttribute("aria-selected", "false");
      button.tabIndex = -1;
      if (iconName) {
        const icon = document.createElementNS("http://www.w3.org/2000/svg", "svg");
        const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
        icon.classList.add("icon");
        icon.setAttribute("aria-hidden", "true");
        use.setAttribute("href", `#${iconName}`);
        icon.append(use);
        button.append(icon);
      }
      const label = document.createElement("span");
      label.textContent = title;
      button.append(label);
      button.addEventListener("click", () => activate(index, false));
      button.addEventListener("keydown", (event) => {
        let nextIndex;
        if (event.key === "ArrowRight" || event.key === "ArrowDown") {
          nextIndex = (index + 1) % panels.length;
        } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
          nextIndex = (index - 1 + panels.length) % panels.length;
        } else if (event.key === "Home") {
          nextIndex = 0;
        } else if (event.key === "End") {
          nextIndex = panels.length - 1;
        } else {
          return;
        }
        event.preventDefault();
        activate(nextIndex, true);
      });

      panel.id = panelId;
      panel.setAttribute("role", "tabpanel");
      panel.setAttribute("aria-labelledby", buttonId);
      panel.tabIndex = 0;
      tabList.append(button);
    });

    root.prepend(tabList);
    activate(selectedIndex, false);
  }

  function isEmptyPlaceholder(row) {
    return row.cells.length === 1 &&
      row.cells[0].colSpan > 1 &&
      row.cells[0].classList.contains("empty-state");
  }

  function enhanceTable(table) {
    if (table.dataset.tableEnhanced === "true") return;
    const body = table.tBodies[0];
    const header = table.tHead?.rows[0];
    if (!body || !header) return;

    const rows = Array.from(body.rows).filter((row) => !isEmptyPlaceholder(row));
    if (!rows.length) return;
    table.dataset.tableEnhanced = "true";

    const controls = document.createElement("div");
    controls.className = "table-tools";
    const searchLabel = document.createElement("label");
    searchLabel.className = "table-tools__search";
    const searchCaption = document.createElement("span");
    searchCaption.textContent = messages.filterPage;
    const search = document.createElement("input");
    search.type = "search";
    search.placeholder = messages.searchResults;
    search.setAttribute("aria-label", messages.filterRows);
    searchLabel.append(searchCaption, search);

    const sizeLabel = document.createElement("label");
    sizeLabel.className = "table-tools__size";
    const sizeCaption = document.createElement("span");
    sizeCaption.textContent = messages.rowsPerPage;
    const pageSize = document.createElement("select");
    pageSize.setAttribute("aria-label", messages.rowsPerPage);
    [10, 25, 50, 100].forEach((size) => {
      const option = document.createElement("option");
      option.value = String(size);
      option.textContent = String(size);
      pageSize.append(option);
    });
    const allOption = document.createElement("option");
    allOption.value = "all";
    allOption.textContent = messages.all;
    pageSize.append(allOption);
    sizeLabel.append(sizeCaption, pageSize);

    const summary = document.createElement("p");
    summary.className = "table-tools__summary";
    summary.setAttribute("aria-live", "polite");
    const pagination = document.createElement("div");
    pagination.className = "table-tools__pagination";
    const previous = document.createElement("button");
    previous.type = "button";
    previous.className = "button button--quiet";
    previous.textContent = messages.previous;
    previous.setAttribute("aria-label", messages.previousTablePage);
    const pageStatus = document.createElement("span");
    const next = document.createElement("button");
    next.type = "button";
    next.className = "button button--quiet";
    next.textContent = messages.next;
    next.setAttribute("aria-label", messages.nextTablePage);
    pagination.append(previous, pageStatus, next);
    controls.append(searchLabel, sizeLabel, summary, pagination);

    const wrapper = table.closest(".table-wrap");
    if (wrapper) wrapper.before(controls);
    else table.before(controls);

    const headers = Array.from(header.cells);
    let sortColumn = -1;
    let sortDirection = 1;
    if (table.dataset.tableNoSort !== "true") {
      headers.forEach((cell, index) => {
        if (!cell.textContent.trim() || cell.querySelector("button")) return;
        const label = cell.textContent.trim();
        const sortButton = document.createElement("button");
        sortButton.type = "button";
        sortButton.className = "table-sort-button";
        sortButton.textContent = label;
        sortButton.setAttribute("aria-label", formatMessage(messages.sortBy, { label }));
        sortButton.addEventListener("click", () => {
          if (sortColumn === index) sortDirection *= -1;
          else {
            sortColumn = index;
            sortDirection = 1;
          }
          headers.forEach((headerCell) => headerCell.removeAttribute("aria-sort"));
          cell.setAttribute("aria-sort", sortDirection === 1 ? "ascending" : "descending");
          render();
        });
        cell.textContent = "";
        cell.append(sortButton);
      });
    }

    let currentPage = 0;
    function render() {
      const query = search.value.trim().toLocaleLowerCase();
      const filtered = rows.filter((row) => row.textContent.toLocaleLowerCase().includes(query));
      if (sortColumn >= 0) {
        filtered.sort((left, right) => {
          const leftText = left.cells[sortColumn]?.textContent.trim() || "";
          const rightText = right.cells[sortColumn]?.textContent.trim() || "";
          return collator.compare(leftText, rightText) * sortDirection;
        });
      }

      const size = pageSize.value === "all" ? filtered.length : Number.parseInt(pageSize.value, 10);
      const pageCount = Math.max(1, Math.ceil(filtered.length / Math.max(1, size)));
      currentPage = Math.min(currentPage, pageCount - 1);
      const start = currentPage * size;
      const visibleRows = new Set(filtered.slice(start, start + size));
      rows.forEach((row) => {
        row.hidden = !visibleRows.has(row);
      });
      summary.textContent = filtered.length
        ? formatMessage(rows.length === 1 ? messages.tableSummaryOne : messages.tableSummary, {
          filtered: filtered.length, total: rows.length, page: currentPage + 1, pages: pageCount,
        })
        : messages.noResults;
      pageStatus.textContent = formatMessage(messages.pageStatus, { page: currentPage + 1, pages: pageCount });
      previous.disabled = currentPage === 0;
      next.disabled = currentPage >= pageCount - 1;
      renderCharts();
    }

    previous.addEventListener("click", () => {
      currentPage = Math.max(0, currentPage - 1);
      render();
    });
    next.addEventListener("click", () => {
      currentPage += 1;
      render();
    });
    search.addEventListener("input", () => {
      currentPage = 0;
      render();
    });
    pageSize.addEventListener("change", () => {
      currentPage = 0;
      render();
    });
    render();
  }

  function renderCharts() {
    document.querySelectorAll("[data-line-chart]").forEach((chart) => {
      const output = chart.querySelector("[data-chart-output]");
      const table = chart.closest(".panel")?.querySelector("table");
      const column = Number.parseInt(chart.dataset.chartColumn || "", 10);
      if (!output || !table?.tBodies[0] || !Number.isInteger(column)) return;

      const points = Array.from(table.tBodies[0].rows)
        .filter((row) => !isEmptyPlaceholder(row))
        .map((row) => ({
          label: row.cells[0]?.textContent.trim() || "",
          value: Number.parseInt((row.cells[column]?.textContent || "").replace(/[^\d-]/g, ""), 10),
        }))
        .filter((point) => Number.isFinite(point.value));
      if (chart.dataset.chartOrder === "newest-first") points.reverse();
      if (!points.length) return;

      const width = 720;
      const height = 250;
      const left = 54;
      const right = 18;
      const top = 20;
      const bottom = 42;
      const max = Math.max(1, ...points.map((point) => point.value));
      const plotWidth = width - left - right;
      const plotHeight = height - top - bottom;
      const coordinates = points.map((point, index) => ({
        ...point,
        x: points.length === 1 ? left + plotWidth / 2 : left + (plotWidth * index) / (points.length - 1),
        y: top + plotHeight - (point.value / max) * plotHeight,
      }));
      const line = coordinates.map((point) => `${point.x},${point.y}`).join(" ");
      const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
      svg.setAttribute("role", "img");
      svg.setAttribute(
        "aria-label",
        formatMessage(points.length === 1 ? messages.chartSummaryOne : messages.chartSummaryOther, {
          label: chart.dataset.chartLabel || messages.metric,
          count: points.length,
          first: points[0].value,
          last: points[points.length - 1].value,
        }),
      );
      svg.classList.add("trend-chart__svg");

      const axis = document.createElementNS(svg.namespaceURI, "path");
      axis.setAttribute("d", `M${left} ${top}V${height - bottom}H${width - right}`);
      axis.setAttribute("class", "trend-chart__axis");
      svg.append(axis);
      const polyline = document.createElementNS(svg.namespaceURI, "polyline");
      polyline.setAttribute("points", line);
      polyline.setAttribute("class", "trend-chart__line");
      svg.append(polyline);
      coordinates.forEach((point) => {
        const circle = document.createElementNS(svg.namespaceURI, "circle");
        circle.setAttribute("cx", String(point.x));
        circle.setAttribute("cy", String(point.y));
        circle.setAttribute("r", "3.5");
        circle.setAttribute("class", "trend-chart__point");
        const title = document.createElementNS(svg.namespaceURI, "title");
        title.textContent = `${point.label}: ${point.value}`;
        circle.append(title);
        svg.append(circle);
      });

      const high = document.createElementNS(svg.namespaceURI, "text");
      high.setAttribute("x", String(left - 8));
      high.setAttribute("y", String(top + 4));
      high.setAttribute("text-anchor", "end");
      high.textContent = String(max);
      svg.append(high);
      const low = document.createElementNS(svg.namespaceURI, "text");
      low.setAttribute("x", String(left - 8));
      low.setAttribute("y", String(height - bottom + 4));
      low.setAttribute("text-anchor", "end");
      low.textContent = "0";
      svg.append(low);
      const firstLabel = document.createElementNS(svg.namespaceURI, "text");
      firstLabel.setAttribute("x", String(left));
      firstLabel.setAttribute("y", String(height - 12));
      firstLabel.textContent = points[0].label;
      svg.append(firstLabel);
      const lastLabel = document.createElementNS(svg.namespaceURI, "text");
      lastLabel.setAttribute("x", String(width - right));
      lastLabel.setAttribute("y", String(height - 12));
      lastLabel.setAttribute("text-anchor", "end");
      lastLabel.textContent = points[points.length - 1].label;
      svg.append(lastLabel);

      output.replaceChildren(svg);
      const fallback = chart.querySelector("[data-chart-fallback]");
      if (fallback) fallback.hidden = true;
    });
  }

  function enhance(root = document) {
    root.querySelectorAll("[data-tabs]").forEach(enhanceTabs);
    root.querySelectorAll(".panel:not(fieldset), .option-card, .coverage-card, .hero-card, .workflow-preview, article.card").forEach(enhanceCard);
    enhanceCardForms(root);
    root.querySelectorAll("table.data-table, table[data-enhance-table]").forEach(enhanceTable);
    renderCharts();
  }

  function revealDashboardAnchor() {
    const target = document.getElementById(window.location.hash.slice(1));
    const tabs = document.querySelector('[data-tab-key="dashboard-details"]');
    if (!target || !tabs) return;
    const panels = Array.from(tabs.querySelectorAll(":scope > [data-tab-panel]"));
    const index = panels.findIndex((panel) => panel.contains(target));
    if (index >= 0) {
      tabs.querySelectorAll(":scope > [role=tablist] > [role=tab]")[index]?.click();
      target.scrollIntoView();
    }
  }

  window.addEventListener("hashchange", revealDashboardAnchor);

  document.querySelectorAll("[data-dismiss-notice]").forEach((button) => {
    button.hidden = false;
    button.addEventListener("click", () => button.parentElement.remove());
  });

  function observeLiveContent() {
    const targets = [
      document.getElementById("page-live-content")?.parentElement,
      document.getElementById("page-live-content"),
      document.getElementById("dashboard-live-content"),
    ].filter(Boolean);
    if (!targets.length) return;
    const observer = new MutationObserver(() => {
      if (refreshQueued) return;
      refreshQueued = true;
      window.requestAnimationFrame(() => {
        refreshQueued = false;
        enhance();
      });
    });
    targets.forEach((target) => observer.observe(target, { childList: true }));
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => {
      enhance();
      revealDashboardAnchor();
      observeLiveContent();
    }, { once: true });
  } else {
    enhance();
    revealDashboardAnchor();
    observeLiveContent();
  }
})();
