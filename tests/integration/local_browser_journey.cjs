const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { chromium } = require("playwright");

assert.equal(process.env.CICLOSEC_TEST_LOCAL_VERIFIED, "1", "Run through the opt-in pytest test");
const origin = new URL(process.env.CICLOSEC_TEST_LOCAL_URL).origin;
const image = process.env.CICLOSEC_TEST_LOCAL_IMAGE;
const digest = process.env.CICLOSEC_TEST_LOCAL_IMAGE_ID;
const formats = ["html", "pdf", "json", "csv", "xlsx", "markdown", "sarif"];

async function login(page, username, password) {
  await page.goto(`${origin}/accounts/login/`);
  await page.locator("#id_username").fill(username);
  await page.locator("#id_password").fill(password);
  await page.getByRole("button", { name: "Iniciar sesión" }).click();
}

(async () => {
  const options = { headless: true, args: ["--disable-background-networking"] };
  if (process.env.CICLOSEC_TEST_CHROMIUM_PATH) {
    options.executablePath = process.env.CICLOSEC_TEST_CHROMIUM_PATH;
  }
  const browser = await chromium.launch(options);
  try {
    const context = await browser.newContext();
    await context.route("**/*", route =>
      new URL(route.request().url()).origin === origin ? route.continue() : route.abort()
    );
    const page = await context.newPage();
    await login(page, process.env.CICLOSEC_TEST_LOCAL_ADMIN, "invalid-test-password");
    await page.getByRole("alert").waitFor();
    await login(page, process.env.CICLOSEC_TEST_LOCAL_ADMIN, process.env.CICLOSEC_TEST_LOCAL_ADMIN_PASSWORD);
    await page.waitForURL(`${origin}/`);
    const cardHelp = page.locator(".card-header .card-help").first();
    await cardHelp.locator("summary").focus();
    await page.keyboard.press("Enter");
    assert.equal(await cardHelp.evaluate(element => element.open), true);
    assert.ok(await cardHelp.locator(".card-help__content").isVisible());
    await page.keyboard.press("Enter");
    assert.equal(await cardHelp.evaluate(element => element.open), false);

    const nativeHelp = page.locator(".home-metric .card-help").first();
    const statusHelp = page.locator(".context-help-panel");
    await nativeHelp.locator("summary").click();
    await cardHelp.locator("summary").click();
    await page.waitForFunction(() => document.querySelectorAll("details.card-help[open]").length === 1);
    assert.equal(await nativeHelp.evaluate(element => element.open), false);
    await statusHelp.locator("summary").click();
    await page.waitForFunction(() => !document.querySelector("details.card-help[open]"));
    assert.equal(await statusHelp.evaluate(element => element.open), true);
    await nativeHelp.locator("summary").focus();
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => !document.querySelector(".context-help-panel").open);

    const footers = page.locator(".home-focus-grid > .panel > footer.card-footer");
    assert.equal(await footers.count(), 2);
    const footerBoxes = await footers.evaluateAll(elements => elements.map(element => {
      const card = element.parentElement.getBoundingClientRect();
      const footer = element.getBoundingClientRect();
      return { bottomInset: card.bottom - footer.bottom, height: footer.height };
    }));
    assert.ok(Math.abs(footerBoxes[0].bottomInset - footerBoxes[1].bottomInset) < 1);
    assert.ok(Math.abs(footerBoxes[0].height - footerBoxes[1].height) < 1);
    const emptyIcon = page.locator(".home-priority-empty__icon");
    if (await emptyIcon.count()) {
      const centered = await emptyIcon.evaluate(element => {
        const icon = element.getBoundingClientRect();
        const container = element.parentElement.getBoundingClientRect();
        return Math.abs((icon.left + icon.right - container.left - container.right) / 2) < 1;
      });
      assert.equal(centered, true);
    }

    await page.goto(`${origin}/settings/interface/`);
    const preferenceForm = page.locator("form").filter({ has: page.locator("#id_theme") });
    const originalTheme = await page.locator("#id_theme").inputValue();
    const originalLanguage = await page.locator("#id_language").inputValue();
    try {
      for (const theme of ["green", "light", "dark", "night", "neon", "hacker", "kawaii", "universe", "high-contrast"]) {
        await page.locator("#id_theme").selectOption(theme);
        await preferenceForm.locator("button[type=submit]").click();
        assert.equal(await page.locator("html").getAttribute("data-theme"), theme);
        const selectStyle = await page.locator("#id_theme").evaluate(element => {
          const style = getComputedStyle(element);
          return {
            image: style.backgroundImage, position: style.backgroundPositionX,
            padding: style.paddingRight,
          };
        });
        assert.match(selectStyle.image, /^url\(/);
        assert.match(selectStyle.position, /12px/);
        assert.ok(parseFloat(selectStyle.padding) >= 36);
      }
      for (const language of ["en", "es"]) {
        await page.goto(`${origin}/settings/interface/`);
        await page.locator("#id_language").selectOption(language);
        await preferenceForm.locator("button[type=submit]").click();
        await page.goto(`${origin}/history/`);
        assert.ok(await page.locator(".context-help-panel__content").textContent().then(text =>
          text.includes(language === "en" ? "Review scans and their status" : "Consulta los escaneos y su estado")
        ));
        await page.locator("#id_asset_id").focus();
        await page.evaluate(() => {
          const section = document.createElement("section");
          section.id = "localization-table-test";
          section.innerHTML = `<div data-tab-panel><section class="panel">
            <article class="panel" id="layout-nested-first">First</article>
            <article class="panel" id="layout-nested-second">Second</article>
            </section><section class="panel" id="layout-second-panel">Second panel</section></div>
            <table data-enhance-table><thead><tr><th>Name</th></tr></thead><tbody>${
            Array.from({ length: 12 }, (_, index) => `<tr><td>Item ${index + 1}</td></tr>`).join("")
          }</tbody></table>`;
          document.getElementById("page-live-content").append(section);
        });
        const testTable = page.locator("#localization-table-test");
        const filter = testTable.getByRole("searchbox", {
          name: language === "en" ? "Filter rows in this table" : "Filtrar las filas de esta tabla",
        });
        await filter.waitFor();
        const controlLayout = await testTable.locator(".table-tools").evaluate(element => {
          const controls = element.getBoundingClientRect();
          const search = element.querySelector(".table-tools__search").getBoundingClientRect();
          const size = element.querySelector(".table-tools__size").getBoundingClientRect();
          return { controlsRight: controls.right, searchRight: search.right, sizeLeft: size.left, sizeRight: size.right };
        });
        assert.ok(Math.abs(controlLayout.controlsRight - controlLayout.sizeRight) < 1);
        assert.ok(controlLayout.searchRight <= controlLayout.sizeLeft);
        const cardGaps = await testTable.evaluate(element => {
          const first = element.querySelector("[data-tab-panel] > .panel");
          const second = element.querySelector("#layout-second-panel");
          const nestedFirst = element.querySelector("#layout-nested-first");
          const nestedSecond = element.querySelector("#layout-nested-second");
          return [
            second.getBoundingClientRect().top - first.getBoundingClientRect().bottom,
            nestedSecond.getBoundingClientRect().top - nestedFirst.getBoundingClientRect().bottom,
          ];
        });
        assert.ok(cardGaps.every(gap => Math.abs(gap - 16) < 1));
        await page.setViewportSize({ width: 390, height: 800 });
        const mobileLayout = await testTable.locator(".table-tools").evaluate(element => {
          const controls = element.getBoundingClientRect();
          const search = element.querySelector(".table-tools__search").getBoundingClientRect();
          const size = element.querySelector(".table-tools__size").getBoundingClientRect();
          return {
            searchBottom: search.bottom, sizeTop: size.top,
            controlsRight: controls.right, sizeRight: size.right,
          };
        });
        assert.ok(mobileLayout.searchBottom <= mobileLayout.sizeTop);
        assert.ok(Math.abs(mobileLayout.controlsRight - mobileLayout.sizeRight) < 1);
        await page.setViewportSize({ width: 1280, height: 720 });
        assert.equal(await testTable.locator(".table-tools__summary").textContent(),
          language === "en" ? "12 of 12 rows · page 1 of 2" : "12 de 12 filas · página 1 de 2");
        await filter.fill("no matching item");
        assert.equal(await testTable.locator(".table-tools__summary").textContent(),
          language === "en" ? "No results match this filter." : "No hay resultados para este filtro.");
        await filter.fill("");
        await testTable.getByRole("button", {
          name: language === "en" ? "Next table page" : "Página siguiente de la tabla",
        }).click();
        assert.equal(await testTable.locator(".table-tools__pagination span").textContent(),
          language === "en" ? "Page 2 / 2" : "Página 2 / 2");
      }
    } finally {
      await page.goto(`${origin}/settings/interface/`);
      await page.locator("#id_language").selectOption(originalLanguage);
      await page.locator("#id_theme").selectOption(originalTheme);
      await preferenceForm.locator("button[type=submit]").click();
    }

    await page.goto(`${origin}/#findings`);
    assert.equal(await page.getByRole("tab", { name: "Hallazgos", exact: true }).getAttribute("aria-selected"), "true");
    await page.getByRole("tab", { name: "Historial", exact: true }).click();
    await page.locator(".quick-filter").focus();
    await page.locator('link[href*="dashboard-home.css"]').evaluate(element => element.remove());
    await page.evaluate(() => {
      window.previousDashboard = document.getElementById("dashboard-live-content");
      document.dispatchEvent(new Event("ciclosec:changed"));
    });
    await page.waitForFunction(() => {
      const current = document.getElementById("dashboard-live-content");
      return current !== window.previousDashboard &&
        current.querySelector('[data-tab-key="dashboard-details"] [role="tab"][aria-selected="true"]') &&
        getComputedStyle(current.querySelector(".home-metrics")).display === "grid";
    });
    assert.equal(await page.getByRole("tab", { name: "Historial", exact: true }).getAttribute("aria-selected"), "true");
    assert.ok(await page.locator("#running-title").locator("..").locator("..").locator(".card-help").count());
    await page.locator(".home-metric .card-help summary").first().click();
    await page.locator(".home-focus-grid .card-help summary").first().click();
    await page.waitForFunction(() => document.querySelectorAll("details.card-help[open]").length === 1);

    await page.goto(`${origin}/workflows/new/`);
    await page.getByRole("button", { name: "Añadir paso" }).click();
    assert.equal(await page.locator(".workflow-step").count(), 2);
    const removeStep = page.locator(".workflow-step").last().getByRole("button", { name: "Quitar paso" });
    assert.equal(await removeStep.evaluate(element => Boolean(element.closest(".card-footer"))), true);
    await removeStep.click();
    assert.equal(await page.locator(".workflow-step").count(), 1);

    const name = `L4 synthetic ${randomUUID()}`;
    await page.goto(`${origin}/assets/new/?kind=container_image`);
    await page.locator("#id_name").fill(name);
    await page.locator("#id_environment").selectOption("test");
    await page.locator("#id_exposure").selectOption("internal");
    await page.locator("#id_enabled").check();
    await page.locator("#id_image_reference").fill(image);
    await page.getByRole("button", { name: "Guardar activo" }).click();
    await page.waitForURL(/\/assets\/\d+\/$/);
    const asset = Number(page.url().match(/\/assets\/(\d+)\/$/)[1]);
    const assetResponse = await context.request.get(`${origin}/api/assets/${asset}/`, { maxRedirects: 0 });
    assert.equal(assetResponse.status(), 200);
    assert.equal((await assetResponse.json()).name, name);

    await page.getByRole("button", { name: "Solicitar escaneo" }).click();
    await page.waitForURL(/\/history\/\d+\/$/);
    const scanId = Number(page.url().match(/\/history\/(\d+)\/$/)[1]);
    let scan;
    const deadline = Date.now() + 240000;
    while (Date.now() < deadline) {
      const response = await context.request.get(`${origin}/api/scans/${scanId}/`, { maxRedirects: 0 });
      assert.equal(response.status(), 200);
      scan = await response.json();
      if (!["queued", "running"].includes(scan.status)) break;
      await new Promise(resolve => setTimeout(resolve, 1000));
    }
    assert.ok(scan && ["succeeded", "partial"].includes(scan.status), `Scan did not complete successfully: ${scan && scan.status}`);
    assert.equal(scan.asset, asset);
    assert.equal(scan.metadata.image_digest, digest);
    if (scan.status === "partial") assert.ok(scan.warnings.length > 0);
    const sbomResponse = await context.request.get(
      `${origin}/api/assets/${asset}/sbom/?scan_run_id=${scanId}`, { maxRedirects: 0 }
    );
    assert.equal(sbomResponse.status(), 200);
    const sbom = await sbomResponse.json();
    assert.equal(sbom.scan_run_id, scanId);
    assert.equal(sbom.sbom_format, "cyclonedx");
    assert.match(sbom.sbom_checksum_sha256, /^[0-9a-f]{64}$/);

    const reader = await browser.newContext();
    await reader.route("**/*", route =>
      new URL(route.request().url()).origin === origin ? route.continue() : route.abort()
    );
    const readerPage = await reader.newPage();
    await login(readerPage, process.env.CICLOSEC_TEST_LOCAL_READER, process.env.CICLOSEC_TEST_LOCAL_READER_PASSWORD);
    await readerPage.waitForURL(`${origin}/`);
    const csrf = (await reader.cookies()).find(cookie => cookie.name === "csrftoken").value;
    const denied = await reader.request.post(`${origin}/api/scans/`, {
      data: { asset }, headers: { "X-CSRFToken": csrf, Referer: `${origin}/` }, maxRedirects: 0,
    });
    assert.equal(denied.status(), 403);
    await readerPage.goto(`${origin}/reports/?scan_id=${scanId}`);
    assert.equal(await readerPage.locator("#id_scan_id").inputValue(), String(scanId));
    await readerPage.getByRole("button", { name: "Generar informe" }).click();
    assert.match(await readerPage.locator("body").innerText(), new RegExp(scan.status));

    for (const format of formats) {
      const query = `scan_id=${scanId}&format=${format}`;
      const api = await reader.request.get(`${origin}/api/reports/?${query}`, { maxRedirects: 0 });
      const web = await reader.request.get(`${origin}/reports/render/?${query}`, { maxRedirects: 0 });
      assert.equal(api.status(), 200, `API report ${format}`);
      assert.equal(web.status(), 200, `Dashboard report ${format}`);
      assert.equal(api.headers()["content-type"], web.headers()["content-type"]);
      const content = await api.body();
      if (!["pdf", "xlsx"].includes(format)) assert.deepEqual(content, await web.body());
      if (format === "json") {
        const report = JSON.parse(content);
        assert.equal(report.scope.scan_id, scanId);
        assert.equal(report.scans[0].status, scan.status);
      } else if (format === "sarif") {
        assert.equal(JSON.parse(content).runs[0].properties.scans[0].status, scan.status);
      } else if (format === "pdf") {
        assert.ok(content.subarray(0, 5).equals(Buffer.from("%PDF-")));
      } else if (format === "xlsx") {
        assert.ok(content.subarray(0, 2).equals(Buffer.from("PK")));
      } else {
        assert.ok(content.toString("utf8").includes(scan.status));
      }
    }
    const anonymous = await browser.newContext();
    const deniedReport = await anonymous.request.get(
      `${origin}/api/reports/?scan_id=${scanId}&format=json`, { maxRedirects: 0 }
    );
    assert.ok([401, 403].includes(deniedReport.status()));
    console.log(JSON.stringify({ scan_id: scanId, status: scan.status }));
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
