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
