import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import type { ConsoleState, Report } from "../src/data";

const routes = [
  ["overview", "Security Overview", "01-security-overview"],
  ["inventory", "Cloud Inventory", "02-cloud-inventory"],
  ["map", "Resource Map", "03-resource-map"],
  ["findings", "Security Findings", "04-security-findings"],
  ["drift", "Configuration Drift", "05-drift-comparison"],
  ["investigation", "CloudTrail Investigation", "06-cloudtrail-investigation"],
  ["remediation", "Remediation", "07-remediation"],
  ["evidence", "Evidence & Reports", "08-evidence-center"],
  ["baselines", "Baselines", "11-baselines"],
  ["history", "Scan History", "12-scan-history"],
  ["settings", "Settings", "13-settings"],
] as const;
const sizes = [
  [1920, 1080],
  [1440, 900],
  [1366, 768],
  [1024, 768],
  [768, 1024],
  [390, 844],
  [360, 800],
] as const;
const output = resolve("../docs/screenshots");

async function fixtureScan(page: Page) {
  const state = (await (
    await page.request.get("/api/state")
  ).json()) as ConsoleState;
  const scan = state.scans.find((item) => item.complete && item.changes > 0);
  expect(scan, "the demo must have a drift scan").toBeTruthy();
  return scan!.id;
}

async function open(page: Page, route: string, scan: string) {
  await page.goto(`/${route}?scan=${scan}`);
  await expect(
    page.getByRole("banner").getByText("DEMO / FIXTURE", { exact: true }),
  ).toBeVisible();
  await expect(page.locator(".skeleton")).toHaveCount(0);
}

async function capture(page: Page, filename: string) {
  if (!process.env.CLOUDDRIFT_CAPTURE) return;
  await mkdir(output, { recursive: true });
  await page.evaluate(() => document.fonts.ready);
  await page.screenshot({
    path: resolve(output, `${filename}.png`),
    animations: "disabled",
  });
}

test("every route, selected scan, themes and responsive screens", async ({
  page,
}) => {
  test.setTimeout(150_000);
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error")
      errors.push(
        message
          .text()
          .replace(/data:font\/[^']+/g, "data:font/...")
          .slice(0, 500),
      );
  });
  await page.emulateMedia({ reducedMotion: "reduce" });
  const scan = await fixtureScan(page);
  await open(page, "overview", scan);
  for (const [, name, filename] of routes) {
    await page
      .getByRole("navigation", { name: "Workspace" })
      .getByRole("link", { name, exact: true })
      .click();
    await expect(
      page.getByRole("heading", { level: 1, name, exact: true }),
    ).toBeVisible();
    await expect(page.locator(".skeleton")).toHaveCount(0);
    if (name === "Baselines")
      await expect(
        page.getByRole("table", { name: "Baseline history" }),
      ).toBeVisible();
    if (process.env.CLOUDDRIFT_CAPTURE && name === "CloudTrail Investigation") {
      await page.locator(".event-card summary").first().click();
    }
    if (process.env.CLOUDDRIFT_CAPTURE && name === "Evidence & Reports") {
      await page.getByRole("button", { name: "Generate JSON" }).click();
      await expect(
        page.getByText(/Pseudonymized evidence/).first(),
      ).toBeVisible();
      await page
        .getByRole("button", { name: "Verify integrity" })
        .first()
        .click();
      await expect(page.getByText("Manifest verified")).toBeVisible();
      const dismiss = page.getByRole("button", { name: "Dismiss notification" });
      if (await dismiss.isVisible()) await dismiss.click();
    }
    await capture(page, filename);
  }
  if (process.env.CLOUDDRIFT_CAPTURE) {
    const report = (await (await page.request.get(`/api/scans/${scan}`)).json()) as Report;
    const iam = report.findings.find((finding) => finding.rule === "CD-IAM-004");
    expect(iam, "the fixture has an IAM policy-document finding").toBeTruthy();
    await open(page, "drift", scan);
    await page.locator(".selection-list").getByText(iam!.resource.name, { exact: true }).click();
    await expect(page.getByText("Approved baseline", { exact: true })).toBeVisible();
    await capture(page, "14-iam-policy-comparison");
    await open(page, "investigation", scan);
    await page.getByRole("combobox", { name: "Selected finding" }).selectOption(iam!.id);
    await page.locator(".event-card summary").filter({ hasText: "PutRolePolicy" }).click();
    await expect(page.getByRole("heading", { name: "Investigation lifecycle" })).toBeVisible();
    await capture(page, "15-iam-incident-timeline");
  }
  for (const [width, height] of sizes) {
    await page.setViewportSize({ width, height });
    for (const [route, name] of routes) {
      await open(page, route, scan);
      await expect(
        page.getByRole("heading", { level: 1, name, exact: true }),
      ).toBeVisible();
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth),
        `${route} at ${width} × ${height}`,
      ).toBeLessThanOrEqual(width + 1);
    }
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await open(page, "overview", scan);
  await capture(page, "10-mobile-view");
  await page.getByRole("button", { name: "Open navigation" }).click();
  await page
    .getByRole("navigation", { name: "Workspace" })
    .getByRole("link", { name: "Configuration Drift" })
    .click();
  await expect(
    page.getByRole("heading", { level: 1, name: "Configuration Drift" }),
  ).toBeVisible();
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "overview", scan);
  await page.getByRole("button", { name: "Switch to light theme" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await capture(page, "09-light-theme");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  expect(errors).toEqual([]);
});

test("search, keyboard inspection, filters, sorting and table pagination", async ({
  page,
}) => {
  const scan = await fixtureScan(page);
  await open(page, "inventory", scan);
  const table = page.getByRole("table", { name: "Resource inventory" });
  await table.getByRole("button", { name: "Resource", exact: true }).click();
  await expect(
    table.getByRole("columnheader", { name: "Resource" }),
  ).toHaveAttribute("aria-sort", "ascending");
  await table.getByRole("button", { name: "Resource", exact: true }).click();
  await expect(
    table.getByRole("columnheader", { name: "Resource" }),
  ).toHaveAttribute("aria-sort", "descending");
  await page
    .getByRole("textbox", { name: "Search inventory" })
    .fill("isolated-network");
  await expect(table.getByRole("row")).toHaveCount(2);
  await expect(page).toHaveURL(/q=isolated-network/);
  await page
    .getByRole("textbox", { name: "Search inventory" })
    .fill("absent-resource");
  await expect(page.getByText("No matching records")).toBeVisible();
  await page.keyboard.press("Control+k");
  const dialog = page.getByRole("dialog", { name: "Search the console" });
  await dialog.getByRole("textbox").fill("fixture-isolated-network");
  await dialog.getByRole("textbox").press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect(
    page.getByRole("dialog", { name: "Resource details" }),
  ).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await page.route(`**/api/scans/${scan}`, async (route) => {
    const response = await route.fetch();
    const report = (await response.json()) as Report;
    const type = report.scan.snapshots[0].resources[0];
    // Deliberately expanded browser-test fixture to exercise pagination. Production records remain unchanged.
    report.scan.snapshots[0].resources = Array.from({ length: 11 }, (_, i) => ({
      ...type,
      key: `qa-${i}`,
      name: `Fixture pagination ${i}`,
      id: `test-id-${i}`,
    }));
    await route.fulfill({ response, json: report });
  });
  await open(page, "inventory", scan);
  await expect(page.getByText("Page 1 of 2")).toBeVisible();
  await page.getByRole("button", { name: "Next page" }).click();
  await expect(page.getByText("Page 2 of 2")).toBeVisible();
  await expect(table.getByRole("row").last()).toContainText(
    "Fixture pagination",
  );
  await page.getByRole("button", { name: "Previous page" }).click();
  await page.getByText("Columns", { exact: true }).click();
  await page
    .getByRole("checkbox", { name: "Identifier", exact: true })
    .uncheck();
  await expect(
    table.getByRole("columnheader", { name: "Identifier" }),
  ).toHaveCount(0);
});

test("resource map zoom, pan, expansion, filtering and accessible list", async ({
  page,
}) => {
  const scan = await fixtureScan(page);
  await open(page, "map", scan);
  await expect(
    page.getByText("Observed relationship", { exact: true }),
  ).toBeVisible();
  const zoom = page.getByLabel("Zoom level");
  const before = await zoom.textContent();
  await page.getByRole("button", { name: "Zoom in" }).click();
  await expect(zoom).not.toHaveText(before ?? "");
  await page.getByRole("button", { name: "Fit to screen" }).click();
  await expect(zoom).toHaveText(before ?? "");
  const viewport = page.locator(".graph-viewport");
  const stage = page.locator(".graph-stage");
  const prior = await stage.getAttribute("style");
  const box = await viewport.boundingBox();
  await page.mouse.move(box!.x + 10, box!.y + 10);
  await page.mouse.down();
  await page.mouse.move(box!.x + 70, box!.y + 50, { steps: 4 });
  await page.mouse.up();
  await expect(stage).not.toHaveAttribute("style", prior ?? "");
  const collapse = page.getByRole("button", {
    name: "Collapse fixture-isolated-network",
    exact: true,
  });
  await collapse.click();
  const expander = page.getByRole("button", {
    name: "Expand fixture-isolated-network",
    exact: true,
  });
  await expander.click();
  await expect(
    page.getByRole("button", {
      name: "Collapse fixture-isolated-network",
      exact: true,
    }),
  ).toBeVisible();
  await expect(stage.getByText("ingress rule", { exact: true })).toBeVisible();
  await page
    .getByRole("textbox", { name: "Search map resources" })
    .fill("no match");
  await expect(page.getByText("No observed relationships")).toBeVisible();
  await page.getByRole("textbox", { name: "Search map resources" }).clear();
  await page.getByRole("button", { name: "Show list", exact: true }).click();
  await page
    .getByRole("button", { name: /fixture-isolated-network · Security group/ })
    .click();
  await expect(
    page.getByRole("dialog", { name: "Resource details" }),
  ).toBeVisible();
});

test("findings to drift, CloudTrail and verified remediation with back navigation", async ({
  page,
}) => {
  const scan = await fixtureScan(page);
  await open(page, "findings", scan);
  await page
    .getByRole("combobox", { name: "Severity", exact: true })
    .selectOption("high");
  await expect(
    page.getByRole("table", { name: "Security findings" }).getByRole("row"),
  ).toHaveCount(2);
  await page.getByRole("button", { name: /Broad-source ingress/ }).click();
  await expect(
    page.getByRole("dialog", { name: "Finding details" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Open investigation" }).click();
  await expect(
    page.getByRole("heading", { level: 1, name: "CloudTrail Investigation" }),
  ).toBeVisible();
  await page.locator(".event-card summary").first().click();
  await expect(page.getByText("Event ID", { exact: true })).toBeVisible();
  const correlation = page.getByText("Matching security group ID and Region");
  await expect(correlation).toBeVisible();
  const correlationBox = await correlation.boundingBox();
  expect(correlationBox?.height).toBeLessThan(30);
  await page.getByText("Sanitized event JSON", { exact: true }).click();
  await expect(page.locator(".event-detail pre")).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Refresh CloudTrail evidence" }),
  ).toHaveCount(0);
  await page.getByRole("button", { name: "Review remediation" }).click();
  await expect(
    page.getByRole("heading", { level: 1, name: "Remediation" }),
  ).toBeVisible();
  await expect(page.getByText("Independent read-back result")).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Preview exact rollback" }),
  ).toHaveCount(0);
  await page.goBack();
  await expect(
    page.getByRole("heading", { level: 1, name: "CloudTrail Investigation" }),
  ).toBeVisible();
  await page.goForward();
  await expect(
    page.getByRole("heading", { level: 1, name: "Remediation" }),
  ).toBeVisible();
  await open(page, "drift", scan);
  await expect(
    page.getByText("Approved baseline", { exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Inline", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "Inline", exact: true }),
  ).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator(".inline-row.added").first()).toBeVisible();
  const fold = page
    .getByRole("button", { name: /Show \d+ unchanged lines/ })
    .first();
  if (await fold.count()) {
    await fold.click();
    await expect(
      page
        .getByRole("button", { name: /Collapse \d+ unchanged lines/ })
        .first(),
    ).toBeVisible();
  }
});

test("evidence generation, download, manifest verification and printable view", async ({
  page,
}) => {
  const scan = await fixtureScan(page);
  await open(page, "evidence", scan);
  for (const [format, file] of [
    ["JSON", "report.json"],
    ["Markdown", "report.md"],
  ]) {
    await page.getByRole("button", { name: `Generate ${format}` }).click();
    await expect(
      page
        .getByRole("status")
        .filter({ hasText: `${format} evidence bundle saved` }),
    ).toBeVisible();
    const row = page
      .locator(".evidence-row")
      .filter({ has: page.getByRole("link", { name: file, exact: true }) })
      .first();
    await row.getByRole("button", { name: "Verify integrity" }).click();
    await expect(row.getByText("Manifest verified")).toBeVisible();
    const download = page.waitForEvent("download");
    await row.getByRole("link", { name: file, exact: true }).click();
    expect((await download).suggestedFilename()).toBe(file);
    const href = await row
      .getByRole("link", { name: file, exact: true })
      .getAttribute("href");
    const payload = await (await page.request.get(href!)).text();
    expect(payload).not.toContain("111122223333");
    expect(payload).toContain("DEMO / FIXTURE");
  }
  await page.emulateMedia({ media: "print" });
  await expect(page.locator(".sidebar")).toBeHidden();
  await expect(
    page.getByRole("heading", { name: "Evidence bundles" }),
  ).toBeVisible();
});

test("loading, partial coverage, empty workspace and API error recovery", async ({
  page,
}) => {
  const scan = await fixtureScan(page);
  let release: () => void = () => undefined;
  const hold = new Promise<void>((resolve) => {
    release = resolve;
  });
  const scanRoute = `**/api/scans/${scan}`;
  await page.route(scanRoute, async (route) => {
    await hold;
    const response = await route.fetch();
    const record = (await response.json()) as Report;
    record.scan.snapshots[0].coverage[0].complete = false;
    record.scan.snapshots[0].coverage[0].errors = [
      "Fixture partial coverage test",
    ];
    await route.fulfill({ response, json: record });
  });
  await page.goto(`/overview?scan=${scan}`);
  await expect(page.getByLabel("Loading scan")).toBeVisible();
  release();
  await expect(page.getByText(/Collection is incomplete/)).toBeVisible();
  await page.unroute(scanRoute);
  await page.route(scanRoute, (route) =>
    route.fulfill({ status: 503, json: { error: "Fixture API unavailable" } }),
  );
  await open(page, "overview", scan);
  await expect(page.getByRole("alert")).toContainText(
    "Fixture API unavailable",
  );
  await page.unroute(scanRoute);
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(
    page.getByRole("button", { name: /Monitored resources/ }),
  ).toBeVisible();
  await page.route("**/api/state", async (route) => {
    const response = await route.fetch();
    const state = (await response.json()) as ConsoleState;
    await route.fulfill({ response, json: { ...state, scans: [] } });
  });
  await page.reload();
  await expect(page.getByText("No saved scans", { exact: true })).toBeVisible();
});

test("accessibility checks for primary and narrow light-theme views", async ({
  page,
}) => {
  const scan = await fixtureScan(page);
  await open(page, "overview", scan);
  const check = async () =>
    (
      await new AxeBuilder({ page })
        .withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"])
        .analyze()
    ).violations.map((violation) => ({
      id: violation.id,
      nodes: violation.nodes.map((node) => ({
        target: node.target,
        reason: node.failureSummary,
      })),
    }));
  expect(await check()).toEqual([]);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: "Switch to light theme" }).click();
  await open(page, "findings", scan);
  expect(await check()).toEqual([]);
});
