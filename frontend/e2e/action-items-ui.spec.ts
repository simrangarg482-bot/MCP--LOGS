import { expect, test, type Page, type Route } from "@playwright/test";

/**
 * UI tests for the Prevention Ledger on the incident page's Postmortem tab.
 *
 * Self-contained: every backend call is answered by a small stateful fake
 * installed with `page.route`, so this needs no database, no Redis and no
 * running API -- only the Vite dev server, built with
 * `VITE_USE_MOCK_DATA=false VITE_API_BASE_URL=http://127.0.0.1:8010`.
 * It checks what the UI does with the API contract; the rules themselves
 * (permissions, RLS isolation, transitions, versions, reminders) are enforced
 * and tested server-side in `tests/core/action_items/test_ledger_postgres.py`.
 */

const API = process.env.E2E_API_BASE_URL ?? "http://127.0.0.1:8010";
const ORG = "11111111-1111-4111-8111-111111111111";
const ME = "22222222-2222-4222-8222-222222222222";
const INCIDENT = "33333333-3333-4333-8333-333333333333";
const PM = "44444444-4444-4444-8444-444444444444";
const NOW = "2026-11-01T10:00:00Z";

interface FakeItem {
  id: string;
  description: string;
  status: string;
  owner: { user_id: string | null; display_name: string | null; label: string | null; active: boolean };
  due_date: string | null;
  is_overdue: boolean;
  external_ticket_url: string | null;
  cancelled_reason: string | null;
  version: number;
  allowed_statuses: string[];
  can_edit: boolean;
}

function fakeItem(overrides: Partial<FakeItem> & { id: string; description: string }): FakeItem {
  return {
    status: "open",
    owner: { user_id: null, display_name: null, label: null, active: true },
    due_date: null,
    is_overdue: false,
    external_ticket_url: null,
    cancelled_reason: null,
    version: 1,
    allowed_statuses: ["in_progress", "done", "cancelled"],
    can_edit: true,
    ...overrides,
  };
}

interface RequestBody {
  action_items?: Record<string, unknown>[];
  description?: string;
  due_date?: string | null;
  expected_version?: number;
  status?: string;
  cancelled_reason?: string;
  owner_user_id?: string | null;
}

interface Options {
  postmortemStatus?: "draft" | "approved";
  enabled?: boolean;
  canCreate?: boolean;
  items?: FakeItem[];
  listFails?: boolean;
  /** Error answered to the next PATCH /action-items/{id}. */
  patchError?: { status: number; code: string; message: string };
}

function makeBackend(options: Options) {
  const status = options.postmortemStatus ?? "approved";
  const items = options.items ?? [
    fakeItem({
      id: "i-1",
      description: "Validate promo configuration",
      owner: { user_id: "u-olive", display_name: "Olive Owner", label: null, active: true },
      due_date: "2026-10-01",
      is_overdue: true,
      external_ticket_url: "https://tickets.example.test/OPS-1",
    }),
    fakeItem({
      id: "i-2",
      description: "Add checkout alert",
      status: "done",
      owner: { user_id: null, display_name: null, label: "Payments team", active: true },
      allowed_statuses: [],
      can_edit: false,
    }),
  ];
  const draftItems: Record<string, unknown>[] = [
    { id: "i-1", description: "Draft action", owner: "Legacy owner", status: "open", due_date: null, owner_user_id: null, external_ticket_url: null, version: 1 },
  ];
  // Request bodies as sent: plain JSON objects.
  const calls: Array<{ method: string; path: string; query: string; body: RequestBody }> = [];
  let listFails = options.listFails ?? false;
  let patchError = options.patchError;

  const json = (route: Route, code: number, body: unknown) =>
    route.fulfill({ status: code, contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: JSON.stringify(body) });

  const view = (item: FakeItem) => ({
    ...item,
    organization_id: ORG,
    project_id: "p-1",
    incident_id: INCIDENT,
    postmortem_id: PM,
    completed_at: null,
    tracked: true,
    created_at: NOW,
    updated_at: NOW,
  });

  const postmortem = () => ({
    id: PM,
    organization_id: ORG,
    incident_id: INCIDENT,
    status,
    root_cause: "A missing configuration row.",
    action_items:
      status === "draft"
        ? draftItems
        : items.map((i) => ({ id: i.id, description: i.description, owner: i.owner.label, status: i.status, due_date: i.due_date })),
    generated_by: "agent:postmortem_agent",
    reviewed_by: status === "draft" ? null : ME,
    created_at: NOW,
    updated_at: NOW,
  });

  async function handle(route: Route) {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname;
    const method = req.method();
    if (method === "OPTIONS") {
      return route.fulfill({
        status: 204,
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-headers": "*",
          "access-control-allow-methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
        },
      });
    }
    const body = req.postData() ? JSON.parse(req.postData()!) : undefined;
    calls.push({ method, path, query: url.search, body });

    if (path === "/auth/refresh") {
      const claims = Buffer.from(JSON.stringify({ sub: ME, organization_id: ORG, exp: 4102444800 })).toString("base64url");
      return json(route, 200, { access_token: `h.${claims}.s`, refresh_token: "rt2", token_type: "bearer", expires_in: 3600 });
    }
    if (path === "/auth/me") {
      return json(route, 200, { id: ME, email: "me@example.com", display_name: "Me", is_active: true, roles: ["engineer"], permissions: ["incident:read", "incident:write", "postmortem:write", "postmortem:approve"] });
    }
    if (path === "/auth/organizations") return json(route, 200, { organizations: [{ id: ORG, name: "Acme", slug: "acme" }] });
    if (path === "/organizations") return json(route, 200, [{ id: ORG, name: "Acme", slug: "acme" }]);
    if (path === `/organizations/${ORG}/members`) {
      return json(route, 200, [
        { id: "u-olive", email: "olive@example.com", display_name: "Olive Owner", is_active: true, roles: ["viewer"], created_at: NOW },
        { id: "u-sam", email: "sam@example.com", display_name: "Sam Sre", is_active: true, roles: ["engineer"], created_at: NOW },
        { id: "u-gone", email: "gone@example.com", display_name: "Gone Person", is_active: true, membership_status: "deactivated", roles: ["viewer"], created_at: NOW },
      ]);
    }
    if (path === `/incidents/${INCIDENT}`) {
      return json(route, 200, { id: INCIDENT, organization_id: ORG, project_id: "p-1", title: "Checkout 500s", description: "Errors on checkout", status: "closed", severity: "high", owner_team: null, reported_by: ME, resolved_at: NOW, created_at: NOW, updated_at: NOW });
    }
    if (path === `/incidents/${INCIDENT}/timeline`) return json(route, 200, []);
    if (path === `/incidents/${INCIDENT}/postmortem`) return json(route, 200, postmortem());
    if (path === `/postmortems/${PM}` && method === "PATCH") {
      draftItems.splice(0, draftItems.length, ...(body.action_items ?? []));
      return json(route, 200, postmortem());
    }
    if (path === "/action-items" && method === "GET") {
      if (listFails) return json(route, 500, { error_code: "internal_error", message: "boom" });
      if (options.enabled === false) return json(route, 200, { enabled: false, items: [], can_create: false });
      return json(route, 200, { enabled: true, items: items.map(view), can_create: options.canCreate ?? true });
    }
    if (path === `/postmortems/${PM}/action-items` && method === "POST") {
      const created = fakeItem({ id: `i-${items.length + 1}`, description: body.description, due_date: body.due_date });
      items.push(created);
      return json(route, 201, view(created));
    }
    const history = path.match(/^\/action-items\/([^/]+)\/history$/);
    if (history) {
      return json(route, 200, [
        { id: "e-1", event_type: "status_changed", actor: "user:x", actor_name: "Rita Reviewer", occurred_at: NOW, changes: { status: { from: "open", to: "in_progress" } } },
      ]);
    }
    const single = path.match(/^\/action-items\/([^/]+)$/);
    if (single && method === "PATCH") {
      const item = items.find((i) => i.id === single[1])!;
      if (patchError) {
        const failure = patchError;
        patchError = undefined;
        if (failure.code === "action_item.version_conflict") {
          Object.assign(item, { description: "Changed by someone else", version: item.version + 1 });
        }
        return json(route, failure.status, { error_code: failure.code, message: failure.message });
      }
      const { expected_version, ...changes } = body;
      if (expected_version !== item.version) {
        return json(route, 409, { error_code: "action_item.version_conflict", message: "stale" });
      }
      if (changes.status) item.status = changes.status;
      if (changes.status && changes.status !== "open") item.is_overdue = item.is_overdue && changes.status === "in_progress";
      if (changes.status === "cancelled") {
        item.cancelled_reason = changes.cancelled_reason;
        item.allowed_statuses = ["open"];
        item.can_edit = false;
      }
      if ("description" in changes) item.description = changes.description;
      if ("due_date" in changes) item.due_date = changes.due_date;
      if ("owner_user_id" in changes) {
        item.owner = { ...item.owner, user_id: changes.owner_user_id, display_name: changes.owner_user_id ? "Sam Sre" : null };
      }
      item.version += 1;
      return json(route, 200, view(item));
    }
    return json(route, 200, []);
  }

  return { handle, calls, items, recover: () => (listFails = false) };
}

async function openPostmortem(page: Page, options: Options = {}) {
  const backend = makeBackend(options);
  await page.addInitScript(() => localStorage.setItem("ekip.refresh_token", "rt1"));
  await page.route(`${API}/**`, backend.handle);
  await page.goto(`/incidents/${INCIDENT}?tab=postmortem`);
  await expect(page.getByText("Root cause")).toBeVisible();
  return backend;
}

const list = (page: Page) => page.getByRole("list", { name: "Tracked action items" });
const row = (page: Page, text: string) => list(page).getByRole("listitem").filter({ hasText: text });

test.describe("Prevention Ledger UI", () => {
  test("shows owners, due dates, statuses and what is overdue", async ({ page }) => {
    const backend = await openPostmortem(page);

    await expect(page.getByText("1 overdue")).toBeVisible();
    const open = row(page, "Validate promo configuration");
    await expect(open.getByText("Overdue", { exact: true })).toBeVisible();
    await expect(open.getByText("Olive Owner")).toBeVisible();
    await expect(open.getByText("Oct 1, 2026")).toBeVisible();
    await expect(open.getByRole("link", { name: "Ticket" })).toHaveAttribute("href", "https://tickets.example.test/OPS-1");

    const done = row(page, "Add checkout alert");
    await expect(done.getByText("Completed", { exact: true })).toBeVisible();
    await expect(done.getByText("Payments team")).toBeVisible();
    await expect(done.getByText("No due date")).toBeVisible();
    // no permission: no status control and no edit button
    await expect(done.getByRole("combobox")).toHaveCount(0);
    await expect(done.getByRole("button", { name: /^Edit/ })).toHaveCount(0);
    expect(backend.calls.find((c) => c.path === "/action-items")!.query).toContain(`postmortem_id=${PM}`);
  });

  test("updates a status with the version it was read at", async ({ page }) => {
    const backend = await openPostmortem(page);
    const select = page.getByLabel("Status of Validate promo configuration");
    await expect(select.locator("option")).toHaveText(["Open", "In progress", "Completed", "Cancelled"]);

    await select.selectOption("done");

    await expect(select).toHaveValue("done");
    await expect(page.getByText("1 overdue")).toHaveCount(0);
    expect(backend.calls.find((c) => c.method === "PATCH")!.body).toEqual({ expected_version: 1, status: "done" });
  });

  test("cancelling asks for a reason and sends it", async ({ page }) => {
    const backend = await openPostmortem(page);
    await page.getByLabel("Status of Validate promo configuration").selectOption("cancelled");

    const dialog = page.getByRole("dialog");
    const confirm = dialog.getByRole("button", { name: "Cancel item" });
    await expect(confirm).toBeDisabled();
    expect(backend.calls.some((c) => c.method === "PATCH")).toBe(false);
    await dialog.getByRole("textbox").fill("Superseded by OPS-9");
    await confirm.click();

    await expect(dialog).toBeHidden();
    await expect(row(page, "Validate promo configuration").getByText("Cancelled: Superseded by OPS-9")).toBeVisible();
    expect(backend.calls.find((c) => c.method === "PATCH")!.body).toEqual({
      expected_version: 1,
      status: "cancelled",
      cancelled_reason: "Superseded by OPS-9",
    });
  });

  test("edits owner and due date, sending only what changed", async ({ page }) => {
    const backend = await openPostmortem(page);
    await page.getByRole("button", { name: "Edit Validate promo configuration" }).click();
    const dialog = page.getByRole("dialog");
    const owner = dialog.getByLabel("Owner", { exact: true });
    await expect(owner.locator("option")).toHaveText(["Unassigned", "Olive Owner", "Sam Sre"]); // no deactivated member
    await owner.selectOption("u-sam");
    await dialog.getByLabel("Due date").fill("2027-02-03");
    await dialog.getByRole("button", { name: "Save" }).click();

    await expect(dialog).toBeHidden();
    await expect(row(page, "Validate promo configuration").getByText("Sam Sre")).toBeVisible();
    await expect(row(page, "Validate promo configuration").getByText("Feb 3, 2027")).toBeVisible();
    expect(backend.calls.find((c) => c.method === "PATCH")!.body).toEqual({
      expected_version: 1,
      owner_user_id: "u-sam",
      due_date: "2027-02-03",
    });
  });

  test("a non-https ticket link cannot be saved", async ({ page }) => {
    await openPostmortem(page);
    await page.getByRole("button", { name: "Edit Validate promo configuration" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Ticket link (https)").fill("http://tickets.example.test/2");
    await expect(dialog.getByRole("alert")).toContainText("https://");
    await expect(dialog.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  test("adds an action item to an approved postmortem", async ({ page }) => {
    const backend = await openPostmortem(page);
    await page.getByRole("button", { name: "Add action item" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.getByRole("button", { name: "Save" })).toBeDisabled();
    await dialog.getByLabel("Description").fill("Document the rollback");
    await dialog.getByRole("button", { name: "Save" }).click();

    await expect(row(page, "Document the rollback")).toBeVisible();
    const post = backend.calls.find((c) => c.method === "POST" && c.path.endsWith("/action-items"))!;
    expect(post.body).toMatchObject({ description: "Document the rollback", owner_user_id: null, due_date: null });
  });

  test("someone without write permission gets no add button", async ({ page }) => {
    await openPostmortem(page, { canCreate: false });
    await expect(list(page)).toBeVisible();
    await expect(page.getByRole("button", { name: "Add action item" })).toHaveCount(0);
  });

  test("shows an item's history", async ({ page }) => {
    await openPostmortem(page);
    await page.getByRole("button", { name: "History of Validate promo configuration" }).click();
    const panel = page.getByRole("dialog", { name: "Action item history" });
    await expect(panel.getByText("Status changed")).toBeVisible();
    await expect(panel.getByText("Rita Reviewer")).toBeVisible();
    await expect(panel.getByText("status: Open → In progress")).toBeVisible();
  });

  test("a rejected status change is explained and the server's value is shown", async ({ page }) => {
    await openPostmortem(page, { patchError: { status: 403, code: "permission_denied", message: "no" } });
    const select = page.getByLabel("Status of Validate promo configuration");
    await select.selectOption("done");
    await expect(page.getByRole("alert")).toContainText("don't have permission");
    await expect(select).toHaveValue("open");
  });

  test("a version conflict reloads the item and says so", async ({ page }) => {
    await openPostmortem(page, { patchError: { status: 409, code: "action_item.version_conflict", message: "stale" } });
    await page.getByRole("button", { name: "Edit Validate promo configuration" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Description").fill("My wording");
    await dialog.getByRole("button", { name: "Save" }).click();

    await expect(dialog.getByRole("alert")).toContainText("Someone else changed this item");
    await expect(dialog.getByRole("button", { name: "Save" })).toBeDisabled();
    await dialog.getByRole("button", { name: "Close", exact: true }).click();
    await expect(row(page, "Changed by someone else")).toBeVisible();
  });

  test("a failed load can be retried and still shows the postmortem's items", async ({ page }) => {
    const backend = await openPostmortem(page, { listFails: true });
    await expect(page.getByRole("alert")).toContainText("Failed to load action-item tracking", { timeout: 20_000 });
    await expect(page.getByText("Validate promo configuration")).toBeVisible();
    backend.recover();
    await page.getByRole("button", { name: "Retry" }).click();
    await expect(list(page)).toBeVisible();
  });

  test("with the ledger switched off the postmortem looks as before", async ({ page }) => {
    await openPostmortem(page, { enabled: false });
    await expect(page.getByText("Validate promo configuration")).toBeVisible();
    await expect(list(page)).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Add action item" })).toHaveCount(0);
  });

  test("a draft is edited in the postmortem and keeps item ids and the legacy owner", async ({ page }) => {
    const backend = await openPostmortem(page, { postmortemStatus: "draft" });
    await expect(page.getByLabel("Action item status").locator("option")).toHaveText(["Open", "In progress", "Completed"]);
    await expect(page.getByText("Owner note: Legacy owner")).toBeVisible();
    await page.getByLabel("Action item owner").selectOption("u-sam");
    await page.getByLabel("Action item due date").fill("2027-03-04");
    await page.getByRole("button", { name: "Save changes" }).click();

    await expect.poll(() => backend.calls.some((c) => c.method === "PATCH")).toBe(true);
    const patch = backend.calls.find((c) => c.method === "PATCH")!;
    expect(patch.body.action_items![0]).toMatchObject({
      id: "i-1",
      owner: "Legacy owner",
      owner_user_id: "u-sam",
      due_date: "2027-03-04",
    });
    expect(backend.calls.some((c) => c.path === "/action-items")).toBe(false);
  });
});
