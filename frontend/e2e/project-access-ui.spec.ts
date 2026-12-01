import { expect, test, type Page, type Route } from "@playwright/test";

/**
 * UI tests for Settings -> Project Access and the project-reviewer navigation.
 *
 * Self-contained like `roles-ui.spec.ts`: a small fake answers every backend
 * call, so only the Vite dev server is needed, started with
 * `VITE_USE_MOCK_DATA=false VITE_API_BASE_URL=http://127.0.0.1:8010`.
 * It checks what the UI does with the API contract. The rules themselves are
 * enforced and tested server-side in
 * `tests/security/test_project_access_postgres.py`.
 */

const API = process.env.E2E_API_BASE_URL ?? "http://127.0.0.1:8010";
const ORG = "11111111-1111-4111-8111-111111111111";
const ME = "22222222-2222-4222-8222-222222222222";
const DEFAULT = "aaaaaaaa-0000-4000-8000-000000000000";
const PAY = "aaaaaaaa-0000-4000-8000-000000000001";

const CATALOG = [
  ["incident:read", "View incidents"],
  ["incident:write", "Create and edit incidents"],
  ["knowledge:read", "View knowledge"],
  ["knowledge:review", "Review knowledge"],
  ["observability:read", "View observability"],
  ["tenancy:manage", "Manage organization"],
].map(([code, label]) => ({ code, label, description: `${label}.`, group: "G" }));
const ALL = CATALOG.map((p) => p.code);

const ROLES = [
  { id: "r-viewer", name: "viewer", permissions: ["incident:read", "knowledge:read"] },
  { id: "r-incidents", name: "incidents-only", permissions: ["incident:read"] },
  { id: "r-writer", name: "writer", permissions: ["incident:read", "incident:write"] },
  { id: "r-block", name: "project-no-access", permissions: [] as string[] },
].map((r) => ({ ...r, description: null, is_builtin: false, member_count: 0, project_membership_count: 0 }));

const PEOPLE = [
  { id: ME, name: "Me Admin", organization: ALL },
  { id: "u-bob", name: "Bob Engineer", organization: ["incident:read", "knowledge:read"] },
  { id: "u-cara", name: "Cara Blocked", organization: ["incident:read", "knowledge:read"] },
];

interface Options {
  permissions?: string[];
  projectPermissions?: Array<{ project_id: string; permissions: string[] }>;
  overrides?: Record<string, string[]>;
}

function makeBackend(options: Options) {
  const permissions = options.permissions ?? ALL;
  const overrides: Record<string, string[]> = { [`${PAY}:u-cara`]: ["r-block"], ...options.overrides };
  const calls: Array<{ method: string; path: string; query: string; body: unknown }> = [];
  const state = { failList: false, conflict: false };
  const codes = (ids: string[]) => [...new Set(ROLES.filter((r) => ids.includes(r.id)).flatMap((r) => r.permissions))].sort();

  function view(project: string, userId: string) {
    const person = PEOPLE.find((p) => p.id === userId)!;
    const ids = overrides[`${project}:${userId}`] ?? [];
    const effective = ids.length ? codes(ids) : person.organization;
    return {
      user_id: userId,
      display_name: person.name,
      email: `${userId}@example.com`,
      is_active: true,
      has_override: ids.length > 0,
      role_ids: ids,
      roles: ROLES.filter((r) => ids.includes(r.id)).map((r) => r.name),
      organization_permissions: person.organization,
      effective_permissions: effective,
      blocked: ids.length > 0 && effective.length === 0,
    };
  }

  const cors = { "access-control-allow-origin": "*" };
  const json = (route: Route, status: number, body: unknown) =>
    route.fulfill({ status, contentType: "application/json", headers: cors, body: JSON.stringify(body) });

  async function handle(route: Route) {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname;
    const method = req.method();
    if (method === "OPTIONS") {
      return route.fulfill({
        status: 204,
        headers: { ...cors, "access-control-allow-headers": "*", "access-control-allow-methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS" },
      });
    }
    const body = req.postData() ? JSON.parse(req.postData()!) : undefined;
    calls.push({ method, path, query: url.search, body });

    if (path === "/auth/refresh") {
      const claims = Buffer.from(JSON.stringify({ sub: ME, organization_id: ORG, exp: 4102444800 })).toString("base64url");
      return json(route, 200, { access_token: `h.${claims}.s`, refresh_token: "rt2", token_type: "bearer", expires_in: 3600 });
    }
    if (path === "/auth/me") {
      return json(route, 200, {
        id: ME, email: "me@example.com", display_name: "Me Admin", is_active: true, roles: ["admin"],
        permissions, project_permissions: options.projectPermissions ?? [],
      });
    }
    if (path === "/auth/organizations") return json(route, 200, { organizations: [{ id: ORG, name: "Acme", slug: "acme" }] });
    if (path === "/organizations") return json(route, 200, [{ id: ORG, name: "Acme", slug: "acme" }]);
    if (path === `/organizations/${ORG}/projects`) {
      return json(route, 200, [
        { id: PAY, organization_id: ORG, name: "Payments", is_default: false, created_at: "2026-01-01T00:00:00Z" },
        { id: DEFAULT, organization_id: ORG, name: "General", is_default: true, created_at: "2026-01-01T00:00:00Z" },
      ]);
    }
    if (path === `/organizations/${ORG}/permissions`) return json(route, 200, CATALOG);
    if (path === `/organizations/${ORG}/roles`) return json(route, 200, ROLES);

    const list = path.match(new RegExp(`^/organizations/${ORG}/projects/([^/]+)/members$`));
    if (list) {
      if (state.failList) return json(route, 500, { error_code: "internal", message: "Server unavailable.", detail: {} });
      return json(route, 200, PEOPLE.map((p) => view(list[1], p.id)));
    }
    const one = path.match(new RegExp(`^/organizations/${ORG}/projects/([^/]+)/members/([^/]+)/roles$`));
    if (one) {
      const [, project, userId] = one;
      if (state.conflict) {
        return json(route, 409, { error_code: "project_access.changed", message: "changed", detail: {} });
      }
      if (method === "PUT") {
        overrides[`${project}:${userId}`] = body.deny_all ? ["r-block"] : body.role_ids;
        return json(route, 200, view(project, userId));
      }
      if (method === "DELETE") {
        delete overrides[`${project}:${userId}`];
        return json(route, 200, view(project, userId));
      }
    }
    return json(route, 200, []);
  }

  return { handle, calls, state };
}

async function open(page: Page, options: Options = {}, path = "/settings/project-access") {
  const backend = makeBackend(options);
  await page.addInitScript(() => localStorage.setItem("ekip.refresh_token", "rt1"));
  await page.route(`${API}/**`, backend.handle);
  await page.goto(path);
  return backend;
}

const members = (page: Page) => page.getByRole("region", { name: "Project members" });
const inherited = (page: Page) => page.getByRole("region", { name: "Inherited access" });
const writes = (backend: ReturnType<typeof makeBackend>) => backend.calls.filter((c) => c.method === "PUT" || c.method === "DELETE");

async function chooseProject(page: Page, name: string) {
  await page.getByLabel("Project", { exact: true }).selectOption({ label: name });
}

test.describe("Project access UI", () => {
  test("separates project overrides from inherited access", async ({ page }) => {
    await open(page);
    await chooseProject(page, "Payments");

    await expect(page.getByRole("link", { name: "Project Access" })).toBeVisible();
    const cara = members(page).getByRole("row", { name: /Cara Blocked/ });
    await expect(cara.getByText("Blocked", { exact: true })).toBeVisible();
    await expect(cara.getByText("No access")).toBeVisible();
    const bob = inherited(page).getByRole("row", { name: /Bob Engineer/ });
    await expect(bob.getByText("Inherited from organization")).toBeVisible();
    await expect(bob.getByText("View knowledge")).toBeVisible();
    await expect(members(page).getByRole("row", { name: /Bob Engineer/ })).toHaveCount(0);
  });

  test("warns about the default project", async ({ page }) => {
    await open(page);
    await chooseProject(page, "General (default)");
    await expect(page.getByText("organization-wide connectors")).toBeVisible();
    await expect(members(page).getByText("No project members")).toBeVisible();
    await chooseProject(page, "Payments");
    await expect(page.getByText("organization-wide connectors")).toHaveCount(0);
  });

  test("adds a member, showing and confirming what they lose", async ({ page }) => {
    const backend = await open(page);
    await chooseProject(page, "Payments");
    await page.getByRole("button", { name: "Add member" }).click();
    const dialog = page.getByRole("dialog");
    const save = dialog.getByRole("button", { name: "Save access" });
    await expect(save).toBeDisabled();

    await dialog.getByLabel("Member", { exact: true }).selectOption("u-bob");
    // the block role is offered only through the explicit choice
    await expect(dialog.getByLabel("project-no-access")).toHaveCount(0);
    await dialog.getByLabel("incidents-only").check();
    await expect(dialog.getByTestId("access-lost")).toContainText("View knowledge");
    await expect(dialog.getByTestId("access-gained")).toHaveCount(0);
    await expect(save).toBeDisabled();
    await dialog.getByRole("checkbox", { name: /loses access/ }).check();
    await save.click();

    await expect(dialog).toBeHidden();
    await expect(members(page).getByRole("row", { name: /Bob Engineer/ }).getByText("incidents-only")).toBeVisible();
    expect(writes(backend)).toHaveLength(1);
    expect(writes(backend)[0].body).toEqual({ role_ids: ["r-incidents"], expected_role_ids: [], confirm_widening: false });
  });

  test("blocking needs confirmation and sends an explicit deny-all", async ({ page }) => {
    const backend = await open(page);
    await chooseProject(page, "Payments");
    await inherited(page).getByRole("row", { name: /Bob Engineer/ }).getByRole("button", { name: "Set project access" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Block all access to this project").check();
    await expect(dialog.getByTestId("access-change")).toContainText("no access to this project");
    const block = dialog.getByRole("button", { name: "Block access" });
    await expect(block).toBeDisabled();
    await dialog.getByRole("checkbox", { name: /loses access/ }).check();
    await block.click();

    await expect(members(page).getByRole("row", { name: /Bob Engineer/ }).getByText("Blocked")).toBeVisible();
    expect(writes(backend)[0].body).toEqual({ deny_all: true, expected_role_ids: [], confirm_widening: false });
  });

  test("a blocked member's dialog opens blocked and lifting it must be confirmed", async ({ page }) => {
    const backend = await open(page);
    await chooseProject(page, "Payments");
    await members(page).getByRole("row", { name: /Cara Blocked/ }).getByRole("button", { name: "Edit" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.getByLabel("Block all access to this project")).toBeChecked();
    await expect(dialog.getByRole("button", { name: "Block access" })).toBeDisabled(); // unchanged

    await dialog.getByLabel("Use project roles").check();
    await expect(dialog.getByRole("button", { name: "Save access" })).toBeDisabled();
    await dialog.getByLabel("viewer").check();
    await dialog.getByLabel("project-no-access").uncheck();
    await expect(dialog.getByRole("button", { name: "Save access" })).toBeDisabled();
    await dialog.getByRole("checkbox", { name: /lift the block/ }).check();
    await dialog.getByRole("button", { name: "Save access" }).click();

    await expect(dialog).toBeHidden();
    expect(writes(backend)[0].body).toEqual({ role_ids: ["r-viewer"], expected_role_ids: ["r-block"], confirm_widening: true });
  });

  test("removing a block says it restores access, and cancel changes nothing", async ({ page }) => {
    const backend = await open(page);
    await chooseProject(page, "Payments");
    const remove = () => members(page).getByRole("row", { name: /Cara Blocked/ }).getByRole("button", { name: "Remove" }).click();
    await remove();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("This lifts the block");
    await expect(dialog.getByTestId("access-gained")).toContainText("View incidents");
    await dialog.getByRole("button", { name: "Cancel" }).click();
    expect(writes(backend)).toHaveLength(0);

    await remove();
    await page.getByRole("dialog").getByRole("button", { name: "Remove and restore access" }).click();
    await expect(inherited(page).getByRole("row", { name: /Cara Blocked/ })).toBeVisible();
    const query = new URLSearchParams(writes(backend)[0].query);
    expect(query.getAll("expected_role_ids")).toEqual(["r-block"]);
    expect(query.get("confirm_widening")).toBe("true");
  });

  test("removing an override that gives nothing back sends no confirmation flag", async ({ page }) => {
    const backend = await open(page, { overrides: { [`${PAY}:u-bob`]: ["r-writer", "r-viewer"] } });
    await chooseProject(page, "Payments");
    await members(page).getByRole("row", { name: /Bob Engineer/ }).getByRole("button", { name: "Remove" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.getByTestId("access-lost")).toContainText("Create and edit incidents");
    await dialog.getByRole("button", { name: "Remove from project" }).click();
    await expect(dialog).toBeHidden();
    expect(new URLSearchParams(writes(backend)[0].query).has("confirm_widening")).toBe(false);
  });

  test("an administrator blocked on the project cannot lift or grant there", async ({ page }) => {
    await open(page, { projectPermissions: [{ project_id: PAY, permissions: [] }] });
    await chooseProject(page, "Payments");
    await members(page).getByRole("row", { name: /Cara Blocked/ }).getByRole("button", { name: "Remove" }).click();
    await expect(page.getByRole("dialog").getByRole("button", { name: "Remove and restore access" })).toBeDisabled();
    await expect(page.getByRole("dialog").getByRole("alert")).toContainText("don't hold on this project");
    await page.getByRole("dialog").getByRole("button", { name: "Cancel" }).click();

    await page.getByRole("button", { name: "Add member" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Member", { exact: true }).selectOption("u-bob");
    await expect(dialog.getByLabel("viewer")).toBeDisabled();
    await expect(dialog.getByLabel("Block all access to this project")).toBeEnabled();
  });

  test("a stale edit shows the server's reason and keeps the dialog open", async ({ page }) => {
    const backend = await open(page);
    await chooseProject(page, "Payments");
    await members(page).getByRole("row", { name: /Cara Blocked/ }).getByRole("button", { name: "Remove" }).click();
    backend.state.conflict = true;
    await page.getByRole("dialog").getByRole("button", { name: "Remove and restore access" }).click();
    await expect(page.getByRole("dialog").getByRole("alert")).toContainText("changed while you were editing");
  });

  test("a failed load offers a retry", async ({ page }) => {
    const backend = makeBackend({});
    backend.state.failList = true;
    await page.addInitScript(() => localStorage.setItem("ekip.refresh_token", "rt1"));
    await page.route(`${API}/**`, backend.handle);
    await page.goto("/settings/project-access");
    await expect(page.getByText("Couldn't load project access")).toBeVisible({ timeout: 20_000 });
    backend.state.failList = false;
    await page.getByRole("button", { name: "Retry" }).click();
    await expect(page.getByRole("region", { name: "Project members" })).toBeVisible();
  });

  test("a non-administrator sees an explanation and sends no management request", async ({ page }) => {
    const backend = await open(page, { permissions: ["incident:read", "knowledge:review"] });
    await expect(page.getByText("Project access is managed by administrators")).toBeVisible();
    await expect(page.getByRole("link", { name: "Project Access" })).toHaveCount(0);
    expect(backend.calls.filter((c) => c.path.includes("/members"))).toHaveLength(0);
  });
});

test.describe("Project reviewer navigation", () => {
  test("a reviewer of one project can reach the review queue", async ({ page }) => {
    const backend = await open(
      page,
      { permissions: ["incident:read"], projectPermissions: [{ project_id: PAY, permissions: ["knowledge:review"] }] },
      "/knowledge",
    );
    await page.getByRole("link", { name: "Knowledge Review" }).click();
    await expect(page).toHaveURL(/\/knowledge\/review$/);
    await expect.poll(() => backend.calls.some((c) => c.path === "/knowledge/proposed")).toBe(true);
    await expect(page.getByRole("link", { name: "Knowledge Gaps" })).toHaveCount(0);
  });

  test("someone who reviews nowhere does not see it", async ({ page }) => {
    await open(page, { permissions: ["incident:read"] }, "/knowledge");
    await expect(page.getByRole("link", { name: "Incidents" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Knowledge Review" })).toHaveCount(0);
  });
});
