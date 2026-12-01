import { expect, test, type APIRequestContext, type Browser, type Page } from "@playwright/test";
import { apiLogin, decodeOrganizationId, loginViaUI, API_BASE_URL } from "./fixtures/actions";

/**
 * Project access against a REAL backend and database (no `page.route` fakes):
 * what an administrator does on the page, and what the affected member can then
 * see in their own browser.
 *
 * Needs a running API (E2E_API_BASE_URL) and the dev server, with a freshly
 * seeded database: one organization with projects General (default), Payments
 * and Search; roles member, incidents-only and project-reviewer; users
 * admin@ui.example.com and member@ui.example.com; one incident and one document
 * per restricted project. Runs only when E2E_REAL_ACCESS=1, and the tests build
 * on each other, so run the whole file against a new database.
 */

const PASSWORD = "E2eTest123!";
const ADMIN = "admin@ui.example.com";
const MEMBER = "member@ui.example.com";
const INCIDENT = "PAYMENTS-SECRET-INCIDENT";
const DOCUMENT = "PAYMENTS-SECRET-DOC";

test.describe.configure({ mode: "serial" });
test.skip(process.env.E2E_REAL_ACCESS !== "1", "needs the seeded real backend (E2E_REAL_ACCESS=1)");

let admin: Page;
let member: Page;

async function signedIn(browser: Browser, email: string): Promise<Page> {
  const page = await (await browser.newContext()).newPage();
  await loginViaUI(page, email, PASSWORD);
  return page;
}

test.beforeAll(async ({ browser }) => {
  admin = await signedIn(browser, ADMIN);
  member = await signedIn(browser, MEMBER);
});

const members = () => admin.getByRole("region", { name: "Project members" });
const inherited = () => admin.getByRole("region", { name: "Inherited access" });
const mina = (region = members()) => region.getByRole("row", { name: /Mina Member/ });
const nav = (page: Page, name: string) => page.getByRole("navigation", { name: "Primary navigation" }).getByRole("link", { name, exact: true });

async function openAccess(project: string) {
  await admin.goto("/settings/project-access");
  await admin.getByLabel("Project", { exact: true }).selectOption({ label: project });
  await expect(admin.getByRole("region", { name: "Project members" })).toBeVisible();
}

/** Block Mina on the open project through the dialog. */
async function block() {
  const row = (await mina().count()) ? mina() : mina(inherited());
  await row.getByRole("button", { name: /Edit|Set project access/ }).click();
  const dialog = admin.getByRole("dialog");
  await dialog.getByLabel("Block all access to this project").check();
  await dialog.getByRole("checkbox", { name: /loses access/ }).check();
  await dialog.getByRole("button", { name: "Block access" }).click();
  await expect(dialog).toBeHidden();
  await expect(mina().getByText("Blocked", { exact: true })).toBeVisible();
}

async function removeOverride() {
  await mina().getByRole("button", { name: "Remove", exact: true }).click();
  const dialog = admin.getByRole("dialog");
  await dialog.getByRole("button", { name: /Remove (from project|and restore access)/ }).click();
  await expect(dialog).toBeHidden();
  await expect(mina(inherited())).toBeVisible();
}

async function memberStatus(request: APIRequestContext, path: string): Promise<number> {
  const token = await apiLogin(request, MEMBER, PASSWORD);
  return (await request.get(`${API_BASE_URL}${path}`, { headers: { Authorization: `Bearer ${token}` } })).status();
}

async function paymentsIds(request: APIRequestContext) {
  const token = await apiLogin(request, ADMIN, PASSWORD);
  const headers = { Authorization: `Bearer ${token}` };
  const incidents = await (await request.get(`${API_BASE_URL}/incidents?limit=50`, { headers })).json();
  const documents = await (await request.get(`${API_BASE_URL}/knowledge?limit=50`, { headers })).json();
  return {
    incident: incidents.find((i: { title: string }) => i.title === INCIDENT).id as string,
    document: documents.find((d: { title: string }) => d.title === DOCUMENT).id as string,
    organization: decodeOrganizationId(token),
    headers,
  };
}

test("lists projects and members from the real backend", async () => {
  await openAccess("Payments");
  const options = await admin.getByLabel("Project", { exact: true }).locator("option").allTextContents();
  expect(options.sort()).toEqual(["General (default)", "Payments", "Search"]);
  await expect(mina(inherited()).getByText("Inherited from organization")).toBeVisible();
  await expect(mina(inherited()).getByText("View knowledge")).toBeVisible();
  await expect(members().getByText("No project members")).toBeVisible();
});

test("adds a member with narrower roles, which the server then applies", async ({ request }) => {
  const ids = await paymentsIds(request);
  expect(await memberStatus(request, `/knowledge/${ids.document}`)).toBe(200);
  await openAccess("Payments");
  await admin.getByRole("button", { name: "Add member" }).click();
  const dialog = admin.getByRole("dialog");
  const memberId = await dialog.getByLabel("Member", { exact: true }).locator("option", { hasText: "Mina Member" }).getAttribute("value");
  await dialog.getByLabel("Member", { exact: true }).selectOption(memberId!);
  await dialog.getByLabel("incidents-only").check();
  await expect(dialog.getByTestId("access-lost")).toContainText("View knowledge");
  await expect(dialog.getByRole("button", { name: "Save access" })).toBeDisabled();
  await dialog.getByRole("checkbox", { name: /loses access/ }).check();
  await dialog.getByRole("button", { name: "Save access" }).click();
  await expect(dialog).toBeHidden();

  await admin.reload();
  await admin.getByLabel("Project", { exact: true }).selectOption({ label: "Payments" });
  await expect(mina().getByText("incidents-only")).toBeVisible();
  expect(await memberStatus(request, `/knowledge/${ids.document}`)).toBe(404);
  expect(await memberStatus(request, `/incidents/${ids.incident}`)).toBe(200);
});

test("changes the member's project permissions", async ({ request }) => {
  const ids = await paymentsIds(request);
  await openAccess("Payments");
  await mina().getByRole("button", { name: "Edit" }).click();
  const dialog = admin.getByRole("dialog");
  await dialog.getByLabel("project-reviewer").check();
  await dialog.getByLabel("incidents-only").uncheck();
  await dialog.getByRole("button", { name: "Save access" }).click();
  await expect(dialog).toBeHidden();
  await expect(mina().getByText("Review knowledge")).toBeVisible();
  expect(await memberStatus(request, `/knowledge/${ids.document}`)).toBe(200);
});

test("blocking removes restricted data from the member's open session", async ({ request }) => {
  const ids = await paymentsIds(request);
  await openAccess("Payments");
  await removeOverride();

  // the member reads the incident and its timeline, filling their browser cache
  await member.goto("/incidents");
  await member.getByText(INCIDENT).first().click();
  await expect(member.getByText(`${INCIDENT}-NOTE`)).toBeVisible();
  await nav(member, "Knowledge").click();
  await expect(member.getByText(DOCUMENT)).toBeVisible();

  await block();
  expect(await memberStatus(request, `/incidents/${ids.incident}`)).toBe(403);

  // in-app navigation, no reload, well inside the 30 second cache lifetime
  await nav(member, "Incidents").click();
  await expect(member.getByText("SEARCH-OPEN-INCIDENT")).toBeVisible();
  await expect(member.getByText(INCIDENT)).toHaveCount(0);
  await member.goBack();
  await member.goBack();
  await expect(member).toHaveURL(new RegExp(ids.incident));
  await expect(member.getByText(`${INCIDENT}-NOTE`)).toHaveCount(0);
  await expect(member.getByRole("heading", { name: INCIDENT })).toHaveCount(0);
  await nav(member, "Knowledge").click();
  await expect(member.getByText(DOCUMENT)).toHaveCount(0);

  await member.reload();
  await expect(member.getByText(DOCUMENT)).toHaveCount(0);
});

test("lifting the block needs the confirmation, and cancel changes nothing", async ({ request }) => {
  const ids = await paymentsIds(request);
  await openAccess("Payments");
  await mina().getByRole("button", { name: "Remove", exact: true }).click();
  const dialog = admin.getByRole("dialog");
  await expect(dialog).toContainText("This lifts the block");
  await dialog.getByRole("button", { name: "Cancel" }).click();
  expect(await memberStatus(request, `/incidents/${ids.incident}`)).toBe(403);

  await mina().getByRole("button", { name: "Edit" }).click();
  const editor = admin.getByRole("dialog");
  await editor.getByLabel("Use project roles").check();
  await editor.getByLabel("project-no-access").uncheck();
  await editor.getByLabel("incidents-only").check();
  await expect(editor.getByRole("button", { name: "Save access" })).toBeDisabled();
  await editor.getByRole("checkbox", { name: /lift the block/ }).check();
  await editor.getByRole("button", { name: "Save access" }).click();
  await expect(editor).toBeHidden();
  expect(await memberStatus(request, `/incidents/${ids.incident}`)).toBe(200);
});

test("removing a membership restores organization access", async ({ request }) => {
  const ids = await paymentsIds(request);
  await openAccess("Payments");
  await removeOverride();
  expect(await memberStatus(request, `/knowledge/${ids.document}`)).toBe(200);
  await member.goto("/knowledge");
  await expect(member.getByText(DOCUMENT)).toBeVisible();
});

test("a stale edit is refused by the server and explained", async ({ request }) => {
  const ids = await paymentsIds(request);
  await openAccess("Payments");
  await mina(inherited()).getByRole("button", { name: "Set project access" }).click();
  const dialog = admin.getByRole("dialog");
  await dialog.getByLabel("incidents-only").check();
  await dialog.getByRole("checkbox", { name: /loses access/ }).check();

  // somebody else blocks the member while this dialog is open
  const rows = await (await request.get(
    `${API_BASE_URL}/organizations/${ids.organization}/projects`, { headers: ids.headers })).json();
  const project = rows.find((p: { name: string }) => p.name === "Payments").id;
  const list = await (await request.get(
    `${API_BASE_URL}/organizations/${ids.organization}/projects/${project}/members`, { headers: ids.headers })).json();
  const target = list.find((m: { display_name: string }) => m.display_name === "Mina Member").user_id;
  const changed = await request.put(
    `${API_BASE_URL}/organizations/${ids.organization}/projects/${project}/members/${target}/roles`,
    { headers: ids.headers, data: { deny_all: true, expected_role_ids: [] } });
  expect(changed.status()).toBe(200);

  await dialog.getByRole("button", { name: "Save access" }).click();
  await expect(dialog.getByRole("alert")).toContainText("changed while you were editing");
  await dialog.getByRole("button", { name: "Cancel" }).click();
  // the page refetched and shows the other administrator's block
  await expect(mina().getByText("Blocked", { exact: true })).toBeVisible();
  expect(await memberStatus(request, `/incidents/${ids.incident}`)).toBe(403);
  await removeOverride();
});

test("switching projects shows only that project's overrides", async () => {
  await openAccess("Payments");
  await block();
  await admin.getByLabel("Project", { exact: true }).selectOption({ label: "Search" });
  await expect(mina(inherited())).toBeVisible();
  await expect(members().getByText("Blocked", { exact: true })).toHaveCount(0);
  await admin.getByLabel("Project", { exact: true }).selectOption({ label: "Payments" });
  await expect(mina().getByText("Blocked", { exact: true })).toBeVisible();
  await removeOverride();
});

test("navigation follows a project reviewer grant and its removal", async () => {
  // organization-wide the member does not review anything
  await member.goto("/knowledge");
  await expect(nav(member, "Knowledge Review")).toHaveCount(0);

  await openAccess("Search");
  await mina(inherited()).getByRole("button", { name: "Set project access" }).click();
  const dialog = admin.getByRole("dialog");
  await dialog.getByLabel("project-reviewer").check();
  await dialog.getByRole("button", { name: "Save access" }).click();
  await expect(dialog).toBeHidden();

  await member.reload();
  await nav(member, "Knowledge Review").click();
  await expect(member.getByText("SEARCH-PROPOSAL")).toBeVisible();

  await removeOverride();
  await member.reload();
  await expect(nav(member, "Knowledge Review")).toHaveCount(0);
  await expect(member.getByText("SEARCH-PROPOSAL")).toHaveCount(0);
});

test("an administrator who restricts themselves loses cached data at once", async () => {
  await admin.goto("/incidents");
  await admin.getByText(INCIDENT).first().click();
  await expect(admin.getByText(`${INCIDENT}-NOTE`)).toBeVisible();
  // reach the access page without a reload, so the cache survives
  await nav(admin, "Settings").click();
  await admin.getByRole("link", { name: "Project Access" }).click();
  await admin.getByLabel("Project", { exact: true }).selectOption({ label: "Payments" });
  await inherited().getByRole("row", { name: /Ada Admin/ }).getByRole("button", { name: "Set project access" }).click();
  const dialog = admin.getByRole("dialog");
  await dialog.getByLabel("Block all access to this project").check();
  await dialog.getByRole("checkbox", { name: /loses access/ }).check();
  await dialog.getByRole("button", { name: "Block access" }).click();
  await expect(dialog).toBeHidden();

  await nav(admin, "Incidents").click();
  await expect(admin.getByText("SEARCH-OPEN-INCIDENT")).toBeVisible();
  await expect(admin.getByText(INCIDENT)).toHaveCount(0);
  // and they cannot lift their own block
  await nav(admin, "Settings").click();
  await admin.getByRole("link", { name: "Project Access" }).click();
  await admin.getByLabel("Project", { exact: true }).selectOption({ label: "Payments" });
  await members().getByRole("row", { name: /Ada Admin/ }).getByRole("button", { name: "Remove", exact: true }).click();
  await expect(admin.getByRole("dialog").getByRole("button", { name: "Remove and restore access" })).toBeDisabled();
});
