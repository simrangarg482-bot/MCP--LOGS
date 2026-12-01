import { expect, test } from "@playwright/test";
import { keysToSnakeCase } from "../src/api/caseConversion";
import {
  ACTION_ITEM_STATUS_LABELS,
  actionItemErrorMessage,
  buildPatch,
  eventLines,
  formFromItem,
  formatDueDate,
  ownerText,
  safeTicketUrl,
  ticketUrlError,
} from "../src/utils/actionItems";
import type { TrackedActionItem } from "../src/types/actionItem";

// Pure-logic unit tests (no browser, no backend). They run with the same `playwright test` command.

const item: TrackedActionItem = {
  id: "i1",
  organizationId: "o",
  projectId: "p",
  incidentId: "inc",
  postmortemId: "pm",
  description: "Validate config",
  status: "open",
  owner: { userId: "u1", displayName: "Olive", label: null, active: true },
  dueDate: "2027-01-15",
  isOverdue: false,
  externalTicketUrl: null,
  completedAt: null,
  cancelledReason: null,
  tracked: true,
  version: 4,
  createdAt: "2026-01-01T00:00:00Z",
  updatedAt: "2026-01-01T00:00:00Z",
  allowedStatuses: ["done"],
  canEdit: true,
};

test("the stored value done is shown as Completed", () => {
  expect(ACTION_ITEM_STATUS_LABELS.done).toBe("Completed");
});

test("a due date is the same calendar day in every time zone", () => {
  expect(formatDueDate("2027-01-15")).toBe("Jan 15, 2027");
});

test("owner text covers unassigned, free text, inactive and unknown people", () => {
  expect(ownerText(item)).toBe("Olive");
  expect(ownerText({ ...item, owner: { userId: null, displayName: null, label: null, active: true } })).toBe("Unassigned");
  expect(ownerText({ ...item, owner: { userId: null, displayName: null, label: "Payments", active: true } })).toBe("Payments");
  expect(ownerText({ ...item, owner: { ...item.owner, active: false } })).toBe("Olive (inactive)");
  expect(ownerText({ ...item, owner: { ...item.owner, displayName: null, active: false } })).toBe("Former member (inactive)");
});

test("only https ticket links are ever rendered or accepted", () => {
  expect(safeTicketUrl("https://t.test/1")).toBe("https://t.test/1");
  for (const bad of ["javascript:alert(1)", "http://t.test", "data:text/html,x", "", null]) {
    expect(safeTicketUrl(bad)).toBeNull();
  }
  expect(ticketUrlError("")).toBeNull();
  expect(ticketUrlError("ftp://x")).toContain("https://");
});

test("a patch contains only what changed, plus the version", () => {
  expect(buildPatch(item, formFromItem(item))).toEqual({ expectedVersion: 4 });
  const form = { ...formFromItem(item), dueDate: "", ownerUserId: "", description: "  Validate keys " };
  const patch = buildPatch(item, form);
  expect(patch).toEqual({ expectedVersion: 4, description: "Validate keys", ownerUserId: null, dueDate: null });
  expect(keysToSnakeCase(patch)).toEqual({
    expected_version: 4,
    description: "Validate keys",
    owner_user_id: null,
    due_date: null,
  });
});

test("errors are explained without leaking server internals", () => {
  expect(actionItemErrorMessage({ status: 409, errorCode: "action_item.version_conflict", message: "x" })).toContain("Someone else changed");
  expect(actionItemErrorMessage({ status: 403, message: "x" })).toContain("permission");
  expect(actionItemErrorMessage({ status: 400, message: "The owner must be an active member." })).toBe("The owner must be an active member.");
  expect(actionItemErrorMessage({ status: 500, message: "Traceback: secret" })).toBe("Something went wrong. Please try again.");
});

test("history lines read naturally and hide owner ids", () => {
  const lines = eventLines({
    id: "e",
    eventType: "cancelled",
    actor: "user:u",
    actorName: "Rita",
    occurredAt: "2026-01-01T00:00:00Z",
    changes: {
      status: { from: "done", to: "cancelled" },
      cancelledReason: { from: null, to: "Superseded" },
      ownerUserId: { from: null, to: "uuid" },
    },
  });
  expect(lines).toEqual(["status: Completed → Cancelled", "cancellation reason: none → Superseded", "owner assigned"]);
});
