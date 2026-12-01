import { apiRequest, mockDelay } from "./client";
import { USE_MOCK_DATA } from "./config";
import type { ProjectAccessRequest, ProjectMemberAccess } from "@/types/roles";
import { mockRoles } from "@/mocks/data/roles";
import { mockUsers } from "@/mocks/data/tenancy";

const base = (organizationId: string, projectId: string) =>
  `/organizations/${organizationId}/projects/${projectId}/members`;

/** Only used by the mock data layer. */
const mockOverrides = new Map<string, string[]>();

function mockView(projectId: string, userId: string): ProjectMemberAccess {
  const user = mockUsers.find((u) => u.id === userId)!;
  const codesOf = (ids: string[]) => [
    ...new Set(mockRoles.filter((r) => ids.includes(r.id)).flatMap((r) => r.permissions)),
  ];
  const organization = codesOf(user.roleIds ?? []);
  const roleIds = mockOverrides.get(`${projectId}:${userId}`) ?? [];
  const effective = roleIds.length ? codesOf(roleIds) : organization;
  return {
    userId,
    displayName: user.name,
    email: user.email,
    isActive: user.status === "active",
    hasOverride: roleIds.length > 0,
    roleIds,
    roles: mockRoles.filter((r) => roleIds.includes(r.id)).map((r) => r.name),
    organizationPermissions: organization,
    effectivePermissions: effective,
    blocked: roleIds.length > 0 && effective.length === 0,
  };
}

/** `GET /organizations/{id}/projects/{projectId}/members` (`tenancy:manage`):
 * every organization member with their access to the project. */
export async function listProjectAccess(organizationId: string, projectId: string): Promise<ProjectMemberAccess[]> {
  if (USE_MOCK_DATA) {
    return mockDelay(mockUsers.map((u) => mockView(projectId, u.id)), 200);
  }
  return apiRequest<ProjectMemberAccess[]>(base(organizationId, projectId));
}

/** `PUT .../members/{userId}/roles` -- add, change or block. */
export async function setProjectAccess(
  organizationId: string,
  projectId: string,
  userId: string,
  data: ProjectAccessRequest,
): Promise<ProjectMemberAccess> {
  if (USE_MOCK_DATA) {
    let roleIds = data.roleIds ?? [];
    if (data.denyAll) {
      let block = mockRoles.find((r) => r.name === "project-no-access");
      if (!block) {
        block = { id: "role-block", name: "project-no-access", description: null, isBuiltin: false, permissions: [], memberCount: 0 };
        mockRoles.push(block);
      }
      roleIds = [block.id];
    }
    mockOverrides.set(`${projectId}:${userId}`, roleIds);
    return mockDelay(mockView(projectId, userId), 250);
  }
  return apiRequest<ProjectMemberAccess>(`${base(organizationId, projectId)}/${userId}/roles`, {
    method: "PUT",
    body: data,
  });
}

/** `DELETE .../members/{userId}/roles` -- the organization permissions apply
 * again; `confirmWidening` is required when that gives something back. */
export async function removeProjectAccess(
  organizationId: string,
  projectId: string,
  userId: string,
  expectedRoleIds: string[],
  confirmWidening: boolean,
): Promise<ProjectMemberAccess> {
  if (USE_MOCK_DATA) {
    mockOverrides.delete(`${projectId}:${userId}`);
    return mockDelay(mockView(projectId, userId), 250);
  }
  const query = new URLSearchParams();
  expectedRoleIds.forEach((id) => query.append("expected_role_ids", id));
  if (confirmWidening) query.set("confirm_widening", "true");
  return apiRequest<ProjectMemberAccess>(`${base(organizationId, projectId)}/${userId}/roles?${query}`, {
    method: "DELETE",
  });
}
