import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Ban, UserPlus } from "lucide-react";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { Badge } from "@/components/ui/Badge";
import { Modal } from "@/components/ui/Modal";
import { Select } from "@/components/ui/Select";
import { EmptyState } from "@/components/ui/EmptyState";
import { ErrorState } from "@/components/ui/ErrorState";
import { LoadingState } from "@/components/ui/LoadingState";
import { DataTable, type DataTableColumn } from "@/components/data/DataTable";
import { listProjectAccess, removeProjectAccess, setProjectAccess } from "@/api/projectAccess";
import { listPermissions, listRoles } from "@/api/roles";
import type { PermissionInfo, ProjectMemberAccess, Role } from "@/types/roles";
import type { Project } from "@/types/tenancy";
import { useTenant } from "@/context/TenantContext";
import { useToast } from "@/context/ToastContext";
import { useAuth } from "@/context/AuthContext";
import {
  ADMIN_PERMISSION,
  BLOCK_ROLE_NAME,
  PROJECT_PERMISSIONS,
  permissionLabel,
  permissionsOnProject,
  roleErrorMessage,
  unionPermissions,
} from "@/utils/roles";

const perProject = (codes: readonly string[]) => PROJECT_PERMISSIONS.filter((code) => codes.includes(code));
const without = (codes: readonly string[], other: readonly string[]) => codes.filter((c) => !other.includes(c));

function PermissionList({ codes, catalog, empty }: { codes: readonly string[]; catalog: PermissionInfo[]; empty: string }) {
  if (codes.length === 0) return <span className="text-xs text-ink-subtle">{empty}</span>;
  return (
    <span className="flex flex-wrap gap-1.5">
      {codes.map((code) => (
        <Badge key={code} tone="neutral" title={code}>
          {permissionLabel(catalog, code)}
        </Badge>
      ))}
    </span>
  );
}

/** What changes on this project, in words and badges. */
function AccessChange({ before, after, catalog }: { before: string[]; after: string[]; catalog: PermissionInfo[] }) {
  const gained = without(after, before);
  const lost = without(before, after);
  return (
    <div className="flex flex-col gap-2 rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2.5" data-testid="access-change">
      <div>
        <p className="mb-1 text-xs font-medium text-ink-muted">On this project after saving</p>
        <PermissionList codes={after} catalog={catalog} empty="Nothing: no access to this project." />
      </div>
      {gained.length > 0 && (
        <div data-testid="access-gained">
          <p className="mb-1 text-xs font-medium text-success">Gains</p>
          <PermissionList codes={gained} catalog={catalog} empty="" />
        </div>
      )}
      {lost.length > 0 && (
        <div data-testid="access-lost">
          <p className="mb-1 text-xs font-medium text-critical">Loses</p>
          <PermissionList codes={lost} catalog={catalog} empty="" />
        </div>
      )}
      {gained.length === 0 && lost.length === 0 && <p className="text-xs text-ink-subtle">Same permissions as now.</p>}
    </div>
  );
}

function Alert({ children }: { children: React.ReactNode }) {
  return (
    <p role="alert" className="rounded-lg border border-critical-border bg-critical-subtle px-3 py-2 text-xs text-critical">
      {children}
    </p>
  );
}

/** Refresh everything an access change can affect. When it is the signed-in
 * user's own access, every cached answer may now be wrong, so all are dropped. */
function useAfterChange() {
  const { user, refreshUser } = useAuth();
  const queryClient = useQueryClient();
  return async (userId: string) => {
    if (userId === user?.id) {
      await refreshUser().catch(() => undefined);
      await queryClient.resetQueries();
      return;
    }
    await queryClient.invalidateQueries({ queryKey: ["project-access"] });
    await queryClient.invalidateQueries({ queryKey: ["roles"] });
  };
}

interface EditorProps {
  project: Project;
  /** The member being edited, or null to pick one of `candidates`. */
  member: ProjectMemberAccess | null;
  candidates: ProjectMemberAccess[];
  roles: Role[];
  catalog: PermissionInfo[];
  onClose: () => void;
}

/** Add someone to the project, change their project roles, or block them. */
function AccessEditor({ project, member, candidates, roles, catalog, onClose }: EditorProps) {
  const { organization } = useTenant();
  const { user } = useAuth();
  const { toast } = useToast();
  const afterChange = useAfterChange();
  // Captured when the dialog opens: what the administrator is looking at, and
  // what the server compares with before writing.
  const [initial] = useState(member);
  const [userId, setUserId] = useState(member?.userId ?? "");
  const [mode, setMode] = useState<"roles" | "block">(member?.blocked ? "block" : "roles");
  const [selected, setSelected] = useState<string[]>(member?.blocked ? [] : (member?.roleIds ?? []));
  const [understood, setUnderstood] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const target = initial ?? candidates.find((c) => c.userId === userId) ?? null;
  const mine = user ? permissionsOnProject(user, project.id) : [];
  const assignable = roles.filter((role) => role.name !== BLOCK_ROLE_NAME || target?.roleIds.includes(role.id));

  const before = perProject(target?.effectivePermissions ?? []);
  const after = mode === "block" ? [] : perProject(unionPermissions(roles, selected));
  const gained = without(after, before);
  const lost = without(before, after);
  // The server counts any permission here, including organization-only ones.
  const lifting = Boolean(target?.blocked) && mode === "roles" && unionPermissions(roles, selected).length > 0;
  const needsConfirmation = lost.length > 0 || lifting;
  const cannotGive = without(gained, mine);
  const unchanged =
    mode === "block"
      ? Boolean(target?.blocked)
      : selected.length === (target?.roleIds.length ?? 0) && selected.every((id) => target?.roleIds.includes(id));
  const complete = Boolean(target) && (mode === "block" || selected.length > 0);

  const mutation = useMutation({
    mutationFn: () =>
      setProjectAccess(organization!.id, project.id, target!.userId, {
        ...(mode === "block" ? { denyAll: true } : { roleIds: selected }),
        expectedRoleIds: target!.roleIds,
        confirmWidening: lifting && understood,
      }),
    onSuccess: async (saved) => {
      toast({
        variant: "success",
        title: saved.blocked ? `${saved.displayName} is blocked from ${project.name}` : `Access updated for ${saved.displayName}`,
      });
      await afterChange(saved.userId);
      onClose();
    },
    onError: async (err) => {
      setError(roleErrorMessage(err));
      if (target) await afterChange(target.userId);
    },
  });

  function choose(next: () => void) {
    next();
    setUnderstood(false);
    setError(null);
  }

  return (
    <Modal
      open
      onClose={onClose}
      title={initial ? `Access for ${initial.displayName}` : `Add a member to ${project.name}`}
      description="Project access replaces the member's organization permissions on this project only."
    >
      <form
        className="flex flex-col gap-3"
        onSubmit={(event) => {
          event.preventDefault();
          setError(null);
          if (!mutation.isPending) mutation.mutate();
        }}
      >
        {!initial && (
          <label className="flex flex-col gap-1 text-xs font-medium text-ink-muted">
            Member
            <Select aria-label="Member" value={userId} onChange={(event) => choose(() => setUserId(event.target.value))}>
              <option value="">Choose an organization member</option>
              {candidates.map((c) => (
                <option key={c.userId} value={c.userId}>
                  {c.displayName} ({c.email})
                </option>
              ))}
            </Select>
          </label>
        )}

        <fieldset className="flex flex-col gap-1.5 text-sm text-ink">
          <legend className="mb-1 text-xs font-medium text-ink-muted">Access on this project</legend>
          <label className="flex items-center gap-2">
            <input type="radio" name="access-mode" checked={mode === "roles"} onChange={() => choose(() => setMode("roles"))} />
            Use project roles
          </label>
          <label className="flex items-center gap-2">
            <input type="radio" name="access-mode" checked={mode === "block"} onChange={() => choose(() => setMode("block"))} />
            Block all access to this project
          </label>
        </fieldset>

        {mode === "roles" && (
          <div className="flex flex-col gap-1.5" role="group" aria-label="Project roles">
            {assignable.map((role) => {
              const checked = selected.includes(role.id);
              const held = target?.roleIds.includes(role.id);
              // Cannot hand out what you cannot do on this project yourself.
              const blocked = !checked && !held && without(perProject(role.permissions), mine).length > 0;
              return (
                <label
                  key={role.id}
                  className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-white/10 px-3 py-2 hover:bg-white/[0.04]"
                  title={blocked ? "You can only grant permissions you hold on this project" : undefined}
                >
                  <input
                    type="checkbox"
                    className="mt-0.5 h-4 w-4 shrink-0"
                    checked={checked}
                    disabled={blocked}
                    onChange={() =>
                      choose(() =>
                        setSelected((current) =>
                          current.includes(role.id) ? current.filter((id) => id !== role.id) : [...current, role.id],
                        ),
                      )
                    }
                    aria-label={role.name}
                  />
                  <span className="min-w-0">
                    <span className="block text-sm font-medium text-ink">{role.name}</span>
                    <span className="block text-xs text-ink-muted">
                      {perProject(role.permissions)
                        .map((code) => permissionLabel(catalog, code))
                        .join(", ") || "No project permissions"}
                    </span>
                  </span>
                </label>
              );
            })}
          </div>
        )}

        {complete && <AccessChange before={before} after={after} catalog={catalog} />}

        {complete && cannotGive.length > 0 && (
          <Alert>
            You can't give permissions you don't hold on this project:{" "}
            {cannotGive.map((code) => permissionLabel(catalog, code)).join(", ")}.
          </Alert>
        )}

        {complete && needsConfirmation && cannotGive.length === 0 && (
          <label className="flex items-start gap-2 text-xs text-ink">
            <input type="checkbox" className="mt-0.5" checked={understood} onChange={(e) => setUnderstood(e.target.checked)} />
            <span>
              {lifting
                ? `I want to lift the block on ${target?.displayName}.`
                : `I understand ${target?.displayName} loses access on their next request.`}
            </span>
          </label>
        )}

        {error && <Alert>{error}</Alert>}

        <div className="mt-1 flex justify-end gap-2">
          <Button type="button" variant="secondary" size="sm" onClick={onClose}>
            Cancel
          </Button>
          <Button
            type="submit"
            size="sm"
            variant={mode === "block" ? "danger" : "primary"}
            isLoading={mutation.isPending}
            disabled={!complete || unchanged || cannotGive.length > 0 || (needsConfirmation && !understood)}
          >
            {mode === "block" ? "Block access" : "Save access"}
          </Button>
        </div>
      </form>
    </Modal>
  );
}

/** Confirm removing an override, saying exactly what comes back. */
function RemoveDialog({
  project,
  member,
  catalog,
  onClose,
}: {
  project: Project;
  member: ProjectMemberAccess;
  catalog: PermissionInfo[];
  onClose: () => void;
}) {
  const { organization } = useTenant();
  const { user } = useAuth();
  const { toast } = useToast();
  const afterChange = useAfterChange();
  const [error, setError] = useState<string | null>(null);

  const before = perProject(member.effectivePermissions);
  const after = perProject(member.organizationPermissions);
  const gained = without(member.organizationPermissions, member.effectivePermissions);
  const cannotGive = without(gained, user ? permissionsOnProject(user, project.id) : []);

  const mutation = useMutation({
    mutationFn: () =>
      removeProjectAccess(organization!.id, project.id, member.userId, member.roleIds, gained.length > 0),
    onSuccess: async () => {
      toast({ variant: "success", title: `Project access removed for ${member.displayName}` });
      await afterChange(member.userId);
      onClose();
    },
    onError: async (err) => {
      setError(roleErrorMessage(err));
      await afterChange(member.userId);
    },
  });

  return (
    <Modal
      open
      onClose={onClose}
      title={`Remove ${member.displayName} from ${project.name}?`}
      description="Their organization permissions will apply to this project again."
    >
      <div className="flex flex-col gap-3">
        <AccessChange before={before} after={after} catalog={catalog} />
        {gained.length > 0 && (
          <p className="flex items-start gap-2 rounded-lg border border-warning-border bg-warning-subtle px-3 py-2 text-xs text-warning">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            {member.blocked
              ? "This lifts the block: they will be able to access this project."
              : "This gives them more access to this project than they have now."}
          </p>
        )}
        {cannotGive.length > 0 && (
          <Alert>You can't do this: it would give permissions you don't hold on this project.</Alert>
        )}
        {error && <Alert>{error}</Alert>}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="secondary" size="sm" onClick={onClose}>
            Cancel
          </Button>
          <Button
            type="button"
            variant="danger"
            size="sm"
            isLoading={mutation.isPending}
            disabled={cannotGive.length > 0}
            onClick={() => mutation.mutate()}
          >
            {gained.length > 0 ? "Remove and restore access" : "Remove from project"}
          </Button>
        </div>
      </div>
    </Modal>
  );
}

type Dialog = { kind: "edit"; member: ProjectMemberAccess | null } | { kind: "remove"; member: ProjectMemberAccess } | null;

export function ProjectAccessSettingsPage() {
  const { organization, project: activeProject, projects } = useTenant();
  const { user } = useAuth();
  // UX only: the backend requires `tenancy:manage` for every operation here.
  const canManage = Boolean(user?.permissions.includes(ADMIN_PERMISSION));
  const [projectId, setProjectId] = useState<string | null>(null);
  const [dialog, setDialog] = useState<Dialog>(null);
  const project = projects.find((p) => p.id === (projectId ?? activeProject?.id)) ?? projects[0];

  const accessQuery = useQuery({
    queryKey: ["project-access", organization?.id, project?.id],
    queryFn: () => listProjectAccess(organization!.id, project!.id),
    enabled: Boolean(organization && project) && canManage,
    staleTime: 0,
  });
  const rolesQuery = useQuery({
    queryKey: ["roles", organization?.id],
    queryFn: () => listRoles(organization!.id),
    enabled: Boolean(organization) && canManage,
  });
  const catalogQuery = useQuery({
    queryKey: ["permissions", organization?.id],
    queryFn: () => listPermissions(organization!.id),
    enabled: Boolean(organization) && canManage,
    staleTime: 5 * 60 * 1000,
  });

  if (!canManage) {
    return (
      <Card>
        <EmptyState
          title="Project access is managed by administrators"
          description="You need the “Manage organization” permission to view or change who can access each project."
        />
      </Card>
    );
  }
  if (!project) {
    return (
      <Card>
        <EmptyState title="No projects yet" description="Create a project before managing access to it." />
      </Card>
    );
  }

  const rows = accessQuery.data ?? [];
  const members = rows.filter((row) => row.hasOverride);
  const inheriting = rows.filter((row) => !row.hasOverride);
  const catalog = catalogQuery.data ?? [];
  const ready = rolesQuery.isSuccess && catalogQuery.isSuccess;

  const person: DataTableColumn<ProjectMemberAccess> = {
    key: "member",
    header: "Member",
    render: (row) => (
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-medium text-ink">{row.displayName}</span>
          {!row.isActive && <Badge tone="warning">Deactivated</Badge>}
        </div>
        <p className="text-xs text-ink-muted">{row.email}</p>
      </div>
    ),
  };
  const effective: DataTableColumn<ProjectMemberAccess> = {
    key: "effective",
    header: "Effective permissions here",
    render: (row) => (
      <PermissionList codes={perProject(row.effectivePermissions)} catalog={catalog} empty="No access" />
    ),
  };

  const memberColumns: DataTableColumn<ProjectMemberAccess>[] = [
    person,
    {
      key: "source",
      header: "Project roles",
      render: (row) =>
        row.blocked ? (
          <Badge tone="critical">
            <Ban className="h-3 w-3" /> Blocked
          </Badge>
        ) : (
          <span className="flex flex-wrap items-center gap-1.5">
            <Badge tone="accent">Project override</Badge>
            <span className="text-xs text-ink">{row.roles.join(", ")}</span>
          </span>
        ),
    },
    effective,
    {
      key: "actions",
      header: "",
      render: (row) => (
        <div className="flex justify-end gap-2">
          <Button size="sm" variant="secondary" disabled={!ready} onClick={() => setDialog({ kind: "edit", member: row })}>
            Edit
          </Button>
          <Button size="sm" variant="danger" disabled={!ready} onClick={() => setDialog({ kind: "remove", member: row })}>
            Remove
          </Button>
        </div>
      ),
    },
  ];

  const inheritedColumns: DataTableColumn<ProjectMemberAccess>[] = [
    person,
    { key: "source", header: "Source", render: () => <Badge tone="neutral">Inherited from organization</Badge> },
    effective,
    {
      key: "actions",
      header: "",
      render: (row) => (
        <div className="flex justify-end">
          <Button size="sm" variant="secondary" disabled={!ready} onClick={() => setDialog({ kind: "edit", member: row })}>
            Set project access
          </Button>
        </div>
      ),
    },
  ];

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <div className="flex flex-col gap-3 px-4 py-3">
          <div>
            <h3 className="text-sm font-semibold text-ink">Project access</h3>
            <p className="mt-0.5 text-xs text-ink-muted">
              Without a project override, a member's organization permissions apply. An override replaces them on that
              project. Changes apply on the member's next request.
            </p>
          </div>
          <label className="flex max-w-sm flex-col gap-1 text-xs font-medium text-ink-muted">
            Project
            <Select
              aria-label="Project"
              value={project.id}
              onChange={(event) => {
                setDialog(null);
                setProjectId(event.target.value);
              }}
            >
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                  {p.isDefault ? " (default)" : ""}
                </option>
              ))}
            </Select>
          </label>
          {project.isDefault && (
            <p className="text-xs text-warning">
              The default project also holds content from organization-wide connectors. Blocking someone here hides that
              content from them too.
            </p>
          )}
          <p className="text-xs text-ink-subtle">
            A block is always enforced. A narrower set of roles limits incidents and opening documents; it limits search
            results only when search access enforcement is switched on for this deployment. To change what a role grants,
            such as “View knowledge”, edit it under Roles &amp; Permissions.
          </p>
        </div>
      </Card>

      {accessQuery.isLoading ? (
        <Card>
          <LoadingState label="Loading project access…" />
        </Card>
      ) : accessQuery.isError ? (
        <Card>
          <ErrorState
            title="Couldn't load project access"
            description={roleErrorMessage(accessQuery.error)}
            onRetry={() => accessQuery.refetch()}
          />
        </Card>
      ) : (
        <>
          {(rolesQuery.isError || catalogQuery.isError) && (
            <Card>
              <ErrorState
                title="Couldn't load roles"
                description="Access can't be changed until roles load."
                onRetry={() => {
                  void rolesQuery.refetch();
                  void catalogQuery.refetch();
                }}
              />
            </Card>
          )}
          <section aria-label="Project members">
            <Card>
              <div className="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
                <h4 className="text-sm font-semibold text-ink">Project members</h4>
                <Button
                  size="sm"
                  variant="primary"
                  className="shrink-0 gap-1.5"
                  disabled={!ready || inheriting.length === 0}
                  onClick={() => setDialog({ kind: "edit", member: null })}
                >
                  <UserPlus className="h-3.5 w-3.5" />
                  Add member
                </Button>
              </div>
              <DataTable
                columns={memberColumns}
                rows={members}
                rowKey={(row) => row.userId}
                emptyTitle="No project members"
                emptyDescription="Everyone uses their organization permissions on this project."
              />
            </Card>
          </section>
          <section aria-label="Inherited access">
            <Card>
              <div className="border-b border-border px-4 py-3">
                <h4 className="text-sm font-semibold text-ink">Using organization permissions</h4>
              </div>
              <DataTable
                columns={inheritedColumns}
                rows={inheriting}
                rowKey={(row) => row.userId}
                emptyTitle="No one inherits access here"
                emptyDescription="Every member has a project override."
              />
            </Card>
          </section>
        </>
      )}

      {dialog?.kind === "edit" && (
        <AccessEditor
          key={dialog.member?.userId ?? "new"}
          project={project}
          member={dialog.member}
          candidates={inheriting}
          roles={rolesQuery.data ?? []}
          catalog={catalog}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog?.kind === "remove" && (
        <RemoveDialog project={project} member={dialog.member} catalog={catalog} onClose={() => setDialog(null)} />
      )}
    </div>
  );
}
