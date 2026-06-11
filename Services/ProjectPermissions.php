<?php

/**
 * SPDX-FileCopyrightText: 2026 AmariNoa
 * SPDX-License-Identifier: AGPL-3.0-only
 */

namespace Leantime\Plugins\AdvancedOidc\Services;

use Leantime\Domain\Auth\Models\Roles;
use Leantime\Domain\Auth\Services\Auth;
use Leantime\Domain\Projects\Services\Projects;
use Leantime\Domain\Users\Repositories\Users as UserRepository;

/**
 * Admin-only authorization probe for the core orchestrator: "may THIS user
 * perform THIS action in THIS project?" — answered the way Leantime 3.8.0 itself
 * decides, so a backend can authorize a write before performing it instead of
 * approximating with a flat global "role >= editor" heuristic.
 *
 * Leantime 3.8.0 has NO per-permission grant map (the native permission engine —
 * PermissionService / RoleResolver / zp_role_permissions — is unreleased master
 * code, absent from 3.8.0). So authorization here is necessarily ROLE-THRESHOLD:
 *
 *   1. effective role — replicates Auth::getRoleToCheck() for an explicit user:
 *      manager/admin/owner keep their global role on every project; below manager
 *      an explicit project role is used; otherwise the global role is inherited;
 *   2. capability — the effective role must rank at least as high as the minimum
 *      role required for the permission key (PERMISSION_MAP, derived from 3.8.0's
 *      own gates); unknown keys are denied (fail-closed);
 *   3. data access — for project-scoped keys against a concrete project, non
 *      admin/owner users must be assigned to the project (admin/owner access all
 *      projects).
 *
 * This is a faithful approximation of 3.8.0 behaviour, not the granular grant map
 * — when Leantime ships the permission engine this can be swapped for a
 * grant-map-backed check. Admin-only (same gate as the OIDC reverse lookup) so
 * the role topology cannot be enumerated through the API.
 */
class ProjectPermissions
{
    /**
     * permissionKey => [minimum role NAME, whether it is project-scoped].
     *
     * Derived from Leantime 3.8.0's own role gates: ticket writes require editor
     * (e.g. DelTicket: Auth::userIsAtLeast(Roles::$editor)), commenting requires
     * commenter, viewing requires readonly. Keys absent here are denied.
     */
    private const PERMISSION_MAP = [
        'tickets.view' => ['role' => 'readonly', 'projectScoped' => true],
        'tickets.comment' => ['role' => 'commenter', 'projectScoped' => true],
        'tickets.upload' => ['role' => 'editor', 'projectScoped' => true],
        'tickets.create' => ['role' => 'editor', 'projectScoped' => true],
        'tickets.edit' => ['role' => 'editor', 'projectScoped' => true],
        'tickets.delete' => ['role' => 'editor', 'projectScoped' => true],
    ];

    public function __construct(
        private Projects $projects,
        private UserRepository $userRepo,
    ) {}

    /**
     * Whether $userId holds $permissionKey for $projectId, evaluated as Leantime
     * 3.8.0 would (project-aware effective role >= the key's minimum role, plus
     * project data access). Returns false for unknown keys, unknown users, or
     * unknown roles (fail-closed).
     *
     * $permissionKey is a `domain.action` key, e.g. tickets.create /
     * tickets.edit / tickets.delete. $projectId may be null for company-wide
     * checks (no project data-access requirement is applied).
     *
     * @api
     */
    public function userHasPermissionInProject(int $userId, string $permissionKey, ?int $projectId = null): bool
    {
        if (! Auth::userIsAtLeast(Roles::$admin)) {
            throw new \Exception('Not authorized to evaluate project permissions.');
        }

        // Unknown permission key -> deny. 3.8.0 has no grant map, so only keys we
        // explicitly model can be answered.
        $rule = self::PERMISSION_MAP[$permissionKey] ?? null;
        if ($rule === null) {
            return false;
        }

        $globalRole = $this->globalRoleName($userId);
        if ($globalRole === '') {
            return false;
        }

        $effectiveRole = $this->effectiveRole($userId, $globalRole, $projectId);
        if ($effectiveRole === '') {
            return false;
        }

        // 2) Capability — effective role ranks at least as high as the requirement.
        if (! $this->roleAtLeast($effectiveRole, $rule['role'])) {
            return false;
        }

        // 3) Project data access — only for project-scoped keys against a concrete
        // project, with the admin/owner "all projects" bypass.
        if ($projectId !== null && $rule['projectScoped'] && ! $this->canAccessAllProjects($globalRole)) {
            return $this->projects->isUserAssignedToProject($userId, $projectId);
        }

        return true;
    }

    /**
     * Project IDs the given user can access (read visibility), evaluated the way
     * Leantime itself does via Projects::getProjectsUserHasAccessTo() — project
     * assignment + client-manager + global admin/owner "all projects". Returns a
     * plain list of integer project IDs; empty for an unknown user or no access.
     *
     * Lets the core orchestrator compute a user's effective read scope in ONE
     * call instead of probing tickets.view per candidate project. Admin-only,
     * like the other probes, so the project topology cannot be enumerated by an
     * arbitrary API key. Contract owner: Amari Synapse Orchestrator
     * (docs/scope-origin-access.md §4 / D-033).
     *
     * @return int[]
     *
     * @api
     */
    public function getProjectsUserHasAccessTo(int $userId): array
    {
        if (! Auth::userIsAtLeast(Roles::$admin)) {
            throw new \Exception('Not authorized to list accessible projects.');
        }

        // Contract hardening, beyond what the core method guarantees:
        // - userId <= 0 would be read by core as "the session user" (the calling
        //   admin API key) and return ITS visibility — never what the caller
        //   meant by an explicit id, so reject it here.
        // - a non-existent user would still match publicly-visible projects
        //   (psettings='all') in the core SQL; the contract wants [] for
        //   unknown users, so require the user row to exist.
        if ($userId <= 0 || ! is_array($this->userRepo->getUser($userId))) {
            return [];
        }

        $projects = $this->projects->getProjectsUserHasAccessTo($userId);
        if (! is_array($projects)) {
            return [];
        }

        $ids = [];
        foreach ($projects as $p) {
            if (is_array($p) && isset($p['id'])) {
                $ids[] = (int) $p['id'];
            }
        }

        return array_values(array_unique($ids));
    }

    /** The user's global role NAME (zp_user.role is numeric), or '' if unknown. */
    private function globalRoleName(int $userId): string
    {
        $user = $this->userRepo->getUser($userId);
        if (! is_array($user) || ! isset($user['role'])) {
            return '';
        }

        $name = Roles::getRoleString((int) $user['role']);

        return is_string($name) ? $name : '';
    }

    /**
     * Effective role NAME for the user on the project, replicating 3.8.0's
     * Auth::getRoleToCheck(): manager and above keep their global role; below
     * manager an explicit (numeric) project role wins; else the global role is
     * inherited. With no concrete project the global role is used.
     */
    private function effectiveRole(int $userId, string $globalRole, ?int $projectId): string
    {
        if ($projectId === null) {
            return $globalRole;
        }

        // Manager and above keep their global role across every project.
        if (in_array($globalRole, [Roles::$manager, Roles::$admin, Roles::$owner], true)) {
            return $globalRole;
        }

        // getProjectRole() returns the raw (numeric) project role, or '' if none.
        $raw = $this->projects->getProjectRole($userId, $projectId);
        if ($raw === '' || $raw === null) {
            return $globalRole;
        }

        $name = Roles::getRoleString((int) $raw);

        return is_string($name) ? $name : $globalRole;
    }

    /** True if $role ranks at least as high as $required (by Roles key order). */
    private function roleAtLeast(string $role, string $required): bool
    {
        $roles = Roles::getRoles();
        $roleKey = array_search($role, $roles, true);
        $requiredKey = array_search($required, $roles, true);

        return $roleKey !== false && $requiredKey !== false && $roleKey >= $requiredKey;
    }

    private function canAccessAllProjects(string $globalRole): bool
    {
        return $globalRole === Roles::$owner || $globalRole === Roles::$admin;
    }
}
