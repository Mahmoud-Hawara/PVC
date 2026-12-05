"""Every permission in the system. Only developers add permissions, here in code.

Naming rule: "resource.action", where action is one of: read, create, update, delete.
Use another action only when CRUD doesn't fit (e.g. "members.assign_role").

Use the constants, never typed strings, so the editor autocompletes them and a typo fails
before the app runs:
    Depends(Guard(Permission.COMPANIES_READ, levels=[RoleLevel.PLATFORM]))

Admins can't create permissions; they only combine these into roles.
Rule: never rename a permission. Add the new one, give it to the roles, then remove the old one.
"""

from enum import StrEnum


class Permission(StrEnum):
    # Permissions
    PERMISSIONS_READ = "permissions.read"

    # Roles
    ROLES_READ = "roles.read"
    ROLES_CREATE = "roles.create"

    # Companies
    COMPANIES_READ = "companies.read"
    COMPANIES_CREATE = "companies.create"


# What the System Admin role gets (the create_admin script syncs it: adds missing, removes extras).
# When you add a system endpoint, add its permission here too.
SYSTEM_ADMIN_PERMISSIONS: list[Permission] = [
    Permission.PERMISSIONS_READ,
    Permission.ROLES_READ,
    Permission.ROLES_CREATE,
]

# Shown next to each checkbox in the dashboard. Every permission must have one (a test checks).
DESCRIPTIONS: dict[Permission, str] = {
    Permission.PERMISSIONS_READ: "See the permissions list",
    Permission.ROLES_READ: "See roles",
    Permission.ROLES_CREATE: "Create roles",
    Permission.COMPANIES_READ: "See companies",
    Permission.COMPANIES_CREATE: "Create companies",
}
