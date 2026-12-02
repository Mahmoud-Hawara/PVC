"""Every permission in the system. Only developers add permissions, here in code.

A permission means something only when an endpoint checks it, for example:
    Depends(PlatformGuard("companies.view"))

Admins can't create permissions; they only combine these into roles.
Rule: never rename a permission. Add the new one, give it to the roles, then remove the old one.
"""

PERMISSIONS: dict[str, str] = {
    "roles.view": "See roles and permissions",
    "roles.manage": "Create roles",
    "companies.view": "See companies",
    "companies.create": "Create companies",
}
