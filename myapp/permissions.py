from rest_framework.permissions import BasePermission


class IsSurveyorOrAbove(BasePermission):
    """Allows authenticated active users with Surveyor, Supervisor, or Super Admin roles."""

    allowed_roles = {"surveyor", "supervisor", "admin", "superadmin"}

    def has_permission(self, request, view):
        user = request.user
        return bool(
            user
            and user.is_authenticated
            and user.is_active
            and (user.is_superuser or getattr(user, "role", None) in self.allowed_roles)
        )


class IsSupervisorOrSuperAdmin(BasePermission):
    """Allows Supervisor or Super Admin roles for validation and team oversight."""

    allowed_roles = {"supervisor", "admin", "superadmin"}

    def has_permission(self, request, view):
        user = request.user
        return bool(
            user
            and user.is_authenticated
            and user.is_active
            and (user.is_superuser or getattr(user, "role", None) in self.allowed_roles)
        )


class IsSuperAdmin(BasePermission):
    """Allows Super Admin users only."""

    def has_permission(self, request, view):
        user = request.user
        return bool(
            user
            and user.is_authenticated
            and user.is_active
            and (user.is_superuser or getattr(user, "role", None) in ("admin", "superadmin"))
        )
