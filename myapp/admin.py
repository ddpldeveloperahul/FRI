from django.contrib import admin
from django.contrib.auth.admin import UserAdmin

from .models import (
    AdministrativeArea,
    AuditEvent,
    CustomUser,
    OfflineMapPackage,
    PasswordResetOTP,
    SurveyAssignment,
    SurveySession,
    SyncBatch,
    TreeObservation,
    TreePhoto,
    TreeSpecies,
    ValidationDecision,
    UploadedRasterTile,
    SurveyorLocationLog
)


@admin.register(CustomUser)
class CustomUserAdmin(UserAdmin):
    model = CustomUser
    list_display = ("id", "email", "username", "mobile_number", "role", "supervisor", "is_staff", "is_active")
    list_filter = ("role", "is_staff", "is_active")
    search_fields = ("email", "username", "mobile_number")
    ordering = ("id",)

    fieldsets = UserAdmin.fieldsets + (
        ("Additional Info", {"fields": ("mobile_number", "role", "supervisor")}),
    )
    add_fieldsets = UserAdmin.add_fieldsets + (
        ("Additional Info", {"fields": ("email", "mobile_number", "role", "supervisor")}),
    )


@admin.register(PasswordResetOTP)
class PasswordResetOTPAdmin(admin.ModelAdmin):
    list_display = ("id", "user", "created_at", "expires_at", "attempts", "is_verified", "is_used")
    list_filter = ("is_verified", "is_used")
    search_fields = ("user__email", "user__username")
    readonly_fields = ("otp_hash", "created_at")


@admin.register(TreeSpecies)
class TreeSpeciesAdmin(admin.ModelAdmin):
    list_display = ("id", "json_id", "hindi_name_hinglish", "english_name", "scientific_name", "category", "is_custom")
    list_filter = ("category", "growth_form", "is_custom")
    search_fields = ("hindi_name_hinglish", "english_name", "scientific_name")


@admin.register(AdministrativeArea)
class AdministrativeAreaAdmin(admin.ModelAdmin):
    list_display = ("name", "code", "area_type", "parent", "geometry_version")
    list_filter = ("area_type",)
    search_fields = ("name", "code")


@admin.register(SurveyAssignment)
class SurveyAssignmentAdmin(admin.ModelAdmin):
    list_display = ("title", "area", "assigned_to", "status", "package_version")
    list_filter = ("status",)
    search_fields = ("title", "assigned_to__email")


@admin.register(SurveySession)
class SurveySessionAdmin(admin.ModelAdmin):
    list_display = ("survey_code", "survey_type", "surveyor", "status", "started_at")
    list_filter = ("survey_type", "status")
    search_fields = ("survey_code", "surveyor__email")


@admin.register(TreeObservation)
class TreeObservationAdmin(admin.ModelAdmin):
    list_display = (
        "tree_tag_id",
        "tree_number",
        "species",
        "health_status",
        "survey_type",
        "surveyor",
        "sync_status",
        "approval_status",
        "version",
        "captured_at",
    )
    list_filter = ("health_status", "survey_type", "sync_status", "approval_status", "coordinate_quality_status")
    search_fields = ("tree_tag_id", "tree_number", "survey_code", "surveyor__email", "species__hindi_name_hinglish")


@admin.register(TreePhoto)
class TreePhotoAdmin(admin.ModelAdmin):
    list_display = ("id", "tree", "original_filename", "mime_type", "size_bytes", "upload_status", "created_at")
    list_filter = ("upload_status", "mime_type")


@admin.register(SyncBatch)
class SyncBatchAdmin(admin.ModelAdmin):
    list_display = ("batch_uuid", "surveyor", "device_id", "status", "created_at")
    list_filter = ("status",)


@admin.register(ValidationDecision)
class ValidationDecisionAdmin(admin.ModelAdmin):
    list_display = ("tree", "revision", "reviewer", "decision", "previous_status", "new_status", "created_at")
    list_filter = ("decision",)


@admin.register(AuditEvent)
class AuditEventAdmin(admin.ModelAdmin):
    list_display = ("action", "entity_type", "entity_id", "actor", "correlation_id", "created_at")
    list_filter = ("action", "entity_type")
    search_fields = ("entity_id", "correlation_id")


@admin.register(OfflineMapPackage)
class OfflineMapPackageAdmin(admin.ModelAdmin):
    list_display = ("id","package_name", "area", "min_zoom", "max_zoom", "total_tiles", "tile_format", "status", "created_at")
    list_filter = ("tile_format", "status")
    search_fields = ("package_name", "area__name", "area__code")


@admin.register(SurveyorLocationLog)
class SurveyorLocationLogAdmin(admin.ModelAdmin):
    list_display = ("surveyor", "latitude", "longitude", "accuracy_m", "speed_mps", "recorded_at", "is_online")
    list_filter = ("is_online", "recorded_at")
    search_fields = ("surveyor__email", "surveyor__username")


@admin.register(UploadedRasterTile)
class UploadedRasterTileAdmin(admin.ModelAdmin):
    list_display = ["title", "width", "height", "band_count", "srid", "detected_area", "uploaded_by", "created_at"]
    list_filter = ("srid", "band_count", "created_at")
    search_fields = ("title", "detected_area__name", "uploaded_by__email", "uploaded_by__username")