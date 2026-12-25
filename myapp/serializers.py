from django.contrib.auth import authenticate, get_user_model
from django.contrib.auth.models import update_last_login
from django.contrib.auth.password_validation import validate_password
from rest_framework import serializers
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken

from .models import (
    AdministrativeArea,
    AuditEvent,
    Notification,
    OfflineMapPackage,
    SurveyAssignment,
    SurveySession,
    SyncBatch,
    TreeObservation,
    TreePhoto,
    TreeSpecies,
    SurveyorLocationLog,
    UploadedRasterTile,
    ValidationDecision,
)

User = get_user_model()


class UserProfileSerializer(serializers.ModelSerializer):
    """Serializer for reading and updating authenticated user profile details."""

    supervisor_username = serializers.CharField(source="supervisor.username", read_only=True, default=None)
    supervisor_email = serializers.EmailField(source="supervisor.email", read_only=True, default=None)

    class Meta:
        model = User
        fields = (
            "id",
            "username",
            "email",
            "mobile_number",
            "role",
            "supervisor",
            "supervisor_username",
            "supervisor_email",
            "first_name",
            "last_name",
            "date_joined",
        )
        read_only_fields = ("id", "email", "role", "supervisor", "date_joined")

    def validate_username(self, value):
        cleaned = value.strip()
        qs = User.objects.filter(username__iexact=cleaned)
        if self.instance:
            qs = qs.exclude(pk=self.instance.pk)
        if qs.exists():
            raise serializers.ValidationError("A user with this username already exists.")
        return cleaned

    def validate_mobile_number(self, value):
        cleaned = value.strip()
        qs = User.objects.filter(mobile_number=cleaned)
        if self.instance:
            qs = qs.exclude(pk=self.instance.pk)
        if qs.exists():
            raise serializers.ValidationError("A user with this mobile number already exists.")
        return cleaned


class SignupSerializer(serializers.ModelSerializer):
    """Serializer for user registration with username, email, mobile_number, role, password, and confirm_password."""

    PUBLIC_SIGNUP_ROLES = (
        (User.Role.SURVEYOR, User.Role.SURVEYOR.label),
        (User.Role.SUPERVISOR, User.Role.SUPERVISOR.label),
    )

    role = serializers.ChoiceField(
        choices=PUBLIC_SIGNUP_ROLES,
        required=False,
        default=User.Role.SURVEYOR,
    )
    password = serializers.CharField(write_only=True, style={"input_type": "password"})
    confirm_password = serializers.CharField(write_only=True, style={"input_type": "password"})

    class Meta:
        model = User
        fields = ("username", "email", "mobile_number", "role", "password", "confirm_password")

    def validate_email(self, value):
        normalized = User.objects.normalize_email(value).lower()
        if User.objects.filter(email__iexact=normalized).exists():
            raise serializers.ValidationError("A user with this email already exists.")
        return normalized

    def validate_username(self, value):
        cleaned = value.strip()
        if User.objects.filter(username__iexact=cleaned).exists():
            raise serializers.ValidationError("A user with this username already exists.")
        return cleaned

    def validate_mobile_number(self, value):
        cleaned = value.strip()
        if User.objects.filter(mobile_number=cleaned).exists():
            raise serializers.ValidationError("A user with this mobile number already exists.")
        return cleaned

    def validate(self, attrs):
        password = attrs.get("password")
        confirm_password = attrs.get("confirm_password")

        if password != confirm_password:
            raise serializers.ValidationError(
                {"confirm_password": "Password and confirm password do not match."}
            )

        candidate_user = User(
            username=attrs.get("username", ""),
            email=attrs.get("email", ""),
            mobile_number=attrs.get("mobile_number", ""),
        )
        validate_password(password, user=candidate_user)
        return attrs

    def create(self, validated_data):
        validated_data.pop("confirm_password")
        return User.objects.create_user(
            email=validated_data["email"],
            username=validated_data["username"],
            mobile_number=validated_data["mobile_number"],
            role=validated_data.get("role", User.Role.SURVEYOR),
            password=validated_data["password"],
        )


class LoginSerializer(serializers.Serializer):
    """Serializer for authenticating a user via email and password and issuing JWT tokens."""

    email = serializers.EmailField()
    password = serializers.CharField(write_only=True, style={"input_type": "password"})

    def validate(self, attrs):
        email = User.objects.normalize_email(attrs.get("email", "")).lower()
        password = attrs.get("password")

        user = authenticate(
            request=self.context.get("request"),
            email=email,
            password=password,
        )
        if not user:
            raise serializers.ValidationError("Invalid email or password.")
        if not user.is_active:
            raise serializers.ValidationError("This user account is disabled.")

        update_last_login(None, user)
        refresh = RefreshToken.for_user(user)
        return {
            "user": user,
            "refresh": str(refresh),
            "access": str(refresh.access_token),
        }


class LogoutSerializer(serializers.Serializer):
    """Serializer to blacklist a refresh token upon logout."""

    refresh = serializers.CharField()

    def save(self, **kwargs):
        try:
            token = RefreshToken(self.validated_data["refresh"])
            token.blacklist()
        except TokenError as exc:
            raise serializers.ValidationError({"refresh": "Invalid or expired refresh token."}) from exc


class ChangePasswordSerializer(serializers.Serializer):
    """Serializer for authenticated password change."""

    old_password = serializers.CharField(write_only=True, style={"input_type": "password"})
    new_password = serializers.CharField(write_only=True, style={"input_type": "password"})
    confirm_password = serializers.CharField(write_only=True, style={"input_type": "password"})

    def validate_old_password(self, value):
        user = self.context["request"].user
        if not user.check_password(value):
            raise serializers.ValidationError("Old password is incorrect.")
        return value

    def validate(self, attrs):
        user = self.context["request"].user
        old_password = attrs.get("old_password")
        new_password = attrs.get("new_password")
        confirm_password = attrs.get("confirm_password")

        if new_password != confirm_password:
            raise serializers.ValidationError(
                {"confirm_password": "New password and confirm password do not match."}
            )
        if old_password == new_password:
            raise serializers.ValidationError(
                {"new_password": "New password must be different from the old password."}
            )

        validate_password(new_password, user=user)
        return attrs

    def save(self, **kwargs):
        user = self.context["request"].user
        user.set_password(self.validated_data["new_password"])
        user.save(update_fields=["password"])
        return user


class ForgotPasswordSerializer(serializers.Serializer):
    """Serializer to request a 6-digit password reset OTP via email."""

    email = serializers.EmailField()

    def validate_email(self, value):
        return User.objects.normalize_email(value).lower()


class VerifyOTPSerializer(serializers.Serializer):
    """Serializer to validate a 6-digit password reset OTP."""

    email = serializers.EmailField()
    otp = serializers.RegexField(
        regex=r"^\d{6}$",
        error_messages={"invalid": "OTP must be a 6-digit number."},
    )

    def validate_email(self, value):
        return User.objects.normalize_email(value).lower()


class ResetPasswordSerializer(serializers.Serializer):
    """Serializer to verify a 6-digit OTP and set a new password."""

    email = serializers.EmailField()
    otp = serializers.RegexField(
        regex=r"^\d{6}$",
        error_messages={"invalid": "OTP must be a 6-digit number."},
    )
    new_password = serializers.CharField(write_only=True, style={"input_type": "password"})
    confirm_password = serializers.CharField(write_only=True, style={"input_type": "password"})

    def validate_email(self, value):
        return User.objects.normalize_email(value).lower()

    def validate(self, attrs):
        if attrs["new_password"] != attrs["confirm_password"]:
            raise serializers.ValidationError(
                {"confirm_password": "New password and confirm password do not match."}
            )
        return attrs


class TreeSpeciesSerializer(serializers.ModelSerializer):
    """Serializer for Indian tree species catalog and custom species entries."""

    display_name = serializers.CharField(read_only=True)

    class Meta:
        model = TreeSpecies
        fields = (
            "id",
            "json_id",
            "hindi_name_hinglish",
            "english_name",
            "scientific_name",
            "display_name",
            "category",
            "tree_category",
            "growth_form",
            "additional_categories",
            "is_custom",
            "created_at",
        )
        read_only_fields = ("id", "json_id", "is_custom", "created_at")


class TreeSpeciesCreateSerializer(serializers.Serializer):
    """Serializer for adding a custom tree species entry from the picker."""

    hindi_name_hinglish = serializers.CharField(max_length=120)
    english_name = serializers.CharField(max_length=120, required=False, allow_blank=True, default="")
    scientific_name = serializers.CharField(max_length=160)
    category = serializers.CharField(max_length=80, required=False, default="Custom")
    tree_category = serializers.CharField(max_length=120, required=False, default="Custom entry")
    growth_form = serializers.CharField(max_length=120, required=False, default="Tree")
    additional_categories = serializers.ListField(
        child=serializers.CharField(max_length=60),
        required=False,
        default=list,
    )

    def validate(self, attrs):
        attrs["hindi_name_hinglish"] = attrs["hindi_name_hinglish"].strip()
        attrs["scientific_name"] = attrs["scientific_name"].strip()
        if not attrs.get("english_name"):
            attrs["english_name"] = attrs["hindi_name_hinglish"]
        else:
            attrs["english_name"] = attrs["english_name"].strip()
        return attrs


class TreePhotoSerializer(serializers.ModelSerializer):
    """Serializer for uploaded tree photo evidence."""

    file_url = serializers.SerializerMethodField()

    class Meta:
        model = TreePhoto
        fields = (
            "id",
            "client_photo_uuid",
            "tree",
            "original_filename",
            "mime_type",
            "size_bytes",
            "sha256_checksum",
            "capture_time",
            "upload_status",
            "file_url",
            "created_at",
        )

    def get_file_url(self, obj):
        if not obj.file:
            return None
        request = self.context.get("request")
        url = obj.file.url
        return request.build_absolute_uri(url) if request else url


class ValidationDecisionSerializer(serializers.ModelSerializer):
    """Serializer for validation decisions on a tree observation."""

    reviewer_email = serializers.EmailField(source="reviewer.email", read_only=True)
    reviewer_username = serializers.CharField(source="reviewer.username", read_only=True)

    class Meta:
        model = ValidationDecision
        fields = (
            "id",
            "revision",
            "reviewer_email",
            "reviewer_username",
            "decision",
            "reason",
            "previous_status",
            "new_status",
            "created_at",
        )


class TreeObservationSerializer(serializers.ModelSerializer):
    """Canonical output serializer for TreeObservation records."""

    species_display = serializers.CharField(read_only=True)
    common_name_display = serializers.CharField(read_only=True)
    surveyor_username = serializers.CharField(source="surveyor.username", read_only=True)
    surveyor_email = serializers.EmailField(source="surveyor.email", read_only=True)
    species_detail = TreeSpeciesSerializer(source="species", read_only=True)
    photos = TreePhotoSerializer(many=True, read_only=True)
    validation_decisions = ValidationDecisionSerializer(many=True, read_only=True)

    class Meta:
        model = TreeObservation
        fields = (
            "id",
            "client_record_uuid",
            "survey_code",
            "survey_type",
            "surveyor",
            "surveyor_username",
            "surveyor_email",
            "assignment",
            "administrative_area",
            "device_id",
            "tree_tag_id",
            "tree_number",
            "species",
            "species_detail",
            "custom_species_name",
            "species_display",
            "common_name_display",
            "height_m",
            "trunk_girth_cm",
            "canopy_spread",
            "other_details",
            "health_status",
            "health_notes",
            "latitude",
            "longitude",
            "altitude_m",
            "srid",
            "horizontal_accuracy_m",
            "satellites_used",
            "coordinate_quality_status",
            "offline_area_name",
            "district_name",
            "block_name",
            "zone_name",
            "ward_name",
            "village_name",
            "remarks",
            "is_physically_marked",
            "general_survey_data",
            "household_survey_data",
            "attribute_schema_version",
            "sync_status",
            "approval_status",
            "version",
            "captured_at",
            "received_at",
            "created_at",
            "updated_at",
            "photos",
            "validation_decisions",
        )


class TreeObservationCreateSerializer(serializers.Serializer):
    """Input validation serializer for creating a TreeObservation."""

    client_record_uuid = serializers.UUIDField(required=False)
    survey_code = serializers.CharField(max_length=64, required=False, allow_blank=True)
    survey_type = serializers.ChoiceField(
        choices=SurveySession.SurveyType.choices,
        required=False,
        default=SurveySession.SurveyType.TREE_SURVEY,
    )
    assignment_id = serializers.UUIDField(required=False, allow_null=True)
    administrative_area_id = serializers.UUIDField(required=False, allow_null=True)
    device_id = serializers.CharField(max_length=120, required=False, allow_blank=True, default="")
    tree_tag_id = serializers.CharField(max_length=80)
    tree_number = serializers.CharField(max_length=40)
    species_id = serializers.IntegerField(required=False, allow_null=True)
    custom_species_name = serializers.CharField(max_length=180, required=False, allow_blank=True, default="")
    height_m = serializers.DecimalField(max_digits=7, decimal_places=2, required=False, allow_null=True, min_value=0)
    trunk_girth_cm = serializers.DecimalField(max_digits=7, decimal_places=2, required=False, allow_null=True, min_value=0)
    canopy_spread = serializers.ChoiceField(
        choices=TreeObservation.CanopySpread.choices,
        required=False,
        default=TreeObservation.CanopySpread.MEDIUM,
    )
    other_details = serializers.CharField(required=False, allow_blank=True, default="")
    health_status = serializers.ChoiceField(
        choices=TreeObservation.HealthStatus.choices,
        required=False,
        default=TreeObservation.HealthStatus.HEALTHY,
    )
    health_notes = serializers.CharField(required=False, allow_blank=True, default="")
    latitude = serializers.DecimalField(max_digits=10, decimal_places=7)
    longitude = serializers.DecimalField(max_digits=10, decimal_places=7)
    altitude_m = serializers.DecimalField(max_digits=8, decimal_places=2, required=False, allow_null=True)
    horizontal_accuracy_m = serializers.DecimalField(max_digits=7, decimal_places=2, required=False, allow_null=True, min_value=0)
    satellites_used = serializers.IntegerField(required=False, allow_null=True, min_value=0)
    gps_samples = serializers.ListField(required=False, default=list)
    coordinate_quality_status = serializers.ChoiceField(
        choices=TreeObservation.QualityStatus.choices,
        required=False,
    )
    offline_area_name = serializers.CharField(max_length=255, required=False, allow_blank=True, default="")
    district_name = serializers.CharField(max_length=150, required=False, allow_blank=True, default="")
    block_name = serializers.CharField(max_length=150, required=False, allow_blank=True, default="")
    zone_name = serializers.CharField(max_length=150, required=False, allow_blank=True, default="")
    ward_name = serializers.CharField(max_length=150, required=False, allow_blank=True, default="")
    village_name = serializers.CharField(max_length=150, required=False, allow_blank=True, default="")
    remarks = serializers.CharField(required=False, allow_blank=True, default="")
    is_physically_marked = serializers.BooleanField(required=False, default=False)
    general_survey_data = serializers.DictField(required=False, default=dict)
    household_survey_data = serializers.DictField(required=False, default=dict)
    attribute_schema_version = serializers.CharField(max_length=40, required=False, default="tree-form-1.0")
    captured_at = serializers.DateTimeField(required=False)

    def validate(self, attrs):
        if attrs.get("species_id") is None and not attrs.get("custom_species_name"):
            raise serializers.ValidationError(
                {"species_id": "Please select a tree species or provide a custom species name."}
            )
        return attrs


class TreeObservationUpdateSerializer(serializers.Serializer):
    """Input serializer for partial updates with optimistic concurrency version."""

    version = serializers.IntegerField(required=False, min_value=1)
    tree_tag_id = serializers.CharField(max_length=80, required=False)
    tree_number = serializers.CharField(max_length=40, required=False)
    species_id = serializers.IntegerField(required=False, allow_null=True)
    custom_species_name = serializers.CharField(max_length=180, required=False, allow_blank=True)
    height_m = serializers.DecimalField(max_digits=7, decimal_places=2, required=False, allow_null=True, min_value=0)
    trunk_girth_cm = serializers.DecimalField(max_digits=7, decimal_places=2, required=False, allow_null=True, min_value=0)
    canopy_spread = serializers.ChoiceField(choices=TreeObservation.CanopySpread.choices, required=False)
    other_details = serializers.CharField(required=False, allow_blank=True)
    health_status = serializers.ChoiceField(choices=TreeObservation.HealthStatus.choices, required=False)
    health_notes = serializers.CharField(required=False, allow_blank=True)
    latitude = serializers.DecimalField(max_digits=10, decimal_places=7, required=False)
    longitude = serializers.DecimalField(max_digits=10, decimal_places=7, required=False)
    altitude_m = serializers.DecimalField(max_digits=8, decimal_places=2, required=False, allow_null=True)
    horizontal_accuracy_m = serializers.DecimalField(max_digits=7, decimal_places=2, required=False, allow_null=True, min_value=0)
    satellites_used = serializers.IntegerField(required=False, allow_null=True, min_value=0)
    offline_area_name = serializers.CharField(max_length=150, required=False, allow_blank=True)
    district_name = serializers.CharField(max_length=150, required=False, allow_blank=True)
    block_name = serializers.CharField(max_length=150, required=False, allow_blank=True)
    zone_name = serializers.CharField(max_length=150, required=False, allow_blank=True)
    ward_name = serializers.CharField(max_length=150, required=False, allow_blank=True)
    village_name = serializers.CharField(max_length=150, required=False, allow_blank=True)
    remarks = serializers.CharField(required=False, allow_blank=True)
    is_physically_marked = serializers.BooleanField(required=False)
    general_survey_data = serializers.DictField(required=False)
    household_survey_data = serializers.DictField(required=False)


class SurveySessionSerializer(serializers.ModelSerializer):
    """Serializer for SurveySession."""

    surveyor_username = serializers.CharField(source="surveyor.username", read_only=True)
    surveyor_email = serializers.EmailField(source="surveyor.email", read_only=True)
    survey_type_label = serializers.CharField(source="get_survey_type_display", read_only=True)

    class Meta:
        model = SurveySession
        fields = (
            "id",
            "survey_code",
            "surveyor",
            "surveyor_username",
            "surveyor_email",
            "assignment",
            "survey_type",
            "survey_type_label",
            "offline_area_name",
            "form_schema_version",
            "status",
            "started_at",
            "submitted_at",
            "created_at",
        )
        read_only_fields = ("id", "surveyor", "created_at")


class SyncBatchInputSerializer(serializers.Serializer):
    """Input serializer matching Appendix A1 batch sync payload with chunk tracking."""

    batch_uuid = serializers.UUIDField()
    device_id = serializers.CharField(max_length=120, required=False, allow_blank=True, default="")
    assignment_id = serializers.UUIDField(required=False, allow_null=True)
    form_schema_version = serializers.CharField(max_length=40, required=False, default="tree-form-1.0")
    chunk_index = serializers.IntegerField(required=False, default=1, min_value=1)
    total_chunks = serializers.IntegerField(required=False, default=1, min_value=1)
    items = serializers.ListField(child=serializers.DictField(), min_length=1)


class SyncBatchSerializer(serializers.ModelSerializer):
    """Output serializer for SyncBatch status & item-level results."""

    class Meta:
        model = SyncBatch
        fields = (
            "id",
            "batch_uuid",
            "device_id",
            "form_schema_version",
            "chunk_index",
            "total_chunks",
            "status",
            "results",
            "created_at",
            "completed_at",
        )


class MediaUploadSessionCreateSerializer(serializers.Serializer):
    """Create upload intent for a tree photo (idempotent by client_photo_uuid)."""

    client_photo_uuid = serializers.UUIDField(required=False, allow_null=True)
    tree_id = serializers.UUIDField(required=False, allow_null=True)
    original_filename = serializers.CharField(max_length=255, required=False, allow_blank=True, default="")
    capture_time = serializers.DateTimeField(required=False, allow_null=True)


class MediaUploadCompleteSerializer(serializers.Serializer):
    """Finalise media upload and verify SHA-256 checksum."""

    sha256_checksum = serializers.CharField(max_length=64, required=False, allow_blank=True)
    tree_id = serializers.UUIDField(required=False, allow_null=True)


class ValidationDecisionInputSerializer(serializers.Serializer):
    """Input serializer for supervisor/validator decisions."""

    decision = serializers.ChoiceField(choices=ValidationDecision.Decision.choices)
    reason = serializers.CharField(required=False, allow_blank=True, default="")
    version = serializers.IntegerField(required=False, min_value=1)


class AdministrativeAreaSerializer(serializers.ModelSerializer):
    parent_name = serializers.CharField(source="parent.name", read_only=True, default=None)
    full_path = serializers.CharField(read_only=True)
    bbox = serializers.SerializerMethodField()
    has_geom = serializers.SerializerMethodField()

    class Meta:
        model = AdministrativeArea
        fields = (
            "id",
            "name",
            "code",
            "area_type",
            "parent",
            "parent_name",
            "full_path",
            "bbox",
            "has_geom",
            "geometry_version",
            "created_at",
        )

    def get_bbox(self, obj):
        return obj.get_bbox()

    def get_has_geom(self, obj):
        return bool(obj.geom is not None or obj.boundary_geojson)


class OfflineMapPackageSerializer(serializers.ModelSerializer):
    """Serializer for cut offline map tile packages."""

    area_name = serializers.CharField(source="area.name", read_only=True, default="Custom Cut Area")
    area_code = serializers.CharField(source="area.code", read_only=True, default="CUSTOM")
    area_full_path = serializers.CharField(source="area.full_path", read_only=True, default="Custom Map Cut")
    created_by_username = serializers.CharField(source="created_by.username", read_only=True, default=None)

    class Meta:
        model = OfflineMapPackage
        fields = (
            "id",
            "area",
            "area_name",
            "area_code",
            "area_full_path",
            "assignment",
            "created_by",
            "created_by_username",
            "package_name",
            "bbox",
            "min_zoom",
            "max_zoom",
            "tile_format",
            "layer_set",
            "total_tiles",
            "estimated_size_bytes",
            "package_version",
            "licence_id",
            "checksum",
            "tile_manifest",
            "status",
            "expires_at",
            "created_at",
        )


class TileCutRequestSerializer(serializers.Serializer):
    """Input serializer for cutting offline map tiles for a State/District/Block."""

    area_id = serializers.UUIDField(required=False, allow_null=True)
    assignment_id = serializers.UUIDField(required=False, allow_null=True)
    package_name = serializers.CharField(max_length=180, required=False, allow_blank=True, default="")
    min_zoom = serializers.IntegerField(required=False, default=12, min_value=1, max_value=19)
    max_zoom = serializers.IntegerField(required=False, default=16, min_value=1, max_value=19)
    tile_format = serializers.ChoiceField(
        choices=OfflineMapPackage.TileFormat.choices,
        required=False,
        default=OfflineMapPackage.TileFormat.MBTILES,
    )
    layer_set = serializers.ListField(
        child=serializers.CharField(max_length=60),
        required=False,
        default=["satellite_base", "osm_base", "admin_district", "survey_block"],
    )
    bbox = serializers.ListField(
        child=serializers.FloatField(),
        required=False,
        min_length=4,
        max_length=4,
    )
    polygons_geojson = serializers.JSONField(required=False, allow_null=True)
    area_hierarchy = serializers.DictField(required=False, default=dict)

    def validate(self, attrs):
        if attrs["min_zoom"] > attrs["max_zoom"]:
            raise serializers.ValidationError({"min_zoom": "min_zoom cannot exceed max_zoom."})
        if not attrs.get("bbox") and not attrs.get("polygons_geojson") and not attrs.get("area_id"):
            raise serializers.ValidationError(
                {"bbox": "Upload a GeoTIFF or draw a polygon/box on the map first."}
            )
        return attrs


class AuditEventSerializer(serializers.ModelSerializer):
    actor_email = serializers.EmailField(source="actor.email", read_only=True, default=None)
    actor_last_login = serializers.DateTimeField(source="actor.last_login", read_only=True, default=None)
    actor_login_latitude = serializers.SerializerMethodField()
    actor_login_longitude = serializers.SerializerMethodField()
    actor_last_logout = serializers.DateTimeField(source="actor.last_logout", read_only=True, default=None)
    actor_logout_latitude = serializers.SerializerMethodField()
    actor_logout_longitude = serializers.SerializerMethodField()

    class Meta:
        model = AuditEvent
        fields = (
            "id",
            "actor_email",
            "actor_last_login",
            "actor_login_latitude",
            "actor_login_longitude",
            "actor_last_logout",
            "actor_logout_latitude",
            "actor_logout_longitude",
            "action",
            "entity_type",
            "entity_id",
            "before_data",
            "after_data",
            "reason",
            "correlation_id",
            "created_at",
        )

    def get_actor_login_latitude(self, obj):
        val = getattr(obj.actor, "login_latitude", None) if obj.actor else None
        return float(val) if val is not None else None

    def get_actor_login_longitude(self, obj):
        val = getattr(obj.actor, "login_longitude", None) if obj.actor else None
        return float(val) if val is not None else None

    def get_actor_logout_latitude(self, obj):
        val = getattr(obj.actor, "logout_latitude", None) if obj.actor else None
        return float(val) if val is not None else None

    def get_actor_logout_longitude(self, obj):
        val = getattr(obj.actor, "logout_longitude", None) if obj.actor else None
        return float(val) if val is not None else None


class TreeSpeciesUpdateSerializer(serializers.Serializer):
    """Serializer for updating a tree species entry."""

    hindi_name_hinglish = serializers.CharField(max_length=120, required=False)
    english_name = serializers.CharField(max_length=120, required=False, allow_blank=True)
    scientific_name = serializers.CharField(max_length=160, required=False)
    category = serializers.CharField(max_length=80, required=False)
    tree_category = serializers.CharField(max_length=120, required=False)
    growth_form = serializers.CharField(max_length=120, required=False)
    additional_categories = serializers.ListField(
        child=serializers.CharField(max_length=60), required=False
    )


class SurveySessionUpdateSerializer(serializers.Serializer):
    """Serializer for updating a survey session."""

    survey_type = serializers.ChoiceField(choices=SurveySession.SurveyType.choices, required=False)
    offline_area_name = serializers.CharField(max_length=150, required=False, allow_blank=True)
    status = serializers.ChoiceField(choices=SurveySession.Status.choices, required=False)
    assignment_id = serializers.UUIDField(required=False, allow_null=True)


class AdministrativeAreaWriteSerializer(serializers.Serializer):
    """Serializer for creating or updating an AdministrativeArea."""

    name = serializers.CharField(max_length=150)
    code = serializers.CharField(max_length=50)
    area_type = serializers.ChoiceField(
        choices=AdministrativeArea.AreaType.choices,
        required=False,
        default=AdministrativeArea.AreaType.ZONE,
    )
    parent = serializers.UUIDField(required=False, allow_null=True)
    boundary_geojson = serializers.JSONField(required=False, allow_null=True)


class SurveyAssignmentSerializer(serializers.ModelSerializer):
    """Output serializer for SurveyAssignment."""

    area_name = serializers.CharField(source="area.name", read_only=True, default=None)
    area_code = serializers.CharField(source="area.code", read_only=True, default=None)
    area_bbox = serializers.SerializerMethodField()
    assigned_to_username = serializers.CharField(source="assigned_to.username", read_only=True)
    assigned_to_email = serializers.EmailField(source="assigned_to.email", read_only=True)
    assigned_to_role = serializers.CharField(source="assigned_to.role", read_only=True)
    assigned_by = serializers.SerializerMethodField()
    assigned_by_username = serializers.SerializerMethodField()
    assigned_by_email = serializers.SerializerMethodField()
    assigned_by_role = serializers.SerializerMethodField()
    previous_assigned_to_username = serializers.CharField(
        source="previous_assigned_to.username", read_only=True, default=None
    )
    previous_assigned_to_email = serializers.EmailField(
        source="previous_assigned_to.email", read_only=True, default=None
    )
    previous_surveyors_data = serializers.SerializerMethodField()
    existing_trees_count = serializers.SerializerMethodField()
    existing_trees = serializers.SerializerMethodField()
    tile_packages = serializers.SerializerMethodField()

    class Meta:
        model = SurveyAssignment
        fields = (
            "id",
            "title",
            "assignment_type",
            "area",
            "area_name",
            "area_code",
            "area_bbox",
            "assigned_to",
            "assigned_to_username",
            "assigned_to_email",
            "assigned_to_role",
            "assigned_by",
            "assigned_by_username",
            "assigned_by_email",
            "assigned_by_role",
            "previous_assigned_to",
            "previous_assigned_to_username",
            "previous_assigned_to_email",
            "previous_surveyors_data",
            "existing_trees_count",
            "existing_trees",
            "status",
            "package_version",
            "start_date",
            "end_date",
            "tile_packages",
            "created_at",
        )

    def _collect_existing_trees(self, obj):
        from myapp.services import TileCutterService

        cache_attr = "_cached_existing_trees"
        if hasattr(obj, cache_attr):
            return getattr(obj, cache_attr)
        seen = {}
        for pkg in obj.tile_packages.all():
            ctx = TileCutterService.get_tile_overlap_context(pkg)
            for item in ctx.get("existing_trees", []):
                seen[item["id"]] = item
        result = list(seen.values())
        setattr(obj, cache_attr, result)
        return result

    def get_existing_trees_count(self, obj):
        return len(self._collect_existing_trees(obj))

    def get_existing_trees(self, obj):
        return self._collect_existing_trees(obj)

    def get_previous_surveyors_data(self, obj):
        from django.contrib.gis.geos import GEOSGeometry
        from django.db.models import Count, Q

        cond = Q(assignment=obj)
        for pkg in obj.tile_packages.all():
            if pkg.bbox and len(pkg.bbox) == 4:
                xmin, ymin, xmax, ymax = [float(v) for v in pkg.bbox]
                box_wkt = f"POLYGON(({xmin} {ymin}, {xmax} {ymin}, {xmax} {ymax}, {xmin} {ymax}, {xmin} {ymin}))"
                cond |= Q(geom__within=GEOSGeometry(box_wkt, srid=4326))
        grouped = (
            TreeObservation.objects.filter(cond)
            .values("surveyor_id", "surveyor__username", "surveyor__email")
            .annotate(tree_count=Count("id", distinct=True))
            .order_by("-tree_count")
        )
        return [
            {
                "surveyor_id": row["surveyor_id"],
                "surveyor_username": row["surveyor__username"],
                "surveyor_email": row["surveyor__email"],
                "tree_count": row["tree_count"],
            }
            for row in grouped
            if row["surveyor_id"]
        ]

    def _sender(self, obj):
        return obj.assigned_by or getattr(obj.assigned_to, "supervisor", None)

    def get_assigned_by(self, obj):
        sender = self._sender(obj)
        return sender.id if sender else None

    def get_assigned_by_username(self, obj):
        sender = self._sender(obj)
        return sender.username if sender else None

    def get_assigned_by_email(self, obj):
        sender = self._sender(obj)
        return sender.email if sender else None

    def get_assigned_by_role(self, obj):
        sender = self._sender(obj)
        return sender.role if sender else None

    def get_area_bbox(self, obj):
        return obj.area.get_bbox() if obj.area else None

    def get_tile_packages(self, obj):
        pkgs = obj.tile_packages.order_by("-created_at")
        return [
            {
                "id": str(p.id),
                "package_name": p.package_name,
                "bbox": p.bbox,
                "min_zoom": p.min_zoom,
                "max_zoom": p.max_zoom,
                "total_tiles": p.total_tiles,
                "tile_format": p.tile_format,
                "polygons_geojson": (p.tile_manifest or {}).get("polygons_geojson"),
                "cropped_preview_url": (p.tile_manifest or {}).get("cropped_preview_url"),
                "cropped_bbox": (p.tile_manifest or {}).get("cropped_bbox"),
                "source_raster_title": (p.tile_manifest or {}).get("source_raster_title"),
            }
            for p in pkgs
        ]


class SurveyAssignmentWriteSerializer(serializers.Serializer):
    """Input serializer for creating or updating a SurveyAssignment."""

    title = serializers.CharField(max_length=180)
    assignment_type = serializers.ChoiceField(
        choices=SurveyAssignment.AssignmentType.choices,
        required=False,
        default=SurveyAssignment.AssignmentType.NEW_SURVEY,
    )
    area_id = serializers.UUIDField(required=False, allow_null=True)
    assigned_to_id = serializers.IntegerField()
    tile_package_id = serializers.UUIDField(required=False, allow_null=True)
    status = serializers.ChoiceField(
        choices=SurveyAssignment.Status.choices,
        required=False,
        default=SurveyAssignment.Status.ACTIVE,
    )
    package_version = serializers.CharField(max_length=40, required=False, default="1.0.0")
    start_date = serializers.DateField(required=False, allow_null=True)
    end_date = serializers.DateField(required=False, allow_null=True)


class AdminUserSerializer(serializers.ModelSerializer):
    """Admin view serializer for managing platform users."""

    supervisor_username = serializers.CharField(source="supervisor.username", read_only=True, default=None)

    class Meta:
        model = User
        fields = (
            "id",
            "username",
            "email",
            "mobile_number",
            "role",
            "supervisor",
            "supervisor_username",
            "first_name",
            "last_name",
            "is_active",
            "is_staff",
            "date_joined",
            "last_login",
        )
        read_only_fields = ("id", "date_joined", "last_login")


class AdminUserCreateSerializer(serializers.Serializer):
    """Super Admin serializer to create a user with any role."""

    username = serializers.CharField(max_length=150)
    email = serializers.EmailField()
    mobile_number = serializers.CharField(max_length=15)
    role = serializers.ChoiceField(choices=User.Role.choices, default=User.Role.SURVEYOR)
    supervisor_id = serializers.IntegerField(required=False, allow_null=True)
    password = serializers.CharField(write_only=True, style={"input_type": "password"})
    first_name = serializers.CharField(max_length=150, required=False, allow_blank=True, default="")
    last_name = serializers.CharField(max_length=150, required=False, allow_blank=True, default="")
    is_active = serializers.BooleanField(required=False, default=True)

    def validate_email(self, value):
        normalized = User.objects.normalize_email(value).lower()
        if User.objects.filter(email__iexact=normalized).exists():
            raise serializers.ValidationError("A user with this email already exists.")
        return normalized

    def validate_username(self, value):
        cleaned = value.strip()
        if User.objects.filter(username__iexact=cleaned).exists():
            raise serializers.ValidationError("A user with this username already exists.")
        return cleaned

    def validate_mobile_number(self, value):
        cleaned = value.strip()
        if User.objects.filter(mobile_number=cleaned).exists():
            raise serializers.ValidationError("A user with this mobile number already exists.")
        return cleaned

    def validate_password(self, value):
        validate_password(value)
        return value


class AdminUserUpdateSerializer(serializers.Serializer):
    """Super Admin serializer to update user profile, role, or active status."""

    username = serializers.CharField(max_length=150, required=False)
    mobile_number = serializers.CharField(max_length=15, required=False)
    role = serializers.ChoiceField(choices=User.Role.choices, required=False)
    supervisor_id = serializers.IntegerField(required=False, allow_null=True)
    password = serializers.CharField(write_only=True, required=False, allow_blank=True)
    first_name = serializers.CharField(max_length=150, required=False, allow_blank=True)
    last_name = serializers.CharField(max_length=150, required=False, allow_blank=True)
    is_active = serializers.BooleanField(required=False)
    reason = serializers.CharField(max_length=500, required=False, allow_blank=True, default="")


class SupervisorNodeSerializer(serializers.ModelSerializer):
    """Serializer for Super Admin supervisor list with subordinate/survey counts."""

    surveyor_count = serializers.IntegerField(read_only=True, default=0)
    survey_count = serializers.IntegerField(read_only=True, default=0)

    class Meta:
        model = User
        fields = (
            "id",
            "username",
            "email",
            "mobile_number",
            "role",
            "first_name",
            "last_name",
            "is_active",
            "date_joined",
            "surveyor_count",
            "survey_count",
        )


class SurveyorNodeSerializer(serializers.ModelSerializer):
    """Serializer for Supervisor/Admin surveyor list with per-surveyor counts."""

    supervisor_id = serializers.IntegerField(source="supervisor.id", read_only=True, default=None)
    supervisor_username = serializers.CharField(source="supervisor.username", read_only=True, default=None)
    survey_count = serializers.IntegerField(read_only=True, default=0)
    approved_count = serializers.IntegerField(read_only=True, default=0)
    pending_count = serializers.IntegerField(read_only=True, default=0)

    class Meta:
        model = User
        fields = (
            "id",
            "username",
            "email",
            "mobile_number",
            "role",
            "supervisor_id",
            "supervisor_username",
            "first_name",
            "last_name",
            "is_active",
            "date_joined",
            "survey_count",
            "approved_count",
            "pending_count",
        )


class UploadedRasterTileSerializer(serializers.ModelSerializer):
    """Serializer for uploaded GeoTIFF/TIFF tiles with auto-detected PostGIS area and PNG preview."""

    tiff_url = serializers.SerializerMethodField()
    preview_url = serializers.SerializerMethodField()
    detected_area_name = serializers.CharField(source="detected_area.name", read_only=True, default=None)
    detected_area_type = serializers.CharField(source="detected_area.area_type", read_only=True, default=None)
    detected_area_full_path = serializers.CharField(source="detected_area.full_path", read_only=True, default=None)
    uploaded_by_username = serializers.CharField(source="uploaded_by.username", read_only=True, default=None)
    shared_with_supervisors = serializers.SerializerMethodField()
    shared_supervisor_ids = serializers.SerializerMethodField()

    class Meta:
        model = UploadedRasterTile
        fields = (
            "id",
            "title",
            "tiff_url",
            "preview_url",
            "bbox",
            "srid",
            "width",
            "height",
            "band_count",
            "detected_area",
            "detected_area_name",
            "detected_area_type",
            "detected_area_full_path",
            "detected_hierarchy",
            "qa_summary",
            "uploaded_by",
            "uploaded_by_username",
            "shared_with_supervisors",
            "shared_supervisor_ids",
            "created_at",
        )

    qa_summary = serializers.SerializerMethodField()
    detected_hierarchy = serializers.SerializerMethodField()

    def get_shared_with_supervisors(self, obj):
        return [
            {"id": u.id, "username": u.username, "email": u.email}
            for u in obj.shared_with_supervisors.all().order_by("username")
        ]

    def get_shared_supervisor_ids(self, obj):
        return list(obj.shared_with_supervisors.values_list("id", flat=True))

    def get_detected_hierarchy(self, obj):
        from myapp.services import AdministrativeAreaService

        if obj.bbox and len(obj.bbox) == 4:
            clon = (float(obj.bbox[0]) + float(obj.bbox[2])) / 2.0
            clat = (float(obj.bbox[1]) + float(obj.bbox[3])) / 2.0
            tags = AdministrativeAreaService.resolve_hierarchy_for_point(
                clon, clat, fallback_area=obj.detected_area
            )
        else:
            tags = AdministrativeAreaService.resolve_hierarchy_from_area(obj.detected_area)
        ward = tags.get("ward_name") or ""
        village = tags.get("village_name") or ""
        ward_or_village = f"{ward} / {village}" if (ward and village) else (ward or village)
        return {
            "state_name": tags.get("state_name") or "",
            "district_name": tags.get("district_name") or "",
            "block_name": tags.get("block_name") or "",
            "zone_name": tags.get("zone_name") or "",
            "ward_name": ward,
            "village_name": village,
            "ward_or_village": ward_or_village,
        }

    def get_qa_summary(self, obj):
        return {
            "has_crs": bool(obj.srid),
            "srid": obj.srid,
            "has_bbox": bool(obj.bbox and len(obj.bbox) == 4),
            "bit_depth_bands": obj.band_count,
            "dimensions": f"{obj.width}x{obj.height}",
            "area_matched": bool(obj.detected_area_id),
        }

    def _abs_url(self, file_field):
        if not file_field:
            return None
        request = self.context.get("request")
        return request.build_absolute_uri(file_field.url) if request else file_field.url

    def get_tiff_url(self, obj):
        return self._abs_url(obj.tiff_file)

    def get_preview_url(self, obj):
        return self._abs_url(obj.preview_png)


class SurveyorLocationPingSerializer(serializers.Serializer):
    """Input serializer for live surveyor GPS tracking pings (BE-008 / BE-016)."""

    latitude = serializers.DecimalField(max_digits=9, decimal_places=6)
    longitude = serializers.DecimalField(max_digits=9, decimal_places=6)
    assignment_id = serializers.UUIDField(required=False, allow_null=True)
    accuracy_m = serializers.FloatField(required=False, allow_null=True)
    speed_mps = serializers.FloatField(required=False, allow_null=True)
    heading_deg = serializers.FloatField(required=False, allow_null=True)
    battery_pct = serializers.IntegerField(required=False, allow_null=True, min_value=0, max_value=100)
    is_online = serializers.BooleanField(required=False, default=True)
    recorded_at = serializers.DateTimeField(required=False)


class SurveyorLocationLogSerializer(serializers.ModelSerializer):
    """Output serializer for SurveyorLocationLog."""

    surveyor_username = serializers.CharField(source="surveyor.username", read_only=True)
    surveyor_email = serializers.EmailField(source="surveyor.email", read_only=True)
    supervisor_id = serializers.IntegerField(source="surveyor.supervisor_id", read_only=True)

    class Meta:
        model = SurveyorLocationLog
        fields = (
            "id",
            "surveyor",
            "surveyor_username",
            "surveyor_email",
            "supervisor_id",
            "assignment",
            "latitude",
            "longitude",
            "accuracy_m",
            "speed_mps",
            "heading_deg",
            "battery_pct",
            "is_online",
            "recorded_at",
            "created_at",
        )


class NotificationSerializer(serializers.ModelSerializer):
    """Output serializer for user notifications."""

    recipient_username = serializers.CharField(source="recipient.username", read_only=True)
    sender_username = serializers.CharField(source="sender.username", read_only=True, default=None)
    sender_role = serializers.CharField(source="sender.role", read_only=True, default=None)
    assignment_title = serializers.CharField(source="assignment.title", read_only=True, default=None)
    tile_package_name = serializers.CharField(source="tile_package.package_name", read_only=True, default=None)
    total_tiles = serializers.IntegerField(source="tile_package.total_tiles", read_only=True, default=None)
    cropped_preview_url = serializers.SerializerMethodField()

    class Meta:
        model = Notification
        fields = (
            "id",
            "recipient",
            "recipient_username",
            "sender",
            "sender_username",
            "sender_role",
            "notification_type",
            "title",
            "message",
            "assignment",
            "assignment_title",
            "tile_package",
            "tile_package_name",
            "total_tiles",
            "cropped_preview_url",
            "is_read",
            "read_at",
            "created_at",
        )

    def get_cropped_preview_url(self, obj):
        if obj.tile_package and obj.tile_package.tile_manifest:
            return obj.tile_package.tile_manifest.get("cropped_preview_url")
        return None
