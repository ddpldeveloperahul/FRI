import hashlib
import hmac
import json
import secrets
import uuid
from datetime import timedelta

from django.conf import settings
from django.contrib.auth.models import AbstractUser, BaseUserManager
from django.contrib.gis.db import models as gis_models
from django.contrib.gis.geos import GEOSGeometry, MultiPolygon, Point, Polygon
from django.core.validators import RegexValidator
from django.db import models
from django.utils import timezone


mobile_number_validator = RegexValidator(
    regex=r"^\+?[0-9]{10,15}$",
    message="Mobile number must contain 10 to 15 digits and may start with '+'.",
)


class CustomUserManager(BaseUserManager):
    """Custom manager for CustomUser where email is the unique login identifier."""

    use_in_migrations = True

    def create_user(self, email, username, mobile_number, password=None, **extra_fields):
        if not email:
            raise ValueError("The Email field must be set.")
        if not username:
            raise ValueError("The Username field must be set.")
        if not mobile_number:
            raise ValueError("The Mobile number field must be set.")

        email = self.normalize_email(email).lower()
        user = self.model(
            email=email,
            username=username.strip(),
            mobile_number=mobile_number.strip(),
            **extra_fields,
        )
        if password:
            user.set_password(password)
        else:
            user.set_unusable_password()
        user.save(using=self._db)
        return user

    def create_superuser(self, email, username, mobile_number, password=None, **extra_fields):
        extra_fields.setdefault("is_staff", True)
        extra_fields.setdefault("is_superuser", True)
        extra_fields.setdefault("is_active", True)
        extra_fields.setdefault("role", CustomUser.Role.ADMIN)

        if extra_fields.get("is_staff") is not True:
            raise ValueError("Superuser must have is_staff=True.")
        if extra_fields.get("is_superuser") is not True:
            raise ValueError("Superuser must have is_superuser=True.")
        if not password:
            raise ValueError("Superuser must have a password.")

        return self.create_user(
            email=email,
            username=username,
            mobile_number=mobile_number,
            password=password,
            **extra_fields,
        )


class CustomUser(AbstractUser):
    """Custom user model extending AbstractUser with email login and mobile number."""

    class Role(models.TextChoices):
        ADMIN = "admin", "Admin"
        SUPERVISOR = "supervisor", "Supervisor"
        SURVEYOR = "surveyor", "Surveyor"

    email = models.EmailField(unique=True)
    mobile_number = models.CharField(
        max_length=15,
        unique=True,
        validators=[mobile_number_validator],
    )
    role = models.CharField(
        max_length=30,
        choices=Role.choices,
        default=Role.SURVEYOR,
    )
    supervisor = models.ForeignKey(
        "self",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="team_surveyors",
        limit_choices_to={"role": Role.SUPERVISOR},
    )
    last_logout = models.DateTimeField(null=True, blank=True)
    login_latitude = models.DecimalField(max_digits=9, decimal_places=6, null=True, blank=True)
    login_longitude = models.DecimalField(max_digits=9, decimal_places=6, null=True, blank=True)
    logout_latitude = models.DecimalField(max_digits=9, decimal_places=6, null=True, blank=True)
    logout_longitude = models.DecimalField(max_digits=9, decimal_places=6, null=True, blank=True)

    objects = CustomUserManager()

    USERNAME_FIELD = "email"
    REQUIRED_FIELDS = ["username", "mobile_number"]

    def save(self, *args, **kwargs):
        if self.email:
            self.email = self.__class__.objects.normalize_email(self.email).lower()
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.email} ({self.username})"


class PasswordResetOTP(models.Model):
    """Stores time-limited, hashed 6-digit OTP codes for password reset."""

    OTP_EXPIRY_MINUTES = 10
    MAX_ATTEMPTS = 5

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="password_reset_otps",
    )
    otp_hash = models.CharField(max_length=64)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    attempts = models.PositiveSmallIntegerField(default=0)
    is_verified = models.BooleanField(default=False)
    is_used = models.BooleanField(default=False)

    class Meta:
        ordering = ["-created_at"]

    @staticmethod
    def _hash_otp(otp: str) -> str:
        return hmac.new(
            settings.SECRET_KEY.encode("utf-8"),
            otp.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    @classmethod
    def create_otp_for_user(cls, user):
        """Invalidate prior active OTPs and issue a fresh 6-digit numeric OTP."""
        cls.objects.filter(user=user, is_used=False).update(is_used=True)
        raw_otp = str(secrets.randbelow(900000) + 100000)
        now = timezone.now()
        otp_obj = cls.objects.create(
            user=user,
            otp_hash=cls._hash_otp(raw_otp),
            expires_at=now + timedelta(minutes=cls.OTP_EXPIRY_MINUTES),
        )
        return otp_obj, raw_otp

    def is_expired(self) -> bool:
        return timezone.now() > self.expires_at

    def verify(self, raw_otp: str) -> tuple[bool, str]:
        """Validate a submitted OTP, enforcing expiry and attempt limits."""
        if self.is_used:
            return False, "This OTP has already been used."
        if self.is_expired():
            return False, "OTP has expired. Please request a new one."
        if self.attempts >= self.MAX_ATTEMPTS:
            self.is_used = True
            self.save(update_fields=["is_used"])
            return False, "Maximum OTP verification attempts exceeded. Please request a new OTP."

        expected_hash = self._hash_otp(raw_otp)
        if not hmac.compare_digest(self.otp_hash, expected_hash):
            self.attempts += 1
            fields_to_update = ["attempts"]
            if self.attempts >= self.MAX_ATTEMPTS:
                self.is_used = True
                fields_to_update.append("is_used")
            self.save(update_fields=fields_to_update)
            return False, "Invalid OTP."

        if not self.is_verified:
            self.is_verified = True
            self.save(update_fields=["is_verified"])
        return True, "OTP verified successfully."

    def __str__(self):
        return f"PasswordResetOTP(user={self.user.email}, used={self.is_used})"


class TreeSpecies(models.Model):
    """Master catalog of tree species (seeded from indian_trees.json plus custom entries)."""

    json_id = models.PositiveIntegerField(unique=True, null=True, blank=True)
    hindi_name_hinglish = models.CharField(max_length=120, db_index=True)
    english_name = models.CharField(max_length=120, db_index=True)
    scientific_name = models.CharField(max_length=160, db_index=True)
    category = models.CharField(max_length=80, default="Common")
    tree_category = models.CharField(max_length=120, default="General-purpose tree")
    growth_form = models.CharField(max_length=120, default="Tree")
    additional_categories = models.JSONField(default=list, blank=True)
    is_custom = models.BooleanField(default=False)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="custom_species",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["hindi_name_hinglish", "scientific_name"]
        verbose_name_plural = "Tree species"

    @property
    def display_name(self) -> str:
        return f"{self.hindi_name_hinglish} ({self.scientific_name})"

    def __str__(self):
        return self.display_name


class AdministrativeArea(models.Model):
    """All-India administrative boundary hierarchy (State / District / Block / Zone / Ward)."""

    class AreaType(models.TextChoices):
        STATE = "STATE", "State / UT"
        DISTRICT = "DISTRICT", "District"
        BLOCK = "BLOCK", "Block / Taluka"
        ZONE = "ZONE", "Zone"
        WARD = "WARD", "Ward"
        VILLAGE = "VILLAGE", "Village / Gram"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=150)
    code = models.CharField(max_length=50, unique=True)
    area_type = models.CharField(
        max_length=20, choices=AreaType.choices, default=AreaType.BLOCK
    )
    parent = models.ForeignKey(
        "self",
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="children",
    )
    boundary_geojson = models.JSONField(null=True, blank=True)
    geom = gis_models.MultiPolygonField(
        srid=4326, null=True, blank=True, spatial_index=True
    )
    geometry_version = models.PositiveIntegerField(default=1)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["area_type", "name"]

    @property
    def full_path(self) -> str:
        parts = []
        node = self
        seen = set()
        while node and node.id not in seen:
            seen.add(node.id)
            parts.append(node.name)
            node = node.parent
        return " > ".join(reversed(parts))

    def get_bbox(self):
        if self.geom:
            return list(self.geom.extent)
        if isinstance(self.boundary_geojson, dict) and self.boundary_geojson.get("coordinates"):
            coords = []
            def _walk(item):
                if isinstance(item, (list, tuple)):
                    if len(item) >= 2 and isinstance(item[0], (int, float)) and isinstance(item[1], (int, float)):
                        coords.append((float(item[0]), float(item[1])))
                    else:
                        for sub in item:
                            _walk(sub)
            _walk(self.boundary_geojson["coordinates"])
            if coords:
                lons = [c[0] for c in coords]
                lats = [c[1] for c in coords]
                return [min(lons), min(lats), max(lons), max(lats)]
        return None

    def save(self, *args, **kwargs):
        if isinstance(self.boundary_geojson, dict) and self.boundary_geojson.get("coordinates"):
            try:
                parsed = GEOSGeometry(json.dumps(self.boundary_geojson), srid=4326)
                if isinstance(parsed, Polygon):
                    parsed = MultiPolygon(parsed, srid=4326)
                elif isinstance(parsed, MultiPolygon):
                    parsed.srid = 4326
                if isinstance(parsed, MultiPolygon):
                    self.geom = parsed
            except Exception:
                pass
        elif self.geom and not self.boundary_geojson:
            self.boundary_geojson = json.loads(self.geom.geojson)
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.name} ({self.code})"


class SurveyAssignment(models.Model):
    """Survey work assignment linking an area to a surveyor."""

    class Status(models.TextChoices):
        ACTIVE = "ACTIVE", "Active"
        COMPLETED = "COMPLETED", "Completed"
        REVOKED = "REVOKED", "Revoked"

    class AssignmentType(models.TextChoices):
        NEW_SURVEY = "NEW_SURVEY", "New Survey"
        RESURVEY = "RESURVEY", "Resurvey"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    title = models.CharField(max_length=180)
    assignment_type = models.CharField(
        max_length=20, choices=AssignmentType.choices, default=AssignmentType.NEW_SURVEY
    )
    area = models.ForeignKey(
        AdministrativeArea,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="assignments",
    )
    assigned_to = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="survey_assignments",
    )
    assigned_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="created_assignments",
    )
    previous_assigned_to = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="previous_survey_assignments",
    )
    status = models.CharField(
        max_length=20, choices=Status.choices, default=Status.ACTIVE
    )
    package_version = models.CharField(max_length=40, default="1.0.0")
    start_date = models.DateField(null=True, blank=True)
    end_date = models.DateField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.title} -> {self.assigned_to.email}"


class SurveySession(models.Model):
    """Survey session capturing survey type (Tree / General / Household) and metadata."""

    class SurveyType(models.TextChoices):
        TREE_SURVEY = "TREE_SURVEY", "Tree Survey"
        GENERAL_SURVEY = "GENERAL_SURVEY", "General Survey"
        HOUSEHOLD_SURVEY = "HOUSEHOLD_SURVEY", "Household Survey"

    class Status(models.TextChoices):
        OPEN = "OPEN", "Open"
        SUBMITTED = "SUBMITTED", "Submitted"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    survey_code = models.CharField(max_length=64, unique=True)
    surveyor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="survey_sessions",
    )
    assignment = models.ForeignKey(
        SurveyAssignment,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="sessions",
    )
    survey_type = models.CharField(
        max_length=30, choices=SurveyType.choices, default=SurveyType.TREE_SURVEY
    )
    offline_area_name = models.CharField(
        max_length=255, blank=True, default=""
    )
    district_name = models.CharField(max_length=150, blank=True, default="", db_index=True)
    block_name = models.CharField(max_length=150, blank=True, default="", db_index=True)
    zone_name = models.CharField(max_length=150, blank=True, default="", db_index=True)
    ward_name = models.CharField(max_length=150, blank=True, default="", db_index=True)
    village_name = models.CharField(max_length=150, blank=True, default="", db_index=True)
    form_schema_version = models.CharField(max_length=40, default="tree-form-1.0")
    status = models.CharField(
        max_length=20, choices=Status.choices, default=Status.SUBMITTED
    )
    started_at = models.DateTimeField(default=timezone.now)
    submitted_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.survey_code} ({self.get_survey_type_display()})"


class TreeObservation(models.Model):
    """Authoritative tree census observation record (Section 10.2 & field survey form)."""

    class CanopySpread(models.TextChoices):
        SMALL = "Small (<5m)", "Small (<5m)"
        MEDIUM = "Medium (5m - 10m)", "Medium (5m - 10m)"
        LARGE = "Large (>10m)", "Large (>10m)"

    class HealthStatus(models.TextChoices):
        HEALTHY = "Healthy", "Healthy"
        MODERATE = "Moderate", "Moderate"
        POOR = "Poor", "Poor"
        DEAD = "Dead", "Dead"

    class QualityStatus(models.TextChoices):
        PASS = "PASS", "PASS"
        WARNING = "WARNING", "WARNING"
        REJECT = "REJECT", "REJECT"
        REVIEW = "REVIEW", "REVIEW"

    class SyncStatus(models.TextChoices):
        DRAFT_LOCAL = "DRAFT_LOCAL", "Draft Local"
        PENDING_SYNC = "PENDING_SYNC", "Pending Sync"
        SYNCING = "SYNCING", "Syncing"
        SERVER_RECEIVED = "SERVER_RECEIVED", "Server Synced"

    class ApprovalStatus(models.TextChoices):
        PENDING_REVIEW = "PENDING_REVIEW", "Pending Review"
        NEEDS_CORRECTION = "NEEDS_CORRECTION", "Needs Correction"
        APPROVED = "APPROVED", "Approved"
        REJECTED = "REJECTED", "Rejected"
        ARCHIVED = "ARCHIVED", "Archived"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    client_record_uuid = models.UUIDField(unique=True, default=uuid.uuid4)
    survey_session = models.ForeignKey(
        SurveySession,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="observations",
    )
    survey_code = models.CharField(max_length=64, db_index=True)
    survey_type = models.CharField(
        max_length=30,
        choices=SurveySession.SurveyType.choices,
        default=SurveySession.SurveyType.TREE_SURVEY,
    )
    surveyor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="tree_observations",
    )
    assignment = models.ForeignKey(
        SurveyAssignment,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="observations",
    )
    administrative_area = models.ForeignKey(
        AdministrativeArea,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="observations",
    )
    device_id = models.CharField(max_length=120, blank=True, default="")

    tree_tag_id = models.CharField(max_length=80, db_index=True)
    tree_number = models.CharField(max_length=40, db_index=True)
    species = models.ForeignKey(
        TreeSpecies,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="observations",
    )
    custom_species_name = models.CharField(max_length=180, blank=True, default="")

    height_m = models.DecimalField(max_digits=7, decimal_places=2, null=True, blank=True)
    trunk_girth_cm = models.DecimalField(max_digits=7, decimal_places=2, null=True, blank=True)
    canopy_spread = models.CharField(
        max_length=40,
        choices=CanopySpread.choices,
        blank=True,
        default=CanopySpread.MEDIUM,
    )
    other_details = models.TextField(blank=True, default="")
    health_status = models.CharField(
        max_length=20,
        choices=HealthStatus.choices,
        default=HealthStatus.HEALTHY,
        db_index=True,
    )
    health_notes = models.TextField(blank=True, default="")

    latitude = models.DecimalField(max_digits=10, decimal_places=7)
    longitude = models.DecimalField(max_digits=10, decimal_places=7)
    altitude_m = models.DecimalField(max_digits=8, decimal_places=2, null=True, blank=True)
    srid = models.PositiveIntegerField(default=4326)
    geom = gis_models.PointField(
        srid=4326, null=True, blank=True, spatial_index=True
    )
    horizontal_accuracy_m = models.DecimalField(
        max_digits=7, decimal_places=2, null=True, blank=True
    )
    satellites_used = models.PositiveIntegerField(null=True, blank=True)
    gps_samples = models.JSONField(default=list, blank=True)
    coordinate_quality_status = models.CharField(
        max_length=20,
        choices=QualityStatus.choices,
        default=QualityStatus.PASS,
    )
    offline_area_name = models.CharField(
        max_length=255, blank=True, default=""
    )
    district_name = models.CharField(max_length=150, blank=True, default="", db_index=True)
    block_name = models.CharField(max_length=150, blank=True, default="", db_index=True)
    zone_name = models.CharField(max_length=150, blank=True, default="", db_index=True)
    ward_name = models.CharField(max_length=150, blank=True, default="", db_index=True)
    village_name = models.CharField(max_length=150, blank=True, default="", db_index=True)

    remarks = models.TextField(blank=True, default="")
    is_physically_marked = models.BooleanField(default=False)
    general_survey_data = models.JSONField(default=dict, blank=True)
    household_survey_data = models.JSONField(default=dict, blank=True)
    attribute_schema_version = models.CharField(max_length=40, default="tree-form-1.0")

    sync_status = models.CharField(
        max_length=30,
        choices=SyncStatus.choices,
        default=SyncStatus.SERVER_RECEIVED,
    )
    approval_status = models.CharField(
        max_length=30,
        choices=ApprovalStatus.choices,
        default=ApprovalStatus.PENDING_REVIEW,
        db_index=True,
    )
    version = models.PositiveIntegerField(default=1)
    captured_at = models.DateTimeField(default=timezone.now)
    received_at = models.DateTimeField(auto_now_add=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-captured_at", "-created_at"]
        indexes = [
            models.Index(fields=["surveyor", "-captured_at"]),
            models.Index(fields=["approval_status", "health_status"]),
            models.Index(fields=["latitude", "longitude"]),
        ]

    @property
    def species_display(self) -> str:
        if self.species:
            return self.species.display_name
        # pyrefly: ignore[bad-return]
        return self.custom_species_name or "Unknown Species"

    @property
    def common_name_display(self) -> str:
        if self.species:
            # pyrefly: ignore[bad-return]
            return self.species.english_name or self.species.hindi_name_hinglish
        # pyrefly: ignore[bad-return]
        return self.custom_species_name or "Unknown"

    def save(self, *args, **kwargs):
        if self.latitude is not None and self.longitude is not None:
            # pyrefly: ignore[bad-argument-type, bad-assignment]
            self.geom = Point(float(self.longitude), float(self.latitude), srid=self.srid or 4326)
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.tree_tag_id} (#{self.tree_number}) - {self.species_display}"


class TreePhoto(models.Model):
    """Photo evidence metadata and file reference linked to a TreeObservation."""

    class UploadStatus(models.TextChoices):
        PENDING = "PENDING", "Pending"
        UPLOADED = "UPLOADED", "Uploaded"
        VERIFIED = "VERIFIED", "Verified"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    client_photo_uuid = models.UUIDField(unique=True, null=True, blank=True)
    tree = models.ForeignKey(
        TreeObservation,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="photos",
    )
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="uploaded_photos",
    )
    file = models.FileField(upload_to="tree_photos/%Y/%m/%d/", null=True, blank=True)
    original_filename = models.CharField(max_length=255, blank=True, default="")
    mime_type = models.CharField(max_length=80, blank=True, default="")
    size_bytes = models.PositiveBigIntegerField(default=0)
    sha256_checksum = models.CharField(max_length=64, blank=True, default="")
    capture_time = models.DateTimeField(null=True, blank=True)
    upload_status = models.CharField(
        max_length=20, choices=UploadStatus.choices, default=UploadStatus.PENDING
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"TreePhoto({self.id}, status={self.upload_status})"


class SyncBatch(models.Model):
    """Idempotent offline synchronization batch log."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    batch_uuid = models.UUIDField(unique=True)
    surveyor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="sync_batches",
    )
    device_id = models.CharField(max_length=120, blank=True, default="")
    assignment = models.ForeignKey(
        SurveyAssignment, on_delete=models.SET_NULL, null=True, blank=True
    )
    form_schema_version = models.CharField(max_length=40, default="tree-form-1.0")
    chunk_index = models.PositiveIntegerField(default=1)
    total_chunks = models.PositiveIntegerField(default=1)
    status = models.CharField(max_length=30, default="COMPLETED")
    results = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"SyncBatch({self.batch_uuid}, status={self.status})"


class ValidationDecision(models.Model):
    """Validation decision history for a tree observation."""

    class Decision(models.TextChoices):
        APPROVE = "APPROVE", "Approve"
        RETURN_FOR_CORRECTION = "RETURN_FOR_CORRECTION", "Return for Correction"
        REJECT = "REJECT", "Reject"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tree = models.ForeignKey(
        TreeObservation,
        on_delete=models.CASCADE,
        related_name="validation_decisions",
    )
    revision = models.PositiveIntegerField()
    reviewer = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="validation_decisions",
    )
    decision = models.CharField(max_length=30, choices=Decision.choices)
    reason = models.TextField(blank=True, default="")
    previous_status = models.CharField(max_length=30)
    new_status = models.CharField(max_length=30)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.tree.tree_tag_id} -> {self.decision}"


class AuditEvent(models.Model):
    """Append-only business audit trail (Section 15.3)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="audit_events",
    )
    action = models.CharField(max_length=60, db_index=True)
    entity_type = models.CharField(max_length=60, db_index=True)
    entity_id = models.CharField(max_length=64, db_index=True)
    before_data = models.JSONField(default=dict, blank=True)
    after_data = models.JSONField(default=dict, blank=True)
    reason = models.TextField(blank=True, default="")
    correlation_id = models.CharField(max_length=64, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.action} on {self.entity_type}({self.entity_id})"


class OfflineMapPackage(models.Model):
    """Offline map tile cut package generated for a selected State/District/Block (Section 14.3)."""

    class TileFormat(models.TextChoices):
        MBTILES = "mbtiles", "MBTiles (SQLite)"
        PNG = "png", "XYZ PNG Tiles"
        PBF = "pbf", "Vector PBF Tiles"

    class Status(models.TextChoices):
        READY = "READY", "Ready"
        EXPIRED = "EXPIRED", "Expired"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    area = models.ForeignKey(
        AdministrativeArea,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="tile_packages",
    )
    assignment = models.ForeignKey(
        SurveyAssignment,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="tile_packages",
    )
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="created_tile_packages",
    )
    package_name = models.CharField(max_length=180)
    bbox = models.JSONField(default=list)
    min_zoom = models.PositiveSmallIntegerField(default=12)
    max_zoom = models.PositiveSmallIntegerField(default=16)
    tile_format = models.CharField(
        max_length=20, choices=TileFormat.choices, default=TileFormat.MBTILES
    )
    layer_set = models.JSONField(default=list, blank=True)
    total_tiles = models.PositiveIntegerField(default=0)
    estimated_size_bytes = models.PositiveBigIntegerField(default=0)
    package_version = models.CharField(max_length=40, default="1.0.0")
    licence_id = models.CharField(max_length=80, default="FRI-IND-INTERNAL-V1")
    checksum = models.CharField(max_length=64, blank=True, default="")
    tile_manifest = models.JSONField(default=dict, blank=True)
    status = models.CharField(
        max_length=20, choices=Status.choices, default=Status.READY
    )
    expires_at = models.DateTimeField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.package_name} ({self.total_tiles} tiles, z{self.min_zoom}-{self.max_zoom})"


class UploadedRasterTile(models.Model):
    """Uploaded GeoTIFF / TIFF raster tile with auto-detected PostGIS area and PNG preview."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    title = models.CharField(max_length=180)
    tiff_file = models.FileField(upload_to="raster_tiffs/%Y/%m/%d/")
    preview_png = models.FileField(upload_to="raster_previews/%Y/%m/%d/", blank=True, null=True)
    bbox = models.JSONField(default=list, blank=True)
    srid = models.IntegerField(null=True, blank=True)
    width = models.PositiveIntegerField(default=0)
    height = models.PositiveIntegerField(default=0)
    band_count = models.PositiveSmallIntegerField(default=1)
    detected_area = models.ForeignKey(
        AdministrativeArea,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="uploaded_rasters",
    )
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="uploaded_rasters",
    )
    shared_with_supervisors = models.ManyToManyField(
        settings.AUTH_USER_MODEL,
        blank=True,
        related_name="shared_rasters",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.title} ({self.width}x{self.height})"


class SurveyorLocationLog(models.Model):
    """Real-time GPS tracking pings & breadcrumb trail for field Surveyors (BE-008 / BE-016)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    surveyor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="location_logs",
    )
    assignment = models.ForeignKey(
        SurveyAssignment,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="location_logs",
    )
    latitude = models.DecimalField(max_digits=9, decimal_places=6)
    longitude = models.DecimalField(max_digits=9, decimal_places=6)
    geom = gis_models.PointField(srid=4326, null=True, blank=True)
    accuracy_m = models.FloatField(null=True, blank=True)
    speed_mps = models.FloatField(null=True, blank=True)
    heading_deg = models.FloatField(null=True, blank=True)
    battery_pct = models.PositiveSmallIntegerField(null=True, blank=True)
    is_online = models.BooleanField(default=True)
    recorded_at = models.DateTimeField(default=timezone.now, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-recorded_at"]
        indexes = [
            models.Index(fields=["surveyor", "-recorded_at"]),
        ]

    def save(self, *args, **kwargs):
        if self.latitude is not None and self.longitude is not None:
            self.geom = Point(float(self.longitude), float(self.latitude), srid=4326)
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.surveyor_id} @ ({self.latitude}, {self.longitude})"


class Notification(models.Model):
    """In-app notification sent when an admin or supervisor assigns a tile/survey to a user."""

    class Type(models.TextChoices):
        TILE_ASSIGNED = "TILE_ASSIGNED", "Tile Assigned"
        ASSIGNMENT_UPDATED = "ASSIGNMENT_UPDATED", "Assignment Updated"
        SYSTEM = "SYSTEM", "System"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    recipient = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="notifications",
    )
    sender = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="sent_notifications",
    )
    notification_type = models.CharField(
        max_length=40,
        choices=Type.choices,
        default=Type.TILE_ASSIGNED,
    )
    title = models.CharField(max_length=200)
    message = models.TextField()
    assignment = models.ForeignKey(
        SurveyAssignment,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="notifications",
    )
    tile_package = models.ForeignKey(
        OfflineMapPackage,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="notifications",
    )
    is_read = models.BooleanField(default=False, db_index=True)
    read_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["recipient", "is_read", "-created_at"]),
        ]

    def __str__(self):
        return f"[{self.notification_type}] -> {self.recipient_id}: {self.title}"
