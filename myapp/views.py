import json
import logging
import uuid
from datetime import timedelta
from smtplib import SMTPException

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.contrib.gis.geos import Polygon
from django.core.exceptions import PermissionDenied, ValidationError as DjangoValidationError
from django.core.mail import send_mail
from django.db import transaction
from django.db.models import Count, Q
from django.http import HttpResponse
from django.shortcuts import render
from django.utils import timezone
from rest_framework import status
from rest_framework.parsers import FileUploadParser, FormParser, JSONParser, MultiPartParser
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.tokens import RefreshToken

from myapp.geoserver import GeoServerService, GeoServerUnavailableError
from myapp.models import (
    AdministrativeArea,
    AuditEvent,
    Notification,
    OfflineMapPackage,
    PasswordResetOTP,
    SurveyAssignment,
    SurveySession,
    SyncBatch,
    TreeObservation,
    TreePhoto,
    TreeSpecies,
    SurveyorLocationLog,
    UploadedRasterTile,
)
from myapp.permissions import IsSuperAdmin, IsSupervisorOrSuperAdmin, IsSurveyorOrAbove
from myapp.responses import api_error, api_success
from myapp.serializers import (
    AdministrativeAreaSerializer,
    AdministrativeAreaWriteSerializer,
    AdminUserCreateSerializer,
    AdminUserSerializer,
    AdminUserUpdateSerializer,
    AuditEventSerializer,
    ChangePasswordSerializer,
    ForgotPasswordSerializer,
    LoginSerializer,
    LogoutSerializer,
    MediaUploadCompleteSerializer,
    MediaUploadSessionCreateSerializer,
    NotificationSerializer,
    OfflineMapPackageSerializer,
    ResetPasswordSerializer,
    SignupSerializer,
    SurveyAssignmentSerializer,
    SurveyAssignmentWriteSerializer,
    SurveySessionSerializer,
    SurveySessionUpdateSerializer,
    SupervisorNodeSerializer,
    SurveyorNodeSerializer,
    SyncBatchInputSerializer,
    SyncBatchSerializer,
    TileCutRequestSerializer,
    SurveyorLocationLogSerializer,
    SurveyorLocationPingSerializer,
    UploadedRasterTileSerializer,
    TreeObservationCreateSerializer,
    TreeObservationSerializer,
    TreeObservationUpdateSerializer,
    TreePhotoSerializer,
    TreeSpeciesCreateSerializer,
    TreeSpeciesSerializer,
    TreeSpeciesUpdateSerializer,
    UserProfileSerializer,
    ValidationDecisionInputSerializer,
    VerifyOTPSerializer,
)
from myapp.services import (
    AdminUserService,
    AuditService,
    ConflictError,
    MediaService,
    SurveyAssignmentService,
    SyncService,
    TileCutterService,
    RasterTileService,
    ReportingService,
    TreeObservationService,
    ValidationService,
)

User = get_user_model()
logger = logging.getLogger(__name__)


class SignupAPIView(APIView):
    """Register a new user and return JWT access/refresh tokens."""

    permission_classes = [AllowAny]

    def post(self, request):
        serializer = SignupSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()

        refresh = RefreshToken.for_user(user)
        return Response(
            {
                "message": "User registered successfully.",
                "user": UserProfileSerializer(user).data,
                "tokens": {
                    "refresh": str(refresh),
                    "access": str(refresh.access_token),
                },
            },
            status=status.HTTP_201_CREATED,
        )


class LoginAPIView(APIView):
    """Authenticate a user using email and password and return JWT tokens."""

    permission_classes = [AllowAny]

    def post(self, request):
        serializer = LoginSerializer(data=request.data, context={"request": request})
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        user = validated["user"]
        user.last_login = timezone.now()
        update_cols = ["last_login"]

        lat = request.data.get("latitude")
        lon = request.data.get("longitude")
        bat = request.data.get("battery_pct")
        if lat is not None and lon is not None:
            try:
                user.login_latitude = float(lat)
                user.login_longitude = float(lon)
                update_cols.extend(["login_latitude", "login_longitude"])
                SurveyorLocationLog.objects.create(
                    surveyor=user,
                    latitude=lat,
                    longitude=lon,
                    battery_pct=int(bat) if bat is not None else None,
                    is_online=True,
                )
            except Exception:
                pass
        user.save(update_fields=update_cols)
        AuditService.record(
            actor=user,
            action="USER_LOGIN",
            entity_type="CustomUser",
            entity_id=user.id,
            after_data={
                "last_login": user.last_login.isoformat() if user.last_login else None,
                "login_latitude": float(user.login_latitude) if user.login_latitude is not None else None,
                "login_longitude": float(user.login_longitude) if user.login_longitude is not None else None,
            },
            correlation_id=_correlation_id(request),
        )

        return Response(
            {
                "message": "Login successful.",
                "user": UserProfileSerializer(user).data,
                "last_login": user.last_login.isoformat() if user.last_login else None,
                "login_latitude": float(user.login_latitude) if user.login_latitude is not None else None,
                "login_longitude": float(user.login_longitude) if user.login_longitude is not None else None,
                "tokens": {
                    "refresh": validated["refresh"],
                    "access": validated["access"],
                },
            },
            status=status.HTTP_200_OK,
        )


class LogoutAPIView(APIView):
    """Blacklist the provided refresh token to log out the user."""

    permission_classes = [IsAuthenticated]

    def post(self, request):
        serializer = LogoutSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        request.user.last_logout = timezone.now()
        update_cols = ["last_logout"]

        lat = request.data.get("latitude")
        lon = request.data.get("longitude")
        bat = request.data.get("battery_pct")
        if lat is not None and lon is not None:
            try:
                request.user.logout_latitude = float(lat)
                request.user.logout_longitude = float(lon)
                update_cols.extend(["logout_latitude", "logout_longitude"])
                SurveyorLocationLog.objects.create(
                    surveyor=request.user,
                    latitude=lat,
                    longitude=lon,
                    battery_pct=int(bat) if bat is not None else None,
                    is_online=False,
                )
            except Exception:
                pass
        request.user.save(update_fields=update_cols)
        AuditService.record(
            actor=request.user,
            action="USER_LOGOUT",
            entity_type="CustomUser",
            entity_id=request.user.id,
            after_data={
                "last_logout": request.user.last_logout.isoformat() if request.user.last_logout else None,
                "logout_latitude": float(request.user.logout_latitude) if request.user.logout_latitude is not None else None,
                "logout_longitude": float(request.user.logout_longitude) if request.user.logout_longitude is not None else None,
            },
            correlation_id=_correlation_id(request),
        )

        return Response(
            {
                "message": "Logged out successfully.",
                "last_logout": request.user.last_logout.isoformat() if request.user.last_logout else None,
                "logout_latitude": float(request.user.logout_latitude) if request.user.logout_latitude is not None else None,
                "logout_longitude": float(request.user.logout_longitude) if request.user.logout_longitude is not None else None,
            },
            status=status.HTTP_200_OK,
        )


class ProfileAPIView(APIView):
    """Retrieve or update the currently authenticated user's profile."""

    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response(UserProfileSerializer(request.user).data, status=status.HTTP_200_OK)

    def patch(self, request):
        serializer = UserProfileSerializer(request.user, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(
            {
                "message": "Profile updated successfully.",
                "user": serializer.data,
            },
            status=status.HTTP_200_OK,
        )


class ChangePasswordAPIView(APIView):
    """Allow an authenticated user to change their password."""

    permission_classes = [IsAuthenticated]

    def post(self, request):
        serializer = ChangePasswordSerializer(data=request.data, context={"request": request})
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response({"message": "Password changed successfully."}, status=status.HTTP_200_OK)


def _get_active_otp_for_email(email: str):
    """Return (user, latest unused PasswordResetOTP) or (None, None)."""
    user = User.objects.filter(email__iexact=email, is_active=True).first()
    if not user:
        return None, None
    otp_obj = PasswordResetOTP.objects.filter(user=user, is_used=False).first()
    return user, otp_obj


class ForgotPasswordAPIView(APIView):
    """Send a 6-digit OTP to the user's registered email for password reset."""

    permission_classes = [AllowAny]

    def post(self, request):
        serializer = ForgotPasswordSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        email = serializer.validated_data["email"]

        user = User.objects.filter(email__iexact=email, is_active=True).first()
        if user:
            _, raw_otp = PasswordResetOTP.create_otp_for_user(user)
            subject = "Password Reset OTP - FRI Tree Census"
            expiry_mins = PasswordResetOTP.OTP_EXPIRY_MINUTES
            message = (
                f"Hello {user.username},\n\n"
                f"Your 6-digit OTP for password reset is: {raw_otp}\n"
                f"This OTP is valid for {expiry_mins} minutes.\n\n"
                "If you did not request a password reset, please ignore this email."
            )
            otp_digits_html = "".join(
                f'<span style="display:inline-block;width:42px;height:52px;line-height:52px;'
                f'margin:0 4px;border-radius:10px;background:#ffffff;border:2px solid #16a34a;'
                f'color:#14532d;font-size:26px;font-weight:800;font-family:monospace;'
                f'text-align:center;">{d}</span>'
                for d in str(raw_otp)
            )
            html_message = f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:0;background-color:#f0fdf4;font-family:'Segoe UI',Arial,sans-serif;color:#0f172a;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="padding:32px 16px;">
    <tr>
      <td align="center">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:520px;background:#ffffff;border-radius:18px;overflow:hidden;border:1px solid #bbf7d0;box-shadow:0 12px 32px rgba(20,83,45,0.10);">
          <tr>
            <td style="background:linear-gradient(135deg,#0b3b20 0%,#15803d 70%,#0f766e 100%);padding:26px 28px;text-align:center;color:#ffffff;">
              <div style="font-size:32px;line-height:1;margin-bottom:8px;">&#127794;</div>
              <div style="font-size:20px;font-weight:800;letter-spacing:-0.3px;">FRI Tree Census</div>
              <div style="font-size:12.5px;opacity:0.88;margin-top:3px;">GIS &amp; Analytics Platform</div>
            </td>
          </tr>
          <tr>
            <td style="padding:30px 28px 24px;">
              <h2 style="margin:0 0 10px;font-size:20px;color:#0f172a;">Password Reset Request</h2>
              <p style="margin:0 0 18px;font-size:14.5px;line-height:1.6;color:#334155;">
                Hello <strong>{user.username}</strong>,<br/>
                We received a request to reset your account password. Use the 6-digit verification code below to proceed:
              </p>
              <div style="background:#f0fdf4;border:1px dashed #86efac;border-radius:14px;padding:22px 12px;text-align:center;margin:0 0 18px;">
                <div style="font-size:11.5px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:#15803d;margin-bottom:12px;">
                  Your One-Time Password (OTP)
                </div>
                <div style="white-space:nowrap;">{otp_digits_html}</div>
                <div style="margin-top:14px;display:inline-block;padding:5px 12px;border-radius:999px;background:#fef3c7;color:#b45309;font-size:12px;font-weight:700;">
                  &#9201; Valid for {expiry_mins} minutes
                </div>
              </div>
              <div style="background:#f8fafc;border-left:4px solid #16a34a;border-radius:6px;padding:12px 14px;font-size:12.5px;line-height:1.5;color:#475569;">
                <strong>Security Tip:</strong> Never share this OTP with anyone. If you did not request a password reset, you can safely ignore this email — your password will remain unchanged.
              </div>
            </td>
          </tr>
          <tr>
            <td style="background:#f8fafc;border-top:1px solid #e2e8f0;padding:14px 28px;text-align:center;font-size:11.5px;color:#64748b;">
              &copy; FRI Tree Census Platform &bull; Automated Security Message
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""
            try:
                send_mail(
                    subject=subject,
                    message=message,
                    from_email=settings.DEFAULT_FROM_EMAIL,
                    recipient_list=[user.email],
                    html_message=html_message,
                    fail_silently=False,
                )
            except (SMTPException, OSError):
                logger.exception("Failed to send password reset OTP email to %s", user.email)
                return Response(
                    {"detail": "Unable to send OTP email. Please check SMTP configuration."},
                    status=status.HTTP_503_SERVICE_UNAVAILABLE,
                )

        return Response(
            {
                "message": "If an account with this email exists, a 6-digit OTP has been sent."
            },
            status=status.HTTP_200_OK,
        )


class VerifyOTPAPIView(APIView):
    """Verify a 6-digit password reset OTP sent to the user's email."""

    permission_classes = [AllowAny]

    def post(self, request):
        serializer = VerifyOTPSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        email = serializer.validated_data["email"]
        otp = serializer.validated_data["otp"]

        _, otp_obj = _get_active_otp_for_email(email)
        if not otp_obj:
            return Response(
                {"detail": "Invalid or expired OTP."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        is_valid, detail = otp_obj.verify(otp)
        if not is_valid:
            return Response({"detail": detail}, status=status.HTTP_400_BAD_REQUEST)

        return Response({"message": detail, "status": "successful"}, status=status.HTTP_200_OK)


class ResetPasswordAPIView(APIView):
    """Reset the user's password after verifying the 6-digit email OTP."""

    permission_classes = [AllowAny]

    def post(self, request):
        serializer = ResetPasswordSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        email = serializer.validated_data["email"]
        otp = serializer.validated_data["otp"]
        new_password = serializer.validated_data["new_password"]

        user, otp_obj = _get_active_otp_for_email(email)
        if not user or not otp_obj:
            return Response(
                {"detail": "Invalid or expired OTP."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        is_valid, detail = otp_obj.verify(otp)
        if not is_valid:
            return Response({"detail": detail}, status=status.HTTP_400_BAD_REQUEST)

        try:
            validate_password(new_password, user=user)
        except DjangoValidationError as exc:
            return Response(
                {"new_password": list(exc.messages)},
                status=status.HTTP_400_BAD_REQUEST,
            )

        user.set_password(new_password)
        user.save(update_fields=["password"])
        otp_obj.is_used = True
        otp_obj.save(update_fields=["is_used"])

        return Response(
            {"message": "Password has been reset successfully."},
            status=status.HTTP_200_OK,
        )


def login_page(request):
    """Render the JWT login page."""
    return render(request, "myapp/login.html")


def signup_page(request):
    """Render the JWT signup page."""
    return render(request, "myapp/signup.html")


def forgot_password_page(request):
    """Render the 3-step email OTP forgot-password page."""
    return render(request, "myapp/forgot_password.html")


def dashboard_page(request):
    """Render the authenticated user dashboard and profile page."""
    return render(request, "myapp/dashboard.html")


def new_survey_page(request):
    """Render the New Tree Survey testing UI (Screenshots 1, 2, 4, 5)."""
    return render(request, "myapp/new_survey.html")


def my_surveys_page(request):
    """Render the My Surveys list and surveyor counts UI (Screenshot 3)."""
    return render(request, "myapp/my_surveys.html")


def _correlation_id(request) -> str:
    return (
        request.headers.get("X-Correlation-ID")
        or request.headers.get("Idempotency-Key")
        or str(uuid.uuid4())
    )


def _paginate_queryset(request, queryset):
    try:
        limit = int(request.query_params.get("limit", 25))
        offset = int(request.query_params.get("offset", 0))
    except (TypeError, ValueError):
        limit, offset = 25, 0
    limit = max(1, min(limit, 100))
    offset = max(0, offset)
    total = queryset.count()
    items = queryset[offset : offset + limit]
    return items, {"total": total, "limit": limit, "offset": offset}


class TreeSpeciesListCreateAPIView(APIView):
    """List seeded Indian tree species (with search) or add a custom species entry."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        qs = TreeSpecies.objects.all()
        q = (request.query_params.get("q") or "").strip()
        if q:
            qs = qs.filter(
                Q(hindi_name_hinglish__icontains=q)
                | Q(english_name__icontains=q)
                | Q(scientific_name__icontains=q)
            )
        category = (request.query_params.get("category") or "").strip()
        if category:
            qs = qs.filter(category__iexact=category)

        growth_form = (request.query_params.get("growth_form") or "").strip()
        if growth_form:
            qs = qs.filter(growth_form__iexact=growth_form)

        serializer = TreeSpeciesSerializer(qs, many=True)
        return api_success(
            {"count": qs.count(), "species": serializer.data},
            request_id=_correlation_id(request),
        )

    def post(self, request):
        corr_id = _correlation_id(request)
        serializer = TreeSpeciesCreateSerializer(data=request.data)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid species entry.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )

        data = serializer.validated_data
        existing = TreeSpecies.objects.filter(
            hindi_name_hinglish__iexact=data["hindi_name_hinglish"],
            scientific_name__iexact=data["scientific_name"],
        ).first()
        if existing:
            return api_success(
                TreeSpeciesSerializer(existing).data,
                http_status=status.HTTP_200_OK,
                request_id=corr_id,
            )

        with transaction.atomic():
            species = TreeSpecies.objects.create(
                hindi_name_hinglish=data["hindi_name_hinglish"],
                english_name=data["english_name"],
                scientific_name=data["scientific_name"],
                category=data["category"],
                tree_category=data["tree_category"],
                growth_form=data["growth_form"],
                additional_categories=data["additional_categories"],
                is_custom=True,
                created_by=request.user,
            )
            AuditService.record(
                actor=request.user,
                action="CUSTOM_SPECIES_CREATED",
                entity_type="TreeSpecies",
                entity_id=species.id,
                after_data={
                    "hindi_name_hinglish": species.hindi_name_hinglish,
                    "scientific_name": species.scientific_name,
                },
                correlation_id=corr_id,
            )

        return api_success(
            TreeSpeciesSerializer(species).data,
            http_status=status.HTTP_201_CREATED,
            request_id=corr_id,
        )


class SurveySessionListCreateAPIView(APIView):
    """Create or list survey sessions (Tree Survey, General Survey, Household Survey)."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        qs = SurveySession.objects.select_related("surveyor").all()
        if not (request.user.is_superuser or request.user.role in ("supervisor", "admin", "superadmin")):
            qs = qs.filter(surveyor=request.user)
        items, pagination = _paginate_queryset(request, qs)
        return api_success(
            {
                "results": SurveySessionSerializer(items, many=True).data,
                "pagination": pagination,
            },
            request_id=_correlation_id(request),
        )

    def post(self, request):
        corr_id = _correlation_id(request)
        survey_type = request.data.get("survey_type", SurveySession.SurveyType.TREE_SURVEY)
        if survey_type not in dict(SurveySession.SurveyType.choices):
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid survey_type.",
                field_errors={"survey_type": ["Must be TREE_SURVEY, GENERAL_SURVEY, or HOUSEHOLD_SURVEY."]},
                correlation_id=corr_id,
            )

        survey_code = request.data.get("survey_code") or f"SURV-{int(timezone.now().timestamp() * 1000)}"
        session = SurveySession.objects.create(
            survey_code=survey_code,
            surveyor=request.user,
            survey_type=survey_type,
            offline_area_name=request.data.get("offline_area_name", "Delhi Central Zone (10-18)"),
            status=SurveySession.Status.OPEN,
        )
        return api_success(
            SurveySessionSerializer(session).data,
            http_status=status.HTTP_201_CREATED,
            request_id=corr_id,
        )


class MySurveySummaryAPIView(APIView):
    """Return survey counts and per-surveyor breakdown (Daily Survey Counts & My Surveys stats)."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        corr_id = _correlation_id(request)
        today = timezone.localdate()

        is_superadmin = bool(request.user.is_superuser or request.user.role == User.Role.ADMIN)
        is_supervisor = bool(not is_superadmin and request.user.role == User.Role.SUPERVISOR)
        role_scope = "admin" if is_superadmin else ("supervisor" if is_supervisor else "surveyor")

        scoped_qs = TreeObservationService.scoped_queryset_for_user(request.user)
        summary_qs = scoped_qs if (is_supervisor or is_superadmin) else TreeObservation.objects.filter(surveyor=request.user)

        my_health_counts = {
            h: summary_qs.filter(health_status=h).count()
            for h, _ in TreeObservation.HealthStatus.choices
        }
        my_approval_counts = {
            a: summary_qs.filter(approval_status=a).count()
            for a, _ in TreeObservation.ApprovalStatus.choices
        }

        payload = {
            "role_scope": role_scope,
            "surveyor": {
                "id": request.user.id,
                "username": request.user.username,
                "email": request.user.email,
                "role": request.user.role,
            },
            "total_surveys": summary_qs.count(),
            "today_surveys": summary_qs.filter(captured_at__date=today).count(),
            "health_breakdown": my_health_counts,
            "approval_breakdown": my_approval_counts,
        }

        if is_superadmin or is_supervisor:
            per_user = (
                scoped_qs.values(
                    "surveyor_id", "surveyor__username", "surveyor__email", "surveyor__role"
                )
                .annotate(
                    total_surveys=Count("id"),
                    healthy_count=Count("id", filter=Q(health_status="Healthy")),
                    approved_count=Count("id", filter=Q(approval_status="APPROVED")),
                )
                .order_by("-total_surveys")
            )
            payload["surveyor_counts"] = list(per_user)

        return api_success(payload, request_id=corr_id)


class TreeObservationListCreateAPIView(APIView):
    """List scoped tree observations (My Surveys / Team Surveys) or create a new observation."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        corr_id = _correlation_id(request)
        qs = TreeObservationService.scoped_queryset_for_user(request.user)

        mine_only = request.query_params.get("mine", "").lower() in ("1", "true", "yes")
        if mine_only:
            qs = qs.filter(surveyor=request.user)

        surveyor_id = request.query_params.get("surveyor_id")
        if surveyor_id and (request.user.is_superuser or request.user.role in ("supervisor", "admin", "superadmin")):
            qs = qs.filter(surveyor_id=surveyor_id)

        search = (request.query_params.get("search") or "").strip()
        if search:
            qs = qs.filter(
                Q(tree_tag_id__icontains=search)
                | Q(tree_number__icontains=search)
                | Q(survey_code__icontains=search)
                | Q(custom_species_name__icontains=search)
                | Q(species__hindi_name_hinglish__icontains=search)
                | Q(species__english_name__icontains=search)
                | Q(species__scientific_name__icontains=search)
            )

        health_status = (request.query_params.get("health_status") or "").strip()
        if health_status and health_status.lower() != "all":
            qs = qs.filter(health_status__iexact=health_status)

        survey_type = (request.query_params.get("survey_type") or "").strip()
        if survey_type:
            qs = qs.filter(survey_type=survey_type)

        approval_status = (request.query_params.get("approval_status") or "").strip()
        if approval_status:
            qs = qs.filter(approval_status=approval_status)

        items, pagination = _paginate_queryset(request, qs)
        serializer = TreeObservationSerializer(items, many=True, context={"request": request})
        return api_success(
            {"results": serializer.data, "pagination": pagination},
            request_id=corr_id,
        )

    def post(self, request):
        corr_id = _correlation_id(request)
        payload_data = request.data.copy() if hasattr(request.data, "copy") else dict(request.data)
        idem_key = request.headers.get("Idempotency-Key")
        if idem_key and not payload_data.get("client_record_uuid"):
            try:
                payload_data["client_record_uuid"] = str(uuid.UUID(idem_key))
            except ValueError:
                pass

        serializer = TreeObservationCreateSerializer(data=payload_data)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Submitted tree survey payload is invalid.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )

        try:
            tree, created = TreeObservationService.create_observation(
                actor=request.user,
                data=serializer.validated_data,
                correlation_id=corr_id,
            )
        except DjangoValidationError as exc:
            return api_error(
                code="GPS_OR_FIELD_VALIDATION_ERROR",
                message="Validation failed for submitted tree observation.",
                field_errors=getattr(exc, "message_dict", {"detail": exc.messages}),
                correlation_id=corr_id,
            )
        except PermissionDenied as exc:
            return api_error(
                code="FORBIDDEN",
                message=str(exc),
                http_status=status.HTTP_403_FORBIDDEN,
                correlation_id=corr_id,
            )

        return api_success(
            TreeObservationSerializer(tree, context={"request": request}).data,
            http_status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
            request_id=corr_id,
        )


class TreeObservationDetailAPIView(APIView):
    """Retrieve or update a single tree observation with optimistic concurrency."""

    permission_classes = [IsSurveyorOrAbove]

    def _get_tree(self, request, id):
        qs = TreeObservationService.scoped_queryset_for_user(request.user)
        return qs.filter(id=id).first()

    def get(self, request, id):
        corr_id = _correlation_id(request)
        tree = self._get_tree(request, id)
        if not tree:
            return api_error(
                code="NOT_FOUND",
                message="Tree observation not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        return api_success(
            TreeObservationSerializer(tree, context={"request": request}).data,
            request_id=corr_id,
        )

    def patch(self, request, id):
        corr_id = _correlation_id(request)
        tree = self._get_tree(request, id)
        if not tree:
            return api_error(
                code="NOT_FOUND",
                message="Tree observation not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )

        serializer = TreeObservationUpdateSerializer(data=request.data, partial=True)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid update payload.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )

        expected_version = serializer.validated_data.get("version") or request.headers.get("If-Match")
        try:
            updated = TreeObservationService.update_observation(
                actor=request.user,
                tree=tree,
                data=serializer.validated_data,
                expected_version=expected_version,
                correlation_id=corr_id,
            )
        except ConflictError as exc:
            return api_error(
                code="STALE_RECORD_VERSION",
                message=exc.message,
                http_status=status.HTTP_409_CONFLICT,
                correlation_id=corr_id,
                extra={"current_server_version": exc.current_version},
            )
        except DjangoValidationError as exc:
            return api_error(
                code="VALIDATION_ERROR",
                message="Validation failed during update.",
                field_errors=getattr(exc, "message_dict", {"detail": exc.messages}),
                correlation_id=corr_id,
            )
        except PermissionDenied as exc:
            return api_error(
                code="FORBIDDEN",
                message=str(exc),
                http_status=status.HTTP_403_FORBIDDEN,
                correlation_id=corr_id,
            )

        return api_success(
            TreeObservationSerializer(updated, context={"request": request}).data,
            request_id=corr_id,
        )

    def put(self, request, id):
        return self.patch(request, id)

    def delete(self, request, id):
        corr_id = _correlation_id(request)
        tree = self._get_tree(request, id)
        if not tree:
            return api_error(
                code="NOT_FOUND",
                message="Tree observation not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )

        archive_only = request.query_params.get("archive", "").lower() in ("1", "true", "yes")
        reason = request.data.get("reason", "") if isinstance(request.data, dict) else ""
        try:
            result = TreeObservationService.delete_observation(
                actor=request.user,
                tree=tree,
                reason=reason,
                archive_only=archive_only,
                correlation_id=corr_id,
            )
        except PermissionDenied as exc:
            return api_error(
                code="FORBIDDEN",
                message=str(exc),
                http_status=status.HTTP_403_FORBIDDEN,
                correlation_id=corr_id,
            )
        return api_success(result, request_id=corr_id)


class SyncPolicyAPIView(APIView):
    """Return server-enforced chunked sync limits and retry/dedup rules for mobile SQLite sync."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        return api_success(
            {
                "max_records_per_chunk": settings.SYNC_MAX_CHUNK_SIZE,
                "recommended_records_per_chunk": settings.SYNC_RECOMMENDED_CHUNK_SIZE,
                "max_photo_bytes": MediaService.MAX_UPLOAD_BYTES,
                "photo_chunk_bytes": 262144,
                "retry_backoff_seconds": [2, 5, 15, 30, 60],
                "dedup_keys": [
                    "batch_uuid",
                    "client_record_uuid",
                    "Idempotency-Key",
                    "client_photo_uuid",
                ],
            },
            request_id=_correlation_id(request),
        )


class SyncBatchCreateAPIView(APIView):
    """List or process idempotent offline SQLite sync chunks (Section 12 & Appendix A1/A2)."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        corr_id = _correlation_id(request)
        qs = SyncBatch.objects.all()
        if not (request.user.is_superuser or request.user.role in ("supervisor", "admin", "superadmin")):
            qs = qs.filter(surveyor=request.user)
        items, pagination = _paginate_queryset(request, qs)
        return api_success(
            {"results": SyncBatchSerializer(items, many=True).data, "pagination": pagination},
            request_id=corr_id,
        )

    def post(self, request):
        corr_id = _correlation_id(request)
        payload_data = request.data.copy() if hasattr(request.data, "copy") else dict(request.data)
        idem_key = request.headers.get("Idempotency-Key")
        if idem_key and not payload_data.get("batch_uuid"):
            try:
                payload_data["batch_uuid"] = str(uuid.UUID(idem_key))
            except ValueError:
                pass

        serializer = SyncBatchInputSerializer(data=payload_data)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid sync batch payload.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )

        items = serializer.validated_data.get("items", [])
        if len(items) > settings.SYNC_MAX_CHUNK_SIZE:
            return api_error(
                code="CHUNK_SIZE_EXCEEDED",
                message=(
                    f"Sync payload contains {len(items)} records, exceeding the max chunk size of "
                    f"{settings.SYNC_MAX_CHUNK_SIZE}. Split offline SQLite records into smaller chunks."
                ),
                http_status=status.HTTP_400_BAD_REQUEST,
                field_errors={
                    "items": [f"Maximum {settings.SYNC_MAX_CHUNK_SIZE} records allowed per sync chunk."]
                },
                correlation_id=corr_id,
                extra={"max_chunk_size": settings.SYNC_MAX_CHUNK_SIZE},
            )

        try:
            batch, created = SyncService.process_batch(
                actor=request.user,
                payload=serializer.validated_data,
                correlation_id=corr_id,
            )
        except DjangoValidationError as exc:
            return api_error(
                code="SYNC_CHUNK_VALIDATION_ERROR",
                message="Sync chunk metadata failed validation.",
                field_errors=getattr(exc, "message_dict", {"detail": exc.messages}),
                correlation_id=corr_id,
            )

        return api_success(
            SyncBatchSerializer(batch).data,
            http_status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
            request_id=corr_id,
        )


class SyncBatchDetailAPIView(APIView):
    """Retrieve status and item-level reconciliation results for a sync batch."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request, batch_id):
        corr_id = _correlation_id(request)
        qs = SyncBatch.objects.all()
        if not (request.user.is_superuser or request.user.role in ("supervisor", "admin", "superadmin")):
            qs = qs.filter(surveyor=request.user)
        batch = qs.filter(batch_uuid=batch_id).first()
        if not batch:
            return api_error(
                code="NOT_FOUND",
                message="Sync batch not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        return api_success(SyncBatchSerializer(batch).data, request_id=corr_id)


class MediaUploadSessionCreateAPIView(APIView):
    """Create a media upload session (Section 9.2)."""

    permission_classes = [IsSurveyorOrAbove]

    def post(self, request):
        corr_id = _correlation_id(request)
        serializer = MediaUploadSessionCreateSerializer(data=request.data)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid media upload session request.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )

        tree = None
        tree_id = serializer.validated_data.get("tree_id")
        if tree_id:
            tree = TreeObservationService.scoped_queryset_for_user(request.user).filter(id=tree_id).first()
            if not tree:
                return api_error(
                    code="NOT_FOUND",
                    message="Linked tree observation not found.",
                    http_status=status.HTTP_404_NOT_FOUND,
                    correlation_id=corr_id,
                )

        client_photo_uuid = serializer.validated_data.get("client_photo_uuid")
        if client_photo_uuid:
            existing_photo = TreePhoto.objects.filter(
                client_photo_uuid=client_photo_uuid,
                uploaded_by=request.user,
            ).first()
            if existing_photo:
                return api_success(
                    TreePhotoSerializer(existing_photo, context={"request": request}).data,
                    http_status=status.HTTP_200_OK,
                    request_id=corr_id,
                )

        photo = TreePhoto.objects.create(
            client_photo_uuid=client_photo_uuid,
            tree=tree,
            uploaded_by=request.user,
            original_filename=serializer.validated_data.get("original_filename", ""),
            capture_time=serializer.validated_data.get("capture_time"),
        )
        return api_success(
            TreePhotoSerializer(photo, context={"request": request}).data,
            http_status=status.HTTP_201_CREATED,
            request_id=corr_id,
        )


class MediaUploadContentAPIView(APIView):
    """Upload image binary/multipart content into an existing upload session."""

    permission_classes = [IsSurveyorOrAbove]
    parser_classes = [MultiPartParser, FormParser, FileUploadParser, JSONParser]

    def put(self, request, id):
        corr_id = _correlation_id(request)
        photo = TreePhoto.objects.filter(id=id, uploaded_by=request.user).first()
        if not photo:
            return api_error(
                code="NOT_FOUND",
                message="Upload session not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )

        uploaded_file = request.FILES.get("file")
        if uploaded_file:
            raw_bytes = uploaded_file.read()
            filename = uploaded_file.name
        else:
            raw_bytes = request.body
            filename = photo.original_filename or f"{photo.id}.jpg"

        try:
            MediaService.store_content(photo, raw_bytes, filename)
        except DjangoValidationError as exc:
            return api_error(
                code="INVALID_MEDIA_FILE",
                message="Uploaded media failed validation.",
                field_errors=getattr(exc, "message_dict", {"file": exc.messages}),
                correlation_id=corr_id,
            )

        return api_success(
            TreePhotoSerializer(photo, context={"request": request}).data,
            request_id=corr_id,
        )


class MediaUploadCompleteAPIView(APIView):
    """Verify checksum and finalize media upload linked to a tree observation."""

    permission_classes = [IsSurveyorOrAbove]

    def post(self, request, id):
        corr_id = _correlation_id(request)
        photo = TreePhoto.objects.filter(id=id, uploaded_by=request.user).first()
        if not photo:
            return api_error(
                code="NOT_FOUND",
                message="Upload session not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )

        serializer = MediaUploadCompleteSerializer(data=request.data)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid completion request.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )

        expected_sha = (serializer.validated_data.get("sha256_checksum") or "").strip().lower()
        if expected_sha and photo.sha256_checksum.lower() != expected_sha:
            return api_error(
                code="CHECKSUM_MISMATCH",
                message="SHA-256 checksum does not match uploaded file.",
                http_status=status.HTTP_400_BAD_REQUEST,
                correlation_id=corr_id,
            )

        tree_id = serializer.validated_data.get("tree_id")
        if tree_id:
            tree = TreeObservationService.scoped_queryset_for_user(request.user).filter(id=tree_id).first()
            if not tree:
                return api_error(
                    code="NOT_FOUND",
                    message="Tree observation not found.",
                    http_status=status.HTTP_404_NOT_FOUND,
                    correlation_id=corr_id,
                )
            photo.tree = tree

        photo.upload_status = TreePhoto.UploadStatus.VERIFIED
        photo.save(update_fields=["tree", "upload_status"])

        return api_success(
            TreePhotoSerializer(photo, context={"request": request}).data,
            request_id=corr_id,
        )


class ValidationQueueAPIView(APIView):
    """Role-scoped validation queue for Supervisors and Super Admins."""

    permission_classes = [IsSupervisorOrSuperAdmin]

    def get(self, request):
        corr_id = _correlation_id(request)
        status_filter = request.query_params.get(
            "approval_status", TreeObservation.ApprovalStatus.PENDING_REVIEW
        )
        qs = TreeObservationService.scoped_queryset_for_user(request.user)
        if status_filter and status_filter.lower() != "all":
            qs = qs.filter(approval_status=status_filter)

        items, pagination = _paginate_queryset(request, qs)
        return api_success(
            {
                "results": TreeObservationSerializer(items, many=True, context={"request": request}).data,
                "pagination": pagination,
            },
            request_id=corr_id,
        )


class ValidationDecisionAPIView(APIView):
    """Approve, return for correction, or reject a tree observation (Supervisor / Super Admin)."""

    permission_classes = [IsSupervisorOrSuperAdmin]

    def post(self, request, id):
        corr_id = _correlation_id(request)
        tree = TreeObservation.objects.filter(id=id).first()
        if not tree:
            return api_error(
                code="NOT_FOUND",
                message="Tree observation not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )

        serializer = ValidationDecisionInputSerializer(data=request.data)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid validation decision payload.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )

        try:
            updated_tree, decision_obj = ValidationService.apply_decision(
                reviewer=request.user,
                tree=tree,
                decision=serializer.validated_data["decision"],
                reason=serializer.validated_data.get("reason", ""),
                expected_version=serializer.validated_data.get("version"),
                correlation_id=corr_id,
            )
        except ConflictError as exc:
            return api_error(
                code="STALE_RECORD_VERSION",
                message=exc.message,
                http_status=status.HTTP_409_CONFLICT,
                correlation_id=corr_id,
                extra={"current_server_version": exc.current_version},
            )
        except DjangoValidationError as exc:
            return api_error(
                code="VALIDATION_ERROR",
                message="Validation decision requires a reason.",
                field_errors=getattr(exc, "message_dict", {"detail": exc.messages}),
                correlation_id=corr_id,
            )

        return api_success(
            {
                "tree": TreeObservationSerializer(updated_tree, context={"request": request}).data,
                "decision_id": str(decision_obj.id),
            },
            request_id=corr_id,
        )


class GeographyHierarchyAPIView(APIView):
    """District / Zone / Ward / Block lookup hierarchy (List & Create)."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        areas = AdministrativeArea.objects.select_related("parent", "parent__parent").all()
        lat_q = (request.query_params.get("lat") or "").strip()
        lon_q = (request.query_params.get("lon") or "").strip()
        if lat_q and lon_q:
            try:
                lat_val, lon_val = float(lat_q), float(lon_q)
            except ValueError:
                return api_error(
                    code="VALIDATION_ERROR",
                    message="lat and lon must be valid numbers.",
                    correlation_id=_correlation_id(request),
                )
            from myapp.services import AdministrativeAreaService

            tags = AdministrativeAreaService.resolve_hierarchy_for_point(lon_val, lat_val)
            ward = tags.get("ward_name") or ""
            village = tags.get("village_name") or ""
            return api_success(
                {
                    "state_name": tags.get("state_name") or "",
                    "district_name": tags.get("district_name") or "",
                    "block_name": tags.get("block_name") or "",
                    "zone_name": tags.get("zone_name") or "",
                    "ward_name": ward,
                    "village_name": village,
                    "ward_or_village": f"{ward} / {village}" if (ward and village) else (ward or village),
                    "administrative_area": str(tags["administrative_area"].id) if tags.get("administrative_area") else None,
                },
                request_id=_correlation_id(request),
            )

        district_id = (request.query_params.get("district_id") or "").strip()
        block_id = (request.query_params.get("block_id") or "").strip()
        mode = (request.query_params.get("mode") or "").strip().lower()

        if block_id:
            block = areas.filter(id=block_id, area_type=AdministrativeArea.AreaType.BLOCK).first()
            if not block:
                return api_error(
                    code="NOT_FOUND",
                    message="Block not found.",
                    http_status=status.HTTP_404_NOT_FOUND,
                    correlation_id=_correlation_id(request),
                )
            wards = areas.filter(parent_id=block.id, area_type=AdministrativeArea.AreaType.WARD)
            villages = areas.filter(parent_id=block.id, area_type=AdministrativeArea.AreaType.VILLAGE)
            return api_success(
                {
                    "block": AdministrativeAreaSerializer(block).data,
                    "wards": AdministrativeAreaSerializer(wards, many=True).data,
                    "villages": AdministrativeAreaSerializer(villages, many=True).data,
                },
                request_id=_correlation_id(request),
            )

        if district_id:
            district = areas.filter(id=district_id, area_type=AdministrativeArea.AreaType.DISTRICT).first()
            if not district:
                return api_error(
                    code="NOT_FOUND",
                    message="District not found.",
                    http_status=status.HTTP_404_NOT_FOUND,
                    correlation_id=_correlation_id(request),
                )
            blocks = areas.filter(parent_id=district.id, area_type=AdministrativeArea.AreaType.BLOCK)
            block_ids = list(blocks.values_list("id", flat=True))
            zones = areas.filter(parent_id=district.id, area_type=AdministrativeArea.AreaType.ZONE)
            zone_ids = list(zones.values_list("id", flat=True))
            wards = areas.filter(
                Q(parent_id=district.id) | Q(parent_id__in=zone_ids) | Q(parent_id__in=block_ids),
                area_type=AdministrativeArea.AreaType.WARD,
            )
            villages = areas.filter(
                Q(parent_id=district.id) | Q(parent_id__in=block_ids),
                area_type=AdministrativeArea.AreaType.VILLAGE,
            )
            return api_success(
                {
                    "district": AdministrativeAreaSerializer(district).data,
                    "blocks": AdministrativeAreaSerializer(blocks, many=True).data,
                    "zones": AdministrativeAreaSerializer(zones, many=True).data,
                    "wards": AdministrativeAreaSerializer(wards, many=True).data,
                    "villages": AdministrativeAreaSerializer(villages, many=True).data,
                },
                request_id=_correlation_id(request),
            )

        area_type = (request.query_params.get("area_type") or "").strip().upper()
        if area_type:
            areas = areas.filter(area_type=area_type)
        parent_id = (request.query_params.get("parent_id") or "").strip()
        if parent_id:
            areas = areas.filter(parent_id=parent_id)
        q = (request.query_params.get("q") or "").strip()
        if q:
            areas = areas.filter(Q(name__icontains=q) | Q(code__icontains=q))

        if mode == "parallel":
            return api_success(
                {
                    "states": AdministrativeAreaSerializer(
                        areas.filter(area_type=AdministrativeArea.AreaType.STATE), many=True
                    ).data,
                    "districts": AdministrativeAreaSerializer(
                        areas.filter(area_type=AdministrativeArea.AreaType.DISTRICT), many=True
                    ).data,
                    "blocks": AdministrativeAreaSerializer(
                        areas.filter(area_type=AdministrativeArea.AreaType.BLOCK), many=True
                    ).data,
                    "zones": AdministrativeAreaSerializer(
                        areas.filter(area_type=AdministrativeArea.AreaType.ZONE), many=True
                    ).data,
                    "wards": AdministrativeAreaSerializer(
                        areas.filter(area_type=AdministrativeArea.AreaType.WARD), many=True
                    ).data,
                    "villages": AdministrativeAreaSerializer(
                        areas.filter(area_type=AdministrativeArea.AreaType.VILLAGE), many=True
                    ).data,
                },
                request_id=_correlation_id(request),
            )

        return api_success(
            AdministrativeAreaSerializer(areas, many=True).data,
            request_id=_correlation_id(request),
        )

    def post(self, request):
        corr_id = _correlation_id(request)
        if not (request.user.is_superuser or request.user.role in ("supervisor", "admin", "superadmin")):
            return api_error(
                code="FORBIDDEN",
                message="Only Supervisors or Super Admins can create administrative areas.",
                http_status=status.HTTP_403_FORBIDDEN,
                correlation_id=corr_id,
            )

        serializer = AdministrativeAreaWriteSerializer(data=request.data)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid administrative area payload.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )

        data = serializer.validated_data
        if AdministrativeArea.objects.filter(code=data["code"]).exists():
            return api_error(
                code="VALIDATION_ERROR",
                message="Area code already exists.",
                field_errors={"code": ["An area with this code already exists."]},
                correlation_id=corr_id,
            )

        parent = None
        if data.get("parent"):
            parent = AdministrativeArea.objects.filter(id=data["parent"]).first()
            if not parent:
                return api_error(
                    code="VALIDATION_ERROR",
                    message="Parent area not found.",
                    field_errors={"parent": ["Invalid parent area UUID."]},
                    correlation_id=corr_id,
                )

        with transaction.atomic():
            area = AdministrativeArea.objects.create(
                name=data["name"],
                code=data["code"],
                area_type=data.get("area_type", AdministrativeArea.AreaType.ZONE),
                parent=parent,
                boundary_geojson=data.get("boundary_geojson"),
            )
            AuditService.record(
                actor=request.user,
                action="AREA_CREATED",
                entity_type="AdministrativeArea",
                entity_id=area.id,
                after_data={"name": area.name, "code": area.code, "area_type": area.area_type},
                correlation_id=corr_id,
            )
        return api_success(
            AdministrativeAreaSerializer(area).data,
            http_status=status.HTTP_201_CREATED,
            request_id=corr_id,
        )


class GeographyHierarchyDetailAPIView(APIView):
    """Retrieve, update, or delete an AdministrativeArea."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request, id):
        corr_id = _correlation_id(request)
        area = AdministrativeArea.objects.filter(id=id).first()
        if not area:
            return api_error(
                code="NOT_FOUND",
                message="Administrative area not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        return api_success(AdministrativeAreaSerializer(area).data, request_id=corr_id)

    def patch(self, request, id):
        corr_id = _correlation_id(request)
        if not (request.user.is_superuser or request.user.role in ("supervisor", "admin", "superadmin")):
            return api_error(
                code="FORBIDDEN",
                message="Only Supervisors or Super Admins can update administrative areas.",
                http_status=status.HTTP_403_FORBIDDEN,
                correlation_id=corr_id,
            )
        area = AdministrativeArea.objects.filter(id=id).first()
        if not area:
            return api_error(
                code="NOT_FOUND",
                message="Administrative area not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )

        serializer = AdministrativeAreaWriteSerializer(data=request.data, partial=True)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid administrative area update.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )

        data = serializer.validated_data
        if "code" in data and AdministrativeArea.objects.filter(code=data["code"]).exclude(id=area.id).exists():
            return api_error(
                code="VALIDATION_ERROR",
                message="Area code already exists.",
                field_errors={"code": ["Another area already uses this code."]},
                correlation_id=corr_id,
            )
        if "parent" in data and data["parent"] and str(data["parent"]) == str(area.id):
            return api_error(
                code="VALIDATION_ERROR",
                message="Area cannot be its own parent.",
                field_errors={"parent": ["Self-parenting is not allowed."]},
                correlation_id=corr_id,
            )
        for field in ("name", "code", "area_type", "boundary_geojson"):
            if field in data:
                setattr(area, field, data[field])
        if "parent" in data:
            area.parent = (
                AdministrativeArea.objects.filter(id=data["parent"]).first()
                if data["parent"]
                else None
            )
        if "boundary_geojson" in data:
            area.geometry_version += 1

        with transaction.atomic():
            area.save()
            AuditService.record(
                actor=request.user,
                action="AREA_UPDATED",
                entity_type="AdministrativeArea",
                entity_id=area.id,
                after_data={"name": area.name, "code": area.code},
                correlation_id=corr_id,
            )
        return api_success(AdministrativeAreaSerializer(area).data, request_id=corr_id)

    def put(self, request, id):
        return self.patch(request, id)

    def delete(self, request, id):
        corr_id = _correlation_id(request)
        if not (request.user.is_superuser or request.user.role in ("admin", "superadmin")):
            return api_error(
                code="FORBIDDEN",
                message="Only Super Admins can delete administrative areas.",
                http_status=status.HTTP_403_FORBIDDEN,
                correlation_id=corr_id,
            )
        area = AdministrativeArea.objects.filter(id=id).first()
        if not area:
            return api_error(
                code="NOT_FOUND",
                message="Administrative area not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        with transaction.atomic():
            AuditService.record(
                actor=request.user,
                action="AREA_DELETED",
                entity_type="AdministrativeArea",
                entity_id=area.id,
                before_data={"name": area.name, "code": area.code},
                correlation_id=corr_id,
            )
            area.delete()
        return api_success({"deleted": True, "id": str(id)}, request_id=corr_id)


class GISViewportTreesAPIView(APIView):
    """Viewport bounding-box tree query capped for map performance (Section 7.3 & 9.2)."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        corr_id = _correlation_id(request)
        qs = TreeObservationService.scoped_queryset_for_user(request.user)

        bbox_raw = (request.query_params.get("bbox") or "").strip()
        if bbox_raw:
            parts = bbox_raw.split(",")
            if len(parts) != 4:
                return api_error(
                    code="INVALID_BBOX",
                    message="bbox must be min_lon,min_lat,max_lon,max_lat.",
                    correlation_id=corr_id,
                )
            try:
                min_lon, min_lat, max_lon, max_lat = [float(p) for p in parts]
            except ValueError:
                return api_error(
                    code="INVALID_BBOX",
                    message="bbox values must be numeric.",
                    correlation_id=corr_id,
                )
            bbox_poly = Polygon.from_bbox((min_lon, min_lat, max_lon, max_lat))
            bbox_poly.srid = 4326
            qs = qs.filter(
                Q(geom__bboverlaps=bbox_poly)
                | Q(
                    geom__isnull=True,
                    longitude__gte=min_lon,
                    longitude__lte=max_lon,
                    latitude__gte=min_lat,
                    latitude__lte=max_lat,
                )
            )

        quality_status = (request.query_params.get("quality_status") or "").strip()
        if quality_status:
            qs = qs.filter(coordinate_quality_status=quality_status)

        health_status = (request.query_params.get("health_status") or "").strip()
        if health_status and health_status.lower() != "all":
            qs = qs.filter(health_status__iexact=health_status)

        capped = qs[:200]
        features = []
        for t in capped:
            first_photo = next(iter(t.photos.all()), None)
            photo_url = (
                request.build_absolute_uri(first_photo.file.url)
                if first_photo and first_photo.file
                else None
            )
            features.append(
                {
                    "type": "Feature",
                    "id": str(t.id),
                    "geometry": {
                        "type": "Point",
                        "coordinates": [float(t.longitude), float(t.latitude)],
                    },
                    "properties": {
                        "tree_tag_id": t.tree_tag_id,
                        "tree_number": t.tree_number,
                        "species_display": t.species_display,
                        "health_status": t.health_status,
                        "approval_status": t.approval_status,
                        "height_m": str(t.height_m) if t.height_m is not None else None,
                        "trunk_girth_cm": str(t.trunk_girth_cm) if t.trunk_girth_cm is not None else None,
                        "surveyor_username": t.surveyor.username if t.surveyor else None,
                        "photo_url": photo_url,
                        "captured_at": t.captured_at.isoformat() if t.captured_at else None,
                    },
                }
            )
        return api_success(
            {"type": "FeatureCollection", "count": len(features), "features": features},
            request_id=corr_id,
        )


class AuditEventListAPIView(APIView):
    """Query append-only audit events (Supervisor & Super Admin)."""

    permission_classes = [IsSupervisorOrSuperAdmin]

    def get(self, request):
        qs = AuditEvent.objects.select_related("actor").all()
        entity_id = request.query_params.get("entity_id")
        if entity_id:
            qs = qs.filter(entity_id=entity_id)
        action = request.query_params.get("action")
        if action:
            qs = qs.filter(action=action)
        items, pagination = _paginate_queryset(request, qs)
        return api_success(
            {"results": AuditEventSerializer(items, many=True).data, "pagination": pagination},
            request_id=_correlation_id(request),
        )


class GISLayerCatalogAPIView(APIView):
    """Return Section 7.2 GIS layer catalogue and Django-proxied OGC service endpoints."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        return api_success(
            GeoServerService.get_layer_catalog(request=request),
            request_id=_correlation_id(request),
        )


class GISBoundariesAPIView(APIView):
    """Return authorized AdministrativeArea boundaries as GeoJSON FeatureCollection."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        qs = AdministrativeArea.objects.all()
        area_type = (request.query_params.get("area_type") or "").strip()
        if area_type:
            qs = qs.filter(area_type=area_type.upper())

        features = []
        for area in qs:
            geometry = area.boundary_geojson
            if not geometry and area.geom:
                import json

                geometry = json.loads(area.geom.geojson)
            features.append(
                {
                    "type": "Feature",
                    "id": str(area.id),
                    "geometry": geometry,
                    "properties": {
                        "name": area.name,
                        "code": area.code,
                        "area_type": area.area_type,
                        "geometry_version": area.geometry_version,
                    },
                }
            )
        return api_success(
            {"type": "FeatureCollection", "features": features},
            request_id=_correlation_id(request),
        )


class GeoServerStatusAPIView(APIView):
    """Check GeoServer connectivity, workspace, and PostGIS datastore configuration."""

    permission_classes = [IsSupervisorOrSuperAdmin]

    def get(self, request):
        corr_id = _correlation_id(request)
        try:
            info = GeoServerService.check_status()
            return api_success(info, request_id=corr_id)
        except GeoServerUnavailableError as exc:
            return api_error(
                code="GEOSERVER_UNAVAILABLE",
                message="GeoServer is not reachable at the configured GEOSERVER_BASE_URL.",
                http_status=status.HTTP_503_SERVICE_UNAVAILABLE,
                field_errors={"geoserver": [str(exc)]},
                retryable=True,
                correlation_id=corr_id,
            )


class GeoServerPublishAPIView(APIView):
    """Provision GeoServer workspace, PostGIS datastore (DB FRI), and spatial layers."""

    permission_classes = [IsSuperAdmin]

    def post(self, request):
        corr_id = _correlation_id(request)
        try:
            result = GeoServerService.ensure_workspace_datastore_and_layers()
        except GeoServerUnavailableError as exc:
            return api_error(
                code="GEOSERVER_UNAVAILABLE",
                message="Unable to connect to GeoServer REST API.",
                http_status=status.HTTP_503_SERVICE_UNAVAILABLE,
                field_errors={"geoserver": [str(exc)]},
                retryable=True,
                correlation_id=corr_id,
            )

        AuditService.record(
            actor=request.user,
            action="GEOSERVER_LAYERS_PUBLISHED",
            entity_type="GeoServerWorkspace",
            entity_id=result["workspace"],
            after_data=result,
            correlation_id=corr_id,
        )
        return api_success(result, request_id=corr_id)


class GeoServerWMSProxyAPIView(APIView):
    """Authenticated Django proxy for GeoServer WMS services (Section 7.4)."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        corr_id = _correlation_id(request)
        params = dict(request.query_params.lists())
        flat_params = {k: v[-1] for k, v in params.items()}
        flat_params.setdefault("service", "WMS")
        flat_params.setdefault("request", "GetCapabilities")
        try:
            code, content, content_type = GeoServerService.proxy_ogc_service("wms", flat_params)
            return HttpResponse(content, status=code, content_type=content_type)
        except GeoServerUnavailableError as exc:
            return api_error(
                code="GEOSERVER_UNAVAILABLE",
                message="GeoServer WMS service is unreachable.",
                http_status=status.HTTP_503_SERVICE_UNAVAILABLE,
                field_errors={"geoserver": [str(exc)]},
                retryable=True,
                correlation_id=corr_id,
            )


class GeoServerWFSProxyAPIView(APIView):
    """Authenticated Django proxy for GeoServer WFS services (Section 7.4)."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        corr_id = _correlation_id(request)
        params = dict(request.query_params.lists())
        flat_params = {k: v[-1] for k, v in params.items()}
        flat_params.setdefault("service", "WFS")
        flat_params.setdefault("version", "2.0.0")
        flat_params.setdefault("request", "GetFeature")
        flat_params.setdefault("outputFormat", "application/json")
        try:
            code, content, content_type = GeoServerService.proxy_ogc_service("wfs", flat_params)
            return HttpResponse(content, status=code, content_type=content_type)
        except GeoServerUnavailableError as exc:
            return api_error(
                code="GEOSERVER_UNAVAILABLE",
                message="GeoServer WFS service is unreachable.",
                http_status=status.HTTP_503_SERVICE_UNAVAILABLE,
                field_errors={"geoserver": [str(exc)]},
                retryable=True,
                correlation_id=corr_id,
            )


class GeoServerWCSProxyAPIView(APIView):
    """Authenticated Django proxy for GeoServer WCS coverage services (BE-021)."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        corr_id = _correlation_id(request)
        params = dict(request.query_params.lists())
        flat_params = {k: v[-1] for k, v in params.items()}
        flat_params.setdefault("service", "WCS")
        flat_params.setdefault("version", "2.0.1")
        flat_params.setdefault("request", "GetCapabilities")
        try:
            code, content, content_type = GeoServerService.proxy_ogc_service("wcs", flat_params)
            return HttpResponse(content, status=code, content_type=content_type)
        except GeoServerUnavailableError as exc:
            return api_error(
                code="GEOSERVER_UNAVAILABLE",
                message="GeoServer WCS service is unreachable.",
                http_status=status.HTTP_503_SERVICE_UNAVAILABLE,
                field_errors={"geoserver": [str(exc)]},
                retryable=True,
                correlation_id=corr_id,
            )


class GeoServerWMTSProxyAPIView(APIView):
    """Authenticated Django proxy for GeoServer WMTS tile services (BE-021)."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        corr_id = _correlation_id(request)
        params = dict(request.query_params.lists())
        flat_params = {k: v[-1] for k, v in params.items()}
        flat_params.setdefault("service", "WMTS")
        flat_params.setdefault("request", "GetCapabilities")
        try:
            code, content, content_type = GeoServerService.proxy_ogc_service("gwc/service/wmts", flat_params)
            return HttpResponse(content, status=code, content_type=content_type)
        except GeoServerUnavailableError as exc:
            return api_error(
                code="GEOSERVER_UNAVAILABLE",
                message="GeoServer WMTS service is unreachable.",
                http_status=status.HTTP_503_SERVICE_UNAVAILABLE,
                field_errors={"geoserver": [str(exc)]},
                retryable=True,
                correlation_id=corr_id,
            )


class TreeSpeciesDetailAPIView(APIView):
    """Retrieve, update, or delete a tree species entry."""

    permission_classes = [IsSurveyorOrAbove]

    def _can_modify(self, user, species: TreeSpecies) -> bool:
        if user.is_superuser or user.role in ("supervisor", "admin", "superadmin"):
            return True
        return species.is_custom and species.created_by_id == user.id

    def get(self, request, id):
        corr_id = _correlation_id(request)
        species = TreeSpecies.objects.filter(id=id).first()
        if not species:
            return api_error(
                code="NOT_FOUND",
                message="Tree species not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        return api_success(TreeSpeciesSerializer(species).data, request_id=corr_id)

    def patch(self, request, id):
        corr_id = _correlation_id(request)
        species = TreeSpecies.objects.filter(id=id).first()
        if not species:
            return api_error(
                code="NOT_FOUND",
                message="Tree species not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        if not self._can_modify(request.user, species):
            return api_error(
                code="FORBIDDEN",
                message="You do not have permission to edit this species.",
                http_status=status.HTTP_403_FORBIDDEN,
                correlation_id=corr_id,
            )

        serializer = TreeSpeciesUpdateSerializer(data=request.data, partial=True)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid species update payload.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )
        for field, value in serializer.validated_data.items():
            setattr(species, field, value.strip() if isinstance(value, str) else value)
        with transaction.atomic():
            species.save()
            AuditService.record(
                actor=request.user,
                action="SPECIES_UPDATED",
                entity_type="TreeSpecies",
                entity_id=species.id,
                after_data={"hindi_name_hinglish": species.hindi_name_hinglish, "scientific_name": species.scientific_name},
                correlation_id=corr_id,
            )
        return api_success(TreeSpeciesSerializer(species).data, request_id=corr_id)

    def put(self, request, id):
        return self.patch(request, id)

    def delete(self, request, id):
        corr_id = _correlation_id(request)
        species = TreeSpecies.objects.filter(id=id).first()
        if not species:
            return api_error(
                code="NOT_FOUND",
                message="Tree species not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        if not self._can_modify(request.user, species):
            return api_error(
                code="FORBIDDEN",
                message="You do not have permission to delete this species.",
                http_status=status.HTTP_403_FORBIDDEN,
                correlation_id=corr_id,
            )
        with transaction.atomic():
            AuditService.record(
                actor=request.user,
                action="SPECIES_DELETED",
                entity_type="TreeSpecies",
                entity_id=species.id,
                before_data={"hindi_name_hinglish": species.hindi_name_hinglish},
                correlation_id=corr_id,
            )
            species.delete()
        return api_success({"deleted": True, "id": id}, request_id=corr_id)


class SurveySessionDetailAPIView(APIView):
    """Retrieve, update, or delete a SurveySession."""

    permission_classes = [IsSurveyorOrAbove]

    def _get_session(self, request, id):
        qs = SurveySession.objects.select_related("surveyor").all()
        if not (request.user.is_superuser or request.user.role in ("supervisor", "admin", "superadmin")):
            qs = qs.filter(surveyor=request.user)
        return qs.filter(id=id).first()

    def get(self, request, id):
        corr_id = _correlation_id(request)
        session = self._get_session(request, id)
        if not session:
            return api_error(
                code="NOT_FOUND",
                message="Survey session not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        return api_success(SurveySessionSerializer(session).data, request_id=corr_id)

    def patch(self, request, id):
        corr_id = _correlation_id(request)
        session = self._get_session(request, id)
        if not session:
            return api_error(
                code="NOT_FOUND",
                message="Survey session not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        serializer = SurveySessionUpdateSerializer(data=request.data, partial=True)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid survey session update.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )
        data = serializer.validated_data
        for field in ("survey_type", "offline_area_name", "status"):
            if field in data:
                setattr(session, field, data[field])
        if data.get("status") == SurveySession.Status.SUBMITTED and not session.submitted_at:
            session.submitted_at = timezone.now()
        session.save()
        return api_success(SurveySessionSerializer(session).data, request_id=corr_id)

    def put(self, request, id):
        return self.patch(request, id)

    def delete(self, request, id):
        corr_id = _correlation_id(request)
        session = self._get_session(request, id)
        if not session:
            return api_error(
                code="NOT_FOUND",
                message="Survey session not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        session.delete()
        return api_success({"deleted": True, "id": str(id)}, request_id=corr_id)


class AssignmentAssigneeListAPIView(APIView):
    """Return role-scoped valid assignees: Supervisors for Super Admin, Team Surveyors for Supervisor."""

    permission_classes = [IsSupervisorOrSuperAdmin]

    def get(self, request):
        corr_id = _correlation_id(request)
        is_admin = bool(request.user.is_superuser or request.user.role == User.Role.ADMIN)
        if is_admin:
            qs = User.objects.filter(role=User.Role.SUPERVISOR, is_active=True).order_by("username")
            target_role = User.Role.SUPERVISOR
        else:
            qs = User.objects.filter(
                role=User.Role.SURVEYOR, supervisor=request.user, is_active=True
            ).order_by("username")
            target_role = User.Role.SURVEYOR

        results = [
            {
                "id": u.id,
                "username": u.username,
                "email": u.email,
                "mobile_number": u.mobile_number,
                "role": u.role,
                "supervisor_id": u.supervisor_id,
            }
            for u in qs
        ]
        return api_success(
            {
                "actor_role": "admin" if is_admin else "supervisor",
                "target_role": target_role,
                "results": results,
            },
            request_id=corr_id,
        )


class SurveyAssignmentListCreateAPIView(APIView):
    """List scoped survey assignments or create a new assignment (Supervisor / Super Admin)."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        corr_id = _correlation_id(request)
        qs = SurveyAssignmentService.scoped_queryset_for_user(request.user)
        # Supervisors only see assignments given to their surveyors in the main list
        # (tiles assigned by Admin to the supervisor remain available in the Cut Tile Package dropdown)
        include_self = request.query_params.get("include_self", "").lower() in ("1", "true", "yes")
        if (
            not request.user.is_superuser
            and getattr(request.user, "role", None) == User.Role.SUPERVISOR
            and not include_self
        ):
            qs = qs.filter(assigned_to__supervisor=request.user)
        status_filter = request.query_params.get("status")
        if status_filter:
            qs = qs.filter(status=status_filter.upper())
        items, pagination = _paginate_queryset(request, qs)
        return api_success(
            {"results": SurveyAssignmentSerializer(items, many=True).data, "pagination": pagination},
            request_id=corr_id,
        )

    def post(self, request):
        corr_id = _correlation_id(request)
        if not (request.user.is_superuser or request.user.role in ("supervisor", "admin", "superadmin")):
            return api_error(
                code="FORBIDDEN",
                message="Only Supervisors or Super Admins can create survey assignments.",
                http_status=status.HTTP_403_FORBIDDEN,
                correlation_id=corr_id,
            )
        serializer = SurveyAssignmentWriteSerializer(data=request.data)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid assignment payload.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )
        try:
            assignment = SurveyAssignmentService.create_assignment(
                actor=request.user, data=serializer.validated_data, correlation_id=corr_id
            )
        except DjangoValidationError as exc:
            return api_error(
                code="VALIDATION_ERROR",
                message="Assignment validation failed.",
                field_errors=getattr(exc, "message_dict", {"detail": exc.messages}),
                correlation_id=corr_id,
            )
        return api_success(
            SurveyAssignmentSerializer(assignment).data,
            http_status=status.HTTP_201_CREATED,
            request_id=corr_id,
        )


class SurveyAssignmentDetailAPIView(APIView):
    """Retrieve, update, or delete a SurveyAssignment."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request, id):
        corr_id = _correlation_id(request)
        assignment = SurveyAssignmentService.scoped_queryset_for_user(request.user).filter(id=id).first()
        if not assignment:
            return api_error(
                code="NOT_FOUND",
                message="Survey assignment not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        return api_success(SurveyAssignmentSerializer(assignment).data, request_id=corr_id)

    def patch(self, request, id):
        corr_id = _correlation_id(request)
        if not (request.user.is_superuser or request.user.role in ("supervisor", "admin", "superadmin")):
            return api_error(
                code="FORBIDDEN",
                message="Only Supervisors or Super Admins can update assignments.",
                http_status=status.HTTP_403_FORBIDDEN,
                correlation_id=corr_id,
            )
        assignment = SurveyAssignment.objects.filter(id=id).first()
        if not assignment:
            return api_error(
                code="NOT_FOUND",
                message="Survey assignment not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        serializer = SurveyAssignmentWriteSerializer(data=request.data, partial=True)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid assignment update payload.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )
        try:
            updated = SurveyAssignmentService.update_assignment(
                actor=request.user, assignment=assignment, data=serializer.validated_data, correlation_id=corr_id
            )
        except DjangoValidationError as exc:
            return api_error(
                code="VALIDATION_ERROR",
                message="Assignment update failed.",
                field_errors=getattr(exc, "message_dict", {"detail": exc.messages}),
                correlation_id=corr_id,
            )
        return api_success(SurveyAssignmentSerializer(updated).data, request_id=corr_id)

    def put(self, request, id):
        return self.patch(request, id)

    def delete(self, request, id):
        corr_id = _correlation_id(request)
        if not (request.user.is_superuser or request.user.role in ("supervisor", "admin", "superadmin")):
            return api_error(
                code="FORBIDDEN",
                message="Only Supervisors or Super Admins can delete assignments.",
                http_status=status.HTTP_403_FORBIDDEN,
                correlation_id=corr_id,
            )
        assignment = SurveyAssignment.objects.filter(id=id).first()
        if not assignment:
            return api_error(
                code="NOT_FOUND",
                message="Survey assignment not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        result = SurveyAssignmentService.delete_assignment(
            actor=request.user, assignment=assignment, correlation_id=corr_id
        )
        return api_success(result, request_id=corr_id)


class AssignmentAllMapTilesAPIView(APIView):
    """Return all assigned cut tile packages scoped to the current user so the map can show them all together."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        corr_id = _correlation_id(request)
        qs = SurveyAssignmentService.scoped_queryset_for_user(request.user).select_related(
            "assigned_to", "assigned_to__supervisor", "assigned_by", "area"
        )
        include_self = request.query_params.get("include_self", "").lower() in ("1", "true", "yes")
        if (
            not request.user.is_superuser
            and getattr(request.user, "role", None) == User.Role.SUPERVISOR
            and not include_self
        ):
            qs = qs.filter(assigned_to__supervisor=request.user)
        status_filter = request.query_params.get("status")
        if status_filter:
            qs = qs.filter(status=status_filter.upper())
        assigned_to_id = request.query_params.get("assigned_to")
        if assigned_to_id:
            qs = qs.filter(assigned_to_id=assigned_to_id)

        tiles = []
        total_tiles_count = 0
        assignment_ids = set()
        min_lon = float("inf")
        min_lat = float("inf")
        max_lon = float("-inf")
        max_lat = float("-inf")

        for a in qs.prefetch_related("tile_packages"):
            sender = a.assigned_by or getattr(a.assigned_to, "supervisor", None)
            for p in a.tile_packages.order_by("-created_at"):
                tm = p.tile_manifest or {}
                bbox = p.bbox or tm.get("bbox")
                if bbox and len(bbox) == 4:
                    min_lon = min(min_lon, float(bbox[0]))
                    min_lat = min(min_lat, float(bbox[1]))
                    max_lon = max(max_lon, float(bbox[2]))
                    max_lat = max(max_lat, float(bbox[3]))
                assignment_ids.add(str(a.id))
                total_tiles_count += int(p.total_tiles or 0)
                overlap_ctx = TileCutterService.get_tile_overlap_context(p)
                tiles.append(
                    {
                        "assignment_id": str(a.id),
                        "assignment_title": a.title,
                        "assignment_type": a.assignment_type,
                        "status": a.status,
                        "assigned_to": a.assigned_to_id,
                        "assigned_to_username": a.assigned_to.username,
                        "assigned_to_email": a.assigned_to.email,
                        "assigned_by": sender.id if sender else None,
                        "assigned_by_username": sender.username if sender else None,
                        "package_id": str(p.id),
                        "package_name": p.package_name,
                        "total_tiles": p.total_tiles,
                        "min_zoom": p.min_zoom,
                        "max_zoom": p.max_zoom,
                        "tile_format": p.tile_format,
                        "bbox": bbox,
                        "cropped_bbox": tm.get("cropped_bbox"),
                        "cropped_preview_url": tm.get("cropped_preview_url"),
                        "polygons_geojson": tm.get("polygons_geojson"),
                        "source_raster_title": tm.get("source_raster_title"),
                        "existing_trees_count": overlap_ctx["existing_trees_count"],
                        "existing_trees": overlap_ctx["existing_trees"],
                        "overlapping_tiles_count": overlap_ctx["overlapping_tiles_count"],
                        "overlapping_tiles": overlap_ctx["overlapping_tiles"],
                    }
                )

        combined_bbox = (
            [round(min_lon, 6), round(min_lat, 6), round(max_lon, 6), round(max_lat, 6)]
            if tiles and min_lon < float("inf")
            else None
        )
        return api_success(
            {
                "total_assignments": len(assignment_ids),
                "total_tile_packages": len(tiles),
                "total_tiles": total_tiles_count,
                "combined_bbox": combined_bbox,
                "tiles": tiles,
            },
            request_id=corr_id,
        )


class NotificationListAPIView(APIView):
    """List current user's notifications with unread count."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        corr_id = _correlation_id(request)
        base_qs = Notification.objects.select_related("recipient", "sender", "assignment", "tile_package").filter(
            recipient=request.user
        )
        unread_count = base_qs.filter(is_read=False).count()
        qs = base_qs
        is_read_param = request.query_params.get("is_read")
        if is_read_param is not None and is_read_param != "":
            qs = qs.filter(is_read=is_read_param.lower() in ("1", "true", "yes"))
        items, pagination = _paginate_queryset(request, qs)
        return api_success(
            {
                "unread_count": unread_count,
                "results": NotificationSerializer(items, many=True).data,
                "pagination": pagination,
            },
            request_id=corr_id,
        )


class NotificationMarkReadAPIView(APIView):
    """Mark a single notification as read."""

    permission_classes = [IsSurveyorOrAbove]

    def patch(self, request, id):
        corr_id = _correlation_id(request)
        notif = Notification.objects.select_related("recipient", "sender", "assignment", "tile_package").filter(
            id=id, recipient=request.user
        ).first()
        if not notif:
            return api_error(
                code="NOT_FOUND",
                message="Notification not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        if not notif.is_read:
            notif.is_read = True
            notif.read_at = timezone.now()
            notif.save(update_fields=["is_read", "read_at"])
        return api_success(NotificationSerializer(notif).data, request_id=corr_id)

    def post(self, request, id):
        return self.patch(request, id)


class NotificationReadAllAPIView(APIView):
    """Mark all unread notifications for the current user as read."""

    permission_classes = [IsSurveyorOrAbove]

    def post(self, request):
        corr_id = _correlation_id(request)
        updated = Notification.objects.filter(recipient=request.user, is_read=False).update(
            is_read=True, read_at=timezone.now()
        )
        return api_success({"marked_read": updated, "unread_count": 0}, request_id=corr_id)


class NotificationDetailAPIView(APIView):
    """Retrieve or delete a single notification belonging to the current user."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request, id):
        corr_id = _correlation_id(request)
        notif = Notification.objects.select_related("recipient", "sender", "assignment", "tile_package").filter(
            id=id, recipient=request.user
        ).first()
        if not notif:
            return api_error(
                code="NOT_FOUND",
                message="Notification not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        return api_success(NotificationSerializer(notif).data, request_id=corr_id)

    def delete(self, request, id):
        corr_id = _correlation_id(request)
        notif = Notification.objects.filter(id=id, recipient=request.user).first()
        if not notif:
            return api_error(
                code="NOT_FOUND",
                message="Notification not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        notif.delete()
        return api_success({"deleted": True, "id": str(id)}, request_id=corr_id)


class MediaUploadDetailAPIView(APIView):
    """Retrieve or delete a TreePhoto upload session and its stored file."""

    permission_classes = [IsSurveyorOrAbove]

    def _get_photo(self, request, id):
        qs = TreePhoto.objects.all()
        if not (request.user.is_superuser or request.user.role in ("supervisor", "admin", "superadmin")):
            qs = qs.filter(uploaded_by=request.user)
        return qs.filter(id=id).first()

    def get(self, request, id):
        corr_id = _correlation_id(request)
        photo = self._get_photo(request, id)
        if not photo:
            return api_error(
                code="NOT_FOUND",
                message="Photo upload not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        return api_success(TreePhotoSerializer(photo, context={"request": request}).data, request_id=corr_id)

    def delete(self, request, id):
        corr_id = _correlation_id(request)
        photo = self._get_photo(request, id)
        if not photo:
            return api_error(
                code="NOT_FOUND",
                message="Photo upload not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        if photo.file:
            photo.file.delete(save=False)
        photo.delete()
        return api_success({"deleted": True, "id": str(id)}, request_id=corr_id)


class AdminUserListCreateAPIView(APIView):
    """List platform users (Supervisor/Super Admin) or create a user (Super Admin)."""

    permission_classes = [IsSupervisorOrSuperAdmin]

    def get(self, request):
        corr_id = _correlation_id(request)
        qs = User.objects.all().order_by("id")
        role = request.query_params.get("role")
        if role:
            qs = qs.filter(role=role)
        search = (request.query_params.get("search") or "").strip()
        if search:
            qs = qs.filter(
                Q(username__icontains=search)
                | Q(email__icontains=search)
                | Q(mobile_number__icontains=search)
            )
        items, pagination = _paginate_queryset(request, qs)
        return api_success(
            {"results": AdminUserSerializer(items, many=True).data, "pagination": pagination},
            request_id=corr_id,
        )

    def post(self, request):
        corr_id = _correlation_id(request)
        if not (request.user.is_superuser or request.user.role in ("admin", "superadmin")):
            return api_error(
                code="FORBIDDEN",
                message="Only Super Admins can create users via admin API.",
                http_status=status.HTTP_403_FORBIDDEN,
                correlation_id=corr_id,
            )
        serializer = AdminUserCreateSerializer(data=request.data)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid user payload.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )
        user = AdminUserService.create_user(
            actor=request.user, data=serializer.validated_data, correlation_id=corr_id
        )
        return api_success(
            AdminUserSerializer(user).data,
            http_status=status.HTTP_201_CREATED,
            request_id=corr_id,
        )


class AdminUserDetailAPIView(APIView):
    """Retrieve, update, or deactivate a user (Super Admin)."""

    permission_classes = [IsSuperAdmin]

    def get(self, request, id):
        corr_id = _correlation_id(request)
        target = User.objects.filter(id=id).first()
        if not target:
            return api_error(
                code="NOT_FOUND",
                message="User not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        return api_success(AdminUserSerializer(target).data, request_id=corr_id)

    def patch(self, request, id):
        corr_id = _correlation_id(request)
        target = User.objects.filter(id=id).first()
        if not target:
            return api_error(
                code="NOT_FOUND",
                message="User not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        serializer = AdminUserUpdateSerializer(data=request.data, partial=True)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid user update payload.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )
        try:
            updated = AdminUserService.update_user(
                actor=request.user, target_user=target, data=serializer.validated_data, correlation_id=corr_id
            )
        except DjangoValidationError as exc:
            return api_error(
                code="VALIDATION_ERROR",
                message="User update failed.",
                field_errors=getattr(exc, "message_dict", {"detail": exc.messages}),
                correlation_id=corr_id,
            )
        return api_success(AdminUserSerializer(updated).data, request_id=corr_id)

    def put(self, request, id):
        return self.patch(request, id)

    def delete(self, request, id):
        corr_id = _correlation_id(request)
        target = User.objects.filter(id=id).first()
        if not target:
            return api_error(
                code="NOT_FOUND",
                message="User not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        reason = request.data.get("reason", "") if isinstance(request.data, dict) else ""
        try:
            result = AdminUserService.deactivate_user(
                actor=request.user, target_user=target, reason=reason, correlation_id=corr_id
            )
        except DjangoValidationError as exc:
            return api_error(
                code="VALIDATION_ERROR",
                message="User deactivation failed.",
                field_errors=getattr(exc, "message_dict", {"detail": exc.messages}),
                correlation_id=corr_id,
            )
        return api_success(result, request_id=corr_id)


class TilePackageListCreateAPIView(APIView):
    """List offline map tile packages or cut tiles for a selected State/District/Block."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        corr_id = _correlation_id(request)
        qs = OfflineMapPackage.objects.select_related("area", "area__parent", "area__parent__parent").all()
        area_id = (request.query_params.get("area_id") or "").strip()
        if area_id:
            qs = qs.filter(area_id=area_id)
        items, pagination = _paginate_queryset(request, qs)
        return api_success(
            {"results": OfflineMapPackageSerializer(items, many=True).data, "pagination": pagination},
            request_id=corr_id,
        )

    def post(self, request):
        corr_id = _correlation_id(request)
        serializer = TileCutRequestSerializer(data=request.data)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid tile cut request.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )

        data = serializer.validated_data
        area = None
        if data.get("area_id"):
            area = AdministrativeArea.objects.filter(id=data["area_id"]).first()
            if not area:
                return api_error(
                    code="NOT_FOUND",
                    message="Selected administrative area not found.",
                    http_status=status.HTTP_404_NOT_FOUND,
                    correlation_id=corr_id,
                )

        assignment = None
        if data.get("assignment_id"):
            assignment = SurveyAssignment.objects.filter(id=data["assignment_id"]).first()
            if not assignment:
                return api_error(
                    code="NOT_FOUND",
                    message="Selected survey assignment not found.",
                    http_status=status.HTTP_404_NOT_FOUND,
                    correlation_id=corr_id,
                )

        try:
            pkg = TileCutterService.cut_tiles(
                actor=request.user,
                area=area,
                min_zoom=data["min_zoom"],
                max_zoom=data["max_zoom"],
                tile_format=data["tile_format"],
                layer_set=data.get("layer_set"),
                bbox_override=data.get("bbox"),
                polygons_geojson=data.get("polygons_geojson"),
                package_name=data.get("package_name", ""),
                assignment=assignment,
                area_hierarchy=data.get("area_hierarchy"),
                correlation_id=corr_id,
            )
        except DjangoValidationError as exc:
            return api_error(
                code="TILE_CUT_ERROR",
                message="Unable to cut tiles for the selected area.",
                field_errors=getattr(exc, "message_dict", {"detail": exc.messages}),
                correlation_id=corr_id,
            )

        pkg_payload = OfflineMapPackageSerializer(pkg).data
        pkg_payload["overlap_summary"] = TileCutterService.get_tile_overlap_context(pkg)
        return api_success(
            pkg_payload,
            http_status=status.HTTP_201_CREATED,
            request_id=corr_id,
        )


class RasterTileListUploadAPIView(APIView):
    """Upload a GeoTIFF/TIFF tile, auto-detect State/District/Block via PostGIS, and return PNG map preview."""

    permission_classes = [IsSurveyorOrAbove]

    @staticmethod
    def _parse_supervisor_ids(raw_data):
        raw_vals = []
        if hasattr(raw_data, "getlist"):
            raw_vals = raw_data.getlist("supervisor_ids") or raw_data.getlist("shared_supervisor_ids")
        if not raw_vals:
            val = raw_data.get("supervisor_ids") if hasattr(raw_data, "get") else None
            if val is None and hasattr(raw_data, "get"):
                val = raw_data.get("shared_supervisor_ids")
            if isinstance(val, (list, tuple)):
                raw_vals = list(val)
            elif isinstance(val, str) and val.strip():
                s = val.strip()
                if s.startswith("["):
                    try:
                        parsed = json.loads(s)
                        if isinstance(parsed, list):
                            raw_vals = parsed
                    except Exception:
                        raw_vals = []
                else:
                    raw_vals = [p.strip() for p in s.split(",") if p.strip()]
        ids = []
        for item in raw_vals:
            if isinstance(item, str) and "," in item:
                for sub in item.split(","):
                    if sub.strip().isdigit():
                        ids.append(int(sub.strip()))
            elif str(item).strip().isdigit():
                ids.append(int(str(item).strip()))
        return list(dict.fromkeys(ids))

    def get(self, request):
        corr_id = _correlation_id(request)
        qs = (
            UploadedRasterTile.objects.select_related("detected_area", "uploaded_by")
            .prefetch_related("shared_with_supervisors")
            .all()
        )
        is_admin = bool(request.user.is_superuser or request.user.role in ("admin", "superadmin"))
        if not is_admin:
            qs = qs.filter(Q(uploaded_by=request.user) | Q(shared_with_supervisors=request.user)).distinct()
        serializer = UploadedRasterTileSerializer(qs, many=True, context={"request": request})
        return api_success({"results": serializer.data}, request_id=corr_id)

    def post(self, request):
        corr_id = _correlation_id(request)
        uploaded_file = request.FILES.get("file") or request.FILES.get("tiff_file")
        if not uploaded_file:
            return api_error(
                code="VALIDATION_ERROR",
                message="Please attach a .tif or .tiff file in 'file'.",
                field_errors={"file": ["A GeoTIFF/TIFF file is required."]},
                correlation_id=corr_id,
            )
        fname = (uploaded_file.name or "").lower()
        if not (fname.endswith(".tif") or fname.endswith(".tiff")):
            return api_error(
                code="VALIDATION_ERROR",
                message="Only .tif or .tiff raster files are supported.",
                field_errors={"file": ["Only .tif / .tiff files are allowed."]},
                correlation_id=corr_id,
            )

        title = (request.data.get("title") or "").strip() or os.path.splitext(uploaded_file.name)[0]
        fallback_area_id = request.data.get("area_id") or None
        raster_obj = UploadedRasterTile.objects.create(
            title=title[:180],
            tiff_file=uploaded_file,
            uploaded_by=request.user,
        )
        try:
            RasterTileService.process_uploaded_tiff(raster_obj, fallback_area_id=fallback_area_id)
        except Exception as exc:
            logger.exception("Failed to parse GeoTIFF %s", raster_obj.id)
            raster_obj.delete()
            return api_error(
                code="RASTER_PARSE_ERROR",
                message=f"Could not read TIFF raster: {exc}",
                correlation_id=corr_id,
            )

        is_admin = bool(request.user.is_superuser or request.user.role in ("admin", "superadmin"))
        if is_admin:
            sup_ids = self._parse_supervisor_ids(request.data)
            if sup_ids:
                sups = User.objects.filter(id__in=sup_ids, role="supervisor")
                raster_obj.shared_with_supervisors.set(sups)

        return api_success(
            UploadedRasterTileSerializer(raster_obj, context={"request": request}).data,
            http_status=status.HTTP_201_CREATED,
            request_id=corr_id,
        )


class RasterTileDetailAPIView(APIView):
    """Retrieve, allocate supervisors, or delete an uploaded GeoTIFF/TIFF tile."""

    permission_classes = [IsSurveyorOrAbove]

    def patch(self, request, id):
        corr_id = _correlation_id(request)
        if not (request.user.is_superuser or request.user.role in ("admin", "superadmin")):
            return api_error(
                code="FORBIDDEN",
                message="Only Admins can allocate GeoTIFF files to supervisors.",
                http_status=status.HTTP_403_FORBIDDEN,
                correlation_id=corr_id,
            )
        raster_obj = UploadedRasterTile.objects.filter(id=id).first()
        if not raster_obj:
            return api_error(
                code="NOT_FOUND",
                message="Uploaded TIFF raster not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        sup_ids = RasterTileListUploadAPIView._parse_supervisor_ids(request.data)
        sups = User.objects.filter(id__in=sup_ids, role="supervisor")
        raster_obj.shared_with_supervisors.set(sups)
        return api_success(
            UploadedRasterTileSerializer(raster_obj, context={"request": request}).data,
            request_id=corr_id,
        )

    def delete(self, request, id):
        corr_id = _correlation_id(request)
        raster_obj = UploadedRasterTile.objects.filter(id=id).first()
        if not raster_obj:
            return api_error(
                code="NOT_FOUND",
                message="Uploaded TIFF raster not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        is_admin = bool(request.user.is_superuser or request.user.role in ("admin", "superadmin"))
        if not is_admin and raster_obj.uploaded_by_id != request.user.id:
            return api_error(
                code="FORBIDDEN",
                message="You can only delete GeoTIFF files that you uploaded.",
                http_status=status.HTTP_403_FORBIDDEN,
                correlation_id=corr_id,
            )
        raster_obj.delete()
        return api_success({"deleted": True, "id": str(id)}, request_id=corr_id)


class TilePackageDetailAPIView(APIView):
    """Retrieve or delete a cut offline tile package."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request, id):
        corr_id = _correlation_id(request)
        pkg = OfflineMapPackage.objects.select_related("area").filter(id=id).first()
        if not pkg:
            return api_error(
                code="NOT_FOUND",
                message="Tile package not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        return api_success(OfflineMapPackageSerializer(pkg).data, request_id=corr_id)

    def delete(self, request, id):
        corr_id = _correlation_id(request)
        pkg = OfflineMapPackage.objects.filter(id=id).first()
        if not pkg:
            return api_error(
                code="NOT_FOUND",
                message="Tile package not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        if not (request.user.is_superuser or request.user.role in ("supervisor", "admin", "superadmin")) and pkg.created_by_id != request.user.id:
            return api_error(
                code="FORBIDDEN",
                message="You do not have permission to delete this tile package.",
                http_status=status.HTTP_403_FORBIDDEN,
                correlation_id=corr_id,
            )
        pkg.delete()
        return api_success({"deleted": True, "id": str(id)}, request_id=corr_id)


class UserMonitoringAPIView(APIView):
    """Return all users' monitoring telemetry: last_login, last_logout, latest lat/lon, and battery health."""

    permission_classes = [IsSupervisorOrSuperAdmin]

    @staticmethod
    def _battery_health_label(pct):
        if pct is None:
            return None
        val = max(0, min(100, int(pct)))
        return f"{val}%"

    def get(self, request):
        corr_id = _correlation_id(request)
        qs = User.objects.select_related("supervisor").all().order_by("id")
        is_admin = bool(request.user.is_superuser or getattr(request.user, "role", None) in ("admin", "superadmin"))
        if not is_admin:
            qs = qs.filter(Q(id=request.user.id) | Q(supervisor=request.user))

        role_filter = (request.query_params.get("role") or "").strip().lower()
        if role_filter:
            qs = qs.filter(role=role_filter)
        search = (request.query_params.get("search") or "").strip()
        if search:
            qs = qs.filter(
                Q(username__icontains=search)
                | Q(email__icontains=search)
                | Q(mobile_number__icontains=search)
            )

        users = list(qs)
        user_ids = [u.id for u in users]
        latest_logs = {}
        for log in SurveyorLocationLog.objects.filter(surveyor_id__in=user_ids).order_by("surveyor_id", "-recorded_at"):
            if log.surveyor_id not in latest_logs:
                latest_logs[log.surveyor_id] = log

        results = []
        for u in users:
            log = latest_logs.get(u.id)
            bat = log.battery_pct if log else None
            results.append(
                {
                    "id": u.id,
                    "username": u.username,
                    "email": u.email,
                    "mobile_number": u.mobile_number,
                    "role": u.role,
                    "is_active": u.is_active,
                    "supervisor_username": u.supervisor.username if u.supervisor else None,
                    "last_login": u.last_login.isoformat() if u.last_login else None,
                    "login_latitude": float(u.login_latitude) if u.login_latitude is not None else None,
                    "login_longitude": float(u.login_longitude) if u.login_longitude is not None else None,
                    "last_logout": u.last_logout.isoformat() if u.last_logout else None,
                    "logout_latitude": float(u.logout_latitude) if u.logout_latitude is not None else None,
                    "logout_longitude": float(u.logout_longitude) if u.logout_longitude is not None else None,
                    # "latitude": float(log.latitude) if log and log.latitude is not None else None,
                    # "longitude": float(log.longitude) if log and log.longitude is not None else None,
                    "battery_pct": bat,
                    "battery_health": self._battery_health_label(bat),
                    "is_online": log.is_online if log else False,
                    "last_location_at": log.recorded_at.isoformat() if log and log.recorded_at else None,
                }
            )

        return api_success(
            {
                "total_users": len(results),
                "results": results,
            },
            request_id=corr_id,
        )


class ReportTemplatesAPIView(APIView):
    """List available departmental report templates and export formats."""

    permission_classes = [IsSupervisorOrSuperAdmin]

    def get(self, request):
        corr_id = _correlation_id(request)
        return api_success(
            {
                "templates": ReportingService.TEMPLATES,
                "formats": ["json", "csv", "xlsx"],
            },
            request_id=corr_id,
        )


class ReportExportAPIView(APIView):
    """Generate and export departmental reports in JSON, CSV, or Excel (.xlsx)."""

    permission_classes = [IsSupervisorOrSuperAdmin]

    def _handle(self, request, params):
        corr_id = _correlation_id(request)
        template_key = params.get("template") or "operational_overview"
        export_fmt = (params.get("format") or "json").strip().lower()
        date_from = (params.get("date_from") or "").strip()
        date_to = (params.get("date_to") or "").strip()

        if export_fmt not in ("json", "csv", "xlsx"):
            return api_error(
                code="VALIDATION_ERROR",
                message="format must be one of: json, csv, xlsx.",
                correlation_id=corr_id,
            )
        try:
            report = ReportingService.generate_report(
                user=request.user,
                template_key=template_key,
                date_from=date_from,
                date_to=date_to,
            )
        except DjangoValidationError as exc:
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid report request.",
                field_errors=getattr(exc, "message_dict", {"detail": exc.messages}),
                correlation_id=corr_id,
            )

        if export_fmt == "csv":
            raw = ReportingService.build_csv_bytes(report["headers"], report["rows"])
            resp = HttpResponse(raw, content_type="text/csv; charset=utf-8")
            resp["Content-Disposition"] = f'attachment; filename="{report["template"]}_report.csv"'
            return resp
        if export_fmt == "xlsx":
            raw = ReportingService.build_xlsx_bytes(report["template"], report["headers"], report["rows"])
            resp = HttpResponse(
                raw,
                content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
            resp["Content-Disposition"] = f'attachment; filename="{report["template"]}_report.xlsx"'
            return resp

        return api_success(report, request_id=corr_id)

    def get(self, request):
        return self._handle(request, request.query_params)

    def post(self, request):
        return self._handle(request, request.data)


class TilePackageDownloadAPIView(APIView):
    """Download cut tile package as signed JSON manifest or SQLite MBTiles container."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request, id):
        corr_id = _correlation_id(request)
        pkg = OfflineMapPackage.objects.select_related("area").filter(id=id).first()
        if not pkg:
            return api_error(
                code="NOT_FOUND",
                message="Tile package not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )

        dl_format = (
            request.query_params.get("type")
            or request.query_params.get("download_type")
            or "json"
        ).lower()
        base_name = pkg.area.code if pkg.area else "".join(
            ch if (ch.isalnum() or ch in ("-", "_")) else "_"
            for ch in (pkg.package_name or "CUSTOM").strip()
        ).strip("_") or "CUSTOM"
        if dl_format == "mbtiles":
            raw = TileCutterService.build_mbtiles_bytes(pkg)
            resp = HttpResponse(raw, content_type="application/vnd.sqlite3")
            resp["Content-Disposition"] = f'attachment; filename="{base_name}_z{pkg.min_zoom}-{pkg.max_zoom}.mbtiles"'
            return resp

        manifest_data = dict(pkg.tile_manifest or {})
        manifest_data.update(TileCutterService.get_tile_overlap_context(pkg))
        resp = HttpResponse(
            json.dumps(manifest_data, indent=2),
            content_type="application/json",
        )
        resp["Content-Disposition"] = f'attachment; filename="{base_name}_manifest.json"'
        return resp


class AssignmentDownloadManifestAPIView(APIView):
    """Generate offline preload manifest + tile cut for an assignment (Section 9.2)."""

    permission_classes = [IsSurveyorOrAbove]

    def post(self, request, id):
        corr_id = _correlation_id(request)
        assignment = SurveyAssignmentService.scoped_queryset_for_user(request.user).filter(id=id).first()
        if not assignment:
            return api_error(
                code="NOT_FOUND",
                message="Survey assignment not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        pkg = assignment.tile_packages.order_by("-created_at").first()
        if not pkg:
            if not assignment.area:
                return api_error(
                    code="VALIDATION_ERROR",
                    message="Assignment does not have a cut tile package or area linked.",
                    correlation_id=corr_id,
                )

            min_zoom = int(request.data.get("min_zoom", 12))
            max_zoom = int(request.data.get("max_zoom", 16))
            try:
                pkg = TileCutterService.cut_tiles(
                    actor=request.user,
                    area=assignment.area,
                    min_zoom=min_zoom,
                    max_zoom=max_zoom,
                    assignment=assignment,
                    correlation_id=corr_id,
                )
            except DjangoValidationError as exc:
                return api_error(
                    code="TILE_CUT_ERROR",
                    message="Unable to generate assignment tile package.",
                    field_errors=getattr(exc, "message_dict", {"detail": exc.messages}),
                    correlation_id=corr_id,
                )

        overlap_ctx = TileCutterService.get_tile_overlap_context(pkg)
        return api_success(
            {
                "assignment": SurveyAssignmentSerializer(assignment).data,
                "tile_package": OfflineMapPackageSerializer(pkg).data,
                "species_count": TreeSpecies.objects.count(),
                "form_schema_version": "tree-form-1.0",
                "existing_trees_count": overlap_ctx["existing_trees_count"],
                "existing_trees": overlap_ctx["existing_trees"],
                "overlapping_tiles_count": overlap_ctx["overlapping_tiles_count"],
                "overlapping_tiles": overlap_ctx["overlapping_tiles"],
            },
            http_status=status.HTTP_201_CREATED,
            request_id=corr_id,
        )


def tile_cutter_page(request):
    """Render the All-India State -> District -> Block & Tile Cutter UI."""
    return render(request, "myapp/tile_cutter.html")


def areas_page(request):
    """Render the AdministrativeArea hierarchy & PostGIS/GeoServer boundary UI."""
    return render(request, "myapp/areas.html")


def gis_map_page(request):
    """Render the Live GIS Tree Map & Layer Explorer UI."""
    return render(request, "myapp/gis_map.html")


def assignments_page(request):
    """Render the Survey Assignments & Manifest Generator UI."""
    return render(request, "myapp/assignments.html")


def validation_page(request):
    """Render the Supervisor Validation & Approval Queue UI."""
    return render(request, "myapp/validation.html")


def user_monitoring_page(request):
    """Render the Admin & Supervisor User Monitoring UI."""
    return render(request, "myapp/user_monitoring.html")


def reports_page(request):
    """Render the Admin & Supervisor Reports & Exports UI."""
    return render(request, "myapp/reports.html")


def sync_monitor_page(request):
    """Render the Offline SQLite Sync Policy & Batch Monitor UI."""
    return render(request, "myapp/sync_monitor.html")


def admin_portal_page(request):
    """Render the Species Catalog, User Management & Audit Trail UI."""
    return render(request, "myapp/admin_portal.html")


def team_hierarchy_page(request):
    """Render Role-Based Hierarchy Drilldown (Admin -> Supervisors -> Surveyors -> Surveys)."""
    return render(request, "myapp/team_hierarchy.html")


def profile_page(request):
    """Render dedicated Profile Details & Change Password page."""
    return render(request, "myapp/profile.html")


def _annotated_supervisors_qs():
    return (
        User.objects.filter(role=User.Role.SUPERVISOR)
        .annotate(
            surveyor_count=Count("team_surveyors", distinct=True),
            survey_count=Count("team_surveyors__tree_observations", distinct=True),
        )
        .order_by("id")
    )


def _annotated_surveyors_qs():
    return (
        User.objects.select_related("supervisor")
        .filter(role=User.Role.SURVEYOR)
        .annotate(
            survey_count=Count("tree_observations", distinct=True),
            approved_count=Count(
                "tree_observations",
                filter=Q(tree_observations__approval_status=TreeObservation.ApprovalStatus.APPROVED),
                distinct=True,
            ),
            pending_count=Count(
                "tree_observations",
                filter=Q(tree_observations__approval_status=TreeObservation.ApprovalStatus.PENDING_REVIEW),
                distinct=True,
            ),
        )
        .order_by("id")
    )


class HierarchySupervisorListCreateAPIView(APIView):
    """Super Admin API to list all Supervisors (with counts) or create a new Supervisor."""

    permission_classes = [IsSuperAdmin]

    def get(self, request):
        corr_id = _correlation_id(request)
        qs = _annotated_supervisors_qs()
        search = (request.query_params.get("search") or "").strip()
        if search:
            qs = qs.filter(
                Q(username__icontains=search)
                | Q(email__icontains=search)
                | Q(mobile_number__icontains=search)
            )
        items, pagination = _paginate_queryset(request, qs)
        return api_success(
            {
                "role_scope": "admin",
                "results": SupervisorNodeSerializer(items, many=True).data,
                "pagination": pagination,
            },
            request_id=corr_id,
        )

    def post(self, request):
        corr_id = _correlation_id(request)
        payload = request.data.copy() if hasattr(request.data, "copy") else dict(request.data)
        payload["role"] = User.Role.SUPERVISOR
        payload.pop("supervisor_id", None)

        serializer = AdminUserCreateSerializer(data=payload)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid supervisor payload.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )

        user = AdminUserService.create_user(
            actor=request.user, data=serializer.validated_data, correlation_id=corr_id
        )
        annotated = _annotated_supervisors_qs().get(pk=user.pk)
        return api_success(
            SupervisorNodeSerializer(annotated).data,
            http_status=status.HTTP_201_CREATED,
            request_id=corr_id,
        )


class HierarchySupervisorDetailAPIView(APIView):
    """Super Admin API to view, edit, or delete a Supervisor."""

    permission_classes = [IsSuperAdmin]

    def _get_supervisor(self, id):
        return _annotated_supervisors_qs().filter(id=id).first()

    def get(self, request, id):
        corr_id = _correlation_id(request)
        sup = self._get_supervisor(id)
        if not sup:
            return api_error(
                code="NOT_FOUND",
                message="Supervisor not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        return api_success(SupervisorNodeSerializer(sup).data, request_id=corr_id)

    def patch(self, request, id):
        corr_id = _correlation_id(request)
        sup = self._get_supervisor(id)
        if not sup:
            return api_error(
                code="NOT_FOUND",
                message="Supervisor not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        payload = request.data.copy() if hasattr(request.data, "copy") else dict(request.data)
        payload.pop("role", None)
        payload.pop("supervisor_id", None)
        serializer = AdminUserUpdateSerializer(data=payload, partial=True)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid supervisor update payload.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )
        try:
            updated = AdminUserService.update_user(
                actor=request.user,
                target_user=sup,
                data=serializer.validated_data,
                correlation_id=corr_id,
            )
        except DjangoValidationError as exc:
            return api_error(
                code="VALIDATION_ERROR",
                message="Supervisor update failed.",
                field_errors=getattr(exc, "message_dict", {"detail": exc.messages}),
                correlation_id=corr_id,
            )
        refetched = self._get_supervisor(updated.id)
        return api_success(SupervisorNodeSerializer(refetched).data, request_id=corr_id)

    def put(self, request, id):
        return self.patch(request, id)

    def delete(self, request, id):
        corr_id = _correlation_id(request)
        sup = self._get_supervisor(id)
        if not sup:
            return api_error(
                code="NOT_FOUND",
                message="Supervisor not found.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        if sup.pk == request.user.pk:
            return api_error(
                code="VALIDATION_ERROR",
                message="You cannot delete your own account.",
                correlation_id=corr_id,
            )

        soft = str(request.query_params.get("soft", "")).lower() == "true"
        if soft:
            result = AdminUserService.deactivate_user(
                actor=request.user, target_user=sup, correlation_id=corr_id
            )
            return api_success(result, request_id=corr_id)

        sup_id = sup.id
        before = {"email": sup.email, "username": sup.username, "role": sup.role}
        with transaction.atomic():
            AuditService.record(
                actor=request.user,
                action="SUPERVISOR_DELETED",
                entity_type="CustomUser",
                entity_id=sup_id,
                before_data=before,
                correlation_id=corr_id,
            )
            sup.delete()
        return api_success({"deleted": True, "id": sup_id}, request_id=corr_id)


class HierarchySurveyorListCreateAPIView(APIView):
    """List Surveyors under a Supervisor (Super Admin or scoped Supervisor) and add Surveyors."""

    permission_classes = [IsSupervisorOrSuperAdmin]

    def get(self, request):
        corr_id = _correlation_id(request)
        is_admin = request.user.is_superuser or request.user.role == User.Role.ADMIN
        qs = _annotated_surveyors_qs()

        sup_param = (request.query_params.get("supervisor_id") or "").strip()
        if is_admin:
            if sup_param:
                qs = qs.filter(supervisor_id=sup_param)
        else:
            if sup_param and str(request.user.id) != str(sup_param):
                return api_error(
                    code="FORBIDDEN",
                    message="Supervisors can only view surveyors assigned under them.",
                    http_status=status.HTTP_403_FORBIDDEN,
                    correlation_id=corr_id,
                )
            qs = qs.filter(supervisor=request.user)

        search = (request.query_params.get("search") or "").strip()
        if search:
            qs = qs.filter(
                Q(username__icontains=search)
                | Q(email__icontains=search)
                | Q(mobile_number__icontains=search)
            )
        items, pagination = _paginate_queryset(request, qs)
        return api_success(
            {
                "role_scope": "admin" if is_admin else "supervisor",
                "supervisor_id": None if is_admin and not sup_param else int(sup_param or request.user.id),
                "results": SurveyorNodeSerializer(items, many=True).data,
                "pagination": pagination,
            },
            request_id=corr_id,
        )

    def post(self, request):
        corr_id = _correlation_id(request)
        is_admin = request.user.is_superuser or request.user.role == User.Role.ADMIN
        payload = request.data.copy() if hasattr(request.data, "copy") else dict(request.data)
        payload["role"] = User.Role.SURVEYOR
        if not is_admin:
            payload["supervisor_id"] = request.user.id

        serializer = AdminUserCreateSerializer(data=payload)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid surveyor payload.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )
        try:
            user = AdminUserService.create_user(
                actor=request.user, data=serializer.validated_data, correlation_id=corr_id
            )
        except DjangoValidationError as exc:
            return api_error(
                code="VALIDATION_ERROR",
                message="Surveyor creation failed.",
                field_errors=getattr(exc, "message_dict", {"detail": exc.messages}),
                correlation_id=corr_id,
            )
        annotated = _annotated_surveyors_qs().get(pk=user.pk)
        return api_success(
            SurveyorNodeSerializer(annotated).data,
            http_status=status.HTTP_201_CREATED,
            request_id=corr_id,
        )


class HierarchySurveyorDetailAPIView(APIView):
    """Retrieve, edit, or delete a Surveyor within the caller's hierarchy scope."""

    permission_classes = [IsSupervisorOrSuperAdmin]

    def _get_surveyor(self, request, id):
        is_admin = request.user.is_superuser or request.user.role == User.Role.ADMIN
        qs = _annotated_surveyors_qs()
        if not is_admin:
            qs = qs.filter(supervisor=request.user)
        return qs.filter(id=id).first()

    def get(self, request, id):
        corr_id = _correlation_id(request)
        surveyor = self._get_surveyor(request, id)
        if not surveyor:
            return api_error(
                code="NOT_FOUND",
                message="Surveyor not found in your hierarchy scope.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        return api_success(SurveyorNodeSerializer(surveyor).data, request_id=corr_id)

    def patch(self, request, id):
        corr_id = _correlation_id(request)
        surveyor = self._get_surveyor(request, id)
        if not surveyor:
            return api_error(
                code="NOT_FOUND",
                message="Surveyor not found in your hierarchy scope.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        is_admin = request.user.is_superuser or request.user.role == User.Role.ADMIN
        payload = request.data.copy() if hasattr(request.data, "copy") else dict(request.data)
        payload.pop("role", None)
        if not is_admin:
            payload.pop("supervisor_id", None)

        serializer = AdminUserUpdateSerializer(data=payload, partial=True)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid surveyor update payload.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )
        try:
            updated = AdminUserService.update_user(
                actor=request.user,
                target_user=surveyor,
                data=serializer.validated_data,
                correlation_id=corr_id,
            )
        except DjangoValidationError as exc:
            return api_error(
                code="VALIDATION_ERROR",
                message="Surveyor update failed.",
                field_errors=getattr(exc, "message_dict", {"detail": exc.messages}),
                correlation_id=corr_id,
            )
        return api_success(
            SurveyorNodeSerializer(_annotated_surveyors_qs().get(pk=updated.pk)).data,
            request_id=corr_id,
        )

    def put(self, request, id):
        return self.patch(request, id)

    def delete(self, request, id):
        corr_id = _correlation_id(request)
        surveyor = self._get_surveyor(request, id)
        if not surveyor:
            return api_error(
                code="NOT_FOUND",
                message="Surveyor not found in your hierarchy scope.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        srv_id = surveyor.id
        with transaction.atomic():
            AuditService.record(
                actor=request.user,
                action="SURVEYOR_DELETED",
                entity_type="CustomUser",
                entity_id=srv_id,
                before_data={"email": surveyor.email, "username": surveyor.username},
                correlation_id=corr_id,
            )
            surveyor.delete()
        return api_success({"deleted": True, "id": srv_id}, request_id=corr_id)


class HierarchySurveyListAPIView(APIView):
    """Role-scoped surveys list:
    - Super Admin: all surveys or filtered by ?supervisor_id / ?surveyor_id
    - Supervisor: only surveys submitted by surveyors under this supervisor
    - Surveyor: only surveys submitted by request.user
    """

    permission_classes = [IsSurveyorOrAbove]

    @staticmethod
    def _scoped_qs(request):
        user = request.user
        base_qs = (
            TreeObservation.objects.select_related(
                "species", "surveyor", "surveyor__supervisor", "survey_session", "administrative_area"
            )
            .prefetch_related("photos", "validation_decisions")
            .all()
        )
        is_admin = user.is_superuser or user.role == User.Role.ADMIN
        is_supervisor = user.role == User.Role.SUPERVISOR and not is_admin

        if is_admin:
            return base_qs, "admin"
        if is_supervisor:
            return base_qs.filter(surveyor__supervisor=user), "supervisor"
        return base_qs.filter(surveyor=user), "surveyor"

    def get(self, request):
        corr_id = _correlation_id(request)
        qs, role_scope = self._scoped_qs(request)

        surveyor_param = (request.query_params.get("surveyor_id") or "").strip()
        supervisor_param = (request.query_params.get("supervisor_id") or "").strip()

        if role_scope == "surveyor":
            if surveyor_param and str(request.user.id) != str(surveyor_param):
                return api_error(
                    code="FORBIDDEN",
                    message="Surveyors can only view their own submitted surveys.",
                    http_status=status.HTTP_403_FORBIDDEN,
                    correlation_id=corr_id,
                )
        elif role_scope == "supervisor":
            if supervisor_param and str(request.user.id) != str(supervisor_param):
                return api_error(
                    code="FORBIDDEN",
                    message="Supervisors can only view surveys under their own team.",
                    http_status=status.HTTP_403_FORBIDDEN,
                    correlation_id=corr_id,
                )
            if surveyor_param:
                if not User.objects.filter(id=surveyor_param, supervisor=request.user).exists():
                    return api_error(
                        code="FORBIDDEN",
                        message="Selected surveyor is not assigned under you.",
                        http_status=status.HTTP_403_FORBIDDEN,
                        correlation_id=corr_id,
                    )
                qs = qs.filter(surveyor_id=surveyor_param)
        else:
            if supervisor_param:
                qs = qs.filter(surveyor__supervisor_id=supervisor_param)
            if surveyor_param:
                qs = qs.filter(surveyor_id=surveyor_param)

        search = (request.query_params.get("search") or "").strip()
        if search:
            qs = qs.filter(
                Q(tree_tag_id__icontains=search)
                | Q(tree_number__icontains=search)
                | Q(survey_code__icontains=search)
                | Q(species__hindi_name_hinglish__icontains=search)
                | Q(offline_area_name__icontains=search)
            )
        health_status = (request.query_params.get("health_status") or "").strip()
        if health_status:
            qs = qs.filter(health_status=health_status)
        approval_status = (request.query_params.get("approval_status") or "").strip()
        if approval_status:
            qs = qs.filter(approval_status=approval_status)

        items, pagination = _paginate_queryset(request, qs)
        return api_success(
            {
                "role_scope": role_scope,
                "results": TreeObservationSerializer(items, many=True, context={"request": request}).data,
                "pagination": pagination,
            },
            request_id=corr_id,
        )


class HierarchySurveyDetailAPIView(APIView):
    """Retrieve complete survey details strictly respecting the 3-tier role hierarchy."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request, id):
        corr_id = _correlation_id(request)
        qs, role_scope = HierarchySurveyListAPIView._scoped_qs(request)
        tree = qs.filter(id=id).first()
        if not tree:
            return api_error(
                code="NOT_FOUND",
                message="Survey observation not found in your hierarchy scope.",
                http_status=status.HTTP_404_NOT_FOUND,
                correlation_id=corr_id,
            )
        return api_success(
            {
                "role_scope": role_scope,
                "survey": TreeObservationSerializer(tree, context={"request": request}).data,
            },
            request_id=corr_id,
        )


class DashboardAnalyticsAPIView(APIView):
    """Role-scoped analytics summary for Admin, Supervisor, and Surveyor dashboards."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        corr_id = _correlation_id(request)
        user = request.user
        is_admin = user.is_superuser or user.role == User.Role.ADMIN
        is_supervisor = user.role == User.Role.SUPERVISOR and not is_admin

        if is_admin:
            role_scope = "admin"
            tree_qs = TreeObservation.objects.all()
            total_supervisors = User.objects.filter(role=User.Role.SUPERVISOR).count()
            total_surveyors = User.objects.filter(role=User.Role.SURVEYOR).count()
        elif is_supervisor:
            role_scope = "supervisor"
            tree_qs = TreeObservation.objects.filter(surveyor__supervisor=user)
            total_supervisors = 1
            total_surveyors = User.objects.filter(role=User.Role.SURVEYOR, supervisor=user).count()
        else:
            role_scope = "surveyor"
            tree_qs = TreeObservation.objects.filter(surveyor=user)
            total_supervisors = 1 if user.supervisor_id else 0
            total_surveyors = 1

        today = timezone.localdate()
        health_breakdown = {
            h: tree_qs.filter(health_status=h).count()
            for h, _ in TreeObservation.HealthStatus.choices
        }
        approval_breakdown = {
            a: tree_qs.filter(approval_status=a).count()
            for a, _ in TreeObservation.ApprovalStatus.choices
        }
        survey_type_breakdown = {
            st: tree_qs.filter(survey_type=st).count()
            for st, _ in SurveySession.SurveyType.choices
        }

        daily_trend = []
        for offset in range(6, -1, -1):
            day = today - timedelta(days=offset)
            daily_trend.append(
                {
                    "date": day.isoformat(),
                    "label": day.strftime("%d %b"),
                    "count": tree_qs.filter(captured_at__date=day).count(),
                }
            )

        top_species_rows = (
            tree_qs.filter(species__isnull=False)
            .values("species__hindi_name_hinglish", "species__scientific_name")
            .annotate(count=Count("id"))
            .order_by("-count")[:6]
        )
        top_species = [
            {
                "name": f"{r['species__hindi_name_hinglish']} ({r['species__scientific_name']})",
                "count": r["count"],
            }
            for r in top_species_rows
        ]

        top_supervisors = []
        my_surveyors = []
        my_supervisor = None

        if is_admin:
            sup_rows = _annotated_supervisors_qs()[:6]
            top_supervisors = SupervisorNodeSerializer(sup_rows, many=True).data
        elif is_supervisor:
            srv_rows = _annotated_surveyors_qs().filter(supervisor=user)
            my_surveyors = SurveyorNodeSerializer(srv_rows, many=True).data
        elif user.supervisor:
            my_supervisor = {
                "id": user.supervisor.id,
                "username": user.supervisor.username,
                "email": user.supervisor.email,
                "mobile_number": user.supervisor.mobile_number,
                "first_name": user.supervisor.first_name,
                "last_name": user.supervisor.last_name,
            }

        recent_trees = TreeObservationSerializer(
            tree_qs.select_related("species", "surveyor").order_by("-captured_at", "-created_at")[:6],
            many=True,
            context={"request": request},
        ).data

        return api_success(
            {
                "role_scope": role_scope,
                "totals": {
                    "total_trees": tree_qs.count(),
                    "today_trees": tree_qs.filter(captured_at__date=today).count(),
                    "total_supervisors": total_supervisors,
                    "total_surveyors": total_surveyors,
                    "total_areas": AdministrativeArea.objects.count(),
                    "total_species": TreeSpecies.objects.count(),
                    "total_assignments": SurveyAssignment.objects.count()
                    if is_admin
                    else SurveyAssignment.objects.filter(assigned_to=user).count(),
                    "pending_review": approval_breakdown.get(TreeObservation.ApprovalStatus.PENDING_REVIEW, 0),
                    "approved_trees": approval_breakdown.get(TreeObservation.ApprovalStatus.APPROVED, 0),
                    "needs_correction": approval_breakdown.get(TreeObservation.ApprovalStatus.NEEDS_CORRECTION, 0),
                },
                "health_breakdown": health_breakdown,
                "approval_breakdown": approval_breakdown,
                "survey_type_breakdown": survey_type_breakdown,
                "daily_trend": daily_trend,
                "top_species": top_species,
                "top_supervisors": top_supervisors,
                "my_surveyors": my_surveyors,
                "my_supervisor": my_supervisor,
                "recent_trees": recent_trees,
            },
            request_id=corr_id,
        )


class SupervisorDashboardAPIView(APIView):
    """Dedicated Supervisor Dashboard API: team surveyors, team tree counts, health & trend."""

    permission_classes = [IsSupervisorOrSuperAdmin]

    def get(self, request):
        corr_id = _correlation_id(request)
        target_sup = request.user
        sup_id_param = (request.query_params.get("supervisor_id") or "").strip()
        if sup_id_param and (request.user.is_superuser or request.user.role == User.Role.ADMIN):
            found = User.objects.filter(id=sup_id_param, role=User.Role.SUPERVISOR).first()
            if not found:
                return api_error(
                    code="NOT_FOUND",
                    message="Supervisor not found.",
                    http_status=status.HTTP_404_NOT_FOUND,
                    correlation_id=corr_id,
                )
            target_sup = found

        today = timezone.localdate()
        surveyors_qs = _annotated_surveyors_qs().filter(supervisor=target_sup)
        tree_qs = TreeObservation.objects.filter(surveyor__supervisor=target_sup)

        health_breakdown = {
            h: tree_qs.filter(health_status=h).count()
            for h, _ in TreeObservation.HealthStatus.choices
        }
        approval_breakdown = {
            a: tree_qs.filter(approval_status=a).count()
            for a, _ in TreeObservation.ApprovalStatus.choices
        }
        daily_trend = [
            {
                "date": (today - timedelta(days=offset)).isoformat(),
                "label": (today - timedelta(days=offset)).strftime("%d %b"),
                "count": tree_qs.filter(captured_at__date=(today - timedelta(days=offset))).count(),
            }
            for offset in range(6, -1, -1)
        ]

        return api_success(
            {
                "supervisor": {
                    "id": target_sup.id,
                    "username": target_sup.username,
                    "email": target_sup.email,
                    "mobile_number": target_sup.mobile_number,
                },
                "totals": {
                    "total_trees": tree_qs.count(),
                    "today_trees": tree_qs.filter(captured_at__date=today).count(),
                    "total_surveyors": surveyors_qs.count(),
                    "pending_review": approval_breakdown.get(TreeObservation.ApprovalStatus.PENDING_REVIEW, 0),
                    "approved_trees": approval_breakdown.get(TreeObservation.ApprovalStatus.APPROVED, 0),
                },
                "my_surveyors": SurveyorNodeSerializer(surveyors_qs, many=True).data,
                "health_breakdown": health_breakdown,
                "approval_breakdown": approval_breakdown,
                "daily_trend": daily_trend,
                "recent_trees": TreeObservationSerializer(
                    tree_qs.select_related("species", "surveyor").order_by("-captured_at", "-created_at")[:6],
                    many=True,
                    context={"request": request},
                ).data,
            },
            request_id=corr_id,
        )


class TrackingPingCreateAPIView(APIView):
    """Record single or batched live GPS pings for the authenticated Surveyor (BE-008 / BE-016)."""

    permission_classes = [IsSurveyorOrAbove]

    def post(self, request):
        corr_id = _correlation_id(request)
        raw_pings = request.data.get("pings") if isinstance(request.data, dict) and "pings" in request.data else [request.data]
        serializer = SurveyorLocationPingSerializer(data=raw_pings, many=True)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid tracking ping payload.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )

        created_logs = []
        for item in serializer.validated_data:
            assignment = None
            if item.get("assignment_id"):
                assignment = SurveyAssignment.objects.filter(id=item["assignment_id"]).first()
            log = SurveyorLocationLog.objects.create(
                surveyor=request.user,
                assignment=assignment,
                latitude=item["latitude"],
                longitude=item["longitude"],
                accuracy_m=item.get("accuracy_m"),
                speed_mps=item.get("speed_mps"),
                heading_deg=item.get("heading_deg"),
                battery_pct=item.get("battery_pct"),
                is_online=item.get("is_online", True),
                recorded_at=item.get("recorded_at") or timezone.now(),
            )
            created_logs.append(log)

        return api_success(
            {
                "count": len(created_logs),
                "results": SurveyorLocationLogSerializer(created_logs, many=True).data,
            },
            http_status=status.HTTP_201_CREATED,
            request_id=corr_id,
        )


class LiveTrackingLatestAPIView(APIView):
    """Return latest live GPS location per Surveyor (Admin: all, Supervisor: team, Surveyor: self)."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        corr_id = _correlation_id(request)
        user = request.user
        is_admin = bool(user.is_superuser or user.role in (User.Role.ADMIN, "superadmin"))
        is_supervisor = bool(not is_admin and user.role == User.Role.SUPERVISOR)

        qs = SurveyorLocationLog.objects.select_related("surveyor", "assignment").order_by(
            "surveyor_id", "-recorded_at"
        )
        if is_supervisor:
            qs = qs.filter(Q(surveyor__supervisor=user) | Q(surveyor=user))
        elif not is_admin:
            qs = qs.filter(surveyor=user)

        latest_by_surveyor = {}
        for log in qs:
            if log.surveyor_id not in latest_by_surveyor:
                latest_by_surveyor[log.surveyor_id] = log

        results = SurveyorLocationLogSerializer(latest_by_surveyor.values(), many=True).data
        return api_success({"count": len(results), "results": results}, request_id=corr_id)


class TrackingHistoryAPIView(APIView):
    """Return time-ordered GPS breadcrumb history for a Surveyor (BE-008 / BE-016)."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        corr_id = _correlation_id(request)
        user = request.user
        is_admin = bool(user.is_superuser or user.role in (User.Role.ADMIN, "superadmin"))
        is_supervisor = bool(not is_admin and user.role == User.Role.SUPERVISOR)

        qs = SurveyorLocationLog.objects.select_related("surveyor", "assignment").order_by("recorded_at")
        surveyor_id = request.query_params.get("surveyor_id")
        if is_admin:
            if surveyor_id:
                qs = qs.filter(surveyor_id=surveyor_id)
        elif is_supervisor:
            qs = qs.filter(Q(surveyor__supervisor=user) | Q(surveyor=user))
            if surveyor_id:
                qs = qs.filter(surveyor_id=surveyor_id)
        else:
            qs = qs.filter(surveyor=user)

        try:
            hours = max(1, min(168, int(request.query_params.get("hours", 24))))
        except (TypeError, ValueError):
            hours = 24
        cutoff = timezone.now() - timedelta(hours=hours)
        qs = qs.filter(recorded_at__gte=cutoff)[:500]
        results = SurveyorLocationLogSerializer(qs, many=True).data
        return api_success({"hours": hours, "count": len(results), "results": results}, request_id=corr_id)


class HealthCheckAPIView(APIView):
    """System, PostgreSQL & PostGIS health/performance check endpoint (BE-041)."""

    permission_classes = [AllowAny]

    def get(self, request):
        import time
        from django.db import connection

        t0 = time.monotonic()
        postgis_version = None
        db_ok = False
        try:
            with connection.cursor() as cur:
                cur.execute("SELECT PostGIS_Version();")
                row = cur.fetchone()
                postgis_version = row[0] if row else None
                db_ok = True
        except Exception:
            db_ok = False
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return api_success(
            {
                "status": "healthy" if db_ok else "degraded",
                "database": "PostgreSQL",
                "postgis_version": postgis_version,
                "db_latency_ms": latency_ms,
                "counts": {
                    "users": User.objects.count(),
                    "trees": TreeObservation.objects.count(),
                    "areas": AdministrativeArea.objects.count(),
                    "rasters": UploadedRasterTile.objects.count(),
                    "tracking_logs": SurveyorLocationLog.objects.count(),
                },
            },
            request_id=_correlation_id(request),
        )


class SurveyorDashboardAPIView(APIView):
    """Dedicated Surveyor Dashboard API: own tree counts, reporting supervisor, and recent surveys."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        corr_id = _correlation_id(request)
        user = request.user
        today = timezone.localdate()
        tree_qs = TreeObservation.objects.filter(surveyor=user)

        health_breakdown = {
            h: tree_qs.filter(health_status=h).count()
            for h, _ in TreeObservation.HealthStatus.choices
        }
        approval_breakdown = {
            a: tree_qs.filter(approval_status=a).count()
            for a, _ in TreeObservation.ApprovalStatus.choices
        }
        daily_trend = [
            {
                "date": (today - timedelta(days=offset)).isoformat(),
                "label": (today - timedelta(days=offset)).strftime("%d %b"),
                "count": tree_qs.filter(captured_at__date=(today - timedelta(days=offset))).count(),
            }
            for offset in range(6, -1, -1)
        ]

        my_supervisor = None
        if user.supervisor:
            my_supervisor = {
                "id": user.supervisor.id,
                "username": user.supervisor.username,
                "email": user.supervisor.email,
                "mobile_number": user.supervisor.mobile_number,
                "first_name": user.supervisor.first_name,
                "last_name": user.supervisor.last_name,
            }

        return api_success(
            {
                "surveyor": {
                    "id": user.id,
                    "username": user.username,
                    "email": user.email,
                    "mobile_number": user.mobile_number,
                    "role": user.role,
                },
                "my_supervisor": my_supervisor,
                "totals": {
                    "total_trees": tree_qs.count(),
                    "today_trees": tree_qs.filter(captured_at__date=today).count(),
                    "pending_review": approval_breakdown.get(TreeObservation.ApprovalStatus.PENDING_REVIEW, 0),
                    "approved_trees": approval_breakdown.get(TreeObservation.ApprovalStatus.APPROVED, 0),
                    "needs_correction": approval_breakdown.get(TreeObservation.ApprovalStatus.NEEDS_CORRECTION, 0),
                },
                "health_breakdown": health_breakdown,
                "approval_breakdown": approval_breakdown,
                "daily_trend": daily_trend,
                "recent_trees": TreeObservationSerializer(
                    tree_qs.select_related("species", "surveyor").order_by("-captured_at", "-created_at")[:6],
                    many=True,
                    context={"request": request},
                ).data,
            },
            request_id=corr_id,
        )


class TrackingPingCreateAPIView(APIView):
    """Record single or batched live GPS pings for the authenticated Surveyor (BE-008 / BE-016)."""

    permission_classes = [IsSurveyorOrAbove]

    def post(self, request):
        corr_id = _correlation_id(request)
        raw_pings = request.data.get("pings") if isinstance(request.data, dict) and "pings" in request.data else [request.data]
        serializer = SurveyorLocationPingSerializer(data=raw_pings, many=True)
        if not serializer.is_valid():
            return api_error(
                code="VALIDATION_ERROR",
                message="Invalid tracking ping payload.",
                field_errors=serializer.errors,
                correlation_id=corr_id,
            )

        created_logs = []
        for item in serializer.validated_data:
            assignment = None
            if item.get("assignment_id"):
                assignment = SurveyAssignment.objects.filter(id=item["assignment_id"]).first()
            log = SurveyorLocationLog.objects.create(
                surveyor=request.user,
                assignment=assignment,
                latitude=item["latitude"],
                longitude=item["longitude"],
                accuracy_m=item.get("accuracy_m"),
                speed_mps=item.get("speed_mps"),
                heading_deg=item.get("heading_deg"),
                battery_pct=item.get("battery_pct"),
                is_online=item.get("is_online", True),
                recorded_at=item.get("recorded_at") or timezone.now(),
            )
            created_logs.append(log)

        return api_success(
            {
                "count": len(created_logs),
                "results": SurveyorLocationLogSerializer(created_logs, many=True).data,
            },
            http_status=status.HTTP_201_CREATED,
            request_id=corr_id,
        )


class LiveTrackingLatestAPIView(APIView):
    """Return latest live GPS location per Surveyor (Admin: all, Supervisor: team, Surveyor: self)."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        corr_id = _correlation_id(request)
        user = request.user
        is_admin = bool(user.is_superuser or user.role in (User.Role.ADMIN, "superadmin"))
        is_supervisor = bool(not is_admin and user.role == User.Role.SUPERVISOR)

        qs = SurveyorLocationLog.objects.select_related("surveyor", "assignment").order_by(
            "surveyor_id", "-recorded_at"
        )
        if is_supervisor:
            qs = qs.filter(Q(surveyor__supervisor=user) | Q(surveyor=user))
        elif not is_admin:
            qs = qs.filter(surveyor=user)

        latest_by_surveyor = {}
        for log in qs:
            if log.surveyor_id not in latest_by_surveyor:
                latest_by_surveyor[log.surveyor_id] = log

        results = SurveyorLocationLogSerializer(latest_by_surveyor.values(), many=True).data
        return api_success({"count": len(results), "results": results}, request_id=corr_id)


class TrackingHistoryAPIView(APIView):
    """Return time-ordered GPS breadcrumb history for a Surveyor (BE-008 / BE-016)."""

    permission_classes = [IsSurveyorOrAbove]

    def get(self, request):
        corr_id = _correlation_id(request)
        user = request.user
        is_admin = bool(user.is_superuser or user.role in (User.Role.ADMIN, "superadmin"))
        is_supervisor = bool(not is_admin and user.role == User.Role.SUPERVISOR)

        qs = SurveyorLocationLog.objects.select_related("surveyor", "assignment").order_by("recorded_at")
        surveyor_id = request.query_params.get("surveyor_id")
        if is_admin:
            if surveyor_id:
                qs = qs.filter(surveyor_id=surveyor_id)
        elif is_supervisor:
            qs = qs.filter(Q(surveyor__supervisor=user) | Q(surveyor=user))
            if surveyor_id:
                qs = qs.filter(surveyor_id=surveyor_id)
        else:
            qs = qs.filter(surveyor=user)

        try:
            hours = max(1, min(168, int(request.query_params.get("hours", 24))))
        except (TypeError, ValueError):
            hours = 24
        cutoff = timezone.now() - timedelta(hours=hours)
        qs = qs.filter(recorded_at__gte=cutoff)[:500]
        results = SurveyorLocationLogSerializer(qs, many=True).data
        return api_success({"hours": hours, "count": len(results), "results": results}, request_id=corr_id)


class HealthCheckAPIView(APIView):
    """System, PostgreSQL & PostGIS health/performance check endpoint (BE-041)."""

    permission_classes = [AllowAny]

    def get(self, request):
        import time
        from django.db import connection

        t0 = time.monotonic()
        postgis_version = None
        db_ok = False
        try:
            with connection.cursor() as cur:
                cur.execute("SELECT PostGIS_Version();")
                row = cur.fetchone()
                postgis_version = row[0] if row else None
                db_ok = True
        except Exception:
            db_ok = False
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return api_success(
            {
                "status": "healthy" if db_ok else "degraded",
                "database": "PostgreSQL",
                "postgis_version": postgis_version,
                "db_latency_ms": latency_ms,
                "counts": {
                    "users": User.objects.count(),
                    "trees": TreeObservation.objects.count(),
                    "areas": AdministrativeArea.objects.count(),
                    "rasters": UploadedRasterTile.objects.count(),
                    "tracking_logs": SurveyorLocationLog.objects.count(),
                },
            },
            request_id=_correlation_id(request),
        )
