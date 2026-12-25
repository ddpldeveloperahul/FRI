import hashlib
import re
import tempfile
import uuid
from datetime import timedelta
from smtplib import SMTPException
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core import mail
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework import status
from rest_framework.test import APITestCase

from .models import AdministrativeArea, AuditEvent, PasswordResetOTP, TreeObservation, TreeSpecies

User = get_user_model()


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class AuthenticationAPITests(APITestCase):
    def setUp(self):
        self.signup_url = reverse("auth-signup")
        self.login_url = reverse("auth-login")
        self.refresh_url = reverse("token_refresh")
        self.logout_url = reverse("auth-logout")
        self.profile_url = reverse("auth-profile")
        self.change_password_url = reverse("auth-change-password")
        self.forgot_password_url = reverse("auth-forgot-password")
        self.verify_otp_url = reverse("auth-verify-otp")
        self.reset_password_url = reverse("auth-reset-password")

        self.user_data = {
            "username": "fielduser",
            "email": "fielduser@example.com",
            "mobile_number": "9876543210",
            "password": "StrongPassword!123",
            "confirm_password": "StrongPassword!123",
        }

    def test_custom_manager_create_user_and_superuser(self):
        user = User.objects.create_user(
            email="USER@Example.com",
            username="normaluser",
            mobile_number="9998887776",
            password="StrongPassword!123",
        )
        self.assertEqual(user.email, "user@example.com")
        self.assertFalse(user.is_staff)
        self.assertFalse(user.is_superuser)
        self.assertTrue(user.check_password("StrongPassword!123"))

        admin_user = User.objects.create_superuser(
            email="admin@example.com",
            username="superadmin",
            mobile_number="9998887775",
            password="StrongPassword!123",
        )
        self.assertTrue(admin_user.is_staff)
        self.assertTrue(admin_user.is_superuser)
        self.assertEqual(admin_user.role, User.Role.ADMIN)

    def test_signup_success_and_validation(self):
        response = self.client.post(self.signup_url, self.user_data, format="json")
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertIn("access", response.data["tokens"])
        self.assertIn("refresh", response.data["tokens"])
        self.assertEqual(response.data["user"]["email"], "fielduser@example.com")
        self.assertEqual(response.data["user"]["mobile_number"], "9876543210")

        # Signup with explicit role
        supervisor_res = self.client.post(
            self.signup_url,
            {
                "username": "supuser",
                "email": "supuser@example.com",
                "mobile_number": "9876543212",
                "role": "supervisor",
                "password": "StrongPassword!123",
                "confirm_password": "StrongPassword!123",
            },
            format="json",
        )
        self.assertEqual(supervisor_res.status_code, status.HTTP_201_CREATED)
        self.assertEqual(supervisor_res.data["user"]["role"], "supervisor")

        # Superadmin and invalid roles rejected on public signup
        for disallowed_role in ("superadmin", "invalid_role"):
            bad_role_res = self.client.post(
                self.signup_url,
                {
                    "username": f"bad_{disallowed_role}",
                    "email": f"bad_{disallowed_role}@example.com",
                    "mobile_number": "9876543213",
                    "role": disallowed_role,
                    "password": "StrongPassword!123",
                    "confirm_password": "StrongPassword!123",
                },
                format="json",
            )
            self.assertEqual(bad_role_res.status_code, status.HTTP_400_BAD_REQUEST)

        # Mismatched confirm_password
        bad_data = {
            **self.user_data,
            "username": "other",
            "email": "other@example.com",
            "mobile_number": "9876543211",
            "confirm_password": "DifferentPassword!123",
        }
        mismatch_res = self.client.post(self.signup_url, bad_data, format="json")
        self.assertEqual(mismatch_res.status_code, status.HTTP_400_BAD_REQUEST)

    def test_login_with_email_and_password_and_profile_access(self):
        self.client.post(self.signup_url, self.user_data, format="json")

        login_res = self.client.post(
            self.login_url,
            {"email": "fielduser@example.com", "password": "StrongPassword!123"},
            format="json",
        )
        self.assertEqual(login_res.status_code, status.HTTP_200_OK)
        access_token = login_res.data["tokens"]["access"]
        refresh_token = login_res.data["tokens"]["refresh"]

        # Unauthenticated profile request should fail
        unauth_res = self.client.get(self.profile_url)
        self.assertEqual(unauth_res.status_code, status.HTTP_401_UNAUTHORIZED)

        # Authenticated profile request
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {access_token}")
        profile_res = self.client.get(self.profile_url)
        self.assertEqual(profile_res.status_code, status.HTTP_200_OK)
        self.assertEqual(profile_res.data["email"], "fielduser@example.com")

        # Token refresh
        refresh_res = self.client.post(
            self.refresh_url, {"refresh": refresh_token}, format="json"
        )
        self.assertEqual(refresh_res.status_code, status.HTTP_200_OK)
        new_refresh = refresh_res.data["refresh"]

        # Logout blacklists refresh token
        logout_res = self.client.post(
            self.logout_url, {"refresh": new_refresh}, format="json"
        )
        self.assertEqual(logout_res.status_code, status.HTTP_200_OK)

        reused_refresh = self.client.post(
            self.refresh_url, {"refresh": new_refresh}, format="json"
        )
        self.assertEqual(reused_refresh.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_change_password_flow(self):
        signup_res = self.client.post(self.signup_url, self.user_data, format="json")
        access_token = signup_res.data["tokens"]["access"]
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {access_token}")

        # Wrong old password
        wrong_res = self.client.post(
            self.change_password_url,
            {
                "old_password": "WrongOldPassword!1",
                "new_password": "NewStrongPassword!456",
                "confirm_password": "NewStrongPassword!456",
            },
            format="json",
        )
        self.assertEqual(wrong_res.status_code, status.HTTP_400_BAD_REQUEST)

        # Valid password change
        ok_res = self.client.post(
            self.change_password_url,
            {
                "old_password": "StrongPassword!123",
                "new_password": "NewStrongPassword!456",
                "confirm_password": "NewStrongPassword!456",
            },
            format="json",
        )
        self.assertEqual(ok_res.status_code, status.HTTP_200_OK)

        # Login with new password succeeds
        self.client.credentials()
        login_res = self.client.post(
            self.login_url,
            {"email": "fielduser@example.com", "password": "NewStrongPassword!456"},
            format="json",
        )
        self.assertEqual(login_res.status_code, status.HTTP_200_OK)

    def test_forgot_password_otp_and_reset_flow(self):
        self.client.post(self.signup_url, self.user_data, format="json")

        # Request OTP
        forgot_res = self.client.post(
            self.forgot_password_url,
            {"email": "fielduser@example.com"},
            format="json",
        )
        self.assertEqual(forgot_res.status_code, status.HTTP_200_OK)
        self.assertEqual(len(mail.outbox), 1)
        match = re.search(r"\b(\d{6})\b", mail.outbox[0].body)
        self.assertIsNotNone(match)
        otp_code = match.group(1)

        # Invalid OTP rejected
        bad_verify = self.client.post(
            self.verify_otp_url,
            {"email": "fielduser@example.com", "otp": "000000"},
            format="json",
        )
        self.assertEqual(bad_verify.status_code, status.HTTP_400_BAD_REQUEST)

        # Valid OTP verified
        verify_res = self.client.post(
            self.verify_otp_url,
            {"email": "fielduser@example.com", "otp": otp_code},
            format="json",
        )
        self.assertEqual(verify_res.status_code, status.HTTP_200_OK)

        # Reset password with OTP
        reset_res = self.client.post(
            self.reset_password_url,
            {
                "email": "fielduser@example.com",
                "otp": otp_code,
                "new_password": "ResetPassword!789",
                "confirm_password": "ResetPassword!789",
            },
            format="json",
        )
        self.assertEqual(reset_res.status_code, status.HTTP_200_OK)

        # Reusing used OTP fails
        reuse_res = self.client.post(
            self.reset_password_url,
            {
                "email": "fielduser@example.com",
                "otp": otp_code,
                "new_password": "AnotherPassword!789",
                "confirm_password": "AnotherPassword!789",
            },
            format="json",
        )
        self.assertEqual(reuse_res.status_code, status.HTTP_400_BAD_REQUEST)

        # Login with reset password succeeds
        login_res = self.client.post(
            self.login_url,
            {"email": "fielduser@example.com", "password": "ResetPassword!789"},
            format="json",
        )
        self.assertEqual(login_res.status_code, status.HTTP_200_OK)

    def test_expired_otp_is_rejected(self):
        self.client.post(self.signup_url, self.user_data, format="json")
        self.client.post(
            self.forgot_password_url,
            {"email": "fielduser@example.com"},
            format="json",
        )
        otp_code = re.search(r"\b(\d{6})\b", mail.outbox[0].body).group(1)

        otp_obj = PasswordResetOTP.objects.first()
        otp_obj.expires_at = timezone.now() - timedelta(minutes=1)
        otp_obj.save(update_fields=["expires_at"])

        res = self.client.post(
            self.verify_otp_url,
            {"email": "fielduser@example.com", "otp": otp_code},
            format="json",
        )
        self.assertEqual(res.status_code, status.HTTP_400_BAD_REQUEST)

    @patch("myapp.views.send_mail", side_effect=SMTPException("SMTP auth failed"))
    def test_forgot_password_smtp_failure_returns_503(self, _mock_send_mail):
        self.client.post(self.signup_url, self.user_data, format="json")
        res = self.client.post(
            self.forgot_password_url,
            {"email": "fielduser@example.com"},
            format="json",
        )
        self.assertEqual(res.status_code, status.HTTP_503_SERVICE_UNAVAILABLE)

    def test_auth_ui_pages_render(self):
        for url_name in (
            "ui-home",
            "ui-login",
            "ui-signup",
            "ui-forgot-password",
            "ui-dashboard",
            "ui-new-survey",
            "ui-my-surveys",
            "ui-tile-cutter",
            "ui-gis-map",
            "ui-assignments",
            "ui-validation",
            "ui-sync",
            "ui-admin-portal",
            "ui-team-hierarchy",
            "ui-profile",
        ):
            res = self.client.get(reverse(url_name))
            self.assertEqual(res.status_code, status.HTTP_200_OK)


class TreeCensusV1APITests(APITestCase):
    def setUp(self):
        self.supervisor = User.objects.create_user(
            email="supervisor1@example.com",
            username="supervisor1",
            mobile_number="9222222222",
            role=User.Role.SUPERVISOR,
            password="StrongPassword!123",
        )
        self.surveyor = User.objects.create_user(
            email="surveyor1@example.com",
            username="surveyor1",
            mobile_number="9111111111",
            role=User.Role.SURVEYOR,
            supervisor=self.supervisor,
            password="StrongPassword!123",
        )
        self.login_url = reverse("auth-login")

    def _auth_as(self, user):
        res = self.client.post(
            self.login_url,
            {"email": user.email, "password": "StrongPassword!123"},
            format="json",
        )
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        token = res.data["tokens"]["access"]
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")

    def test_seeded_91_trees_and_custom_species_creation(self):
        self._auth_as(self.surveyor)
        res = self.client.get(reverse("v1-tree-species"))
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data["data"]["count"], 91)

        search_res = self.client.get(reverse("v1-tree-species") + "?q=Azadirachta")
        self.assertEqual(search_res.status_code, status.HTTP_200_OK)
        self.assertEqual(search_res.data["data"]["count"], 1)
        self.assertEqual(search_res.data["data"]["species"][0]["hindi_name_hinglish"], "Neem")

        custom_res = self.client.post(
            reverse("v1-tree-species"),
            {
                "hindi_name_hinglish": "Custom Test Tree",
                "scientific_name": "Testus customus",
            },
            format="json",
        )
        self.assertEqual(custom_res.status_code, status.HTTP_201_CREATED)
        self.assertTrue(custom_res.data["data"]["is_custom"])

    def test_create_tree_survey_idempotency_concurrency_and_my_surveys(self):
        self._auth_as(self.surveyor)
        neem = TreeSpecies.objects.get(hindi_name_hinglish="Neem")
        client_uuid = str(uuid.uuid4())

        payload = {
            "client_record_uuid": client_uuid,
            "survey_code": "SURV-1001",
            "survey_type": "TREE_SURVEY",
            "tree_tag_id": "TREE-DEL-2026-777",
            "tree_number": "101",
            "species_id": neem.id,
            "height_m": "12.0",
            "trunk_girth_cm": "85.0",
            "canopy_spread": "Medium (5m - 10m)",
            "health_status": "Healthy",
            "latitude": "28.631500",
            "longitude": "77.216700",
            "horizontal_accuracy_m": "2.4",
            "satellites_used": 8,
            "remarks": "Near gate",
            "is_physically_marked": True,
        }

        create_res = self.client.post(reverse("v1-trees"), payload, format="json")
        self.assertEqual(create_res.status_code, status.HTTP_201_CREATED)
        tree_id = create_res.data["data"]["id"]
        self.assertEqual(create_res.data["data"]["version"], 1)
        self.assertEqual(create_res.data["data"]["coordinate_quality_status"], "PASS")

        # Duplicate client_record_uuid retry is idempotent (returns 200, no duplicate)
        retry_res = self.client.post(reverse("v1-trees"), payload, format="json")
        self.assertEqual(retry_res.status_code, status.HTTP_200_OK)
        self.assertEqual(retry_res.data["data"]["id"], tree_id)

        # Optimistic concurrency conflict check (409)
        patch_ok = self.client.patch(
            reverse("v1-tree-detail", kwargs={"id": tree_id}),
            {"version": 1, "health_status": "Moderate"},
            format="json",
        )
        self.assertEqual(patch_ok.status_code, status.HTTP_200_OK)
        self.assertEqual(patch_ok.data["data"]["version"], 2)

        patch_stale = self.client.patch(
            reverse("v1-tree-detail", kwargs={"id": tree_id}),
            {"version": 1, "health_status": "Poor"},
            format="json",
        )
        self.assertEqual(patch_stale.status_code, status.HTTP_409_CONFLICT)

        # My Surveys summary & filtering
        summary_res = self.client.get(reverse("v1-my-survey-summary"))
        self.assertEqual(summary_res.status_code, status.HTTP_200_OK)
        self.assertEqual(summary_res.data["data"]["total_surveys"], 1)

        list_res = self.client.get(reverse("v1-trees") + "?mine=true&health_status=Moderate&search=777")
        self.assertEqual(list_res.status_code, status.HTTP_200_OK)
        self.assertEqual(len(list_res.data["data"]["results"]), 1)

    def test_sync_batch_and_validation_and_audit(self):
        self._auth_as(self.surveyor)
        neem = TreeSpecies.objects.get(hindi_name_hinglish="Neem")
        batch_uuid = str(uuid.uuid4())
        item_uuid = str(uuid.uuid4())

        sync_payload = {
            "batch_uuid": batch_uuid,
            "device_id": "android-dev-01",
            "form_schema_version": "tree-form-1.0",
            "items": [
                {
                    "client_record_uuid": item_uuid,
                    "operation": "CREATE",
                    "captured_at": "2026-12-05T08:00:00Z",
                    "geometry": {"type": "Point", "coordinates": [77.2167, 28.6315]},
                    "coordinate_metadata": {
                        "srid": 4326,
                        "horizontal_accuracy_m": 2.8,
                        "satellites_used": 8,
                        "quality_status": "PASS",
                    },
                    "attributes": {
                        "survey_type": "HOUSEHOLD_SURVEY",
                        "tree_tag_id": "TREE-DEL-2026-900",
                        "tree_number": "900",
                        "species_id": neem.id,
                        "health_status": "Healthy",
                    },
                }
            ],
        }
        batch_res = self.client.post(reverse("v1-sync-batches"), sync_payload, format="json")
        self.assertEqual(batch_res.status_code, status.HTTP_201_CREATED)
        self.assertEqual(batch_res.data["data"]["results"][0]["result"], "ACCEPTED")
        tree_id = batch_res.data["data"]["results"][0]["server_record_id"]

        list_batches_res = self.client.get(reverse("v1-sync-batches"))
        self.assertEqual(list_batches_res.status_code, status.HTTP_200_OK)
        self.assertEqual(len(list_batches_res.data["data"]["results"]), 1)

        # Surveyor cannot approve records
        forbidden_val = self.client.post(
            reverse("v1-validation-decision", kwargs={"id": tree_id}),
            {"decision": "APPROVE"},
            format="json",
        )
        self.assertEqual(forbidden_val.status_code, status.HTTP_403_FORBIDDEN)

        # Supervisor sees surveyor counts and can approve
        self._auth_as(self.supervisor)
        sup_summary = self.client.get(reverse("v1-my-survey-summary"))
        self.assertEqual(sup_summary.status_code, status.HTTP_200_OK)
        self.assertEqual(sup_summary.data["data"]["surveyor_counts"][0]["total_surveys"], 1)

        approve_res = self.client.post(
            reverse("v1-validation-decision", kwargs={"id": tree_id}),
            {"decision": "APPROVE", "reason": "Verified field photo and GPS", "version": 1},
            format="json",
        )
        self.assertEqual(approve_res.status_code, status.HTTP_200_OK)
        self.assertEqual(approve_res.data["data"]["tree"]["approval_status"], "APPROVED")
        self.assertTrue(AuditEvent.objects.filter(entity_id=tree_id, action="VALIDATION_APPROVE").exists())

    def test_media_upload_session_and_sha256_verification(self):
        with tempfile.TemporaryDirectory() as tmp_media:
            with override_settings(MEDIA_ROOT=tmp_media):
                self._auth_as(self.surveyor)
                neem = TreeSpecies.objects.get(hindi_name_hinglish="Neem")
                tree_res = self.client.post(
                    reverse("v1-trees"),
                    {
                        "tree_tag_id": "TREE-DEL-2026-888",
                        "tree_number": "888",
                        "species_id": neem.id,
                        "latitude": "28.631500",
                        "longitude": "77.216700",
                    },
                    format="json",
                )
                tree_id = tree_res.data["data"]["id"]

                sess_res = self.client.post(
                    reverse("v1-media-create"),
                    {"tree_id": tree_id, "original_filename": "tree.png"},
                    format="json",
                )
                self.assertEqual(sess_res.status_code, status.HTTP_201_CREATED)
                photo_id = sess_res.data["data"]["id"]

                png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfake-png-content"
                sha = hashlib.sha256(png_bytes).hexdigest()
                uploaded = SimpleUploadedFile("tree.png", png_bytes, content_type="image/png")

                put_res = self.client.put(
                    reverse("v1-media-content", kwargs={"id": photo_id}),
                    {"file": uploaded},
                    format="multipart",
                )
                self.assertEqual(put_res.status_code, status.HTTP_200_OK)
                self.assertEqual(put_res.data["data"]["sha256_checksum"], sha)

                done_res = self.client.post(
                    reverse("v1-media-complete", kwargs={"id": photo_id}),
                    {"sha256_checksum": sha, "tree_id": tree_id},
                    format="json",
                )
                self.assertEqual(done_res.status_code, status.HTTP_200_OK)
                self.assertEqual(done_res.data["data"]["upload_status"], "VERIFIED")

    def test_gis_viewport_bbox_endpoint(self):
        self._auth_as(self.surveyor)
        neem = TreeSpecies.objects.get(hindi_name_hinglish="Neem")
        self.client.post(
            reverse("v1-trees"),
            {
                "tree_tag_id": "TREE-DEL-2026-501",
                "tree_number": "501",
                "species_id": neem.id,
                "latitude": "28.631500",
                "longitude": "77.216700",
            },
            format="json",
        )
        gis_res = self.client.get(reverse("v1-gis-trees") + "?bbox=77.1,28.5,77.3,28.7")
        self.assertEqual(gis_res.status_code, status.HTTP_200_OK)
        self.assertEqual(len(gis_res.data["data"]["features"]), 1)

        # Verify PostGIS Point geometry was populated automatically
        obs = TreeObservation.objects.get(tree_tag_id="TREE-DEL-2026-501")
        self.assertIsNotNone(obs.geom)
        self.assertAlmostEqual(obs.geom.x, 77.2167, places=4)
        self.assertAlmostEqual(obs.geom.y, 28.6315, places=4)

    def test_gis_layers_boundaries_and_geoserver_integration(self):
        self._auth_as(self.surveyor)
        layers_res = self.client.get(reverse("v1-gis-layers"))
        self.assertEqual(layers_res.status_code, status.HTTP_200_OK)
        layer_ids = [item["layer_id"] for item in layers_res.data["data"]]
        self.assertIn("tree_points", layer_ids)
        self.assertIn("admin_district", layer_ids)

        boundaries_res = self.client.get(reverse("v1-gis-boundaries"))
        self.assertEqual(boundaries_res.status_code, status.HTTP_200_OK)
        self.assertEqual(boundaries_res.data["data"]["type"], "FeatureCollection")

        superadmin = User.objects.create_superuser(
            email="gsadmin@example.com",
            username="gsadmin",
            mobile_number="9333333333",
            password="StrongPassword!123",
        )
        self._auth_as(superadmin)

        with patch("myapp.geoserver.GeoServerService.check_status") as mock_status:
            mock_status.return_value = {"connected": True, "workspace": "fri_tree_census"}
            st_res = self.client.get(reverse("v1-geoserver-status"))
            self.assertEqual(st_res.status_code, status.HTTP_200_OK)
            self.assertTrue(st_res.data["data"]["connected"])

        with patch("myapp.geoserver.GeoServerService.ensure_workspace_datastore_and_layers") as mock_pub:
            mock_pub.return_value = {
                "workspace": "fri_tree_census",
                "datastore": "fri_postgis",
                "database": "FRI",
                "published_layers": ["fri_tree_census:myapp_treeobservation"],
            }
            pub_res = self.client.post(reverse("v1-geoserver-publish"))
            self.assertEqual(pub_res.status_code, status.HTTP_200_OK)
            self.assertEqual(pub_res.data["data"]["database"], "FRI")

        with patch("myapp.geoserver.GeoServerService.proxy_ogc_service") as mock_proxy:
            mock_proxy.return_value = (200, b'{"type":"FeatureCollection","features":[]}', "application/json")
            wfs_res = self.client.get(reverse("v1-geoserver-wfs"))
            self.assertEqual(wfs_res.status_code, status.HTTP_200_OK)

    def test_full_crud_operations_across_resources(self):
        superadmin = User.objects.create_superuser(
            email="crud_admin@example.com",
            username="crud_admin",
            mobile_number="9444444444",
            password="StrongPassword!123",
        )

        # 1. TreeSpecies CRUD (custom species by surveyor)
        self._auth_as(self.surveyor)
        sp_create = self.client.post(
            reverse("v1-tree-species"),
            {"hindi_name_hinglish": "CRUD Tree", "scientific_name": "Crudus testus"},
            format="json",
        )
        self.assertEqual(sp_create.status_code, status.HTTP_201_CREATED)
        sp_id = sp_create.data["data"]["id"]

        sp_patch = self.client.patch(
            reverse("v1-tree-species-detail", kwargs={"id": sp_id}),
            {"english_name": "Updated CRUD Tree"},
            format="json",
        )
        self.assertEqual(sp_patch.status_code, status.HTTP_200_OK)
        self.assertEqual(sp_patch.data["data"]["english_name"], "Updated CRUD Tree")

        # 2. SurveySession CRUD
        sess_create = self.client.post(
            reverse("v1-surveys"),
            {"survey_type": "GENERAL_SURVEY", "survey_code": "SURV-CRUD-1"},
            format="json",
        )
        self.assertEqual(sess_create.status_code, status.HTTP_201_CREATED)
        sess_id = sess_create.data["data"]["id"]
        sess_patch = self.client.patch(
            reverse("v1-survey-detail", kwargs={"id": sess_id}),
            {"status": "SUBMITTED"},
            format="json",
        )
        self.assertEqual(sess_patch.status_code, status.HTTP_200_OK)
        self.assertEqual(sess_patch.data["data"]["status"], "SUBMITTED")
        sess_del = self.client.delete(reverse("v1-survey-detail", kwargs={"id": sess_id}))
        self.assertEqual(sess_del.status_code, status.HTTP_200_OK)

        # 3. TreeObservation PUT & DELETE
        tree_create = self.client.post(
            reverse("v1-trees"),
            {
                "tree_tag_id": "TREE-CRUD-1",
                "tree_number": "901",
                "species_id": sp_id,
                "latitude": "28.631500",
                "longitude": "77.216700",
            },
            format="json",
        )
        tree_id = tree_create.data["data"]["id"]
        tree_put = self.client.put(
            reverse("v1-tree-detail", kwargs={"id": tree_id}),
            {"version": 1, "remarks": "PUT updated"},
            format="json",
        )
        self.assertEqual(tree_put.status_code, status.HTTP_200_OK)
        self.assertEqual(tree_put.data["data"]["remarks"], "PUT updated")

        tree_del = self.client.delete(reverse("v1-tree-detail", kwargs={"id": tree_id}))
        self.assertEqual(tree_del.status_code, status.HTTP_200_OK)

        sp_del = self.client.delete(reverse("v1-tree-species-detail", kwargs={"id": sp_id}))
        self.assertEqual(sp_del.status_code, status.HTTP_200_OK)

        # 4. AdministrativeArea & SurveyAssignment & AdminUser CRUD (Super Admin)
        self._auth_as(superadmin)
        area_create = self.client.post(
            reverse("v1-geography-hierarchy"),
            {"name": "Rohini Block A", "code": "DL-ROH-A", "area_type": "BLOCK"},
            format="json",
        )
        self.assertEqual(area_create.status_code, status.HTTP_201_CREATED)
        area_id = area_create.data["data"]["id"]
        area_patch = self.client.patch(
            reverse("v1-geography-detail", kwargs={"id": area_id}),
            {"name": "Rohini Block A1"},
            format="json",
        )
        self.assertEqual(area_patch.status_code, status.HTTP_200_OK)

        assign_create = self.client.post(
            reverse("v1-assignments"),
            {"title": "Rohini Pilot", "area_id": area_id, "assigned_to_id": self.surveyor.id},
            format="json",
        )
        self.assertEqual(assign_create.status_code, status.HTTP_201_CREATED)
        assign_id = assign_create.data["data"]["id"]
        assign_patch = self.client.patch(
            reverse("v1-assignment-detail", kwargs={"id": assign_id}),
            {"status": "COMPLETED"},
            format="json",
        )
        self.assertEqual(assign_patch.status_code, status.HTTP_200_OK)
        self.assertEqual(assign_patch.data["data"]["status"], "COMPLETED")

        user_create = self.client.post(
            reverse("v1-admin-users"),
            {
                "username": "managed_surveyor",
                "email": "managed@example.com",
                "mobile_number": "9555555555",
                "role": "surveyor",
                "password": "StrongPassword!123",
            },
            format="json",
        )
        self.assertEqual(user_create.status_code, status.HTTP_201_CREATED)
        managed_id = user_create.data["data"]["id"]
        user_patch = self.client.patch(
            reverse("v1-admin-user-detail", kwargs={"id": managed_id}),
            {"role": "supervisor"},
            format="json",
        )
        self.assertEqual(user_patch.status_code, status.HTTP_200_OK)
        self.assertEqual(user_patch.data["data"]["role"], "supervisor")
        user_del = self.client.delete(reverse("v1-admin-user-detail", kwargs={"id": managed_id}))
        self.assertEqual(user_del.status_code, status.HTTP_200_OK)
        self.assertFalse(User.objects.get(id=managed_id).is_active)

        self.assertEqual(
            self.client.delete(reverse("v1-assignment-detail", kwargs={"id": assign_id})).status_code,
            status.HTTP_200_OK,
        )
        self.assertEqual(
            self.client.delete(reverse("v1-geography-detail", kwargs={"id": area_id})).status_code,
            status.HTTP_200_OK,
        )

    def test_offline_chunked_sync_and_deduplication(self):
        self._auth_as(self.surveyor)
        neem = TreeSpecies.objects.get(hindi_name_hinglish="Neem")

        # 1. Policy endpoint returns server-enforced chunk limits
        policy_res = self.client.get(reverse("v1-sync-policy"))
        self.assertEqual(policy_res.status_code, status.HTTP_200_OK)
        self.assertEqual(policy_res.data["data"]["max_records_per_chunk"], 25)

        def _make_item(idx, client_uuid=None, survey_code="SURV-OFFLINE-1", tag=None):
            uid = str(client_uuid or uuid.uuid4())
            return {
                "client_record_uuid": uid,
                "operation": "CREATE",
                "captured_at": "2026-12-05T08:00:00Z",
                "geometry": {"type": "Point", "coordinates": [77.2167 + idx * 0.0001, 28.6315]},
                "coordinate_metadata": {"srid": 4326, "horizontal_accuracy_m": 2.5, "satellites_used": 8},
                "attributes": {
                    "survey_code": survey_code,
                    "tree_tag_id": tag or f"TREE-OFF-{idx}",
                    "tree_number": str(idx),
                    "species_id": neem.id,
                    "health_status": "Healthy",
                },
            }

        # 2. Oversized payload (> 25 items) is rejected with CHUNK_SIZE_EXCEEDED
        oversized_res = self.client.post(
            reverse("v1-sync-batches"),
            {
                "batch_uuid": str(uuid.uuid4()),
                "device_id": "android-sqlite-1",
                "items": [_make_item(i) for i in range(26)],
            },
            format="json",
        )
        self.assertEqual(oversized_res.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(oversized_res.data["error"]["code"], "CHUNK_SIZE_EXCEEDED")

        # 3. Chunk 1/2 (20 items) + duplicate item inside same chunk + retry of batch_uuid
        chunk1_uuid = str(uuid.uuid4())
        dup_item_uuid = uuid.uuid4()
        chunk1_items = [_make_item(i) for i in range(19)]
        chunk1_items.append(_make_item(19, client_uuid=dup_item_uuid))
        chunk1_items.append(_make_item(19, client_uuid=dup_item_uuid))  # same UUID repeated in same chunk

        c1_res = self.client.post(
            reverse("v1-sync-batches"),
            {
                "batch_uuid": chunk1_uuid,
                "device_id": "android-sqlite-1",
                "chunk_index": 1,
                "total_chunks": 2,
                "items": chunk1_items,
            },
            format="json",
        )
        self.assertEqual(c1_res.status_code, status.HTTP_201_CREATED)
        self.assertEqual(c1_res.data["data"]["results"][-1]["result"], "ALREADY_ACCEPTED")
        self.assertEqual(TreeObservation.objects.filter(surveyor=self.surveyor).count(), 20)

        # Retry exact same batch_uuid -> 200 OK, zero new records
        c1_retry = self.client.post(
            reverse("v1-sync-batches"),
            {
                "batch_uuid": chunk1_uuid,
                "device_id": "android-sqlite-1",
                "chunk_index": 1,
                "total_chunks": 2,
                "items": chunk1_items,
            },
            format="json",
        )
        self.assertEqual(c1_retry.status_code, status.HTTP_200_OK)
        self.assertEqual(TreeObservation.objects.filter(surveyor=self.surveyor).count(), 20)

        # 4. Chunk 2/2 with a new batch_uuid containing already-synced client_record_uuid & same survey_code+tag
        c2_res = self.client.post(
            reverse("v1-sync-batches"),
            {
                "batch_uuid": str(uuid.uuid4()),
                "device_id": "android-sqlite-1",
                "chunk_index": 2,
                "total_chunks": 2,
                "items": [
                    _make_item(19, client_uuid=dup_item_uuid),  # already synced UUID
                    _make_item(1, client_uuid=uuid.uuid4(), survey_code="SURV-OFFLINE-1", tag="TREE-OFF-1"),  # same tag+survey
                    _make_item(20),  # genuinely new item
                ],
            },
            format="json",
        )
        self.assertEqual(c2_res.status_code, status.HTTP_201_CREATED)
        self.assertEqual(c2_res.data["data"]["results"][0]["result"], "ALREADY_ACCEPTED")
        self.assertEqual(c2_res.data["data"]["results"][1]["result"], "ALREADY_ACCEPTED")
        self.assertEqual(c2_res.data["data"]["results"][2]["result"], "ACCEPTED")
        self.assertEqual(TreeObservation.objects.filter(surveyor=self.surveyor).count(), 21)

        # 5. Photo upload session deduplication via client_photo_uuid
        photo_client_uuid = str(uuid.uuid4())
        p1 = self.client.post(
            reverse("v1-media-create"),
            {"client_photo_uuid": photo_client_uuid, "original_filename": "p1.jpg"},
            format="json",
        )
        self.assertEqual(p1.status_code, status.HTTP_201_CREATED)
        p2 = self.client.post(
            reverse("v1-media-create"),
            {"client_photo_uuid": photo_client_uuid, "original_filename": "p1.jpg"},
            format="json",
        )
        self.assertEqual(p2.status_code, status.HTTP_200_OK)
        self.assertEqual(p1.data["data"]["id"], p2.data["data"]["id"])

    def test_admin_spatial_add_and_change_post(self):
        superadmin = User.objects.create_superuser(
            email="admin_gis@example.com",
            username="admin_gis",
            mobile_number="9666666666",
            password="StrongPassword!123",
        )
        self.client.force_login(superadmin)

        geom_json = (
            '{"type":"MultiPolygon","coordinates":[[[[8595000,3325000],[8596000,3325000],'
            '[8596000,3326000],[8595000,3326000],[8595000,3325000]]]]}'
        )
        add_res = self.client.post(
            reverse("admin:myapp_administrativearea_add"),
            {
                "name": "Admin GIS Zone",
                "code": "DL-ADM-GIS-1",
                "area_type": "ZONE",
                "geom": geom_json,
                "geometry_version": 1,
            },
        )
        self.assertEqual(add_res.status_code, 302)
        area = AdministrativeArea.objects.get(code="DL-ADM-GIS-1")
        self.assertIsNotNone(area.geom)

        change_res = self.client.post(
            reverse("admin:myapp_administrativearea_change", args=[area.id]),
            {
                "name": "Admin GIS Zone Updated",
                "code": "DL-ADM-GIS-1",
                "area_type": "ZONE",
                "geom": geom_json,
                "geometry_version": 2,
            },
        )
        self.assertEqual(change_res.status_code, 302)
        area.refresh_from_db()
        self.assertEqual(area.name, "Admin GIS Zone Updated")

    def test_pan_india_state_district_block_and_tile_cutter(self):
        self._auth_as(self.surveyor)

        # 1. Cascading State -> District -> Block lookup
        states_res = self.client.get(reverse("v1-geography-hierarchy") + "?area_type=STATE")
        self.assertEqual(states_res.status_code, status.HTTP_200_OK)
        uk = next(s for s in states_res.data["data"] if s["code"] == "IN-UK")

        districts_res = self.client.get(
            reverse("v1-geography-hierarchy") + f"?area_type=DISTRICT&parent_id={uk['id']}"
        )
        self.assertEqual(districts_res.status_code, status.HTTP_200_OK)
        ddn = next(d for d in districts_res.data["data"] if d["code"] == "IN-UK-DDN")

        blocks_res = self.client.get(
            reverse("v1-geography-hierarchy") + f"?area_type=BLOCK&parent_id={ddn['id']}"
        )
        self.assertEqual(blocks_res.status_code, status.HTTP_200_OK)
        fri_block = next(b for b in blocks_res.data["data"] if b["code"] == "IN-UK-DDN-FRI")
        self.assertEqual(fri_block["full_path"], "Uttarakhand > Dehradun > FRI & Sahaspur Block")
        self.assertEqual(len(fri_block["bbox"]), 4)

        # 2. Cut offline map tiles for selected Block
        cut_res = self.client.post(
            reverse("v1-tile-packages"),
            {
                "area_id": fri_block["id"],
                "min_zoom": 12,
                "max_zoom": 15,
                "tile_format": "mbtiles",
            },
            format="json",
        )
        self.assertEqual(cut_res.status_code, status.HTTP_201_CREATED)
        pkg_id = cut_res.data["data"]["id"]
        self.assertGreater(cut_res.data["data"]["total_tiles"], 0)
        self.assertEqual(len(cut_res.data["data"]["tile_manifest"]["zoom_levels"]), 4)

        # 3. Download .mbtiles SQLite file & JSON manifest
        mbtiles_res = self.client.get(
            reverse("v1-tile-package-download", kwargs={"id": pkg_id}) + "?type=mbtiles"
        )
        self.assertEqual(mbtiles_res.status_code, status.HTTP_200_OK)
        self.assertTrue(mbtiles_res.content.startswith(b"SQLite format 3"))

        json_res = self.client.get(
            reverse("v1-tile-package-download", kwargs={"id": pkg_id}) + "?type=json"
        )
        self.assertEqual(json_res.status_code, status.HTTP_200_OK)

        # 4. Create tree observation linked to Block (auto-populates Pan-India full_path)
        devdar = TreeSpecies.objects.get(hindi_name_hinglish="Devdar")
        tree_res = self.client.post(
            reverse("v1-trees"),
            {
                "administrative_area_id": fri_block["id"],
                "tree_tag_id": "TREE-UK-2026-101",
                "tree_number": "101",
                "species_id": devdar.id,
                "latitude": "30.340000",
                "longitude": "78.000000",
            },
            format="json",
        )
        self.assertEqual(tree_res.status_code, status.HTTP_201_CREATED)
        self.assertEqual(
            tree_res.data["data"]["offline_area_name"],
            "Uttarakhand > Dehradun > FRI & Sahaspur Block",
        )

        # 4b. Verify mobile-matched altitude_m & health_notes fields + redesigned UI
        tree_extra_res = self.client.post(
            reverse("v1-trees"),
            {
                "tree_tag_id": "TREE-DEL-2026-777",
                "tree_number": "777",
                "species_id": devdar.id,
                "health_status": "Moderate",
                "health_notes": "Minor bark peeling near base",
                "latitude": "30.328185",
                "longitude": "78.052776",
                "altitude_m": "669.00",
                "horizontal_accuracy_m": "6.7",
                "offline_area_name": "Delhi Central Zone (10-18)",
            },
            format="json",
        )
        self.assertEqual(tree_extra_res.status_code, status.HTTP_201_CREATED)
        self.assertEqual(tree_extra_res.data["data"]["health_notes"], "Minor bark peeling near base")
        self.assertEqual(str(tree_extra_res.data["data"]["altitude_m"]), "669.00")

        ui_survey = self.client.get(reverse("ui-new-survey"))
        self.assertEqual(ui_survey.status_code, status.HTTP_200_OK)
        self.assertContains(ui_survey, "Capture &amp; Stabilize GPS Location")
        self.assertContains(ui_survey, "100% Offline GIS Mode")
        self.assertContains(ui_survey, "Offline GIS Map Package")
        self.assertContains(ui_survey, "Health Observations / Damage Notes")

        # 5. Assignment manifest endpoint generates tile package
        self._auth_as(self.supervisor)
        assign_res = self.client.post(
            reverse("v1-assignments"),
            {
                "title": "Dehradun FRI Pilot",
                "area_id": fri_block["id"],
                "assigned_to_id": self.surveyor.id,
            },
            format="json",
        )
        assign_id = assign_res.data["data"]["id"]
        self._auth_as(self.surveyor)
        manifest_res = self.client.post(
            reverse("v1-assignment-manifest", kwargs={"id": assign_id}),
            {"min_zoom": 13, "max_zoom": 14},
            format="json",
        )
        self.assertEqual(manifest_res.status_code, status.HTTP_201_CREATED)
        self.assertEqual(manifest_res.data["data"]["species_count"], 91)

    def test_administrative_area_hierarchy_geom_sync_and_ui(self):
        self._auth_as(self.supervisor)

        poly = {
            "type": "Polygon",
            "coordinates": [[[77.18, 28.60], [77.26, 28.60], [77.26, 28.67], [77.18, 28.67], [77.18, 28.60]]],
        }
        district_res = self.client.post(
            reverse("v1-geography-hierarchy"),
            {
                "name": "New Delhi District",
                "code": "DL-DIST-NEW",
                "area_type": "DISTRICT",
                "boundary_geojson": poly,
            },
            format="json",
        )
        self.assertEqual(district_res.status_code, status.HTTP_201_CREATED)
        dist_data = district_res.data["data"]
        self.assertTrue(dist_data["has_geom"])

        zone_res = self.client.post(
            reverse("v1-geography-hierarchy"),
            {
                "name": "Connaught Zone",
                "code": "DL-ZONE-CP",
                "area_type": "ZONE",
                "parent": dist_data["id"],
                "boundary_geojson": poly,
            },
            format="json",
        )
        self.assertEqual(zone_res.status_code, status.HTTP_201_CREATED)
        zone_obj = AdministrativeArea.objects.get(id=zone_res.data["data"]["id"])
        self.assertIsNotNone(zone_obj.geom)
        self.assertEqual(zone_obj.geom.srid, 4326)
        self.assertEqual(zone_obj.parent_id, AdministrativeArea.objects.get(id=dist_data["id"]).id)

        bnd_res = self.client.get(reverse("v1-gis-boundaries") + "?area_type=ZONE")
        self.assertEqual(bnd_res.status_code, status.HTTP_200_OK)
        codes = {f["properties"]["code"] for f in bnd_res.data["data"]["features"]}
        self.assertIn("DL-ZONE-CP", codes)

        tiles_ui_res = self.client.get(reverse("ui-tile-cutter"))
        self.assertEqual(tiles_ui_res.status_code, status.HTTP_200_OK)
        self.assertContains(tiles_ui_res, "tilePreviewMap")

    def test_role_hierarchy_admin_supervisor_surveyor_drilldown_and_crud(self):
        superadmin = User.objects.create_superuser(
            email="super_hier@example.com",
            username="super_hier",
            mobile_number="9888888800",
            password="StrongPassword!123",
        )
        self._auth_as(superadmin)

        # 1. Super Admin creates two supervisors, edits one, deletes temp one
        sup1_res = self.client.post(
            reverse("v1-hierarchy-supervisors"),
            {
                "username": "sup_north",
                "email": "sup_north@example.com",
                "mobile_number": "9888888801",
                "password": "StrongPassword!123",
                "first_name": "North",
                "last_name": "Lead",
            },
            format="json",
        )
        self.assertEqual(sup1_res.status_code, status.HTTP_201_CREATED)
        sup1_id = sup1_res.data["data"]["id"]

        sup2_res = self.client.post(
            reverse("v1-hierarchy-supervisors"),
            {
                "username": "sup_temp",
                "email": "sup_temp@example.com",
                "mobile_number": "9888888802",
                "password": "StrongPassword!123",
            },
            format="json",
        )
        self.assertEqual(sup2_res.status_code, status.HTTP_201_CREATED)
        sup2_id = sup2_res.data["data"]["id"]

        # Edit supervisor 1
        sup1_patch = self.client.patch(
            reverse("v1-hierarchy-supervisor-detail", kwargs={"id": sup1_id}),
            {"first_name": "NorthUpdated"},
            format="json",
        )
        self.assertEqual(sup1_patch.status_code, status.HTTP_200_OK)
        self.assertEqual(sup1_patch.data["data"]["first_name"], "NorthUpdated")

        # List all supervisors
        sup_list = self.client.get(reverse("v1-hierarchy-supervisors"))
        self.assertEqual(sup_list.status_code, status.HTTP_200_OK)
        sup_ids = {s["id"] for s in sup_list.data["data"]["results"]}
        self.assertIn(sup1_id, sup_ids)
        self.assertIn(sup2_id, sup_ids)

        # Create surveyor 1 under sup1 and surveyor 2 under sup2
        srv1_res = self.client.post(
            reverse("v1-hierarchy-surveyors"),
            {
                "username": "srv_north_1",
                "email": "srv_north_1@example.com",
                "mobile_number": "9888888811",
                "password": "StrongPassword!123",
                "supervisor_id": sup1_id,
            },
            format="json",
        )
        self.assertEqual(srv1_res.status_code, status.HTTP_201_CREATED)
        srv1_id = srv1_res.data["data"]["id"]

        srv2_res = self.client.post(
            reverse("v1-hierarchy-surveyors"),
            {
                "username": "srv_other_1",
                "email": "srv_other_1@example.com",
                "mobile_number": "9888888812",
                "password": "StrongPassword!123",
                "supervisor_id": sup2_id,
            },
            format="json",
        )
        self.assertEqual(srv2_res.status_code, status.HTTP_201_CREATED)
        srv2_id = srv2_res.data["data"]["id"]

        # Create trees for srv1 & srv2
        neem = TreeSpecies.objects.get(hindi_name_hinglish="Neem")
        srv1_obj = User.objects.get(id=srv1_id)
        srv2_obj = User.objects.get(id=srv2_id)

        self._auth_as(srv1_obj)
        t1_res = self.client.post(
            reverse("v1-trees"),
            {
                "tree_tag_id": "TREE-N1-101",
                "tree_number": "101",
                "species_id": neem.id,
                "latitude": "28.631500",
                "longitude": "77.216700",
            },
            format="json",
        )
        self.assertEqual(t1_res.status_code, status.HTTP_201_CREATED)
        t1_id = t1_res.data["data"]["id"]

        self._auth_as(srv2_obj)
        t2_res = self.client.post(
            reverse("v1-trees"),
            {
                "tree_tag_id": "TREE-O1-202",
                "tree_number": "202",
                "species_id": neem.id,
                "latitude": "28.641500",
                "longitude": "77.226700",
            },
            format="json",
        )
        self.assertEqual(t2_res.status_code, status.HTTP_201_CREATED)
        t2_id = t2_res.data["data"]["id"]

        # Admin drills down sup1 -> srv1 -> t1 detail, then deletes sup2
        self._auth_as(superadmin)
        admin_srvs = self.client.get(reverse("v1-hierarchy-surveyors") + f"?supervisor_id={sup1_id}")
        self.assertEqual(admin_srvs.status_code, status.HTTP_200_OK)
        self.assertEqual([s["id"] for s in admin_srvs.data["data"]["results"]], [srv1_id])

        admin_trees = self.client.get(reverse("v1-hierarchy-surveys") + f"?surveyor_id={srv1_id}")
        self.assertEqual(admin_trees.status_code, status.HTTP_200_OK)
        self.assertEqual([t["id"] for t in admin_trees.data["data"]["results"]], [t1_id])

        admin_detail = self.client.get(reverse("v1-hierarchy-survey-detail", kwargs={"id": t1_id}))
        self.assertEqual(admin_detail.status_code, status.HTTP_200_OK)
        self.assertEqual(admin_detail.data["data"]["survey"]["tree_tag_id"], "TREE-N1-101")

        # 2. Supervisor 1 sees ONLY their own surveyors & surveys
        sup1_obj = User.objects.get(id=sup1_id)
        self._auth_as(sup1_obj)
        self.assertEqual(self.client.get(reverse("v1-hierarchy-supervisors")).status_code, status.HTTP_403_FORBIDDEN)

        sup1_srvs = self.client.get(reverse("v1-hierarchy-surveyors"))
        self.assertEqual(sup1_srvs.status_code, status.HTTP_200_OK)
        self.assertEqual([s["id"] for s in sup1_srvs.data["data"]["results"]], [srv1_id])

        # Cannot query another supervisor's surveyor surveys
        self.assertEqual(
            self.client.get(reverse("v1-hierarchy-surveys") + f"?surveyor_id={srv2_id}").status_code,
            status.HTTP_403_FORBIDDEN,
        )
        sup1_trees = self.client.get(reverse("v1-hierarchy-surveys"))
        self.assertEqual(sup1_trees.status_code, status.HTTP_200_OK)
        self.assertEqual([t["id"] for t in sup1_trees.data["data"]["results"]], [t1_id])

        # My Surveys APIs (/api/v1/trees/ & /api/v1/surveys/my-summary/) are also strictly scoped to this supervisor
        sup1_v1_trees = self.client.get(reverse("v1-trees"))
        self.assertEqual(sup1_v1_trees.status_code, status.HTTP_200_OK)
        self.assertEqual([t["id"] for t in sup1_v1_trees.data["data"]["results"]], [t1_id])
        sup1_summary = self.client.get(reverse("v1-my-survey-summary"))
        self.assertEqual(sup1_summary.status_code, status.HTTP_200_OK)
        self.assertEqual(sup1_summary.data["data"]["role_scope"], "supervisor")
        self.assertEqual(sup1_summary.data["data"]["total_surveys"], 1)
        self.assertEqual([r["surveyor_id"] for r in sup1_summary.data["data"]["surveyor_counts"]], [srv1_id])

        my_surveys_ui = self.client.get(reverse("ui-my-surveys"))
        self.assertEqual(my_surveys_ui.status_code, status.HTTP_200_OK)
        self.assertContains(my_surveys_ui, "surveyorFilterSelect")
        self.assertContains(my_surveys_ui, "Team Surveys (Under Me)")
        self.assertContains(my_surveys_ui, "Tree Census Platform Modules")
        gis_ui = self.client.get(reverse("ui-gis-map"))
        self.assertContains(gis_ui, "Tree Census Platform Modules")
        self.assertContains(gis_ui, "gisRasterSelect")
        self.assertContains(gis_ui, "gisUploadTiffInput")
        self.assertContains(self.client.get(reverse("ui-validation")), "Tree Census Platform Modules")
        self.assertContains(self.client.get(reverse("ui-admin-portal")), "Tree Census Platform Modules")
        tile_ui = self.client.get(reverse("ui-tile-cutter"))
        self.assertContains(tile_ui, "drawPolyBtn")
        self.assertContains(tile_ui, "finishPolyBtn")
        self.assertContains(tile_ui, "drawBoxBtn")
        self.assertContains(tile_ui, "undoLastPolyBtn")
        self.assertContains(tile_ui, "clearCustomBoxBtn")
        self.assertContains(tile_ui, "tiffUploadForm")
        self.assertContains(tile_ui, "tiffFileInput")
        self.assertContains(tile_ui, "uploadTiffBtn")

        # GeoTIFF upload API: auto-detects PostGIS area & generates PNG preview
        import os
        from django.contrib.gis.gdal import GDALRaster
        from django.core.files.uploadedfile import SimpleUploadedFile

        with tempfile.TemporaryDirectory() as tmp_raster_dir, override_settings(MEDIA_ROOT=tmp_raster_dir):
            src_tif = os.path.join(tmp_raster_dir, "delhi_patch.tif")
            r = GDALRaster(
                {
                    "driver": "GTiff",
                    "name": src_tif,
                    "width": 8,
                    "height": 8,
                    "srid": 4326,
                    "origin": [77.20, 28.65],
                    "scale": [0.005, -0.005],
                    "bands": [{"data": [20, 40, 80, 120] * 16, "nodata_value": 0}],
                }
            )
            r = None
            with open(src_tif, "rb") as fp:
                tif_bytes = fp.read()

            up_res = self.client.post(
                reverse("v1-gis-rasters"),
                {
                    "title": "Delhi Test GeoTIFF",
                    "file": SimpleUploadedFile("delhi_patch.tif", tif_bytes, content_type="image/tiff"),
                },
                format="multipart",
            )
            self.assertEqual(up_res.status_code, status.HTTP_201_CREATED)
            self.assertTrue(up_res.data["data"]["preview_url"])
            self.assertEqual(len(up_res.data["data"]["bbox"]), 4)
            self.assertIsNotNone(up_res.data["data"]["detected_area"])
            raster_id = up_res.data["data"]["id"]

            list_res = self.client.get(reverse("v1-gis-rasters"))
            self.assertEqual(list_res.status_code, status.HTTP_200_OK)
            self.assertTrue(any(x["id"] == raster_id for x in list_res.data["data"]["results"]))

            del_res = self.client.delete(reverse("v1-gis-raster-detail", kwargs={"id": raster_id}))
            self.assertEqual(del_res.status_code, status.HTTP_200_OK)

        # Cut tiles directly from custom polygon/TIFF bbox even without area_id
        custom_cut = self.client.post(
            reverse("v1-tile-packages"),
            {
                "package_name": "Hisar Custom TIFF Cut",
                "bbox": [75.7011, 29.1589, 75.7176, 29.1766],
                "polygons_geojson": {
                    "type": "MultiPolygon",
                    "coordinates": [[[[75.705, 29.162], [75.712, 29.162], [75.712, 29.168], [75.705, 29.168], [75.705, 29.162]]]],
                },
                "min_zoom": 12,
                "max_zoom": 14,
            },
            format="json",
        )
        self.assertEqual(custom_cut.status_code, status.HTTP_201_CREATED)
        self.assertGreater(custom_cut.data["data"]["total_tiles"], 0)
        self.assertIsNotNone(custom_cut.data["data"]["tile_manifest"]["polygons_geojson"])

        # Role-scoped Assignment Assignees & Tile Package JSON attachment
        sup_assignees = self.client.get(reverse("v1-assignment-assignees"))
        self.assertEqual(sup_assignees.status_code, status.HTTP_200_OK)
        self.assertEqual(sup_assignees.data["data"]["target_role"], "surveyor")
        self.assertEqual([u["id"] for u in sup_assignees.data["data"]["results"]], [srv1_id])
        # Supervisor cannot assign to another supervisor's surveyor
        self.assertEqual(
            self.client.post(
                reverse("v1-assignments"),
                {"title": "Forbidden Assign", "assigned_to_id": srv2_id},
                format="json",
            ).status_code,
            status.HTTP_400_BAD_REQUEST,
        )
        # Supervisor can assign to their own surveyor
        sup_assign_ok = self.client.post(
            reverse("v1-assignments"),
            {"title": "Team Wave 1", "assigned_to_id": srv1_id},
            format="json",
        )
        self.assertEqual(sup_assign_ok.status_code, status.HTTP_201_CREATED)

        self._auth_as(superadmin)
        adm_assignees = self.client.get(reverse("v1-assignment-assignees"))
        self.assertEqual(adm_assignees.status_code, status.HTTP_200_OK)
        self.assertEqual(adm_assignees.data["data"]["target_role"], "supervisor")
        self.assertTrue(all(u["role"] == "supervisor" for u in adm_assignees.data["data"]["results"]))

        assign_ui = self.client.get(reverse("ui-assignments"))
        self.assertEqual(assign_ui.status_code, status.HTTP_200_OK)
        self.assertContains(assign_ui, "assignTilePkgSelect")
        self.assertContains(assign_ui, "uploadManifestJsonInput")
        self.assertContains(assign_ui, "jsonMapPreviewCard")

        # 3. Surveyor 1 sees ONLY their own surveys
        self._auth_as(srv1_obj)
        self.assertEqual(self.client.get(reverse("v1-hierarchy-surveyors")).status_code, status.HTTP_403_FORBIDDEN)
        srv1_trees = self.client.get(reverse("v1-hierarchy-surveys"))
        self.assertEqual(srv1_trees.status_code, status.HTTP_200_OK)
        self.assertEqual([t["id"] for t in srv1_trees.data["data"]["results"]], [t1_id])
        self.assertEqual(
            self.client.get(reverse("v1-hierarchy-survey-detail", kwargs={"id": t2_id})).status_code,
            status.HTTP_404_NOT_FOUND,
        )

        # Live Tracking APIs (BE-008 / BE-016): ping, role-scoped live, & history
        ping_res = self.client.post(
            reverse("v1-tracking-ping"),
            {"latitude": "28.631500", "longitude": "77.216700", "accuracy_m": 4.2, "battery_pct": 88},
            format="json",
        )
        self.assertEqual(ping_res.status_code, status.HTTP_201_CREATED)
        self.assertEqual(ping_res.data["data"]["count"], 1)

        self._auth_as(sup1_obj)
        live_res = self.client.get(reverse("v1-tracking-live"))
        self.assertEqual(live_res.status_code, status.HTTP_200_OK)
        self.assertEqual([x["surveyor"] for x in live_res.data["data"]["results"]], [srv1_id])
        hist_res = self.client.get(reverse("v1-tracking-history") + f"?surveyor_id={srv1_id}&hours=24")
        self.assertEqual(hist_res.status_code, status.HTTP_200_OK)
        self.assertEqual(hist_res.data["data"]["count"], 1)

        # Health & PostGIS check (BE-041) + Live Tracking GIS UI controls
        health_res = self.client.get(reverse("v1-health"))
        self.assertEqual(health_res.status_code, status.HTTP_200_OK)
        self.assertEqual(health_res.data["data"]["status"], "healthy")
        self.assertTrue(health_res.data["data"]["postgis_version"])

        gis_ui_trk = self.client.get(reverse("ui-gis-map"))
        self.assertContains(gis_ui_trk, "toggleTrackingChk")
        self.assertContains(gis_ui_trk, "sendLivePingBtn")

        # Separated Android Mobile App (/api/mobile/v1/) & Dashboard (/api/dashboard/v1/) namespaces
        self._auth_as(srv1_obj)
        self.assertEqual(self.client.get(reverse("mobile-tree-species")).status_code, status.HTTP_200_OK)
        self.assertEqual(self.client.get(reverse("mobile-trees")).status_code, status.HTTP_200_OK)
        self.assertEqual(self.client.get(reverse("mobile-sync-policy")).status_code, status.HTTP_200_OK)
        self.assertEqual(self.client.get(reverse("dash-surveyor")).status_code, status.HTTP_200_OK)
        self._auth_as(sup1_obj)
        self.assertEqual(self.client.get(reverse("dash-supervisor")).status_code, status.HTTP_200_OK)
        self.assertEqual(self.client.get(reverse("dash-tracking-live")).status_code, status.HTTP_200_OK)
        self._auth_as(superadmin)
        self.assertEqual(self.client.get(reverse("dash-admin")).status_code, status.HTTP_200_OK)
        self.assertEqual(self.client.get(reverse("dash-health")).status_code, status.HTTP_200_OK)

        # Delete supervisor 2 as Super Admin
        self._auth_as(superadmin)
        del_sup2 = self.client.delete(reverse("v1-hierarchy-supervisor-detail", kwargs={"id": sup2_id}))
        self.assertEqual(del_sup2.status_code, status.HTTP_200_OK)
        self.assertFalse(User.objects.filter(id=sup2_id).exists())

        # Dashboard Analytics API across roles & UI layout checks
        admin_an = self.client.get(reverse("v1-dashboard-analytics"))
        self.assertEqual(admin_an.status_code, status.HTTP_200_OK)
        self.assertEqual(admin_an.data["data"]["role_scope"], "admin")
        self.assertGreaterEqual(admin_an.data["data"]["totals"]["total_trees"], 2)
        self.assertGreaterEqual(admin_an.data["data"]["totals"]["total_supervisors"], 1)
        self.assertGreaterEqual(admin_an.data["data"]["totals"]["total_surveyors"], 2)

        self._auth_as(sup1_obj)
        sup_an = self.client.get(reverse("v1-dashboard-analytics"))
        self.assertEqual(sup_an.status_code, status.HTTP_200_OK)
        self.assertEqual(sup_an.data["data"]["role_scope"], "supervisor")
        self.assertEqual(sup_an.data["data"]["totals"]["total_trees"], 1)
        self.assertEqual(sup_an.data["data"]["totals"]["total_surveyors"], 1)

        # Dedicated Supervisor Dashboard API
        sup_dash = self.client.get(reverse("v1-dashboard-supervisor"))
        self.assertEqual(sup_dash.status_code, status.HTTP_200_OK)
        self.assertEqual(sup_dash.data["data"]["totals"]["total_trees"], 1)
        self.assertEqual(sup_dash.data["data"]["totals"]["total_surveyors"], 1)
        self.assertEqual(len(sup_dash.data["data"]["my_surveyors"]), 1)
        self.assertEqual(sup_dash.data["data"]["my_surveyors"][0]["id"], srv1_id)

        # Dedicated Surveyor Dashboard API + role isolation on supervisor endpoint
        self._auth_as(srv1_obj)
        self.assertEqual(
            self.client.get(reverse("v1-dashboard-supervisor")).status_code,
            status.HTTP_403_FORBIDDEN,
        )
        srv_dash = self.client.get(reverse("v1-dashboard-surveyor"))
        self.assertEqual(srv_dash.status_code, status.HTTP_200_OK)
        self.assertEqual(srv_dash.data["data"]["totals"]["total_trees"], 1)
        self.assertEqual(srv_dash.data["data"]["my_supervisor"]["id"], sup1_id)
        self.assertEqual(srv_dash.data["data"]["my_supervisor"]["username"], sup1_obj.username)

        dash_ui = self.client.get(reverse("ui-dashboard"))
        self.assertEqual(dash_ui.status_code, status.HTTP_200_OK)
        self.assertContains(dash_ui, "Tree Census Platform Modules")
        self.assertContains(dash_ui, "Total Trees")
        self.assertContains(dash_ui, "Total Supervisors")
        self.assertContains(dash_ui, "Total Surveyors")
        self.assertContains(dash_ui, "tree-logo-badge")
        self.assertContains(dash_ui, "Sign Up")
        self.assertContains(dash_ui, 'data-roles="admin"')
        self.assertContains(dash_ui, 'data-roles="surveyor"')
        self.assertContains(dash_ui, 'data-surveyor-only="true"')
        self.assertContains(dash_ui, "supervisorTeamCard")
        self.assertContains(dash_ui, "mySupervisorCard")

        prof_ui = self.client.get(reverse("ui-profile"))
        self.assertEqual(prof_ui.status_code, status.HTTP_200_OK)
        self.assertContains(prof_ui, "profileViewCard")
        self.assertContains(prof_ui, "openEditProfileBtn")
        self.assertContains(prof_ui, "openChangePwBtn")

    def test_parallel_district_block_zone_ward_spatial_autotag_and_reporting(self):
        import json
        from myapp.services import ReportingService

        admin = User.objects.create_superuser(
            email="geo_admin@example.com",
            username="geo_admin",
            mobile_number="9888888899",
            password="StrongPassword!123",
        )
        self._auth_as(admin)

        # Create State -> District -> parallel Rural Block and Urban Zone -> Ward
        state = AdministrativeArea.objects.create(
            name="Delhi NCT",
            code="DL-TEST-STATE",
            area_type=AdministrativeArea.AreaType.STATE,
        )
        district = AdministrativeArea.objects.create(
            name="Central Delhi",
            code="DL-TEST-DIST",
            area_type=AdministrativeArea.AreaType.DISTRICT,
            parent=state,
            boundary_geojson={
                "type": "Polygon",
                "coordinates": [[[77.15, 28.60], [77.28, 28.60], [77.28, 28.70], [77.15, 28.70], [77.15, 28.60]]],
            },
        )
        block = AdministrativeArea.objects.create(
            name="Civil Lines Block",
            code="DL-TEST-BLK",
            area_type=AdministrativeArea.AreaType.BLOCK,
            parent=district,
            boundary_geojson={
                "type": "Polygon",
                "coordinates": [[[77.20, 28.66], [77.25, 28.66], [77.25, 28.69], [77.20, 28.69], [77.20, 28.66]]],
            },
        )
        village = AdministrativeArea.objects.create(
            name="Rampur Village",
            code="DL-TEST-VIL",
            area_type=AdministrativeArea.AreaType.VILLAGE,
            parent=block,
            boundary_geojson={
                "type": "Polygon",
                "coordinates": [[[77.21, 28.67], [77.24, 28.67], [77.24, 28.685], [77.21, 28.685], [77.21, 28.67]]],
            },
        )
        zone = AdministrativeArea.objects.create(
            name="Karol Bagh Zone",
            code="DL-TEST-ZONE",
            area_type=AdministrativeArea.AreaType.ZONE,
            parent=district,
            boundary_geojson={
                "type": "Polygon",
                "coordinates": [[[77.16, 28.61], [77.21, 28.61], [77.21, 28.65], [77.16, 28.65], [77.16, 28.61]]],
            },
        )
        ward = AdministrativeArea.objects.create(
            name="Ward 88 Dev Nagar",
            code="DL-TEST-WARD",
            area_type=AdministrativeArea.AreaType.WARD,
            parent=zone,
            boundary_geojson={
                "type": "Polygon",
                "coordinates": [[[77.17, 28.62], [77.20, 28.62], [77.20, 28.64], [77.17, 28.64], [77.17, 28.62]]],
            },
        )

        # 1. Parallel District lookup returns blocks, zones, and wards together
        hier_res = self.client.get(reverse("v1-geography-hierarchy") + f"?district_id={district.id}")
        self.assertEqual(hier_res.status_code, status.HTTP_200_OK)
        self.assertEqual(len(hier_res.data["data"]["blocks"]), 1)
        self.assertEqual(len(hier_res.data["data"]["zones"]), 1)
        self.assertEqual(len(hier_res.data["data"]["wards"]), 1)
        self.assertEqual(len(hier_res.data["data"]["villages"]), 1)
        self.assertEqual(hier_res.data["data"]["wards"][0]["code"], "DL-TEST-WARD")

        blk_res = self.client.get(reverse("v1-geography-hierarchy") + f"?block_id={block.id}")
        self.assertEqual(blk_res.status_code, status.HTTP_200_OK)
        self.assertEqual(len(blk_res.data["data"]["villages"]), 1)
        self.assertEqual(blk_res.data["data"]["villages"][0]["code"], "DL-TEST-VIL")

        # 2. Spatial auto-tagging for a tree inside Urban Ward (without passing administrative_area_id)
        neem = TreeSpecies.objects.get(hindi_name_hinglish="Neem")
        urban_tree = self.client.post(
            reverse("v1-trees"),
            {
                "tree_tag_id": "TREE-URB-1",
                "tree_number": "901",
                "species_id": neem.id,
                "latitude": "28.630000",
                "longitude": "77.185000",
            },
            format="json",
        )
        self.assertEqual(urban_tree.status_code, status.HTTP_201_CREATED)
        udata = urban_tree.data["data"]
        self.assertEqual(udata["district_name"], "Central Delhi")
        self.assertEqual(udata["zone_name"], "Karol Bagh Zone")
        self.assertEqual(udata["ward_name"], "Ward 88 Dev Nagar")
        self.assertEqual(udata["block_name"], "")
        self.assertEqual(str(udata["administrative_area"]), str(ward.id))

        # 3. Spatial auto-tagging for a tree inside Rural Block
        rural_tree = self.client.post(
            reverse("v1-trees"),
            {
                "tree_tag_id": "TREE-RUR-1",
                "tree_number": "902",
                "species_id": neem.id,
                "latitude": "28.675000",
                "longitude": "77.225000",
            },
            format="json",
        )
        self.assertEqual(rural_tree.status_code, status.HTTP_201_CREATED)
        rdata = rural_tree.data["data"]
        self.assertEqual(rdata["district_name"], "Central Delhi")
        self.assertEqual(rdata["block_name"], "Civil Lines Block")
        self.assertEqual(rdata["village_name"], "Rampur Village")
        self.assertEqual(rdata["ward_name"], "")
        self.assertEqual(str(rdata["administrative_area"]), str(village.id))

        # 4. District / Ward / Zone Summary Report includes State, District, Block, Ward / Village, Zone columns
        report = ReportingService.generate_report(admin, "area_summary")
        self.assertEqual(report["headers"][:5], ["State", "District", "Block", "Ward / Village", "Zone"])
        self.assertTrue(
            any(
                row[0] == "Delhi NCT" and row[1] == "Central Delhi" and row[3] == "Ward 88 Dev Nagar" and row[4] == "Karol Bagh Zone"
                for row in report["rows"]
            )
        )
        self.assertTrue(
            any(
                row[0] == "Delhi NCT" and row[1] == "Central Delhi" and row[2] == "Civil Lines Block" and row[3] == "Rampur Village"
                for row in report["rows"]
            )
        )

        # 5. Offline tile package JSON manifest includes admin_boundaries GeoJSON
        cut_res = self.client.post(
            reverse("v1-tile-packages"),
            {"area_id": str(ward.id), "min_zoom": 12, "max_zoom": 14},
            format="json",
        )
        self.assertEqual(cut_res.status_code, status.HTTP_201_CREATED)
        pkg_id = cut_res.data["data"]["id"]
        dl_res = self.client.get(reverse("v1-tile-package-download", kwargs={"id": pkg_id}) + "?type=json")
        self.assertEqual(dl_res.status_code, status.HTTP_200_OK)
        manifest_json = json.loads(dl_res.content.decode("utf-8"))
        self.assertIn("admin_boundaries", manifest_json)
        self.assertEqual(manifest_json["admin_boundaries"]["type"], "FeatureCollection")
        feature_codes = {f["properties"]["code"] for f in manifest_json["admin_boundaries"]["features"]}
        self.assertIn("DL-TEST-WARD", feature_codes)

    def test_geotiff_supervisor_allocation_and_visibility(self):
        from django.core.files.uploadedfile import SimpleUploadedFile
        from unittest.mock import patch

        admin = User.objects.create_superuser(
            email="tiff_admin@example.com",
            username="tiff_admin",
            mobile_number="9888888700",
            password="StrongPassword!123",
        )
        sup1 = User.objects.create_user(
            email="tiff_sup1@example.com",
            username="tiff_sup1",
            mobile_number="9888888701",
            password="StrongPassword!123",
            role="supervisor",
        )
        sup2 = User.objects.create_user(
            email="tiff_sup2@example.com",
            username="tiff_sup2",
            mobile_number="9888888702",
            password="StrongPassword!123",
            role="supervisor",
        )

        def _fake_process(raster_obj, fallback_area_id=None):
            raster_obj.width = 100
            raster_obj.height = 100
            raster_obj.bbox = [77.15, 28.60, 77.25, 28.70]
            raster_obj.save()
            return raster_obj

        with patch("myapp.services.RasterTileService.process_uploaded_tiff", side_effect=_fake_process):
            # 1. Admin uploads TIFF allocated to sup1 only
            self._auth_as(admin)
            admin_up = self.client.post(
                reverse("v1-gis-rasters"),
                {
                    "title": "Admin Delhi TIFF",
                    "file": SimpleUploadedFile("admin.tif", b"II*\x00", content_type="image/tiff"),
                    "supervisor_ids": str(sup1.id),
                },
                format="multipart",
            )
            self.assertEqual(admin_up.status_code, status.HTTP_201_CREATED)
            admin_tiff_id = admin_up.data["data"]["id"]
            self.assertEqual(admin_up.data["data"]["shared_supervisor_ids"], [sup1.id])

            # 2. sup1 sees Admin TIFF & shared_with_supervisors
            self._auth_as(sup1)
            s1_list = self.client.get(reverse("v1-gis-rasters"))
            self.assertEqual(s1_list.status_code, status.HTTP_200_OK)
            self.assertEqual([r["id"] for r in s1_list.data["data"]["results"]], [admin_tiff_id])
            self.assertEqual(s1_list.data["data"]["results"][0]["shared_with_supervisors"][0]["username"], "tiff_sup1")

            # sup1 cannot delete or re-allocate Admin TIFF
            self.assertEqual(
                self.client.delete(reverse("v1-gis-raster-detail", kwargs={"id": admin_tiff_id})).status_code,
                status.HTTP_403_FORBIDDEN,
            )
            self.assertEqual(
                self.client.patch(
                    reverse("v1-gis-raster-detail", kwargs={"id": admin_tiff_id}),
                    {"supervisor_ids": [sup2.id]},
                    format="json",
                ).status_code,
                status.HTTP_403_FORBIDDEN,
            )

            # 3. sup2 does NOT see Admin TIFF, but uploads own TIFF
            self._auth_as(sup2)
            s2_list = self.client.get(reverse("v1-gis-rasters"))
            self.assertEqual(s2_list.data["data"]["results"], [])

            s2_up = self.client.post(
                reverse("v1-gis-rasters"),
                {
                    "title": "Sup2 Own TIFF",
                    "file": SimpleUploadedFile("sup2.tif", b"II*\x00", content_type="image/tiff"),
                },
                format="multipart",
            )
            self.assertEqual(s2_up.status_code, status.HTTP_201_CREATED)
            sup2_tiff_id = s2_up.data["data"]["id"]

            # 4. Admin sees BOTH TIFFs and allocates Admin TIFF to sup1 & sup2
            self._auth_as(admin)
            admin_list = self.client.get(reverse("v1-gis-rasters"))
            self.assertEqual({r["id"] for r in admin_list.data["data"]["results"]}, {admin_tiff_id, sup2_tiff_id})

            patch_res = self.client.patch(
                reverse("v1-gis-raster-detail", kwargs={"id": admin_tiff_id}),
                {"supervisor_ids": [sup1.id, sup2.id]},
                format="json",
            )
            self.assertEqual(patch_res.status_code, status.HTTP_200_OK)
            self.assertEqual(set(patch_res.data["data"]["shared_supervisor_ids"]), {sup1.id, sup2.id})

            # 5. Now sup2 sees both Admin TIFF (shared) and their own TIFF
            self._auth_as(sup2)
            s2_after = self.client.get(reverse("v1-gis-rasters"))
            self.assertEqual({r["id"] for r in s2_after.data["data"]["results"]}, {admin_tiff_id, sup2_tiff_id})

    def test_supervisor_and_surveyor_handover_preserves_old_candidate_name_and_data(self):
        admin = User.objects.create_superuser(
            email="ho_admin@example.com",
            username="ho_admin",
            mobile_number="9888888600",
            password="StrongPassword!123",
        )
        sup = User.objects.create_user(
            email="ho_sup@example.com",
            username="ho_sup",
            mobile_number="9888888601",
            password="StrongPassword!123",
            role="supervisor",
        )
        srv_old = User.objects.create_user(
            email="ho_srv_old@example.com",
            username="ho_srv_old",
            mobile_number="9888888602",
            password="StrongPassword!123",
            role="surveyor",
            supervisor=sup,
        )
        srv_new = User.objects.create_user(
            email="ho_srv_new@example.com",
            username="ho_srv_new",
            mobile_number="9888888603",
            password="StrongPassword!123",
            role="surveyor",
            supervisor=sup,
        )

        self._auth_as(sup)
        cut_res = self.client.post(
            reverse("v1-tile-packages"),
            {
                "package_name": "Handover Tile 1",
                "min_zoom": 12,
                "max_zoom": 14,
                "bbox": [77.15, 28.60, 77.25, 28.70],
            },
            format="json",
        )
        self.assertEqual(cut_res.status_code, status.HTTP_201_CREATED)
        self.assertEqual(cut_res.data["data"]["created_by_username"], "ho_sup")
        pkg_id = cut_res.data["data"]["id"]

        # Assign tile to old surveyor
        assign_res = self.client.post(
            reverse("v1-assignments"),
            {
                "title": "Sector A Assignment",
                "assigned_to_id": srv_old.id,
                "tile_package_id": pkg_id,
            },
            format="json",
        )
        self.assertEqual(assign_res.status_code, status.HTTP_201_CREATED)
        assign_id = assign_res.data["data"]["id"]

        # Old surveyor surveys a tree
        neem = TreeSpecies.objects.get(hindi_name_hinglish="Neem")
        self._auth_as(srv_old)
        tree_res = self.client.post(
            reverse("v1-trees"),
            {
                "tree_tag_id": "TREE-HO-1",
                "tree_number": "8801",
                "species_id": neem.id,
                "assignment_id": assign_id,
                "latitude": "28.650000",
                "longitude": "77.200000",
            },
            format="json",
        )
        self.assertEqual(tree_res.status_code, status.HTTP_201_CREATED)

        # Old surveyor leaves -> Supervisor reassigns assignment to new surveyor
        self._auth_as(sup)
        reassign_res = self.client.patch(
            reverse("v1-assignment-detail", kwargs={"id": assign_id}),
            {"assigned_to_id": srv_new.id},
            format="json",
        )
        self.assertEqual(reassign_res.status_code, status.HTTP_200_OK)
        self.assertEqual(reassign_res.data["data"]["previous_assigned_to_username"], "ho_srv_old")
        self.assertEqual(reassign_res.data["data"]["previous_surveyors_data"][0]["surveyor_username"], "ho_srv_old")
        self.assertEqual(reassign_res.data["data"]["previous_surveyors_data"][0]["tree_count"], 1)

        # New surveyor logs in -> sees assignment handover info + old surveyor's tree data & name
        self._auth_as(srv_new)
        new_assign_list = self.client.get(reverse("v1-assignments"))
        self.assertEqual(new_assign_list.status_code, status.HTTP_200_OK)
        a0 = new_assign_list.data["data"]["results"][0]
        self.assertEqual(a0["previous_assigned_to_username"], "ho_srv_old")
        self.assertEqual(a0["previous_surveyors_data"][0]["surveyor_username"], "ho_srv_old")
        self.assertEqual(a0["existing_trees_count"], 1)
        self.assertEqual(a0["existing_trees"][0]["tree_tag_id"], "TREE-HO-1")
        self.assertEqual(a0["existing_trees"][0]["surveyor_username"], "ho_srv_old")

        new_trees = self.client.get(reverse("v1-trees"))
        self.assertEqual(new_trees.status_code, status.HTTP_200_OK)
        self.assertEqual(len(new_trees.data["data"]["results"]), 1)
        self.assertEqual(new_trees.data["data"]["results"][0]["tree_tag_id"], "TREE-HO-1")
        self.assertEqual(new_trees.data["data"]["results"][0]["surveyor_username"], "ho_srv_old")
