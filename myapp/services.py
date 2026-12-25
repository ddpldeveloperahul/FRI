import hashlib
import json
import math
import os
import sqlite3
import struct
import tempfile
import uuid
import zipfile
import zlib
from xml.sax.saxutils import escape as xml_escape
from datetime import timedelta
from decimal import Decimal

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.gis.gdal import GDALRaster, OGRGeometry
from django.contrib.gis.geos import GEOSGeometry, Point, Polygon
from django.contrib.gis.measure import D
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.files.base import ContentFile
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.utils import timezone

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
    UploadedRasterTile,
    ValidationDecision,
)

User = get_user_model()


class ConflictError(Exception):
    """Raised when optimistic concurrency version checks fail (HTTP 409)."""

    def __init__(self, message: str, current_version: int):
        super().__init__(message)
        self.message = message
        self.current_version = current_version


class AuditService:
    """Append-only business audit logger (Section 15.3)."""

    @staticmethod
    def record(
        actor,
        action: str,
        entity_type: str,
        entity_id,
        before_data=None,
        after_data=None,
        reason: str = "",
        correlation_id: str = "",
    ):
        return AuditEvent.objects.create(
            actor=actor if getattr(actor, "is_authenticated", False) else None,
            action=action,
            entity_type=entity_type,
            entity_id=str(entity_id),
            before_data=before_data or {},
            after_data=after_data or {},
            reason=reason or "",
            correlation_id=str(correlation_id or uuid.uuid4()),
        )


class SpatialValidationService:
    """Coordinate validation and GNSS quality assessment (Sections 10.3 & 13)."""

    @staticmethod
    def validate_wgs84(latitude, longitude):
        try:
            lat = float(latitude)
            lon = float(longitude)
        except (TypeError, ValueError) as exc:
            raise ValidationError({"coordinates": "Latitude and longitude must be valid numbers."}) from exc

        if not (math.isfinite(lat) and math.isfinite(lon)):
            raise ValidationError({"coordinates": "Coordinates must be finite numbers."})
        if lat < -90 or lat > 90:
            raise ValidationError({"latitude": "Latitude must be between -90 and 90."})
        if lon < -180 or lon > 180:
            raise ValidationError({"longitude": "Longitude must be between -180 and 180."})
        if lat == 0.0 and lon == 0.0:
            raise ValidationError({"coordinates": "Null Island (0, 0) coordinates are not valid for field surveys."})
        return Decimal(str(round(lat, 7))), Decimal(str(round(lon, 7)))

    @staticmethod
    def assess_gnss_quality(horizontal_accuracy_m=None, satellites_used=None) -> str:
        if horizontal_accuracy_m is not None:
            acc = float(horizontal_accuracy_m)
            if acc > 15.0:
                return TreeObservation.QualityStatus.REVIEW
            if acc > 3.0:
                return TreeObservation.QualityStatus.WARNING
        if satellites_used is not None and int(satellites_used) < 5:
            return TreeObservation.QualityStatus.WARNING
        return TreeObservation.QualityStatus.PASS


class AdministrativeAreaService:
    """PostGIS spatial auto-tagging and flexible District->Block / District->Zone->Ward resolution."""

    @classmethod
    def resolve_hierarchy_from_area(cls, area: AdministrativeArea | None) -> dict:
        result = {
            "state_name": "",
            "district_name": "",
            "block_name": "",
            "zone_name": "",
            "ward_name": "",
            "village_name": "",
        }
        node = area
        seen = set()
        while node and node.id not in seen:
            seen.add(node.id)
            if node.area_type == AdministrativeArea.AreaType.STATE and not result["state_name"]:
                result["state_name"] = node.name
            elif node.area_type == AdministrativeArea.AreaType.DISTRICT and not result["district_name"]:
                result["district_name"] = node.name
            elif node.area_type == AdministrativeArea.AreaType.BLOCK and not result["block_name"]:
                result["block_name"] = node.name
            elif node.area_type == AdministrativeArea.AreaType.ZONE and not result["zone_name"]:
                result["zone_name"] = node.name
            elif node.area_type == AdministrativeArea.AreaType.WARD and not result["ward_name"]:
                result["ward_name"] = node.name
            elif node.area_type == AdministrativeArea.AreaType.VILLAGE and not result["village_name"]:
                result["village_name"] = node.name
            node = node.parent
        return result

    @classmethod
    def resolve_hierarchy_for_point(cls, lon: float, lat: float, fallback_area: AdministrativeArea | None = None) -> dict:
        """Use PostGIS geom__contains to auto-tag District, Block (rural), and Zone/Ward/Village in parallel."""
        point = Point(float(lon), float(lat), srid=4326)
        matches = list(
            AdministrativeArea.objects.select_related("parent", "parent__parent")
            .filter(geom__contains=point)
        )
        priority = {
            AdministrativeArea.AreaType.VILLAGE: 0,
            AdministrativeArea.AreaType.WARD: 0,
            AdministrativeArea.AreaType.BLOCK: 1,
            AdministrativeArea.AreaType.ZONE: 2,
            AdministrativeArea.AreaType.DISTRICT: 3,
            AdministrativeArea.AreaType.STATE: 4,
        }
        matches.sort(key=lambda a: priority.get(a.area_type, 99))

        resolved = {
            "administrative_area": fallback_area,
            "state_name": "",
            "district_name": "",
            "block_name": "",
            "zone_name": "",
            "ward_name": "",
            "village_name": "",
        }
        if matches and resolved["administrative_area"] is None:
            resolved["administrative_area"] = matches[0]

        for area in matches:
            chain = cls.resolve_hierarchy_from_area(area)
            for key in ("state_name", "district_name", "block_name", "zone_name", "ward_name", "village_name"):
                if chain[key] and not resolved[key]:
                    resolved[key] = chain[key]

        if fallback_area:
            chain = cls.resolve_hierarchy_from_area(fallback_area)
            for key in ("state_name", "district_name", "block_name", "zone_name", "ward_name", "village_name"):
                if chain[key] and not resolved[key]:
                    resolved[key] = chain[key]

        return resolved

    @classmethod
    def boundaries_for_bbox(cls, bbox) -> dict:
        """Return lightweight GeoJSON FeatureCollection of AdministrativeAreas intersecting bbox for offline maps."""
        if not bbox or len(bbox) != 4:
            return {"type": "FeatureCollection", "features": []}
        xmin, ymin, xmax, ymax = [float(v) for v in bbox]
        poly_wkt = f"POLYGON(({xmin} {ymin}, {xmax} {ymin}, {xmax} {ymax}, {xmin} {ymax}, {xmin} {ymin}))"
        geos_box = GEOSGeometry(poly_wkt, srid=4326)
        areas = AdministrativeArea.objects.select_related("parent").filter(geom__intersects=geos_box)
        features = []
        for area in areas:
            geom_json = area.boundary_geojson
            if not geom_json and area.geom:
                geom_json = json.loads(area.geom.geojson)
            if not geom_json:
                continue
            features.append(
                {
                    "type": "Feature",
                    "id": str(area.id),
                    "geometry": geom_json,
                    "properties": {
                        "id": str(area.id),
                        "name": area.name,
                        "code": area.code,
                        "area_type": area.area_type,
                        "parent_id": str(area.parent_id) if area.parent_id else None,
                        "parent_name": area.parent.name if area.parent else None,
                        "full_path": area.full_path,
                    },
                }
            )
        return {"type": "FeatureCollection", "features": features}


class TreeObservationService:
    """Transactional service for creating, updating, and scoping TreeObservations."""

    @staticmethod
    def scoped_queryset_for_user(user):
        qs = TreeObservation.objects.select_related("species", "surveyor", "survey_session").prefetch_related("photos")
        if user.is_superuser or getattr(user, "role", None) in ("admin", "superadmin"):
            return qs
        if getattr(user, "role", None) == "supervisor":
            return qs.filter(Q(surveyor__supervisor=user) | Q(surveyor=user))
        # Surveyor sees their own surveys + surveys in tiles/assignments handed over to them
        cond = Q(surveyor=user) | Q(assignment__assigned_to=user)
        assigned_pkgs = OfflineMapPackage.objects.filter(assignment__assigned_to=user)
        for pkg in assigned_pkgs:
            if pkg.bbox and len(pkg.bbox) == 4:
                xmin, ymin, xmax, ymax = [float(v) for v in pkg.bbox]
                box_wkt = f"POLYGON(({xmin} {ymin}, {xmax} {ymin}, {xmax} {ymax}, {xmin} {ymax}, {xmin} {ymin}))"
                cond |= Q(geom__within=GEOSGeometry(box_wkt, srid=4326))
        return qs.filter(cond).distinct()

    @staticmethod
    def _ensure_survey_session(actor, survey_code: str, survey_type: str, offline_area_name: str, assignment=None):
        session, _ = SurveySession.objects.get_or_create(
            survey_code=survey_code,
            defaults={
                "surveyor": actor,
                "survey_type": survey_type,
                "offline_area_name": offline_area_name or "Delhi Central Zone (10-18)",
                "assignment": assignment,
                "status": SurveySession.Status.SUBMITTED,
                "submitted_at": timezone.now(),
            },
        )
        return session

    @classmethod
    def create_observation(cls, actor, data: dict, correlation_id: str = ""):
        client_uuid = data.get("client_record_uuid") or uuid.uuid4()
        existing = TreeObservation.objects.filter(client_record_uuid=client_uuid).first()
        if existing:
            return existing, False

        lat, lon = SpatialValidationService.validate_wgs84(
            data["latitude"], data["longitude"]
        )
        accuracy = data.get("horizontal_accuracy_m")
        satellites = data.get("satellites_used")
        quality_status = data.get("coordinate_quality_status") or SpatialValidationService.assess_gnss_quality(
            accuracy, satellites
        )

        survey_code = data.get("survey_code") or f"SURV-{int(timezone.now().timestamp() * 1000)}"
        survey_type = data.get("survey_type") or SurveySession.SurveyType.TREE_SURVEY

        administrative_area = None
        if data.get("administrative_area_id"):
            administrative_area = AdministrativeArea.objects.filter(
                id=data["administrative_area_id"]
            ).first()
            if not administrative_area:
                raise ValidationError({"administrative_area_id": "Administrative area not found."})

        offline_area_name = (data.get("offline_area_name") or "").strip()
        if not offline_area_name and administrative_area:
            offline_area_name = administrative_area.full_path

        # PostGIS spatial auto-tagging of District / Block (rural) & Zone / Ward (urban)
        spatial_tags = AdministrativeAreaService.resolve_hierarchy_for_point(
            float(lon), float(lat), fallback_area=administrative_area
        )
        if not administrative_area and spatial_tags["administrative_area"]:
            administrative_area = spatial_tags["administrative_area"]
        district_name = (data.get("district_name") or "").strip() or spatial_tags["district_name"]
        block_name = (data.get("block_name") or "").strip() or spatial_tags["block_name"]
        zone_name = (data.get("zone_name") or "").strip() or spatial_tags["zone_name"]
        ward_name = (data.get("ward_name") or "").strip() or spatial_tags["ward_name"]
        village_name = (data.get("village_name") or "").strip() or spatial_tags["village_name"]
        if not offline_area_name and administrative_area:
            offline_area_name = administrative_area.full_path
        elif not offline_area_name:
            parts = [p for p in (district_name, block_name, zone_name, ward_name, village_name) if p]
            if parts:
                offline_area_name = " > ".join(parts)

        # Secondary duplicate guard: same surveyor + same survey_code + same tree_tag_id
        if data.get("survey_code"):
            dup_same_tag = TreeObservation.objects.filter(
                surveyor=actor,
                survey_code=survey_code,
                tree_tag_id=data["tree_tag_id"],
            ).first()
            if dup_same_tag:
                return dup_same_tag, False

        tree_num = str(data.get("tree_number", "")).strip()
        tag_id = (data.get("tree_tag_id") or "").strip()
        if tree_num and TreeObservation.objects.filter(tree_number=tree_num).exists():
            raise ValidationError(
                {"tree_number": f"Tree number '{tree_num}' already exists. Please use a unique tree number."}
            )
        if tag_id and TreeObservation.objects.filter(tree_tag_id=tag_id).exists():
            raise ValidationError(
                {"tree_tag_id": f"Tree tag ID '{tag_id}' already exists. Please use a unique tree tag ID."}
            )

        assignment = None
        if data.get("assignment_id"):
            assignment = SurveyAssignment.objects.filter(id=data["assignment_id"]).first()
            if not assignment:
                raise ValidationError({"assignment_id": "Unknown assignment ID."})
            if not (actor.is_superuser or actor.role in ("supervisor", "admin", "superadmin")) and assignment.assigned_to_id != actor.id:
                raise PermissionDenied("You are not assigned to this survey area.")
            if not administrative_area and assignment.area:
                administrative_area = assignment.area
                if not offline_area_name:
                    offline_area_name = assignment.area.full_path

        species = None
        if data.get("species_id") is not None:
            species = TreeSpecies.objects.filter(id=data["species_id"]).first()
            if not species:
                raise ValidationError({"species_id": "Selected tree species does not exist."})

        # PostGIS near-duplicate proximity signal (within 3m) per Section 10.5
        candidate_point = Point(float(lon), float(lat), srid=4326)
        nearby_dup = (
            TreeObservation.objects.filter(geom__distance_lte=(candidate_point, D(m=3)))
            .exclude(client_record_uuid=client_uuid)
            .values_list("id", "tree_tag_id")
            .first()
        )

        try:
            with transaction.atomic():
                session = cls._ensure_survey_session(
                    actor=actor,
                    survey_code=survey_code,
                    survey_type=survey_type,
                    offline_area_name=offline_area_name,
                    assignment=assignment,
                )
                tree = TreeObservation.objects.create(
                    client_record_uuid=client_uuid,
                    survey_session=session,
                    survey_code=survey_code,
                    survey_type=survey_type,
                    surveyor=actor,
                    assignment=assignment,
                    administrative_area=administrative_area,
                    device_id=data.get("device_id", ""),
                    tree_tag_id=data["tree_tag_id"],
                    tree_number=str(data["tree_number"]),
                    species=species,
                    custom_species_name=data.get("custom_species_name", ""),
                    height_m=data.get("height_m"),
                    trunk_girth_cm=data.get("trunk_girth_cm"),
                    canopy_spread=data.get("canopy_spread") or TreeObservation.CanopySpread.MEDIUM,
                    other_details=data.get("other_details", ""),
                    health_status=data.get("health_status") or TreeObservation.HealthStatus.HEALTHY,
                    health_notes=data.get("health_notes", ""),
                    latitude=lat,
                    longitude=lon,
                    altitude_m=data.get("altitude_m"),
                    srid=4326,
                    horizontal_accuracy_m=accuracy,
                    satellites_used=satellites,
                    gps_samples=data.get("gps_samples") or [],
                    coordinate_quality_status=quality_status,
                    offline_area_name=offline_area_name,
                    district_name=district_name,
                    block_name=block_name,
                    zone_name=zone_name,
                    ward_name=ward_name,
                    village_name=village_name,
                    remarks=data.get("remarks", ""),
                    is_physically_marked=bool(data.get("is_physically_marked", False)),
                    general_survey_data=data.get("general_survey_data") or {},
                    household_survey_data=data.get("household_survey_data") or {},
                    attribute_schema_version=data.get("attribute_schema_version") or "tree-form-1.0",
                    sync_status=TreeObservation.SyncStatus.SERVER_RECEIVED,
                    approval_status=TreeObservation.ApprovalStatus.PENDING_REVIEW,
                    captured_at=data.get("captured_at") or timezone.now(),
                )
                after_audit = {
                    "tree_tag_id": tree.tree_tag_id,
                    "tree_number": tree.tree_number,
                    "survey_type": tree.survey_type,
                    "health_status": tree.health_status,
                    "version": tree.version,
                }
                if nearby_dup:
                    after_audit["possible_nearby_duplicate_id"] = str(nearby_dup[0])
                    after_audit["possible_nearby_duplicate_tag"] = nearby_dup[1]
                AuditService.record(
                    actor=actor,
                    action="TREE_OBSERVATION_CREATED",
                    entity_type="TreeObservation",
                    entity_id=tree.id,
                    after_data=after_audit,
                    correlation_id=correlation_id,
                )
        except IntegrityError as exc:
            existing = TreeObservation.objects.filter(client_record_uuid=client_uuid).first()
            if existing:
                return existing, False
            tree_num = str(data.get("tree_number", ""))
            tag_id = data.get("tree_tag_id", "")
            if tree_num and TreeObservation.objects.filter(tree_number=tree_num).exists():
                raise ValidationError(
                    {"tree_number": f"Tree number '{tree_num}' already exists. Please use a unique tree number."}
                ) from exc
            if tag_id and TreeObservation.objects.filter(tree_tag_id=tag_id).exists():
                raise ValidationError(
                    {"tree_tag_id": f"Tree tag ID '{tag_id}' already exists. Please use a unique tree tag ID."}
                ) from exc
            raise
        return tree, True

    @classmethod
    def update_observation(cls, actor, tree: TreeObservation, data: dict, expected_version=None, correlation_id: str = ""):
        is_privileged = bool(actor.is_superuser or actor.role in ("supervisor", "admin", "superadmin"))
        is_resurvey_assignee = False
        assign_id = data.get("assignment_id")
        if assign_id and tree.surveyor_id != actor.id:
            is_resurvey_assignee = SurveyAssignment.objects.filter(
                id=assign_id,
                assigned_to=actor,
                assignment_type=SurveyAssignment.AssignmentType.RESURVEY,
            ).exists()
        if not is_privileged and tree.surveyor_id != actor.id and not is_resurvey_assignee:
            raise PermissionDenied("You do not have permission to edit this tree observation.")

        if expected_version is not None and int(expected_version) != tree.version:
            raise ConflictError(
                "The server record has changed since you last loaded it.",
                current_version=tree.version,
            )

        before_snapshot = {
            "health_status": tree.health_status,
            "height_m": str(tree.height_m) if tree.height_m is not None else None,
            "trunk_girth_cm": str(tree.trunk_girth_cm) if tree.trunk_girth_cm is not None else None,
            "version": tree.version,
        }

        if "latitude" in data or "longitude" in data:
            lat, lon = SpatialValidationService.validate_wgs84(
                data.get("latitude", tree.latitude),
                data.get("longitude", tree.longitude),
            )
            tree.latitude = lat
            tree.longitude = lon

        if "species_id" in data:
            if data["species_id"] is None:
                tree.species = None
            else:
                species = TreeSpecies.objects.filter(id=data["species_id"]).first()
                if not species:
                    raise ValidationError({"species_id": "Selected tree species does not exist."})
                tree.species = species

        updatable_fields = (
            "tree_tag_id",
            "tree_number",
            "custom_species_name",
            "height_m",
            "trunk_girth_cm",
            "canopy_spread",
            "other_details",
            "health_status",
            "health_notes",
            "altitude_m",
            "horizontal_accuracy_m",
            "satellites_used",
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
        )
        for field in updatable_fields:
            if field in data:
                setattr(tree, field, data[field])

        if "latitude" in data or "longitude" in data:
            spatial_tags = AdministrativeAreaService.resolve_hierarchy_for_point(
                float(tree.longitude), float(tree.latitude), fallback_area=tree.administrative_area
            )
            if not tree.administrative_area and spatial_tags["administrative_area"]:
                tree.administrative_area = spatial_tags["administrative_area"]
            if "district_name" not in data and spatial_tags["district_name"]:
                tree.district_name = spatial_tags["district_name"]
            if "block_name" not in data and spatial_tags["block_name"]:
                tree.block_name = spatial_tags["block_name"]
            if "zone_name" not in data and spatial_tags["zone_name"]:
                tree.zone_name = spatial_tags["zone_name"]
            if "ward_name" not in data and spatial_tags["ward_name"]:
                tree.ward_name = spatial_tags["ward_name"]
            if "village_name" not in data and spatial_tags["village_name"]:
                tree.village_name = spatial_tags["village_name"]

        tree.version += 1

        with transaction.atomic():
            tree.save()
            AuditService.record(
                actor=actor,
                action="TREE_OBSERVATION_UPDATED",
                entity_type="TreeObservation",
                entity_id=tree.id,
                before_data=before_snapshot,
                after_data={
                    "health_status": tree.health_status,
                    "height_m": str(tree.height_m) if tree.height_m is not None else None,
                    "trunk_girth_cm": str(tree.trunk_girth_cm) if tree.trunk_girth_cm is not None else None,
                    "version": tree.version,
                },
                correlation_id=correlation_id,
            )
        return tree

    @classmethod
    def delete_observation(
        cls,
        actor,
        tree: TreeObservation,
        reason: str = "",
        archive_only: bool = False,
        correlation_id: str = "",
    ):
        is_superadmin = actor.is_superuser or getattr(actor, "role", None) in ("admin", "superadmin")
        is_supervisor = getattr(actor, "role", None) == "supervisor"

        if tree.approval_status == TreeObservation.ApprovalStatus.APPROVED and not is_superadmin:
            raise PermissionDenied("Only a Super Admin can delete or archive an approved record.")

        if not (is_superadmin or is_supervisor) and tree.surveyor_id != actor.id:
            raise PermissionDenied("You do not have permission to delete this tree observation.")

        tree_id = str(tree.id)
        snapshot = {
            "tree_tag_id": tree.tree_tag_id,
            "tree_number": tree.tree_number,
            "approval_status": tree.approval_status,
            "version": tree.version,
        }

        with transaction.atomic():
            if archive_only or tree.approval_status == TreeObservation.ApprovalStatus.APPROVED:
                tree.approval_status = TreeObservation.ApprovalStatus.ARCHIVED
                tree.version += 1
                tree.save(update_fields=["approval_status", "version", "updated_at"])
                AuditService.record(
                    actor=actor,
                    action="TREE_OBSERVATION_ARCHIVED",
                    entity_type="TreeObservation",
                    entity_id=tree_id,
                    before_data=snapshot,
                    after_data={"approval_status": tree.approval_status, "version": tree.version},
                    reason=reason,
                    correlation_id=correlation_id,
                )
                return {"archived": True, "id": tree_id}

            AuditService.record(
                actor=actor,
                action="TREE_OBSERVATION_DELETED",
                entity_type="TreeObservation",
                entity_id=tree_id,
                before_data=snapshot,
                reason=reason,
                correlation_id=correlation_id,
            )
            tree.delete()
        return {"deleted": True, "id": tree_id}


class SyncService:
    """Idempotent offline batch synchronization processor (Section 12 & Appendix A)."""

    @classmethod
    def process_batch(cls, actor, payload: dict, correlation_id: str = ""):
        batch_uuid = payload["batch_uuid"]
        existing_batch = SyncBatch.objects.filter(batch_uuid=batch_uuid).first()
        if existing_batch:
            return existing_batch, False

        chunk_index = payload.get("chunk_index", 1)
        total_chunks = payload.get("total_chunks", 1)
        if chunk_index > total_chunks:
            raise ValidationError({"chunk_index": "chunk_index cannot be greater than total_chunks."})

        items = payload.get("items", [])
        max_chunk = getattr(settings, "SYNC_MAX_CHUNK_SIZE", 25)
        if len(items) > max_chunk:
            raise ValidationError(
                {"items": f"Chunk size {len(items)} exceeds maximum allowed {max_chunk} records per batch."}
            )

        results = []
        seen_in_batch = set()
        for item in items:
            raw_client_uuid = item.get("client_record_uuid")
            try:
                if not raw_client_uuid:
                    raise ValidationError({"client_record_uuid": "client_record_uuid is required for sync deduplication."})
                client_uuid = uuid.UUID(str(raw_client_uuid))
            except (ValueError, TypeError, ValidationError) as exc:
                results.append(
                    {
                        "client_record_uuid": str(raw_client_uuid or ""),
                        "result": "VALIDATION_ERROR",
                        "message": "Invalid or missing client_record_uuid UUID.",
                    }
                )
                continue

            if client_uuid in seen_in_batch:
                existing = TreeObservation.objects.filter(client_record_uuid=client_uuid).first()
                results.append(
                    {
                        "client_record_uuid": str(client_uuid),
                        "result": "ALREADY_ACCEPTED",
                        "server_record_id": str(existing.id) if existing else None,
                        "server_version": existing.version if existing else None,
                        "acknowledged_at": timezone.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                )
                continue
            seen_in_batch.add(client_uuid)

            operation = item.get("operation", "CREATE").upper()
            coords = (item.get("geometry") or {}).get("coordinates") or []
            coord_meta = item.get("coordinate_metadata") or {}
            attrs = item.get("attributes") or {}

            try:
                if len(coords) != 2:
                    raise ValidationError({"geometry": "Point geometry must include [longitude, latitude]."})
                lon, lat = coords[0], coords[1]

                obs_data = {
                    "client_record_uuid": client_uuid,
                    "device_id": payload.get("device_id", ""),
                    "assignment_id": payload.get("assignment_id"),
                    "attribute_schema_version": payload.get("form_schema_version", "tree-form-1.0"),
                    "captured_at": item.get("captured_at") or timezone.now(),
                    "latitude": lat,
                    "longitude": lon,
                    "altitude_m": coord_meta.get("altitude_m") or attrs.get("altitude_m"),
                    "horizontal_accuracy_m": coord_meta.get("horizontal_accuracy_m"),
                    "satellites_used": coord_meta.get("satellites_used"),
                    "coordinate_quality_status": coord_meta.get("quality_status"),
                    "survey_code": attrs.get("survey_code") or f"SURV-{str(batch_uuid)[:8]}",
                    "survey_type": attrs.get("survey_type") or SurveySession.SurveyType.TREE_SURVEY,
                    "tree_tag_id": attrs.get("tree_tag_id") or f"TREE-{str(client_uuid)[:8].upper()}",
                    "tree_number": str(attrs.get("tree_number") or "1"),
                    "species_id": attrs.get("species_id"),
                    "custom_species_name": attrs.get("custom_species_name", ""),
                    "height_m": attrs.get("height_m"),
                    "trunk_girth_cm": attrs.get("trunk_girth_cm"),
                    "canopy_spread": attrs.get("canopy_spread") or TreeObservation.CanopySpread.MEDIUM,
                    "other_details": attrs.get("other_details", ""),
                    "health_status": attrs.get("health_status") or TreeObservation.HealthStatus.HEALTHY,
                    "health_notes": attrs.get("health_notes", ""),
                    "offline_area_name": attrs.get("offline_area_name", "Delhi Central Zone (10-18)"),
                    "remarks": attrs.get("remarks", ""),
                    "is_physically_marked": bool(attrs.get("is_physically_marked", False)),
                }

                if operation == "UPDATE":
                    target_tree_id = item.get("target_tree_id") or attrs.get("target_tree_id") or attrs.get("tree_id")
                    existing = None
                    if target_tree_id:
                        existing = TreeObservation.objects.filter(id=target_tree_id).first()
                    if not existing:
                        existing = TreeObservation.objects.filter(client_record_uuid=client_uuid).first()
                    if existing:
                        updated = TreeObservationService.update_observation(
                            actor=actor,
                            tree=existing,
                            data=obs_data,
                            expected_version=item.get("version"),
                            correlation_id=correlation_id,
                        )
                        results.append(
                            {
                                "client_record_uuid": str(client_uuid),
                                "result": "ACCEPTED",
                                "server_record_id": str(updated.id),
                                "server_version": updated.version,
                                "acknowledged_at": timezone.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
                            }
                        )
                        continue

                tree, created = TreeObservationService.create_observation(
                    actor=actor, data=obs_data, correlation_id=correlation_id
                )
                results.append(
                    {
                        "client_record_uuid": str(client_uuid),
                        "result": "ACCEPTED" if created else "ALREADY_ACCEPTED",
                        "server_record_id": str(tree.id),
                        "server_version": tree.version,
                        "acknowledged_at": timezone.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                )
            except ConflictError as exc:
                results.append(
                    {
                        "client_record_uuid": str(client_uuid),
                        "result": "CONFLICT",
                        "code": "STALE_RECORD_VERSION",
                        "message": exc.message,
                        "current_server_version": exc.current_version,
                    }
                )
            except (ValidationError, PermissionDenied) as exc:
                results.append(
                    {
                        "client_record_uuid": str(client_uuid),
                        "result": "VALIDATION_ERROR",
                        "message": str(exc),
                    }
                )

        try:
            batch = SyncBatch.objects.create(
                batch_uuid=batch_uuid,
                surveyor=actor,
                device_id=payload.get("device_id", ""),
                form_schema_version=payload.get("form_schema_version", "tree-form-1.0"),
                chunk_index=chunk_index,
                total_chunks=total_chunks,
                status="COMPLETED",
                results=results,
                completed_at=timezone.now(),
            )
        except IntegrityError:
            existing_batch = SyncBatch.objects.filter(batch_uuid=batch_uuid).first()
            if existing_batch:
                return existing_batch, False
            raise
        return batch, True


class MediaService:
    """Secure image validation and SHA-256 verification for TreePhoto uploads (Section 8.5)."""

    MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB

    @staticmethod
    def detect_image_mime(raw_bytes: bytes) -> str | None:
        if raw_bytes.startswith(b"\xff\xd8\xff"):
            return "image/jpeg"
        if raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            return "image/png"
        if len(raw_bytes) >= 12 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP":
            return "image/webp"
        return None

    @classmethod
    def store_content(cls, photo: TreePhoto, raw_bytes: bytes, filename: str):
        if not raw_bytes:
            raise ValidationError({"file": "Uploaded image is empty."})
        if len(raw_bytes) > cls.MAX_UPLOAD_BYTES:
            raise ValidationError({"file": "Image exceeds maximum allowed size of 10 MB."})

        mime_type = cls.detect_image_mime(raw_bytes)
        if not mime_type:
            raise ValidationError({"file": "Unsupported image signature. Only JPEG, PNG, and WEBP are allowed."})

        sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
        ext = {"image/jpeg": ".jpg", "image/png": ".png", "image/webp": ".webp"}[mime_type]
        safe_name = filename or f"{photo.id}{ext}"

        photo.file.save(safe_name, ContentFile(raw_bytes), save=False)
        photo.original_filename = safe_name
        photo.mime_type = mime_type
        photo.size_bytes = len(raw_bytes)
        photo.sha256_checksum = sha256_hex
        photo.upload_status = TreePhoto.UploadStatus.UPLOADED
        photo.save()
        return photo


class ValidationService:
    """Supervisor/Validator decision workflow with optimistic concurrency and audit trail."""

    DECISION_STATUS_MAP = {
        ValidationDecision.Decision.APPROVE: TreeObservation.ApprovalStatus.APPROVED,
        ValidationDecision.Decision.RETURN_FOR_CORRECTION: TreeObservation.ApprovalStatus.NEEDS_CORRECTION,
        ValidationDecision.Decision.REJECT: TreeObservation.ApprovalStatus.REJECTED,
    }

    @classmethod
    def apply_decision(
        cls,
        reviewer,
        tree: TreeObservation,
        decision: str,
        reason: str = "",
        expected_version=None,
        correlation_id: str = "",
    ):
        if expected_version is not None and int(expected_version) != tree.version:
            raise ConflictError(
                "The tree observation has been modified before your validation decision.",
                current_version=tree.version,
            )

        if decision in (
            ValidationDecision.Decision.RETURN_FOR_CORRECTION,
            ValidationDecision.Decision.REJECT,
        ) and not (reason or "").strip():
            raise ValidationError({"reason": "Reason is required when returning or rejecting a record."})

        previous_status = tree.approval_status
        new_status = cls.DECISION_STATUS_MAP[decision]

        with transaction.atomic():
            tree.approval_status = new_status
            tree.version += 1
            tree.save(update_fields=["approval_status", "version", "updated_at"])

            decision_obj = ValidationDecision.objects.create(
                tree=tree,
                revision=tree.version,
                reviewer=reviewer,
                decision=decision,
                reason=(reason or "").strip(),
                previous_status=previous_status,
                new_status=new_status,
            )
            AuditService.record(
                actor=reviewer,
                action=f"VALIDATION_{decision}",
                entity_type="TreeObservation",
                entity_id=tree.id,
                before_data={"approval_status": previous_status},
                after_data={"approval_status": new_status, "version": tree.version},
                reason=decision_obj.reason,
                correlation_id=correlation_id,
            )
        return tree, decision_obj


class SurveyAssignmentService:
    """CRUD service for SurveyAssignment linking administrative areas to surveyors."""

    @staticmethod
    def scoped_queryset_for_user(user):
        qs = SurveyAssignment.objects.select_related("area", "assigned_to").prefetch_related("tile_packages").all()
        if user.is_superuser or getattr(user, "role", None) in (User.Role.ADMIN, "superadmin"):
            return qs
        if getattr(user, "role", None) == User.Role.SUPERVISOR:
            return qs.filter(Q(assigned_to=user) | Q(assigned_to__supervisor=user))
        return qs.filter(assigned_to=user)

    @classmethod
    def _validate_assignee_for_actor(cls, actor, assignee):
        is_admin = bool(actor.is_superuser or getattr(actor, "role", None) in (User.Role.ADMIN, "superadmin"))
        if not is_admin and getattr(actor, "role", None) == User.Role.SUPERVISOR:
            if assignee.role != User.Role.SURVEYOR or assignee.supervisor_id != actor.id:
                raise ValidationError(
                    {"assigned_to_id": "Supervisors can only assign to surveyors under their supervision."}
                )

    @classmethod
    def create_assignment(cls, actor, data: dict, correlation_id: str = ""):
        area = None
        if data.get("area_id"):
            area = AdministrativeArea.objects.filter(id=data["area_id"]).first()
            if not area:
                raise ValidationError({"area_id": "Administrative area not found."})

        tile_pkg = None
        if data.get("tile_package_id"):
            tile_pkg = OfflineMapPackage.objects.select_related("area").filter(id=data["tile_package_id"]).first()
            if not tile_pkg:
                raise ValidationError({"tile_package_id": "Cut tile package not found."})
            if area is None:
                area = tile_pkg.area

        assignee = User.objects.filter(id=data["assigned_to_id"], is_active=True).first()
        if not assignee:
            raise ValidationError({"assigned_to_id": "Active target user not found."})
        cls._validate_assignee_for_actor(actor, assignee)

        previous_assignee = None
        if tile_pkg is not None and tile_pkg.assignment and tile_pkg.assignment.assigned_to_id != assignee.id:
            previous_assignee = tile_pkg.assignment.assigned_to

        with transaction.atomic():
            assignment = SurveyAssignment.objects.create(
                title=data["title"].strip(),
                assignment_type=data.get("assignment_type", SurveyAssignment.AssignmentType.NEW_SURVEY),
                area=area,
                assigned_to=assignee,
                assigned_by=actor if getattr(actor, "is_authenticated", False) else None,
                previous_assigned_to=previous_assignee,
                status=data.get("status", SurveyAssignment.Status.ACTIVE),
                package_version=data.get("package_version", "1.0.0"),
                start_date=data.get("start_date"),
                end_date=data.get("end_date"),
            )
            if tile_pkg is not None:
                tile_pkg.assignment = assignment
                tile_pkg.save(update_fields=["assignment"])
            sender_name = actor.username if getattr(actor, "is_authenticated", False) else "Admin"
            pkg_text = f" (Tile Package: {tile_pkg.package_name}, {tile_pkg.total_tiles} tiles)" if tile_pkg else ""
            tag_prefix = "[RESURVEY] " if assignment.assignment_type == SurveyAssignment.AssignmentType.RESURVEY else ""
            Notification.objects.create(
                recipient=assignment.assigned_to,
                sender=actor if getattr(actor, "is_authenticated", False) else None,
                notification_type=Notification.Type.TILE_ASSIGNED,
                title=f"{tag_prefix}New Tile Assigned: {assignment.title}",
                message=f"{sender_name} assigned survey \"{assignment.title}\"{pkg_text} to you.",
                assignment=assignment,
                tile_package=tile_pkg,
            )
            AuditService.record(
                actor=actor,
                action="ASSIGNMENT_CREATED",
                entity_type="SurveyAssignment",
                entity_id=assignment.id,
                after_data={
                    "title": assignment.title,
                    "assigned_to": assignee.email,
                    "status": assignment.status,
                    "tile_package_id": str(tile_pkg.id) if tile_pkg else None,
                },
                correlation_id=correlation_id,
            )
        return assignment

    @classmethod
    def update_assignment(cls, actor, assignment: SurveyAssignment, data: dict, correlation_id: str = ""):
        before = {
            "title": assignment.title,
            "status": assignment.status,
            "assigned_to": assignment.assigned_to.email,
        }
        if "title" in data:
            assignment.title = data["title"].strip()
        if "area_id" in data:
            if data["area_id"] is None:
                assignment.area = None
            else:
                area = AdministrativeArea.objects.filter(id=data["area_id"]).first()
                if not area:
                    raise ValidationError({"area_id": "Administrative area not found."})
                assignment.area = area
        if "assigned_to_id" in data:
            assignee = User.objects.filter(id=data["assigned_to_id"], is_active=True).first()
            if not assignee:
                raise ValidationError({"assigned_to_id": "Active target user not found."})
            cls._validate_assignee_for_actor(actor, assignee)
            if assignment.assigned_to_id != assignee.id:
                assignment.previous_assigned_to = assignment.assigned_to
            assignment.assigned_to = assignee
        tile_pkg = None
        if data.get("tile_package_id"):
            tile_pkg = OfflineMapPackage.objects.filter(id=data["tile_package_id"]).first()
            if not tile_pkg:
                raise ValidationError({"tile_package_id": "Cut tile package not found."})
        for field in ("assignment_type", "status", "package_version", "start_date", "end_date"):
            if field in data:
                setattr(assignment, field, data[field])

        with transaction.atomic():
            assignment.save()
            if tile_pkg is not None:
                tile_pkg.assignment = assignment
                tile_pkg.save(update_fields=["assignment"])
            sender_name = actor.username if getattr(actor, "is_authenticated", False) else "Admin"
            pkg_text = f" (Tile Package: {tile_pkg.package_name}, {tile_pkg.total_tiles} tiles)" if tile_pkg else ""
            Notification.objects.create(
                recipient=assignment.assigned_to,
                sender=actor if getattr(actor, "is_authenticated", False) else None,
                notification_type=Notification.Type.ASSIGNMENT_UPDATED,
                title=f"Assignment Updated: {assignment.title}",
                message=f"{sender_name} updated survey \"{assignment.title}\"{pkg_text}.",
                assignment=assignment,
                tile_package=tile_pkg,
            )
            AuditService.record(
                actor=actor,
                action="ASSIGNMENT_UPDATED",
                entity_type="SurveyAssignment",
                entity_id=assignment.id,
                before_data=before,
                after_data={
                    "title": assignment.title,
                    "status": assignment.status,
                    "assigned_to": assignment.assigned_to.email,
                },
                correlation_id=correlation_id,
            )
        return assignment

    @classmethod
    def delete_assignment(cls, actor, assignment: SurveyAssignment, correlation_id: str = ""):
        assignment_id = str(assignment.id)
        before = {"title": assignment.title, "assigned_to": assignment.assigned_to.email}
        with transaction.atomic():
            AuditService.record(
                actor=actor,
                action="ASSIGNMENT_DELETED",
                entity_type="SurveyAssignment",
                entity_id=assignment_id,
                before_data=before,
                correlation_id=correlation_id,
            )
            assignment.delete()
        return {"deleted": True, "id": assignment_id}


class AdminUserService:
    """Super Admin user lifecycle service (create, update, activate/disable with audit)."""

    @staticmethod
    def _resolve_supervisor(supervisor_id):
        if supervisor_id is None:
            return None
        sup = User.objects.filter(id=supervisor_id, role=User.Role.SUPERVISOR).first()
        if not sup:
            raise ValidationError({"supervisor_id": "Selected supervisor does not exist or is not a supervisor."})
        return sup

    @classmethod
    def create_user(cls, actor, data: dict, correlation_id: str = ""):
        supervisor = cls._resolve_supervisor(data.get("supervisor_id"))
        with transaction.atomic():
            user = User.objects.create_user(
                email=data["email"],
                username=data["username"],
                mobile_number=data["mobile_number"],
                password=data["password"],
                role=data.get("role", User.Role.SURVEYOR),
                supervisor=supervisor,
                first_name=data.get("first_name", ""),
                last_name=data.get("last_name", ""),
                is_active=data.get("is_active", True),
            )
            AuditService.record(
                actor=actor,
                action="ADMIN_USER_CREATED",
                entity_type="CustomUser",
                entity_id=user.id,
                after_data={
                    "email": user.email,
                    "role": user.role,
                    "supervisor_id": user.supervisor_id,
                    "is_active": user.is_active,
                },
                correlation_id=correlation_id,
            )
        return user

    @classmethod
    def update_user(cls, actor, target_user, data: dict, correlation_id: str = ""):
        before = {
            "username": target_user.username,
            "mobile_number": target_user.mobile_number,
            "role": target_user.role,
            "supervisor_id": target_user.supervisor_id,
            "is_active": target_user.is_active,
        }
        if "username" in data:
            cleaned = data["username"].strip()
            if User.objects.filter(username__iexact=cleaned).exclude(pk=target_user.pk).exists():
                raise ValidationError({"username": "A user with this username already exists."})
            target_user.username = cleaned
        if "mobile_number" in data:
            cleaned = data["mobile_number"].strip()
            if User.objects.filter(mobile_number=cleaned).exclude(pk=target_user.pk).exists():
                raise ValidationError({"mobile_number": "A user with this mobile number already exists."})
            target_user.mobile_number = cleaned
        if "supervisor_id" in data:
            target_user.supervisor = cls._resolve_supervisor(data["supervisor_id"])
        if data.get("password"):
            target_user.set_password(data["password"])

        for field in ("role", "first_name", "last_name", "is_active"):
            if field in data:
                setattr(target_user, field, data[field])

        with transaction.atomic():
            target_user.save()
            AuditService.record(
                actor=actor,
                action="ADMIN_USER_UPDATED",
                entity_type="CustomUser",
                entity_id=target_user.id,
                before_data=before,
                after_data={
                    "username": target_user.username,
                    "mobile_number": target_user.mobile_number,
                    "role": target_user.role,
                    "supervisor_id": target_user.supervisor_id,
                    "is_active": target_user.is_active,
                },
                reason=data.get("reason", ""),
                correlation_id=correlation_id,
            )
        return target_user

    @classmethod
    def deactivate_user(cls, actor, target_user, reason: str = "", correlation_id: str = ""):
        if target_user.pk == actor.pk:
            raise ValidationError({"user": "You cannot deactivate your own account."})
        before = {"is_active": target_user.is_active}
        with transaction.atomic():
            target_user.is_active = False
            target_user.save(update_fields=["is_active"])
            AuditService.record(
                actor=actor,
                action="ADMIN_USER_DEACTIVATED",
                entity_type="CustomUser",
                entity_id=target_user.id,
                before_data=before,
                after_data={"is_active": False},
                reason=reason,
                correlation_id=correlation_id,
            )
        return {"deactivated": True, "id": target_user.id}


class TileCutterService:
    """Slippy-map Web Mercator tile cutting & offline package manifest generator (Section 14.3)."""

    MAX_TILES_PER_PACKAGE = 100_000
    AVG_TILE_BYTES = 22_500

    @staticmethod
    def deg2num(lat_deg: float, lon_deg: float, zoom: int) -> tuple[int, int]:
        lat_clamped = max(-85.05112878, min(85.05112878, float(lat_deg)))
        lat_rad = math.radians(lat_clamped)
        n = 2 ** zoom
        xtile = int((float(lon_deg) + 180.0) / 360.0 * n)
        ytile = int((1.0 - math.asinh(math.tan(lat_rad)) / math.pi) / 2.0 * n)
        xtile = max(0, min(n - 1, xtile))
        ytile = max(0, min(n - 1, ytile))
        return xtile, ytile

    @classmethod
    def compute_tile_grid(cls, bbox: list[float], min_zoom: int, max_zoom: int) -> dict:
        min_lon, min_lat, max_lon, max_lat = [float(v) for v in bbox]
        if min_lon >= max_lon or min_lat >= max_lat:
            raise ValidationError({"bbox": "Bounding box must have min_lon < max_lon and min_lat < max_lat."})

        zoom_levels = []
        total_tiles = 0
        for z in range(min_zoom, max_zoom + 1):
            x1, y1 = cls.deg2num(max_lat, min_lon, z)
            x2, y2 = cls.deg2num(min_lat, max_lon, z)
            x_min, x_max = min(x1, x2), max(x1, x2)
            y_min, y_max = min(y1, y2), max(y1, y2)
            count = (x_max - x_min + 1) * (y_max - y_min + 1)
            total_tiles += count
            zoom_levels.append(
                {
                    "zoom": z,
                    "x_min": x_min,
                    "x_max": x_max,
                    "y_min": y_min,
                    "y_max": y_max,
                    "tile_count": count,
                }
            )

        if total_tiles > cls.MAX_TILES_PER_PACKAGE:
            raise ValidationError(
                {
                    "max_zoom": (
                        f"Selected region and zoom range produces {total_tiles} tiles, exceeding limit "
                        f"{cls.MAX_TILES_PER_PACKAGE}. Select a smaller Block or lower max_zoom."
                    )
                }
            )

        return {
            "total_tiles": total_tiles,
            "estimated_size_bytes": total_tiles * cls.AVG_TILE_BYTES,
            "zoom_levels": zoom_levels,
        }

    @classmethod
    def cut_tiles(
        cls,
        actor,
        area: AdministrativeArea | None = None,
        min_zoom: int = 12,
        max_zoom: int = 16,
        tile_format: str = OfflineMapPackage.TileFormat.MBTILES,
        layer_set: list[str] | None = None,
        bbox_override: list[float] | None = None,
        polygons_geojson: dict | None = None,
        package_name: str = "",
        assignment: SurveyAssignment | None = None,
        area_hierarchy: dict | None = None,
        correlation_id: str = "",
    ) -> OfflineMapPackage:
        bbox = bbox_override or (area.get_bbox() if area else None)
        if not bbox and polygons_geojson and polygons_geojson.get("coordinates"):
            xs, ys = [], []
            for poly in polygons_geojson["coordinates"]:
                for ring in poly:
                    for pt in ring:
                        xs.append(float(pt[0]))
                        ys.append(float(pt[1]))
            if xs and ys:
                bbox = [min(xs), min(ys), max(xs), max(ys)]
        if not bbox:
            raise ValidationError(
                {"area_id": "Selected administrative area has no boundary geometry or bounding box."}
            )

        if area is None and bbox and len(bbox) == 4:
            xmin, ymin, xmax, ymax = bbox
            poly_wkt = f"POLYGON(({xmin} {ymin}, {xmax} {ymin}, {xmax} {ymax}, {xmin} {ymax}, {xmin} {ymin}))"
            geos_box = GEOSGeometry(poly_wkt, srid=4326)
            candidates = AdministrativeArea.objects.filter(geom__intersects=geos_box)
            for atype in (
                AdministrativeArea.AreaType.BLOCK,
                AdministrativeArea.AreaType.WARD,
                AdministrativeArea.AreaType.ZONE,
                AdministrativeArea.AreaType.DISTRICT,
                AdministrativeArea.AreaType.STATE,
            ):
                hit = candidates.filter(area_type=atype).first()
                if hit:
                    area = hit
                    break

        grid = cls.compute_tile_grid(bbox, min_zoom, max_zoom)
        layers = layer_set or ["satellite_base", "osm_base", "admin_district", "survey_block"]
        ws = settings.GEOSERVER_WORKSPACE
        area_label = area.name if area else "Custom Map Cut"
        area_code = area.code if area else "CUSTOM"
        area_full_path = area.full_path if area else "Custom Map Cut"
        pkg_name = (package_name or "").strip() or f"{area_label} (z{min_zoom}-z{max_zoom})"
        pkg_version = f"1.0.{int(timezone.now().timestamp())}"

        clon = (float(bbox[0]) + float(bbox[2])) / 2.0
        clat = (float(bbox[1]) + float(bbox[3])) / 2.0
        spatial_tags = AdministrativeAreaService.resolve_hierarchy_for_point(clon, clat, fallback_area=area)
        provided = area_hierarchy if isinstance(area_hierarchy, dict) else {}
        resolved_hierarchy = {
            "state_name": (provided.get("state_name") or "").strip() or spatial_tags.get("state_name") or "",
            "district_name": (provided.get("district_name") or "").strip() or spatial_tags.get("district_name") or "",
            "block_name": (provided.get("block_name") or "").strip() or spatial_tags.get("block_name") or "",
            "zone_name": (provided.get("zone_name") or "").strip() or spatial_tags.get("zone_name") or "",
            "ward_name": (provided.get("ward_name") or "").strip() or spatial_tags.get("ward_name") or "",
            "village_name": (provided.get("village_name") or "").strip() or spatial_tags.get("village_name") or "",
        }
        ward_or_vil = (
            (provided.get("ward_or_village") or "").strip()
            or (
                f"{resolved_hierarchy['ward_name']} / {resolved_hierarchy['village_name']}"
                if (resolved_hierarchy["ward_name"] and resolved_hierarchy["village_name"])
                else (resolved_hierarchy["ward_name"] or resolved_hierarchy["village_name"])
            )
        )
        resolved_hierarchy["ward_or_village"] = ward_or_vil
        if area_full_path == "Custom Map Cut":
            parts = [
                p
                for p in (
                    resolved_hierarchy["state_name"],
                    resolved_hierarchy["district_name"],
                    resolved_hierarchy["block_name"],
                    resolved_hierarchy["zone_name"],
                    ward_or_vil,
                )
                if p
            ]
            if parts:
                area_full_path = " > ".join(parts)

        manifest_core = {
            "area_id": str(area.id) if area else None,
            "area_code": area_code,
            "area_full_path": area_full_path,
            "area_hierarchy": resolved_hierarchy,
            "bbox": bbox,
            "polygons_geojson": polygons_geojson,
            "min_zoom": min_zoom,
            "max_zoom": max_zoom,
            "tile_format": tile_format,
            "layer_set": layers,
            "zoom_levels": grid["zoom_levels"],
            "total_tiles": grid["total_tiles"],
            "tile_sources": {
                "osm_xyz": "https://tile.openstreetmap.org/{z}/{x}/{y}.png",
                "geoserver_wms": (
                    f"/api/v1/gis/geoserver/wms/?service=WMS&request=GetMap&layers={ws}:satellite_mosaic"
                    f"&bbox={bbox[0]},{bbox[1]},{bbox[2]},{bbox[3]}&srs=EPSG:4326"
                ),
            },
        }
        cropped_info = RasterTileService.crop_subtile_png(bbox=bbox, polygons_geojson=polygons_geojson)
        if cropped_info:
            manifest_core["cropped_preview_url"] = cropped_info["url"]
            manifest_core["cropped_bbox"] = cropped_info["cropped_bbox"]
            manifest_core["source_raster_id"] = cropped_info["source_raster_id"]
            manifest_core["source_raster_title"] = cropped_info["source_raster_title"]
        checksum = hashlib.sha256(
            json.dumps(manifest_core, sort_keys=True).encode("utf-8")
        ).hexdigest()

        with transaction.atomic():
            pkg = OfflineMapPackage.objects.create(
                area=area,
                assignment=assignment,
                created_by=actor if getattr(actor, "is_authenticated", False) else None,
                package_name=pkg_name,
                bbox=bbox,
                min_zoom=min_zoom,
                max_zoom=max_zoom,
                tile_format=tile_format,
                layer_set=layers,
                total_tiles=grid["total_tiles"],
                estimated_size_bytes=grid["estimated_size_bytes"],
                package_version=pkg_version,
                checksum=checksum,
                tile_manifest=manifest_core,
                expires_at=timezone.now() + timedelta(days=30),
            )
            AuditService.record(
                actor=actor,
                action="TILE_PACKAGE_CUT",
                entity_type="OfflineMapPackage",
                entity_id=pkg.id,
                after_data={
                    "area_code": area_code,
                    "area_full_path": area_full_path,
                    "min_zoom": min_zoom,
                    "max_zoom": max_zoom,
                    "total_tiles": pkg.total_tiles,
                    "checksum": checksum,
                },
                correlation_id=correlation_id,
            )
        return pkg

    @staticmethod
    def _geometry_for_package(package: OfflineMapPackage):
        """Return a valid SRID=4326 GEOSGeometry from polygons_geojson or bbox."""
        tm = package.tile_manifest or {}
        poly_gj = tm.get("polygons_geojson")
        if poly_gj and poly_gj.get("coordinates"):
            try:
                geom = GEOSGeometry(json.dumps(poly_gj), srid=4326)
                if not geom.valid:
                    geom = geom.buffer(0)
                if not geom.empty:
                    return geom
            except Exception:
                pass
        bbox = package.bbox or tm.get("bbox")
        if bbox and len(bbox) == 4:
            try:
                return Polygon.from_bbox((float(bbox[0]), float(bbox[1]), float(bbox[2]), float(bbox[3])))
            except Exception:
                return None
        return None

    @classmethod
    def get_tile_overlap_context(cls, package: OfflineMapPackage) -> dict:
        """Return ALL already-surveyed trees and ALL overlapping cut tile zones inside `package` (zero meter limit)."""
        target_geom = cls._geometry_for_package(package)
        if not target_geom:
            return {
                "existing_trees_count": 0,
                "existing_trees": [],
                "overlapping_tiles_count": 0,
                "overlapping_tiles": [],
            }
        target_geom.srid = 4326

        trees_qs = (
            TreeObservation.objects.select_related("species", "surveyor")
            .prefetch_related("photos")
            .filter(geom__intersects=target_geom)
            .order_by("-captured_at")
        )
        existing_trees = [
            {
                "id": str(t.id),
                "tree_tag_id": t.tree_tag_id,
                "tree_number": t.tree_number,
                "species_id": t.species_id,
                "species_name": (
                    (t.species.hindi_name_hinglish or t.species.english_name)
                    if t.species
                    else (t.custom_species_name or "Unknown")
                ),
                "scientific_name": t.species.scientific_name if t.species else "",
                "health_status": t.health_status,
                "approval_status": t.approval_status,
                "height_m": str(t.height_m) if t.height_m is not None else None,
                "trunk_girth_cm": str(t.trunk_girth_cm) if t.trunk_girth_cm is not None else None,
                "canopy_spread": t.canopy_spread,
                "remarks": t.remarks,
                "version": t.version,
                "latitude": float(t.latitude),
                "longitude": float(t.longitude),
                "surveyor_username": t.surveyor.username if t.surveyor else "",
                "captured_at": t.captured_at.isoformat() if t.captured_at else None,
            }
            for t in trees_qs
        ]

        overlapping_tiles = []
        others = (
            OfflineMapPackage.objects.exclude(id=package.id)
            .select_related("assignment", "assignment__assigned_to")
            .order_by("-created_at")
        )
        for other in others:
            other_geom = cls._geometry_for_package(other)
            if not other_geom:
                continue
            other_geom.srid = 4326
            try:
                if not target_geom.intersects(other_geom):
                    continue
                inter = target_geom.intersection(other_geom)
                if inter.empty or inter.area <= 1e-12:
                    continue
                if inter.geom_type not in ("Polygon", "MultiPolygon"):
                    continue
                assign = other.assignment
                overlapping_tiles.append(
                    {
                        "package_id": str(other.id),
                        "package_name": other.package_name,
                        "assignment_id": str(assign.id) if assign else None,
                        "assignment_title": assign.title if assign else None,
                        "assigned_to_username": assign.assigned_to.username if (assign and assign.assigned_to) else None,
                        "total_tiles": other.total_tiles,
                        "intersection_geojson": json.loads(inter.geojson),
                    }
                )
            except Exception:
                continue

        return {
            "existing_trees_count": len(existing_trees),
            "existing_trees": existing_trees,
            "overlapping_tiles_count": len(overlapping_tiles),
            "overlapping_tiles": overlapping_tiles,
            "admin_boundaries": AdministrativeAreaService.boundaries_for_bbox(package.bbox),
        }

    @staticmethod
    def build_mbtiles_bytes(package: OfflineMapPackage) -> bytes:
        """Build a valid SQLite MBTiles container with metadata & tile index for the cut package."""
        fd, tmp_path = tempfile.mkstemp(suffix=".mbtiles")
        os.close(fd)
        try:
            conn = sqlite3.connect(tmp_path)
            cur = conn.cursor()
            cur.execute("CREATE TABLE metadata (name TEXT, value TEXT);")
            cur.execute(
                "CREATE TABLE tiles (zoom_level INTEGER, tile_column INTEGER, tile_row INTEGER, tile_data BLOB);"
            )
            cur.execute(
                "CREATE TABLE tile_cut_index (zoom_level INTEGER, x_min INTEGER, x_max INTEGER, y_min INTEGER, y_max INTEGER, tile_count INTEGER);"
            )
            bounds_str = ",".join(str(x) for x in package.bbox)
            center_lon = round((float(package.bbox[0]) + float(package.bbox[2])) / 2.0, 6)
            center_lat = round((float(package.bbox[1]) + float(package.bbox[3])) / 2.0, 6)
            meta_rows = [
                ("name", package.package_name),
                ("type", "overlay"),
                ("version", package.package_version),
                ("description", f"FRI Pan-India Offline Tile Cut: {package.area.full_path if package.area else 'Custom Map Cut'}"),
                ("format", "png"),
                ("bounds", bounds_str),
                ("center", f"{center_lon},{center_lat},{package.max_zoom}"),
                ("minzoom", str(package.min_zoom)),
                ("maxzoom", str(package.max_zoom)),
                ("checksum_sha256", package.checksum),
                ("licence_id", package.licence_id),
            ]
            cur.executemany("INSERT INTO metadata (name, value) VALUES (?, ?);", meta_rows)
            cur.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS tile_index ON tiles (zoom_level, tile_column, tile_row);"
            )
            zoom_levels = package.tile_manifest.get("zoom_levels", [])
            for zl in zoom_levels:
                cur.execute(
                    "INSERT INTO tile_cut_index (zoom_level, x_min, x_max, y_min, y_max, tile_count) VALUES (?, ?, ?, ?, ?, ?);",
                    (zl["zoom"], zl["x_min"], zl["x_max"], zl["y_min"], zl["y_max"], zl["tile_count"]),
                )

            # Pack real cropped 256x256 PNG raster tiles (TMS row order) from matching GeoTIFF
            tm = package.tile_manifest or {}
            src_raster = None
            src_id = tm.get("source_raster_id")
            if src_id:
                src_raster = UploadedRasterTile.objects.filter(id=src_id).exclude(tiff_file="").first()
            if not src_raster and package.bbox and len(package.bbox) == 4:
                c_xmin, c_ymin, c_xmax, c_ymax = [float(v) for v in package.bbox]
                for cand in UploadedRasterTile.objects.exclude(tiff_file="").order_by("-created_at"):
                    rb = cand.bbox
                    if rb and len(rb) == 4 and not (rb[2] < c_xmin or rb[0] > c_xmax or rb[3] < c_ymin or rb[1] > c_ymax):
                        src_raster = cand
                        break

            if src_raster and os.path.exists(src_raster.tiff_file.path) and src_raster.bbox and len(src_raster.bbox) == 4:
                polys_gj = tm.get("polygons_geojson")
                gdal_r = None
                try:
                    gdal_r = GDALRaster(src_raster.tiff_file.path)
                    packed = 0
                    max_pack = 64
                    for zl in zoom_levels:
                        z = int(zl["zoom"])
                        for tx in range(int(zl["x_min"]), int(zl["x_max"]) + 1):
                            for ty in range(int(zl["y_min"]), int(zl["y_max"]) + 1):
                                if packed >= max_pack:
                                    break
                                png_blob = RasterTileService.render_xyz_tile_png(
                                    gdal_r=gdal_r,
                                    raster_bbox=src_raster.bbox,
                                    z=z,
                                    x=tx,
                                    y=ty,
                                    polygons_geojson=polys_gj,
                                    tile_size=256,
                                )
                                if png_blob:
                                    tms_row = (1 << z) - 1 - ty
                                    cur.execute(
                                        "INSERT OR REPLACE INTO tiles (zoom_level, tile_column, tile_row, tile_data) VALUES (?, ?, ?, ?);",
                                        (z, tx, tms_row, sqlite3.Binary(png_blob)),
                                    )
                                    packed += 1
                            if packed >= max_pack:
                                break
                        if packed >= max_pack:
                            break
                except Exception:
                    pass
                finally:
                    gdal_r = None

            conn.commit()
            conn.close()
            with open(tmp_path, "rb") as fp:
                return fp.read()
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)


class ReportingService:
    """Server-side departmental report builder (JSON, CSV, Excel .xlsx) from PostGIS data."""

    TEMPLATES = [
        {"key": "operational_overview", "label": "Operational Overview"},
        {"key": "area_summary", "label": "District / Ward / Zone Summary"},
        {"key": "species_analysis", "label": "Species Analysis"},
        {"key": "health_analysis", "label": "Tree Health Analysis"},
        {"key": "surveyor_activity", "label": "Surveyor Activity"},
        {"key": "gps_quality", "label": "GPS Quality Report"},
    ]

    @classmethod
    def generate_report(cls, user, template_key: str, date_from: str = "", date_to: str = ""):
        from django.db.models import Avg, Count

        qs = TreeObservationService.scoped_queryset_for_user(user)
        if date_from:
            qs = qs.filter(captured_at__date__gte=date_from)
        if date_to:
            qs = qs.filter(captured_at__date__lte=date_to)

        key = (template_key or "operational_overview").strip().lower()

        if key == "operational_overview":
            headers = ["Metric", "Value"]
            rows = [
                ["Total Tree Surveys", qs.count()],
                ["Approved", qs.filter(approval_status=TreeObservation.ApprovalStatus.APPROVED).count()],
                ["Pending Review", qs.filter(approval_status=TreeObservation.ApprovalStatus.PENDING_REVIEW).count()],
                ["Rejected", qs.filter(approval_status=TreeObservation.ApprovalStatus.REJECTED).count()],
                ["Healthy Trees", qs.filter(health_status=TreeObservation.HealthStatus.HEALTHY).count()],
                ["Moderate Trees", qs.filter(health_status=TreeObservation.HealthStatus.MODERATE).count()],
                ["Poor Trees", qs.filter(health_status=TreeObservation.HealthStatus.POOR).count()],
                ["Dead Trees", qs.filter(health_status=TreeObservation.HealthStatus.DEAD).count()],
                ["Active Assignments", SurveyAssignment.objects.filter(status=SurveyAssignment.Status.ACTIVE).count()],
                ["Cut Tile Packages", OfflineMapPackage.objects.count()],
            ]
        elif key == "area_summary":
            headers = [
                "State",
                "District",
                "Block",
                "Ward / Village",
                "Zone",
                "Total Trees",
                "Approved",
                "Pending Review",
                "Healthy",
            ]
            buckets = {}
            for tree in qs.select_related(
                "administrative_area",
                "administrative_area__parent",
                "administrative_area__parent__parent",
                "administrative_area__parent__parent__parent",
            ):
                area_tags = AdministrativeAreaService.resolve_hierarchy_from_area(tree.administrative_area)
                state_name = area_tags["state_name"]
                if not state_name and tree.offline_area_name and ">" in tree.offline_area_name:
                    state_name = tree.offline_area_name.split(">")[0].strip()
                district_name = tree.district_name or area_tags["district_name"] or "-"
                block_name = tree.block_name or area_tags["block_name"] or "-"
                ward_name = tree.ward_name or area_tags["ward_name"]
                village_name = tree.village_name or area_tags["village_name"]
                ward_or_village = (
                    f"{ward_name} / {village_name}"
                    if (ward_name and village_name)
                    else (ward_name or village_name or "-")
                )
                zone_name = tree.zone_name or area_tags["zone_name"] or "-"
                state_label = state_name or "-"

                bkey = (state_label, district_name, block_name, ward_or_village, zone_name)
                if bkey not in buckets:
                    buckets[bkey] = {"total": 0, "approved": 0, "pending": 0, "healthy": 0}
                b = buckets[bkey]
                b["total"] += 1
                if tree.approval_status == TreeObservation.ApprovalStatus.APPROVED:
                    b["approved"] += 1
                if tree.approval_status == TreeObservation.ApprovalStatus.PENDING_REVIEW:
                    b["pending"] += 1
                if tree.health_status == TreeObservation.HealthStatus.HEALTHY:
                    b["healthy"] += 1

            sorted_items = sorted(buckets.items(), key=lambda kv: kv[1]["total"], reverse=True)
            rows = [
                [
                    bkey[0],
                    bkey[1],
                    bkey[2],
                    bkey[3],
                    bkey[4],
                    counts["total"],
                    counts["approved"],
                    counts["pending"],
                    counts["healthy"],
                ]
                for bkey, counts in sorted_items
            ]
        elif key == "species_analysis":
            headers = ["Species (Hindi/Hinglish)", "Scientific Name", "Total Trees", "Avg Height (m)", "Avg Girth (cm)"]
            grouped = (
                qs.values("species__hindi_name_hinglish", "species__scientific_name", "custom_species_name")
                .annotate(total=Count("id"), avg_h=Avg("height_m"), avg_g=Avg("trunk_girth_cm"))
                .order_by("-total")
            )
            rows = [
                [
                    g["species__hindi_name_hinglish"] or g["custom_species_name"] or "Unknown",
                    g["species__scientific_name"] or "-",
                    g["total"],
                    round(float(g["avg_h"]), 2) if g["avg_h"] is not None else "-",
                    round(float(g["avg_g"]), 2) if g["avg_g"] is not None else "-",
                ]
                for g in grouped
            ]
        elif key == "health_analysis":
            headers = ["Health Status", "Total Trees", "Approved", "Pending Review", "Rejected"]
            grouped = (
                qs.values("health_status")
                .annotate(
                    total=Count("id"),
                    approved=Count("id", filter=Q(approval_status=TreeObservation.ApprovalStatus.APPROVED)),
                    pending=Count("id", filter=Q(approval_status=TreeObservation.ApprovalStatus.PENDING_REVIEW)),
                    rejected=Count("id", filter=Q(approval_status=TreeObservation.ApprovalStatus.REJECTED)),
                )
                .order_by("-total")
            )
            rows = [[g["health_status"], g["total"], g["approved"], g["pending"], g["rejected"]] for g in grouped]
        elif key == "surveyor_activity":
            headers = ["Surveyor", "Email", "Total Trees", "Approved", "Pending Review", "Last Login"]
            grouped = (
                qs.values("surveyor__username", "surveyor__email", "surveyor__last_login")
                .annotate(
                    total=Count("id"),
                    approved=Count("id", filter=Q(approval_status=TreeObservation.ApprovalStatus.APPROVED)),
                    pending=Count("id", filter=Q(approval_status=TreeObservation.ApprovalStatus.PENDING_REVIEW)),
                )
                .order_by("-total")
            )
            rows = [
                [
                    g["surveyor__username"] or "-",
                    g["surveyor__email"] or "-",
                    g["total"],
                    g["approved"],
                    g["pending"],
                    g["surveyor__last_login"].strftime("%Y-%m-%d %H:%M") if g["surveyor__last_login"] else "-",
                ]
                for g in grouped
            ]
        elif key == "gps_quality":
            headers = [
                "Tree Tag ID",
                "Tree Number",
                "Surveyor",
                "Latitude",
                "Longitude",
                "Accuracy (m)",
                "Satellites",
                "Quality Status",
                "Captured At",
            ]
            rows = [
                [
                    t.tree_tag_id,
                    t.tree_number,
                    t.surveyor.username if t.surveyor else "-",
                    float(t.latitude),
                    float(t.longitude),
                    t.horizontal_accuracy_m if t.horizontal_accuracy_m is not None else "-",
                    t.satellites_used if t.satellites_used is not None else "-",
                    t.coordinate_quality_status,
                    t.captured_at.strftime("%Y-%m-%d %H:%M:%S") if t.captured_at else "-",
                ]
                for t in qs.order_by("-captured_at")[:500]
            ]
        else:
            raise ValidationError({"template": f"Unsupported report template '{template_key}'."})

        return {"template": key, "headers": headers, "rows": rows, "total_rows": len(rows)}

    @staticmethod
    def build_csv_bytes(headers: list, rows: list) -> bytes:
        import csv
        import io

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(headers)
        for r in rows:
            writer.writerow(r)
        return buf.getvalue().encode("utf-8-sig")

    @staticmethod
    def build_xlsx_bytes(sheet_title: str, headers: list, rows: list) -> bytes:
        """Build a valid minimal .xlsx (OpenXML) file using stdlib zipfile."""
        import io

        def _col_letter(idx: int) -> str:
            res = ""
            n = idx + 1
            while n > 0:
                n, rem = divmod(n - 1, 26)
                res = chr(65 + rem) + res
            return res

        all_rows = [headers] + list(rows)
        sheet_rows_xml = []
        for r_idx, row in enumerate(all_rows, start=1):
            cells = []
            for c_idx, val in enumerate(row):
                ref = f"{_col_letter(c_idx)}{r_idx}"
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    cells.append(f'<c r="{ref}" t="n"><v>{val}</v></c>')
                else:
                    s_val = xml_escape("" if val is None else str(val))
                    cells.append(f'<c r="{ref}" t="inlineStr"><is><t>{s_val}</t></is></c>')
            sheet_rows_xml.append(f'<row r="{r_idx}">{"".join(cells)}</row>')

        safe_title = xml_escape((sheet_title or "Report")[:31])
        sheet_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f'<sheetData>{"".join(sheet_rows_xml)}</sheetData>'
            '</worksheet>'
        )
        content_types = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            '</Types>'
        )
        rels_root = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
            '</Relationships>'
        )
        wb_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            f'<sheets><sheet name="{safe_title}" sheetId="1" r:id="rId1"/></sheets>'
            '</workbook>'
        )
        wb_rels = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
            '</Relationships>'
        )

        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("[Content_Types].xml", content_types)
            zf.writestr("_rels/.rels", rels_root)
            zf.writestr("xl/workbook.xml", wb_xml)
            zf.writestr("xl/_rels/workbook.xml.rels", wb_rels)
            zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
        return out.getvalue()


class RasterTileService:
    """Processes uploaded GeoTIFF/TIFF files with GDAL, detects PostGIS area, and builds PNG previews."""

    @staticmethod
    def _encode_rgba_png(width: int, height: int, rgba_bytes: bytes) -> bytes:
        def _chunk(tag: bytes, data: bytes) -> bytes:
            return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

        raw = bytearray()
        stride = width * 4
        for y in range(height):
            raw.append(0)  # filter type 0
            start = y * stride
            raw.extend(rgba_bytes[start : start + stride])
        ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
        return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(bytes(raw), level=6)) + _chunk(b"IEND", b"")

    @staticmethod
    def _normalize_band_to_u8(values, nodata=None):
        arr = list(values)
        valid = [float(v) for v in arr if (nodata is None or v != nodata) and not math.isnan(float(v))]
        if not valid:
            return [0] * len(arr), [0] * len(arr)
        vmin = min(valid)
        vmax = max(valid)
        if 0.0 <= vmin and vmax <= 255.0 and vmax > vmin and vmax > 1.0:
            # Already 8-bit scale
            out = [0 if (nodata is not None and v == nodata) else max(0, min(255, int(v))) for v in arr]
        elif vmax == vmin:
            out = [0 if (nodata is not None and v == nodata) else 180 for v in arr]
        else:
            span = vmax - vmin
            out = [
                0 if (nodata is not None and v == nodata) else max(0, min(255, int((float(v) - vmin) * 255.0 / span)))
                for v in arr
            ]
        alpha = [0 if (nodata is not None and v == nodata) else 255 for v in arr]
        return out, alpha

    @classmethod
    def process_uploaded_tiff(cls, raster_obj: UploadedRasterTile, fallback_area_id=None) -> UploadedRasterTile:
        gdal_r = None
        bbox_4326 = []
        srid_val = None
        detected_area = None
        preview_bytes = None
        width = 0
        height = 0
        band_count = 1

        try:
            gdal_r = GDALRaster(raster_obj.tiff_file.path)
            width = int(gdal_r.width)
            height = int(gdal_r.height)
            band_count = len(gdal_r.bands)
            if gdal_r.srs:
                srid_val = gdal_r.srs.srid

            # Extract & transform bounding box to EPSG:4326
            ext = gdal_r.extent
            if ext and len(ext) == 4 and abs(ext[2] - ext[0]) > 1e-9 and abs(ext[3] - ext[1]) > 1e-9:
                ogr_box = OGRGeometry.from_bbox(ext)
                if gdal_r.srs:
                    ogr_box.srs = gdal_r.srs
                    if srid_val != 4326:
                        ogr_box.transform(4326)
                xmin, ymin, xmax, ymax = ogr_box.extent
                if -180.0 <= xmin <= 180.0 and -180.0 <= xmax <= 180.0 and -90.0 <= ymin <= 90.0 and -90.0 <= ymax <= 90.0:
                    bbox_4326 = [
                        round(float(xmin), 6),
                        round(float(ymin), 6),
                        round(float(xmax), 6),
                        round(float(ymax), 6),
                    ]

            # Build downsampled PNG preview (max 1280px on longest side)
            if width > 0 and height > 0 and band_count >= 1:
                max_dim = 1280
                if max(width, height) > max_dim:
                    scale = max_dim / float(max(width, height))
                    pw = max(1, int(round(width * scale)))
                    ph = max(1, int(round(height * scale)))
                else:
                    pw, ph = width, height

                def _band_flat(band):
                    raw = band.data(offset=(0, 0), size=(width, height), shape=(pw, ph))
                    return raw.flatten().tolist() if hasattr(raw, "flatten") else list(raw)

                b0_raw = _band_flat(gdal_r.bands[0])
                nd0 = gdal_r.bands[0].nodata_value
                r_ch, alpha_ch = cls._normalize_band_to_u8(b0_raw, nd0)

                if band_count >= 3:
                    g_ch, _ = cls._normalize_band_to_u8(
                        _band_flat(gdal_r.bands[1]), gdal_r.bands[1].nodata_value
                    )
                    b_ch, _ = cls._normalize_band_to_u8(
                        _band_flat(gdal_r.bands[2]), gdal_r.bands[2].nodata_value
                    )
                    if band_count >= 4:
                        alpha_ch, _ = cls._normalize_band_to_u8(
                            _band_flat(gdal_r.bands[3]), gdal_r.bands[3].nodata_value
                        )
                else:
                    g_ch = r_ch
                    b_ch = r_ch

                rgba = bytearray(pw * ph * 4)
                for idx in range(pw * ph):
                    off = idx * 4
                    rgba[off] = r_ch[idx]
                    rgba[off + 1] = g_ch[idx]
                    rgba[off + 2] = b_ch[idx]
                    rgba[off + 3] = alpha_ch[idx]
                preview_bytes = cls._encode_rgba_png(pw, ph, bytes(rgba))
        finally:
            gdal_r = None

        # PostGIS spatial auto-detection of State -> District -> Block
        if bbox_4326:
            xmin, ymin, xmax, ymax = bbox_4326
            poly_wkt = (
                f"POLYGON(({xmin} {ymin}, {xmax} {ymin}, {xmax} {ymax}, {xmin} {ymax}, {xmin} {ymin}))"
            )
            geos_box = GEOSGeometry(poly_wkt, srid=4326)
            candidates = AdministrativeArea.objects.filter(geom__intersects=geos_box)
            priority = [
                AdministrativeArea.AreaType.BLOCK,
                AdministrativeArea.AreaType.WARD,
                AdministrativeArea.AreaType.ZONE,
                AdministrativeArea.AreaType.DISTRICT,
                AdministrativeArea.AreaType.STATE,
            ]
            for atype in priority:
                hit = candidates.filter(area_type=atype).first()
                if hit:
                    detected_area = hit
                    break

        if not detected_area and fallback_area_id:
            fallback_area = AdministrativeArea.objects.filter(id=fallback_area_id).first()
            if fallback_area:
                detected_area = fallback_area
                if not bbox_4326:
                    bbox_4326 = fallback_area.get_bbox() or []

        raster_obj.width = width
        raster_obj.height = height
        raster_obj.band_count = band_count
        raster_obj.srid = srid_val
        raster_obj.bbox = bbox_4326
        raster_obj.detected_area = detected_area
        if preview_bytes:
            raster_obj.preview_png.save(f"{raster_obj.id}_preview.png", ContentFile(preview_bytes), save=False)
        raster_obj.save()
        return raster_obj

    @staticmethod
    def _point_in_ring(lon: float, lat: float, ring) -> bool:
        inside = False
        n = len(ring)
        if n < 3:
            return False
        j = n - 1
        for i in range(n):
            xi, yi = float(ring[i][0]), float(ring[i][1])
            xj, yj = float(ring[j][0]), float(ring[j][1])
            if ((yi > lat) != (yj > lat)) and (lon < (xj - xi) * (lat - yi) / ((yj - yi) or 1e-12) + xi):
                inside = not inside
            j = i
        return inside

    @classmethod
    def _point_in_multipolygon(cls, lon: float, lat: float, polygons_geojson: dict) -> bool:
        gtype = polygons_geojson.get("type")
        coords = polygons_geojson.get("coordinates") or []
        if gtype == "Polygon":
            polys = [coords]
        elif gtype == "MultiPolygon":
            polys = coords
        else:
            return True
        for poly in polys:
            if poly and cls._point_in_ring(lon, lat, poly[0]):
                return True
        return False

    @classmethod
    def crop_subtile_png(cls, bbox: list[float], polygons_geojson: dict | None = None) -> dict | None:
        """Crop the uploaded GeoTIFF matching `bbox` (and mask to `polygons_geojson` if given) into a PNG sub-tile."""
        if not bbox or len(bbox) != 4:
            return None
        c_xmin, c_ymin, c_xmax, c_ymax = [float(v) for v in bbox]
        if c_xmax <= c_xmin or c_ymax <= c_ymin:
            return None

        # Find newest uploaded raster overlapping this cut bbox
        matched = None
        for r in UploadedRasterTile.objects.exclude(tiff_file="").order_by("-created_at"):
            rb = r.bbox
            if rb and len(rb) == 4:
                if not (rb[2] < c_xmin or rb[0] > c_xmax or rb[3] < c_ymin or rb[1] > c_ymax):
                    matched = r
                    break
        if not matched or not os.path.exists(matched.tiff_file.path):
            return None

        gdal_r = None
        try:
            gdal_r = GDALRaster(matched.tiff_file.path)
            r_w = int(gdal_r.width)
            r_h = int(gdal_r.height)
            band_count = len(gdal_r.bands)
            if r_w <= 0 or r_h <= 0 or band_count < 1:
                return None

            rb = matched.bbox
            r_xmin, r_ymin, r_xmax, r_ymax = [float(v) for v in rb]
            # Clamp cut bbox inside raster bbox
            i_xmin = max(r_xmin, c_xmin)
            i_ymin = max(r_ymin, c_ymin)
            i_xmax = min(r_xmax, c_xmax)
            i_ymax = min(r_ymax, c_ymax)
            if i_xmax <= i_xmin or i_ymax <= i_ymin:
                return None

            # Compute pixel window proportionally (handles EPSG:4326 and projected rasters safely)
            x0 = int(max(0, min(r_w - 1, math.floor((i_xmin - r_xmin) / (r_xmax - r_xmin) * r_w))))
            x1 = int(max(x0 + 1, min(r_w, math.ceil((i_xmax - r_xmin) / (r_xmax - r_xmin) * r_w))))
            y0 = int(max(0, min(r_h - 1, math.floor((r_ymax - i_ymax) / (r_ymax - r_ymin) * r_h))))
            y1 = int(max(y0 + 1, min(r_h, math.ceil((r_ymax - i_ymin) / (r_ymax - r_ymin) * r_h))))
            win_w = x1 - x0
            win_h = y1 - y0
            if win_w <= 0 or win_h <= 0:
                return None

            max_dim = 1024
            if max(win_w, win_h) > max_dim:
                scale = max_dim / float(max(win_w, win_h))
                pw = max(1, int(round(win_w * scale)))
                ph = max(1, int(round(win_h * scale)))
            else:
                pw, ph = win_w, win_h

            def _band_flat(band):
                raw = band.data(offset=(x0, y0), size=(win_w, win_h), shape=(pw, ph))
                return raw.flatten().tolist() if hasattr(raw, "flatten") else list(raw)

            r_ch, alpha_ch = cls._normalize_band_to_u8(_band_flat(gdal_r.bands[0]), gdal_r.bands[0].nodata_value)
            if band_count >= 3:
                g_ch, _ = cls._normalize_band_to_u8(_band_flat(gdal_r.bands[1]), gdal_r.bands[1].nodata_value)
                b_ch, _ = cls._normalize_band_to_u8(_band_flat(gdal_r.bands[2]), gdal_r.bands[2].nodata_value)
                if band_count >= 4:
                    alpha_ch, _ = cls._normalize_band_to_u8(_band_flat(gdal_r.bands[3]), gdal_r.bands[3].nodata_value)
            else:
                g_ch = r_ch
                b_ch = r_ch

            has_poly = bool(polygons_geojson and polygons_geojson.get("coordinates"))
            rgba = bytearray(pw * ph * 4)
            dx = (i_xmax - i_xmin) / float(pw)
            dy = (i_ymax - i_ymin) / float(ph)
            for py in range(ph):
                lat = i_ymax - (py + 0.5) * dy
                row_off = py * pw
                for px in range(pw):
                    idx = row_off + px
                    off = idx * 4
                    rgba[off] = r_ch[idx]
                    rgba[off + 1] = g_ch[idx]
                    rgba[off + 2] = b_ch[idx]
                    if has_poly:
                        lon = i_xmin + (px + 0.5) * dx
                        rgba[off + 3] = alpha_ch[idx] if cls._point_in_multipolygon(lon, lat, polygons_geojson) else 0
                    else:
                        rgba[off + 3] = alpha_ch[idx]

            png_bytes = cls._encode_rgba_png(pw, ph, bytes(rgba))
            out_dir = os.path.join(settings.MEDIA_ROOT, "tile_cuts")
            os.makedirs(out_dir, exist_ok=True)
            filename = f"{uuid.uuid4().hex}_cut.png"
            out_path = os.path.join(out_dir, filename)
            with open(out_path, "wb") as f:
                f.write(png_bytes)
            return {
                "url": f"{settings.MEDIA_URL}tile_cuts/{filename}",
                "source_raster_id": str(matched.id),
                "source_raster_title": matched.title,
                "cropped_bbox": [round(i_xmin, 6), round(i_ymin, 6), round(i_xmax, 6), round(i_ymax, 6)],
            }
        except Exception:
            return None
        finally:
            gdal_r = None

    @classmethod
    def render_xyz_tile_png(
        cls,
        gdal_r,
        raster_bbox: list[float],
        z: int,
        x: int,
        y: int,
        polygons_geojson: dict | None = None,
        tile_size: int = 256,
    ) -> bytes | None:
        """Render a single 256x256 transparent RGBA Web Mercator XYZ tile PNG from a GDALRaster."""
        n = float(1 << z)
        t_west = x / n * 360.0 - 180.0
        t_east = (x + 1) / n * 360.0 - 180.0
        t_north = math.degrees(math.atan(math.sinh(math.pi * (1.0 - 2.0 * y / n))))
        t_south = math.degrees(math.atan(math.sinh(math.pi * (1.0 - 2.0 * (y + 1) / n))))

        r_xmin, r_ymin, r_xmax, r_ymax = [float(v) for v in raster_bbox]
        i_xmin = max(r_xmin, t_west)
        i_ymin = max(r_ymin, t_south)
        i_xmax = min(r_xmax, t_east)
        i_ymax = min(r_ymax, t_north)
        if i_xmax <= i_xmin or i_ymax <= i_ymin:
            return None

        r_w = int(gdal_r.width)
        r_h = int(gdal_r.height)
        band_count = len(gdal_r.bands)
        if r_w <= 0 or r_h <= 0 or band_count < 1:
            return None

        # Destination pixel box inside the 256x256 tile
        dx0 = int(max(0, min(tile_size - 1, math.floor((i_xmin - t_west) / (t_east - t_west) * tile_size))))
        dx1 = int(max(dx0 + 1, min(tile_size, math.ceil((i_xmax - t_west) / (t_east - t_west) * tile_size))))
        dy0 = int(max(0, min(tile_size - 1, math.floor((t_north - i_ymax) / (t_north - t_south) * tile_size))))
        dy1 = int(max(dy0 + 1, min(tile_size, math.ceil((t_north - i_ymin) / (t_north - t_south) * tile_size))))
        out_w = dx1 - dx0
        out_h = dy1 - dy0
        if out_w <= 0 or out_h <= 0:
            return None

        # Source pixel window inside the GeoTIFF
        sx0 = int(max(0, min(r_w - 1, math.floor((i_xmin - r_xmin) / (r_xmax - r_xmin) * r_w))))
        sx1 = int(max(sx0 + 1, min(r_w, math.ceil((i_xmax - r_xmin) / (r_xmax - r_xmin) * r_w))))
        sy0 = int(max(0, min(r_h - 1, math.floor((r_ymax - i_ymax) / (r_ymax - r_ymin) * r_h))))
        sy1 = int(max(sy0 + 1, min(r_h, math.ceil((r_ymax - i_ymin) / (r_ymax - r_ymin) * r_h))))
        win_w = sx1 - sx0
        win_h = sy1 - sy0
        if win_w <= 0 or win_h <= 0:
            return None

        def _band_flat(band):
            raw = band.data(offset=(sx0, sy0), size=(win_w, win_h), shape=(out_w, out_h))
            return raw.flatten().tolist() if hasattr(raw, "flatten") else list(raw)

        r_ch, a_ch = cls._normalize_band_to_u8(_band_flat(gdal_r.bands[0]), gdal_r.bands[0].nodata_value)
        if band_count >= 3:
            g_ch, _ = cls._normalize_band_to_u8(_band_flat(gdal_r.bands[1]), gdal_r.bands[1].nodata_value)
            b_ch, _ = cls._normalize_band_to_u8(_band_flat(gdal_r.bands[2]), gdal_r.bands[2].nodata_value)
            if band_count >= 4:
                a_ch, _ = cls._normalize_band_to_u8(_band_flat(gdal_r.bands[3]), gdal_r.bands[3].nodata_value)
        else:
            g_ch = r_ch
            b_ch = r_ch

        has_poly = bool(polygons_geojson and polygons_geojson.get("coordinates"))
        canvas = bytearray(tile_size * tile_size * 4)  # transparent black by default
        step_lon = (i_xmax - i_xmin) / float(out_w)
        step_lat = (i_ymax - i_ymin) / float(out_h)
        has_visible = False

        for py in range(out_h):
            lat = i_ymax - (py + 0.5) * step_lat
            src_row = py * out_w
            dst_row = (dy0 + py) * tile_size + dx0
            for px in range(out_w):
                sidx = src_row + px
                alpha = a_ch[sidx]
                if alpha == 0:
                    continue
                if has_poly:
                    lon = i_xmin + (px + 0.5) * step_lon
                    if not cls._point_in_multipolygon(lon, lat, polygons_geojson):
                        continue
                doff = (dst_row + px) * 4
                canvas[doff] = r_ch[sidx]
                canvas[doff + 1] = g_ch[sidx]
                canvas[doff + 2] = b_ch[sidx]
                canvas[doff + 3] = alpha
                has_visible = True

        if not has_visible:
            return None
        return cls._encode_rgba_png(tile_size, tile_size, bytes(canvas))
