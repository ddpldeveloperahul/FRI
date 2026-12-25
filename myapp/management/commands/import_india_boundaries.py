import json
from pathlib import Path

from django.contrib.gis.gdal import DataSource
from django.contrib.gis.geos import GEOSGeometry, MultiPolygon, Polygon
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from myapp.models import AdministrativeArea


def _strip_z_coords(coords):
    if isinstance(coords, (list, tuple)):
        if coords and isinstance(coords[0], (int, float)):
            return [coords[0], coords[1]]
        return [_strip_z_coords(c) for c in coords]
    return coords


def _to_multipolygon(geom_json: dict) -> MultiPolygon | None:
    """Convert GeoJSON Polygon/MultiPolygon dict into a 2D 4326 MultiPolygon."""
    if not geom_json or not geom_json.get("coordinates"):
        return None
    clean_gj = {
        "type": geom_json.get("type"),
        "coordinates": _strip_z_coords(geom_json["coordinates"]),
    }
    try:
        geos = GEOSGeometry(json.dumps(clean_gj), srid=4326)
        if isinstance(geos, Polygon):
            return MultiPolygon(geos, srid=4326)
        if isinstance(geos, MultiPolygon):
            return geos
    except Exception:
        return None
    return None


class Command(BaseCommand):
    help = (
        "Bulk-import all 28 States + 8 UTs hierarchy (JSON) and/or official GeoJSON/Shapefile "
        "boundary polygons into PostGIS AdministrativeArea for pan-India auto-tagging."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--hierarchy-json",
            type=str,
            help="Path to india_state_district_block_ward_hierarchy.json to seed States/Districts/Blocks.",
        )
        parser.add_argument(
            "--geojson",
            type=str,
            help="Path to a GeoJSON FeatureCollection with State/District/Block/Ward/Village polygons.",
        )
        parser.add_argument(
            "--shapefile",
            type=str,
            help="Path to a .shp/.gpkg file (loaded via GDAL) with boundary polygons.",
        )
        parser.add_argument(
            "--level",
            type=str,
            default="DISTRICT",
            choices=[c[0] for c in AdministrativeArea.AreaType.choices],
            help="AreaType of features in --geojson or --shapefile (default: DISTRICT).",
        )
        parser.add_argument(
            "--name-prop",
            type=str,
            default="name",
            help="Property key for area name (fallback auto-detects common keys like DISTRICT, ST_NM, etc.).",
        )
        parser.add_argument(
            "--code-prop",
            type=str,
            default="code",
            help="Property key for unique area code (auto-generated if missing).",
        )
        parser.add_argument(
            "--parent-name-prop",
            type=str,
            default="",
            help="Optional property key for parent area name (e.g., ST_NM for districts).",
        )

    def handle(self, *args, **options):
        if not any([options.get("hierarchy_json"), options.get("geojson"), options.get("shapefile")]):
            raise CommandError("Provide --hierarchy-json, --geojson, or --shapefile.")

        if options.get("hierarchy_json"):
            self._import_hierarchy_json(Path(options["hierarchy_json"]))

        if options.get("geojson"):
            self._import_geojson(
                Path(options["geojson"]),
                area_type=options["level"],
                name_prop=options["name_prop"],
                code_prop=options["code_prop"],
                parent_prop=options["parent_name_prop"],
            )

        if options.get("shapefile"):
            self._import_shapefile(
                Path(options["shapefile"]),
                area_type=options["level"],
                name_prop=options["name_prop"],
                code_prop=options["code_prop"],
                parent_prop=options["parent_name_prop"],
            )

    def _import_hierarchy_json(self, path: Path):
        if not path.exists():
            raise CommandError(f"File not found: {path}")
        payload = json.loads(path.read_text(encoding="utf-8"))
        states = payload.get("states", [])
        created_s = created_d = created_b = 0

        with transaction.atomic():
            for st in states:
                st_name = (st.get("name") or "").strip()
                st_code = f"LGD-S-{st.get('code', '').strip()}"
                if not st_name:
                    continue
                st_obj = AdministrativeArea.objects.filter(
                    area_type=AdministrativeArea.AreaType.STATE, name__iexact=st_name
                ).first()
                if not st_obj:
                    st_obj, was_created = AdministrativeArea.objects.get_or_create(
                        code=st_code,
                        defaults={"name": st_name, "area_type": AdministrativeArea.AreaType.STATE},
                    )
                    if was_created:
                        created_s += 1

                for dist in st.get("districts", []):
                    d_name = (dist.get("name") or "").strip().title()
                    d_code = f"LGD-D-{dist.get('code', '').strip()}"
                    if not d_name:
                        continue
                    d_obj = AdministrativeArea.objects.filter(
                        area_type=AdministrativeArea.AreaType.DISTRICT,
                        parent=st_obj,
                        name__iexact=d_name,
                    ).first()
                    if not d_obj:
                        d_obj, was_created = AdministrativeArea.objects.get_or_create(
                            code=d_code,
                            defaults={
                                "name": d_name,
                                "area_type": AdministrativeArea.AreaType.DISTRICT,
                                "parent": st_obj,
                            },
                        )
                        if was_created:
                            created_d += 1

                    for blk in dist.get("blocks", []):
                        b_name = (blk.get("name") or "").strip().title()
                        b_code = f"LGD-B-{blk.get('code', '').strip()}"
                        if not b_name:
                            continue
                        b_obj = AdministrativeArea.objects.filter(
                            area_type=AdministrativeArea.AreaType.BLOCK,
                            parent=d_obj,
                            name__iexact=b_name,
                        ).first()
                        if not b_obj:
                            _, was_created = AdministrativeArea.objects.get_or_create(
                                code=b_code,
                                defaults={
                                    "name": b_name,
                                    "area_type": AdministrativeArea.AreaType.BLOCK,
                                    "parent": d_obj,
                                },
                            )
                            if was_created:
                                created_b += 1

        self.stdout.write(
            self.style.SUCCESS(
                f"Hierarchy JSON imported: +{created_s} States/UTs, +{created_d} Districts, +{created_b} Blocks."
            )
        )

    @staticmethod
    def _pick_prop(props: dict, preferred: str, fallbacks: tuple[str, ...]) -> str:
        for key in (preferred, *fallbacks):
            if key and key in props and props[key] not in (None, ""):
                return str(props[key]).strip()
        # Case-insensitive fallback
        lower_map = {str(k).lower(): v for k, v in props.items()}
        for key in (preferred, *fallbacks):
            lk = key.lower()
            if lk in lower_map and lower_map[lk] not in (None, ""):
                return str(lower_map[lk]).strip()
        return ""

    def _upsert_polygon_feature(self, name: str, code: str, area_type: str, geom_json: dict, parent_name: str):
        if not name or not geom_json or not geom_json.get("coordinates"):
            return False
        clean_gj = {
            "type": geom_json.get("type"),
            "coordinates": _strip_z_coords(geom_json["coordinates"]),
        }
        mp = _to_multipolygon(clean_gj)
        if not mp:
            return False

        parent_obj = None
        if parent_name:
            parent_obj = AdministrativeArea.objects.filter(name__iexact=parent_name).first()

        qs = AdministrativeArea.objects.filter(area_type=area_type, name__iexact=name)
        if parent_obj:
            qs = qs.filter(parent=parent_obj)
        existing = qs.first()

        if existing:
            existing.boundary_geojson = clean_gj
            existing.geom = mp
            existing.geometry_version += 1
            if parent_obj and not existing.parent:
                existing.parent = parent_obj
            existing.save()
            return True

        AdministrativeArea.objects.update_or_create(
            code=code[:50],
            defaults={
                "name": name[:150],
                "area_type": area_type,
                "parent": parent_obj,
                "boundary_geojson": clean_gj,
                "geom": mp,
            },
        )
        return True

    def _import_geojson(self, path: Path, area_type: str, name_prop: str, code_prop: str, parent_prop: str):
        if not path.exists():
            raise CommandError(f"File not found: {path}")
        gj = json.loads(path.read_text(encoding="utf-8"))
        features = gj.get("features", [])
        count = 0
        with transaction.atomic():
            for idx, feat in enumerate(features, start=1):
                props = feat.get("properties") or {}
                geom_json = feat.get("geometry")
                name = self._pick_prop(
                    props,
                    name_prop,
                    (
                        "NAME", "name", "ST_NM", "STATE", "DISTRICT", "dtname", "sdtname",
                        "BLOCK", "Ward_Name", "ward_name", "WARD", "Ward_No", "Zone_Name",
                        "zone_name", "ZONE", "Zone_No", "KGISWardName", "VILLAGE",
                    ),
                )
                if not name:
                    name = f"{path.stem.replace('_', ' ')} #{idx}"
                code = self._pick_prop(props, code_prop, ("CODE", "code", "dtcode11", "stcode11", "lgd_code"))
                if not code:
                    code = f"{path.stem[:10].upper()}-{area_type[:3]}-{idx:05d}"
                parent_name = (
                    self._pick_prop(props, parent_prop, ("ST_NM", "STATE", "DISTRICT", "dtname"))
                    if parent_prop
                    else ""
                )
                if self._upsert_polygon_feature(name, code, area_type, geom_json, parent_name):
                    count += 1
        self.stdout.write(self.style.SUCCESS(f"Imported/updated {count} {area_type} polygons from {path.name}."))

    def _import_shapefile(self, path: Path, area_type: str, name_prop: str, code_prop: str, parent_prop: str):
        if not path.exists():
            raise CommandError(f"File not found: {path}")
        ds = DataSource(str(path))
        layer = ds[0]
        count = 0
        with transaction.atomic():
            for idx, feat in enumerate(layer, start=1):
                props = {f: feat.get(f) for f in layer.fields}
                geom = feat.geom
                if geom.srs and geom.srs.srid != 4326:
                    geom.transform(4326)
                geom_json = json.loads(geom.json)
                name = self._pick_prop(
                    props,
                    name_prop,
                    (
                        "NAME", "name", "ST_NM", "STATE", "DISTRICT", "dtname", "sdtname",
                        "BLOCK", "Ward_Name", "ward_name", "WARD", "Ward_No", "Zone_Name",
                        "zone_name", "ZONE", "Zone_No", "KGISWardName", "VILLAGE",
                    ),
                )
                if not name:
                    name = f"{path.stem.replace('_', ' ')} #{idx}"
                code = self._pick_prop(props, code_prop, ("CODE", "code", "dtcode11", "stcode11", "lgd_code"))
                if not code:
                    code = f"{path.stem[:10].upper()}-{area_type[:3]}-{idx:05d}"
                parent_name = (
                    self._pick_prop(props, parent_prop, ("ST_NM", "STATE", "DISTRICT", "dtname"))
                    if parent_prop
                    else ""
                )
                if self._upsert_polygon_feature(name, code, area_type, geom_json, parent_name):
                    count += 1
        self.stdout.write(self.style.SUCCESS(f"Imported/updated {count} {area_type} polygons from {path.name}."))
