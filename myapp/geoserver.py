import requests
from django.conf import settings


class GeoServerUnavailableError(Exception):
    """Raised when GeoServer is unreachable or returns a transport error."""


class GeoServerService:
    """Client for GeoServer REST provisioning and WMS/WFS/WMTS proxying (Sections 7.2, 7.4, 14.2)."""

    @staticmethod
    def _auth():
        return (settings.GEOSERVER_USER, settings.GEOSERVER_PASSWORD)

    @staticmethod
    def _base_url() -> str:
        return settings.GEOSERVER_BASE_URL.rstrip("/")

    @classmethod
    def get_layer_catalog(cls, request=None) -> list[dict]:
        """Return the Section 7.2 GIS layer catalogue with Django-proxied endpoints."""

        def _abs(path: str) -> str:
            return request.build_absolute_uri(path) if request else path

        ws = settings.GEOSERVER_WORKSPACE
        return [
            {
                "layer_id": "satellite_base",
                "type": "Raster imagery",
                "source": "GeoServer WMTS/WMS",
                "geoserver_layer": f"{ws}:satellite_mosaic",
                "wms_url": _abs(f"/api/v1/gis/geoserver/wms/?layers={ws}:satellite_mosaic"),
                "srid": "EPSG:4326",
            },
            {
                "layer_id": "osm_base",
                "type": "Raster/vector base",
                "source": "Licensed OSM-compatible source",
                "tile_url": "https://tile.openstreetmap.org/{z}/{x}/{y}.png",
                "srid": "EPSG:3857",
            },
            {
                "layer_id": "admin_district",
                "type": "Polygon",
                "source": "GeoServer WMS/WFS + Django PostGIS API",
                "geoserver_layer": f"{ws}:myapp_administrativearea",
                "wms_url": _abs(f"/api/v1/gis/geoserver/wms/?layers={ws}:myapp_administrativearea"),
                "wfs_url": _abs(f"/api/v1/gis/geoserver/wfs/?typeNames={ws}:myapp_administrativearea"),
                "api_url": _abs("/api/v1/gis/boundaries/"),
                "srid": "EPSG:4326",
            },
            {
                "layer_id": "survey_block",
                "type": "Polygon",
                "source": "GeoServer/Django",
                "geoserver_layer": f"{ws}:myapp_administrativearea",
                "api_url": _abs("/api/v1/gis/boundaries/?area_type=BLOCK"),
                "srid": "EPSG:4326",
            },
            {
                "layer_id": "tree_points",
                "type": "Point/vector",
                "source": "Django PostGIS viewport API & secured GeoServer WFS/WMS",
                "geoserver_layer": f"{ws}:myapp_treeobservation",
                "wms_url": _abs(f"/api/v1/gis/geoserver/wms/?layers={ws}:myapp_treeobservation"),
                "wfs_url": _abs(f"/api/v1/gis/geoserver/wfs/?typeNames={ws}:myapp_treeobservation"),
                "api_url": _abs("/api/v1/gis/trees/"),
                "srid": "EPSG:4326",
            },
            {
                "layer_id": "qa_flags",
                "type": "Point/vector",
                "source": "Django filtered QA API",
                "api_url": _abs("/api/v1/gis/trees/?quality_status=REVIEW"),
                "srid": "EPSG:4326",
            },
        ]

    @classmethod
    def check_status(cls) -> dict:
        """Query GeoServer REST version and workspace status."""
        url = f"{cls._base_url()}/rest/about/version.json"
        try:
            res = requests.get(
                url,
                auth=cls._auth(),
                headers={"Accept": "application/json"},
                timeout=settings.GEOSERVER_TIMEOUT,
            )
            res.raise_for_status()
            return {
                "connected": True,
                "base_url": cls._base_url(),
                "workspace": settings.GEOSERVER_WORKSPACE,
                "datastore": settings.GEOSERVER_DATASTORE,
                "version_info": res.json(),
            }
        except requests.RequestException as exc:
            raise GeoServerUnavailableError(str(exc)) from exc

    @classmethod
    def ensure_workspace_datastore_and_layers(cls) -> dict:
        """Create GeoServer workspace, PostGIS datastore (DB FRI), and publish spatial tables."""
        base = cls._base_url()
        ws = settings.GEOSERVER_WORKSPACE
        ds = settings.GEOSERVER_DATASTORE
        auth = cls._auth()
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        timeout = settings.GEOSERVER_TIMEOUT

        try:
            # 1. Ensure workspace
            ws_check = requests.get(f"{base}/rest/workspaces/{ws}.json", auth=auth, timeout=timeout)
            if ws_check.status_code == 404:
                r = requests.post(
                    f"{base}/rest/workspaces",
                    auth=auth,
                    headers=headers,
                    json={"workspace": {"name": ws}},
                    timeout=timeout,
                )
                r.raise_for_status()

            # 2. Ensure PostGIS datastore pointing to Django's PostgreSQL FRI database
            db_cfg = settings.DATABASES["default"]
            ds_check = requests.get(
                f"{base}/rest/workspaces/{ws}/datastores/{ds}.json", auth=auth, timeout=timeout
            )
            if ds_check.status_code == 404:
                datastore_payload = {
                    "dataStore": {
                        "name": ds,
                        "connectionParameters": {
                            "entry": [
                                {"@key": "host", "$": str(db_cfg["HOST"])},
                                {"@key": "port", "$": str(db_cfg["PORT"])},
                                {"@key": "database", "$": str(db_cfg["NAME"])},
                                {"@key": "user", "$": str(db_cfg["USER"])},
                                {"@key": "passwd", "$": str(db_cfg["PASSWORD"])},
                                {"@key": "dbtype", "$": "postgis"},
                                {"@key": "Expose primary keys", "$": "true"},
                            ]
                        },
                    }
                }
                r = requests.post(
                    f"{base}/rest/workspaces/{ws}/datastores",
                    auth=auth,
                    headers=headers,
                    json=datastore_payload,
                    timeout=timeout,
                )
                r.raise_for_status()

            # 3. Publish PostGIS tables as feature types
            published = []
            for table_name, title in (
                ("myapp_treeobservation", "FRI Tree Observations"),
                ("myapp_administrativearea", "FRI Administrative Areas"),
            ):
                ft_check = requests.get(
                    f"{base}/rest/workspaces/{ws}/datastores/{ds}/featuretypes/{table_name}.json",
                    auth=auth,
                    timeout=timeout,
                )
                if ft_check.status_code == 404:
                    r = requests.post(
                        f"{base}/rest/workspaces/{ws}/datastores/{ds}/featuretypes",
                        auth=auth,
                        headers=headers,
                        json={
                            "featureType": {
                                "name": table_name,
                                "nativeName": table_name,
                                "title": title,
                                "srs": "EPSG:4326",
                            }
                        },
                        timeout=timeout,
                    )
                    r.raise_for_status()
                published.append(f"{ws}:{table_name}")

            return {
                "workspace": ws,
                "datastore": ds,
                "database": db_cfg["NAME"],
                "published_layers": published,
            }
        except requests.RequestException as exc:
            raise GeoServerUnavailableError(str(exc)) from exc

    @classmethod
    def proxy_ogc_service(cls, service_path: str, query_params: dict):
        """Proxy WMS/WFS requests server-to-server so GeoServer stays behind Django auth."""
        ws = settings.GEOSERVER_WORKSPACE
        url = f"{cls._base_url()}/{ws}/{service_path}"
        try:
            res = requests.get(
                url,
                params=query_params,
                auth=cls._auth(),
                timeout=settings.GEOSERVER_TIMEOUT,
            )
            return res.status_code, res.content, res.headers.get("Content-Type", "application/json")
        except requests.RequestException as exc:
            raise GeoServerUnavailableError(str(exc)) from exc
