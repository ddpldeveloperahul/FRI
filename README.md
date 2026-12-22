# FRI Tree Census Platform

A full-stack **Django + GeoDjango + PostGIS** backend and web dashboard for large-scale tree census operations, featuring role-based management (**Admin → Supervisor → Surveyor**), GeoTIFF upload & polygon-masked sub-tile cutting, real **MBTiles 1.3** offline map generation, offline SQLite batch sync, live GPS tracking, and in-app notifications.

---

## Key Features

- **Role-Based Access Control (3-Tier Hierarchy)**
  - **Admin:** Analytics dashboard, supervisor & surveyor drill-down CRUD, GeoTIFF management, tile cutting, assignments, validation queue, species & audit logs.
  - **Supervisor:** Team dashboard, manage assigned surveyors, cut tiles from assigned/uploaded GeoTIFFs, assign tiles to surveyors, review & validate submissions, receive tile assignment notifications.
  - **Surveyor:** Personal dashboard, reporting supervisor card, assigned cut tiles map view, live GPS ping, offline sync, and notification bell.
- **GeoTIFF Upload & Real Sub-Tile Cutting**
  - Upload `.tif` / `.tiff` rasters processed via GeoDjango `GDALRaster` with downsampled PNG previews and automatic PostGIS spatial area detection.
  - Draw **multi-polygon** or bounding-box cuts directly over uploaded GeoTIFFs on an interactive Leaflet map (Esri Satellite / Carto Voyager basemaps) with **Surveyed Trees overlay** (`Hide/Show Surveyed Trees` toggle) and **click-to-inspect Lat/Lon + Copy** pill on every map.
  - Crops the real source GeoTIFF into **transparent polygon-masked PNG sub-tiles** (`media/tile_cuts/`).
  - Deduplicates identical BBox overlays and keeps saved cuts visible across page refreshes with per-TIFF cut counters.
- **Full-Polygon Overlap & Duplicate Protection (Offline + Online)**
  - `download-manifest`, `?type=json`, `map-tiles/`, and `tile-packages/` automatically compute PostGIS full-polygon intersections (`existing_trees` + `overlapping_tiles`) with zero meter limits.
  - Displays red overlap zones and grey already-surveyed tree markers on assignment maps to prevent duplicate fieldwork.
- **Resurvey Mode (`NEW_SURVEY` vs `RESURVEY`)**
  - Supervisors & Admins can assign full tiles or cropped sub-areas with `assignment_type = "RESURVEY"` (e.g. post-fire or annual re-audit).
  - Manifests preload full tree attributes (`id`, `tree_tag_id`, `species_id`, `height_m`, `trunk_girth_cm`, `health_status`, `version`) for offline editing; Amber map pins highlight resurvey targets.
  - Supports **25-record chunked offline sync** with `"operation": "UPDATE"` + `target_tree_id` while preserving full `AuditEvent` history.
- **Real Offline MBTiles & Manifest Generation**
  - Downloads valid **MBTiles 1.3** SQLite containers with real **256×256 RGBA PNG tiles** packed in TMS row order (`tiles` table + `tile_index`, `metadata`, `tile_cut_index`).
  - Also serves structured JSON manifests (`cropped_preview_url`, `cropped_bbox`, `polygons_geojson`, `existing_trees`, `overlapping_tiles`, zoom levels, SHA-256 checksum) for mobile apps (MapLibre / OSMDroid / Google Maps `GroundOverlay`).
- **In-App Notifications & Bell Dropdown**
  - Automatically creates `TILE_ASSIGNED` / `ASSIGNMENT_UPDATED` notifications (tagged `[RESURVEY]` when applicable) when an Admin or Supervisor assigns or updates a tile survey.
  - Sticky top-navbar bell icon with live unread badge, unread-only dropdown (`?is_read=false`), `Read` (clears immediately), and `Mark All Read` actions (for Supervisors & Surveyors).
- **Survey Management, Validation, Media Upload & Auth**
  - 91 pre-seeded Indian tree species + custom species support, duplicate `tree_number` / `tree_tag_id` validation (`400 Bad Request`).
  - Streamlined Validation Queue (`Approve` / `Reject`).
  - Chunked offline SQLite sync batches (`CREATE` & `UPDATE`) with deduplication & idempotency.
  - 3-step photo upload sessions with SHA-256 verification and live surveyor GPS tracking (`/tracking/ping/`, `/live/`, `/history/`).
  - Branded HTML 6-digit email OTP password recovery (`verify-otp` returns `"status": "successful"`).
- **CI/CD Pipeline**
  - GitHub Actions workflow (`.github/workflows/ci-cd.yml`) spinning up `postgis/postgis:15-3.4`, installing GDAL/GEOS/PROJ, running `check`, `makemigrations --check`, `migrate`, and the full test suite (`20/20` passing), with optional SSH deployment.

---

## Tech Stack

- **Backend:** Python 3.10, Django 5.2, Django REST Framework, SimpleJWT
- **Geospatial:** GeoDjango, PostGIS (PostgreSQL 15+), GDAL / GEOS / PROJ, optional GeoServer (`WMS` / `WFS` / `WCS` / `WMTS` proxy)
- **Frontend:** Django Templates, Leaflet.js (Esri Satellite & Carto Voyager)
- **CI/CD:** GitHub Actions

---

## Project Structure

```text
fri_project/
├── .github/workflows/ci-cd.yml   # GitHub Actions CI/CD pipeline
├── fri_project/                  # Django project settings, URLs, WSGI/ASGI
│   ├── settings.py
│   └── urls.py
├── myapp/                        # Core app (models, API views, services, templates)
│   ├── migrations/               # Database migrations (0001 → 0017)
│   ├── templates/myapp/          # Role dashboards, GIS map, tile cutter, assignments, bell UI
│   ├── models.py
│   ├── permissions.py
│   ├── serializers.py
│   ├── services.py               # TileCutterService, RasterTileService, Assignment & Sync logic
│   ├── tests.py                  # 20 automated tests (auth, CRUD, GIS, sync, hierarchy)
│   ├── urls.py                   # Common, Mobile (/api/mobile/v1/), Dashboard (/api/dashboard/v1/) & UI routes
│   └── views.py
├── .gitignore
├── manage.py
└── requirements.txt
```

---

## Local Setup

### 1. Prerequisites
- **Python 3.10+**
- **PostgreSQL 15+** with **PostGIS** extension enabled
- **GDAL / GEOS / PROJ** system libraries:
  - **Windows:** [OSGeo4W](https://trac.osgeo.org/osgeo4w/) installed at `C:\OSGeo4W` (or set `OSGEO4W_ROOT`)
  - **Ubuntu/Debian:** `sudo apt-get install -y gdal-bin libgdal-dev libgeos-dev libproj-dev`

### 2. Install Dependencies
```bash
python -m venv venv
# Windows
.\venv\Scripts\activate
# Linux/macOS
source venv/bin/activate

pip install -r requirements.txt
```

### 3. Configure Environment Variables
Create a `.env` file in `fri_project/` (never commit `.env`):

```env
DB_ENGINE=django.contrib.gis.db.backends.postgis
DB_NAME=FRI
DB_USER=postgres
DB_PASSWORD=your_db_password
DB_HOST=127.0.0.1
DB_PORT=5432

# Email (optional — for OTP password reset)
EMAIL_BACKEND=django.core.mail.backends.console.EmailBackend
EMAIL_HOST=smtp.gmail.com
EMAIL_PORT=587
EMAIL_USE_TLS=True
EMAIL_HOST_USER=
EMAIL_HOST_PASSWORD=

# GeoServer (optional)
GEOSERVER_BASE_URL=http://127.0.0.1:8080/geoserver
GEOSERVER_WORKSPACE=fri_tree_census
GEOSERVER_DATASTORE=fri_postgis
GEOSERVER_USER=admin
GEOSERVER_PASSWORD=geoserver
```

### 4. Run Migrations & Start Server
```bash
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver 0.0.0.0:8001
```

Open `http://127.0.0.1:8001/` in your browser.

---

## Running Checks & Tests

```bash
python manage.py check
python manage.py makemigrations --check --dry-run
python manage.py test myapp -v 2
```

All **20** automated tests run against PostGIS and cover authentication, OTP reset, role hierarchy CRUD, tree observations, media upload SHA-256 verification, offline chunked sync, GeoServer proxies, administrative boundaries, and tile cutting.

---

## API Overview

Protected endpoints require:
```http
Authorization: Bearer <access_token>
```

| Group | Key Endpoints |
| :--- | :--- |
| **Auth & Profile** | `POST /api/auth/login/`, `/api/auth/signup/`, `/api/auth/logout/`, `/api/auth/token/refresh/`, `GET/PATCH /api/auth/profile/`, `POST /api/auth/change-password/` |
| **Dashboards** | `GET /api/v1/dashboard/analytics/`, `/api/v1/dashboard/supervisor/`, `/api/v1/dashboard/surveyor/` |
| **Hierarchy** | `/api/v1/hierarchy/supervisors/`, `/api/v1/hierarchy/surveyors/`, `/api/v1/hierarchy/surveys/` |
| **Geography & GIS** | `/api/v1/geography/hierarchy/`, `/api/v1/gis/rasters/`, `/api/v1/gis/trees/`, `/api/v1/gis/boundaries/`, `/api/v1/gis/layers/`, `/api/v1/gis/geoserver/{wms,wfs,wcs,wmts}/` |
| **Tile Cutting & Downloads** | `GET/POST /api/v1/gis/tile-packages/`, `DELETE /api/v1/gis/tile-packages/<id>/`, `GET /api/v1/gis/tile-packages/<id>/download/?type=mbtiles\|json` |
| **Assignments** | `GET/POST /api/v1/assignments/`, `GET /api/v1/assignments/map-tiles/`, `GET /api/v1/assignments/assignees/`, `POST /api/v1/assignments/<id>/download-manifest/` |
| **Notifications** | `GET /api/v1/notifications/?is_read=false`, `PATCH /api/v1/notifications/<id>/read/`, `POST /api/v1/notifications/read-all/`, `DELETE /api/v1/notifications/<id>/` |
| **Mobile App Alias** | All mobile endpoints are also mirrored under `/api/mobile/v1/...` |
| **Offline Sync & Media** | `/api/mobile/v1/sync/policy/`, `/api/mobile/v1/sync/batches/`, `/api/mobile/v1/media/upload-sessions/` |
| **Live GPS Tracking** | `POST /api/mobile/v1/tracking/ping/`, `GET /api/v1/tracking/live/`, `GET /api/v1/tracking/history/` |
| **Health** | `GET /api/v1/health/` |

---

## Mobile App (Flutter / Android) Offline Map & Resurvey Integration

1. Authenticate via `POST /api/mobile/v1/auth/login/` and store the JWT `access` token.
2. Fetch assigned cut tiles via `GET /api/mobile/v1/assignments/map-tiles/?status=ACTIVE` (includes `assignment_type`: `NEW_SURVEY` or `RESURVEY`, `existing_trees`, and `overlapping_tiles`).
3. Download the offline map file via `GET /api/mobile/v1/gis/tile-packages/<package_id>/download/?type=mbtiles` (or `?type=json` for preloaded `existing_trees` + `overlapping_tiles`) and save it to local app storage.
4. Render offline directly using **MapLibre** (`mbtiles://<local_path>`) or **OSMDroid**, or use `cropped_preview_url` + `cropped_bbox` + `polygons_geojson` for overlay rendering.
5. Sync collected records in **25-record chunks** via `POST /api/mobile/v1/sync/batches/` (`"operation": "CREATE"` for new surveys, `"operation": "UPDATE"` with `target_tree_id` & `version` for resurveys).

---

