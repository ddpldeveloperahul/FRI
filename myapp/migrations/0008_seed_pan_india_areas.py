from django.contrib.gis.geos import MultiPolygon, Polygon
from django.db import migrations


def _bbox_multipolygon(min_lon, min_lat, max_lon, max_lat):
    poly = Polygon.from_bbox((min_lon, min_lat, max_lon, max_lat))
    mp = MultiPolygon(poly)
    mp.srid = 4326
    return mp


def _bbox_geojson(min_lon, min_lat, max_lon, max_lat):
    return {
        "type": "MultiPolygon",
        "coordinates": [
            [
                [
                    [min_lon, min_lat],
                    [max_lon, min_lat],
                    [max_lon, max_lat],
                    [min_lon, max_lat],
                    [min_lon, min_lat],
                ]
            ]
        ],
    }


PAN_INDIA_TREE = [
    {
        "name": "Uttarakhand",
        "code": "IN-UK",
        "area_type": "STATE",
        "bbox": (77.57, 28.72, 81.03, 31.46),
        "districts": [
            {
                "name": "Dehradun",
                "code": "IN-UK-DDN",
                "bbox": (77.57, 29.96, 78.32, 30.98),
                "blocks": [
                    {"name": "FRI & Sahaspur Block", "code": "IN-UK-DDN-FRI", "bbox": (77.96, 30.31, 78.04, 30.37)},
                    {"name": "Chakrata Forest Block", "code": "IN-UK-DDN-CHK", "bbox": (77.81, 30.65, 77.92, 30.75)},
                    {"name": "Rishikesh Block", "code": "IN-UK-DDN-RSK", "bbox": (78.24, 30.06, 78.33, 30.14)},
                ],
            },
            {
                "name": "Nainital",
                "code": "IN-UK-NTL",
                "bbox": (79.05, 29.02, 79.96, 29.60),
                "blocks": [
                    {"name": "Haldwani Block", "code": "IN-UK-NTL-HLW", "bbox": (79.48, 29.18, 79.56, 29.26)},
                ],
            },
        ],
    },
    {
        "name": "Delhi",
        "code": "IN-DL",
        "area_type": "STATE",
        "bbox": (76.84, 28.40, 77.35, 28.88),
        "districts": [
            {
                "name": "New Delhi Central District",
                "code": "DL-CENTRAL",
                "bbox": (77.18, 28.60, 77.26, 28.66),
                "blocks": [
                    {"name": "Connaught Place & Ridge Block", "code": "IN-DL-CTR-CP", "bbox": (77.20, 28.61, 77.24, 28.65)},
                ],
            },
            {
                "name": "South Delhi",
                "code": "IN-DL-STH",
                "bbox": (77.12, 28.45, 77.30, 28.58),
                "blocks": [
                    {"name": "Mehrauli & Sanjay Van Block", "code": "IN-DL-STH-MHR", "bbox": (77.15, 28.50, 77.21, 28.55)},
                ],
            },
        ],
    },
    {
        "name": "Maharashtra",
        "code": "IN-MH",
        "area_type": "STATE",
        "bbox": (72.65, 15.60, 80.90, 22.03),
        "districts": [
            {
                "name": "Pune",
                "code": "IN-MH-PUN",
                "bbox": (73.32, 17.90, 75.15, 19.38),
                "blocks": [
                    {"name": "Mulshi Forest Block", "code": "IN-MH-PUN-MLS", "bbox": (73.48, 18.45, 73.60, 18.56)},
                    {"name": "Haveli Urban Block", "code": "IN-MH-PUN-HVL", "bbox": (73.80, 18.48, 73.92, 18.57)},
                ],
            },
        ],
    },
    {
        "name": "Karnataka",
        "code": "IN-KA",
        "area_type": "STATE",
        "bbox": (74.05, 11.59, 78.59, 18.45),
        "districts": [
            {
                "name": "Bengaluru Urban",
                "code": "IN-KA-BLR",
                "bbox": (77.38, 12.74, 77.82, 13.18),
                "blocks": [
                    {"name": "Yelahanka Green Block", "code": "IN-KA-BLR-YLK", "bbox": (77.56, 13.07, 77.64, 13.14)},
                    {"name": "Lalbagh & Jayanagar Block", "code": "IN-KA-BLR-LBG", "bbox": (77.56, 12.92, 77.61, 12.97)},
                ],
            },
        ],
    },
    {
        "name": "Uttar Pradesh",
        "code": "IN-UP",
        "area_type": "STATE",
        "bbox": (77.09, 23.87, 84.63, 30.41),
        "districts": [
            {
                "name": "Lucknow",
                "code": "IN-UP-LKO",
                "bbox": (80.56, 26.50, 81.21, 27.15),
                "blocks": [
                    {"name": "Kukrail Reserve Block", "code": "IN-UP-LKO-KKR", "bbox": (80.96, 26.88, 81.03, 26.95)},
                ],
            },
        ],
    },
]


def seed_pan_india(apps, schema_editor):
    AdministrativeArea = apps.get_model("myapp", "AdministrativeArea")

    for state_data in PAN_INDIA_TREE:
        sb = state_data["bbox"]
        state_obj, _ = AdministrativeArea.objects.update_or_create(
            code=state_data["code"],
            defaults={
                "name": state_data["name"],
                "area_type": "STATE",
                "parent": None,
                "geom": _bbox_multipolygon(*sb),
                "boundary_geojson": _bbox_geojson(*sb),
            },
        )
        for dist_data in state_data["districts"]:
            db = dist_data["bbox"]
            dist_obj, _ = AdministrativeArea.objects.update_or_create(
                code=dist_data["code"],
                defaults={
                    "name": dist_data["name"],
                    "area_type": "DISTRICT",
                    "parent": state_obj,
                    "geom": _bbox_multipolygon(*db),
                    "boundary_geojson": _bbox_geojson(*db),
                },
            )
            for block_data in dist_data["blocks"]:
                bb = block_data["bbox"]
                AdministrativeArea.objects.update_or_create(
                    code=block_data["code"],
                    defaults={
                        "name": block_data["name"],
                        "area_type": "BLOCK",
                        "parent": dist_obj,
                        "geom": _bbox_multipolygon(*bb),
                        "boundary_geojson": _bbox_geojson(*bb),
                    },
                )


def noop_reverse(apps, schema_editor):
    pass


class Migration(migrations.Migration):

    dependencies = [
        ("myapp", "0007_treeobservation_administrative_area_and_more"),
    ]

    operations = [
        migrations.RunPython(seed_pan_india, noop_reverse),
    ]
