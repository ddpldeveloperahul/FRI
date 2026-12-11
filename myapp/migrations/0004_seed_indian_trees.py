import json
from pathlib import Path

from django.db import migrations


def seed_reference_data(apps, schema_editor):
    TreeSpecies = apps.get_model("myapp", "TreeSpecies")
    AdministrativeArea = apps.get_model("myapp", "AdministrativeArea")

    json_path = Path(__file__).resolve().parent.parent / "data" / "indian_trees.json"
    with json_path.open("r", encoding="utf-8") as fp:
        payload = json.load(fp)

    for item in payload.get("trees", []):
        TreeSpecies.objects.update_or_create(
            json_id=item["id"],
            defaults={
                "hindi_name_hinglish": item["hindi_name_hinglish"],
                "english_name": item["english_name"],
                "scientific_name": item["scientific_name"],
                "category": item.get("category", "Common"),
                "tree_category": item.get("tree_category", "General-purpose tree"),
                "growth_form": item.get("growth_form", "Tree"),
                "additional_categories": item.get("additional_categories", []),
                "is_custom": False,
            },
        )

    district, _ = AdministrativeArea.objects.get_or_create(
        code="DL-CENTRAL",
        defaults={"name": "New Delhi Central District", "area_type": "DISTRICT"},
    )
    AdministrativeArea.objects.get_or_create(
        code="DL-CZ-10-18",
        defaults={
            "name": "Delhi Central Zone (10-18)",
            "area_type": "ZONE",
            "parent": district,
        },
    )


def unseed_reference_data(apps, schema_editor):
    TreeSpecies = apps.get_model("myapp", "TreeSpecies")
    TreeSpecies.objects.filter(is_custom=False, json_id__isnull=False).delete()


class Migration(migrations.Migration):

    dependencies = [
        ("myapp", "0003_administrativearea_auditevent_surveyassignment_and_more"),
    ]

    operations = [
        migrations.RunPython(seed_reference_data, unseed_reference_data),
    ]
