import django.db.models.deletion
from django.db import migrations, models


CATEGORIES = [
    "SQL-инъекции",
    "Path traversal",
    "Командные инъекции",
    "Межсайтовый скриптинг",
    "Подбор паролей или DOS-атака",
    "Сканирование известных ресурсов и уязвимостей",
]


def seed_categories(apps, schema_editor):
    AttackCategory = apps.get_model("project", "AttackCategory")
    existing = set(AttackCategory.objects.values_list("name", flat=True))
    AttackCategory.objects.bulk_create(
        [AttackCategory(name=name) for name in CATEGORIES if name not in existing]
    )


class Migration(migrations.Migration):

    dependencies = [
        ("project", "0001_initial"),
    ]

    operations = [
        migrations.AddField(
            model_name="webrequest",
            name="attack_category",
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name="requests",
                to="project.attackcategory",
            ),
        ),
        migrations.RunPython(seed_categories, migrations.RunPython.noop),
    ]
