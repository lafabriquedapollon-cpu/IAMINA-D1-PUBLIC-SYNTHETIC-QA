"""Product setup metadata only; no receipt or grant schema."""
from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    dependencies = [
        ("core", "0029_d1_provision_operation"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]
    operations = [
        migrations.CreateModel(
            name="D1ProductSetupJournal",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True,
                                           serialize=False, verbose_name="ID")),
                ("profile_anchor", models.PositiveBigIntegerField()),
                ("birth_anchor", models.PositiveBigIntegerField()),
                ("origin", models.CharField(max_length=255)),
                ("auth_version", models.PositiveBigIntegerField()),
                ("state", models.CharField(max_length=24,
                    choices=[("pending_verification","Pending verification"),("cancelled","Cancelled")],
                    default="pending_verification")),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                ("owner", models.OneToOneField(to=settings.AUTH_USER_MODEL,
                    on_delete=django.db.models.deletion.CASCADE,
                    related_name="d1_product_setup_journal")),
            ],
        ),
        migrations.AddConstraint(model_name="d1productsetupjournal",
            constraint=models.CheckConstraint(condition=models.Q(
                state__in=("pending_verification","cancelled")),
                name="d1_product_setup_metadata_only")),
        migrations.AddConstraint(model_name="d1productsetupjournal",
            constraint=models.CheckConstraint(condition=models.Q(profile_anchor__gt=0),
                name="d1_product_setup_profile_positive")),
        migrations.AddConstraint(model_name="d1productsetupjournal",
            constraint=models.CheckConstraint(condition=models.Q(birth_anchor__gt=0),
                name="d1_product_setup_birth_positive")),
    ]
