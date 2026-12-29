"""One-way initial consumption fence, independent of browser-local storage."""
from django.conf import settings
from django.db import migrations, models
from django.db.models.functions import Length
from django.db.models.lookups import Exact
import django.db.models.deletion

GUARD = "core_d1_product_initial_consumption_guard"


def table_names(apps, schema_editor):
    q = schema_editor.quote_name
    return tuple(q(apps.get_model("core", name)._meta.db_table) for name in (
        "D1AccountBirth", "D1ProductInitialConsumption", "D1WebAuthnCredential",
        "D1VaultInventory", "D1ProvisionOperation", "D1WebAuthnCeremony"))


def install(apps, schema_editor):
    if schema_editor.connection.vendor != "postgresql":
        return
    birth, initial, credential, inventory, qualification, ceremony = table_names(apps, schema_editor)
    schema_editor.execute(f"LOCK TABLE {birth}, {initial}, {credential}, {inventory}, {qualification}, {ceremony} IN SHARE ROW EXCLUSIVE MODE")
    # Reuse the original monotone account-birth fence. Never clear or replace it.
    # Product and qualification consumption are mutually exclusive on the same birth.
    schema_editor.execute(f"""
        CREATE FUNCTION {GUARD}() RETURNS trigger
        LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'D1 initial consumption immutable' USING ERRCODE='23514';
            END IF;
            IF NOT EXISTS (SELECT 1 FROM {credential}
                  WHERE owner_id=NEW.owner_id AND profile_anchor=NEW.profile_anchor
                    AND origin=NEW.origin AND NOT held)
                OR EXISTS (SELECT 1 FROM {inventory} WHERE owner_id=NEW.owner_id)
                OR EXISTS (SELECT 1 FROM {qualification} WHERE owner_id=NEW.owner_id) THEN
                RAISE EXCEPTION 'D1 initial consumption context refused' USING ERRCODE='23514';
            END IF;
            UPDATE {birth} SET provision_started=TRUE
              WHERE owner_id=NEW.owner_id AND birth_nonce=NEW.birth_nonce
                AND profile_anchor=NEW.profile_anchor AND origin=NEW.origin
                AND NOT held AND NOT provision_started;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'D1 initial consumption already unavailable' USING ERRCODE='23514';
            END IF;
            RETURN NEW;
        END;
        $$
    """)
    schema_editor.execute(f"""
        CREATE TRIGGER {GUARD} BEFORE INSERT OR UPDATE ON {initial}
        FOR EACH ROW EXECUTE FUNCTION {GUARD}()
    """)


def uninstall(apps, schema_editor):
    alias = schema_editor.connection.alias
    if schema_editor.connection.vendor == "postgresql":
        birth, initial, credential, inventory, qualification, ceremony = table_names(apps, schema_editor)
        schema_editor.execute(f"LOCK TABLE {birth}, {initial}, {credential}, {inventory}, {qualification}, {ceremony} IN ACCESS EXCLUSIVE MODE")
    if (apps.get_model("core", "D1ProductInitialConsumption").objects.using(alias).exists()
            or apps.get_model("core", "D1WebAuthnCeremony").objects.using(alias).filter(purpose__in=("initial", "unlock")).exists()
            or apps.get_model("core", "D1AccountBirth").objects.using(alias).filter(provision_started=True).exists()):
        raise RuntimeError("D1 product initial rollback refused: irreversible state exists")
    if schema_editor.connection.vendor == "postgresql":
        schema_editor.execute(f"DROP TRIGGER {GUARD} ON {initial}")
        schema_editor.execute(f"DROP FUNCTION {GUARD}()")


class Migration(migrations.Migration):
    dependencies = [
        ("core", "0030_d1_product_setup_journal"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]
    operations = [
        migrations.CreateModel(
            name="D1ProductInitialConsumption",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True,
                                           serialize=False, verbose_name="ID")),
                ("profile_anchor", models.PositiveBigIntegerField()),
                ("birth_nonce", models.CharField(max_length=64, unique=True)),
                ("origin", models.CharField(max_length=255)),
                ("credential_digest", models.CharField(max_length=64)),
                ("ceremony_id", models.CharField(max_length=64, unique=True)),
                ("session_digest", models.CharField(max_length=64)),
                ("consumed_at", models.DateTimeField(auto_now_add=True)),
                ("owner", models.OneToOneField(to=settings.AUTH_USER_MODEL,
                    on_delete=django.db.models.deletion.CASCADE,
                    related_name="d1_product_initial_consumption")),
            ],
        ),
        migrations.AddConstraint(model_name="d1productinitialconsumption",
            constraint=models.CheckConstraint(condition=models.Q(profile_anchor__gt=0),
                name="d1_product_initial_profile_positive")),
        migrations.AddConstraint(model_name="d1productinitialconsumption",
            constraint=models.CheckConstraint(condition=models.Q(birth_nonce__regex=r"^[0-9a-f]{64}$"),
                name="d1_product_initial_birth_valid")),
        migrations.AddConstraint(model_name="d1productinitialconsumption",
            constraint=models.CheckConstraint(condition=models.Q(credential_digest__regex=r"^[0-9a-f]{64}$"),
                name="d1_product_initial_credential_valid")),
        migrations.AddConstraint(model_name="d1productinitialconsumption",
            constraint=models.CheckConstraint(condition=models.Q(ceremony_id__regex=r"^[0-9a-f]{64}$"),
                name="d1_product_initial_ceremony_valid")),
        migrations.AddConstraint(model_name="d1productinitialconsumption",
            constraint=models.CheckConstraint(condition=models.Q(session_digest__regex=r"^[0-9a-f]{64}$"),
                name="d1_product_initial_session_valid")),
        migrations.RemoveConstraint(model_name="d1webauthnceremony", name="d1_wa_ceremony_purpose_valid"),
        migrations.AddConstraint(model_name="d1webauthnceremony",
            constraint=models.CheckConstraint(
                condition=(models.Q(purpose="enroll", create_challenge__isnull=False)
                           & Exact(Length("create_challenge"), 32))
                | models.Q(purpose__in=("assert", "reserve", "redeem", "initial", "unlock"),
                           create_challenge__isnull=True),
                name="d1_wa_ceremony_purpose_valid")),
        migrations.RunPython(install, uninstall),
    ]
