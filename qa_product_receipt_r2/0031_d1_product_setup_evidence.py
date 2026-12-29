"""Separate product evidence metadata; no grants or qualification keys."""
from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


def install_monotonic_guards(apps, schema_editor):
    if schema_editor.connection.vendor != "postgresql":
        raise RuntimeError("product setup evidence requires PostgreSQL")
    journal=apps.get_model("core","D1ProductSetupJournal")
    attempt=apps.get_model("core","D1ProductReceiptAttempt")
    jt=schema_editor.quote_name(journal._meta.db_table)
    at=schema_editor.quote_name(attempt._meta.db_table)
    schema_editor.execute("""
        CREATE FUNCTION core_d1_product_journal_guard_fn() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
          IF TG_OP = 'INSERT' THEN
            IF NEW.state <> 'pending_verification' THEN
              RAISE EXCEPTION 'product journal initial state refused' USING ERRCODE='23514';
            END IF;
          ELSE
            IF ROW(OLD.owner_id,OLD.profile_anchor,OLD.birth_anchor,OLD.origin,OLD.auth_version,OLD.created_at)
               IS DISTINCT FROM ROW(NEW.owner_id,NEW.profile_anchor,NEW.birth_anchor,NEW.origin,NEW.auth_version,NEW.created_at)
              OR (OLD.state IS DISTINCT FROM NEW.state AND NOT
                (OLD.state='pending_verification' AND NEW.state IN ('cancelled','evidence_issued')))
            THEN RAISE EXCEPTION 'product journal transition refused' USING ERRCODE='23514'; END IF;
          END IF;
          RETURN NEW;
        END; $$;
    """)
    schema_editor.execute(f"""
        CREATE TRIGGER core_d1_product_journal_guard BEFORE INSERT OR UPDATE ON {jt}
        FOR EACH ROW EXECUTE FUNCTION core_d1_product_journal_guard_fn();
    """)
    schema_editor.execute("""
        CREATE FUNCTION core_d1_product_receipt_guard_fn() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
          IF TG_OP = 'INSERT' THEN
            IF NEW.state <> 'pending' OR NEW.ceremony_id IS NOT NULL OR NEW.evidence_digest IS NOT NULL THEN
              RAISE EXCEPTION 'product evidence initial state refused' USING ERRCODE='23514';
            END IF;
          ELSE
            IF ROW(OLD.owner_id,OLD.journal_anchor,OLD.origin,OLD.auth_version,OLD.operation_id,
                   OLD.session_digest,OLD.issuer_key_id)
               IS DISTINCT FROM ROW(NEW.owner_id,NEW.journal_anchor,NEW.origin,NEW.auth_version,
                   NEW.operation_id,NEW.session_digest,NEW.issuer_key_id)
              OR (OLD.ceremony_id IS NOT NULL AND OLD.ceremony_id IS DISTINCT FROM NEW.ceremony_id)
              OR (OLD.state='issued' AND ROW(OLD.state,OLD.evidence_digest)
                   IS DISTINCT FROM ROW(NEW.state,NEW.evidence_digest))
              OR (OLD.state='pending' AND NEW.state='issued' AND OLD.ceremony_id IS NULL)
            THEN RAISE EXCEPTION 'product evidence transition refused' USING ERRCODE='23514'; END IF;
          END IF;
          RETURN NEW;
        END; $$;
    """)
    schema_editor.execute(f"""
        CREATE TRIGGER core_d1_product_receipt_guard BEFORE INSERT OR UPDATE ON {at}
        FOR EACH ROW EXECUTE FUNCTION core_d1_product_receipt_guard_fn();
    """)


def uninstall_empty_only(apps,schema_editor):
    journal=apps.get_model("core","D1ProductSetupJournal")
    attempt=apps.get_model("core","D1ProductReceiptAttempt")
    alias=schema_editor.connection.alias
    if journal.objects.using(alias).exists() or attempt.objects.using(alias).exists():
        raise RuntimeError("nonempty product setup evidence state")
    jt=schema_editor.quote_name(journal._meta.db_table)
    at=schema_editor.quote_name(attempt._meta.db_table)
    schema_editor.execute(f"DROP TRIGGER core_d1_product_journal_guard ON {jt}")
    schema_editor.execute(f"DROP TRIGGER core_d1_product_receipt_guard ON {at}")
    schema_editor.execute("DROP FUNCTION core_d1_product_journal_guard_fn()")
    schema_editor.execute("DROP FUNCTION core_d1_product_receipt_guard_fn()")


class Migration(migrations.Migration):
    dependencies=[
        ("core","0030_d1_product_setup_journal"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]
    operations=[
        migrations.RemoveConstraint(model_name="d1productsetupjournal",
                                    name="d1_product_setup_metadata_only"),
        migrations.AlterField(model_name="d1productsetupjournal",name="state",
            field=models.CharField(max_length=24,choices=[
                ("pending_verification","Pending verification"),("cancelled","Cancelled"),
                ("evidence_issued","Setup evidence issued")],default="pending_verification")),
        migrations.AddConstraint(model_name="d1productsetupjournal",
            constraint=models.CheckConstraint(condition=models.Q(state__in=(
                "pending_verification","cancelled","evidence_issued")),
                name="d1_product_setup_metadata_only")),
        migrations.CreateModel(name="D1ProductReceiptAttempt",fields=[
            ("id",models.BigAutoField(auto_created=True,primary_key=True,serialize=False,verbose_name="ID")),
            ("journal_anchor",models.PositiveBigIntegerField()),
            ("auth_version",models.PositiveBigIntegerField()),
            ("origin",models.CharField(max_length=255)),
            ("operation_id",models.CharField(max_length=64,unique=True)),
            ("session_digest",models.CharField(max_length=64)),
            ("ceremony_id",models.CharField(max_length=64,unique=True,null=True)),
            ("issuer_key_id",models.CharField(max_length=64)),
            ("state",models.CharField(max_length=12,choices=[
                ("pending","Pending verified assertion"),("issued","Setup evidence issued")],default="pending")),
            ("evidence_digest",models.CharField(max_length=64,null=True)),
            ("owner",models.OneToOneField(to=settings.AUTH_USER_MODEL,
                on_delete=django.db.models.deletion.CASCADE,
                related_name="d1_product_receipt_attempt")),
        ]),
        migrations.AddConstraint(model_name="d1productreceiptattempt",
            constraint=models.CheckConstraint(condition=models.Q(journal_anchor__gt=0),
                name="d1_product_receipt_journal_positive")),
        migrations.AddConstraint(model_name="d1productreceiptattempt",
            constraint=models.CheckConstraint(condition=(
                models.Q(state="pending",evidence_digest__isnull=True)
                | models.Q(state="issued",ceremony_id__isnull=False,evidence_digest__isnull=False)),
                name="d1_product_receipt_evidence_only")),
        migrations.RunPython(install_monotonic_guards,uninstall_empty_only),
    ]
