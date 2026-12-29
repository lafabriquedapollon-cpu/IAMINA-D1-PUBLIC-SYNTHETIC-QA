"""Immutable native initial-setup consumption, not local vault evidence."""
from django.conf import settings
from django.db import models


class D1ProductInitialConsumption(models.Model):
    owner = models.OneToOneField(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE,
        related_name="d1_product_initial_consumption")
    profile_anchor = models.PositiveBigIntegerField()
    birth_nonce = models.CharField(max_length=64, unique=True)
    origin = models.CharField(max_length=255)
    credential_digest = models.CharField(max_length=64)
    ceremony_id = models.CharField(max_length=64, unique=True)
    session_digest = models.CharField(max_length=64)
    consumed_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        app_label = "core"
        constraints = [
            models.CheckConstraint(condition=models.Q(profile_anchor__gt=0),
                                   name="d1_product_initial_profile_positive"),
            models.CheckConstraint(condition=models.Q(birth_nonce__regex=r"^[0-9a-f]{64}$"),
                                   name="d1_product_initial_birth_valid"),
            models.CheckConstraint(condition=models.Q(credential_digest__regex=r"^[0-9a-f]{64}$"),
                                   name="d1_product_initial_credential_valid"),
            models.CheckConstraint(condition=models.Q(ceremony_id__regex=r"^[0-9a-f]{64}$"),
                                   name="d1_product_initial_ceremony_valid"),
            models.CheckConstraint(condition=models.Q(session_digest__regex=r"^[0-9a-f]{64}$"),
                                   name="d1_product_initial_session_valid"),
        ]
