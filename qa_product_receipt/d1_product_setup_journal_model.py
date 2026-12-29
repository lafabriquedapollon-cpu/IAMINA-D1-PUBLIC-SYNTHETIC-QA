"""Durable product setup request metadata; never a vault or authority."""
from django.conf import settings
from django.db import models


class D1ProductSetupJournal(models.Model):
    class State(models.TextChoices):
        PENDING = "pending_verification", "Pending verification"
        CANCELLED = "cancelled", "Cancelled"
        EVIDENCE_ISSUED = "evidence_issued", "Setup evidence issued"

    owner = models.OneToOneField(settings.AUTH_USER_MODEL,
                                 on_delete=models.CASCADE,
                                 related_name="d1_product_setup_journal")
    profile_anchor = models.PositiveBigIntegerField()
    birth_anchor = models.PositiveBigIntegerField()
    origin = models.CharField(max_length=255)
    auth_version = models.PositiveBigIntegerField()
    state = models.CharField(max_length=24, choices=State.choices,
                             default=State.PENDING)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        app_label = "core"
        constraints = [
            models.CheckConstraint(
                condition=models.Q(state__in=("pending_verification", "cancelled", "evidence_issued")),
                name="d1_product_setup_metadata_only",
            ),
            models.CheckConstraint(condition=models.Q(profile_anchor__gt=0),
                                   name="d1_product_setup_profile_positive"),
            models.CheckConstraint(condition=models.Q(birth_anchor__gt=0),
                                   name="d1_product_setup_birth_positive"),
        ]
