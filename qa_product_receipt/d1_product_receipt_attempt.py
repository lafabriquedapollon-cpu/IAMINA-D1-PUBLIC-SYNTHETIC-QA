"""Durable one-shot product setup evidence attempt. Never a grant."""
from django.conf import settings
from django.db import models


class D1ProductReceiptAttempt(models.Model):
    class State(models.TextChoices):
        PENDING = "pending", "Pending verified assertion"
        ISSUED = "issued", "Setup evidence issued"

    owner = models.OneToOneField(settings.AUTH_USER_MODEL,
                                 on_delete=models.CASCADE,
                                 related_name="d1_product_receipt_attempt")
    journal_anchor = models.PositiveBigIntegerField()
    auth_version = models.PositiveBigIntegerField()
    origin = models.CharField(max_length=255)
    operation_id = models.CharField(max_length=64, unique=True)
    session_digest = models.CharField(max_length=64)
    ceremony_id = models.CharField(max_length=64, unique=True, null=True)
    issuer_key_id = models.CharField(max_length=64)
    state = models.CharField(max_length=12, choices=State.choices, default=State.PENDING)
    evidence_digest = models.CharField(max_length=64, null=True)

    class Meta:
        app_label = "core"
        constraints = [
            models.CheckConstraint(condition=models.Q(journal_anchor__gt=0),
                name="d1_product_receipt_journal_positive"),
            models.CheckConstraint(condition=(
                models.Q(state="pending", evidence_digest__isnull=True)
                | models.Q(state="issued", ceremony_id__isnull=False,
                           evidence_digest__isnull=False)),
                name="d1_product_receipt_evidence_only"),
        ]
