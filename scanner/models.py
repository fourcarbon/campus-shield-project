from django.conf import settings
from django.db import models


class AppAccessConfig(models.Model):
    max_allowed_users = models.PositiveIntegerField(
        default=0,
        help_text="Maximum number of users allowed to access the app. Set to 0 for unlimited.",
    )
    max_searches_per_minute = models.PositiveIntegerField(
        default=0,
        help_text="Maximum searches a single user can run per minute. Set to 0 for unlimited.",
    )
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "App Access Limit"
        verbose_name_plural = "App Access Limit"

    def __str__(self):
        return (
            f"Users: {self.max_allowed_users or 'Unlimited'} | "
            f"Rate/min: {self.max_searches_per_minute or 'Unlimited'}"
        )


class ScanHistory(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="scan_histories",
    )
    summary_line = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return self.summary_line