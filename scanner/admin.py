from django.contrib import admin
from django.contrib.auth import get_user_model
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from django.db.models import Count

from .models import AppAccessConfig, ScanHistory

User = get_user_model()


@admin.register(AppAccessConfig)
class AppAccessConfigAdmin(admin.ModelAdmin):
    list_display = ("id", "max_allowed_users", "max_searches_per_minute", "updated_at")
    fields = ("max_allowed_users", "max_searches_per_minute")

    def has_add_permission(self, request):
        if AppAccessConfig.objects.exists():
            return False
        return super().has_add_permission(request)

    def changelist_view(self, request, extra_context=None):
        if not AppAccessConfig.objects.exists():
            AppAccessConfig.objects.create(max_allowed_users=0, max_searches_per_minute=0)
        return super().changelist_view(request, extra_context=extra_context)


@admin.register(ScanHistory)
class ScanHistoryAdmin(admin.ModelAdmin):
    list_display = ("id", "user", "summary_line", "created_at")
    list_filter = ("created_at", "user")
    search_fields = ("summary_line", "user__username", "user__email")
    readonly_fields = ("created_at",)


try:
    admin.site.unregister(User)
except admin.sites.NotRegistered:
    pass


@admin.register(User)
class CustomUserAdmin(BaseUserAdmin):
    list_display = (
        "id",
        "username",
        "email",
        "is_active",
        "last_login",
        "scan_count",
    )
    list_filter = ("is_active", "is_staff", "is_superuser", "last_login")
    search_fields = ("username", "email")
    ordering = ("id",)

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        return qs.annotate(_scan_count=Count("scan_histories"))

    @admin.display(description="Scan Count", ordering="_scan_count")
    def scan_count(self, obj):
        return obj._scan_count