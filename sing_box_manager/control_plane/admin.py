from typing import ClassVar, cast

from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from django.db import transaction
from django.db.models import F

from sing_box_manager.control_plane.account_services import (
    ensure_default_credentials,
)
from sing_box_manager.control_plane.models import Account, Credential, User
from sing_box_manager.control_plane.node_sync import request_node_sync
from sing_box_manager.settings import SUPPORTED_PROTOCOLS
from sing_box_manager.subscription import subscription_token


class CredentialInline(admin.TabularInline):
    model = Credential
    extra = 0
    max_num = len(SUPPORTED_PROTOCOLS)


@admin.register(Account)
class AccountAdmin(admin.ModelAdmin):
    inlines: ClassVar[list[type[admin.TabularInline]]] = [CredentialInline]
    fields: ClassVar[tuple[str, ...]] = (
        "username",
        "enabled",
        "user_page_url",
        "subscription_path",
        "subscription_counter",
        "created_at",
        "updated_at",
    )
    list_display: ClassVar[tuple[str, ...]] = (
        "username",
        "enabled",
        "protocols_summary",
        "user_page_url",
        "subscription_counter",
        "updated_at",
    )
    list_filter: ClassVar[tuple[str, ...]] = (
        "enabled",
        "credentials__protocol",
    )
    search_fields: ClassVar[tuple[str, ...]] = ("username",)
    readonly_fields: ClassVar[tuple[str, ...]] = (
        "user_page_url",
        "subscription_path",
        "subscription_counter",
        "created_at",
        "updated_at",
    )
    actions: ClassVar[list[str]] = ["reset_subscription_links", "sync_node_now"]

    def get_readonly_fields(self, request, obj: Account | None = None):
        fields = super().get_readonly_fields(request, obj)
        if obj is not None and "username" not in fields:
            return (*fields, "username")
        return fields

    @admin.display(description="Enabled protocols")
    def protocols_summary(self, obj: Account) -> str:
        enabled = [
            c.protocol for c in obj.credentials.all() if obj.enabled and c.enabled
        ]
        return ", ".join(enabled) if enabled else "-"

    @admin.display(description="Subscription path")
    def subscription_path(self, obj: Account) -> str:
        from sing_box_manager.control_plane import django_settings

        secret = django_settings.runtime.web.subscription_secret
        if not secret or not obj.enabled:
            return "-"
        token = subscription_token(
            secret, str(obj.username), cast("int", obj.subscription_counter)
        )
        return f"/sub/{token}"

    @admin.display(description="User page URL")
    def user_page_url(self, obj: Account) -> str:
        from sing_box_manager.control_plane import django_settings

        path = self.subscription_path(obj)
        if path == "-":
            return "-"
        try:
            host = django_settings.runtime.deployment.host
        except ValueError:
            return f"{path}/"
        if host and host not in {"example.com", "127.0.0.1", "localhost"}:
            return f"https://{host}{path}/"
        return f"{path}/"

    def _trigger_node_sync(self, request) -> None:
        from sing_box_manager.control_plane import django_settings

        runtime = django_settings.runtime

        def sync_after_commit() -> None:
            try:
                request_node_sync(runtime)
            except OSError:
                self.message_user(
                    request,
                    "Changes saved, but the node sync request failed. "
                    "Run sudo sbm control-plane sync on the server.",
                    level="error",
                )
            else:
                self.message_user(
                    request,
                    "Node sync requested. Check sing-box-manager-sync.service for the result.",
                )

        transaction.on_commit(sync_after_commit)

    def save_model(self, request, obj: Account, form, change: bool) -> None:
        if change:
            obj.save(
                update_fields=[
                    *(name for name in form.fields if name != "subscription_counter"),
                    "updated_at",
                ]
            )
            return
        super().save_model(request, obj, form, change)

    def save_related(self, request, form, formsets, change) -> None:
        super().save_related(request, form, formsets, change)
        created = ensure_default_credentials(form.instance) if not change else []
        if created:
            self.message_user(
                request,
                f"Generated random credentials for {', '.join(created)}.",
            )
        self._trigger_node_sync(request)

    def delete_model(self, request, obj) -> None:
        super().delete_model(request, obj)
        self._trigger_node_sync(request)

    def delete_queryset(self, request, queryset) -> None:
        super().delete_queryset(request, queryset)
        self._trigger_node_sync(request)

    @admin.action(description="Reset subscription links for selected accounts")
    def reset_subscription_links(self, request, queryset) -> None:
        updated = queryset.update(subscription_counter=F("subscription_counter") + 1)
        self.message_user(
            request, f"Reset subscription links for {updated} account(s)."
        )

    @admin.action(description="Sync sing-box node config now")
    def sync_node_now(self, request, queryset) -> None:
        del queryset
        self._trigger_node_sync(request)


admin.site.register(User, UserAdmin)
admin.site.site_header = "Service administration"
admin.site.site_title = "Service administration"
