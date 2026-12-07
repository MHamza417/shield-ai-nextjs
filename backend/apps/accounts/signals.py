from django.db.models.signals import pre_save
from django.dispatch import receiver
from django.contrib.sessions.models import Session
from django.utils import timezone
from .models import User, APIToken, DeviceSession


@receiver(pre_save, sender=User)
def invalidate_access_on_credential_change(sender, instance, **kwargs):
    if instance._state.adding:
        return
    previous = User.objects.filter(pk=instance.pk).values("password", "is_active").first()
    if previous and (
        previous["password"] != instance.password or (previous["is_active"] and not instance.is_active)
    ):
        APIToken.objects.filter(user=instance, revoked_at__isnull=True).update(revoked_at=timezone.now())
        devices = DeviceSession.objects.filter(user=instance, revoked_at__isnull=True)
        Session.objects.filter(session_key__in=devices.values("session_key")).delete()
        devices.update(revoked_at=timezone.now())
