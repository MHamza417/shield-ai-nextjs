"""Django's tested password flows with a JSON view, rendered by Next.js."""
from django.contrib.auth import views
from django.http import JsonResponse
from apps.dashboard.presentation import render
from apps.accounts.security import throttle


class JSONFormMixin:
    def render_to_response(self, context, **response_kwargs):
        context = {key: value for key, value in context.items() if key in {'form', 'validlink', 'title'}}
        return render(self.request, self.template_name, context, **response_kwargs)


class PasswordResetView(JSONFormMixin, views.PasswordResetView):
    subject_template_name = 'registration/password_reset_subject.txt'

    def post(self, request, *args, **kwargs):
        if not throttle('password-reset-ip:' + request.META.get('REMOTE_ADDR', ''), 5, 900):
            return JsonResponse({'error': 'Too many requests. Try again later.'}, status=429)
        return super().post(request, *args, **kwargs)


class PasswordResetDoneView(JSONFormMixin, views.PasswordResetDoneView):
    pass


class PasswordResetConfirmView(JSONFormMixin, views.PasswordResetConfirmView):
    pass


class PasswordResetCompleteView(JSONFormMixin, views.PasswordResetCompleteView):
    pass


class PasswordChangeView(JSONFormMixin, views.PasswordChangeView):
    def dispatch(self, request, *args, **kwargs):
        from django.shortcuts import redirect
        if request.user.is_authenticated and not request.session.get('mfa_verified'):
            return redirect('mfa_verify' if request.user.mfa_enabled else 'mfa_setup')
        return super().dispatch(request, *args, **kwargs)


class PasswordChangeDoneView(JSONFormMixin, views.PasswordChangeDoneView):
    pass
