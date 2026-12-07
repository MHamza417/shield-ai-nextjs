import uuid


class RequestMetadataMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.request_id = str(uuid.uuid4())
        response = self.get_response(request)
        response["X-Request-ID"] = request.request_id
        response["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )
        response["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.user.is_authenticated:
            response["Cache-Control"] = "no-store, private"
        return response


class UIBoundaryMiddleware:
    """Stable JSON redirect contract, including responses from auth/CSRF middleware."""
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        from django.conf import settings
        from django.http import JsonResponse
        import ipaddress
        remote = request.META.get('REMOTE_ADDR', '')
        try:
            trusted = any(ipaddress.ip_address(remote) in ipaddress.ip_network(net)
                          for net in settings.TRUSTED_PROXY_CIDRS)
            if trusted and request.META.get('HTTP_X_REAL_IP'):
                request.META['REMOTE_ADDR'] = str(ipaddress.ip_address(request.META['HTTP_X_REAL_IP']))
        except ValueError:
            pass
        response = self.get_response(request)
        if request.headers.get('X-Shield-UI') == '1':
            location = response.get('Location')
            if location and 300 <= response.status_code < 400:
                if not location.startswith('/') or location.startswith('//') or '\\' in location:
                    location = '/accounts/login/'
                result = JsonResponse({'redirect': location})
                result.cookies = response.cookies
                response = result
            elif response.status_code >= 400 and not response.get('Content-Type', '').startswith('application/json'):
                result = JsonResponse({'error': 'The request could not be completed.'}, status=response.status_code)
                result.cookies = response.cookies
                response = result
            response['Cache-Control'] = 'no-store, private'
        return response


class UIRateLimitMiddleware:
    """Shared-cache request budget for the browser API, in addition to auth limits."""
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.path.startswith(('/api/', '/healthz', '/readyz', '/hooks/')):
            return self.get_response(request)
        from apps.accounts.security import throttle
        from django.http import JsonResponse
        identity = str(request.user.pk) if request.user.is_authenticated else request.META.get('REMOTE_ADDR', '')
        write = request.method not in {'GET', 'HEAD', 'OPTIONS'}
        try:
            allowed = throttle('ui:' + ('write:' if write else 'read:') + identity, 60 if write else 180, 60)
        except Exception:
            return JsonResponse({'error': 'Security service temporarily unavailable.'}, status=503)
        if not allowed:
            response = JsonResponse({'error': 'Too many requests. Wait one minute and retry.'}, status=429)
            response['Retry-After'] = '60'
            return response
        return self.get_response(request)
