from django.core.exceptions import ValidationError as DjangoValidationError
from rest_framework.views import exception_handler as default_handler
from rest_framework.response import Response
from shield_domain.workflow import PolicyError
from integrations.base import ConnectorError


def exception_handler(exc, context):
    if isinstance(exc, (DjangoValidationError, PolicyError)):
        return Response(
            {"detail": exc.messages if isinstance(exc, DjangoValidationError) else str(exc)}, status=400
        )
    if isinstance(exc, ConnectorError):
        return Response({"detail": str(exc)}, status=503)
    response = default_handler(exc, context)
    if response is not None:
        return response
    return Response(
        {
            "detail": "The request could not be completed.",
            "request_id": getattr(context.get("request"), "request_id", None),
        },
        status=500,
    )
