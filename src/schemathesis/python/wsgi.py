from __future__ import annotations

from typing import TYPE_CHECKING, Any, cast

from schemathesis.core.app_output import inside_application
from schemathesis.core.loaders import prepare_request_kwargs, raise_for_status
from schemathesis.python import django

if TYPE_CHECKING:
    from _typeshed.wsgi import WSGIApplication
    from werkzeug import Client
    from werkzeug.test import TestResponse

# `Host` header the test client sends, unless the request overrides it.
HOST = "localhost"


def get_client(app: object, *, use_cookies: bool = True) -> Client:
    from werkzeug import Client

    return Client(cast("WSGIApplication", app), use_cookies=use_cookies)


def request_schema(client: Client, method: str, path: str, **kwargs: Any) -> TestResponse:
    """Load a schema from the application, following redirects within its host."""
    prepare_request_kwargs(kwargs)
    kwargs.setdefault("follow_redirects", True)
    with inside_application():
        response = client.open(path, method=method, **kwargs)
    with django.explain_disallowed_host(client.application, host=HOST):
        return raise_for_status(response)
