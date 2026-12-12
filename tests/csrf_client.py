"""Supply genuine session-bound CSRF tokens to existing route regression tests.
Use a normal app.test_client() in tests that deliberately omit or corrupt tokens.
"""
from flask import session
from flask.testing import FlaskClient
from flask_wtf.csrf import generate_csrf
from werkzeug.datastructures import Headers
from werkzeug.test import EnvironBuilder
from werkzeug.wrappers import Request


class ValidCSRFClient(FlaskClient):
    def open(self, *args, **kwargs):
        first = args[0] if args else None
        if isinstance(first, dict):
            method = first.get("REQUEST_METHOD", "GET")
        elif isinstance(first, (EnvironBuilder, Request)):
            method = first.method
        else:
            method = kwargs.get("method", "GET")
        if method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
            # Generate a real token without a GET that would consume rate limits or views.
            with self.session_transaction() as saved:
                with self.application.test_request_context():
                    if "csrf_token" in saved:
                        session["csrf_token"] = saved["csrf_token"]
                    token = generate_csrf()
                    saved["csrf_token"] = session["csrf_token"]
            if isinstance(first, dict):
                first = dict(first)
                first["HTTP_X_CSRFTOKEN"] = token
                args = (first, *args[1:])
            elif isinstance(first, EnvironBuilder):
                first.headers["X-CSRFToken"] = token
            elif isinstance(first, Request):
                first.environ["HTTP_X_CSRFTOKEN"] = token
            else:
                headers = Headers(kwargs.get("headers"))
                headers["X-CSRFToken"] = token
                kwargs["headers"] = headers
        return super().open(*args, **kwargs)


def csrf_client(app):
    return ValidCSRFClient(app, app.response_class, use_cookies=True)
