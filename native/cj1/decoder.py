"""Bind a provider to the frozen CJ1 decoder's parse_int argument for one invocation."""
from contextlib import contextmanager
from contextvars import ContextVar
import json
from threading import Lock

from w1.wire import cj1
from .provider import selection


_active = ContextVar("cj1_integer_route", default=None)
_lock = Lock()
_users = 0


class _DecoderJSON:
    """Only the CJ1 module sees this view. Other consumers keep the stdlib module."""

    def loads(self, source, **options):
        route = _active.get()
        if route is not None and options.get("parse_int") is cj1.integer:
            options["parse_int"] = route.integer
        return json.loads(source, **options)

    def __getattr__(self, name):
        return getattr(json, name)


_view = _DecoderJSON()


@contextmanager
def configured_decoder(mode="bootstrap", *, log_path=None, version=1):
    """Run the existing decoder with a local provider. Nested scopes restore their caller."""
    global _users
    with selection(mode, reference=cj1.integer, log_path=log_path, version=version) as route:
        with _lock:
            if _users == 0:
                if cj1.json is not json:
                    raise RuntimeError("CJ1 decoder already has a different JSON binding")
                cj1.json = _view
            _users += 1
        token = _active.set(route)
        try:
            yield route
        finally:
            _active.reset(token)
            with _lock:
                _users -= 1
                if _users == 0:
                    cj1.json = json
