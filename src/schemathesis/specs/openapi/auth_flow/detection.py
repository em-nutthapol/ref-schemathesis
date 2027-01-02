from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from schemathesis import auths
from schemathesis.core.jsonschema.bundler import BUNDLE_STORAGE_KEY
from schemathesis.core.jsonschema.types import declares_type
from schemathesis.core.result import Ok
from schemathesis.specs.openapi.adapter.security import get_security_scheme_names, is_deprecated_scheme
from schemathesis.specs.openapi.auth_flow.models import AuthFlowSpec
from schemathesis.specs.openapi.auth_flow.vocabulary import is_credential, is_secret
from schemathesis.specs.openapi.converter import follow_bundled_reference, iter_applied_schemas

if TYPE_CHECKING:
    from schemathesis.core.jsonschema.types import JsonSchema
    from schemathesis.specs.openapi.schemas import APIOperation, OpenApiSchema


REGISTER_SEGMENT_RE = re.compile(r"register|signup|sign[_-]?up|users?|account|create[_-]?(account|user)", re.IGNORECASE)
LOGIN_SEGMENT_RE = re.compile(r"login|signin|sign[_-]?in|auth|authenticate|token|session|oauth", re.IGNORECASE)
TOKEN_FIELD_RE = re.compile(
    r"^(access_?token|accessToken|jwt|bearer|id_?token|sessionToken|token|authToken)$",
    re.IGNORECASE,
)


@dataclass(slots=True, frozen=True)
class _Body:
    media_type: str
    credentials: frozenset[str]


def declared_fields(schema: JsonSchema | None) -> dict[str, list[Mapping[str, Any]]]:
    """Every field an object schema declares, with all schemas that apply to it."""
    if not isinstance(schema, dict):
        return {}
    bundle = schema.get(BUNDLE_STORAGE_KEY)
    return _fields_of(iter_applied_schemas(schema, bundle, follow_bundled_reference), bundle)


def _fields_of(
    schemas: Iterable[Mapping[str, Any]], bundle: Mapping[str, Any] | None
) -> dict[str, list[Mapping[str, Any]]]:
    fields: dict[str, list[Mapping[str, Any]]] = {}
    for schema in schemas:
        properties = schema.get("properties")
        if isinstance(properties, dict):
            for name, subschema in properties.items():
                applied = iter_applied_schemas(subschema, bundle, follow_bundled_reference)
                fields.setdefault(name, []).extend(applied)
    return fields


def _credential_body(operation: APIOperation) -> _Body | None:
    # Multi-media-type bodies repeat the same schema; inspect the first one with fields.
    for body in operation.body:
        fields = declared_fields(body.resolved_schema)
        if fields:
            names = frozenset(name for name in fields if is_credential(name))
            return _Body(media_type=body.media_type, credentials=names)
    return None


def _last_segment(path: str) -> str:
    # It names the action: `/auth/register` registers.
    return path.rstrip("/").rpartition("/")[2]


def _is_register(operation: APIOperation, body: _Body) -> bool:
    # Admin-area user management matches the sign-up vocabulary but needs admin auth.
    return (
        "/admin/" not in operation.path.lower()
        and REGISTER_SEGMENT_RE.fullmatch(_last_segment(operation.path)) is not None
        and any(True for _ in operation.responses.iter_successful_responses())
        and len(body.credentials) >= 2
    )


def _find_login(
    operations: list[tuple[APIOperation, _Body]], register_body: _Body
) -> tuple[APIOperation, _Body, frozenset[str]] | None:
    for operation, body in operations:
        if not LOGIN_SEGMENT_RE.fullmatch(_last_segment(operation.path)):
            continue
        overlap = body.credentials & register_body.credentials
        if len(overlap) >= 2 and any(is_secret(name) for name in overlap):
            return operation, body, overlap
    return None


def _find_token(
    schemas: Iterable[Mapping[str, Any]], bundle: Mapping[str, Any] | None, seen: set[int], prefix: str = ""
) -> str | None:
    # Recursive response types would otherwise be walked forever.
    unseen = [schema for schema in schemas if id(schema) not in seen]
    seen.update(map(id, unseen))
    for name, subschemas in _fields_of(unseen, bundle).items():
        pointer = f"{prefix}/{name}"
        if TOKEN_FIELD_RE.match(name) and any(declares_type(subschema, "string") for subschema in subschemas):
            return pointer
        found = _find_token(subschemas, bundle, seen, pointer)
        if found is not None:
            return found
    return None


def _token_pointer(login: APIOperation) -> str | None:
    for response in login.responses.iter_successful_responses():
        schema = response.get_schema().schema
        if isinstance(schema, dict):
            bundle = schema.get(BUNDLE_STORAGE_KEY)
            found = _find_token(iter_applied_schemas(schema, bundle, follow_bundled_reference), bundle, set())
            if found is not None:
                return found
    return None


def _target_scheme(schema: OpenApiSchema, login: APIOperation) -> str | None:
    available = schema.security.security_definitions
    candidates = [
        name for name in get_security_scheme_names(schema.raw_schema, login.definition.raw) if name in available
    ]
    # Login operations produce the token rather than consume it, so they rarely declare the target scheme.
    if not candidates:
        candidates = list(available)
    candidates = [name for name in candidates if not is_deprecated_scheme(available[name])] or candidates
    bearer = [
        name
        for name in candidates
        if available[name].get("type") == "http" and available[name].get("scheme", "").lower() == "bearer"
    ]
    apikey = [name for name in candidates if available[name].get("type") == "apiKey"]
    target = bearer or apikey
    return target[0] if target else None


def detect_auth_flow(schema: OpenApiSchema) -> AuthFlowSpec | None:
    """A sign-up operation, a login operation sharing its credentials, and where the login returns a token."""
    operations = []
    for result in schema.get_all_operations():
        if isinstance(result, Ok):
            operation = result.ok()
            # Sign-up and login requests carry no path parameters.
            if "{" in operation.path:
                continue
            body = _credential_body(operation)
            if operation.method.lower() == "post" and body is not None:
                operations.append((operation, body))
    for register, register_body in operations:
        if not _is_register(register, register_body):
            continue
        found = _find_login(operations, register_body)
        if found is None:
            continue
        login, login_body, credentials = found
        pointer = _token_pointer(login)
        if pointer is None:
            continue
        target = _target_scheme(schema, login)
        if target is None:
            continue
        return AuthFlowSpec(
            register_operation=register.label,
            login_operation=login.label,
            login_path=login.path,
            login_media_type=login_body.media_type,
            credentials=tuple(sorted(credentials)),
            token_pointer=pointer,
            target_scheme=target,
        )
    return None


def has_provided_auth(schema: OpenApiSchema, scheme: str) -> bool:
    """Whether the user already authenticates requests, so a sign-up flow is not needed."""
    config = schema.config
    if config.auth.all_openapi_schemes or config.auth_for() is not None:
        return True
    if auths.GLOBAL_AUTH_STORAGE.is_defined or schema.auth.is_defined:
        return True
    header = schema.security.security_definitions.get(scheme, {}).get("name", "Authorization")
    return any(name.lower() in ("authorization", str(header).lower()) for name in config.headers_for())
