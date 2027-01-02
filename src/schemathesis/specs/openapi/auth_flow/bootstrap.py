from __future__ import annotations

import re
import secrets
import string
from dataclasses import dataclass
from typing import TYPE_CHECKING, cast

from schemathesis.config import DynamicTokenAuthConfig
from schemathesis.core.errors import InvalidSchema
from schemathesis.core.jsonschema import (
    passes_validator,
    resolve_ref_keeping_bundle,
    try_make_validator,
)
from schemathesis.core.jsonschema.types import declares_type
from schemathesis.core.media_types import is_json
from schemathesis.core.parameters import ParameterLocation
from schemathesis.specs.openapi.auth_flow.detection import declared_fields, has_provided_auth
from schemathesis.specs.openapi.auth_flow.models import AuthFlowSpec
from schemathesis.specs.openapi.auth_flow.vocabulary import is_email, is_secret, privileged_value
from schemathesis.specs.openapi.auths import SignUpRequest
from schemathesis.specs.openapi.stateful.dependencies.resources import allowed_values

if TYPE_CHECKING:
    from schemathesis.core.jsonschema.types import JsonSchemaObject, JsonValue
    from schemathesis.schemas import APIOperation
    from schemathesis.specs.openapi.schemas import OpenApiSchema


@dataclass(slots=True)
class OpenApiAuthFlow:
    """Sign-up and login flow declared by an Open API schema."""

    schema: OpenApiSchema
    spec: AuthFlowSpec

    def is_auth_provided(self) -> bool:
        return has_provided_auth(self.schema, self.spec.target_scheme)

    def config_lines(self) -> list[str]:
        spec = self.spec
        payload = ", ".join(
            f'{name} = "${{LOGIN_{re.sub("[^A-Za-z0-9]", "_", name).upper()}}}"' for name in spec.credentials
        )
        lines = [
            f"[auth.dynamic.openapi.{spec.target_scheme}]",
            f'path = "{spec.login_path}"',
            f"payload = {{ {payload} }}",
        ]
        if not is_json(spec.login_media_type):
            lines.append(f'payload_content_type = "{spec.login_media_type}"')
        lines.append(f'extract_selector = "{spec.token_pointer}"')
        return lines

    def sign_up_body(self, operation: APIOperation) -> tuple[dict[str, JsonValue], str] | None:
        # Servers reject blank profile fields, or issue unusable sessions without optional ones such as a role.
        from hypothesis.errors import InvalidArgument, Unsatisfiable

        from schemathesis.generation.hypothesis.examples import generate_one
        from schemathesis.specs.openapi._hypothesis import make_positive_strategy

        # Use the body the flow came from: the first one that declares fields.
        body = next(body for body in operation.body if declared_fields(body.resolved_schema))
        schema = resolve_ref_keeping_bundle(cast("JsonSchemaObject", body.optimized_schema))
        fields = declared_fields(schema)
        properties = dict(schema.get("properties", {}))
        for name, subschemas in fields.items():
            if any(declares_type(subschema, "string") for subschema in subschemas):
                properties[name] = {"allOf": [properties.get(name, {}), {"minLength": 1}]}
        strategy = make_positive_strategy(
            {**schema, "type": "object", "required": list(fields), "properties": properties},
            operation.label,
            ParameterLocation.BODY,
            body.media_type,
            operation.schema.config.generation_for(operation=operation, phase="fuzzing"),
            operation.schema.adapter.jsonschema_validator_cls,
            name_to_uri=body.name_to_uri,
        )
        try:
            value = cast("dict[str, JsonValue]", generate_one(strategy))
        except (Unsatisfiable, InvalidArgument, InvalidSchema):
            return None
        # Accounts with an ordinary role get only part of the API, so take the most privileged one available.
        for name, subschemas in fields.items():
            values = allowed_values({"allOf": subschemas}, None, ref_siblings_apply=True)
            privileged = privileged_value(values or [])
            if privileged is not None:
                value[name] = cast("JsonValue", privileged)
        # Servers often enforce password and email rules the schema omits; realistic values pass them.
        with_credentials = {**value, **{name: _generate_credential(name) for name in self.spec.credentials}}
        validator = try_make_validator(schema, operation.schema.adapter.jsonschema_validator_cls)
        return (with_credentials if passes_validator(with_credentials, validator) else value), body.media_type

    def use_signed_up_account(
        self, sign_up_body: dict[str, JsonValue], sign_up_media_type: str, credentials: dict[str, JsonValue], token: str
    ) -> None:
        spec = self.spec
        schema = self.schema
        register = schema.find_operation_by_label(spec.register_operation)
        assert register is not None
        schema.bootstrapped_credentials = {spec.login_operation: credentials}
        config = DynamicTokenAuthConfig(
            path=spec.login_path,
            payload=credentials,
            payload_content_type=spec.login_media_type,
            extract_selector=spec.token_pointer,
        )
        schema.bootstrapped_auth = {spec.target_scheme: config}
        schema.security.use_signed_up_account(
            spec.target_scheme,
            config,
            SignUpRequest(path=register.path, payload=sign_up_body, payload_content_type=sign_up_media_type),
            token,
        )
        # Statuses that trigger a new login were computed before the sign-up.
        schema.__dict__.pop("reauth_retry_statuses", None)


def _generate_credential(name: str) -> str:
    alphabet = string.ascii_letters + string.digits
    if is_secret(name):
        return secrets.choice(string.ascii_uppercase) + "".join(secrets.choice(alphabet) for _ in range(14)) + "!1"
    if is_email(name):
        return f"{secrets.token_hex(6)}@{secrets.token_hex(4)}.test"
    return "".join(secrets.choice(alphabet) for _ in range(12))
