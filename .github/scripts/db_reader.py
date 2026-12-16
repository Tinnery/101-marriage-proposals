#!/usr/bin/env python3
"""Read-only, encrypted PostgreSQL table reader for 101-marriage-proposals.

Requests arrive through an authenticated GitHub issue event. The request body
contains a hybrid-encrypted query specification. Results are hybrid-encrypted
for a one-run recipient public key before being written to a public Actions
artifact. No business rows are written to logs or plaintext files.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import sys
import tempfile
from datetime import date, datetime, time
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import UUID

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
from psycopg import sql
from psycopg.rows import dict_row

# Reuse the already-tested Pro stunnel and secret parsing implementation.
from pro_infrastructure_probe import parse_infra_config, start_stunnel

SCHEMA_VERSION = "nooshare.db-read.result.v1"
REQUEST_SCHEMA_VERSION = "nooshare.db-read.request.v1"
ENVELOPE_SCHEMA_VERSION = "nooshare.db-read.envelope.v1"
AAD = b"nooshare-db-read:v1"
MAX_ROWS = 1000
MAX_OFFSET = 100_000
MAX_RESULT_BYTES = 4 * 1024 * 1024
MAX_FILTERS = 32
MAX_COLUMNS = 128
IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
SYSTEM_SCHEMAS = {"pg_catalog", "information_schema"}
ALLOWED_RELKINDS = {"r", "p", "m"}  # table, partitioned table, materialized view
ALLOWED_OPERATORS = {"eq": "=", "ne": "<>", "gt": ">", "gte": ">=", "lt": "<", "lte": "<="}


class RequestError(ValueError):
    """A safe, user-correctable request validation error."""


def _b64decode(value: str, field: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise RequestError(f"{field} is required")
    try:
        return base64.b64decode(value, validate=True)
    except Exception as exc:
        raise RequestError(f"{field} must be valid base64") from exc


def _validate_identifier(value: Any, field: str) -> str:
    if not isinstance(value, str) or not IDENTIFIER_RE.fullmatch(value):
        raise RequestError(f"{field} must be a PostgreSQL identifier")
    return value


def parse_issue_body(body: str) -> tuple[str, str]:
    """Return encrypted request and one-run result public key from issue JSON."""
    try:
        payload = json.loads(body or "")
    except json.JSONDecodeError as exc:
        raise RequestError("issue body must contain a JSON request envelope") from exc
    if not isinstance(payload, dict) or payload.get("schema_version") != REQUEST_SCHEMA_VERSION:
        raise RequestError("unsupported request schema")
    encrypted_request = payload.get("encrypted_request_b64")
    result_public_key_b64 = payload.get("result_public_key_b64")
    if not isinstance(encrypted_request, str) or not isinstance(result_public_key_b64, str):
        raise RequestError("encrypted request and result public key are required")
    if len(encrypted_request) > 90_000 or len(result_public_key_b64) > 12_000:
        raise RequestError("request envelope exceeds size limits")
    _b64decode(encrypted_request, "encrypted_request_b64")
    _b64decode(result_public_key_b64, "result_public_key_b64")
    return encrypted_request, result_public_key_b64


def encrypt_request_for_public_key(request: dict[str, Any], public_key_pem: bytes) -> str:
    """Client helper: encrypt a query specification for the Actions request secret."""
    try:
        public_key = load_pem_public_key(public_key_pem)
    except Exception as exc:
        raise RequestError("request public key is invalid") from exc
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 2048:
        raise RequestError("request public key must be RSA 2048-bit or stronger")
    validated = validate_query_spec(request)
    plaintext = json.dumps(validated, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    data_key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, AAD)
    wrapped_key = public_key.encrypt(
        data_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    envelope = {
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "wrapped_key_b64": base64.b64encode(wrapped_key).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
    }
    return base64.b64encode(json.dumps(envelope, separators=(",", ":")).encode("utf-8")).decode("ascii")


def load_request_private_key(private_key_value: str):
    """Load a raw PEM or a single-line Base64 encoding of the PEM private key."""
    normalized = private_key_value.lstrip("\ufeff").strip()
    if not normalized.startswith("-----BEGIN "):
        try:
            decoded = base64.b64decode(normalized, validate=True)
            normalized = decoded.decode("utf-8").lstrip("\ufeff").strip()
        except Exception as exc:
            raise RequestError(
                "DB_READER_REQUEST_PRIVATE_KEY must be a complete PEM private key or single-line Base64-encoded PEM"
            ) from exc
    normalized = normalized.replace("\r\n", "\n")
    try:
        private_key = load_pem_private_key(normalized.encode("utf-8"), password=None)
    except Exception as exc:
        raise RequestError(
            "DB_READER_REQUEST_PRIVATE_KEY is not a valid unencrypted PEM private key"
        ) from exc
    if not isinstance(private_key, rsa.RSAPrivateKey) or private_key.key_size < 2048:
        raise RequestError("request decryption key must be RSA 2048-bit or stronger")
    return private_key


def assert_request_private_key_matches_repository(private_key_pem: str) -> None:
    """Fail with a safe diagnostic if the Environment private key is not paired with the repo public key."""
    private_key = load_request_private_key(private_key_pem)
    try:
        public_key_path = Path(__file__).with_name("db_reader_request_public.pem")
        configured_public_key = load_pem_public_key(public_key_path.read_bytes())
    except Exception as exc:
        raise RequestError("repository request public key file is invalid") from exc
    if not isinstance(configured_public_key, rsa.RSAPublicKey):
        raise RequestError("repository request public key must use RSA")
    if configured_public_key.key_size < 2048:
        raise RequestError("repository request public key must be RSA 2048-bit or stronger")
    if private_key.public_key().public_numbers() != configured_public_key.public_numbers():
        raise RequestError("DB_READER_REQUEST_PRIVATE_KEY does not match repository request public key")


def decrypt_request(encrypted_request_b64: str, private_key_pem: str) -> dict[str, Any]:
    """Decrypt RSA-OAEP/AES-GCM hybrid request using the Actions secret key."""
    try:
        envelope = json.loads(_b64decode(encrypted_request_b64, "encrypted_request_b64"))
        if envelope.get("schema_version") != ENVELOPE_SCHEMA_VERSION:
            raise RequestError("unsupported encrypted request envelope")
        private_key = load_request_private_key(private_key_pem)
        wrapped_key = _b64decode(envelope["wrapped_key_b64"], "wrapped_key_b64")
        nonce = _b64decode(envelope["nonce_b64"], "nonce_b64")
        ciphertext = _b64decode(envelope["ciphertext_b64"], "ciphertext_b64")
        key = private_key.decrypt(
            wrapped_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, AAD)
        request = json.loads(plaintext)
    except RequestError:
        raise
    except Exception as exc:
        raise RequestError("request decryption or validation failed") from exc
    if not isinstance(request, dict):
        raise RequestError("decrypted query specification must be a JSON object")
    return validate_query_spec(request)


def validate_query_spec(spec: dict[str, Any]) -> dict[str, Any]:
    allowed = {"schema", "table", "columns", "filters", "order_by", "limit", "offset"}
    unknown = set(spec) - allowed
    if unknown:
        raise RequestError("query specification contains unsupported fields")

    schema = _validate_identifier(spec.get("schema"), "schema")
    table = _validate_identifier(spec.get("table"), "table")
    if schema in SYSTEM_SCHEMAS or schema.startswith("pg_toast") or schema.startswith("pg_temp"):
        raise RequestError("system schemas are not queryable")

    columns = spec.get("columns")
    if not isinstance(columns, list) or not columns or len(columns) > MAX_COLUMNS:
        raise RequestError(f"columns must contain between 1 and {MAX_COLUMNS} names")
    columns = [_validate_identifier(c, "column") for c in columns]
    if len(set(columns)) != len(columns):
        raise RequestError("columns must not contain duplicates")

    filters = spec.get("filters", [])
    if not isinstance(filters, list) or len(filters) > MAX_FILTERS:
        raise RequestError(f"filters must be a list of at most {MAX_FILTERS} items")
    normalized_filters = []
    for item in filters:
        if not isinstance(item, dict) or set(item) - {"column", "op", "value"}:
            raise RequestError("each filter must contain column, op, and optional value")
        column = _validate_identifier(item.get("column"), "filter column")
        op = item.get("op")
        if op in ALLOWED_OPERATORS:
            if "value" not in item:
                raise RequestError("comparison filters require a value")
            value = item["value"]
        elif op in {"in", "not_in"}:
            value = item.get("value")
            if not isinstance(value, list) or not value or len(value) > 100:
                raise RequestError("in/not_in filters require 1 to 100 values")
        elif op == "is_null":
            value = None
        else:
            raise RequestError("unsupported filter operator")
        normalized_filters.append({"column": column, "op": op, "value": value})

    order_by = spec.get("order_by", [])
    if not isinstance(order_by, list) or len(order_by) > 8:
        raise RequestError("order_by must contain at most 8 items")
    normalized_order = []
    for item in order_by:
        if not isinstance(item, dict) or set(item) - {"column", "direction"}:
            raise RequestError("each order_by item must contain column and direction")
        column = _validate_identifier(item.get("column"), "order_by column")
        direction = str(item.get("direction", "asc")).lower()
        if direction not in {"asc", "desc"}:
            raise RequestError("order_by direction must be asc or desc")
        normalized_order.append({"column": column, "direction": direction})

    limit = spec.get("limit", 200)
    offset = spec.get("offset", 0)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_ROWS:
        raise RequestError(f"limit must be an integer from 1 to {MAX_ROWS}")
    if isinstance(offset, bool) or not isinstance(offset, int) or not 0 <= offset <= MAX_OFFSET:
        raise RequestError(f"offset must be an integer from 0 to {MAX_OFFSET}")

    return {
        "schema": schema, "table": table, "columns": columns,
        "filters": normalized_filters, "order_by": normalized_order,
        "limit": limit, "offset": offset,
    }


def _build_select(spec: dict[str, Any], available_columns: set[str], primary_key: list[str]):
    """Build a parameterized SELECT; identifiers are quoted, values are bound."""
    for column in spec["columns"]:
        if column not in available_columns:
            raise RequestError("requested column does not exist on selected relation")
    for item in spec["filters"]:
        if item["column"] not in available_columns:
            raise RequestError("filter column does not exist on selected relation")
    for item in spec["order_by"]:
        if item["column"] not in available_columns:
            raise RequestError("order_by column does not exist on selected relation")

    query = sql.SQL("SELECT {columns} FROM {relation}").format(
        columns=sql.SQL(", ").join(sql.Identifier(c) for c in spec["columns"]),
        relation=sql.Identifier(spec["schema"], spec["table"]),
    )
    params: list[Any] = []
    clauses = []
    for item in spec["filters"]:
        col = sql.Identifier(item["column"])
        op = item["op"]
        if op == "is_null":
            clauses.append(sql.SQL("{} IS NULL").format(col))
        elif op in ALLOWED_OPERATORS:
            clauses.append(sql.SQL("{} {} %s").format(col, sql.SQL(ALLOWED_OPERATORS[op])))
            params.append(item["value"])
        else:
            placeholders = sql.SQL(", ").join(sql.Placeholder() for _ in item["value"])
            operator = "NOT IN" if op == "not_in" else "IN"
            clauses.append(sql.SQL("{} {} ({})").format(col, sql.SQL(operator), placeholders))
            params.extend(item["value"])

    if clauses:
        query += sql.SQL(" WHERE ") + sql.SQL(" AND ").join(clauses)

    order = spec["order_by"]
    if not order and primary_key:
        order = [{"column": c, "direction": "asc"} for c in primary_key]
    if not order and spec["offset"] > 0:
        raise RequestError("offset pagination requires order_by or a primary key")
    if order:
        order_expr = []
        for item in order:
            direction = sql.SQL("ASC" if item["direction"] == "asc" else "DESC")
            order_expr.append(sql.SQL("{} {}").format(sql.Identifier(item["column"]), direction))
        query += sql.SQL(" ORDER BY ") + sql.SQL(", ").join(order_expr)

    query += sql.SQL(" LIMIT %s OFFSET %s")
    params.extend([spec["limit"], spec["offset"]])
    return query, params


READONLY_ROLE_FACTS_SQL = """\
SELECT
    r.rolsuper AS is_superuser,
    r.rolcreatedb AS can_create_database,
    r.rolcreaterole AS can_create_role,
    r.rolreplication AS can_replicate,
    r.rolbypassrls AS can_bypass_rls,
    d.datdba = r.oid AS owns_database,
    has_database_privilege(r.oid, d.oid, 'CREATE') AS can_create_in_database,
    has_database_privilege(r.oid, d.oid, 'TEMP') AS can_create_temp_objects,
    EXISTS (
        SELECT 1
        FROM pg_catalog.pg_namespace n
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_toast%'
          AND n.nspname NOT LIKE 'pg_temp_%'
          AND (
              n.nspowner = r.oid
              OR pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE')
          )
    ) AS can_create_schema_objects,
    EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_toast%'
          AND n.nspname NOT LIKE 'pg_temp_%'
          AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND (
              c.relowner = r.oid
              OR pg_catalog.has_table_privilege(r.oid, c.oid, 'INSERT')
              OR pg_catalog.has_table_privilege(r.oid, c.oid, 'UPDATE')
              OR pg_catalog.has_table_privilege(r.oid, c.oid, 'DELETE')
              OR pg_catalog.has_table_privilege(r.oid, c.oid, 'TRUNCATE')
              OR pg_catalog.has_table_privilege(r.oid, c.oid, 'REFERENCES')
              OR pg_catalog.has_table_privilege(r.oid, c.oid, 'TRIGGER')
          )
    ) AS can_write_table_data,
    EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_toast%'
          AND n.nspname NOT LIKE 'pg_temp_%'
          AND c.relkind = 'S'
          AND (
              c.relowner = r.oid
              OR pg_catalog.has_sequence_privilege(r.oid, c.oid, 'USAGE')
              OR pg_catalog.has_sequence_privilege(r.oid, c.oid, 'UPDATE')
          )
    ) AS can_write_sequence_data,
    EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles w
        WHERE w.rolname IN ('pg_write_all_data', 'pg_execute_server_program', 'pg_write_server_files')
          AND pg_catalog.pg_has_role(r.oid, w.oid, 'MEMBER')
    ) AS member_of_privileged_write_role
FROM pg_catalog.pg_roles r
JOIN pg_catalog.pg_database d ON d.datname = current_database()
WHERE r.rolname = current_user
"""


SEQUENCE_PRIVILEGE_DETAILS_SQL = """\\
SELECT
    n.nspname AS schema_name,
    c.relname AS sequence_name,
    pg_catalog.pg_get_userbyid(c.relowner) AS owner,
    pg_catalog.has_sequence_privilege(r.oid, c.oid, 'USAGE') AS has_usage,
    pg_catalog.has_sequence_privilege(r.oid, c.oid, 'UPDATE') AS has_update,
    c.relacl::text AS raw_acl
FROM pg_catalog.pg_roles r
JOIN pg_catalog.pg_class c ON c.relkind = 'S'
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE r.rolname = current_user
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg_toast%'
  AND n.nspname NOT LIKE 'pg_temp_%'
  AND (
      c.relowner = r.oid
      OR pg_catalog.has_sequence_privilege(r.oid, c.oid, 'USAGE')
      OR pg_catalog.has_sequence_privilege(r.oid, c.oid, 'UPDATE')
  )
ORDER BY n.nspname, c.relname
LIMIT 500
"""





def _fetch_catalog_rows(conn, statement: str, diagnostic_name: str) -> list[dict[str, Any]]:
    """Run a catalog-only statement and expose only a safe PostgreSQL syntax diagnostic."""
    try:
        return conn.execute(statement).fetchall()
    except Exception as exc:
        if getattr(exc, "sqlstate", None) == "42601":
            diag = getattr(exc, "diag", None)
            primary = getattr(diag, "message_primary", None) or "syntax error"
            position = getattr(diag, "statement_position", None) or "unknown"
            raise RequestError(
                f"{diagnostic_name} rejected by PostgreSQL parser: "
                f"SQLSTATE=42601; {primary}; position={position}"
            ) from exc
        raise
def read_sequence_privilege_details(conn) -> dict[str, Any]:
    """Return bounded sequence ACL metadata for the current login only."""
    with conn.transaction():
        conn.execute("SET TRANSACTION READ ONLY")
        conn.execute("SET LOCAL statement_timeout = '10s'")
        rows = _fetch_catalog_rows(
            conn, SEQUENCE_PRIVILEGE_DETAILS_SQL, "sequence ACL catalog query"
        )
        membership_rows = _fetch_catalog_rows(
            conn,
            """SELECT member_role.rolname AS role_name
               FROM pg_catalog.pg_roles login_role
               JOIN pg_catalog.pg_roles member_role
                 ON member_role.oid <> login_role.oid
               WHERE login_role.rolname = current_user
                 AND pg_catalog.pg_has_role(login_role.oid, member_role.oid, 'USAGE')
               ORDER BY member_role.rolname
               LIMIT 100""",
            "role membership catalog query",
        )
    return {
        "sequences": [
            {
                "schema": row["schema_name"],
                "sequence": row["sequence_name"],
                "owner": row["owner"],
                "has_usage": bool(row["has_usage"]),
                "has_update": bool(row["has_update"]),
                "raw_acl": row["raw_acl"],
            }
            for row in rows
        ],
        "inherited_roles": [row["role_name"] for row in membership_rows],
    }


FORBIDDEN_READER_ROLE_FLAGS = (
    "is_superuser",
    "can_create_database",
    "can_create_role",
    "can_replicate",
    "can_bypass_rls",
    "owns_database",
    "can_create_in_database",
    "can_create_temp_objects",
    "can_create_schema_objects",
    "can_write_table_data",
    "can_write_sequence_data",
    "member_of_privileged_write_role",
)


def validate_readonly_role_facts(facts: dict[str, Any] | None) -> None:
    """Fail closed unless the configured PROPOSAL login is a read-only role."""
    if not facts:
        raise RequestError("could not verify database role privileges")
    elevated = [name for name in FORBIDDEN_READER_ROLE_FLAGS if bool(facts.get(name))]
    if elevated:
        # These are permission-category identifiers only; never include connection
        # values, object names, SQL text, or database rows in the diagnostic.
        raise RequestError(
            "configured PROPOSAL database role is not least-privilege read-only; "
            f"blocking_flags={','.join(elevated)}"
        )


def assert_readonly_role(conn) -> None:
    """Check that the configured login has no database write or privilege grants."""
    with conn.transaction():
        conn.execute("SET TRANSACTION READ ONLY")
        conn.execute("SET LOCAL statement_timeout = '10s'")
        facts = conn.execute(READONLY_ROLE_FACTS_SQL).fetchone()
    validate_readonly_role_facts(dict(facts) if facts else None)


def _relation_metadata(conn, schema: str, table: str):
    relation = conn.execute(
        """SELECT c.oid, c.relkind
           FROM pg_catalog.pg_class c
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = %s AND c.relname = %s""",
        (schema, table),
    ).fetchone()
    if relation is None:
        raise RequestError("selected relation does not exist")
    if relation["relkind"] not in ALLOWED_RELKINDS:
        raise RequestError("selected relation is not a table or materialized view")
    permitted = conn.execute(
        "SELECT pg_catalog.has_table_privilege(current_user, %s::oid, 'SELECT') AS permitted",
        (relation["oid"],),
    ).fetchone()["permitted"]
    if not permitted:
        raise RequestError("database role does not have SELECT permission")

    column_rows = conn.execute(
        """SELECT a.attname AS column_name
           FROM pg_catalog.pg_attribute a
           WHERE a.attrelid = %s AND a.attnum > 0 AND NOT a.attisdropped
           ORDER BY a.attnum""",
        (relation["oid"],),
    ).fetchall()
    columns = {r["column_name"] for r in column_rows}
    pk_rows = conn.execute(
        """SELECT a.attname AS column_name
           FROM pg_catalog.pg_index i
           CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord)
           JOIN pg_catalog.pg_attribute a
             ON a.attrelid = i.indrelid AND a.attnum = k.attnum
           WHERE i.indrelid = %s AND i.indisprimary AND k.ord <= i.indnkeyatts
           ORDER BY k.ord""",
        (relation["oid"],),
    ).fetchall()
    primary_key = [r["column_name"] for r in pk_rows]
    return columns, primary_key


def read_table(conn, spec: dict[str, Any]) -> dict[str, Any]:
    """Read a bounded page in a single explicit read-only transaction."""
    with conn.transaction():
        conn.execute("SET TRANSACTION READ ONLY")
        conn.execute("SET LOCAL statement_timeout = '15s'")
        conn.execute("SET LOCAL lock_timeout = '3s'")
        conn.execute("SET LOCAL idle_in_transaction_session_timeout = '30s'")
        available_columns, primary_key = _relation_metadata(conn, spec["schema"], spec["table"])
        statement, parameters = _build_select(spec, available_columns, primary_key)
        rows = conn.execute(statement, parameters).fetchall()
        normalized_rows = [{k: _json_value(v) for k, v in row.items()} for row in rows]
    result = {
        "schema_version": SCHEMA_VERSION,
        "query": spec,
        "row_count": len(normalized_rows),
        "rows": normalized_rows,
    }
    encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_RESULT_BYTES:
        raise RequestError("query result exceeds the 4 MiB output limit; reduce columns or limit")
    return result


def _json_value(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (date, datetime, time)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, bytes):
        return {"__bytes_base64__": base64.b64encode(value).decode("ascii")}
    if isinstance(value, dict):
        return {str(k): _json_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_value(v) for v in value]
    raise RequestError("query returned an unsupported data type")


def _public_key_from_b64(public_key_b64: str):
    public_key_pem = _b64decode(public_key_b64, "result_public_key_b64")
    try:
        key = load_pem_public_key(public_key_pem)
    except Exception as exc:
        raise RequestError("result public key is invalid") from exc
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise RequestError("result public key must be RSA 2048-bit or stronger")
    return key


def encrypt_result(result: dict[str, Any], result_public_key_b64: str) -> bytes:
    """Encrypt JSON with AES-256-GCM and wrap the key with recipient RSA-OAEP."""
    public_key = _public_key_from_b64(result_public_key_b64)
    plaintext = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(plaintext) > MAX_RESULT_BYTES:
        raise RequestError("query result exceeds the 4 MiB output limit")
    data_key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, AAD)
    wrapped_key = public_key.encrypt(
        data_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    envelope = {
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "algorithm": "RSA-OAEP-SHA256+AES-256-GCM",
        "wrapped_key_b64": base64.b64encode(wrapped_key).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
    }
    return json.dumps(envelope, separators=(",", ":")).encode("utf-8")


def _write_encrypted_output(result: dict[str, Any], public_key_b64: str, output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    encrypted = encrypt_result(result, public_key_b64)
    encrypted_path = output_dir / "result.json.enc"
    encrypted_path.write_bytes(encrypted)
    manifest = {
        "schema_version": "nooshare.db-read.artifact.v1",
        "encrypted_file": encrypted_path.name,
        "encrypted_size_bytes": len(encrypted),
        "sha256": hashlib.sha256(encrypted).hexdigest(),
    }
    (output_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def run() -> int:
    """GitHub Actions entry point. Prints status only, never business data."""
    try:
        event_path = os.environ.get("GITHUB_EVENT_PATH")
        if not event_path:
            raise RequestError("GitHub event payload is unavailable")
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
        issue = event.get("issue") or {}
        if issue.get("user", {}).get("login") != "Tinnery":
            raise RequestError("request author is not authorized")
        if not str(issue.get("title", "")).startswith("[db-read]"):
            raise RequestError("issue is not a database read request")
        encrypted_request, result_public_key_b64 = parse_issue_body(issue.get("body") or "")
        request_private_key = os.environ.get("DB_READER_REQUEST_PRIVATE_KEY", "")
        if not request_private_key:
            raise RequestError("database read request key secret is not configured")
        assert_request_private_key_matches_repository(request_private_key)
        spec = decrypt_request(encrypted_request, request_private_key)

        raw_config = os.environ.get("PROPOSAL", "")
        if not raw_config:
            raise RequestError("existing PROPOSAL database connection secret is not configured")
        config = parse_infra_config(raw_config)

        with tempfile.TemporaryDirectory(prefix="101-db-reader-") as temp_dir:
            stunnel = start_stunnel(config, Path(temp_dir))
            try:
                import psycopg
                conn = psycopg.connect(
                    host="127.0.0.1", port=15432,
                    dbname=config["pg_db"], user=config["pg_user"],
                    password=config["pg_password"], connect_timeout=10,
                    autocommit=True, row_factory=dict_row,
                    options="-c default_transaction_read_only=on",
                )
                try:
                    # Check actual database-role privileges before reading any business relation.
                    try:
                        assert_readonly_role(conn)
                    except RequestError as role_error:
                        if "can_write_sequence_data" in str(role_error):
                            details = read_sequence_privilege_details(conn)
                            raise RequestError(
                                f"{role_error}; sequence_details="
                                f"{json.dumps(details, ensure_ascii=False, separators=(',', ':'))}"
                            ) from role_error
                        raise
                    result = read_table(conn, spec)
                finally:
                    conn.close()
            finally:
                stunnel.terminate()
                try:
                    stunnel.wait(timeout=5)
                except Exception:
                    stunnel.kill()

        output_dir = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir())) / "pro-db-read"
        _write_encrypted_output(result, result_public_key_b64, output_dir)
        print("Encrypted database query artifact created successfully.")
        return 0
    except RequestError as exc:
        print(f"DB_READ_REQUEST_ERROR: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        # Exception messages may contain SQL values or connection information.
        print(f"DB_READ_ERROR: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(run())
