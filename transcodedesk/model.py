"""Validate command data before it reaches SQLite arithmetic or identity checks."""
import hashlib
import json


class Refusal(Exception):
    def __init__(self, code, **details):
        super().__init__(code)
        self.record = {"decision": code, **details}


def check(condition, code, **details):
    if not condition:
        raise Refusal(code, **details)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(",", ":"))


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def fields(data, required, optional=()):
    check(isinstance(data, dict), "invalid_object")
    missing = sorted(set(required) - data.keys())
    extra = sorted(data.keys() - set(required) - set(optional))
    check(not missing and not extra, "invalid_fields", missing=missing, extra=extra)


def text(value, name, limit=96):
    check(isinstance(value, str) and 0 < len(value) <= limit and value == value.strip()
          and not any(ord(char) < 32 or 0xD800 <= ord(char) <= 0xDFFF for char in value),
          "invalid_text", field=name)
    return value


def integer(value, name, low=0, high=10**12):
    check(type(value) is int and low <= value <= high, "invalid_integer", field=name)
    return value


def choice(value, name, alternatives):
    check(isinstance(value, str) and value in alternatives, "invalid_choice", field=name, allowed=list(alternatives))
    return value


def items(value, name, maximum=100):
    check(isinstance(value, list) and len(value) <= maximum, "invalid_list", field=name)
    return value


def ids(value, name):
    entries = [text(entry, name) for entry in items(value, name)]
    check(len(entries) == len(set(entries)), "duplicate_values", field=name)
    return entries


def row(db, sql, args=(), missing="not_found"):
    result = db.execute(sql, args).fetchone()
    check(result is not None, missing)
    return result
