"""NoSQL Document Database Layer.

Provides two interchangeable document-store backends with a MongoDB-style API:
1. EmbeddedNoSQLDatabase (default, zero external dependencies):
   - Stores named collections of schema-free JSON documents in a single atomic file.
   - Uses 24-character hex `_id` values (compatible with MongoDB ObjectId style).
   - Supports `$eq`, `$ne`, `$gt`, `$gte`, `$lt`, `$lte`, `$in`, `$nin`, `$regex`,
     `$exists`, `$and`, `$or` query operators plus `$set`, `$unset`, `$inc` updates.
   - Thread-safe via `threading.RLock` and crash-safe via atomic temp-file `os.replace`.
2. MongoNoSQLDatabase (optional, when DB_BACKEND=mongodb and `pymongo` is installed):
   - Delegates directly to a live MongoDB server or MongoDB Atlas cluster.
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import os
import re
import secrets
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable, Iterable


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def generate_object_id() -> str:
    """Generate a 24-hex-character MongoDB-style document identifier."""
    return secrets.token_hex(12)


class DuplicateKeyError(Exception):
    """Raised when a document violates a unique index constraint."""


class InvalidQueryError(ValueError):
    """Raised when a query filter uses unsupported or unsafe constructs."""


FORBIDDEN_QUERY_KEYS = frozenset({"__proto__", "constructor", "prototype", "$where", "$expr", "$function", "$accumulator"})
ALLOWED_QUERY_OPERATORS = frozenset(
    {"$eq", "$ne", "$gt", "$gte", "$lt", "$lte", "$in", "$nin", "$regex", "$exists"}
)
ALLOWED_LOGICAL_OPERATORS = frozenset({"$and", "$or"})


def validate_query_filter(query: Any, depth: int = 0) -> dict[str, Any]:
    """Validate and sanitize a MongoDB-style query filter dictionary."""
    if query is None:
        return {}
    if not isinstance(query, dict):
        raise InvalidQueryError("Query filter must be a JSON object.")
    if depth > 6:
        raise InvalidQueryError("Query filter nesting depth exceeds limit.")

    cleaned: dict[str, Any] = {}
    for key, value in query.items():
        if not isinstance(key, str) or not key:
            raise InvalidQueryError("Query keys must be non-empty strings.")
        if key in FORBIDDEN_QUERY_KEYS:
            raise InvalidQueryError(f"Disallowed query key: {key}")
        if key in ALLOWED_LOGICAL_OPERATORS:
            if not isinstance(value, list) or len(value) > 20:
                raise InvalidQueryError(f"Operator {key} requires a list of up to 20 filters.")
            cleaned[key] = [validate_query_filter(item, depth + 1) for item in value]
            continue
        if key.startswith("$"):
            raise InvalidQueryError(f"Unsupported top-level operator: {key}")
        if isinstance(value, dict):
            op_dict: dict[str, Any] = {}
            for op, op_val in value.items():
                if op in FORBIDDEN_QUERY_KEYS or op not in ALLOWED_QUERY_OPERATORS:
                    raise InvalidQueryError(f"Unsupported query operator: {op}")
                if op in ("$in", "$nin") and not isinstance(op_val, list):
                    raise InvalidQueryError(f"Operator {op} requires a list.")
                if op == "$regex":
                    if not isinstance(op_val, str) or len(op_val) > 120:
                        raise InvalidQueryError("Operator $regex requires a string up to 120 chars.")
                    try:
                        re.compile(op_val, re.IGNORECASE)
                    except re.error as exc:
                        raise InvalidQueryError(f"Invalid regex pattern: {exc}") from exc
                op_dict[op] = copy.deepcopy(op_val)
            cleaned[key] = op_dict
        else:
            cleaned[key] = copy.deepcopy(value)
    return cleaned


def _get_field(doc: dict[str, Any], path: str) -> tuple[bool, Any]:
    """Retrieve a possibly nested dot-notation field from a document."""
    current: Any = doc
    for part in path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return False, None
    return True, current


def _compare(op: str, exists: bool, actual: Any, expected: Any) -> bool:
    if op == "$exists":
        return exists is bool(expected)
    if op == "$eq":
        return exists and actual == expected
    if op == "$ne":
        return (not exists) or actual != expected
    if op == "$in":
        return exists and actual in expected
    if op == "$nin":
        return (not exists) or (actual not in expected)
    if op == "$regex":
        if not exists or actual is None:
            return False
        try:
            return re.search(str(expected), str(actual), re.IGNORECASE) is not None
        except re.error:
            return False
    if not exists or actual is None or expected is None:
        return False
    try:
        if op == "$gt":
            return actual > expected
        if op == "$gte":
            return actual >= expected
        if op == "$lt":
            return actual < expected
        if op == "$lte":
            return actual <= expected
    except TypeError:
        return False
    return False


def matches_filter(doc: dict[str, Any], query: dict[str, Any]) -> bool:
    """Evaluate whether a document matches a validated MongoDB-style filter."""
    if not query:
        return True
    for key, condition in query.items():
        if key == "$and":
            if not all(matches_filter(doc, sub) for sub in condition):
                return False
            continue
        if key == "$or":
            if not any(matches_filter(doc, sub) for sub in condition):
                return False
            continue
        exists, actual = _get_field(doc, key)
        if isinstance(condition, dict) and all(k.startswith("$") for k in condition):
            for op, expected in condition.items():
                if not _compare(op, exists, actual, expected):
                    return False
        else:
            if not exists or actual != condition:
                return False
    return True


def _apply_update(doc: dict[str, Any], update: dict[str, Any]) -> dict[str, Any]:
    """Apply `$set`, `$unset`, and `$inc` operators to a copy of a document."""
    updated = copy.deepcopy(doc)
    has_operator = any(isinstance(k, str) and k.startswith("$") for k in update)
    if not has_operator:
        # Plain dict acts as $set (never overwriting _id)
        for k, v in update.items():
            if k != "_id":
                updated[k] = copy.deepcopy(v)
    else:
        if "$set" in update:
            for k, v in update["$set"].items():
                if k != "_id":
                    updated[k] = copy.deepcopy(v)
        if "$unset" in update:
            for k in update["$unset"]:
                if k != "_id":
                    updated.pop(k, None)
        if "$inc" in update:
            for k, delta in update["$inc"].items():
                if k != "_id":
                    current = updated.get(k, 0)
                    if not isinstance(current, (int, float)):
                        current = 0
                    updated[k] = current + delta
    updated["updated_at"] = utc_now_iso()
    return updated


class EmbeddedCollection:
    """Thread-safe JSON document collection with MongoDB-style CRUD and unique indexes."""

    def __init__(self, db: EmbeddedNoSQLDatabase, name: str) -> None:
        self._db = db
        self.name = name

    def create_unique_index(self, fields: str | tuple[str, ...]) -> None:
        idx_fields = (fields,) if isinstance(fields, str) else tuple(fields)
        with self._db._lock:
            indexes = self._db._unique_indexes.setdefault(self.name, [])
            if idx_fields not in indexes:
                indexes.append(idx_fields)

    def _check_unique(
        self, candidate: dict[str, Any], exclude_id: str | None = None
    ) -> None:
        indexes = self._db._unique_indexes.get(self.name, [])
        if not indexes:
            return
        docs = self._db._data.get(self.name, [])
        for idx_fields in indexes:
            key_vals = tuple(candidate.get(f) for f in idx_fields)
            # Only enforce when all indexed fields are present and not None
            if any(v is None for v in key_vals):
                continue
            for existing in docs:
                if exclude_id is not None and existing.get("_id") == exclude_id:
                    continue
                existing_vals = tuple(existing.get(f) for f in idx_fields)
                if existing_vals == key_vals:
                    raise DuplicateKeyError(
                        f"Duplicate key on collection '{self.name}' for fields {idx_fields}"
                    )

    def insert_one(self, document: dict[str, Any]) -> dict[str, Any]:
        with self._db._lock:
            doc = copy.deepcopy(document)
            now = utc_now_iso()
            doc.setdefault("_id", generate_object_id())
            doc.setdefault("created_at", now)
            doc.setdefault("updated_at", now)
            if any(d.get("_id") == doc["_id"] for d in self._db._data.setdefault(self.name, [])):
                raise DuplicateKeyError(f"Duplicate _id '{doc['_id']}' in '{self.name}'")
            self._check_unique(doc)
            self._db._data[self.name].append(doc)
            self._db._persist()
            return copy.deepcopy(doc)

    def find_one(self, query: dict[str, Any] | None = None) -> dict[str, Any] | None:
        validated = validate_query_filter(query)
        with self._db._lock:
            for doc in self._db._data.get(self.name, []):
                if matches_filter(doc, validated):
                    return copy.deepcopy(doc)
        return None

    def find(
        self,
        query: dict[str, Any] | None = None,
        *,
        sort_by: str | None = None,
        descending: bool = False,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        validated = validate_query_filter(query)
        with self._db._lock:
            results = [
                copy.deepcopy(doc)
                for doc in self._db._data.get(self.name, [])
                if matches_filter(doc, validated)
            ]
        if sort_by:
            results.sort(
                key=lambda d: (d.get(sort_by) is None, str(d.get(sort_by, "")).lower()),
                reverse=descending,
            )
        if limit is not None and limit >= 0:
            results = results[:limit]
        return results

    def update_one(
        self,
        query: dict[str, Any],
        update: dict[str, Any],
        *,
        upsert: bool = False,
    ) -> dict[str, Any] | None:
        validated = validate_query_filter(query)
        with self._db._lock:
            docs = self._db._data.setdefault(self.name, [])
            for idx, existing in enumerate(docs):
                if matches_filter(existing, validated):
                    updated = _apply_update(existing, update)
                    self._check_unique(updated, exclude_id=existing["_id"])
                    docs[idx] = updated
                    self._db._persist()
                    return copy.deepcopy(updated)
            if upsert:
                base: dict[str, Any] = {}
                for k, v in validated.items():
                    if not k.startswith("$") and not isinstance(v, dict):
                        base[k] = copy.deepcopy(v)
                new_doc = _apply_update(base, update)
                now = utc_now_iso()
                new_doc.setdefault("_id", generate_object_id())
                new_doc.setdefault("created_at", now)
                new_doc["updated_at"] = now
                self._check_unique(new_doc)
                docs.append(new_doc)
                self._db._persist()
                return copy.deepcopy(new_doc)
        return None

    def update_many(self, query: dict[str, Any], update: dict[str, Any]) -> int:
        validated = validate_query_filter(query)
        count = 0
        with self._db._lock:
            docs = self._db._data.setdefault(self.name, [])
            for idx, existing in enumerate(docs):
                if matches_filter(existing, validated):
                    updated = _apply_update(existing, update)
                    self._check_unique(updated, exclude_id=existing["_id"])
                    docs[idx] = updated
                    count += 1
            if count > 0:
                self._db._persist()
        return count

    def delete_one(self, query: dict[str, Any]) -> bool:
        validated = validate_query_filter(query)
        with self._db._lock:
            docs = self._db._data.get(self.name, [])
            for idx, existing in enumerate(docs):
                if matches_filter(existing, validated):
                    del docs[idx]
                    self._db._persist()
                    return True
        return False

    def delete_many(self, query: dict[str, Any]) -> int:
        validated = validate_query_filter(query)
        with self._db._lock:
            docs = self._db._data.get(self.name, [])
            kept = [d for d in docs if not matches_filter(d, validated)]
            removed = len(docs) - len(kept)
            if removed > 0:
                self._db._data[self.name] = kept
                self._db._persist()
            return removed

    def count_documents(self, query: dict[str, Any] | None = None) -> int:
        validated = validate_query_filter(query)
        with self._db._lock:
            return sum(
                1 for doc in self._db._data.get(self.name, []) if matches_filter(doc, validated)
            )


class EmbeddedNoSQLDatabase:
    """Atomic, file-backed NoSQL document database."""

    backend_name = "Embedded Document NoSQL (JSON)"

    def __init__(self, file_path: Path) -> None:
        self.file_path = Path(file_path)
        self.file_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._unique_indexes: dict[str, list[tuple[str, ...]]] = {}
        self._collections: dict[str, EmbeddedCollection] = {}
        self._data: dict[str, list[dict[str, Any]]] = {}
        self._load()

    def _load(self) -> None:
        with self._lock:
            if not self.file_path.exists():
                self._data = {}
                self._persist()
                return
            try:
                raw = self.file_path.read_text(encoding="utf-8")
                parsed = json.loads(raw) if raw.strip() else {}
                if not isinstance(parsed, dict):
                    raise ValueError("Database root must be a JSON object of collections.")
                self._data = {
                    str(k): list(v) for k, v in parsed.items() if isinstance(v, list)
                }
            except (json.JSONDecodeError, OSError, ValueError) as exc:
                raise RuntimeError(
                    f"Failed to load NoSQL database file '{self.file_path}': {exc}"
                ) from exc

    def _persist(self) -> None:
        """Atomically write database state to disk so crashes cannot corrupt JSON."""
        with self._lock:
            payload = json.dumps(self._data, indent=2, ensure_ascii=False)
            fd, tmp_name = tempfile.mkstemp(
                prefix=".nosql_tmp_", suffix=".json", dir=str(self.file_path.parent)
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as tmp_file:
                    tmp_file.write(payload)
                    tmp_file.flush()
                    os.fsync(tmp_file.fileno())
                os.replace(tmp_name, self.file_path)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise

    def collection(self, name: str) -> EmbeddedCollection:
        with self._lock:
            if name not in self._collections:
                self._collections[name] = EmbeddedCollection(self, name)
                self._data.setdefault(name, [])
            return self._collections[name]

    def list_collections(self) -> list[str]:
        with self._lock:
            return sorted(self._data.keys())

    def stats(self) -> dict[str, Any]:
        with self._lock:
            counts = {name: len(docs) for name, docs in sorted(self._data.items())}
            size_bytes = self.file_path.stat().st_size if self.file_path.exists() else 0
            return {
                "backend": self.backend_name,
                "storage": str(self.file_path.name),
                "size_bytes": size_bytes,
                "collections": counts,
                "total_documents": sum(counts.values()),
            }


class MongoCollectionAdapter:
    """Thin adapter exposing the same interface over a real pymongo Collection."""

    def __init__(self, col: Any) -> None:
        self._col = col
        self.name = col.name

    @staticmethod
    def _clean_doc(doc: dict[str, Any] | None) -> dict[str, Any] | None:
        if doc is None:
            return None
        out = dict(doc)
        if "_id" in out:
            out["_id"] = str(out["_id"])
        return out

    def create_unique_index(self, fields: str | tuple[str, ...]) -> None:
        idx_fields = (fields,) if isinstance(fields, str) else tuple(fields)
        self._col.create_index([(f, 1) for f in idx_fields], unique=True)

    def insert_one(self, document: dict[str, Any]) -> dict[str, Any]:
        from pymongo.errors import DuplicateKeyError as MongoDupError

        doc = copy.deepcopy(document)
        now = utc_now_iso()
        doc.setdefault("_id", generate_object_id())
        doc.setdefault("created_at", now)
        doc.setdefault("updated_at", now)
        try:
            self._col.insert_one(doc)
        except MongoDupError as exc:
            raise DuplicateKeyError(str(exc)) from exc
        return self._clean_doc(doc)  # type: ignore[return-value]

    def find_one(self, query: dict[str, Any] | None = None) -> dict[str, Any] | None:
        validated = validate_query_filter(query)
        return self._clean_doc(self._col.find_one(validated))

    def find(
        self,
        query: dict[str, Any] | None = None,
        *,
        sort_by: str | None = None,
        descending: bool = False,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        validated = validate_query_filter(query)
        cursor = self._col.find(validated)
        if sort_by:
            cursor = cursor.sort(sort_by, -1 if descending else 1)
        if limit is not None and limit >= 0:
            cursor = cursor.limit(limit)
        return [self._clean_doc(d) for d in cursor]  # type: ignore[misc]

    def update_one(
        self,
        query: dict[str, Any],
        update: dict[str, Any],
        *,
        upsert: bool = False,
    ) -> dict[str, Any] | None:
        from pymongo import ReturnDocument
        from pymongo.errors import DuplicateKeyError as MongoDupError

        validated = validate_query_filter(query)
        now = utc_now_iso()
        has_op = any(isinstance(k, str) and k.startswith("$") for k in update)
        mongo_update = copy.deepcopy(update) if has_op else {"$set": copy.deepcopy(update)}
        mongo_update.setdefault("$set", {})
        mongo_update["$set"]["updated_at"] = now
        if upsert:
            mongo_update.setdefault("$setOnInsert", {})
            mongo_update["$setOnInsert"].setdefault("_id", generate_object_id())
            mongo_update["$setOnInsert"].setdefault("created_at", now)
        try:
            doc = self._col.find_one_and_update(
                validated, mongo_update, upsert=upsert, return_document=ReturnDocument.AFTER
            )
        except MongoDupError as exc:
            raise DuplicateKeyError(str(exc)) from exc
        return self._clean_doc(doc)

    def update_many(self, query: dict[str, Any], update: dict[str, Any]) -> int:
        validated = validate_query_filter(query)
        has_op = any(isinstance(k, str) and k.startswith("$") for k in update)
        mongo_update = copy.deepcopy(update) if has_op else {"$set": copy.deepcopy(update)}
        mongo_update.setdefault("$set", {})
        mongo_update["$set"]["updated_at"] = utc_now_iso()
        res = self._col.update_many(validated, mongo_update)
        return int(res.modified_count)

    def delete_one(self, query: dict[str, Any]) -> bool:
        validated = validate_query_filter(query)
        return self._col.delete_one(validated).deleted_count > 0

    def delete_many(self, query: dict[str, Any]) -> int:
        validated = validate_query_filter(query)
        return int(self._col.delete_many(validated).deleted_count)

    def count_documents(self, query: dict[str, Any] | None = None) -> int:
        validated = validate_query_filter(query)
        return int(self._col.count_documents(validated))


class MongoNoSQLDatabase:
    """Optional live MongoDB adapter activated with DB_BACKEND=mongodb."""

    backend_name = "MongoDB (pymongo)"

    def __init__(self, uri: str, db_name: str) -> None:
        try:
            from pymongo import MongoClient
        except ImportError as exc:
            raise RuntimeError(
                "DB_BACKEND=mongodb requires pymongo. Install it with `pip install pymongo` "
                "or leave DB_BACKEND=embedded to use the built-in NoSQL JSON document store."
            ) from exc
        self._client = MongoClient(uri, serverSelectionTimeoutMS=5000)
        self._client.admin.command("ping")
        self._db = self._client[db_name]
        self._db_name = db_name
        self._collections: dict[str, MongoCollectionAdapter] = {}

    def collection(self, name: str) -> MongoCollectionAdapter:
        if name not in self._collections:
            self._collections[name] = MongoCollectionAdapter(self._db[name])
        return self._collections[name]

    def list_collections(self) -> list[str]:
        return sorted(self._db.list_collection_names())

    def stats(self) -> dict[str, Any]:
        names = self.list_collections()
        counts = {name: int(self._db[name].count_documents({})) for name in names}
        return {
            "backend": self.backend_name,
            "storage": self._db_name,
            "size_bytes": None,
            "collections": counts,
            "total_documents": sum(counts.values()),
        }


def create_database(
    backend: str,
    file_path: Path,
    mongo_uri: str = "mongodb://localhost:27017",
    mongo_db_name: str = "student_attendance",
) -> EmbeddedNoSQLDatabase | MongoNoSQLDatabase:
    if backend == "mongodb":
        return MongoNoSQLDatabase(mongo_uri, mongo_db_name)
    return EmbeddedNoSQLDatabase(file_path)


def ensure_indexes(db: EmbeddedNoSQLDatabase | MongoNoSQLDatabase) -> None:
    """Create all unique indexes across the attendance NoSQL collections."""
    db.collection("users").create_unique_index("username")
    db.collection("users").create_unique_index("email")
    db.collection("students").create_unique_index("student_id")
    db.collection("courses").create_unique_index("code")
    db.collection("attendance").create_unique_index(("student_ref_id", "course_code", "date"))
    db.collection("sessions").create_unique_index("token_hash")
