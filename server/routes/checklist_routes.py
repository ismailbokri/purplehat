"""CRUD endpoints for checklist_tests.

  GET    /checklist             — list every test
  GET    /checklist/categories  — list of distinct categories in order
  POST   /checklist             — add a test
  PUT    /checklist/{id}        — modify a test
  DELETE /checklist/{id}        — remove a test

Any signed-in user may call all of them. The checklist is one list shared by
every account, so each change is logged with the user who made it.
"""

import json
import logging
from typing import Annotated, Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, StringConstraints

from auth.dependencies import CurrentUser, get_current_user
from db.connection import get_dict_cursor
from graphs import MODULE_CATEGORY

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/checklist", tags=["checklist"])


# ── Models ────────────────────────────────────────────────────────────────────

# Trimmed text, and trimmed text that must not be blank.
Text     = Annotated[str, StringConstraints(strip_whitespace=True)]
Required = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class ChecklistTestOut(BaseModel):
    id:                       int
    test_id:                  str
    category:                 str
    tests:                    str
    outils:                   str = ""
    commande:                 str = ""
    ref_procedure:            str = ""
    commentaires:             str = ""
    resultat_attendu:         str = ""
    vulnerabilite_attendue:   str = ""
    bonne_pratique_attendu:   str = ""
    extra:                    Dict[str, Any] = Field(default_factory=dict)
    position:                 int = 0


class ChecklistTestCreate(BaseModel):
    test_id:                  Text = Field(default="", max_length=64)  # auto-assigned if blank
    category:                 Required
    tests:                    Required
    outils:                   Text = ""
    commande:                 Text = ""
    ref_procedure:            Text = ""
    commentaires:             Text = ""
    resultat_attendu:         Text = ""
    vulnerabilite_attendue:   Text = ""
    bonne_pratique_attendu:   Text = ""
    extra:                    Dict[str, Any] = Field(default_factory=dict)
    position:                 Optional[int] = None  # auto-assigned at end if None


class ChecklistTestUpdate(BaseModel):
    test_id:                  Optional[Required] = Field(default=None, max_length=64)
    category:                 Optional[Required] = None
    tests:                    Optional[Required] = None
    outils:                   Optional[Text] = None
    commande:                 Optional[Text] = None
    ref_procedure:            Optional[Text] = None
    commentaires:             Optional[Text] = None
    resultat_attendu:         Optional[Text] = None
    vulnerabilite_attendue:   Optional[Text] = None
    bonne_pratique_attendu:   Optional[Text] = None
    extra:                    Optional[Dict[str, Any]] = None
    position:                 Optional[int] = None


# ── Helpers ───────────────────────────────────────────────────────────────────

def _row_to_out(row) -> ChecklistTestOut:
    extra = row["extra"] or {}
    if isinstance(extra, str):
        try:
            extra = json.loads(extra)
        except Exception:
            extra = {}
    return ChecklistTestOut(
        id=row["id"],
        test_id=row["test_id"],
        category=row["category"],
        tests=row["tests"],
        outils=row["outils"] or "",
        commande=row["commande"] or "",
        ref_procedure=row["ref_procedure"] or "",
        commentaires=row["commentaires"] or "",
        resultat_attendu=row["resultat_attendu"] or "",
        vulnerabilite_attendue=row["vulnerabilite_attendue"] or "",
        bonne_pratique_attendu=row["bonne_pratique_attendu"] or "",
        extra=extra if isinstance(extra, dict) else {},
        position=int(row["position"] or 0),
    )


def _check_category(category: str) -> None:
    """A test in any other category would not appear in a module."""
    allowed = list(MODULE_CATEGORY.values())
    if category not in allowed:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown category '{category}'. Use one of: {', '.join(allowed)}.",
        )


def _lock_for_write(cur) -> None:
    """Serialise writers until commit, so two requests cannot take the same
    identifier or position. Readers are not blocked."""
    cur.execute("LOCK TABLE checklist_tests IN SHARE ROW EXCLUSIVE MODE")


def _check_test_id_free(cur, test_id: str, except_id: Optional[int] = None) -> None:
    """Findings point at a test by its identifier, so it must be unique."""
    cur.execute(
        "SELECT 1 FROM checklist_tests WHERE test_id = %s AND id IS DISTINCT FROM %s",
        (test_id, except_id),
    )
    if cur.fetchone():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Identifier {test_id} is already used by another test.",
        )


def _next_test_id(cur) -> str:
    """The number after the highest one in use. Findings are counted too, so a
    new test never inherits the findings of a deleted one."""
    cur.execute(
        """
        SELECT COALESCE(MAX(n), 0) + 1 AS next
          FROM (SELECT test_id::int AS n
                  FROM checklist_tests
                 WHERE test_id ~ '^[0-9]{1,6}$'
                UNION ALL
                SELECT checklist_test_id::int
                  FROM findings
                 WHERE checklist_test_id ~ '^[0-9]{1,6}$') ids
        """
    )
    return str(cur.fetchone()["next"])


def _next_position(cur, category: str) -> int:
    cur.execute(
        "SELECT COALESCE(MAX(position), 0) + 1 AS p FROM checklist_tests WHERE category = %s",
        (category,),
    )
    return int(cur.fetchone()["p"])


# ── Routes ────────────────────────────────────────────────────────────────────

@router.get("", response_model=List[ChecklistTestOut])
def list_tests(_: CurrentUser = Depends(get_current_user)) -> List[ChecklistTestOut]:
    with get_dict_cursor() as cur:
        # Preserve original category order (= order in which they were first inserted)
        # and order tests within a category by position.
        cur.execute(
            """
            WITH cat_order AS (
                SELECT category, MIN(id) AS first_id
                  FROM checklist_tests
                 GROUP BY category
            )
            SELECT t.id, t.test_id, t.category, t.tests, t.outils, t.commande,
                   t.ref_procedure, t.commentaires, t.resultat_attendu,
                   t.vulnerabilite_attendue, t.bonne_pratique_attendu,
                   t.extra, t.position
              FROM checklist_tests t
              JOIN cat_order c ON c.category = t.category
             ORDER BY c.first_id, t.position, t.id
            """
        )
        return [_row_to_out(r) for r in cur.fetchall()]


@router.get("/categories", response_model=List[str])
def list_categories(_: CurrentUser = Depends(get_current_user)) -> List[str]:
    with get_dict_cursor() as cur:
        cur.execute(
            """
            SELECT category, MIN(id) AS first_id
              FROM checklist_tests
             GROUP BY category
             ORDER BY first_id
            """
        )
        return [r["category"] for r in cur.fetchall()]


@router.post("", response_model=ChecklistTestOut, status_code=status.HTTP_201_CREATED)
def create_test(
    payload: ChecklistTestCreate,
    user: CurrentUser = Depends(get_current_user),
) -> ChecklistTestOut:
    _check_category(payload.category)
    with get_dict_cursor() as cur:
        _lock_for_write(cur)
        if payload.test_id:
            _check_test_id_free(cur, payload.test_id)
            test_id = payload.test_id
        else:
            test_id = _next_test_id(cur)
        position = payload.position
        if position is None:
            position = _next_position(cur, payload.category)
        cur.execute(
            """
            INSERT INTO checklist_tests
                (test_id, category, tests, outils, commande, ref_procedure,
                 commentaires, resultat_attendu, vulnerabilite_attendue,
                 bonne_pratique_attendu, extra, position)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s)
            RETURNING id, test_id, category, tests, outils, commande, ref_procedure,
                      commentaires, resultat_attendu, vulnerabilite_attendue,
                      bonne_pratique_attendu, extra, position
            """,
            (
                test_id, payload.category, payload.tests,
                payload.outils, payload.commande, payload.ref_procedure,
                payload.commentaires, payload.resultat_attendu,
                payload.vulnerabilite_attendue, payload.bonne_pratique_attendu,
                json.dumps(payload.extra or {}, ensure_ascii=False),
                position,
            ),
        )
        out = _row_to_out(cur.fetchone())
    logger.info("[checklist] user %s added test #%s (id=%s)", user.id, out.test_id, out.id)
    return out


_UPDATABLE_COLUMNS = {
    "test_id", "category", "tests", "outils", "commande", "ref_procedure",
    "commentaires", "resultat_attendu", "vulnerabilite_attendue",
    "bonne_pratique_attendu", "position",
}


@router.put("/{test_db_id}", response_model=ChecklistTestOut)
def update_test(
    test_db_id: int,
    payload: ChecklistTestUpdate,
    user: CurrentUser = Depends(get_current_user),
) -> ChecklistTestOut:
    updates = payload.model_dump(exclude_none=True)
    if not updates:
        raise HTTPException(status_code=400, detail="Nothing to update")

    with get_dict_cursor() as cur:
        _lock_for_write(cur)
        cur.execute(
            "SELECT test_id, category FROM checklist_tests WHERE id = %s",
            (test_db_id,),
        )
        before = cur.fetchone()
        if before is None:
            raise HTTPException(status_code=404, detail="Test not found")

        new_test_id = updates.get("test_id", before["test_id"])
        renamed = new_test_id != before["test_id"]
        if renamed:
            _check_test_id_free(cur, new_test_id, except_id=test_db_id)

        new_category = updates.get("category", before["category"])
        if new_category != before["category"]:
            _check_category(new_category)
            # Moved to another category: it goes to the end of it.
            updates.setdefault("position", _next_position(cur, new_category))

        set_clauses: List[str] = []
        values: List[Any] = []
        for col, val in updates.items():
            if col == "extra":
                set_clauses.append("extra = %s::jsonb")
                values.append(json.dumps(val or {}, ensure_ascii=False))
            elif col in _UPDATABLE_COLUMNS:
                set_clauses.append(f"{col} = %s")
                values.append(val)
        set_clauses.append("updated_at = now()")

        cur.execute(
            "UPDATE checklist_tests SET "
            + ", ".join(set_clauses)
            + " WHERE id = %s "
            + " RETURNING id, test_id, category, tests, outils, commande, ref_procedure,"
            + "          commentaires, resultat_attendu, vulnerabilite_attendue,"
            + "          bonne_pratique_attendu, extra, position",
            [*values, test_db_id],
        )
        out = _row_to_out(cur.fetchone())

        # Findings point at a test by its identifier: keep them attached.
        if renamed:
            cur.execute(
                "UPDATE findings SET checklist_test_id = %s WHERE checklist_test_id = %s",
                (new_test_id, before["test_id"]),
            )
    logger.info("[checklist] user %s modified test #%s (id=%s)", user.id, out.test_id, out.id)
    return out


@router.delete("/{test_db_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_test(
    test_db_id: int,
    user: CurrentUser = Depends(get_current_user),
) -> None:
    """Remove a test. Findings recorded against it are kept."""
    with get_dict_cursor() as cur:
        cur.execute(
            "DELETE FROM checklist_tests WHERE id = %s RETURNING test_id",
            (test_db_id,),
        )
        row = cur.fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Test not found")
    logger.info("[checklist] user %s deleted test #%s (id=%s)",
                user.id, row["test_id"], test_db_id)
    return None
