"""What search finds (#128).

The search was restructured so PostgreSQL can answer it from indexes. These pin
the behaviour that restructuring must not change: every way a term can match,
how wildcard characters are read, who can see what, and the order.
"""

from __future__ import annotations

import ast
import pathlib

import pytest
from flask_login import login_user
from sqlalchemy import event, insert, text
from sqlalchemy.dialects import postgresql

from conftest import login, make_user
from doom.blueprints.search import (
    items_query, locations_query, search_items, search_locations,
)
from doom.extensions import db
from doom.models import Attachment, DocLink, Item, Location
from doom.workspaces import workspace_id_for_user

BLUEPRINTS = pathlib.Path(__file__).parents[1] / "doom" / "blueprints"


@pytest.fixture
def signed_in(app, alice):
    """A request context with alice signed in, which is what owned_query() reads."""
    with app.test_request_context():
        login_user(alice)
        yield alice


def _item(owner, **fields) -> Item:
    item = Item(owner_id=owner.id, quantity=1, **fields)
    db.session.add(item)
    db.session.commit()
    return item


def _names(rows) -> list[str]:
    return [r.name for r in rows]


class TestItemsMatch:
    def test_by_name_description_and_barcode(self, signed_in):
        _item(signed_in, name="Cordless drill")
        _item(signed_in, name="Box", description="holds the router bits")
        _item(signed_in, name="Scanner", barcode="5012345678900")
        _item(signed_in, name="Unrelated")

        assert _names(search_items("drill")[0]) == ["Cordless drill"]
        assert _names(search_items("router")[0]) == ["Box"]
        assert _names(search_items("5012345")[0]) == ["Scanner"]

    def test_by_attached_filename(self, signed_in):
        item = _item(signed_in, name="Mystery tool")
        _item(signed_in, name="Other")
        db.session.add(Attachment(
            owner_id=signed_in.id, item_id=item.id, kind="photo",
            stored_name="a" * 32, original_name="torque-wrench-front.jpg",
            content_type="image/jpeg", byte_size=10, sha256="0" * 64,
        ))
        db.session.commit()

        assert _names(search_items("wrench")[0]) == ["Mystery tool"]

    def test_by_linked_document_label(self, signed_in):
        item = _item(signed_in, name="Mystery tool")
        _item(signed_in, name="Other")
        db.session.add(DocLink(
            item_id=item.id, label="Operator manual", url="https://example.com/m"
        ))
        db.session.commit()

        assert _names(search_items("manual")[0]) == ["Mystery tool"]

    def test_an_attachment_on_a_location_does_not_match_an_item(
        self, signed_in, alice_bin
    ):
        _item(signed_in, name="Other")
        db.session.add(Attachment(
            owner_id=signed_in.id, location_id=alice_bin.id, kind="photo",
            stored_name="b" * 32, original_name="shelf-photo.jpg",
            content_type="image/jpeg", byte_size=10, sha256="1" * 64,
        ))
        db.session.commit()

        assert search_items("shelf-photo") == ([], 0)

    def test_a_substring_of_a_word_matches(self, signed_in):
        _item(signed_in, name="Cordless drill")

        assert _names(search_items("dri")[0]) == ["Cordless drill"]
        assert _names(search_items("ordles")[0]) == ["Cordless drill"]

    def test_a_two_character_term_matches_as_a_substring(self, signed_in):
        _item(signed_in, name="Cordless drill")
        _item(signed_in, name="Hammer")

        assert _names(search_items("dr")[0]) == ["Cordless drill"]

    def test_matching_ignores_case(self, signed_in):
        _item(signed_in, name="Cordless DRILL")

        assert _names(search_items("drill")[0]) == ["Cordless DRILL"]

    def test_full_text_matches_other_forms_of_a_word(self, signed_in):
        # Stemming, which a substring match cannot do: "drills" is not inside
        # "drill", but both reduce to the same lexeme.
        _item(signed_in, name="Cordless drill")

        assert _names(search_items("drills")[0]) == ["Cordless drill"]

    def test_an_item_matching_several_ways_is_listed_once(self, signed_in):
        item = _item(signed_in, name="drill", description="a drill for drilling")
        db.session.add(DocLink(
            item_id=item.id, label="drill manual", url="https://example.com/m"
        ))
        db.session.commit()

        rows, total = search_items("drill")

        assert _names(rows) == ["drill"]
        assert total == 1

    def test_unnamed_items_are_found_by_what_they_do_have(self, signed_in):
        _item(signed_in, name=None, description="photo of loose screws")

        rows, _ = search_items("screws")

        assert len(rows) == 1 and rows[0].name is None


class TestWildcardsAreLiteral:
    def test_percent_is_not_a_wildcard(self, signed_in):
        _item(signed_in, name="50% off bin")
        _item(signed_in, name="500 screws")

        assert _names(search_items("50%")[0]) == ["50% off bin"]

    def test_underscore_is_not_a_wildcard(self, signed_in):
        _item(signed_in, name="snake_case tool")
        _item(signed_in, name="snakeXcase tool")

        assert _names(search_items("snake_case")[0]) == ["snake_case tool"]

    def test_a_backslash_is_literal(self, signed_in):
        # An unescaped backslash would escape the next character in LIKE and
        # match "toolbox"; full-text search cannot match it either, since
        # "toolbox" is a single word.
        _item(signed_in, name=r"tool\box")
        _item(signed_in, name="toolbox")

        assert _names(search_items("tool\\box")[0]) == [r"tool\box"]

    def test_a_lone_percent_matches_only_a_literal_percent(self, signed_in):
        _item(signed_in, name="Everything")

        assert search_items("%") == ([], 0)

    def test_the_same_holds_for_locations(self, signed_in):
        for name in ("100% shelf", "1000 shelf", "a_b shelf", "aXb shelf"):
            db.session.add(Location(
                owner_id=signed_in.id, kind="shelf", name=name, depth=0
            ))
        db.session.commit()

        assert _names(search_locations("100%")[0]) == ["100% shelf"]
        assert _names(search_locations("a_b")[0]) == ["a_b shelf"]


class TestItemsListWildcardsAreLiteral:
    """The items list (``/items/?q=``) reads ``%``, ``_`` and ``\\`` literally (#101).

    It has its own query, apart from ``items_query``, so it needs its own pins.
    Each case has a decoy the character would match if it were a wildcard (or,
    for the backslash, an escape).
    """

    @staticmethod
    def _listed(client, term) -> str:
        login(client, "alice")
        return client.get("/items/", query_string={"q": term}).get_data(as_text=True)

    def test_percent_is_literal(self, client, alice):
        _item(alice, name="50% off bin")
        _item(alice, name="500 screws")

        body = self._listed(client, "50%")

        assert "50% off bin" in body
        assert "500 screws" not in body

    def test_underscore_is_literal(self, client, alice):
        _item(alice, name="snake_case tool")
        _item(alice, name="snakeXcase tool")

        body = self._listed(client, "snake_case")

        assert "snake_case tool" in body
        assert "snakeXcase tool" not in body

    def test_backslash_is_literal(self, client, alice):
        _item(alice, name="tool\\box")
        _item(alice, name="toolbox")

        body = self._listed(client, "tool\\box")

        assert "tool\\box" in body
        assert "toolbox" not in body.replace("tool\\box", "")

    def test_a_lone_wildcard_matches_only_itself(self, client, alice):
        _item(alice, name="Everything")

        for term in ("%", "_", "\\"):
            assert "Everything" not in self._listed(client, term), term

    def test_wildcards_are_literal_in_the_description_too(self, client, alice):
        _item(alice, name="Crate", description="rated 100% safe_ish")
        _item(alice, name="Box", description="rated 1000 safeXish")

        body = self._listed(client, "100% safe_ish")

        assert "Crate" in body
        assert "Box" not in body


def _values(params):
    return params.values() if isinstance(params, dict) else params


class TestSearchSqlOnThePostgresDialect:
    """What the database is actually sent (#101).

    The term must travel as a bound parameter and the match must stay an
    ``ILIKE`` (so the ``pg_trgm`` indexes from #128 still apply), with the
    wildcard escaping done by SQLAlchemy and not by hand.
    """

    @staticmethod
    def _sent_while(call) -> list[tuple[str, object]]:
        sent = []

        def record(conn, cursor, statement, parameters, context, executemany):
            sent.append((statement, parameters))

        event.listen(db.engine, "before_cursor_execute", record)
        try:
            call()
        finally:
            event.remove(db.engine, "before_cursor_execute", record)
        return sent

    @pytest.mark.parametrize("path", ["/items/", "/search"])
    def test_the_term_is_bound_and_the_match_is_an_ilike(self, client, alice, path):
        _item(alice, name="100% cotton")
        login(client, "alice")
        term = "cotton_zq%x"

        sent = self._sent_while(lambda: client.get(path, query_string={"q": term}))

        likes = [(stmt, params) for stmt, params in sent if "ILIKE" in stmt]
        assert likes, "expected an ILIKE statement"
        for stmt, params in likes:
            assert term not in stmt and "cotton" not in stmt, "the term was inlined"
            assert "ESCAPE" in stmt
            # The metacharacters travel escaped, in a parameter, not in the SQL.
            assert any("cotton" in str(value) for value in _values(params))

    def test_the_search_statements_compile_to_ilike_with_an_escape(self, signed_in):
        for statement in (items_query("a%b_c"), locations_query("a%b_c")):
            sql = str(statement.compile(dialect=postgresql.dialect()))
            assert "ILIKE" in sql
            assert "ESCAPE" in sql

    def test_the_term_is_escaped_by_sqlalchemy_into_the_parameter(self, signed_in):
        # ``icontains(..., autoescape=True)`` sends ``a%b`` as ``a/%b`` and wraps
        # it in ``'%' || :p || '%'`` itself; nothing here builds a pattern.
        for statement in (items_query("a%b_c"), locations_query("a%b_c")):
            compiled = statement.compile(dialect=postgresql.dialect())
            values = [str(v) for v in compiled.params.values()]

            # One escaped parameter per ILIKE. (The raw term also appears once,
            # for ``websearch_to_tsquery``, which is not a LIKE and takes it as is.)
            assert values.count("a/%b/_c") == str(compiled).count("ILIKE") > 0


class TestNoRawSqlOnTheRequestPath:
    """``text()`` is gone from the search and the items list (#101).

    Not a style rule: a raw statement is a place where string-building can be
    reintroduced (CWE-89), so docs/SECURITY.md promises that none remain on the
    request path.
    """

    @pytest.mark.parametrize("module", ["items.py", "search.py"])
    def test_the_module_never_builds_a_text_clause(self, module):
        tree = ast.parse((BLUEPRINTS / module).read_text())

        imported = [
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module == "sqlalchemy"
            for alias in node.names
        ]
        called = [
            node.func.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        ]

        assert "text" not in imported
        assert "text" not in called

    def test_search_no_longer_escapes_by_hand(self):
        source = (BLUEPRINTS / "search.py").read_text()

        assert "_escape_like" not in source
        assert 'escape="\\\\"' not in source


class TestLocationsMatch:
    def test_by_name_notes_and_address(self, signed_in):
        db.session.add_all([
            Location(owner_id=signed_in.id, kind="site", name="Warehouse", depth=0,
                     address="12 Harbour Road"),
            Location(owner_id=signed_in.id, kind="bin", name="Tote", depth=0,
                     notes="spare fuses live here"),
            Location(owner_id=signed_in.id, kind="bin", name="Crate", depth=0),
        ])
        db.session.commit()

        assert _names(search_locations("warehouse")[0]) == ["Warehouse"]
        assert _names(search_locations("fuses")[0]) == ["Tote"]
        assert _names(search_locations("harbour")[0]) == ["Warehouse"]
        assert _names(search_locations("arbo")[0]) == ["Warehouse"]   # substring
        assert _names(search_locations("ot")[0]) == ["Tote"]          # short term

    def test_full_text_matches_other_forms_of_a_word(self, signed_in):
        db.session.add(Location(owner_id=signed_in.id, kind="bin", name="Fuses",
                                depth=0))
        db.session.commit()

        assert _names(search_locations("fuse")[0]) == ["Fuses"]


class TestOrderingAndScope:
    def test_ties_are_ordered_by_name(self, signed_in):
        for name in ("Cable C", "Cable A", "Cable B"):
            _item(signed_in, name=name)

        assert _names(search_items("cable")[0]) == ["Cable A", "Cable B", "Cable C"]

    def test_a_short_term_orders_by_name(self, signed_in):
        for name in ("zz bolt", "aa bolt"):
            _item(signed_in, name=name)

        assert _names(search_items("bo")[0]) == ["aa bolt", "zz bolt"]

    def test_the_better_full_text_match_comes_first(self, signed_in):
        _item(signed_in, name="Zeta", description="one drill")
        _item(signed_in, name="Alpha", description="drill drill drill drill")

        assert _names(search_items("drill")[0]) == ["Alpha", "Zeta"]

    def test_never_returns_another_accounts_rows(self, signed_in):
        bob = make_user("bob")
        _item(bob, name="Bob's drill", description="drill", barcode="5012345678900")
        db.session.add(Location(owner_id=bob.id, kind="site", name="Bob drill site",
                                depth=0, address="1 Drill Lane"))
        other = _item(bob, name="Plain")
        db.session.add_all([
            Attachment(owner_id=bob.id, item_id=other.id, kind="photo",
                       stored_name="c" * 32, original_name="drill.jpg",
                       content_type="image/jpeg", byte_size=10, sha256="2" * 64),
            DocLink(item_id=other.id, label="drill manual", url="https://e.com/"),
        ])
        db.session.commit()

        for term in ("drill", "dri", "dr", "5012345", "Lane"):
            assert search_items(term) == ([], 0), term
            assert search_locations(term) == ([], 0), term

    def test_the_total_counts_past_the_cap(self, signed_in):
        for i in range(7):
            _item(signed_in, name=f"Washer {i}")

        rows, total = search_items("washer", limit=3)

        assert len(rows) == 3
        assert total == 7


class TestPlannerUsesTheIndexes:
    """#128: a 3+ character term can be answered from the indexes.

    ``EXPLAIN``s the statement the page itself runs (``items_query`` /
    ``locations_query``) with sequential and plain index scans switched off for
    the duration. Whether the planner *prefers* an index depends on table size
    and on how common the term is, which a test cannot pin without seeding
    tens of thousands of rows. What it can pin is the thing that breaks
    silently: with only bitmap scans left, an arm is read from an index exactly
    when its condition matches one, so a query whose expression no longer
    matches ``ix_items_fts``, or an ``OR`` arm that cannot be indexed, shows up
    here as a plan without that index (and as a sequential scan in production,
    which is how #128 went unnoticed).
    """

    ROWS = 600
    TERM = "zqxjvk"        # in exactly one row of each kind

    @staticmethod
    def _plan(statement) -> str:
        sql = str(statement.compile(
            dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}
        ))
        connection = db.session.connection()
        try:
            # Leaves only bitmap scans, which can use an index only when the
            # query's condition matches it (a plain index scan over the
            # primary key, filtering every row, is what a seq scan turns into).
            for setting in ("seqscan", "indexscan", "indexonlyscan"):
                connection.exec_driver_sql(f"SET LOCAL enable_{setting} = off")
            # Make re-checking the OR on every owned row costly, so reading the
            # OR's own arms from their indexes wins at this table size.
            connection.exec_driver_sql("SET LOCAL cpu_operator_cost = 1000")
            rows = connection.exec_driver_sql("EXPLAIN " + sql)
            return "\n".join(r[0] for r in rows)
        finally:
            db.session.rollback()          # ends the transaction, undoing SET LOCAL

    @pytest.fixture
    def many(self, signed_in):
        n = self.ROWS
        # Bulk inserts skip the model hook that files a row under its creator's
        # workspace, so these name it.
        ws = workspace_id_for_user(signed_in.id)
        db.session.execute(insert(Item), [
            dict(owner_id=signed_in.id, workspace_id=ws, quantity=1, name=f"Item {i} {w}",
                 description=f"about {w} number {i}",
                 barcode=str(10**11 + i))
            for i, w in zip(range(n), ("bolt", "nut", "screw", "washer") * n)
        ] + [dict(owner_id=signed_in.id, workspace_id=ws, quantity=1, name=f"Item {self.TERM}",
                  description=None, barcode=None)])
        db.session.execute(insert(Location), [
            dict(owner_id=signed_in.id, workspace_id=ws, kind="bin", depth=0, name=f"Tote {i}",
                 notes=f"spare {i}", address=f"{i} Main Street")
            for i in range(n)
        ] + [dict(owner_id=signed_in.id, workspace_id=ws, kind="bin", depth=0,
                  name=f"Tote {self.TERM}", notes=None, address=None)])
        db.session.commit()
        ids = db.session.scalars(db.select(Item.id).limit(n)).all()
        db.session.execute(insert(Attachment), [
            dict(owner_id=signed_in.id, workspace_id=ws, item_id=i, kind="photo",
                 stored_name=f"s{k}", original_name=f"IMG_{k:05d}.jpg",
                 content_type="image/jpeg", byte_size=10, sha256="0" * 64)
            for k, i in enumerate(ids)
        ])
        db.session.execute(insert(DocLink), [
            dict(item_id=i, label=f"manual {k}", url="https://example.com/m")
            for k, i in enumerate(ids)
        ])
        db.session.commit()
        db.session.execute(text("ANALYZE"))
        db.session.commit()
        return signed_in

    def test_every_arm_of_both_searches_is_read_from_an_index(self, many):
        # One test, because seeding and clearing this many rows is the slow part.
        expected = {
            "items": (items_query, (
                "ix_items_fts", "ix_items_name_trgm", "ix_items_description_trgm",
                "ix_items_barcode_trgm", "ix_attachments_original_name_trgm",
                "ix_doc_links_label_trgm",
            )),
            "locations": (locations_query, (
                "ix_locations_fts", "ix_locations_name_trgm",
                "ix_locations_notes_trgm", "ix_locations_address_trgm",
            )),
        }
        for kind, (build, indexes) in expected.items():
            plan = self._plan(build(self.TERM))
            for index in indexes:
                assert index in plan, f"{kind}: {index} not used:\n{plan}"

        # And the indexed statements still return the row.
        assert _names(search_items(self.TERM)[0]) == [f"Item {self.TERM}"]
        assert _names(search_locations(self.TERM)[0]) == [f"Tote {self.TERM}"]
