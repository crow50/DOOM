"""What search finds (#128).

The search was restructured so PostgreSQL can answer it from indexes. These pin
the behaviour that restructuring must not change: every way a term can match,
how wildcard characters are read, who can see what, and the order.
"""

from __future__ import annotations

import pytest
from flask_login import login_user

from conftest import make_user
from doom.blueprints.search import search_items, search_locations
from doom.extensions import db
from doom.models import Attachment, DocLink, Item, Location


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
