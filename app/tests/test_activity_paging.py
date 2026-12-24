"""The account activity feed pages through db.paginate (#105).

Pins the behaviour the hand-rolled paging had, so the swap is checked against it:
fifty to a page, a total that counts only this account's rows, a bad ?page= read
as page 1, a page past the end empty rather than an error.
"""

from __future__ import annotations

import re

import pytest
from conftest import audit, login
from doom import validation as v

SIZE = v.ACTIVITY_PAGE_SIZE
EXTRA = 2 * SIZE + 7            # three pages, the last one short


@pytest.fixture
def feed(client, alice, bob):
    for n in range(EXTRA):
        audit("item_updated", actor=alice, detail=f"mine-{n:03d}")
    audit("item_updated", actor=bob, detail="theirs-000")
    login(client, "alice")      # one more row of alice's own: the sign-in
    return client


def details(body: str) -> list[str]:
    return re.findall(r"(?:mine|theirs)-\d{3}", body)


def rows(body: str) -> int:
    """Table rows on the page, header excluded."""
    return body.count("<tr>") - 1 if "<tbody>" in body else 0


def total(body: str) -> int:
    return int(re.search(r"(\d+) events? recorded", body).group(1))


def get(client, query: str = "") -> str:
    return client.get(f"/account/activity{query}").data.decode()


class TestPages:
    def test_fifty_to_a_page_newest_first_with_no_overlap(self, feed):
        pages = [details(get(feed, f"?page={n}")) for n in (1, 2, 3)]

        # 107 of alice's marked rows plus her sign-in: 108 rows, 50 + 50 + 8.
        assert [rows(get(feed, f"?page={n}")) for n in (1, 2, 3)] == [SIZE, SIZE, 8]
        seen = [d for p in pages for d in p]
        assert len(seen) == len(set(seen)) == EXTRA
        assert seen == sorted(seen, reverse=True)       # newest first
        assert "theirs-000" not in seen                 # scoping is untouched

    def test_the_total_counts_only_this_accounts_rows(self, feed):
        assert total(get(feed)) == EXTRA + 1            # plus the sign-in

    def test_the_pager_links_both_ways_from_the_middle(self, feed):
        body = get(feed, "?page=2")

        assert "Page 2 of 3" in body
        assert "page=1" in body and "page=3" in body

    def test_the_filter_survives_paging(self, feed):
        body = get(feed, "?action=item_updated&page=2")

        assert total(body) == EXTRA                     # the sign-in is a login row
        assert "action=item_updated" in body


class TestBadPageNumbers:
    @pytest.mark.parametrize("raw", ["abc", "0", "-3", "1.5", ""])
    def test_read_as_page_one(self, feed, raw):
        assert details(get(feed, f"?page={raw}")) == details(get(feed, "?page=1"))
        assert "Page 1 of 3" in get(feed, f"?page={raw}")

    def test_a_page_past_the_end_is_empty_not_an_error(self, client, feed):
        response = client.get("/account/activity?page=99")

        assert response.status_code == 200
        assert details(response.data.decode()) == []
        assert "No matching activity." in response.data.decode()


class TestOnePage:
    def test_a_short_feed_has_no_pager(self, client, alice):
        login(client, "alice")

        body = get(client)

        assert total(body) == 1
        assert "pager" not in body
