"""The running build is shown to a signed-in user, from values CI set at build time."""

from __future__ import annotations

import doom
from conftest import login, make_user
from doom.build_info import build_info

SHA = "3f3806dd669443418bd2140bd9549caf73481bf6"


class TestBuildInfo:
    def test_short_commit_and_date_come_from_the_environment(self):
        info = build_info({"DOOM_BUILD_COMMIT": SHA, "DOOM_BUILD_DATE": "2026-12-22"})
        assert info == {"version": doom.__version__, "commit": SHA[:7], "date": "2026-12-22"}

    def test_a_hand_built_image_says_unknown_not_a_guess(self):
        for env in ({}, {"DOOM_BUILD_COMMIT": "unknown", "DOOM_BUILD_DATE": "unknown"},
                    {"DOOM_BUILD_COMMIT": "", "DOOM_BUILD_DATE": ""}):
            info = build_info(env)
            assert info["commit"] is None and info["date"] is None

    def test_a_malformed_value_never_reaches_a_page(self):
        info = build_info({
            "DOOM_BUILD_COMMIT": "<script>alert(1)</script>",
            "DOOM_BUILD_DATE": "yesterday",
        })
        assert info["commit"] is None and info["date"] is None

    def test_commit_is_lowercased_and_stripped(self):
        assert build_info({"DOOM_BUILD_COMMIT": f"  {SHA.upper()}\n"})["commit"] == SHA[:7]

    def test_reads_the_process_environment_by_default(self, monkeypatch):
        monkeypatch.setenv("DOOM_BUILD_COMMIT", SHA)
        monkeypatch.setenv("DOOM_BUILD_DATE", "2026-12-22")
        assert build_info()["commit"] == SHA[:7]


class TestAccountPageShowsIt:
    def test_signed_in_user_sees_version_date_and_short_commit(self, client, monkeypatch):
        make_user("alice")
        monkeypatch.setenv("DOOM_BUILD_COMMIT", SHA)
        monkeypatch.setenv("DOOM_BUILD_DATE", "2026-12-22")
        login(client, "alice")
        body = client.get("/account/").get_data(as_text=True)
        assert "About this build" in body
        assert f"DOOM {doom.__version__}" in body
        assert "2026-12-22" in body
        assert SHA[:7] in body
        assert SHA[:8] not in body, "only the short commit is shown"

    def test_it_sits_below_the_activity_section(self, client):
        make_user("alice")
        login(client, "alice")
        body = client.get("/account/").get_data(as_text=True)
        assert body.index("Recent activity") < body.index("About this build")

    def test_an_image_without_build_values_says_unknown(self, client, monkeypatch):
        make_user("alice")
        monkeypatch.delenv("DOOM_BUILD_COMMIT", raising=False)
        monkeypatch.delenv("DOOM_BUILD_DATE", raising=False)
        login(client, "alice")
        body = client.get("/account/").get_data(as_text=True)
        assert "built <strong>unknown</strong>" in body
        assert "<code>unknown</code>" in body

    def test_it_is_not_shown_to_someone_who_is_signed_out(self, client, monkeypatch):
        monkeypatch.setenv("DOOM_BUILD_COMMIT", SHA)
        response = client.get("/account/")
        assert response.status_code in (302, 401)
        assert SHA[:7] not in response.get_data(as_text=True)
