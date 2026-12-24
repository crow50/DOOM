"""Which role the DSN signs in as (#50).

``web`` signs in as the application role. The one-shot ``migrate`` service signs
in as the schema owner through DB_CONNECT_*, while APP_DB_USER keeps naming the
application role, which ``flask db-grants`` revokes from.
"""

import pytest

from doom import config

PW_APP = "app-password-0123456789"
PW_ADMIN = "admin-password-0123456789"


@pytest.fixture
def env(monkeypatch, tmp_path):
    for name in ("DATABASE_URL", "DB_CONNECT_USER", "DB_CONNECT_PASSWORD", "DB_CONNECT_PASSWORD_FILE",
                 "APP_DB_PASSWORD", "APP_DB_PASSWORD_FILE", "APP_DB_USER"):
        monkeypatch.delenv(name, raising=False)
    app_file = tmp_path / "app_pw"
    app_file.write_text(PW_APP)
    admin_file = tmp_path / "admin_pw"
    admin_file.write_text(PW_ADMIN)
    monkeypatch.setenv("APP_DB_PASSWORD_FILE", str(app_file))
    return monkeypatch, admin_file


def test_by_default_the_dsn_uses_the_application_role(env):
    assert config._database_url().startswith(f"postgresql+psycopg://doom_app:{PW_APP}@db:5432/")


def test_db_connect_user_signs_in_as_the_admin_with_its_own_password_file(env):
    monkeypatch, admin_file = env
    monkeypatch.setenv("DB_CONNECT_USER", "doom_admin")
    monkeypatch.setenv("DB_CONNECT_PASSWORD_FILE", str(admin_file))

    assert config._database_url().startswith(f"postgresql+psycopg://doom_admin:{PW_ADMIN}@db:5432/")
    # The role the privilege rules revoke from is still the application's.
    assert config.app_db_role() == "doom_app"


def test_db_connect_user_without_its_password_refuses_to_start(env):
    monkeypatch, _ = env
    monkeypatch.setenv("DB_CONNECT_USER", "doom_admin")

    with pytest.raises(config.ConfigError):
        config._database_url()
