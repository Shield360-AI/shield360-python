"""shield360-instrument accepts both flag spellings and reports the real package version."""

from importlib.metadata import PackageNotFoundError, version

import pytest

from shield360.cli import main as cli
from shield360.cli.config import get_cli_parameters


@pytest.mark.parametrize(
    "argv",
    [
        ["--environment", "production", "--application-name", "myapp",
         "--otlp-endpoint", "https://example.test", "--disabled-instrumentors", "chromadb",
         "--disable-batch", "python", "app.py", "--port", "8000"],
        ["--environment", "production", "--application_name", "myapp",
         "--otlp_endpoint", "https://example.test", "--disabled_instrumentors", "chromadb",
         "--disable_batch", "python", "app.py", "--port", "8000"],
    ],
)
def test_hyphen_and_underscore_flags_parse_the_same(argv):
    args, target = cli.parse_arguments(argv)
    assert args.environment == "production"
    assert args.application_name == "myapp"
    assert args.otlp_endpoint == "https://example.test"
    assert args.disabled_instrumentors == "chromadb"
    assert args.disable_batch is True
    assert target == ["python", "app.py", "--port", "8000"]


def test_every_cli_parameter_has_a_hyphenated_flag_in_help(capsys):
    with pytest.raises(SystemExit):
        cli.parse_arguments(["--help"])
    out = capsys.readouterr().out
    for name in get_cli_parameters():
        assert f"--{name.replace('_', '-')}" in out
    # Every flag used in the help examples must be one the parser accepts.
    assert "--deployment-environment" not in out


def test_flags_map_to_environment_variables(monkeypatch):
    monkeypatch.delenv("OTEL_DEPLOYMENT_ENVIRONMENT", raising=False)
    params = get_cli_parameters()
    env_var = params["environment"]["env_var"]
    monkeypatch.delenv(env_var, raising=False)
    args, _ = cli.parse_arguments(["--environment", "staging", "python", "app.py"])
    cli.set_environment_from_cli_args(args)
    import os

    assert os.environ[env_var] == "staging"


def test_version_prints_the_package_version(capsys):
    try:
        expected = version("shield360")
    except PackageNotFoundError:
        expected = "unknown"
    with pytest.raises(SystemExit):
        cli.parse_arguments(["--version"])
    out = capsys.readouterr().out.strip()
    assert out == f"shield360-instrument {expected}"
    assert out != "shield360-instrument 1.0.0" or expected == "1.0.0"
