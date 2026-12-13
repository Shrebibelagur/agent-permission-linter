"""CLI. v0.1 is read-only; there is no `apply` command."""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Annotated

import typer

from apl import idmask
from apl.collectors.entra import ENV_VARS, EntraError, collect_live, collect_mock
from apl.idmask import SaltError
from apl.inventory import build_inventory
from apl.parsers.mcp_config import ConfigParseError
from apl.redact import scrub, set_show_urls

# show_locals stays off: a crash must never print a local holding a credential.
app = typer.Typer(
    add_completion=False,
    help="Agent Permission Linter (read-only).",
    pretty_exceptions_show_locals=False,
)

_CONNECT_WARNING = (
    "WARNING: --connect would launch/contact MCP servers (executes third-party code, "
    "sends credentials). Live connection is not implemented in v0.1. Use --tools with a "
    "saved tools/list result instead."
)

_SHOW_IDS_WARNING = (
    "WARNING: --show-ids prints real tenant, client and object ids, here and in any --out file. "
    "For local debugging only: do not share this output. Secrets stay redacted."
)

_SHOW_URLS_WARNING = (
    "WARNING: --show-urls prints full URLs, and a URL path can hold a secret. For local debugging "
    "only: do not share this output. Userinfo and query strings stay removed."
)

_ENTRA_NOTICE = (
    "NOTICE: --entra reads your tenant through Microsoft Graph. Read-only: GET requests only, "
    "nothing in Entra is changed."
)


_SHOW_URLS_HELP = "Print full URLs (local debugging only). Userinfo and query stay removed."
_FREE_TEXT_NOTICE = "data_classification labels are not masked: review before sharing"
_SHOW_IDS_HELP = "Print real Entra ids (local debugging only). Secrets stay redacted."
_ANONYMISE_HELP = (
    "Replace Entra display names and server, agent and owner names with pseudonyms, and inventory "
    "commands, args and urls with placeholders. "
    "Finding titles and permission names still print."
)


class Format(StrEnum):
    md = "md"
    json = "json"
    sarif = "sarif"


class FailOn(StrEnum):
    none = "none"
    low = "low"
    medium = "medium"
    high = "high"


class UnexpectedError(RuntimeError):
    """A crash, with its message scrubbed and the original exception and frames dropped."""


def _clean(text: str) -> str:
    try:
        return scrub(text)
    except SaltError:  # no salt means no pseudonyms, so nothing unscrubbed may be shown
        return "message withheld: no identifier salt available"


def _say(text: str, fg: str = "yellow") -> None:
    typer.secho(_clean(text), fg=fg, err=True)


@contextmanager
def _scrubbed(
    show_ids: bool = False, anonymise_names: bool = False, show_urls: bool = False
) -> Iterator[None]:
    """Nothing raised in here leaves with an unscrubbed message or traceback. --show-ids holds
    only for this block, and only ever affects identifiers: see apl.redact.scrub."""
    idmask.set_show_ids(show_ids)
    idmask.set_anonymise_names(anonymise_names)
    set_show_urls(show_urls)
    try:
        if show_ids:
            _say(_SHOW_IDS_WARNING)
        if show_urls:
            _say(_SHOW_URLS_WARNING)
        yield
    except (typer.Exit, typer.Abort):
        raise
    except Exception as e:
        raise UnexpectedError(f"{type(e).__name__}: {_clean(str(e))}") from None
    finally:
        idmask.set_show_ids(False)
        idmask.set_anonymise_names(False)
        set_show_urls(False)


def _print_version(value: bool) -> None:
    if value:
        from apl import __version__

        typer.echo(f"apl {__version__}")
        raise typer.Exit()


@app.callback()
def _root(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_print_version,
            is_eager=True,
            help="Print the version and exit.",
        ),
    ] = False,
) -> None:
    """Agent Permission Linter."""


@app.command()
def inventory(
    config: Annotated[list[Path], typer.Option("--config", "-c", help="MCP client config JSON")],
    agent: Annotated[Path | None, typer.Option("--agent", "-a", help="agent.yaml")] = None,
    tools: Annotated[
        list[Path] | None, typer.Option("--tools", "-t", help="saved tools/list JSON (offline)")
    ] = None,
    connect: Annotated[
        bool, typer.Option("--connect", help="Connect to MCP servers to list tools (NOT in v0.1)")
    ] = False,
    show_ids: Annotated[bool, typer.Option("--show-ids", help=_SHOW_IDS_HELP)] = False,
    anonymise_names: Annotated[
        bool, typer.Option("--anonymise-names", help=_ANONYMISE_HELP)
    ] = False,
    show_urls: Annotated[bool, typer.Option("--show-urls", help=_SHOW_URLS_HELP)] = False,
) -> None:
    """Parse configs offline and print the redacted inventory as JSON."""
    from apl.report.common import inventory_data

    if connect:
        _say(_CONNECT_WARNING)
        raise typer.Exit(2)
    with _scrubbed(show_ids, anonymise_names, show_urls):
        try:
            inv = build_inventory(config, agent, tools)
            text = scrub(json.dumps(inventory_data(inv), indent=2, ensure_ascii=False))
        except (ConfigParseError, SaltError) as e:
            _say(f"error: {e}", "red")
            raise typer.Exit(1) from None
        for w in inv.warnings:
            _say(f"warning: {w}")
        if anonymise_names:
            _say(_FREE_TEXT_NOTICE)
        typer.echo(text)


def render(report, fmt: Format) -> str:
    from apl.report import render as render_report

    return render_report(report, fmt.value)


@app.command()
def scan(
    config: Annotated[list[Path], typer.Option("--config", "-c", help="MCP client config JSON")],
    agent: Annotated[Path | None, typer.Option("--agent", "-a", help="agent.yaml")] = None,
    tools: Annotated[
        list[Path] | None, typer.Option("--tools", "-t", help="saved tools/list JSON (offline)")
    ] = None,
    fmt: Annotated[Format, typer.Option("--format", "-f", help="report format")] = Format.md,
    out: Annotated[Path | None, typer.Option("--out", "-o", help="write report here")] = None,
    fail_on: Annotated[
        FailOn, typer.Option("--fail-on", help="exit 1 if a finding is at/above this severity")
    ] = FailOn.none,
    connect: Annotated[
        bool, typer.Option("--connect", help="Connect to MCP servers to list tools (NOT in v0.1)")
    ] = False,
    entra: Annotated[
        bool,
        typer.Option(
            "--entra", help="Read Entra via Graph (GET only). Needs " + ", ".join(ENV_VARS)
        ),
    ] = False,
    entra_mock: Annotated[
        Path | None,
        typer.Option("--entra-mock", help="Use saved Graph responses from this directory"),
    ] = None,
    show_ids: Annotated[bool, typer.Option("--show-ids", help=_SHOW_IDS_HELP)] = False,
    anonymise_names: Annotated[
        bool, typer.Option("--anonymise-names", help=_ANONYMISE_HELP)
    ] = False,
    show_urls: Annotated[bool, typer.Option("--show-urls", help=_SHOW_URLS_HELP)] = False,
    strict: Annotated[
        bool,
        typer.Option("--strict", help="Escalate borderline findings (see docs/strict.md)"),
    ] = False,
    compare_against: Annotated[
        Path | None,
        typer.Option(
            "--compare-against",
            help="Path to a previous JSON report; emit a delta against it",
        ),
    ] = None,
    fail_on_new: Annotated[
        FailOn,
        typer.Option(
            "--fail-on-new",
            help="Exit 1 only if a NEW finding is at/above this severity "
            "(requires --compare-against)",
        ),
    ] = FailOn.none,
) -> None:
    """Inventory + rules, then a report. Exit 0 ok, 1 findings at/above --fail-on, 2 error."""
    with _scrubbed(show_ids, anonymise_names, show_urls):
        _run_scan(
            config, agent, tools, fmt, out, fail_on, connect, entra, entra_mock, strict,
            compare_against, fail_on_new,
        )


def _run_scan(
    config, agent, tools, fmt, out, fail_on, connect, entra, entra_mock, strict,
    compare_against, fail_on_new,
) -> None:
    from apl.scan import exceeds_threshold, run_scan

    if connect:
        _say(_CONNECT_WARNING)
        raise typer.Exit(2)
    if entra and entra_mock is not None:
        _say("error: use --entra or --entra-mock, not both", "red")
        raise typer.Exit(2)
    collector = None
    if entra:
        _say(_ENTRA_NOTICE)
        collector = collect_live
    elif entra_mock is not None:
        collector = partial(collect_mock, entra_mock)
    try:
        report = run_scan(config, agent, tools, entra=collector)
        if strict:
            from apl.scan import apply_strict
            report = apply_strict(report)
        if compare_against is not None:
            from apl.delta import compute_delta
            from apl.scan import BaselineError, load_baseline
            try:
                baseline = load_baseline(compare_against)
            except BaselineError as e:
                _say(f"error: {e}", "red")
                raise typer.Exit(2) from None
            report = report.model_copy(update={"delta": compute_delta(report, baseline)})
        text = render(report, fmt)
    except (ConfigParseError, EntraError, SaltError) as e:
        _say(f"error: {e}", "red")
        raise typer.Exit(2) from None
    for w in report.inventory.warnings:
        _say(f"warning: {w}")
    if idmask.anonymising_names():
        _say(_FREE_TEXT_NOTICE)
    if out is None:
        typer.echo(text)
    else:
        try:
            out.write_text(text, encoding="utf-8")
        except OSError as e:
            _say(f"error: cannot write {out}: {e.strerror}", "red")
            raise typer.Exit(2) from None
        _say(f"report written to {out}")
    if fail_on_new != FailOn.none:
        if compare_against is None:
            _say("error: --fail-on-new requires --compare-against", "red")
            raise typer.Exit(2)
        from apl.delta import exceeds_new_threshold
        if exceeds_new_threshold(report, fail_on_new.value):
            raise typer.Exit(1)
    if exceeds_threshold(report, fail_on.value):
        raise typer.Exit(1)


if __name__ == "__main__":
    app()
