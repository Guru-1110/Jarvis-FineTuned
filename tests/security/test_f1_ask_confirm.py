"""Tests for F1 fix — confirm_callback in ``jarvis ask`` must not auto-approve."""

from __future__ import annotations

import io
import sys
from pathlib import Path
from unittest import mock


class TestInteractiveConfirm:
    """Unit tests for the ``_interactive_confirm`` helper."""

    def test_denies_when_stdin_is_not_a_tty(self):
        """Non-TTY stdin (e.g. piped input, CI) must always deny."""
        from openjarvis.cli.ask import _interactive_confirm

        # Replace stdin with a non-TTY stream
        fake_stdin = io.StringIO()
        with mock.patch.object(sys, "stdin", fake_stdin):
            assert _interactive_confirm("Run rm -rf /?") is False

    def test_denies_when_user_says_no(self):
        """When the user answers 'n', the callback must return False."""
        from openjarvis.cli.ask import _interactive_confirm

        fake_stdin = mock.MagicMock()
        fake_stdin.isatty.return_value = True

        with (
            mock.patch.object(sys, "stdin", fake_stdin),
            mock.patch("click.confirm", return_value=False),
        ):
            assert _interactive_confirm("Run rm -rf /?") is False

    def test_approves_when_user_says_yes(self):
        """When the user answers 'y', the callback must return True."""
        from openjarvis.cli.ask import _interactive_confirm

        fake_stdin = mock.MagicMock()
        fake_stdin.isatty.return_value = True

        with (
            mock.patch.object(sys, "stdin", fake_stdin),
            mock.patch("click.confirm", return_value=True),
        ):
            assert _interactive_confirm("Run ls?") is True


class TestAskModuleNoAutoApprove:
    """Verify that the ask module no longer contains auto-approve lambdas."""

    def test_no_lambda_true_in_source(self):
        """Scan the source of ask.py for 'lambda prompt: True' or
        'lambda _prompt: True' — neither should appear."""
        source = (
            Path(__file__).resolve().parents[2]
            / "src"
            / "openjarvis"
            / "cli"
            / "ask.py"
        ).read_text(encoding="utf-8")

        assert "lambda prompt: True" not in source, (
            "ask.py still contains an auto-approve lambda"
        )
        assert "lambda _prompt: True" not in source, (
            "ask.py still contains an auto-approve lambda (underscore variant)"
        )
