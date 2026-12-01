"""Tests for F3 fix — ``jarvis agent ask --yes`` must default to OFF."""

from __future__ import annotations


class TestAgentAskYesDefault:
    """Verify the --yes/--no-yes default is False (safe default)."""

    def test_yes_flag_defaults_to_false(self):
        """The ``auto_approve`` parameter of ``agent ask`` must default to
        False so tool calls require explicit confirmation."""
        from openjarvis.cli.agent_cmd import ask as ask_cmd

        # ``ask_cmd`` is a click.Command; its params list contains the
        # --yes/--no-yes Option whose ``default`` we inspect.
        yes_param = None
        for param in ask_cmd.params:
            if param.name == "auto_approve":
                yes_param = param
                break

        assert yes_param is not None, (
            "Could not find 'auto_approve' parameter on 'agent ask' command"
        )
        assert yes_param.default is False, (
            f"Expected default=False for --yes flag, got {yes_param.default!r}"
        )

    def test_help_text_says_off_by_default(self):
        """The help string should indicate that the default is off."""
        from openjarvis.cli.agent_cmd import ask as ask_cmd

        yes_param = None
        for param in ask_cmd.params:
            if param.name == "auto_approve":
                yes_param = param
                break

        assert yes_param is not None
        assert "off" in yes_param.help.lower(), (
            f"Help text should mention 'off' as the default, got: {yes_param.help!r}"
        )
