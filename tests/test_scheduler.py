import io
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import dr_troubleshoot_collect as collector
import dr_troubleshoot_scheduler as scheduler


class FakeCrontab:
    def __init__(self, content: str = "") -> None:
        self.content = content
        self.writes = 0

    def __call__(self, argv, *, input, text, capture_output, check):
        self.assert_common(text, capture_output, check)
        if argv == ["crontab", "-l"]:
            if not self.content:
                return subprocess.CompletedProcess(argv, 1, "", "no crontab for user")
            return subprocess.CompletedProcess(argv, 0, self.content, "")
        if argv == ["crontab", "-"]:
            self.content = input
            self.writes += 1
            return subprocess.CompletedProcess(argv, 0, "", "")
        raise AssertionError(argv)

    def assert_common(self, text, capture_output, check) -> None:
        if text is not True or capture_output is not True or check is not False:
            raise AssertionError("unexpected subprocess options")


class TTYInput(io.StringIO):
    def isatty(self) -> bool:
        return True


class TTYOutput(io.StringIO):
    def isatty(self) -> bool:
        return True


class SchedulerTests(unittest.TestCase):
    def test_default_state_directory_is_outside_the_checkout(self) -> None:
        self.assertEqual(
            scheduler.default_state_dir({"HOME": "/home/customer"}),
            Path("/home/customer/.local/state/datarobot/troubleshoot-collector"),
        )
        self.assertEqual(
            scheduler.default_state_dir(
                {"HOME": "/home/customer", "XDG_STATE_HOME": "/var/customer-state"}
            ),
            Path("/var/customer-state/datarobot/troubleshoot-collector"),
        )

    def test_schedule_minute_is_stable_and_spread_away_from_zero(self) -> None:
        first = scheduler.schedule_minute("support-host-01")
        self.assertEqual(first, scheduler.schedule_minute("support-host-01"))
        self.assertGreaterEqual(first, 5)
        self.assertLessEqual(first, 54)

    def test_cron_block_uses_absolute_paths_and_safety_flags(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            script = root / "run collector.sh"
            output = root / "state with spaces"
            block = scheduler.build_cron_block(
                script_path=script,
                output_dir=output,
                command_args=[
                    "--scheduled-run",
                    "--output-dir",
                    str(output),
                    "--privacy-key-file",
                    str(root / "privacy.key"),
                    "--retain-hours",
                    "72",
                ],
                schedule_hours=3,
                environ={"PATH": "/usr/bin:/bin", "KUBECONFIG": str(root / "kube config")},
                hostname="host-a",
            )

        self.assertIn("*/3 * * *", block)
        self.assertIn("--scheduled-run", block)
        self.assertIn("--privacy-key-file", block)
        self.assertIn("--retain-hours", block)
        self.assertIn("scheduler.log", block)
        self.assertIn("BEGIN DATAROBOT TROUBLESHOOT COLLECTOR", block)
        self.assertIn(str(script.resolve()), block)

    def test_managed_run_config_is_private_and_round_trips_arguments(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "scheduled-run.json"
            expected = ["--namespace", "dr-prod", "--grep=error|failed"]

            scheduler.write_scheduled_arguments(path, expected)

            self.assertEqual(scheduler.read_scheduled_arguments(path), expected)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_cron_line_stays_bounded_when_interactive_path_is_very_long(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            long_path = os.pathsep.join(
                str(root / ("path-segment-" + str(index))) for index in range(100)
            )
            block = scheduler.build_cron_block(
                script_path=root / "run.sh",
                output_dir=root / "output",
                command_args=[
                    "--scheduled-run",
                    "--scheduled-config",
                    str(root / "scheduled-run.json"),
                ],
                environ={"PATH": long_path},
                hostname="host-short-line",
            )

        self.assertLess(len(block.splitlines()[2]), 1000)

    def test_install_is_idempotent_and_preserves_unrelated_entries(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            script = Path(temp_dir) / "collector.sh"
            block = scheduler.build_cron_block(
                script_path=script,
                output_dir=Path(temp_dir) / "output",
                command_args=["--scheduled-run"],
                hostname="host-b",
            )
            fake = FakeCrontab("17 2 * * * /usr/local/bin/backup\n")

            self.assertTrue(scheduler.install_cron(block, script, runner=fake))
            self.assertIn("/usr/local/bin/backup", fake.content)
            self.assertIn(block, fake.content)
            self.assertFalse(scheduler.install_cron(block, script, runner=fake))
            self.assertEqual(fake.writes, 1)

    def test_remove_deletes_only_this_installations_block(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            script = Path(temp_dir) / "collector.sh"
            block = scheduler.build_cron_block(
                script_path=script,
                output_dir=Path(temp_dir) / "output",
                command_args=["--scheduled-run"],
                hostname="host-c",
            )
            fake = FakeCrontab("MAILTO=ops@example.test\n" + block + "\n")

            self.assertTrue(scheduler.remove_cron(script, runner=fake))
            self.assertEqual(fake.content, "MAILTO=ops@example.test\n")
            self.assertFalse(scheduler.remove_cron(script, runner=fake))

    def test_scheduled_lock_rejects_overlap(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir)
            with scheduler.scheduled_run_lock(output):
                with self.assertRaises(scheduler.ScheduledRunAlreadyActive):
                    with scheduler.scheduled_run_lock(output):
                        pass

    def test_pruning_removes_a_whole_old_snapshot_set(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir)
            logs = output / "collector-logs"
            logs.mkdir()
            stamp = "20260101T000000Z"
            paths = [
                output / f"snapshot-{stamp}",
                output / f"dr-troubleshoot-{stamp}-status-configs.zip",
                output / f"dr-troubleshoot-{stamp}-combined-logs.zip",
                logs / f"dr-troubleshoot-{stamp}-collector.log",
            ]
            paths[0].mkdir()
            (paths[0] / "evidence.txt").write_text("old", encoding="utf-8")
            for path in paths[1:]:
                path.write_text("old", encoding="utf-8")
            for path in paths:
                os.utime(path, (1, 1))

            report = scheduler.prune_collector_outputs(
                output,
                retain_seconds=3600,
                max_storage_bytes=0,
                now=time.time(),
            )

            self.assertEqual(report.removed_sets, (stamp,))
            self.assertTrue(all(not path.exists() for path in paths))

    def test_storage_cap_keeps_the_protected_current_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir)
            old = output / "snapshot-old"
            current = output / "snapshot-current"
            old.mkdir()
            current.mkdir()
            (old / "data").write_bytes(b"a" * 20)
            (current / "data").write_bytes(b"b" * 20)
            os.utime(old, (1, 1))
            os.utime(current, (2, 2))

            report = scheduler.prune_collector_outputs(
                output,
                retain_seconds=0,
                max_storage_bytes=25,
                protected_stamps=("current",),
            )

            self.assertFalse(old.exists())
            self.assertTrue(current.exists())
            self.assertEqual(report.removed_sets, ("old",))

    def test_active_snapshot_marker_prevents_pruning(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir)
            active = output / "snapshot-active"
            active.mkdir()
            (active / "data").write_bytes(b"a" * 20)
            (active / ".collection-in-progress").write_text(
                '{"pid": %d}\n' % os.getpid(), encoding="utf-8"
            )
            os.utime(active, (1, 1))

            report = scheduler.prune_collector_outputs(
                output,
                retain_seconds=1,
                max_storage_bytes=1,
                now=time.time(),
            )

            self.assertTrue(active.exists())
            self.assertEqual(report.removed_sets, ())

    def test_low_free_space_prunes_then_reports_remaining_pressure(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir)
            old = output / "snapshot-old"
            old.mkdir()
            (old / "data").write_bytes(b"x")
            report = scheduler.prune_collector_outputs(
                output,
                retain_seconds=0,
                max_storage_bytes=0,
                min_free_bytes=100,
                disk_usage=lambda _path: SimpleNamespace(total=1000, used=950, free=50),
            )

            self.assertFalse(old.exists())
            self.assertLess(report.free_bytes, 100)


class CollectorSchedulerIntegrationTests(unittest.TestCase):
    def test_public_defaults_are_three_hours_and_three_days(self) -> None:
        with patch.dict(
            os.environ,
            {
                "HOME": "/home/customer",
                "DR_EXTRA_ARGS": "",
                "DR_TROUBLESHOOT_OUTPUT_DIR": "",
                "DR_RETAIN_HOURS": "",
                "DR_MAX_STORAGE_GIB": "",
                "DR_MIN_FREE_GIB": "",
                "DR_SCHEDULE_HOURS": "",
            },
            clear=False,
        ):
            args = collector.parse_arguments(["--dry-run"])

        self.assertEqual(args.schedule_hours, 3)
        self.assertEqual(args.retain_hours, 72)
        self.assertEqual(args.max_storage_gib, 10)
        self.assertEqual(args.min_free_gib, 2)
        self.assertEqual(
            args.output_dir,
            Path("/home/customer/.local/state/datarobot/troubleshoot-collector"),
        )

    def test_dry_run_never_offers_scheduler_installation(self) -> None:
        args = collector.parse_arguments(["--dry-run"])
        stdin = TTYInput("y\n")
        stdout = TTYOutput()
        with (
            patch("sys.stdin", stdin),
            patch("sys.stdout", stdout),
            patch.object(collector, "install_scheduler") as install,
            patch.object(scheduler, "prompt_was_answered", return_value=False),
        ):
            collector.maybe_offer_scheduler(args)

        install.assert_not_called()

    def test_scheduled_run_ignores_foreground_extra_args_and_forces_quiet(self) -> None:
        with patch.dict(
            os.environ,
            {
                "DR_EXTRA_ARGS": "--duration 24h --snapshot-interval 1h --verbose",
                "DR_VERBOSE": "true",
                "DR_RETAIN_HOURS": "not-a-number",
            },
            clear=False,
        ):
            args = collector.parse_arguments(["--scheduled-run", "--quiet"])

        self.assertIsNone(args.duration)
        self.assertIsNone(args.snapshot_interval)
        self.assertFalse(args.verbose)
        self.assertTrue(args.quiet)
        self.assertEqual(args.retain_hours, 72)

    def test_generated_scheduled_arguments_round_trip_through_public_parser(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = collector.parse_arguments(
                [
                    "--dry-run", "--output-dir", temp_dir, "--namespace", "dr-prod",
                    "--context", "production",
                ]
            )
            collector.validate_args(source)
            generated = collector.scheduler_command_args(
                source, Path(temp_dir) / "privacy.key"
            )
            run_config = Path(temp_dir) / "scheduled-run.json"
            scheduler.write_scheduled_arguments(run_config, generated)
            with (
                patch.dict(os.environ, {"DR_EXTRA_ARGS": ""}, clear=False),
                patch.object(collector.shutil, "which", return_value="/usr/bin/kubectl"),
            ):
                scheduled = collector.parse_arguments(
                    [
                        "--scheduled-run",
                        "--scheduled-config",
                        str(run_config),
                    ]
                )
                collector.validate_args(scheduled)

        self.assertTrue(scheduled.scheduled_run)
        self.assertEqual(scheduled.namespace, "dr-prod")
        self.assertEqual(scheduled.output_dir, Path(temp_dir).resolve())
        self.assertEqual(scheduled.retain_hours, 72)
        self.assertIsNone(scheduled.duration)

    def test_install_writes_private_config_and_uses_a_short_cron_command(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            collector_dir = root / "collector"
            collector_dir.mkdir()
            args = collector.parse_arguments(
                [
                    "--dry-run", "--output-dir", str(root / "output"),
                    "--context", "production",
                ]
            )
            collector.validate_args(args)
            with (
                patch.object(collector, "COLLECTOR_DIR", collector_dir),
                patch.object(scheduler, "default_config_dir", return_value=root / "config"),
                patch.object(scheduler, "install_cron", return_value=True) as install,
            ):
                changed = collector.install_scheduler(args)
                wrapper = collector_dir / "run_troubleshoot_collector.sh"
                run_config = scheduler.managed_run_config_path(wrapper)

            block = install.call_args.args[0]
            self.assertTrue(changed)
            self.assertTrue(run_config.is_file())
            self.assertEqual(run_config.stat().st_mode & 0o777, 0o600)
            self.assertIn("--scheduled-config", block)
            self.assertNotIn("--privacy-key-file", block)
            self.assertLess(len(block.splitlines()[2]), 1000)

    def test_prompt_decline_is_recorded_without_installing(self) -> None:
        args = collector.parse_arguments([])
        stdin = TTYInput("n\n")
        stdout = TTYOutput()
        with (
            patch("sys.stdin", stdin),
            patch("sys.stdout", stdout),
            patch.object(collector, "install_scheduler") as install,
            patch.object(collector, "render_schedule_summary", return_value="summary"),
            patch.object(scheduler, "prompt_was_answered", return_value=False),
            patch.object(scheduler, "write_prompt_state") as write_state,
        ):
            collector.maybe_offer_scheduler(args)

        install.assert_not_called()
        write_state.assert_called_once()
        self.assertEqual(write_state.call_args.args[1], "declined")


if __name__ == "__main__":
    unittest.main()
