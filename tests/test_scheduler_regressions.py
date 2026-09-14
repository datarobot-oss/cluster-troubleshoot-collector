import asyncio
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dr_troubleshoot_collect as collector
import dr_troubleshoot_scheduler as scheduler


class TTYBuffer(io.StringIO):
    def isatty(self) -> bool:
        return True


class SchedulerRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        # Collection settings on the machine running tests must not leak into
        # the installation fixtures or select a real Kubernetes configuration.
        environment = patch.dict(
            os.environ, {"PATH": os.environ.get("PATH", "")}, clear=True
        )
        environment.start()
        self.addCleanup(environment.stop)

    def arguments(self, output: Path, *extra: str):
        args = collector.parse_arguments(
            ["--dry-run", "--output-dir", str(output), "--min-free-gib", "0", *extra]
        )
        collector.validate_args(args)
        return args

    def fake_cluster_tools(self, root: Path) -> tuple[Path, Path]:
        configuration = root / "fake-kubeconfig.json"
        configuration.write_text(json.dumps({"current-context": "cluster-a"}))
        invocations = root / "cluster-invocations.jsonl"
        program = (
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "tool = Path(sys.argv[0]).name\n"
            "args = sys.argv[1:]\n"
            "config = json.loads(Path(os.environ['KUBECONFIG']).read_text())\n"
            "if tool == 'kubectl' and args == ['config', 'current-context']:\n"
            "    print(config['current-context'])\n"
            "    sys.exit(0)\n"
            "flag = '--context=' if tool == 'kubectl' else '--kube-context='\n"
            "context = next((a[len(flag):] for a in args if a.startswith(flag)), "
            "config['current-context'])\n"
            "with open(os.environ['TEST_CLUSTER_INVOCATIONS'], 'a') as stream:\n"
            "    stream.write(json.dumps({'tool': tool, 'args': args, 'context': context}) + '\\n')\n"
            "if tool == 'helm' and args[0] == 'list':\n"
            "    print(json.dumps([{'name': 'test-release'}]))\n"
            "elif tool == 'helm':\n"
            "    print('{}')\n"
            "elif args[:2] == ['get', 'pods']:\n"
            "    print(json.dumps({'items': [{'metadata': {'name': 'test-pod'}, "
            "'spec': {'containers': [{'name': 'web'}]}, "
            "'status': {'containerStatuses': [{'name': 'web', 'restartCount': 1}]}}]}))\n"
            "elif args[0] == 'get':\n"
            "    print(json.dumps({'items': []}))\n"
            "else:\n"
            "    print('healthy')\n"
        )
        for tool in ("kubectl", "helm"):
            executable = root / tool
            executable.write_text(program, encoding="utf-8")
            executable.chmod(0o755)
        os.environ["PATH"] = str(root) + os.pathsep + os.environ["PATH"]
        os.environ["KUBECONFIG"] = str(configuration)
        os.environ["TEST_CLUSTER_INVOCATIONS"] = str(invocations)
        return configuration, invocations

    def test_no_prune_survives_saved_config_and_skips_scheduled_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self.arguments(root, "--no-prune", "--context", "cluster-a")
            run_config = root / "scheduled-run.json"
            scheduler.write_scheduled_arguments(
                run_config, collector.scheduler_command_args(source, root / "privacy.key")
            )
            scheduled = collector.parse_arguments(
                ["--scheduled-run", "--scheduled-config", str(run_config)]
            )
            with patch.object(collector.shutil, "which", return_value="/fake/kubectl"):
                collector.validate_args(scheduled)
            old_snapshot = root / "dr-troubleshoot-20000101T000000Z-status-configs.zip"
            old_snapshot.write_bytes(b"old evidence")
            with patch.object(scheduler, "prune_collector_outputs") as prune:
                collector.enforce_storage_policy(scheduled, before_collection=True)
                collector.enforce_storage_policy(scheduled, before_collection=False)
            self.assertTrue(scheduled.no_prune)
            prune.assert_not_called()
            self.assertEqual(old_snapshot.read_bytes(), b"old evidence")

    def test_installed_context_survives_switch_for_every_collection_command(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            configuration, invocations = self.fake_cluster_tools(root)
            source = self.arguments(root / "output", "--status-interval", "0")
            with (
                patch.object(collector, "COLLECTOR_DIR", root),
                patch.object(scheduler, "default_config_dir", return_value=root / "config"),
                patch.object(scheduler, "install_cron", return_value=True),
            ):
                collector.install_scheduler(source)
                run_config = scheduler.managed_run_config_path(
                    root / "run_troubleshoot_collector.sh"
                )
            configuration.write_text(json.dumps({"current-context": "cluster-b"}))
            scheduled = collector.parse_arguments(
                ["--scheduled-run", "--scheduled-config", str(run_config)]
            )
            collector.validate_args(scheduled)
            self.assertEqual(scheduled.context, "cluster-a")
            archives = asyncio.run(collector.collect_snapshot(scheduled, 1, b"x" * 32, []))
            self.assertTrue(all(path.is_file() for path in archives))
            calls = [json.loads(line) for line in invocations.read_text().splitlines()]
            self.assertGreaterEqual(len(calls), 20)
            self.assertEqual({call["context"] for call in calls}, {"cluster-a"})
            self.assertEqual(
                {tuple(call["args"][:2]) for call in calls if call["tool"] == "helm"},
                {("list", "-n"), ("history", "test-release"), ("get", "values")},
            )
            kubectl_calls = [call["args"] for call in calls if call["tool"] == "kubectl"]
            self.assertTrue(any(args[:2] == ["get", "events"] for args in kubectl_calls))
            self.assertTrue(any(args[:2] == ["get", "pods"] for args in kubectl_calls))
            self.assertTrue(any(args[0] == "logs" and "--previous" in args for args in kubectl_calls))
            self.assertTrue(any(args[0] == "logs" and "--previous" not in args for args in kubectl_calls))
            self.assertTrue(any(args[0] == "cluster-info" for args in kubectl_calls))
            self.assertEqual(json.loads(configuration.read_text())["current-context"], "cluster-b")

    def test_summary_and_installer_resolve_current_context_only_once(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = self.arguments(root / "output")
            with (
                patch.object(collector, "COLLECTOR_DIR", root),
                patch.object(scheduler, "default_config_dir", return_value=root / "config"),
                patch.object(scheduler, "install_cron", return_value=True),
                patch.object(collector, "current_kubernetes_context", side_effect=["cluster-a", "cluster-b"]) as current,
            ):
                summary = collector.render_schedule_summary(args)
                collector.install_scheduler(args)
                saved = scheduler.read_scheduled_arguments(
                    scheduler.managed_run_config_path(root / "run_troubleshoot_collector.sh")
                )
            current.assert_called_once()
            self.assertIn("cluster-a", summary)
            self.assertEqual(collector.parse_arguments(saved).context, "cluster-a")

    def test_explicit_context_does_not_resolve_current_context(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = self.arguments(root / "output", "--context", "selected-cluster")
            with (
                patch.object(collector, "COLLECTOR_DIR", root),
                patch.object(scheduler, "default_config_dir", return_value=root / "config"),
                patch.object(scheduler, "install_cron", return_value=True),
                patch.object(collector, "current_kubernetes_context") as current,
            ):
                self.assertIn("selected-cluster", collector.render_schedule_summary(args))
                collector.install_scheduler(args)
                saved = scheduler.read_scheduled_arguments(
                    scheduler.managed_run_config_path(root / "run_troubleshoot_collector.sh")
                )
            current.assert_not_called()
            self.assertEqual(collector.parse_arguments(saved).context, "selected-cluster")

    def test_unavailable_context_aborts_install_before_any_writes(self) -> None:
        for unavailable in ("<unavailable>", ""):
            with self.subTest(context=unavailable), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                args = self.arguments(root / "output")
                with (
                    patch.object(collector, "COLLECTOR_DIR", root),
                    patch.object(scheduler, "default_config_dir", return_value=root / "config"),
                    patch.object(collector, "current_kubernetes_context", return_value=unavailable),
                    patch.object(collector, "load_or_create_privacy_key") as key,
                    patch.object(scheduler, "write_scheduled_arguments") as write_config,
                    patch.object(scheduler, "install_cron") as install,
                    patch.object(scheduler, "write_prompt_state") as prompt,
                ):
                    with self.assertRaises(scheduler.SchedulerError):
                        collector.install_scheduler(args)
                key.assert_not_called()
                write_config.assert_not_called()
                install.assert_not_called()
                prompt.assert_not_called()
                self.assertEqual(list(root.iterdir()), [])

    def test_legacy_scheduled_config_requires_reinstallation_for_context(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_config = root / "scheduled-run.json"
            scheduler.write_scheduled_arguments(
                run_config, ["--scheduled-run", "--output-dir", str(root / "output")]
            )
            scheduled = collector.parse_arguments(
                ["--scheduled-run", "--scheduled-config", str(run_config)]
            )
            with patch.object(collector.shutil, "which", return_value="/fake/kubectl"):
                with self.assertRaisesRegex((SystemExit, scheduler.SchedulerError), "(?i)reinstall|install-cron"):
                    collector.validate_args(scheduled)

    def test_custom_key_parent_permissions_are_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shared = root / "shared"
            shared.mkdir(mode=0o755)
            shared.chmod(0o755)
            key = shared / "privacy.key"
            args = self.arguments(
                root / "output", "--context", "cluster-a", "--privacy-key-file", str(key)
            )
            with (
                patch.object(collector, "COLLECTOR_DIR", root),
                patch.object(scheduler, "default_config_dir", return_value=root / "config"),
                patch.object(scheduler, "install_cron", return_value=True),
            ):
                collector.install_scheduler(args)
            self.assertEqual(stat.S_IMODE(shared.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)

    def test_default_managed_key_directory_is_private(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = self.arguments(root / "output", "--context", "cluster-a")
            with (
                patch.object(collector, "COLLECTOR_DIR", root),
                patch.object(scheduler, "default_config_dir", return_value=root / "config"),
                patch.object(scheduler, "install_cron", return_value=True),
            ):
                key = scheduler.managed_privacy_key_path(root / "run_troubleshoot_collector.sh")
                key.parent.mkdir(parents=True, mode=0o755)
                key.parent.chmod(0o755)
                collector.install_scheduler(args)
            self.assertEqual(stat.S_IMODE(key.parent.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)

    def test_cron_recreates_log_directory_before_opening_log(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "harmless collector.sh"
            script.write_text("#!/bin/sh\nprintf 'collector started\\n'\n", encoding="utf-8")
            script.chmod(0o755)
            output = root / "output with spaces"
            block = scheduler.build_cron_block(
                script_path=script,
                output_dir=output,
                command_args=[],
                environ={"PATH": "/usr/bin:/bin"},
            )
            cron_line = next(line for line in block.splitlines() if not line.startswith("#"))
            shell_command = cron_line.split(maxsplit=5)[5]
            for invocation in range(2):
                with self.subTest(invocation=invocation):
                    result = subprocess.run(
                        ["/bin/sh", "-c", shell_command],
                        text=True, capture_output=True, check=False,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    log_dir = output / "collector-logs"
                    log = log_dir / "scheduler.log"
                    self.assertIn("collector started", log.read_text())
                    self.assertEqual(stat.S_IMODE(log_dir.stat().st_mode), 0o700)
                    self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)
                    shutil.rmtree(log_dir)

    def test_context_values_are_literal_arguments_for_both_tools(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _, invocations = self.fake_cluster_tools(root)
            for context in (
                "context with spaces",
                "-leading-dash",
                f"context; $(touch {root / 'forbidden'})",
            ):
                for command, flag in (
                    ("kubectl get pods", "--context="),
                    ("helm list -n dr-app", "--kube-context="),
                ):
                    with self.subTest(context=context, command=command):
                        result = asyncio.run(
                            collector.run_command("literal-context", command, 10, None, kube_context=context)
                        )
                        self.assertEqual(result.returncode, 0, result.stderr)
                        call = json.loads(invocations.read_text().splitlines()[-1])
                        self.assertEqual(call["args"][-1], flag + context)
                        self.assertEqual(call["context"], context)
            self.assertFalse((root / "forbidden").exists())

    def test_context_injection_preserves_read_only_validation(self) -> None:
        for command in (
            "kubectl delete pods test-pod",
            "kubectl logs test-pod --follow",
            "helm upgrade test-release chart",
        ):
            with self.subTest(command=command), patch.object(
                collector.asyncio, "create_subprocess_exec"
            ) as spawn:
                with self.assertRaises(collector.UnsafeCommandError):
                    asyncio.run(
                        collector.run_command("unsafe", command, 10, None, kube_context="cluster-a")
                    )
                spawn.assert_not_called()

    def test_optional_schedule_offer_handles_unavailable_context(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = self.arguments(root / "output")
            args.dry_run = False
            output = TTYBuffer()
            errors = io.StringIO()
            with (
                patch("sys.stdin", TTYBuffer("y\n")),
                patch("sys.stdout", output),
                patch("sys.stderr", errors),
                patch.object(collector, "current_kubernetes_context", return_value="<unavailable>"),
                patch.object(scheduler, "prompt_was_answered", return_value=False),
                patch.object(scheduler, "install_cron") as install,
            ):
                collector.maybe_offer_scheduler(args)
            install.assert_not_called()
            self.assertIn("context", (output.getvalue() + errors.getvalue()).lower())

    def test_optional_install_failure_does_not_fail_completed_collection(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            args = self.arguments(Path(directory), "--context", "cluster-a")
            args.dry_run = False
            errors = io.StringIO()
            with (
                patch("sys.stdin", TTYBuffer("y\n")),
                patch("sys.stdout", TTYBuffer()),
                patch("sys.stderr", errors),
                patch.object(scheduler, "prompt_was_answered", return_value=False),
                patch.object(
                    collector, "install_scheduler",
                    side_effect=scheduler.SchedulerError("crontab was not found"),
                ) as install,
            ):
                collector.maybe_offer_scheduler(args)
            install.assert_called_once_with(args)
            self.assertIn("Collection completed; schedule not installed", errors.getvalue())
            self.assertIn("crontab was not found", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
