import asyncio
import io
import os
import json
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import AsyncMock, patch

import dr_troubleshoot_collect as collector
from dr_troubleshoot_common import ConfigurationError, parse_env_file
from dr_troubleshoot_privacy import (
    PrivacyContext,
    PrivacyError,
    apply_privacy_to_collector_output,
    load_or_create_privacy_key,
    sanitize_json,
)


class EnvironmentParsingTests(unittest.TestCase):
    def test_terminal_output_defaults_to_compact_and_supports_verbose(self) -> None:
        with patch.dict(os.environ, {"DR_EXTRA_ARGS": "", "DR_VERBOSE": "false"}):
            compact = collector.parse_arguments(["--dry-run"])
            verbose = collector.parse_arguments(["--dry-run", "--verbose"])

        self.assertFalse(compact.verbose)
        self.assertFalse(compact.quiet)
        self.assertTrue(verbose.verbose)
        self.assertFalse(verbose.quiet)

    def test_privacy_defaults_are_strict_and_fail_closed_cannot_be_disabled(self) -> None:
        with patch.dict(
            os.environ,
            {
                "DR_EXTRA_ARGS": "",
                "DR_PRIVACY_MODE": "strict",
                "DR_PRIVACY_FAIL_CLOSED": "false",
            },
            clear=False,
        ):
            args = collector.parse_arguments([])

        self.assertEqual(args.privacy_mode, "strict")
        self.assertEqual(args.privacy_network, "pseudonymize")
        self.assertTrue(args.privacy_fail_closed)

    def test_invalid_privacy_mode_from_environment_is_rejected(self) -> None:
        with patch.dict(
            os.environ,
            {"DR_EXTRA_ARGS": "", "DR_PRIVACY_MODE": "unsupported"},
            clear=False,
        ):
            args = collector.parse_arguments(["--dry-run"])
            with self.assertRaisesRegex(SystemExit, "must be one of"):
                collector.validate_args(args)

    def test_invalid_network_privacy_policy_from_environment_is_rejected(self) -> None:
        with patch.dict(
            os.environ,
            {"DR_EXTRA_ARGS": "", "DR_PRIVACY_NETWORK": "unsupported"},
            clear=False,
        ):
            args = collector.parse_arguments(["--dry-run"])
            with self.assertRaisesRegex(SystemExit, "must be one of"):
                collector.validate_args(args)

    def test_startup_notice_explains_transfer_boundary_before_collection(self) -> None:
        args = collector.parse_arguments(["--dry-run"])
        notice = collector.render_privacy_startup_notice(args)

        self.assertIn("Collection has not started", notice)
        self.assertIn("no log-upload or telemetry step", notice)
        self.assertIn("does not send evidence", notice)
        self.assertIn("mandatory residual scan", notice)
        self.assertIn("Secure deletion is not claimed", notice)
        self.assertIn("No LLM, model endpoint, analyzer", notice)
        self.assertIn("names are retained unless", notice)
        self.assertIn("high-confidence privacy pattern", notice)
        self.assertIn("project, dataset, application-job", notice)
        self.assertIn("metadata UIDs remain unchanged", notice)
        self.assertIn("Network policy: pseudonymize", notice)

    def test_startup_notice_discloses_private_ip_retention(self) -> None:
        args = collector.parse_arguments(
            ["--dry-run", "--privacy-network", "retain-private"]
        )
        notice = collector.render_privacy_startup_notice(args)

        self.assertIn("Network policy: retain-private", notice)
        self.assertIn("intentionally retained", notice)
        self.assertIn("internal network topology", notice)
        self.assertIn("public IP addresses remain pseudonymized", notice)

    def test_public_collector_has_no_analyzer_cli(self) -> None:
        with (
            patch("sys.stderr", new=io.StringIO()),
            self.assertRaises(SystemExit) as error,
        ):
            collector.parse_arguments(["--dry-run", "--analyze-logs"])

        self.assertEqual(error.exception.code, 2)

    def test_default_log_limit_bounds_each_container_request(self) -> None:
        with patch.dict(os.environ, {"DR_EXTRA_ARGS": ""}, clear=False):
            args = collector.parse_arguments(["--dry-run"])

        self.assertEqual(args.log_limit_bytes, 50 * 1024 * 1024)

    def test_env_file_is_parsed_without_executing_shell_code(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            marker = root / "must-not-exist"
            env_path = root / ".env"
            env_path.write_text(
                "DR_NAMESPACE=customer-prod\n"
                'DR_EXTRA_ARGS="--grep timeout or refused"\n'
                f'DR_CORE_NAMESPACE="$(touch {marker})"\n',
                encoding="utf-8",
            )

            values = parse_env_file(env_path)

            self.assertEqual(values["DR_NAMESPACE"], "customer-prod")
            self.assertEqual(values["DR_EXTRA_ARGS"], "--grep timeout or refused")
            self.assertEqual(values["DR_CORE_NAMESPACE"], f"$(touch {marker})")
            self.assertFalse(marker.exists())

    def test_env_file_rejects_unknown_settings(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            env_path = Path(temp_dir) / ".env"
            env_path.write_text("PATH=/tmp/untrusted\n", encoding="utf-8")

            with self.assertRaisesRegex(ConfigurationError, "Unsupported collector setting"):
                parse_env_file(env_path)

    def test_collector_loads_supported_env_file_before_argument_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            env_path = Path(temp_dir) / ".env"
            env_path.write_text("DR_NAMESPACE=from-safe-file\n", encoding="utf-8")
            with patch.dict(
                os.environ,
                {"ENV_FILE": str(env_path), "DR_EXTRA_ARGS": ""},
                clear=False,
            ):
                loaded_path = collector.load_configuration_environment()
                args = collector.parse_arguments(["--dry-run"])

            self.assertEqual(loaded_path, env_path.resolve())
            self.assertEqual(args.namespace, "from-safe-file")

    def test_command_runner_allows_only_kubectl_and_helm(self) -> None:
        with self.assertRaisesRegex(collector.UnsafeCommandError, "non-allowlisted"):
            collector.collect_only_command_argv("download", "curl https://example.invalid")

    def test_command_runner_does_not_interpret_shell_metacharacters(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            marker = root / "shell-was-invoked"
            fake_kubectl = root / "kubectl"
            fake_kubectl.write_text(
                "#!/usr/bin/env python3\n"
                "import json\n"
                "import sys\n"
                "print(json.dumps(sys.argv[1:]))\n",
                encoding="utf-8",
            )
            fake_kubectl.chmod(0o755)
            command = f"kubectl get pods ; touch {marker}"
            with patch.dict(
                os.environ,
                {"PATH": f"{root}{os.pathsep}{os.environ.get('PATH', '')}"},
                clear=False,
            ):
                result = asyncio.run(
                    collector.run_command("literal-arguments", command, 10, None)
                )

            self.assertEqual(result.returncode, 0)
            self.assertIn(";", json.loads(result.stdout))
            self.assertIn("touch", json.loads(result.stdout))
            self.assertFalse(marker.exists())

    def test_extra_args_preserve_quoted_values(self) -> None:
        with patch.dict(
            os.environ,
            {"DR_EXTRA_ARGS": '--grep "timeout or connection refused" --dry-run'},
            clear=False,
        ):
            args = collector.parse_arguments([])

        self.assertEqual(args.grep, "timeout or connection refused")
        self.assertTrue(args.dry_run)

    def test_explicit_cli_args_override_extra_args(self) -> None:
        with patch.dict(
            os.environ,
            {"DR_EXTRA_ARGS": '--namespace from-env --parallel 2'},
            clear=False,
        ):
            args = collector.parse_arguments(
                ["--namespace", "from-cli", "--parallel", "4"]
            )

        self.assertEqual(args.namespace, "from-cli")
        self.assertEqual(args.parallel, 4)

    def test_invalid_extra_args_fail_with_clear_message(self) -> None:
        with patch.dict(
            os.environ, {"DR_EXTRA_ARGS": '--grep "unterminated'}, clear=False
        ):
            with self.assertRaisesRegex(
                SystemExit, "DR_EXTRA_ARGS could not be parsed"
            ):
                collector.parse_arguments([])


class CollectorOutputTests(unittest.TestCase):
    def test_compact_progress_hides_success_noise_but_keeps_errors_visible(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            log_path = Path(temp_dir) / "collector.log"
            reporter = collector.ProgressReporter(
                terminal_mode="compact",
                status_interval=30,
                log_path=log_path,
            )
            stdout = io.StringIO()
            stderr = io.StringIO()
            reporter.output_stream = stdout
            reporter.error_stream = stderr

            reporter.emit("START", "pods", command="kubectl get pods")
            reporter.emit("DONE", "pods", returncode=0)
            reporter.emit("SKIPPED", "optional-previous-log", returncode=1)
            reporter.emit("FAILED", "events", returncode=1)
            reporter.emit("READY", "snapshot-1", extra="safe_to_archive=true")

            self.assertNotIn("START", stdout.getvalue())
            self.assertNotIn("DONE", stdout.getvalue())
            self.assertNotIn("SKIPPED", stdout.getvalue())
            self.assertNotIn("SKIPPED", stderr.getvalue())
            self.assertIn("READY", stdout.getvalue())
            self.assertIn("FAILED", stderr.getvalue())
            self.assertIn(str(log_path), stderr.getvalue())
            detailed_log = log_path.read_text(encoding="utf-8")
            self.assertIn("START", detailed_log)
            self.assertIn("command='kubectl get pods'", detailed_log)
            self.assertIn("DONE", detailed_log)
            self.assertIn("SKIPPED", detailed_log)
            self.assertIn("FAILED", detailed_log)

    def test_missing_previous_container_log_is_classified_as_skipped(self) -> None:
        stderr = (
            'Error from server (BadRequest): previous terminated container "api" '
            'in pod "api-123" not found\n'
        )

        self.assertEqual(
            collector.classify_previous_log_nonzero(stderr),
            "SKIPPED",
        )
        self.assertIsNone(
            collector.classify_previous_log_nonzero(
                "Error from server (Forbidden): access denied"
            )
        )

    def test_verbose_progress_prints_full_command_stream(self) -> None:
        reporter = collector.ProgressReporter(
            terminal_mode="verbose",
            status_interval=30,
            log_path=None,
        )
        stdout = io.StringIO()
        reporter.output_stream = stdout
        reporter.emit("START", "pods", command="kubectl get pods")

        self.assertIn("START", stdout.getvalue())
        self.assertIn("kubectl get pods", stdout.getvalue())

    def test_collector_log_is_separate_from_evidence_archives(self) -> None:
        empty_result = collector.CommandResult(
            name="events",
            command="kubectl get events",
            started_at="2026-08-10T00:00:00+00:00",
            finished_at="2026-08-10T00:00:01+00:00",
            duration_seconds=1.0,
            returncode=0,
            timed_out=False,
            stdout="{}",
            stderr="",
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            args = collector.parse_arguments(
                [
                    "--dry-run",
                    "--namespace",
                    "customer-production",
                    "--quiet",
                    "--output-dir",
                    temp_dir,
                ]
            )
            collector.validate_args(args)
            with (
                patch.object(collector, "status_commands", return_value=[]),
                patch.object(
                    collector,
                    "collect_filtered_events",
                    new=AsyncMock(return_value=empty_result),
                ),
                patch.object(
                    collector,
                    "collect_helm_release_details",
                    new=AsyncMock(return_value=[]),
                ),
                patch.object(
                    collector,
                    "collect_logs",
                    new=AsyncMock(return_value=[]),
                ),
            ):
                status_zip, logs_zip, collector_log = asyncio.run(
                    collector.collect_snapshot(args, 1, b"z" * 32, [])
                )

            self.assertTrue(collector_log.is_file())
            self.assertIn("collector-logs", collector_log.parts)
            self.assertIn(
                "customer-production",
                collector_log.read_text(encoding="utf-8"),
            )
            for archive in (status_zip, logs_zip):
                with zipfile.ZipFile(archive) as handle:
                    names = {Path(name).name for name in handle.namelist()}
                self.assertNotIn("collector_status.log", names)
                self.assertFalse(any(name.endswith("-collector.log") for name in names))

    def test_pruning_includes_separate_collector_logs(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir)
            log_dir = output_dir / "collector-logs"
            log_dir.mkdir()
            old_log = log_dir / "dr-troubleshoot-old-collector.log"
            current_log = log_dir / "dr-troubleshoot-current-collector.log"
            old_log.write_text("old\n", encoding="utf-8")
            current_log.write_text("current\n", encoding="utf-8")
            os.utime(old_log, (1, 1))

            collector.prune_old_outputs(output_dir, 3600)

            self.assertFalse(old_log.exists())
            self.assertTrue(current_log.exists())


class ClusterStateLogTests(unittest.TestCase):
    def test_broad_inventory_commands_use_structured_json(self) -> None:
        args = collector.parse_arguments(["--dry-run"])
        commands = {
            spec.name: spec.command
            for spec in collector.status_commands(args, Path("/tmp/status"))
        }

        for name in (
            "pods_all_namespaces_sorted_by_creation_time",
            "cert_manager_resources_all_namespaces",
            "service_accounts_namespace",
            "namespaces",
            "jobs_namespace",
            "ingress_nginx_deployments",
        ):
            self.assertIn("-o json", commands[name])

    def test_cluster_dump_logs_are_relocated_without_data_loss(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            status_dir = root / "statuses-configs"
            log_dir = root / "combined-logs"
            cluster_state = status_dir / "cluster-state"
            source_log = cluster_state / "nodes" / "node-a" / "logs.txt"
            source_log.parent.mkdir(parents=True)
            source_log.write_text("node log evidence\n", encoding="utf-8")
            retained_status = cluster_state / "nodes" / "node-a" / "node.json"
            retained_status.write_text("{}\n", encoding="utf-8")

            relocated = collector.relocate_cluster_state_logs(status_dir, log_dir)

            self.assertEqual(
                relocated, [Path("nodes") / "node-a" / "logs.txt"]
            )
            self.assertFalse(source_log.exists())
            self.assertEqual(
                (
                    log_dir
                    / "cluster-state-logs"
                    / "nodes"
                    / "node-a"
                    / "logs.txt"
                ).read_text(encoding="utf-8"),
                "node log evidence\n",
            )
            self.assertTrue(retained_status.exists())
            manifest = (
                status_dir / "cluster_state_logs_relocated.txt"
            ).read_text(encoding="utf-8")
            self.assertIn("nodes/node-a/logs.txt", manifest)

    def test_missing_cluster_dump_is_a_noop(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self.assertEqual(
                collector.relocate_cluster_state_logs(
                    root / "statuses-configs", root / "combined-logs"
                ),
                [],
            )


class PrivacyModuleTests(unittest.TestCase):
    def test_invalid_network_privacy_policy_is_rejected(self) -> None:
        with self.assertRaisesRegex(PrivacyError, "network privacy policy"):
            PrivacyContext(
                b"v" * 32,
                mode="balanced",
                network_policy="unsupported",
            )

    def test_known_value_replacement_is_leftmost_longest_and_refreshes(self) -> None:
        context = PrivacyContext(b"j" * 32, mode="balanced")
        short_alias = context.resource_name("service", "customer-api")
        long_alias = context.resource_name("service", "customer-api-worker")

        safe = context.replace_known_values(
            "customer-api-worker called customer-api"
        )
        self.assertEqual(safe, f"{long_alias} called {short_alias}")

        later_alias = context.resource_name("service", "customer-api-service")
        self.assertEqual(
            context.replace_known_values("customer-api-service"),
            later_alias,
        )

    def test_known_value_replacement_handles_large_resource_inventory(self) -> None:
        context = PrivacyContext(b"k" * 32, mode="balanced")
        names = [f"customer-workload-{index:04d}" for index in range(2500)]
        aliases = [context.resource_name("service", name) for name in names]
        source = " | ".join((names[2499], names[1200], names[0]))

        self.assertEqual(
            context.replace_known_values(source),
            " | ".join((aliases[2499], aliases[1200], aliases[0])),
        )

    def test_aliases_are_stable_and_secret_values_are_irreversible(self) -> None:
        first = PrivacyContext(b"a" * 32, mode="balanced")
        second = PrivacyContext(b"a" * 32, mode="balanced")

        first_value = first.sanitize_text(
            'user=john.smith@example.com password=hunter2 '
            'DB_PASSWORD="more-secret" host=10.24.3.8'
        )
        second_value = second.sanitize_text(
            'user=john.smith@example.com password=hunter2 '
            'DB_PASSWORD="more-secret" host=10.24.3.8'
        )

        self.assertEqual(first_value, second_value)
        self.assertNotIn("john.smith@example.com", first_value)
        self.assertNotIn("hunter2", first_value)
        self.assertNotIn("more-secret", first_value)
        self.assertNotIn("10.24.3.8", first_value)
        self.assertIn("password=<REDACTED>", first_value)
        self.assertIn("DB_PASSWORD=<REDACTED>", first_value)

    def test_network_and_customer_literals_are_pseudonymized(self) -> None:
        context = PrivacyContext(
            b"e" * 32,
            mode="balanced",
            literals=["Acme Corporation"],
        )
        safe = context.sanitize_text(
            "acme corporation contact +1 415-555-2671 at "
            "2001:db8::1234 from aa:bb:cc:dd:ee:ff"
        )

        self.assertNotIn("acme corporation", safe.lower())
        self.assertNotIn("415-555-2671", safe)
        self.assertNotIn("2001:db8::1234", safe)
        self.assertNotIn("aa:bb:cc:dd:ee:ff", safe)

    def test_public_kubernetes_api_domains_survive_hostname_sanitization(self) -> None:
        context = PrivacyContext(b"n" * 32, mode="balanced")
        safe = context.sanitize_text(
            "certificate.cert-manager.io/customer-cert failed at "
            "tenant-api.customer.example.internal"
        )

        self.assertIn("certificate.cert-manager.io/", safe)
        self.assertNotIn("tenant-api.customer.example.internal", safe)
        self.assertIn("HOST_", safe)

    def test_encoded_certificate_material_is_not_retained(self) -> None:
        context = PrivacyContext(b"g" * 32, mode="balanced")
        encoded = "QWNtZUN1c3RvbWVyUHJpdmF0ZURhdGE" * 4
        safe = context.sanitize_text(f"csr={encoded}")

        self.assertNotIn(encoded, safe)
        self.assertIn("ENCODED_BLOB_", safe)

    def test_kubernetes_json_redacts_env_and_preserves_container_role(self) -> None:
        context = PrivacyContext(b"b" * 32, mode="balanced")
        pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "customer-api-7d9c8f6d9f-abcde",
                "namespace": "customer-prod",
                "uid": "019fd2aa-10cb-4d52-b4c2-4ab999030b23",
                "labels": {
                    "customer": "Acme Corporation",
                    "app": "public-api-app",
                    "project-id": "project-operational-42",
                    "app.kubernetes.io/name": "public-api-app",
                    "app.kubernetes.io/version": "10.24.3.8",
                },
            },
            "spec": {
                "nodeName": "customer-node-01.internal",
                "containers": [
                    {
                        "name": "public-api-app",
                        "env": [
                            {"name": "CUSTOMER_NAME", "value": "Acme Corporation"},
                            {
                                "name": "DB_PASSWORD",
                                "valueFrom": {
                                    "secretKeyRef": {
                                        "name": "customer-db-credentials",
                                        "key": "password",
                                    }
                                },
                            },
                        ],
                    }
                ],
            },
            "status": {
                "podIP": "10.20.30.40",
                "message": "Contact john.smith@example.com",
            },
        }
        safe = sanitize_json(pod, context)

        self.assertEqual(
            safe["metadata"]["name"],
            "customer-api-7d9c8f6d9f-abcde",
        )
        self.assertEqual(safe["metadata"]["namespace"], "customer-prod")
        self.assertEqual(
            safe["metadata"]["uid"],
            "019fd2aa-10cb-4d52-b4c2-4ab999030b23",
        )
        nonstandard_uid = sanitize_json(
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"uid": "opaque-uid"}},
            context,
        )
        self.assertEqual(nonstandard_uid["metadata"]["uid"], "opaque-uid")
        linux_uid = sanitize_json({"user": {"linux": {"uid": 1000770000}}}, context)
        self.assertEqual(linux_uid["user"]["linux"]["uid"], 1000770000)
        self.assertIsInstance(linux_uid["user"]["linux"]["uid"], int)
        self.assertEqual(safe["spec"]["nodeName"], "customer-node-01.internal")
        self.assertEqual(safe["metadata"]["labels"]["app"], "public-api-app")
        self.assertEqual(
            safe["metadata"]["labels"]["project-id"],
            "project-operational-42",
        )
        self.assertEqual(
            safe["metadata"]["labels"]["app.kubernetes.io/name"],
            "public-api-app",
        )
        self.assertNotEqual(
            safe["metadata"]["labels"]["app.kubernetes.io/version"],
            "10.24.3.8",
        )
        self.assertNotEqual(
            safe["metadata"]["labels"]["customer"],
            "Acme Corporation",
        )
        self.assertEqual(
            safe["spec"]["containers"][0]["name"],
            "public-api-app",
        )
        self.assertEqual(
            safe["spec"]["containers"][0]["env"][0]["value"],
            "<REDACTED>",
        )
        self.assertNotIn("customer-db-credentials", json.dumps(safe))
        self.assertNotIn("john.smith@example.com", json.dumps(safe))
        self.assertNotIn("10.20.30.40", json.dumps(safe))

    def test_pod_name_is_retained_for_cross_file_correlation(self) -> None:
        context = PrivacyContext(b"o" * 32, mode="balanced")
        raw_name = "acme-prod-envoy-7d9c8f6d9f-abcde"
        context.resource_name("service", "acme-prod-envoy")
        stale_object_alias = context.resource_name("object", raw_name)
        self.assertNotEqual(stale_object_alias, raw_name)
        self.assertNotEqual(context.replace_known_values(raw_name), raw_name)
        pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": raw_name, "namespace": "customer-prod"},
            "spec": {"containers": [{"name": "envoy"}]},
        }

        safe = sanitize_json(pod, context)
        safe_name = safe["metadata"]["name"]

        self.assertEqual(safe_name, raw_name)
        self.assertEqual(context.resource_name("pod", raw_name), raw_name)
        self.assertEqual(context.sanitize_text(f"pod={raw_name}"), f"pod={raw_name}")
        self.assertEqual(context.replace_known_values(raw_name), raw_name)
        self.assertEqual(context.alias("object", raw_name), raw_name)
        self.assertIn(raw_name, json.dumps(safe))
        self.assertNotIn("pod", context.stats.aliases_created)
        self.assertNotIn("object", context.stats.aliases_created)
        replacement_engine = context._replacement_engine
        sanitize_json(pod, context)
        context.replace_known_values(raw_name)
        self.assertIs(context._replacement_engine, replacement_engine)

    def test_workload_and_job_names_are_retained_unchanged(self) -> None:
        context = PrivacyContext(b"p" * 32, mode="balanced")
        deployment = {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "customer-gateway-production"},
            "spec": {
                "template": {
                    "spec": {"containers": [{"name": "public-gateway"}]}
                }
            },
        }
        job = {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {"name": "customer-database-migration-019fd2aa"},
            "spec": {
                "template": {
                    "spec": {"containers": [{"name": "database-installer"}]}
                }
            },
        }

        safe_deployment = sanitize_json(deployment, context)
        safe_job = sanitize_json(job, context)

        self.assertEqual(
            safe_deployment["metadata"]["name"],
            "customer-gateway-production",
        )
        self.assertEqual(
            safe_job["metadata"]["name"],
            "customer-database-migration-019fd2aa",
        )
        self.assertEqual(
            context.sanitize_text("job=customer-database-migration-019fd2aa"),
            "job=customer-database-migration-019fd2aa",
        )
        rendered = json.dumps((safe_deployment, safe_job))
        self.assertIn("customer-gateway-production", rendered)
        self.assertIn("customer-database-migration", rendered)

    def test_application_ids_are_retained_even_when_uuid_or_long_hex(self) -> None:
        context = PrivacyContext(b"q" * 32, mode="balanced")
        raw_job_id = "019fd2aa-10cb-4d52-b4c2-4ab999030b23"
        raw_model_id = "0123456789abcdef0123456789abcdef"

        safe = context.sanitize_text(
            f"job_id={raw_job_id} model_id={raw_model_id}"
        )

        self.assertIn(f"job_id={raw_job_id}", safe)
        self.assertIn(f"model_id={raw_model_id}", safe)
        self.assertNotIn("JOB_", safe)
        self.assertNotIn("MODEL_", safe)
        structured = sanitize_json(
            {"project_id": raw_model_id, "application_id": raw_job_id},
            context,
        )
        self.assertEqual(structured["project_id"], raw_model_id)
        self.assertEqual(structured["application_id"], raw_job_id)

    def test_opaque_identity_ids_and_generic_uuids_are_retained(self) -> None:
        context = PrivacyContext(b"r" * 32, mode="balanced")
        raw_values = (
            "10428731",
            "tenant-42",
            "account-17",
            "019fd2aa-10cb-4d52-b4c2-4ab999030b23",
        )

        safe = context.sanitize_text(
            "customer_id={} tenant_id={} account_id={} user_id={}".format(
                *raw_values
            )
        )

        for raw_value in raw_values:
            self.assertIn(raw_value, safe)
        generic_uuid = "12345678-1234-4123-8123-123456789abc"
        self.assertEqual(context.sanitize_text(generic_uuid), generic_uuid)

    def test_direct_identity_and_credentials_remain_protected(self) -> None:
        context = PrivacyContext(b"t" * 32, mode="balanced")
        secret_uuid = "12345678-1234-4123-8123-123456789abc"
        safe = context.sanitize_text(
            "user=john.smith@example.com customer=Acme-Corporation "
            f"session_token={secret_uuid}"
        )

        self.assertNotIn("john.smith@example.com", safe)
        self.assertNotIn("Acme-Corporation", safe)
        self.assertNotIn(secret_uuid, safe)
        self.assertIn("session_token=<REDACTED>", safe)

    def test_private_ip_retention_requires_explicit_network_policy(self) -> None:
        protected = PrivacyContext(b"u" * 32, mode="balanced")
        retained = PrivacyContext(
            b"u" * 32,
            mode="balanced",
            network_policy="retain-private",
        )

        self.assertNotIn("10.24.3.8", protected.sanitize_text("peer=10.24.3.8"))
        self.assertIn("127.0.0.1", protected.sanitize_text("peer=127.0.0.1"))
        self.assertIn("0.0.0.0", protected.sanitize_text("listen=0.0.0.0"))
        self.assertIn("10.24.3.8", retained.sanitize_text("peer=10.24.3.8"))
        self.assertEqual(retained.ip("fd00::42"), "fd00::42")
        self.assertNotEqual(retained.ip("8.8.8.8"), "8.8.8.8")

    def test_retained_private_ips_pass_residual_scan_and_are_audited(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            status_dir = root / "statuses-configs"
            log_dir = root / "combined-logs"
            status_dir.mkdir()
            log_dir.mkdir()
            evidence = status_dir / "network_evidence.txt"
            evidence.write_text(
                "ERROR internal peer=10.24.3.8 public peer=8.8.8.8\n",
                encoding="utf-8",
            )

            manifest = apply_privacy_to_collector_output(
                status_dir,
                log_dir,
                PrivacyContext(
                    b"w" * 32,
                    mode="balanced",
                    network_policy="retain-private",
                ),
                fail_closed=True,
            )

            rendered = evidence.read_text(encoding="utf-8")
            self.assertIn("10.24.3.8", rendered)
            self.assertNotIn("8.8.8.8", rendered)
            self.assertTrue(manifest["safe_to_archive"])
            self.assertEqual(manifest["network_privacy_policy"], "retain-private")
            self.assertTrue(
                manifest["data_handling"]["private_network_topology_retained"]
            )

    def test_sensitive_values_are_not_retained_as_operational_identifiers(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            status_dir = root / "statuses-configs"
            log_dir = root / "combined-logs"
            status_dir.mkdir()
            log_dir.mkdir()
            evidence = status_dir / "operational_ids.json"
            protected_values = {
                "application_id": "john.smith@example.com",
                "project_id": "10.24.3.8",
                "dataset_id": "415-555-2671",
                "model_id": "A" * 96,
            }
            evidence.write_text(json.dumps(protected_values), encoding="utf-8")

            manifest = apply_privacy_to_collector_output(
                status_dir,
                log_dir,
                PrivacyContext(b"v" * 32, mode="balanced"),
                fail_closed=True,
            )

            rendered = evidence.read_text(encoding="utf-8")
            self.assertTrue(manifest["safe_to_archive"])
            self.assertFalse(manifest["residual_findings"])
            for raw_value in protected_values.values():
                self.assertNotIn(raw_value, rendered)

    def test_nonretained_ip_node_name_is_pseudonymized_before_residual_scan(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            status_dir = root / "statuses-configs"
            log_dir = root / "combined-logs"
            status_dir.mkdir()
            log_dir.mkdir()
            evidence = status_dir / "node.json"
            evidence.write_text(
                json.dumps(
                    {
                        "apiVersion": "v1",
                        "kind": "Node",
                        "metadata": {"name": "10.24.3.8"},
                    }
                ),
                encoding="utf-8",
            )

            manifest = apply_privacy_to_collector_output(
                status_dir,
                log_dir,
                PrivacyContext(b"n" * 32, mode="balanced"),
                fail_closed=True,
            )

            self.assertTrue(manifest["safe_to_archive"])
            self.assertNotIn("10.24.3.8", evidence.read_text(encoding="utf-8"))

    def test_operational_network_annotations_and_node_addresses_follow_policy(self) -> None:
        context = PrivacyContext(
            b"x" * 32,
            mode="balanced",
            network_policy="retain-private",
        )
        node = {
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": {
                "name": "worker-0",
                "annotations": {
                    "k8s.ovn.org/node-primary-ifaddr": (
                        '{"ipv4":"10.24.3.8/24","mac":"aa:bb:cc:dd:ee:ff",'
                        '"external":"8.8.8.8"}'
                    )
                },
            },
            "status": {
                "addresses": [
                    {"type": "InternalIP", "address": "10.24.3.8"},
                    {"type": "ExternalIP", "address": "8.8.8.8"},
                ]
            },
        }

        safe = sanitize_json(node, context)
        annotation = safe["metadata"]["annotations"][
            "k8s.ovn.org/node-primary-ifaddr"
        ]
        self.assertIn("10.24.3.8", annotation)
        self.assertNotIn("8.8.8.8", annotation)
        self.assertNotIn("aa:bb:cc:dd:ee:ff", annotation)
        self.assertEqual(
            safe["status"]["addresses"][0]["address"],
            "10.24.3.8",
        )
        self.assertNotEqual(
            safe["status"]["addresses"][1]["address"],
            "8.8.8.8",
        )

    def test_strict_tree_processing_reduces_logs_and_writes_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            status_dir = root / "statuses-configs"
            log_dir = root / "combined-logs"
            status_dir.mkdir()
            pod_name = "customer-api-7d9c8f6d9f-abcde"
            pod_payload = {
                "apiVersion": "v1",
                "kind": "PodList",
                "items": [
                    {
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "metadata": {
                            "name": pod_name,
                            "namespace": "customer-prod",
                        },
                        "spec": {
                            "containers": [{"name": "public-api-app"}],
                        },
                    }
                ],
            }
            (status_dir / "pods_namespace_json.txt").write_text(
                "# Metadata\n{}\n\n# STDOUT\n"
                + json.dumps(pod_payload)
                + "\n\n# STDERR\n",
                encoding="utf-8",
            )
            container_dir = log_dir / "container-logs" / pod_name
            container_dir.mkdir(parents=True)
            log_text = (
                "2026-08-06T10:00:00Z INFO routine heartbeat\n" * 6
                + "2026-08-06T10:00:01Z ERROR user=john.smith@example.com "
                "password=hunter2 failed connecting to 10.24.3.8 job_id=abc-123\n"
                + "2026-08-06T10:00:02Z INFO routine heartbeat\n" * 6
            )
            (container_dir / "public-api-app.log").write_text(
                log_text,
                encoding="utf-8",
            )
            (log_dir / "log_collection_metadata.json").write_text(
                json.dumps(
                    {
                        "namespace": "customer-prod",
                        "log_commands": [
                            {
                                "pod": pod_name,
                                "container": "public-api-app",
                                "log_file": (
                                    f"container-logs/{pod_name}/public-api-app.log"
                                ),
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            cluster_log = (
                log_dir
                / "cluster-state-logs"
                / "customer-prod"
                / pod_name
                / "logs.txt"
            )
            cluster_log.parent.mkdir(parents=True)
            cluster_log.write_text("raw duplicate log\n", encoding="utf-8")

            context = PrivacyContext(
                b"c" * 32,
                mode="strict",
                literals=["Acme Corporation"],
            )
            progress_messages: list[str] = []
            manifest = apply_privacy_to_collector_output(
                status_dir,
                log_dir,
                context,
                fail_closed=True,
                progress=progress_messages.append,
            )

            self.assertTrue(manifest["safe_to_archive"])
            self.assertFalse(
                manifest["data_handling"]["collection_phase_upload_step_present"]
            )
            self.assertFalse(
                manifest["data_handling"]["external_service_used_for_sanitization"]
            )
            self.assertFalse(
                manifest["data_handling"]["model_or_analyzer_invoked"]
            )
            self.assertTrue(manifest["transformations"])
            self.assertTrue(manifest["file_summaries"])
            self.assertFalse((log_dir / "cluster-state-logs").exists())
            rendered = "\n".join(
                path.read_text(encoding="utf-8")
                for directory in (status_dir, log_dir)
                for path in directory.rglob("*")
                if path.is_file()
            )
            for raw_value in (
                "john.smith@example.com",
                "hunter2",
                "10.24.3.8",
            ):
                self.assertNotIn(raw_value, rendered)
            self.assertIn(pod_name, rendered)
            self.assertIn("customer-prod", rendered)
            self.assertIn("ERROR", rendered)
            self.assertIn("privacy_manifest.json", {p.name for p in log_dir.iterdir()})
            self.assertIn("privacy_report.txt", {p.name for p in log_dir.iterdir()})
            privacy_report = (log_dir / "privacy_report.txt").read_text(
                encoding="utf-8"
            )
            self.assertIn("SAFE TO ARCHIVE", privacy_report)
            self.assertIn("What was protected and how", privacy_report)
            self.assertIn("Per-file audit", privacy_report)
            self.assertIn("retained operational paths", privacy_report)
            self.assertIn("Lower-signal log lines omitted", privacy_report)
            self.assertIn("No LLM, model endpoint, analyzer", privacy_report)
            self.assertNotIn("john.smith@example.com", privacy_report)
            self.assertNotIn("hunter2", privacy_report)
            manifest_rendered = json.dumps(manifest)
            self.assertIn(pod_name, manifest_rendered)
            self.assertIn("customer-prod", manifest_rendered)
            progress_rendered = "\n".join(progress_messages)
            self.assertIn("[PRIVACY 1/4]", progress_rendered)
            self.assertIn("[PRIVACY 4/4] PASS", progress_rendered)
            self.assertIn("pseudonym_tokens=", progress_rendered)
            self.assertIn("lower_signal_lines_omitted=", progress_rendered)
            self.assertNotIn("john.smith@example.com", progress_rendered)
            self.assertNotIn("hunter2", progress_rendered)
            pod_directories = [
                path.name
                for path in (log_dir / "container-logs").iterdir()
                if path.is_dir()
            ]
            self.assertEqual(len(pod_directories), 1)
            self.assertEqual(pod_directories[0], pod_name)

    def test_legacy_tabular_namespace_names_are_retained(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            status_dir = root / "statuses-configs"
            log_dir = root / "combined-logs"
            status_dir.mkdir()
            log_dir.mkdir()
            namespace = "customer-production-namespace"
            namespace_file = status_dir / "namespaces.txt"
            namespace_file.write_text(
                "# Metadata\n{}\n\n# STDOUT\n"
                "NAME                            STATUS   AGE\n"
                f"{namespace}   Active   21d\n\n# STDERR\n",
                encoding="utf-8",
            )

            manifest = apply_privacy_to_collector_output(
                status_dir,
                log_dir,
                PrivacyContext(b"s" * 32, mode="strict"),
                fail_closed=True,
            )

            self.assertTrue(manifest["safe_to_archive"])
            self.assertIn(
                namespace,
                namespace_file.read_text(encoding="utf-8"),
            )

    def test_strict_mode_minimizes_before_expensive_text_sanitization(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            status_dir = root / "statuses-configs"
            log_dir = root / "combined-logs"
            status_dir.mkdir()
            container_dir = log_dir / "container-logs" / "example-pod"
            container_dir.mkdir(parents=True)
            omitted_secret = "omitted-customer-secret"
            retained_secret = "retained-customer-secret"
            log_path = container_dir / "app.log"
            log_path.write_text(
                f"INFO password={omitted_secret} routine request detail\n"
                + "INFO routine heartbeat\n" * 20
                + f"ERROR password={retained_secret} database connection failed\n",
                encoding="utf-8",
            )
            context = PrivacyContext(b"l" * 32, mode="strict")

            with patch.object(
                context,
                "sanitize_text",
                wraps=context.sanitize_text,
            ) as sanitize_text:
                manifest = apply_privacy_to_collector_output(
                    status_dir,
                    log_dir,
                    context,
                    fail_closed=True,
                )

            sanitized_inputs = [
                str(call.args[0])
                for call in sanitize_text.call_args_list
                if call.args
            ]
            self.assertFalse(
                any(omitted_secret in value for value in sanitized_inputs)
            )
            self.assertTrue(
                any(retained_secret in value for value in sanitized_inputs)
            )
            rendered = log_path.read_text(encoding="utf-8")
            self.assertNotIn(omitted_secret, rendered)
            self.assertNotIn(retained_secret, rendered)
            self.assertIn("ERROR password=<REDACTED>", rendered)
            self.assertTrue(manifest["safe_to_archive"])
            self.assertGreater(
                manifest["redactions"].get("lower_signal_log_lines_omitted", 0),
                0,
            )

    def test_created_privacy_key_is_owner_only(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            key_path = Path(temp_dir) / "case.key"
            first = load_or_create_privacy_key(key_path)
            second = load_or_create_privacy_key(key_path)

            self.assertEqual(first, second)
            self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)

    def test_rejects_privacy_key_readable_by_other_users(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            key_path = Path(temp_dir) / "case.key"
            key_path.write_text("ab" * 32 + "\n", encoding="utf-8")
            key_path.chmod(0o644)

            with self.assertRaisesRegex(PrivacyError, "chmod 600"):
                load_or_create_privacy_key(key_path)

    def test_non_text_files_are_omitted_in_balanced_mode(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            status_dir = root / "statuses-configs"
            log_dir = root / "combined-logs"
            status_dir.mkdir()
            log_dir.mkdir()
            binary_path = status_dir / "unexpected.bin"
            binary_path.write_bytes(b"customer\x00secret")

            manifest = apply_privacy_to_collector_output(
                status_dir,
                log_dir,
                PrivacyContext(b"d" * 32, mode="balanced"),
                fail_closed=True,
            )

            self.assertFalse(binary_path.exists())
            self.assertEqual(
                manifest["redactions"].get("non_text_file_omitted"),
                1,
            )

    def test_json_redaction_marker_is_not_treated_as_residual_secret(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            status_dir = root / "statuses-configs"
            log_dir = root / "combined-logs"
            status_dir.mkdir()
            log_dir.mkdir()
            (status_dir / "values.json").write_text(
                json.dumps({"database_password": "secret-value"}),
                encoding="utf-8",
            )

            manifest = apply_privacy_to_collector_output(
                status_dir,
                log_dir,
                PrivacyContext(b"h" * 32, mode="strict"),
                fail_closed=True,
            )

            self.assertTrue(manifest["safe_to_archive"])
            self.assertFalse(manifest["residual_findings"])
            self.assertNotIn(
                "secret-value",
                (status_dir / "values.json").read_text(encoding="utf-8"),
            )

    def test_structured_secret_reference_is_not_a_residual_secret_value(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            status_dir = root / "statuses-configs"
            log_dir = root / "combined-logs"
            status_dir.mkdir()
            log_dir.mkdir()
            (status_dir / "pod.json").write_text(
                json.dumps(
                    {
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "metadata": {"name": "app-pod", "namespace": "dr-app"},
                        "spec": {
                            "volumes": [
                                {
                                    "name": "credentials",
                                    "secret": {"secretName": "customer-db-secret"},
                                }
                            ]
                        },
                    }
                ),
                encoding="utf-8",
            )

            manifest = apply_privacy_to_collector_output(
                status_dir,
                log_dir,
                PrivacyContext(b"i" * 32, mode="strict"),
                fail_closed=True,
            )

            self.assertTrue(manifest["safe_to_archive"])
            self.assertNotIn(
                "customer-db-secret",
                (status_dir / "pod.json").read_text(encoding="utf-8"),
            )

    def test_residual_scan_repairs_a_missed_pattern_before_archiving(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            status_dir = root / "statuses-configs"
            log_dir = root / "combined-logs"
            status_dir.mkdir()
            log_dir.mkdir()
            (status_dir / "unexpected.txt").write_text(
                "contact=john.smith@example.com\n",
                encoding="utf-8",
            )
            context = PrivacyContext(b"f" * 32, mode="strict")

            with patch.object(
                context,
                "sanitize_text",
                side_effect=lambda value: str(value),
            ):
                progress_messages: list[str] = []
                manifest = apply_privacy_to_collector_output(
                    status_dir,
                    log_dir,
                    context,
                    fail_closed=True,
                    progress=progress_messages.append,
                )

            self.assertTrue(manifest["safe_to_archive"])
            self.assertFalse(manifest["residual_findings"])
            self.assertEqual(manifest["residual_remediations"], {"email": 1})
            self.assertNotIn(
                "john.smith@example.com",
                (status_dir / "unexpected.txt").read_text(encoding="utf-8"),
            )
            self.assertIn("Re-running verification", "\n".join(progress_messages))

    def test_residual_hardening_repairs_supported_pattern_categories(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            status_dir = root / "statuses-configs"
            log_dir = root / "combined-logs"
            status_dir.mkdir()
            log_dir.mkdir()
            target = status_dir / "unexpected.txt"
            target.write_text(
                "\n".join(
                    [
                        "contact=john.smith@example.com",
                        "public=8.8.8.8 ipv6=2001:4860:4860::8888",
                        "mac=aa:bb:cc:dd:ee:ff phone=415-555-2671",
                        "password=customer-secret",
                        "Authorization: Bearer abcdefgh1234",
                        "access=AKIAABCDEFGHIJKLMNOP",
                        "jwt=eyJabcdefgh.abcdefghij.abcdefghij",
                        "blob=" + "B" * 96,
                        "-----BEGIN PRIVATE KEY-----\n"
                        + "C" * 96
                        + "\n-----END PRIVATE KEY-----",
                        "-----BEGIN CERTIFICATE-----\n"
                        + "D" * 96
                        + "\n-----END CERTIFICATE-----",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            context = PrivacyContext(b"q" * 32, mode="balanced")

            with patch.object(
                context,
                "sanitize_text",
                side_effect=lambda value: str(value),
            ):
                manifest = apply_privacy_to_collector_output(
                    status_dir,
                    log_dir,
                    context,
                    fail_closed=True,
                )

            self.assertTrue(manifest["safe_to_archive"])
            self.assertFalse(manifest["residual_findings"])
            self.assertGreaterEqual(
                sum(manifest["residual_remediations"].values()),
                12,
            )

    def test_residual_scan_still_blocks_if_remediation_does_not_clear_it(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            status_dir = root / "statuses-configs"
            log_dir = root / "combined-logs"
            status_dir.mkdir()
            log_dir.mkdir()
            (status_dir / "unexpected.txt").write_text(
                "contact=john.smith@example.com\n",
                encoding="utf-8",
            )
            context = PrivacyContext(b"f" * 32, mode="strict")

            with (
                patch.object(
                    context,
                    "sanitize_text",
                    side_effect=lambda value: str(value),
                ),
                patch(
                    "dr_troubleshoot_privacy._remediate_residual_findings",
                    return_value=({}, 0),
                ),
                self.assertRaisesRegex(PrivacyError, "email=1"),
            ):
                apply_privacy_to_collector_output(
                    status_dir,
                    log_dir,
                    context,
                    fail_closed=True,
                )

            manifest = json.loads(
                (status_dir / "privacy_manifest.json").read_text(encoding="utf-8")
            )
            self.assertFalse(manifest["safe_to_archive"])
            self.assertEqual(manifest["residual_findings"], {"email": 1})

    def test_residual_scan_only_accepts_exact_assignment_redaction_markers(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            status_dir = root / "statuses-configs"
            log_dir = root / "combined-logs"
            status_dir.mkdir()
            log_dir.mkdir()
            target = status_dir / "assignments.txt"
            target.write_text(
                "password=<REDACTED>\nDB_PASSWORD=<REDACTED>$\n",
                encoding="utf-8",
            )
            context = PrivacyContext(b"m" * 32, mode="balanced")

            with patch.object(
                context,
                "sanitize_text",
                side_effect=lambda value: str(value),
            ):
                manifest = apply_privacy_to_collector_output(
                    status_dir,
                    log_dir,
                    context,
                    fail_closed=True,
                )
            self.assertTrue(manifest["safe_to_archive"])

            target.write_text(
                "password=<REDACTED>$still-secret\n",
                encoding="utf-8",
            )
            with patch.object(
                context,
                "sanitize_text",
                side_effect=lambda value: str(value),
            ):
                manifest = apply_privacy_to_collector_output(
                    status_dir,
                    log_dir,
                    context,
                    fail_closed=True,
                )
            self.assertTrue(manifest["safe_to_archive"])
            self.assertEqual(
                manifest["residual_remediations"],
                {"sensitive_assignment": 1},
            )
            self.assertNotIn("still-secret", target.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
