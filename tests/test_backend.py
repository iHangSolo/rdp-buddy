# -*- coding: utf-8 -*-
"""Offline regression tests for RDP Buddy backend modules."""
import concurrent.futures
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import app as app_module
import config
import connection_traces
import logs
import proxy
import rdp_protocol
import security
import storage
import virsh
import vm_runtime


class IsolatedTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="rdp-buddy-test-")
        self.config_path = os.path.join(self.tmpdir, "config.json")
        self.log_path = os.path.join(self.tmpdir, "logs.jsonl")
        self.trace_path = os.path.join(self.tmpdir, "traces.jsonl")

        self._orig = {
            "config_path": config.CONFIG_PATH,
            "log_path": logs.LOG_PATH,
            "trace_path": connection_traces.TRACE_PATH,
            "env": {k: os.environ.get(k) for k in (
                "WEB_PORT", "WEB_USERNAME", "WEB_PASSWORD",
                "SECURITY_STATE_TTL_SECONDS", "SECURITY_MAX_STATES",
            )},
        }
        config.CONFIG_PATH = self.config_path
        logs.LOG_PATH = self.log_path
        connection_traces.TRACE_PATH = self.trace_path
        for key in self._orig["env"]:
            os.environ.pop(key, None)
        config._cfg = {}
        with logs._lock:
            logs._buffer.clear()
        connection_traces._trace_file_ready = False
        with security._state_lock:
            security._ip_states.clear()
        self._reset_proxy_globals()

    def tearDown(self):
        config.CONFIG_PATH = self._orig["config_path"]
        logs.LOG_PATH = self._orig["log_path"]
        connection_traces.TRACE_PATH = self._orig["trace_path"]
        for key, value in self._orig["env"].items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    @staticmethod
    def _reset_proxy_globals():
        vm_runtime.reset_all_runtime()

    def load_default_config(self):
        config.load_config()
        return config.get_config()


class ConfigTests(IsolatedTestCase):
    def test_missing_file_creates_token_and_admin_credentials(self):
        cfg = self.load_default_config()
        self.assertTrue(cfg["sleep_token"])
        self.assertEqual(cfg["web_username"], "admin")
        self.assertTrue(cfg["web_password"])
        self.assertTrue(cfg["auth_initialized"])
        self.assertTrue(os.path.exists(self.config_path))

    def test_password_only_env_defaults_to_admin(self):
        os.environ["WEB_PASSWORD"] = "EnvSecret123!"
        cfg = self.load_default_config()
        self.assertEqual(cfg["web_username"], "admin")
        self.assertEqual(cfg["web_password"], "EnvSecret123!")
        self.assertTrue(cfg["auth_initialized"])

    def test_password_only_loaded_config_defaults_to_admin(self):
        with open(self.config_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "web_username": "",
                    "web_password": "DiskSecret123!",
                    "auth_initialized": True,
                },
                f,
            )
        cfg = self.load_default_config()
        self.assertEqual(cfg["web_username"], "admin")
        self.assertEqual(cfg["web_password"], "DiskSecret123!")
        with open(self.config_path, "r", encoding="utf-8") as f:
            persisted = json.load(f)
        self.assertEqual(persisted["web_username"], "admin")

    def test_password_only_update_defaults_to_admin(self):
        self.load_default_config()
        updated = config.update_config({"web_username": "", "web_password": "NewSecret123!"})
        self.assertEqual(updated["web_username"], "admin")
        self.assertEqual(updated["web_password"], "NewSecret123!")

    def test_explicitly_clearing_both_credentials_disables_auth(self):
        self.load_default_config()
        updated = config.update_config({"web_username": "", "web_password": ""})
        self.assertEqual(updated["web_username"], "")
        self.assertEqual(updated["web_password"], "")
        self.assertTrue(updated["auth_initialized"])
        reloaded = self.load_default_config()
        self.assertEqual(reloaded["web_username"], "")
        self.assertEqual(reloaded["web_password"], "")

    def test_password_override_preserves_existing_username(self):
        with open(self.config_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "web_username": "opsuser",
                    "web_password": "OldSecret123!",
                    "auth_initialized": True,
                },
                f,
            )
        os.environ["WEB_PASSWORD"] = "RotatedSecret456!"
        cfg = self.load_default_config()
        self.assertEqual(cfg["web_username"], "opsuser")
        self.assertEqual(cfg["web_password"], "RotatedSecret456!")

    def test_corrupt_json_backed_up_and_original_not_overwritten(self):
        original = "{not valid json"
        with open(self.config_path, "w", encoding="utf-8") as f:
            f.write(original)
        cfg = self.load_default_config()
        self.assertTrue(cfg["sleep_token"])
        with open(self.config_path, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), original)
        backups = [n for n in os.listdir(self.tmpdir) if ".corrupt-" in n]
        self.assertTrue(backups)
        with open(os.path.join(self.tmpdir, backups[0]), "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), original)

    def test_structural_corruption_cases_backed_up(self):
        cases = [
            "[]",
            json.dumps({"vms": "bad"}),
            json.dumps({"vms": [{"name": "missing-id"}]}),
        ]
        for index, payload in enumerate(cases):
            with self.subTest(payload=payload):
                for name in os.listdir(self.tmpdir):
                    if ".corrupt-" in name:
                        os.unlink(os.path.join(self.tmpdir, name))
                with open(self.config_path, "w", encoding="utf-8") as f:
                    f.write(payload)
                self.load_default_config()
                with open(self.config_path, "r", encoding="utf-8") as f:
                    self.assertEqual(f.read(), payload)
                self.assertTrue(any(".corrupt-" in n for n in os.listdir(self.tmpdir)))

    def test_update_validation_rejects_bad_payloads(self):
        cfg = self.load_default_config()
        base_vm = dict(cfg["vms"][0])
        bad_payloads = [
            {"web_host": 123},
            {"vms": [None]},
            {"vms": [{**base_vm, "rdp_port": 0}]},
            {"vms": [{**base_vm, "rdp_port": 70000}]},
            {"vms": [base_vm, {**base_vm}]},
            {"vms": [base_vm, {**base_vm, "id": "vm2"}]},
            {"vms": [{**base_vm, "suspend_mode": "bad"}]},
            {"vms": [{**base_vm, "name": "bad\nname"}]},
            {"web_port": True},
            {"poll_interval": 0},
            {"security": {"failed_auth_ban_threshold": "x"}},
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload):
                with self.assertRaises(config.ConfigValidationError):
                    config.update_config(payload)

    def test_update_failure_leaves_old_config_and_file_intact(self):
        cfg = self.load_default_config()
        with open(self.config_path, encoding="utf-8") as f:
            before_file = f.read()
        with mock.patch.object(config.os, "replace", side_effect=OSError("disk full")):
            with self.assertRaises(config.ConfigSaveError):
                config.update_config({"web_port": 9999})
        self.assertEqual(config.get_config()["web_port"], cfg["web_port"])
        with open(self.config_path, encoding="utf-8") as f:
            self.assertEqual(f.read(), before_file)

    def test_deep_copy_isolation(self):
        cfg = self.load_default_config()
        cfg["vms"][0]["rdp_filter_checks"]["tpkt"] = False
        cfg["security"]["whitelist"].append("1.2.3.4")
        fresh = config.get_config()
        self.assertTrue(fresh["vms"][0]["rdp_filter_checks"]["tpkt"])
        self.assertNotIn("1.2.3.4", fresh["security"]["whitelist"])

    def test_reset_preserves_web_port_env_and_rotates_token(self):
        cfg = self.load_default_config()
        old_token = cfg["sleep_token"]
        os.environ["WEB_PORT"] = "9090"
        new_cfg = config.reset_config()
        self.assertEqual(new_cfg["web_port"], 9090)
        self.assertNotEqual(new_cfg["sleep_token"], old_token)
        self.assertTrue(new_cfg["sleep_token"])
        self.assertTrue(new_cfg["web_username"])
        self.assertTrue(new_cfg["web_password"])

    def test_v1_migration(self):
        v1 = {
            "vm_name": "win 11",
            "vm_ip": "10.0.0.5",
            "vm_port": 3389,
            "rdp_port": 33891,
            "suspend_mode": "suspend",
            "auto_wake": True,
            "idle_timeout": 30,
        }
        with open(self.config_path, "w", encoding="utf-8") as f:
            json.dump(v1, f)
        cfg = self.load_default_config()
        self.assertEqual(cfg["config_version"], 5)
        self.assertEqual(cfg["vms"][0]["name"], "win 11")
        self.assertEqual(cfg["vms"][0]["rdp_port"], 33891)


class LogsAndTraceTests(IsolatedTestCase):
    def test_concurrent_add_get_and_trim(self):
        def writer(start):
            for i in range(80):
                logs.add_log("rdp_connect", "vm1", f"msg-{start}-{i}", ip="1.2.3.4")

        threads = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
        for t in threads:
            t.start()
        for _ in range(20):
            logs.get_logs(limit=50)
        for t in threads:
            t.join()

        logs.trim_log_file()
        rows = logs.get_logs(limit=0)
        self.assertEqual(len(rows), 320)
        self.assertEqual(len({row["message"] for row in rows}), 320)
        self.assertRegex(logs.get_logs(limit=1)[0]["message"], r"^msg-[0-3]-79$")
        with open(self.log_path, encoding="utf-8") as f:
            for line in f:
                json.loads(line)

    def test_log_categories_and_sanitization(self):
        logs.add_log("sleep_denied", "vm1\r\n", "denied\x00", ip="1.2.3.4\n")
        logs.add_log("config_reset", "-", "reset")
        items = logs.get_logs(limit=10)
        by_type = {item["type"]: item for item in items}
        self.assertEqual(by_type["sleep_denied"]["category"], "security")
        self.assertEqual(by_type["config_reset"]["category"], "system")
        self.assertNotIn("\r", by_type["sleep_denied"]["vm_id"])
        self.assertNotIn("\x00", by_type["sleep_denied"]["message"])

    def test_trace_env_fallback_and_file_recovery(self):
        proc = subprocess.run(
            [sys.executable, "-c",
             "import connection_traces as c; print(c.TRACE_MAX_LINES)"],
            cwd=ROOT,
            env={**os.environ, "TRACE_MAX_LINES": "0"},
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(proc.stdout.strip().splitlines()[-1], "20000")
        proc = subprocess.run(
            [sys.executable, "-c",
             "import connection_traces as c; print(c.TRACE_MAX_LINES)"],
            cwd=ROOT,
            env={**os.environ, "TRACE_MAX_LINES": "abc"},
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(proc.stdout.strip().splitlines()[-1], "20000")

        connection_traces.add_connection_trace({"type": "trace_accept", "conn_id": "c1"})
        os.unlink(self.trace_path)
        connection_traces.add_connection_trace({"type": "trace_close", "conn_id": "c1"})
        with open(self.trace_path, encoding="utf-8") as f:
            lines = [json.loads(line) for line in f]
        self.assertTrue(any(row.get("type") == "trace_file_created" for row in lines))
        self.assertTrue(any(row.get("type") == "trace_close" for row in lines))

    def test_jsonl_store_path_switch_and_missing_file_recovery(self):
        path_a = os.path.join(self.tmpdir, "store-a.jsonl")
        path_b = os.path.join(self.tmpdir, "store-b.jsonl")
        current = {"path": path_a}
        store = storage.JsonlStore(
            lambda: current["path"],
            on_file_created=lambda path: {"type": "file_created", "path": path},
        )
        store.append({"message": "a"})
        current["path"] = path_b
        store.append({"message": "b"})
        with open(path_b, encoding="utf-8") as f:
            rows = [json.loads(line) for line in f]
        self.assertEqual([r["type"] for r in rows[:1]], ["file_created"])
        self.assertTrue(rows[0]["path"] == path_b)
        self.assertTrue(any(r.get("message") == "b" for r in rows))
        os.unlink(path_b)
        store.append({"message": "c"}, recover_missing=True)
        with open(path_b, encoding="utf-8") as f:
            rows = [json.loads(line) for line in f]
        self.assertTrue(any(r.get("message") == "c" for r in rows))

    def test_add_log_recovers_deleted_file_and_follows_path_switch(self):
        logs.add_log("rdp_connect", "vm1", "first")
        os.unlink(self.log_path)
        logs.add_log("rdp_connect", "vm1", "after-delete")
        with open(self.log_path, encoding="utf-8") as f:
            rows = [json.loads(line) for line in f]
        self.assertTrue(any(r.get("message") == "after-delete" for r in rows))

        other_path = os.path.join(self.tmpdir, "logs-other.jsonl")
        old_path = logs.LOG_PATH
        old_size = os.path.getsize(self.log_path)
        try:
            logs.LOG_PATH = other_path
            logs.add_log("rdp_connect", "vm2", "other-path")
            self.assertTrue(os.path.exists(other_path))
            with open(other_path, encoding="utf-8") as f:
                other_rows = [json.loads(line) for line in f]
            self.assertTrue(any(r.get("message") == "other-path" for r in other_rows))
            self.assertEqual(os.path.getsize(self.log_path), old_size)
        finally:
            logs.LOG_PATH = old_path

    def test_trace_emit_close_once_fallback_success_and_double_failure(self):
        trace = connection_traces.ConnectionTrace(
            "vm1", "1.2.3.4", "1.2.3.4:5000", conn_id="trace-fallback-ok"
        )
        calls = []

        def fake_add(entry, raise_on_error=False):
            calls.append((entry.get("type"), raise_on_error))
            if entry.get("type") == "trace_close":
                raise RuntimeError("main failed")
            return entry

        with mock.patch.object(
            connection_traces, "add_connection_trace", side_effect=fake_add
        ):
            with self.assertRaisesRegex(RuntimeError, "main failed"):
                trace.emit_close_once("test_close", {"stage": "proxied"})
        self.assertEqual(
            calls, [("trace_close", True), ("trace_close_fallback", True)]
        )
        self.assertTrue(trace._close_written)

        trace2 = connection_traces.ConnectionTrace(
            "vm1", "1.2.3.4", "1.2.3.4:5000", conn_id="trace-fallback-fail"
        )
        calls2 = []

        def fake_fail(entry, raise_on_error=False):
            calls2.append((entry.get("type"), raise_on_error))
            if entry.get("type") == "trace_close":
                raise RuntimeError("main failed")
            raise RuntimeError("fallback failed")

        with mock.patch.object(
            connection_traces, "add_connection_trace", side_effect=fake_fail
        ):
            with self.assertRaisesRegex(RuntimeError, "main failed"):
                trace2.emit_close_once("test_close", {"stage": "proxied"})
        self.assertEqual(
            calls2, [("trace_close", True), ("trace_close_fallback", True)]
        )
        self.assertFalse(trace2._close_written)

class VirshTests(IsolatedTestCase):
    def test_exec_uses_argument_list_and_safe_separator(self):
        calls = []

        def fake_check_output(args, stderr=None, timeout=None):
            calls.append(args)
            return b"running"

        with mock.patch.object(virsh.subprocess, "check_output", side_effect=fake_check_output):
            out = virsh._virsh_exec("", ["domstate", "--", "-win 11"])
        self.assertEqual(out, "running")
        self.assertEqual(calls[0], ["virsh", "-c", "qemu:///system", "domstate", "--", "-win 11"])

    def test_state_cache_and_invalidation(self):
        calls = []

        def fake_exec(uri, cmd, timeout=10):
            calls.append((uri, list(cmd)))
            return "running"

        with mock.patch.object(virsh, "_exec_virsh_cmd", side_effect=fake_exec):
            self.assertEqual(virsh.query_vm_state("qemu:///system", "vm 1"), "running")
            self.assertEqual(virsh.query_vm_state("qemu:///system", "vm 1"), "running")
            self.assertEqual(len(calls), 1)
            virsh.invalidate_vm_state("qemu:///system", "vm 1")
            self.assertEqual(virsh.query_vm_state("qemu:///system", "vm 1"), "running")
            self.assertEqual(len(calls), 2)

    def test_wake_vm_uses_known_state_without_query(self):
        with mock.patch.object(virsh, "query_vm_state", side_effect=AssertionError("should not query")):
            with mock.patch.object(virsh, "virsh_cmd", return_value="") as cmd:
                ok, msg = virsh.wake_vm({"id": "vm1", "name": "win 11"}, "qemu:///system",
                                        known_state="shut off")
        self.assertTrue(ok)
        self.assertIn("Start", msg)
        cmd.assert_called_once_with("qemu:///system", ["start", "--", "win 11"])

    def test_non_running_domain_skips_address_probes(self):
        calls = []

        def fake_exec(uri, parts, timeout=10):
            calls.append(list(parts) if isinstance(parts, (list, tuple)) else parts)
            if "dominfo" in parts:
                return "State: shut off\nCPU(s): 2\n"
            if "dumpxml" in parts:
                return "<domain><uuid>u</uuid><devices></devices></domain>"
            raise AssertionError(f"unexpected virsh call {parts}")

        with mock.patch.object(virsh, "_virsh_exec", side_effect=fake_exec):
            detail = virsh.get_domain_details("qemu:///system", "win 11")
        self.assertEqual(detail["state"], "shut off")
        self.assertFalse(any("domifaddr" in str(c) for c in calls))


class SecurityTests(IsolatedTestCase):
    def _cfg(self, **security_overrides):
        cfg = {
            "security": {
                "enabled": True,
                "auth_phase_max_s2c_bytes": 32768,
                "desktop_success_min_s2c_bytes": 262144,
                "pending_grace_seconds": 45,
                "failed_auth_window_minutes": 10,
                "failed_auth_ban_threshold": 3,
                "ban_minutes": 60,
                "whitelist": [],
            }
        }
        cfg["security"].update(security_overrides)
        return cfg

    def test_cross_vm_failed_auth_aggregation_and_success_clear(self):
        cfg = self._cfg(failed_auth_ban_threshold=2)
        pending_meta = {
            "client_payload_received": True,
            "rdp_basic": True,
            "stage": "server_response",
            "bytes_vm_to_client": 1000,
            "bytes_client_to_vm": 100,
            "duration_seconds": 1,
        }
        with mock.patch.object(security, "get_config", return_value=cfg):
            # VM1 failure
            security.record_connection_close("9.9.9.9", "vm1", pending_meta)
            with security._state_lock:
                security._ip_states["9.9.9.9"]["vms"]["vm1"]["pending_auth"][0]["expires_at_mono"] = 0
            result = security.note_connection_open("9.9.9.9", "vm2")
            self.assertTrue(any(e["log_type"] == "security_auth_fail" for e in result["events"]))
            # VM2 failures reach aggregate threshold across VMs
            security.record_connection_close("9.9.9.9", "vm2", pending_meta)
            with security._state_lock:
                security._ip_states["9.9.9.9"]["vms"]["vm2"]["pending_auth"][0]["expires_at_mono"] = 0
            result = security.note_connection_open("9.9.9.9", "vm1")
            self.assertTrue(any(e["log_type"] == "security_ban" for e in result["events"]))
            ban_event = next(e for e in result["events"] if e["log_type"] == "security_ban")
            self.assertIn("10 分钟", ban_event["message"])
            banned, snapshot = security.is_ip_banned("9.9.9.9")
            self.assertTrue(banned)
            self.assertEqual(snapshot["status"], "banned")
            # Success on another VM clears all failures and global ban
            success_meta = {
                **pending_meta,
                "bytes_vm_to_client": 300000,
                "stage": "server_response",
            }
            result = security.record_connection_close("9.9.9.9", "vm3", success_meta)
            self.assertTrue(any(e["log_type"] == "security_success" for e in result["events"]))
            banned, snapshot = security.is_ip_banned("9.9.9.9")
            self.assertFalse(banned)
            self.assertEqual(snapshot["failed_auth_window_count"], 0)
            self.assertEqual(snapshot["pending_auth_count"], 0)

    def test_expired_pending_logged_by_snapshot_and_frozen_when_disabled(self):
        pending_meta = {
            "client_payload_received": True,
            "rdp_basic": True,
            "stage": "server_response",
            "bytes_vm_to_client": 1000,
            "bytes_client_to_vm": 100,
            "duration_seconds": 1,
        }
        cfg = self._cfg(enabled=True)
        with mock.patch.object(security, "get_config", return_value=cfg):
            security.record_connection_close("8.8.8.8", "vm1", pending_meta)
            with security._state_lock:
                security._ip_states["8.8.8.8"]["vms"]["vm1"]["pending_auth"][0]["expires_at_mono"] = 0
            # 纯只读快照不得偷偷结算 pending 或写日志
            before = security.get_runtime_snapshot()
            self.assertEqual(before["summary"]["pending_ips"], 1)
            self.assertEqual(before["summary"]["failed_auth_ips"], 0)
            self.assertFalse(any(
                i["type"] == "security_auth_fail" for i in logs.get_logs(limit=20)
            ))
            settled = security.settle_expired()
            self.assertGreaterEqual(settled, 1)
            after = security.get_runtime_snapshot()
        self.assertEqual(after["summary"]["failed_auth_ips"], 1)
        items = logs.get_logs(limit=20)
        self.assertTrue(any(i["type"] == "security_auth_fail" for i in items))

        # Disabled security freezes pending queue instead of converting it
        with security._state_lock:
            security._ip_states.clear()
        with logs._lock:
            logs._buffer.clear()
        with mock.patch.object(security, "get_config", return_value=cfg):
            security.record_connection_close("8.8.8.8", "vm1", pending_meta)
            with security._state_lock:
                security._ip_states["8.8.8.8"]["vms"]["vm1"]["pending_auth"][0]["expires_at_mono"] = 0
        cfg_disabled = self._cfg(enabled=False)
        with mock.patch.object(security, "get_config", return_value=cfg_disabled):
            self.assertEqual(security.settle_expired(), 0)
            snapshot = security.get_runtime_snapshot()
        self.assertEqual(snapshot["summary"]["pending_ips"], 1)
        self.assertEqual(snapshot["summary"]["failed_auth_ips"], 0)
        self.assertFalse(any(i["type"] == "security_auth_fail" for i in logs.get_logs(limit=20)))

    def test_reported_long_session_close_preserves_new_pending_and_ban(self):
        cfg = self._cfg(failed_auth_ban_threshold=1)
        pending_meta = {
            "client_payload_received": True,
            "rdp_basic": True,
            "stage": "server_response",
            "bytes_vm_to_client": 1000,
            "bytes_client_to_vm": 100,
            "duration_seconds": 1,
        }
        success_reported_meta = {
            **pending_meta,
            "bytes_vm_to_client": 300000,
            "security_success_reported": True,
        }
        with mock.patch.object(security, "get_config", return_value=cfg):
            security.record_connection_close(
                "7.7.7.7", "vm1", success_reported_meta
            )
            security.record_connection_close("7.7.7.7", "vm2", pending_meta)
            security.record_connection_close("7.7.7.7", "vm3", pending_meta)
            with security._state_lock:
                security._ip_states["7.7.7.7"]["vms"]["vm3"]["pending_auth"][0][
                    "expires_at_mono"
                ] = 0
            banned, _ = security.is_ip_banned("7.7.7.7")
            self.assertTrue(banned)
            result = security.record_connection_close(
                "7.7.7.7", "vm1", success_reported_meta
            )
            banned_after, snapshot = security.is_ip_banned("7.7.7.7")
        self.assertTrue(banned_after)
        self.assertEqual(snapshot["status"], "banned")
        self.assertEqual(snapshot["pending_auth_count"], 1)
        self.assertGreaterEqual(snapshot["failed_auth_window_count"], 1)
        self.assertEqual(snapshot["ban_count"], 1)
        self.assertEqual(snapshot["last_reason_code"], "desktop_success")
        self.assertIsNotNone(snapshot["last_success_at"])
        self.assertEqual(result.get("events"), [])

    def test_state_limit_preserves_banned(self):
        old_max = security.MAX_STATES
        security.MAX_STATES = 2
        try:
            cfg = self._cfg()
            with mock.patch.object(security, "get_config", return_value=cfg):
                security.record_connection_close("1.1.1.1", "vm1", {
                    "client_payload_received": True, "rdp_basic": True,
                    "stage": "server_response", "bytes_vm_to_client": 1000,
                    "bytes_client_to_vm": 100, "duration_seconds": 1,
                })
                with security._state_lock:
                    st = security._ip_states["1.1.1.1"]
                    st["ban_until_mono"] = time.monotonic() + 3600
                    st["ban_until"] = time.time() + 3600
                for ip in ("2.2.2.2", "3.3.3.3", "4.4.4.4"):
                    security.note_connection_open(ip, "vm1")
                snapshot = security.get_runtime_snapshot()
        finally:
            security.MAX_STATES = old_max
        self.assertLessEqual(len(snapshot["ips"]), 2)
        self.assertTrue(any(row["ip"] == "1.1.1.1" and row["status"] == "banned"
                            for row in snapshot["ips"]))


class ProxyTests(IsolatedTestCase):
    def test_fragmented_and_large_cookie_tpkt_payload(self):
        def build_x224(cookie=b""):
            user_data = cookie + bytes([0x01, 0x00, 0x08, 0x00, 0, 0, 0, 0])
            # X.224 CR: LI + type + dst-ref(2) + src-ref(2) + class(1) = 6 bytes
            x224 = bytes([6 + len(user_data), 0xE0, 0, 0, 0, 0, 0]) + user_data
            total = 4 + len(x224)
            return bytes([0x03, 0x00, total >> 8, total & 0xFF]) + x224

        def build_tpkt_only(size):
            body = b"A" * (size - 4)
            return bytes([0x03, 0x00, size >> 8, size & 0xFF]) + body

        cases = [
            (build_x224(), {"tpkt": True, "x224": True, "negotiation": True}),
            (build_x224(b"Cookie: mstshash=test\r\n" * 8),
             {"tpkt": True, "x224": True, "negotiation": True}),
            (build_tpkt_only(1500), {"tpkt": True, "x224": False, "negotiation": False}),
        ]
        for payload, checks in cases:
            with self.subTest(size=len(payload)):
                a, b = socket.socketpair()
                self.addCleanup(a.close)
                self.addCleanup(b.close)

                def sender():
                    b.sendall(payload[:4])
                    time.sleep(0.05)
                    b.sendall(payload[4:])

                t = threading.Thread(target=sender)
                t.start()
                data, state = rdp_protocol.recv_initial_payload(
                    a, first_timeout=1.0, linger_timeout=2.0, require_rdp_packet=True
                )
                t.join()
                self.assertEqual(state, "received")
                self.assertEqual(data, payload)
                ok, reason = rdp_protocol.validate_rdp_packet(
                    data, {"rdp_filter_checks": checks}
                )
                self.assertTrue(ok, reason)

    def test_oversized_tpkt_is_bounded_and_rejected(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        b.sendall(bytes([0x03, 0x00, 0xFF, 0xFF]) + b"A" * 64)
        started = time.monotonic()
        data, state = rdp_protocol.recv_initial_payload(
            a, first_timeout=0.5, linger_timeout=2.0, require_rdp_packet=True
        )
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual(state, "received")
        self.assertLessEqual(len(data), 8192 + 1024)
        ok, _ = rdp_protocol.validate_rdp_packet(
            data, {"rdp_filter_checks": {"tpkt": True, "x224": True, "negotiation": False}}
        )
        self.assertFalse(ok)

    def test_connection_slot_limits_and_release(self):
        old_total, old_vm = (vm_runtime.MAX_PROXY_CONNECTIONS,
                             vm_runtime.MAX_VM_CONNECTIONS)
        vm_runtime.MAX_PROXY_CONNECTIONS = 1
        vm_runtime.MAX_VM_CONNECTIONS = 1
        try:
            ok, reason = vm_runtime.try_acquire_slot("vm1")
            self.assertTrue(ok, reason)
            ok2, reason2 = vm_runtime.try_acquire_slot("vm1")
            self.assertFalse(ok2)
            self.assertEqual(reason2, "global_limit")
            vm_runtime.release_slot("vm1")
            ok3, _ = vm_runtime.try_acquire_slot("vm1")
            self.assertTrue(ok3)
            vm_runtime.release_slot("vm1")
        finally:
            vm_runtime.MAX_PROXY_CONNECTIONS = old_total
            vm_runtime.MAX_VM_CONNECTIONS = old_vm

    def test_acquired_slot_guard_releases_on_exception(self):
        old_total = vm_runtime.MAX_PROXY_CONNECTIONS
        vm_runtime.MAX_PROXY_CONNECTIONS = 1
        try:
            ok, reason = vm_runtime.try_acquire_slot("vm1")
            self.assertTrue(ok, reason)
            with self.assertRaises(RuntimeError):
                with vm_runtime.acquired_slot_guard("vm1"):
                    raise RuntimeError("boom")
            ok2, reason2 = vm_runtime.try_acquire_slot("vm1")
            self.assertTrue(ok2, reason2)
            vm_runtime.release_slot("vm1")
        finally:
            vm_runtime.MAX_PROXY_CONNECTIONS = old_total

    def test_connecting_guard_blocks_idle_suspend(self):
        cfg = {
            "vms": [{
                "id": "vm1", "name": "dummy", "ip": "127.0.0.1", "vm_port": 3389,
                "rdp_port": 33890, "suspend_mode": "suspend", "auto_wake": False,
                "rdp_filter": False, "rdp_filter_checks": {}, "idle_timeout": 1,
            }],
            "libvirt_uri": "qemu:///system",
        }
        vm_runtime.mark_activity("vm1")
        with vm_runtime._activity_lock:
            vm_runtime._activity_mono["vm1"] = time.monotonic() - 3600
        sleep_calls = []
        sleeps = [None, StopIteration()]

        def fake_sleep(_seconds):
            nxt = sleeps.pop(0)
            if isinstance(nxt, BaseException):
                raise nxt

        with mock.patch.object(proxy, "get_config", return_value=cfg), \
             mock.patch.object(proxy, "_raw_vm_state", return_value="running"), \
             mock.patch.object(proxy, "sleep_vm",
                               side_effect=lambda *a: sleep_calls.append(a) or (True, "ok")), \
             mock.patch.object(proxy.time, "sleep", side_effect=fake_sleep):
            with vm_runtime.connecting_guard("vm1"):
                with self.assertRaises(StopIteration):
                    proxy.idle_monitor_loop()
        self.assertEqual(sleep_calls, [])
        self.assertFalse(vm_runtime.has_connecting_or_active("vm1"))

    def test_keepalive_options_applied(self):
        sock = mock.MagicMock()
        proxy._configure_keepalive(sock)
        calls = [c.args[0] for c in sock.setsockopt.call_args_list]
        self.assertIn(socket.SOL_SOCKET, calls)

    def test_forward_cleanup_runs_once_on_simultaneous_close(self):
        # Start a dummy VM endpoint on localhost
        vm_server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        vm_server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        vm_server.bind(("127.0.0.1", 0))
        vm_server.listen(1)
        vm_port = vm_server.getsockname()[1]
        self.addCleanup(vm_server.close)

        cfg = {
            "vms": [{
                "id": "vm1", "name": "dummy", "ip": "127.0.0.1", "vm_port": vm_port,
                "rdp_port": 33890, "suspend_mode": "suspend", "auto_wake": False,
                "rdp_filter": False, "rdp_filter_checks": {},
                "idle_timeout": 0,
            }],
            "libvirt_uri": "qemu:///system",
            "security": {"desktop_success_min_s2c_bytes": 262144},
            "debug": False,
        }
        close_calls = []
        close_event = threading.Event()
        vm_ready = threading.Event()
        close_vm = threading.Event()
        vm_conn = {}
        handler_errors = []

        def fake_record_close(ip, vm_id, meta):
            close_calls.append((ip, vm_id, dict(meta)))
            close_event.set()
            return {"snapshot": None, "events": []}

        def run_handler():
            try:
                proxy.handle_client(a, "vm1")
            except BaseException as exc:
                handler_errors.append(exc)

        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)

        def accept_once():
            conn, _ = vm_server.accept()
            try:
                conn.recv(1024)
            except Exception:
                pass
            vm_conn["sock"] = conn
            vm_ready.set()
            close_vm.wait(2.0)
            try:
                conn.close()
            except Exception:
                pass

        vm_thread = threading.Thread(target=accept_once, daemon=True)
        vm_thread.start()
        b.sendall(b"hello")

        with mock.patch.object(proxy, "find_vm", return_value=cfg["vms"][0]), \
             mock.patch.object(proxy, "get_config", return_value=cfg), \
             mock.patch.object(proxy, "note_connection_open", return_value={"snapshot": None, "events": []}), \
             mock.patch.object(proxy, "is_ip_banned", return_value=(False, {})), \
             mock.patch.object(proxy, "record_connection_close", side_effect=fake_record_close):
            handler_thread = threading.Thread(target=run_handler, daemon=True)
            handler_thread.start()
            self.assertTrue(vm_ready.wait(2.0))
            deadline = time.monotonic() + 2.0
            while (not vm_runtime.has_active_connection("vm1")
                   and time.monotonic() < deadline):
                time.sleep(0.01)
            self.assertTrue(vm_runtime.has_active_connection("vm1"))
            # Close both sides nearly simultaneously
            b.close()
            close_vm.set()
            vm_thread.join(timeout=2)
            self.assertTrue(close_event.wait(2.0))
            handler_thread.join(timeout=2.0)
            self.assertFalse(handler_thread.is_alive())
            self.assertEqual(handler_errors, [])

        self.assertEqual(len(close_calls), 1)
        disconnect_logs = [i for i in logs.get_logs(limit=50) if i["type"] == "rdp_disconnect"]
        self.assertEqual(len(disconnect_logs), 1)
        with open(self.trace_path, encoding="utf-8") as f:
            rows = [json.loads(line) for line in f]
        self.assertEqual(len([r for r in rows if r.get("type") == "trace_close"]), 1)

    def test_idle_external_wake_resets_activity(self):
        cfg = {
            "vms": [{
                "id": "vm1", "name": "dummy", "ip": "127.0.0.1", "vm_port": 3389,
                "rdp_port": 33890, "suspend_mode": "suspend", "auto_wake": False,
                "rdp_filter": False, "rdp_filter_checks": {}, "idle_timeout": 1,
            }],
            "libvirt_uri": "qemu:///system",
        }
        vm_runtime.mark_activity("vm1")
        with vm_runtime._activity_lock:
            vm_runtime._activity_wall["vm1"] = time.time() - 3600
            vm_runtime._activity_mono["vm1"] = time.monotonic() - 3600
        vm_runtime.set_observed_state("vm1", "paused")
        sleep_calls = []
        sleep_count = {"n": 0}

        def fake_sleep(seconds):
            sleep_count["n"] += 1
            if sleep_count["n"] > 1:
                raise StopIteration()

        with mock.patch.object(proxy, "get_config", return_value=cfg), \
             mock.patch.object(proxy, "_raw_vm_state", return_value="running"), \
             mock.patch.object(proxy, "sleep_vm", side_effect=lambda *a: sleep_calls.append(a) or (True, "ok")), \
             mock.patch.object(proxy.time, "sleep", side_effect=fake_sleep):
            with self.assertRaises(StopIteration):
                proxy.idle_monitor_loop()
        self.assertEqual(sleep_calls, [])
        self.assertEqual(vm_runtime.get_observed_state("vm1"), "running")
        with vm_runtime._activity_lock:
            self.assertGreater(vm_runtime._activity_mono["vm1"],
                               time.monotonic() - 10)


class AppTests(IsolatedTestCase):
    def setUp(self):
        super().setUp()
        self._host_patch = mock.patch.object(app_module, "_detect_host_ip", return_value="127.0.0.1")
        self._host_patch.start()
        self.addCleanup(self._host_patch.stop)
        self.load_default_config()
        # Disable auth for most route tests; auth-specific tests enable it.
        config._cfg["web_username"] = ""
        config._cfg["web_password"] = ""
        config._cfg["auth_initialized"] = True
        self.client = app_module.app.test_client()

    def _headers(self, json_body=True):
        headers = {"X-Requested-With": "XMLHttpRequest"}
        if json_body:
            headers["Content-Type"] = "application/json"
        return headers

    def test_sleep_fail_closed_when_token_empty(self):
        config._cfg["sleep_token"] = ""
        with mock.patch.object(app_module, "sleep_vm") as sleep_mock:
            resp = self.client.get("/sleep?token=anything&vm=%0A%0Dbad%22%3E")
            self.assertEqual(resp.status_code, 403)
            sleep_mock.assert_not_called()
        items = logs.get_logs(limit=10)
        denied = [i for i in items if i["type"] == "sleep_denied"]
        self.assertEqual(len(denied), 1)
        self.assertEqual(denied[0]["category"], "security")
        self.assertNotIn("\r", denied[0]["vm_id"])
        self.assertNotIn("\n", denied[0]["vm_id"])
        self.assertIn("bad", denied[0]["vm_id"])

    def test_sleep_valid_token_and_wrong_token(self):
        config._cfg["sleep_token"] = "secret-token"
        with mock.patch.object(app_module, "sleep_vm", return_value=(True, "ok")) as sleep_mock:
            resp = self.client.get("/sleep?token=bad&vm=vm1")
            self.assertEqual(resp.status_code, 403)
            sleep_mock.assert_not_called()
            resp = self.client.get("/sleep?token=secret-token&vm=vm1")
            self.assertEqual(resp.status_code, 200)
            sleep_mock.assert_called_once()

    def test_csrf_and_json_requirements(self):
        payload = {"web_port": 8080}
        with mock.patch.object(app_module, "sync_listeners"):
            resp = self.client.post("/api/config", json=payload)
            self.assertEqual(resp.status_code, 403)
            resp = self.client.post("/api/config", data=json.dumps(payload),
                                    headers={"X-Requested-With": "XMLHttpRequest",
                                             "Content-Type": "text/plain"})
            self.assertEqual(resp.status_code, 400)
            resp = self.client.post("/api/config", data=json.dumps({"web_host": 123}),
                                    headers=self._headers())
            self.assertEqual(resp.status_code, 400)
            resp = self.client.post("/api/config", data=json.dumps(payload),
                                    headers=self._headers())
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.get_json()["status"], "success")

    def test_reset_preserves_env_port_and_logs(self):
        os.environ["WEB_PORT"] = "9090"
        with mock.patch.object(app_module, "sync_listeners"):
            resp = self.client.post("/api/config/reset", data="{}", headers=self._headers())
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["config"]["web_port"], 9090)
        self.assertTrue(data["config"]["web_port_from_env"])
        self.assertEqual(data["config"]["sleep_token"], "********")
        self.assertTrue(config.get_config()["sleep_token"])
        self.assertTrue(any(i["type"] == "config_reset" for i in logs.get_logs(limit=20)))

    def test_basic_auth_and_constant_time_check(self):
        config._cfg["web_username"] = "admin"
        config._cfg["web_password"] = "pass123"
        resp = self.client.get("/api/config")
        self.assertEqual(resp.status_code, 401)
        import base64
        good = "Basic " + base64.b64encode(b"admin:pass123").decode()
        bad = "Basic " + base64.b64encode(b"admin:wrong").decode()
        self.assertEqual(self.client.get("/api/config", headers={"Authorization": good}).status_code, 200)
        self.assertEqual(self.client.get("/api/config", headers={"Authorization": bad}).status_code, 401)
        self.assertTrue(app_module.check_auth("admin", "pass123"))
        self.assertFalse(app_module.check_auth("admin", "nope"))

    def test_password_only_requires_auth(self):
        config._cfg["web_username"] = ""
        config._cfg["web_password"] = "OnlyPass123!"
        self.assertEqual(self.client.get("/api/config").status_code, 401)
        import base64
        good = "Basic " + base64.b64encode(b"admin:OnlyPass123!").decode()
        bad_pw = "Basic " + base64.b64encode(b"admin:wrong").decode()
        bad_user = "Basic " + base64.b64encode(b"other:OnlyPass123!").decode()
        self.assertEqual(self.client.get("/api/config", headers={"Authorization": good}).status_code, 200)
        self.assertEqual(self.client.get("/api/config", headers={"Authorization": bad_pw}).status_code, 401)
        self.assertEqual(self.client.get("/api/config", headers={"Authorization": bad_user}).status_code, 401)
        self.assertTrue(app_module.check_auth("admin", "OnlyPass123!"))
        self.assertFalse(app_module.check_auth("", "OnlyPass123!"))
        self.assertFalse(app_module.check_auth("admin", "wrong"))

    def test_gen_bat_sanitizes_control_chars_xml_and_filename(self):
        config._cfg["vms"][0]["name"] = "bad\r\necho pwned"
        config._cfg["vms"][0]["id"] = "vm1"
        with self.subTest("script response"):
            with mock.patch.object(app_module, "resolve_web_host", return_value="host<&>:\"x\""):
                resp = self.client.get("/api/vm/vm1/script")
            self.assertEqual(resp.status_code, 200)
            body = resp.get_data(as_text=True)
            self.assertNotIn("bad\r\necho pwned", body)
            self.assertIn("badecho pwned", body)
            self.assertIn("host^<^&^>", body)
            self.assertIn("&amp;", body)
            self.assertIn('filename="RdpBuddy_vm1.bat"', resp.headers["Content-Disposition"])

    def test_resolve_web_host_ipv6_port(self):
        with app_module.app.test_request_context("/", headers={"Host": "[::1]:9090"}):
            host = app_module.resolve_web_host({"web_host": "", "web_port": 8080}, app_module.request)
        self.assertEqual(host, "127.0.0.1:9090")

    def test_test_virsh_uses_safe_args_and_normalizes_uri(self):
        calls = []

        def fake_exec(uri, parts, timeout=10):
            calls.append((uri, list(parts)))
            if parts[0] == "list":
                return "vm1"
            return "running"

        with mock.patch.object(virsh, "_virsh_exec", side_effect=fake_exec):
            resp = self.client.post(
                "/api/config/test-virsh",
                data=json.dumps({"libvirt_uri": "", "vms": [{"id": "vm1", "name": "-win 11"}]}),
                headers=self._headers(),
            )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["status"], "success")
        self.assertEqual(calls[0], (config._cfg["libvirt_uri"], ["list", "--all"]))
        self.assertEqual(calls[1], (config._cfg["libvirt_uri"], ["domstate", "--", "-win 11"]))

    def test_origin_matches_request_host_scheme_and_port_boundaries(self):
        def matches(origin, host, scheme="http"):
            with app_module.app.test_request_context(
                "/",
                headers={"Host": host},
                environ_overrides={"wsgi.url_scheme": scheme},
            ):
                return app_module._origin_matches_request_host(origin)

        cases = [
            ("http://example.com", "example.com", "http", True),
            ("https://example.com", "example.com", "http", True),
            ("https://example.com:443", "example.com:443", "http", True),
            ("https://example.com", "example.com:443", "http", True),
            ("http://example.com:80", "example.com", "http", True),
            ("https://example.com", "example.com", "https", True),
            ("https://example.com:443", "example.com", "https", True),
            ("javascript://example.com", "example.com", "http", False),
            ("ftp://example.com", "example.com", "http", False),
            ("http://example.com", "example.com", "https", False),
            ("http://example.com:443", "example.com:443", "http", False),
            ("http://example.com:443", "example.com", "http", False),
            ("https://example.com:80", "example.com:80", "http", False),
            ("https://example.com:80", "example.com", "http", False),
            ("http://example.com", "example.com:443", "http", False),
            ("https://example.com", "example.com:80", "http", False),
            ("http://example.com:80", "example.com:443", "http", False),
            ("http://sub.example.com", "example.com", "http", False),
        ]
        for origin, host, scheme, expected in cases:
            with self.subTest(origin=origin, host=host, scheme=scheme):
                self.assertEqual(matches(origin, host, scheme), expected)

    def test_security_ip_action_rejects_bad_ip_and_accepts_clear(self):
        resp = self.client.post(
            "/api/security/ip-action",
            data=json.dumps({"action": "clear", "ip": "bad ip"}),
            headers=self._headers(),
        )
        self.assertEqual(resp.status_code, 400)
        resp = self.client.post(
            "/api/security/ip-action",
            data=json.dumps({"action": "clear", "ip": "1.2.3.4"}),
            headers=self._headers(),
        )
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(any(i["type"] == "security_clear" for i in logs.get_logs(limit=10)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
