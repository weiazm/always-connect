"""Unit tests for CHAOS-01 deterministic planner, invariants, skip minimization, and OWN-TUN-25 login-card parsing."""

import json
from pathlib import Path
import re
import subprocess
import sys
import unittest

RUNNER = Path(__file__).resolve().parent
if str(RUNNER) not in sys.path:
    sys.path.insert(0, str(RUNNER))

import chaos_cases  # noqa: E402
import protection_cases  # noqa: E402


def _ruby_plan(seed, *, count=14, max_steps=None, skip_steps=()):
    skip_ruby = "[" + ", ".join(str(n) for n in skip_steps) + "]"
    code = (
        f"require 'json'; load {(RUNNER / 'cases_chaos.rb').as_posix()!r}; "
        f"puts JSON.generate(chaos_plan({seed}, count: {count}, max_steps: {max_steps or 'nil'}, skip_steps: {skip_ruby}))"
    )
    out = subprocess.run(["/usr/bin/ruby", "-e", code], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


class ChaosDrillTest(unittest.TestCase):
    def test_plan_is_deterministic_and_seed_sensitive(self):
        a = _ruby_plan(20261229)
        b = _ruby_plan(20261229)
        c = _ruby_plan(20261230)
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertEqual(len(a), 14)

    def test_prefix_replay_matches_full_sequence(self):
        full = _ruby_plan(42, count=14)
        for prefix in (1, 3, 7, 14):
            replayed = _ruby_plan(42, count=14, max_steps=prefix)
            self.assertEqual(replayed, full[:prefix])

    def test_skip_steps_removes_selected_and_guards_unsatisfied_preconditions(self):
        full = _ruby_plan(42, count=14)
        attach_step = next(item["step"] for item in full if item["action"] == "attach_second_net")
        filtered = _ruby_plan(42, count=14, skip_steps=(attach_step,))
        self.assertNotIn(attach_step, [item["step"] for item in filtered])
        # Any later detach/switch_preferred/first_router_dead before another attach must be marked skipped_precondition.
        second_net = False
        for item in filtered:
            if item.get("skipped_precondition"):
                self.assertIn(item["action"], {"detach_second_net", "switch_preferred", "first_router_dead"})
                self.assertFalse(second_net)
                continue
            if item["action"] == "attach_second_net":
                second_net = True
            elif item["action"] == "detach_second_net":
                self.assertTrue(second_net)
                second_net = False

    def test_plan_respects_resource_locks_and_covers_all_actions(self):
        seen_actions = set()
        for seed in range(1, 50):
            steps = _ruby_plan(seed, count=14)
            second_net = False
            second_mode = None
            first_dead = False
            router_switched = False
            dns_down = False
            connected = True
            for step in steps:
                action = step["action"]
                seen_actions.add(action)
                if action == "attach_second_net":
                    self.assertFalse(second_net)
                    self.assertFalse(router_switched)
                    second_net = True
                    second_mode = step["params"]["mode"]
                elif action == "detach_second_net":
                    self.assertTrue(second_net)
                    second_net = False
                    first_dead = False
                elif action == "switch_preferred":
                    self.assertTrue(second_net)
                elif action == "first_router_dead":
                    self.assertTrue(connected)
                    self.assertTrue(second_net)
                    self.assertEqual(second_mode, "other-router")
                    self.assertFalse(first_dead)
                    self.assertFalse(dns_down)
                    first_dead = True
                elif action == "link_down":
                    self.assertFalse(second_net)
                    self.assertFalse(router_switched)
                    self.assertFalse(first_dead)
                    self.assertEqual(step["params"].get("down_seconds"), 8)
                elif action == "switch_router":
                    self.assertFalse(second_net)
                    self.assertFalse(router_switched)
                    self.assertFalse(first_dead)
                    router_switched = True
                elif action == "restore_router":
                    self.assertTrue(router_switched)
                    router_switched = False
                elif action == "dns_silent":
                    self.assertFalse(dns_down)
                    self.assertTrue(connected)
                    dns_down = True
                elif action == "dns_restore":
                    self.assertTrue(dns_down)
                    dns_down = False
                elif action == "disconnect":
                    self.assertTrue(connected)
                    connected = False
                    dns_down = False
                elif action == "connect":
                    self.assertFalse(connected)
                    connected = True
        expected = {
            "attach_second_net", "detach_second_net", "switch_preferred",
            "first_router_dead", "link_down",
            "switch_router", "restore_router",
            "dns_silent", "dns_restore",
            "restart_helper", "freeze_helper",
            "toggle_proxy", "toggle_drop_protection", "toggle_egress",
            "disconnect", "connect",
        }
        self.assertEqual(seen_actions, expected)

    def test_converges_invariant_rejects_stuck_reconnecting_with_or_without_hold(self):
        harness = f"""
require 'json'
CLI = 'alwaysconnect'
CONNECTED_UNLISTED = '203.0.113.77'
OWN_TUN_NAME = 'corp-tunnel.example'
OWN_TUN_ANSWER = '198.18.200.20'
load {(RUNNER / 'cases_chaos.rb').as_posix()!r}
Object.send(:remove_const, :CHAOS_CONVERGE_LIMIT_SECONDS)
CHAOS_CONVERGE_LIMIT_SECONDS = 0.05

def lifecycle_now; Process.clock_gettime(Process::CLOCK_MONOTONIC); end
def protection_anchor(_id, _name); {{ 'block_rules' => 2 }}; end
def protection_https(_addr, seconds: 3); 28; end
def protection_curl_is_blocked(code); code == 28; end
def own_tun_interface; nil; end
def own_tun_route(_ip); []; end
def online?; true; end

SessionStub = Struct.new(:address, :directory)
session = SessionStub.new('203.0.113.1', '/tmp')
seq = -> {{ 1 }}

# Case 1: expected connected, stuck in reconnecting + holding=true
define_method(:connected_timed_capture) do |*_args, **_kw|
  {{ ok: true, seconds: 0.02, timed_out: false, out: JSON.generate(
    connection: {{ state: 'reconnecting' }}, drop_protection: {{ holding: true }},
    last_error: 'gateway unreachable', waiting: 'phone'
  ) }}
end
r1 = chaos_check_invariants('/tmp', session, 'CHAOS-01', {{ connected: true, dns_down: false }}, 0, 0, seq)

# Case 2: expected connected, stuck in reconnecting + holding=false (drop protection off)
define_method(:connected_timed_capture) do |*_args, **_kw|
  {{ ok: true, seconds: 0.02, timed_out: false, out: JSON.generate(
    connection: {{ state: 'reconnecting' }}, drop_protection: {{ holding: false }},
    last_error: 'tunnel dropped', waiting: nil
  ) }}
end
r2 = chaos_check_invariants('/tmp', session, 'CHAOS-01', {{ connected: true, dns_down: false }}, 0, 0, seq)

# Case 3: expected disconnected, stuck in reconnecting + holding=false
r3 = chaos_check_invariants('/tmp', session, 'CHAOS-01', {{ connected: false, dns_down: false }}, 0, 0, seq)

puts JSON.generate([r1, r2, r3])
"""
        out = subprocess.run(["/usr/bin/ruby", "-e", harness], check=True, capture_output=True, text=True).stdout
        r1, r2, r3 = json.loads(out)
        for result, expected_state in ((r1, "reconnecting"), (r2, "reconnecting"), (r3, "reconnecting")):
            self.assertFalse(result["ok"])
            self.assertEqual(result["invariant"], "converges")
            self.assertEqual(result["detail"]["state"], expected_state)
        self.assertIn("gateway unreachable", r1["reason"])
        self.assertIn("phone", r1["reason"])
        self.assertIn("tunnel dropped", r2["reason"])

    def test_chaos_parameters_and_skip_parsing(self):
        self.assertEqual(chaos_cases.chaos_parameters({}), {
            "seed": chaos_cases.DEFAULT_SEED,
            "total_steps": chaos_cases.DEFAULT_TOTAL_STEPS,
            "max_steps": None,
            "skip_steps": [],
        })
        self.assertEqual(
            chaos_cases.chaos_parameters({
                "ALWAYSCONNECT_CHAOS_SEED": "77",
                "ALWAYSCONNECT_CHAOS_STEPS": "5",
                "ALWAYSCONNECT_CHAOS_SKIP": "5, 3, 3",
            }),
            {"seed": 77, "total_steps": chaos_cases.DEFAULT_TOTAL_STEPS, "max_steps": 5, "skip_steps": [3, 5]},
        )
        with self.assertRaises(ValueError):
            chaos_cases.chaos_parameters({"ALWAYSCONNECT_CHAOS_SEED": "not-an-int"})
        with self.assertRaises(ValueError):
            chaos_cases.chaos_parameters({"ALWAYSCONNECT_CHAOS_STEPS": "0"})
        with self.assertRaises(ValueError):
            chaos_cases.chaos_parameters({"ALWAYSCONNECT_CHAOS_SKIP": "0,2"})
        with self.assertRaises(ValueError):
            chaos_cases.chaos_parameters({"ALWAYSCONNECT_CHAOS_SKIP": "3,abc"})

    def test_login_card_regex_accepts_unbound_and_bound_rules(self):
        match = re.search(r"rules\.scan\(\s*/(.*?)/\s*\)", protection_cases._OBSERVER, re.S)
        self.assertIsNotNone(match)
        pattern = re.compile(match.group(1), re.M)

        unbound = (
            "pass out quick inet proto tcp from any to 192.168.127.254 port = 51838 no state\n"
            "  [ Evaluations: 12        Packets: 6         Bytes: 384 ]\n"
        )
        found = pattern.findall(unbound)
        self.assertEqual(found, [("", "192.168.127.254", "51838", "6")])

        bound = (
            "pass out quick on en0 inet proto tcp from any to 192.168.127.254 port = 51838 no state\n"
            "  [ Evaluations: 12        Packets: 0         Bytes: 0 ]\n"
        )
        found_bound = pattern.findall(bound)
        self.assertEqual(found_bound, [("en0", "192.168.127.254", "51838", "0")])

    def test_observer_ruby_syntax_is_valid(self):
        result = subprocess.run(["/usr/bin/ruby", "-c"], input=protection_cases._OBSERVER,
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
