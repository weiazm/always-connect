"""Unit tests for CHAOS-01 deterministic planner, CLI params, and OWN-TUN-25 login-card parsing."""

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


def _ruby_plan(seed, *, count=14, max_steps=None):
    code = (
        f"require 'json'; load {(RUNNER / 'cases_chaos.rb').as_posix()!r}; "
        f"puts JSON.generate(chaos_plan({seed}, count: {count}, max_steps: {max_steps or 'nil'}))"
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

    def test_plan_respects_resource_locks_and_covers_all_actions(self):
        seen_actions = set()
        for seed in range(1, 25):
            steps = _ruby_plan(seed, count=14)
            second_net = False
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
                elif action == "detach_second_net":
                    self.assertTrue(second_net)
                    second_net = False
                elif action == "switch_preferred":
                    self.assertTrue(second_net)
                elif action == "switch_router":
                    self.assertFalse(second_net)
                    self.assertFalse(router_switched)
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
            "switch_router", "restore_router",
            "dns_silent", "dns_restore",
            "restart_helper", "freeze_helper",
            "toggle_proxy", "toggle_drop_protection", "toggle_egress",
            "disconnect", "connect",
        }
        self.assertEqual(seen_actions, expected)

    def test_chaos_parameters_parsing(self):
        self.assertEqual(chaos_cases.chaos_parameters({}), {
            "seed": chaos_cases.DEFAULT_SEED,
            "total_steps": chaos_cases.DEFAULT_TOTAL_STEPS,
            "max_steps": None,
        })
        self.assertEqual(
            chaos_cases.chaos_parameters({"ALWAYSCONNECT_CHAOS_SEED": "77", "ALWAYSCONNECT_CHAOS_STEPS": "5"}),
            {"seed": 77, "total_steps": chaos_cases.DEFAULT_TOTAL_STEPS, "max_steps": 5},
        )
        with self.assertRaises(ValueError):
            chaos_cases.chaos_parameters({"ALWAYSCONNECT_CHAOS_SEED": "not-an-int"})
        with self.assertRaises(ValueError):
            chaos_cases.chaos_parameters({"ALWAYSCONNECT_CHAOS_STEPS": "0"})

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
