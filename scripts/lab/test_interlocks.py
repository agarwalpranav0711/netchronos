#!/usr/bin/env python3
"""Unit tests verifying that NetChronos lab scripts refuse unsafe targets and interfaces."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import gen_syn_flood as g  # noqa: E402
import lab_proxy as p  # noqa: E402


class TestLabInterlocks(unittest.TestCase):
    def test_rejects_public_and_rfc1918_ips(self) -> None:
        for bad_ip in ("8.8.8.8", "1.1.1.1", "10.0.0.1", "172.16.5.4", "192.168.1.1", "0.0.0.0", "224.0.0.1"):
            with self.subTest(bad_ip=bad_ip):
                with self.assertRaises(g.SafetyViolation):
                    g.validate_net_safety(
                        target=bad_ip,
                        iface="veth0",
                        pps=500,
                        duration_s=5.0,
                        has_hw_device_fn=lambda _: False,
                        has_default_route_fn=lambda: False,
                    )

    def test_rejects_physical_and_wireless_interfaces(self) -> None:
        for bad_iface in ("eth0", "wlan0", "enp0s3", "wlp2s0", "ens33"):
            with self.subTest(bad_iface=bad_iface):
                with self.assertRaises(g.SafetyViolation):
                    g.validate_net_safety(
                        target="192.0.2.2",
                        iface=bad_iface,
                        pps=500,
                        duration_s=5.0,
                        has_hw_device_fn=lambda _: False,
                        has_default_route_fn=lambda: False,
                    )

    def test_rejects_sysfs_hardware_device_and_default_route(self) -> None:
        with self.assertRaises(g.SafetyViolation):
            g.validate_net_safety(
                target="192.0.2.2",
                iface="veth0",
                pps=500,
                duration_s=5.0,
                has_hw_device_fn=lambda _: True,
                has_default_route_fn=lambda: False,
            )
        with self.assertRaises(g.SafetyViolation):
            g.validate_net_safety(
                target="192.0.2.2",
                iface="nc_veth_g",
                pps=500,
                duration_s=5.0,
                has_hw_device_fn=lambda _: False,
                has_default_route_fn=lambda: True,
            )

    def test_rejects_excessive_rate_duration_or_bad_spoof(self) -> None:
        with self.assertRaises(g.SafetyViolation):
            g.validate_net_safety(
                target="127.0.0.1",
                iface="lo",
                pps=250_000,
                duration_s=2.0,
                has_hw_device_fn=lambda _: False,
                has_default_route_fn=lambda: True,
            )
        with self.assertRaises(g.SafetyViolation):
            g.validate_net_safety(
                target="192.0.2.2",
                iface="nc_veth_g",
                pps=1000,
                duration_s=600.0,
                has_hw_device_fn=lambda _: False,
                has_default_route_fn=lambda: False,
            )
        with self.assertRaises(g.SafetyViolation):
            g.validate_net_safety(
                target="192.0.2.2",
                iface="nc_veth_g",
                pps=1000,
                duration_s=5.0,
                spoof_cidr="10.0.0.0/24",
                has_hw_device_fn=lambda _: False,
                has_default_route_fn=lambda: False,
            )

    def test_accepts_valid_isolated_veth_and_loopback(self) -> None:
        ip1 = g.validate_net_safety(
            target="192.0.2.2",
            iface="nc_veth_g",
            pps=2000,
            duration_s=5.0,
            spoof_cidr="192.0.2.0/24",
            has_hw_device_fn=lambda _: False,
            has_default_route_fn=lambda: False,
        )
        self.assertEqual(str(ip1), "192.0.2.2")
        ip2 = g.validate_net_safety(
            target="127.0.0.1",
            iface="lo",
            pps=500,
            duration_s=2.0,
            has_hw_device_fn=lambda _: False,
            has_default_route_fn=lambda: True,
        )
        self.assertEqual(str(ip2), "127.0.0.1")

    def test_proxy_rejects_non_lab_hosts(self) -> None:
        with self.assertRaises(ValueError):
            p.validate_loopback_or_lab("8.8.8.8")
        with self.assertRaises(ValueError):
            p.validate_loopback_or_lab("192.168.1.10")
        self.assertEqual(p.validate_loopback_or_lab("127.0.0.1"), "127.0.0.1")


if __name__ == "__main__":
    unittest.main()

