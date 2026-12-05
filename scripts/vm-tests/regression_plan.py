"""Partition selected guest cases into clean-image or reusable work units."""

from dataclasses import dataclass


ISOLATED = {"fresh-clone", "fresh-base"}


@dataclass(frozen=True)
class Unit:
    name: str
    rows: tuple
    isolation: str

    @property
    def seconds(self):
        return sum(row["timeout_sec"] for row in self.rows)

    @property
    def reusable(self):
        return self.isolation not in ISOLATED


def _bucket(row):
    fixtures = set(row["requires"])
    guest_dns = bool(fixtures & {"dns", "dns_control", "product_probe"})
    if row["group"] == "ui" or "console" in fixtures:
        return "console-dns" if guest_dns else "console-system"
    if fixtures & {"tls_cert", "hysteria_vault", "hysteria_rejections", "dns_control", "direct_origin"}:
        return "proxy-dns" if guest_dns else "proxy-system"
    return "control-dns" if guest_dns else "control-system"


def _units(rows, wave):
    buckets = {}
    for row in rows:
        isolation = row["isolation"]
        if isolation == "fresh-base":
            # Installation and uninstall cases can consume the entire guest.
            key = (row["id"], isolation)
        elif isolation == "fresh-clone":
            key = (row["group"], isolation)
        elif wave in ("smoke", "service"):
            key = (wave, "shared")
        else:
            key = (_bucket(row), "shared")
        buckets.setdefault(key, []).append(row)
    return [Unit(f"{wave}-{name}-{isolation}", tuple(members), isolation)
            for (name, isolation), members in buckets.items()]


def waves(rows):
    smoke, parallel, tail = [], [], []
    for row in rows:
        if row["group"] == "smoke":
            smoke.append(row)
        elif row["group"] == "service-security":
            tail.append(row)
        else:
            parallel.append(row)
    return (_units(smoke, "smoke"),
            sorted(_units(parallel, "guest"), key=lambda unit: (-unit.seconds, unit.name)),
            _units(tail, "service"))
