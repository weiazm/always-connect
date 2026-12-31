#!/usr/bin/env python3
"""Check the feature registry against the source tree (Python 3.11+)."""

import argparse
from pathlib import Path
import re
import sys
import tomllib


SURFACES = ("settings", "panel", "checkup", "diagnostics_bundle", "share", "uninstall", "cli")
CLI_ACTIONS = "docs/cli-actions.txt"
SERVICE_CLIENT = "Sources/App/HelperClient.swift"
# Main as of the initial inventory. Historical chapters need no new entry.
LEGACY_DESIGN_MAX = 84
SETTINGS_MODELS = {
    "AppSettings": "Sources/App/ProfileStore.swift",
    "Profile": "Sources/Shared/Models.swift",
    "ProxyRoute": "Sources/App/ProxyRoutes.swift",
    "EgressProtection": "Sources/Shared/EgressProtection.swift",
    "EgressProtection.Group": "Sources/Shared/EgressProtection.swift",
    "TunnelDNSSettings": "Sources/Shared/EgressProtection.swift",
    "DNSOverride": "Sources/Shared/EgressProtection.swift",
    "DNSOverride.Fallback": "Sources/Shared/EgressProtection.swift",
}
IDENTIFIER = r"[a-z][a-z0-9_.-]*"
SWIFT_TEXT = re.compile(r'//[^\n]*|/\*.*?\*/|""".*?"""|"(?:\\.|[^"\\\n])*"', re.S)
SWIFT_PROPERTY = re.compile(
    r"(?:^|(?<=;))[ \t]*"
    r"(?P<modifiers>(?:(?:\w+(?:\(set\))?|@\w+(?:\([^\n]*?\))?)[ \t]+)*)"
    r"(?:var|let)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\b[ \t]*(?P<remainder>[^\n;{=]*)",
    re.M,
)


def mask(match):
    return re.sub(r"[^\n]", " ", match.group())


def closing_brace(source, opening):
    depth = 1
    for token in re.finditer(r"[{}]", source[opening + 1:]):
        depth += 1 if token.group() == "{" else -1
        if depth == 0:
            return opening + 1 + token.start()
    raise ValueError("unbalanced Swift declaration")


def stored_properties(source, model):
    # Scan the declaration itself so nested types, accessor bodies and method
    # locals cannot count as settings. Keep line breaks when masking strings.
    source = SWIFT_TEXT.sub(mask, source)
    for name in model.split("."):
        declaration = re.search(rf"\bstruct\s+{name}\b[^{{}}]*\{{", source)
        if declaration is None:
            raise ValueError(f"Swift struct {model} not found")
        opening = declaration.end() - 1
        source = source[opening + 1:closing_brace(source, opening)]

    properties = set()
    position = 0
    while position < len(source):
        block = source.find("{", position)
        if block < 0:
            block = len(source)
        for prop in SWIFT_PROPERTY.finditer(source, position, block):
            if {"static", "class"}.intersection(prop["modifiers"].split()):
                continue
            # A brace immediately after the type is a computed accessor,
            # unless it contains observers on a stored property.
            following = source[prop.end():].lstrip()
            has_accessor = following.startswith("{") and not re.match(
                r"\{\s*(?:willSet|didSet)\b", following
            )
            if not has_accessor:
                properties.add(prop["name"])
        position = len(source) if block == len(source) else closing_brace(source, block) + 1
    return properties


def chapter_number(number):
    if number.isascii():
        return int(number)
    digits = "零一二三四五六七八九"
    units = {"十": 10, "百": 100, "千": 1000}
    total = digit = 0
    for character in number:
        if character in units:
            total += (digit or 1) * units[character]
            digit = 0
        else:
            digit = digits.index(character)
    return total + digit


def code_ids(source, *prefixes):
    # Inspect tokens in code, not examples in comments or inside strings.
    lexemes = re.finditer(
        r'//[^\n]*|/\*.*?\*/|r(?P<hash>#+)".*?"(?P=hash)'
        r"|'(?:\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|.)|[^'\\\n])'"
        r'|"(?:\\.|[^"\\])*"|\w+|\S', source, re.S,
    )
    tokens = [token.group() for token in lexemes if not token.group().startswith(("//", "/*"))]
    return {
        value[1:-1] for index, value in enumerate(tokens)
        if re.fullmatch(rf'"{IDENTIFIER}"', value)
        and any(tokens[max(0, index - len(prefix)):index] == prefix for prefix in prefixes)
    }


def nonempty(value):
    return isinstance(value, str) and bool(value.strip())


class RegistryCheck:
    def __init__(self, root):
        self.root = root
        self.errors = []
        self.todos = 0

    def read(self, path):
        return (self.root / path).read_text(encoding="utf-8")

    def reason_or_reference(self, label, value):
        if not nonempty(value):
            self.errors.append(f"{label}: expected a reference, none: reason, or todo: reason")
            return None
        value = value.strip()
        prefix, _, reason = value.partition(":")
        if prefix in ("none", "todo"):
            if not nonempty(reason):
                self.errors.append(f"{label}: {prefix}: requires a reason")
            elif prefix == "todo":
                self.todos += 1
            return None
        return value

    def check_cli_actions(self, cli_references):
        actions = {}
        for line, row in enumerate(self.read(CLI_ACTIONS).splitlines(), 1):
            if not row.strip() or row.lstrip().startswith("#"):
                continue
            columns = row.split("\t")
            if (len(columns) != 5 or not re.fullmatch(IDENTIFIER, columns[0])
                    or columns[1] not in {"read", "write"}
                    or columns[2] not in {"none", "phone", "admin", "keychain"}
                    or not re.fullmatch(IDENTIFIER, columns[3]) or not nonempty(columns[4])):
                self.errors.append(f"{CLI_ACTIONS}:{line}: expected TSV columns id kind human feature command")
                continue
            action, _, _, owner, _ = columns
            if action in actions:
                self.errors.append(f"{CLI_ACTIONS}:{line}: duplicate action {action}")
                continue
            actions[action] = owner

        if not actions:
            self.errors.append(f"{CLI_ACTIONS}: expected at least one action")
        for owner, references in cli_references.items():
            for action in sorted(references):
                if action not in actions:
                    self.errors.append(f"{owner}.cli: unknown action {action}")
                elif actions[action] != owner:
                    self.errors.append(f"{owner}.cli: action {action} belongs to {actions[action]}")
        for action, owner in actions.items():
            if owner not in cli_references:
                self.errors.append(f"{CLI_ACTIONS}: action {action} has unknown feature {owner}")
            elif action not in cli_references[owner]:
                self.errors.append(f"{owner}.cli: missing action {action}")

    def check_features(self, features, non_features):
        design = self.read("DESIGN.md")
        chapters = [
            chapter_number(number) for number in re.findall(
                r"^##[ \t]+([0-9]+|[零一二三四五六七八九十百千]+)、", design, re.M
            )
        ]
        major_sections = {str(number) for number in chapters}
        sections = set(major_sections)
        sections.update(re.findall(r"^#{3,6}[ \t]+(\d+(?:\.\d+)+)\b", design, re.M))
        mac_proof = set(re.findall(
            r"^(?:[ \t]*[-*] \[[xX ]\] |#{2,6}[ \t]+)([A-Z]+\d+)\b",
            self.read("docs/mac-proof-checklist.md"), re.M,
        ))
        field = ["id", ":"]
        item = ["Item", ":", ":", "new", "("]
        ids_by_surface = {
            "checkup": (
                code_ids(self.read("core/src/network_check.rs"), field, item,
                         ["Item", ":", ":", "observed", "("])
                | code_ids(self.read("core/src/leak_probe.rs"), field, item, ["row", "("],
                           ["verdict", "(", "&", "mut", "out", ",", "reference", ",", "protection", ","])
                | {
                    identifier
                    for path in sorted((self.root / "Sources/App").glob("*.swift"))
                    for identifier in code_ids(path.read_text(encoding="utf-8"), ["LeakCheckItem", "(", "id", ":"])
                }
                | code_ids(self.read("core/src/network_snapshot/system.rs"), item)
                | code_ids(self.read("core/src/skywalk_residuals.rs"), item)
                | code_ids(self.read("Sources/App/ControlStatus.swift"), ["return", ".", "success", "(", "["])
            ),
            "diagnostics_bundle": code_ids(self.read("core/src/diagnostics.rs"), field),
        }
        # The panel shows what the service reports, never a setting standing
        # in for it (DESIGN §94.4): each feature names the HelperClient state
        # behind its panel row, and the panel must read that state.
        client = SWIFT_TEXT.sub(mask, self.read(SERVICE_CLIENT))
        service_states = set(re.findall(r"\bvar\s+([A-Za-z_][A-Za-z0-9_]*)", client))
        panel_reads = set()
        for path in sorted((self.root / "Sources/App").glob("*.swift")):
            if path.relative_to(self.root).as_posix() != SERVICE_CLIENT:
                source = SWIFT_TEXT.sub(mask, path.read_text(encoding="utf-8"))
                panel_reads.update(re.findall(r"\bmanager\.([A-Za-z_][A-Za-z0-9_]*)", source))
        cli_references = {}
        references = set()
        feature_sections = set()
        for feature in features:
            feature_id = feature.get("id")
            if not isinstance(feature_id, str) or not re.fullmatch(IDENTIFIER, feature_id):
                self.errors.append("feature: missing or invalid id")
                continue
            if feature_id in cli_references:
                self.errors.append(f"{feature_id}: duplicate feature id")
            cli_references[feature_id] = set()
            if not nonempty(feature.get("title")):
                self.errors.append(f"{feature_id}: missing title")
            for section in self.check_list(feature, "design"):
                if section not in sections:
                    self.errors.append(f"{feature_id}: unknown DESIGN section {section}")
                feature_sections.add(section)
                references.add(section.split(".")[0])
            for surface in SURFACES:
                label = f"{feature_id}.{surface}"
                value = feature.get(surface)
                accepts_list = surface in ids_by_surface or surface == "cli"
                entries = value if accepts_list and isinstance(value, list) and value else [value]
                for entry in entries:
                    reference = self.reason_or_reference(label, entry)
                    if reference and surface == "cli":
                        if reference in cli_references[feature_id]:
                            self.errors.append(f"{label}: duplicate action {reference}")
                        cli_references[feature_id].add(reference)
                    elif reference and surface in ids_by_surface and reference not in ids_by_surface[surface]:
                        self.errors.append(f"{label}: unknown id {reference}")
            self.check_panel_status(feature_id, feature.get("panel_status"), service_states, panel_reads)
            for path in self.check_list(feature, "tests"):
                test = Path(path)
                if test.is_absolute() or ".." in test.parts or not (self.root / test).is_file():
                    self.errors.append(f"{feature_id}: test file not found: {path}")
            proof = feature.get("mac_proof")
            if isinstance(proof, str) and proof.startswith("none:"):
                self.reason_or_reference(f"{feature_id}.mac_proof", proof)
            elif not isinstance(proof, str) or proof not in mac_proof:
                self.errors.append(f"{feature_id}.mac_proof: expected a checklist id or none: reason")

        self.check_cli_actions(cli_references)
        maintenance_chapters = set()
        for section, reason in non_features.items():
            if section not in sections or not nonempty(reason):
                self.errors.append(f"non_features.{section}: expected a DESIGN section and a reason")
                continue
            chapter = section.split(".")[0]
            maintenance_chapters.add(chapter)
            if section in (references if section in major_sections else feature_sections):
                self.errors.append(f"non_features.{section}: already referenced by a feature")
        for number in sorted(set(chapters)):
            if number <= LEGACY_DESIGN_MAX:
                continue
            section = str(number)
            if chapters.count(number) > 1:
                self.errors.append(f"DESIGN section {section}: duplicate chapter")
            if section not in references and section not in maintenance_chapters:
                self.errors.append(f"DESIGN section {section}: register in a feature or non_features")

    def check_panel_status(self, feature_id, value, service_states, panel_reads):
        label = f"{feature_id}.panel_status"
        if isinstance(value, str):
            if self.reason_or_reference(label, value) is not None:
                self.errors.append(f"{label}: expected a list of service states or none: reason")
            return
        if not isinstance(value, list) or not value or not all(map(nonempty, value)):
            self.errors.append(f"{label}: expected a list of service states or none: reason")
            return
        for name in (entry.strip() for entry in value):
            if name not in service_states:
                self.errors.append(f"{label}: {name} is not a state of {SERVICE_CLIENT}")
            elif name not in panel_reads:
                self.errors.append(f"{label}: the panel never reads manager.{name}")

    def check_list(self, feature, key):
        values = feature.get(key)
        if isinstance(values, list) and values and all(map(nonempty, values)):
            return [value.strip() for value in values]
        self.errors.append(f"{feature['id']}.{key}: expected a non-empty list of references")
        return []

    def check_settings(self, registry):
        for model in sorted(registry.keys() - SETTINGS_MODELS.keys()):
            self.errors.append(f"settings_fields.{model}: unknown Swift model")
        for model, path in SETTINGS_MODELS.items():
            fields = stored_properties(self.read(path), model)
            recorded = registry.get(model, {})
            if not isinstance(recorded, dict):
                self.errors.append(f"settings_fields.{model}: expected a table")
                continue
            for name in sorted(fields - recorded.keys()):
                self.errors.append(f"settings_fields.{model}.{name}: missing share decision")
            for name in sorted(recorded.keys() - fields):
                self.errors.append(f"settings_fields.{model}.{name}: no stored Swift property")
            for name, value in recorded.items():
                self.reason_or_reference(f"settings_fields.{model}.{name}", value)

    def run(self):
        registry = tomllib.loads(self.read("docs/features.toml"))
        features = registry.get("feature")
        non_features = registry.get("non_features")
        settings = registry.get("settings_fields")
        if not (isinstance(features, list) and features and all(isinstance(f, dict) for f in features)):
            raise ValueError("expected at least one [[feature]] in docs/features.toml")
        if not isinstance(non_features, dict) or not isinstance(settings, dict):
            raise ValueError("expected [non_features] and [settings_fields] in docs/features.toml")
        self.check_features(features, non_features)
        self.check_settings(settings)
        if self.errors:
            for error in self.errors:
                print(f"FAIL {error}", file=sys.stderr)
            return 1
        print(f"PASS feature coverage ({len(features)} features, {self.todos} pending entries)")
        return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1],
                        help="check a different source tree (used by the fixture tests)")
    try:
        return RegistryCheck(parser.parse_args().root).run()
    except (OSError, ValueError) as error:
        print(f"FAIL feature coverage: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
