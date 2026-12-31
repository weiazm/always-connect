"""Static AST sanity checks for scripts/vm-tests/*.py.

Catches missing imports and undefined global references (such as calling a
helper inside a function without a module-level import) before a VM batch runs.
"""

import ast
import builtins
import inspect
from pathlib import Path
import sys
import unittest

VM_TESTS_DIR = Path(__file__).resolve().parent
if str(VM_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(VM_TESTS_DIR))
import host  # noqa: E402
BUILTINS = set(dir(builtins)) | {"__file__", "__name__", "__package__", "__spec__", "__doc__", "__annotations__"}


def _assigned_in_target(node):
    names = set()
    if isinstance(node, ast.Name):
        names.add(node.id)
    elif isinstance(node, (ast.Tuple, ast.List)):
        for elt in node.elts:
            names.update(_assigned_in_target(elt))
    elif isinstance(node, ast.Starred):
        names.update(_assigned_in_target(node.value))
    return names


def _collect_scope_bindings(stmts):
    bound = set()
    for node in stmts:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                bound.add(alias.asname or alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name != "*":
                    bound.add(alias.asname or alias.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                bound.update(_assigned_in_target(target))
        elif isinstance(node, ast.AnnAssign):
            bound.update(_assigned_in_target(node.target))
        elif isinstance(node, ast.AugAssign):
            bound.update(_assigned_in_target(node.target))
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            bound.update(_assigned_in_target(node.target))
            bound.update(_collect_scope_bindings(node.body))
            bound.update(_collect_scope_bindings(node.orelse))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    bound.update(_assigned_in_target(item.optional_vars))
            bound.update(_collect_scope_bindings(node.body))
        elif isinstance(node, ast.If):
            bound.update(_collect_scope_bindings(node.body))
            bound.update(_collect_scope_bindings(node.orelse))
        elif isinstance(node, ast.While):
            bound.update(_collect_scope_bindings(node.body))
            bound.update(_collect_scope_bindings(node.orelse))
        elif isinstance(node, ast.Try):
            bound.update(_collect_scope_bindings(node.body))
            for handler in node.handlers:
                if handler.name:
                    bound.add(handler.name)
                bound.update(_collect_scope_bindings(handler.body))
            bound.update(_collect_scope_bindings(node.orelse))
            bound.update(_collect_scope_bindings(node.finalbody))
        elif isinstance(node, ast.Global):
            bound.update(node.names)
        elif isinstance(node, ast.Nonlocal):
            bound.update(node.names)
        # NamedExpr (:=) binds into enclosing non-comprehension scope.
        for sub in ast.walk(node):
            if isinstance(sub, ast.NamedExpr) and isinstance(sub.target, ast.Name):
                bound.add(sub.target.id)
    return bound


def _find_undefined_names(path: Path) -> list[tuple[int, str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    undefined: list[tuple[int, str]] = []

    def visit_block(stmts, visible):
        local = visible | _collect_scope_bindings(stmts)
        for stmt in stmts:
            visit_node(stmt, local)

    def visit_comp(generators, extra_nodes, visible):
        scope = set(visible)
        for gen in generators:
            visit_node(gen.iter, scope)
            scope = scope | _assigned_in_target(gen.target)
            for cond in gen.ifs:
                visit_node(cond, scope)
        for expr in extra_nodes:
            visit_node(expr, scope)

    def visit_node(node, visible):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                visit_node(dec, visible)
            for default in list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]:
                visit_node(default, visible)
            params = {
                arg.arg
                for arg in (
                    list(node.args.posonlyargs)
                    + list(node.args.args)
                    + list(node.args.kwonlyargs)
                    + ([node.args.vararg] if node.args.vararg else [])
                    + ([node.args.kwarg] if node.args.kwarg else [])
                )
            }
            visit_block(node.body, visible | params)
            return
        if isinstance(node, ast.Lambda):
            for default in list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]:
                visit_node(default, visible)
            params = {
                arg.arg
                for arg in (
                    list(node.args.posonlyargs)
                    + list(node.args.args)
                    + list(node.args.kwonlyargs)
                    + ([node.args.vararg] if node.args.vararg else [])
                    + ([node.args.kwarg] if node.args.kwarg else [])
                )
            }
            visit_node(node.body, visible | params)
            return
        if isinstance(node, ast.ClassDef):
            for base in node.bases:
                visit_node(base, visible)
            for kw in node.keywords:
                visit_node(kw.value, visible)
            for dec in node.decorator_list:
                visit_node(dec, visible)
            # Methods inside a class see enclosing scope (not class locals directly without self/cls),
            # while class-body statements see class bindings.
            class_scope = visible | _collect_scope_bindings(node.body)
            for stmt in node.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    visit_node(stmt, visible)
                else:
                    visit_node(stmt, class_scope)
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            visit_comp(node.generators, [node.elt], visible)
            return
        if isinstance(node, ast.DictComp):
            visit_comp(node.generators, [node.key, node.value], visible)
            return
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id not in visible:
                undefined.append((node.lineno, node.id))
            return
        if isinstance(node, ast.AnnAssign):
            # Ignore type annotation expressions that may reference forward types.
            if node.value is not None:
                visit_node(node.value, visible)
            return
        for child in ast.iter_child_nodes(node):
            visit_node(child, visible)

    visit_block(tree.body, BUILTINS)
    return undefined


def _find_bad_guest_calls(source: str, filename: str, signatures: dict[str, inspect.Signature]) -> list[str]:
    tree = ast.parse(source, filename=filename)
    errors: list[str] = []

    def check_call(node: ast.Call, method: str):
        if method not in signatures:
            errors.append(f"{filename}:{node.lineno}: unknown Guest method .{method}()")
            return
        sig = signatures[method]
        params = list(sig.parameters.values())[1:]  # drop self
        has_varpos = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
        valid_kw = {
            p.name for p in params
            if p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
        }
        has_star_arg = any(isinstance(arg, ast.Starred) for arg in node.args)
        has_kw_unpack = any(kw.arg is None for kw in node.keywords)
        if not has_varkw:
            bad_kw = [kw.arg for kw in node.keywords if kw.arg is not None and kw.arg not in valid_kw]
            if bad_kw:
                errors.append(
                    f"{filename}:{node.lineno}: Guest.{method}() got unexpected keyword(s) {bad_kw} "
                    f"(allowed: {sorted(valid_kw)})"
                )
                return
        if not has_star_arg and not has_kw_unpack and not has_varpos and not has_varkw:
            try:
                sig.bind(None, *([object()] * len(node.args)), **{kw.arg: object() for kw in node.keywords})
            except TypeError as exc:
                errors.append(f"{filename}:{node.lineno}: Guest.{method}() signature mismatch: {exc}")

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            obj = node.func.value
            if (isinstance(obj, ast.Name) and obj.id == "guest") or (
                isinstance(obj, ast.Attribute) and obj.attr == "guest"
            ):
                # Ignore non-method callback attributes if called directly (none on Guest today,
                # except mark_phase which is a callable instance attribute).
                if node.func.attr == "mark_phase":
                    continue
                check_call(node, node.func.attr)
    return errors


class StaticImportsTest(unittest.TestCase):
    def test_no_undefined_names_in_vm_test_modules(self):
        failures = []
        for path in sorted(VM_TESTS_DIR.glob("*.py")):
            missing = _find_undefined_names(path)
            if missing:
                failures.append(f"{path.name}: {missing}")
        self.assertEqual(failures, [], "Undefined names found in vm-tests:\n" + "\n".join(failures))

    def test_guest_method_calls_match_signatures(self):
        signatures = {
            name: inspect.signature(fn)
            for name, fn in inspect.getmembers(host.Guest, predicate=inspect.isfunction)
        }
        failures = []
        for path in sorted(VM_TESTS_DIR.glob("*.py")):
            if path.name.startswith("test_"):
                continue
            failures.extend(_find_bad_guest_calls(path.read_text(encoding="utf-8"), path.name, signatures))
        self.assertEqual(failures, [], "Invalid Guest method calls found:\n" + "\n".join(failures))

        # Negative check: ensure bad kwargs like graphical_call(..., capture_output=True) are caught.
        bad = _find_bad_guest_calls(
            'def f(guest):\n    guest.graphical_call("/bin/echo", capture_output=True)\n',
            "synthetic.py",
            signatures,
        )
        self.assertEqual(len(bad), 1)
        self.assertIn("capture_output", bad[0])


if __name__ == "__main__":
    unittest.main()
