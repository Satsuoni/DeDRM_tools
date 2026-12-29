"""The Obok plugin version shown by calibre must follow __version__."""
import ast
import os

from conftest import REPO_ROOT


def test_plugin_version_tuple_follows_dunder_version():
    # importing Obok_plugin needs calibre, so only look at its assignments
    with open(os.path.join(REPO_ROOT, "Obok_plugin", "__init__.py"), encoding="utf-8") as f:
        tree = ast.parse(f.read())
    values = {node.targets[0].id: node.value for node in tree.body
              if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
    version = ast.literal_eval(values["__version__"])
    code = compile(ast.Expression(values["PLUGIN_VERSION_TUPLE"]), "PLUGIN_VERSION_TUPLE", "eval")
    assert eval(code, {"__version__": version}) == tuple(int(x) for x in version.split("."))
