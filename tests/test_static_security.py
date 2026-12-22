from __future__ import annotations

from pathlib import Path


def test_templates_do_not_disable_jinja_autoescaping():
    root = Path(__file__).resolve().parents[1]
    for template in (root / "templates").glob("*.html"):
        content = template.read_text(encoding="utf-8")
        assert "|safe" not in content, f"Unsafe Jinja safe filter found in {template.name}"


def test_frontend_scripts_do_not_use_innerhtml():
    root = Path(__file__).resolve().parents[1]
    for script in (root / "static").glob("*.js"):
        content = script.read_text(encoding="utf-8")
        assert "innerHTML" not in content, f"innerHTML usage found in {script.name}"


def test_gitignore_excludes_project_secrets_and_generated_artifacts():
    root = Path(__file__).resolve().parents[1]
    ignored = (root / ".gitignore").read_text(encoding="utf-8")
    for pattern in (".env", "instance/", "*.db", "*.key", "*.zip"):
        assert pattern in ignored


def test_every_template_has_inline_svg_traptrace_favicon():
    root = Path(__file__).resolve().parents[1]
    templates = list((root / "templates").glob("*.html"))
    assert templates
    for template in templates:
        content = template.read_text(encoding="utf-8")
        head = content.split("</head>", 1)[0]
        assert 'rel="icon"' in head, template.name
        assert 'type="image/svg+xml"' in head, template.name
        assert "data:image/svg+xml," in head, template.name
        assert "%2338bdf8" in head, template.name
        assert "%230b0f14" in head, template.name


def test_github_actions_ci_workflow_runs_pytest():
    root = Path(__file__).resolve().parents[1]
    workflow = root / ".github" / "workflows" / "ci.yml"
    assert workflow.is_file()
    content = workflow.read_text(encoding="utf-8")
    assert "pull_request" in content
    assert "python -m pytest -q" in content
    assert 'os: [ubuntu-latest, windows-latest]' in content
    assert 'python-version: ["3.11", "3.12", "3.13", "3.15"]' in content


def test_client_wide_tracking_rejection_precedes_token_bucket_access():
    import ast

    root = Path(__file__).resolve().parents[1]
    source = (root / "app.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    function = next(
        node for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "_check_tracking_limit"
    )

    client_check_index = next(
        index for index, node in enumerate(function.body)
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Attribute)
        and node.value.func.attr == "allow"
        and isinstance(node.value.func.value, ast.Name)
        and node.value.func.value.id == "tracking_client_limiter"
    )
    early_return_index = next(
        index for index, node in enumerate(function.body)
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.UnaryOp)
        and isinstance(node.test.operand, ast.Name)
        and node.test.operand.id == "client_allowed"
        and any(isinstance(child, ast.Return) for child in ast.walk(node))
    )
    token_check_index = next(
        index for index, node in enumerate(function.body)
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Attribute)
        and node.value.func.attr == "allow"
        and isinstance(node.value.func.value, ast.Name)
        and node.value.func.value.id == "tracking_limiter"
    )
    assert client_check_index < early_return_index < token_check_index


def test_env_example_requires_operator_generated_secret_key():
    root = Path(__file__).resolve().parents[1]
    env_example = (root / ".env.example").read_text(encoding="utf-8")
    secret_lines = [line for line in env_example.splitlines() if line.startswith("TRAPTRACE_SECRET_KEY=")]
    assert secret_lines == ["TRAPTRACE_SECRET_KEY="]


def test_cryptography_dependency_requires_version_50_or_newer():
    root = Path(__file__).resolve().parents[1]
    requirements = (root / "requirements.txt").read_text(encoding="utf-8")
    assert any(line.strip().lower() == "cryptography>=50" for line in requirements.splitlines())
