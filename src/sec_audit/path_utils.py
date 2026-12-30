"""Multi-stack path classification helpers (tests, fixtures, tooling scripts).

Covers JS/TS/Vue.js (Vitest, Jest, Cypress, Playwright, Storybook), C#/.NET (xUnit, NUnit, MSTest),
Python (pytest, unittest), Java/Kotlin (JUnit, Kotest), Go, PHP (PHPUnit), Ruby (RSpec/Minitest),
and Rust, while avoiding false positives on production names such as `Contest.cs` or `Latest.ts`.
"""

from __future__ import annotations

import re

# Exact directory segment names (case-insensitive) that unequivocally denote test/fixture trees
_TEST_DIR_EXACT = frozenset(
    {
        "test",
        "tests",
        "__tests__",
        "__mocks__",
        "spec",
        "specs",
        "fixture",
        "fixtures",
        "mock",
        "mocks",
        "e2e",
        "cypress",
        "playwright",
        "storybook",
        ".storybook",
        "androidtest",
        "testfixtures",
        "testutilities",
        "testhelpers",
        "testing",
    }
)

# Dot/hyphen/underscore directory suffixes (case-insensitive), e.g. MyApp.Tests, Api.IntegrationTests, foo-tests
_TEST_DIR_DELIM_RE = re.compile(
    r"(?:^|[._-])(?:unit|integration|functional|e2e|endtoend|component|acceptance|contract)?(?:tests?|specs?)$",
    re.IGNORECASE,
)

# CamelCase directory suffixes (case-SENSITIVE to avoid Contest/Latest/Attest), e.g. OrderApiTests, BillingUnitTests
_TEST_DIR_CAMEL_RE = re.compile(
    r"[a-z0-9](?:Unit|Integration|Functional|E2E|Component|Acceptance)?(?:Tests?|Specs?)$"
)

# Multi-stack test file basename patterns
_TEST_FILE_JS_VUE_RE = re.compile(
    r"\.(?:test|spec|cy|e2e|stories|story)\.[^./]+$",
    re.IGNORECASE,
)
_TEST_FILE_JS_CONFIG_RE = re.compile(
    r"^(?:vitest|jest|playwright|cypress)\.(?:config|setup)\.[^./]+$",
    re.IGNORECASE,
)
# C#/.NET: OrderServiceTests.cs, AuthControllerTest.cs, Order.Tests.cs, UserSpecs.cs (case-sensitive suffix avoids Contest.cs/Latest.cs)
_TEST_FILE_CSHARP_DOT_RE = re.compile(r"\.(?:tests?|specs?)\.cs$", re.IGNORECASE)
_TEST_FILE_CSHARP_CAMEL_RE = re.compile(r"[a-z0-9](?:Tests?|Specs?)\.cs$")
# Python: test_foo.py, foo_test.py, conftest.py
_TEST_FILE_PYTHON_RE = re.compile(r"^(?:test_.*\.py|.*_test\.py|conftest\.py)$", re.IGNORECASE)
# Java / Kotlin: FooTest.java, FooTests.java, FooIT.java, FooSpec.kt
_TEST_FILE_JVM_RE = re.compile(r"(?:Tests?|IT|Spec)\.(?:java|kt)$")
# PHP: FooTest.php, FooTests.php
_TEST_FILE_PHP_RE = re.compile(r"Tests?\.php$")
# Ruby: foo_spec.rb, foo_test.rb
_TEST_FILE_RUBY_RE = re.compile(r"_(?:spec|test)\.rb$", re.IGNORECASE)

# Non-application tooling / dev helper scripts (used only to deprioritize unlinked D4 candidates, never drop)
_TOOLING_TOP_DIRS = frozenset({"scripts", "tools", "hack", "devtools"})
_TOOLING_FILE_RE = re.compile(
    r"^(?:fix-|mcp-wrapper|gulpfile|gruntfile|"
    r"(?:vite|vue|nuxt|webpack|rollup|tailwind|postcss|eslint|babel|commitlint)\.config)\b",
    re.IGNORECASE,
)


def is_test_path(rel_path: str) -> bool:
    """Return True if `rel_path` belongs to a test, spec, mock, fixture, or e2e suite across common stacks."""
    norm = (rel_path or "").replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    if not norm:
        return False

    parts = [p for p in norm.split("/") if p]
    if not parts:
        return False

    dirs = parts[:-1]
    name = parts[-1]

    for seg in dirs:
        seg_low = seg.lower()
        if seg_low in _TEST_DIR_EXACT:
            return True
        if _TEST_DIR_DELIM_RE.search(seg) or _TEST_DIR_CAMEL_RE.search(seg):
            return True

    if _TEST_FILE_JS_VUE_RE.search(name) or _TEST_FILE_JS_CONFIG_RE.match(name):
        return True
    if _TEST_FILE_CSHARP_DOT_RE.search(name) or _TEST_FILE_CSHARP_CAMEL_RE.search(name):
        return True
    if _TEST_FILE_PYTHON_RE.match(name):
        return True
    if _TEST_FILE_JVM_RE.search(name):
        return True
    if name.endswith("_test.go") or name.endswith("_test.rs"):
        return True
    if _TEST_FILE_PHP_RE.search(name):
        return True
    if _TEST_FILE_RUBY_RE.search(name):
        return True
    return False


def is_tooling_script_path(rel_path: str) -> bool:
    """Return True for non-application dev/build/tooling scripts (deprioritized when unlinked to endpoints)."""
    norm = (rel_path or "").replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    if not norm:
        return False
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return False
    if parts[0].lower() in _TOOLING_TOP_DIRS:
        return True
    if len(parts) <= 2 and _TOOLING_FILE_RE.match(parts[-1]):
        return True
    return False
