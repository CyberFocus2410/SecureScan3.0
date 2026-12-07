"""E05: Functional Test Execution & Classification adapters (pytest, Vitest, Playwright)."""
from __future__ import annotations

import re
from enum import StrEnum
from pathlib import Path
from typing import Any

from defusedxml import ElementTree as DefusedET

from app.core.domain_enums import Confidence, EvidenceTier, Severity
from app.evidence.schemas import EvidenceState, redact_evidence_text
from app.scanners.engineering.base import BaseEngineeringAdapter, iter_repo_files

_PYTEST_FAILED_LINE_RE = re.compile(
    r"^(?P<kind>FAILED|ERROR)\s+(?P<nodeid>\S+?)(?:\s+-\s+(?P<msg>.*))?$"
)
_PYTEST_SUMMARY_RE = re.compile(r"=+\s*(?P<body>.+?)\s+in\s+\d+\.\d+s\s*=+")


class FunctionalFailureClass(StrEnum):
    """Canonical E05 functional test result classification."""

    PASSED = "passed"
    ASSERTION_FAILURE = "assertion_failure"
    TIMEOUT_FAILURE = "timeout_failure"
    SELECTOR_OR_DOM_FAILURE = "selector_or_dom_failure"
    SETUP_OR_FIXTURE_FAILURE = "setup_or_fixture_failure"
    IMPORT_OR_MODULE_ERROR = "import_or_module_error"
    NETWORK_OR_API_ERROR = "network_or_api_error"
    RUNTIME_EXCEPTION = "runtime_exception"
    SKIPPED_OR_INCOMPLETE = "skipped_or_incomplete"


_FAILURE_RULES: tuple[tuple[FunctionalFailureClass, tuple[re.Pattern[str], ...]], ...] = (
    (
        FunctionalFailureClass.TIMEOUT_FAILURE,
        (
            re.compile(r"\bTimeoutError\b|asyncio\.TimeoutError", re.I),
            re.compile(r"Test timeout of \d+ms exceeded|Exceeded timeout|timed out", re.I),
        ),
    ),
    (
        FunctionalFailureClass.SELECTOR_OR_DOM_FAILURE,
        (
            re.compile(r"strict mode violation|waiting for locator|locator\.\w+", re.I),
            re.compile(r"TestingLibraryElementError|Unable to find (?:an )?element|No node found for selector", re.I),
            re.compile(r"\b(?:getByRole|getByText|getByTestId)\b.*(?:failed|not found|timed out)", re.I),
        ),
    ),
    (
        FunctionalFailureClass.SETUP_OR_FIXTURE_FAILURE,
        (
            re.compile(r"fixture '[^']+' not found|ERROR at setup|FixtureError", re.I),
            re.compile(r"\b(?:beforeAll|beforeEach|afterAll|afterEach)\b.*(?:failed|error)", re.I),
        ),
    ),
    (
        FunctionalFailureClass.IMPORT_OR_MODULE_ERROR,
        (
            re.compile(r"\b(?:ImportError|ModuleNotFoundError|SyntaxError)\b"),
            re.compile(r"Cannot find module\s+['\"]|ERR_MODULE_NOT_FOUND|Failed to load url", re.I),
        ),
    ),
    (
        FunctionalFailureClass.NETWORK_OR_API_ERROR,
        (
            re.compile(r"\b(?:ECONNREFUSED|ConnectionError|ConnectError|FetchError|NetworkError)\b|net::ERR_[A-Z0-9_]+", re.I),
            re.compile(r"\b(?:HTTP|status(?:\s+code)?)\s*(?:500|502|503|504)\b", re.I),
        ),
    ),
    (
        FunctionalFailureClass.ASSERTION_FAILURE,
        (
            re.compile(r"\bAssertionError\b|Assertion failed", re.I),
            re.compile(r"expect\(.*\)\.(?:toBe|toEqual|toContain|toHaveText|toBeVisible|toMatch|toThrow)", re.I),
            re.compile(r"Expected:\s*.*\n?\s*Received:|\bassert\s+.+\s*(?:==|!=|in|is)\s+", re.I),
        ),
    ),
    (
        FunctionalFailureClass.RUNTIME_EXCEPTION,
        (
            re.compile(r"\b(?:TypeError|KeyError|ValueError|AttributeError|IndexError|ZeroDivisionError|ReferenceError|RangeError)\b"),
            re.compile(r"\b(?:Error|Exception):\s+", re.I),
        ),
    ),
)


def classify_functional_failure(message: str, status: str = "failed") -> FunctionalFailureClass:
    """Classify a functional test outcome/error text into a canonical E05 class."""
    st = (status or "failed").strip().lower()
    if st in ("passed", "ok", "pass"):
        return FunctionalFailureClass.PASSED
    if st in ("skipped", "skip", "pending", "todo", "xfail"):
        return FunctionalFailureClass.SKIPPED_OR_INCOMPLETE
    if st in ("timedout", "timeout"):
        return FunctionalFailureClass.TIMEOUT_FAILURE

    cleaned = redact_evidence_text(message or "")
    for fclass, patterns in _FAILURE_RULES:
        for pat in patterns:
            if pat.search(cleaned):
                return fclass
    return FunctionalFailureClass.RUNTIME_EXCEPTION


def _failure_severity(fclass: FunctionalFailureClass) -> Severity:
    if fclass in (
        FunctionalFailureClass.IMPORT_OR_MODULE_ERROR,
        FunctionalFailureClass.SETUP_OR_FIXTURE_FAILURE,
        FunctionalFailureClass.NETWORK_OR_API_ERROR,
        FunctionalFailureClass.RUNTIME_EXCEPTION,
    ):
        return Severity.HIGH
    if fclass in (
        FunctionalFailureClass.ASSERTION_FAILURE,
        FunctionalFailureClass.TIMEOUT_FAILURE,
        FunctionalFailureClass.SELECTOR_OR_DOM_FAILURE,
    ):
        return Severity.MEDIUM
    return Severity.INFO


class PytestFunctionalAdapter(BaseEngineeringAdapter):
    """E05 adapter for pytest functional test execution and classification."""

    engine_id = "E05"
    tool_name = "pytest"
    tools_lock_key = "pytest"
    version = "8.3.4"
    declared_inputs = ("python_tests", "pyproject.toml", "pytest.ini")
    capabilities = ("functional_test_execution", "unit_integration_classification", "junit_xml_parsing")
    timeout_seconds = 300
    valid_exit_codes = frozenset({0, 1, 5})
    default_tier = EvidenceTier.E5_RUNTIME_TEST
    validation_method = "e05_pytest_functional"
    allows_empty_stdout_on_zero_exit = False
    cli_binary_names = ("pytest",)

    def supports(self, worktree_dir: Path) -> bool:
        for f in iter_repo_files(worktree_dir, frozenset({".py"})):
            if f.name.startswith("test_") or f.name.endswith("_test.py") or "tests" in f.parts:
                return True
        return (worktree_dir / "pytest.ini").is_file()

    def build_command(self, worktree_dir: Path, context: dict[str, Any] | None = None) -> list[str]:
        return ["pytest", "--tb=short", "-q", "--junitxml=/tmp/pytest-junit.xml"]

    def _parse_json_or_raw(self, raw_output: Any, *, exit_code: int | None = 0) -> tuple[Any, str | None]:
        if exit_code == 5 and (raw_output is None or (isinstance(raw_output, str) and not raw_output.strip())):
            return "", None
        return super()._parse_json_or_raw(raw_output, exit_code=exit_code)

    def _extract_records(
        self,
        payload: Any,
        *,
        exit_code: int | None = 0,
        stderr: str = "",
    ) -> list[dict[str, Any]]:
        if exit_code == 5:
            return [
                {
                    "rule_id": "pytest.no_tests_collected",
                    "title": "pytest collected zero tests",
                    "description": "Exit code 5: no tests were collected; cannot claim Pass.",
                    "category": "functional_assurance",
                    "severity": Severity.LOW,
                    "confidence": Confidence.CONFIRMED,
                    "file_path": "tests",
                    "start_line": 1,
                    "end_line": 1,
                    "snippet": "0 tests collected",
                    "evidence_state": EvidenceState.NOT_VERIFIED,
                    "tier": EvidenceTier.E5_RUNTIME_TEST,
                    "metadata": {"failure_class": FunctionalFailureClass.SKIPPED_OR_INCOMPLETE.value},
                }
            ]

        if isinstance(payload, dict):
            return self._extract_pytest_json(payload)

        if isinstance(payload, str):
            stripped = payload.strip()
            if not stripped:
                raise ValueError("Empty pytest output")
            if stripped.startswith("<"):
                return self._extract_junit_xml(stripped)
            return self._extract_pytest_text(stripped)

        raise ValueError("Unsupported pytest payload type")

    def _extract_pytest_json(self, payload: dict[str, Any]) -> list[dict[str, Any]]:
        tests = payload.get("tests")
        if not isinstance(tests, list):
            raise ValueError("Expected pytest JSON 'tests' list")
        if not tests:
            return [
                {
                    "rule_id": "pytest.no_tests_collected",
                    "title": "pytest JSON report contains zero tests",
                    "description": "No tests executed.",
                    "category": "functional_assurance",
                    "severity": Severity.LOW,
                    "confidence": Confidence.CONFIRMED,
                    "file_path": "tests",
                    "start_line": 1,
                    "end_line": 1,
                    "snippet": "tests=0",
                    "evidence_state": EvidenceState.NOT_VERIFIED,
                    "tier": EvidenceTier.E5_RUNTIME_TEST,
                    "metadata": {"failure_class": FunctionalFailureClass.SKIPPED_OR_INCOMPLETE.value},
                }
            ]

        records: list[dict[str, Any]] = []
        for t in tests:
            if not isinstance(t, dict) or not t.get("nodeid"):
                raise ValueError("Pytest test entry missing 'nodeid'")
            nodeid = str(t["nodeid"])
            outcome = str(t.get("outcome") or "failed").lower()
            fpath = nodeid.split("::", 1)[0]
            lineno = max(1, int(t.get("lineno") or 1))
            call_obj = t.get("call") or t.get("setup") or {}
            longrepr = redact_evidence_text(str(call_obj.get("longrepr") or t.get("message") or ""))
            fclass = classify_functional_failure(longrepr, status=outcome)

            if outcome == "passed":
                state = EvidenceState.PASS
                sev = Severity.INFO
            elif outcome in ("skipped", "xfailed"):
                state = EvidenceState.NOT_VERIFIED
                sev = Severity.INFO
            else:
                state = EvidenceState.FAIL
                sev = _failure_severity(fclass)

            records.append(
                {
                    "rule_id": f"pytest.{fclass.value}",
                    "title": f"{nodeid} [{outcome}]",
                    "description": longrepr[:300] if longrepr else f"pytest test {nodeid} {outcome}",
                    "category": "functional_assurance",
                    "severity": sev,
                    "confidence": Confidence.CONFIRMED,
                    "file_path": fpath,
                    "start_line": lineno,
                    "end_line": lineno,
                    "symbol": nodeid,
                    "snippet": longrepr[:500] or nodeid,
                    "evidence_state": state,
                    "tier": EvidenceTier.E5_RUNTIME_TEST,
                    "metadata": {"outcome": outcome, "failure_class": fclass.value, "nodeid": nodeid},
                }
            )
        return records

    def _extract_junit_xml(self, xml_text: str) -> list[dict[str, Any]]:
        try:
            root = DefusedET.fromstring(xml_text)
        except Exception as exc:
            raise ValueError(f"Malformed pytest JUnit XML: {exc}") from exc

        suites = [root] if root.tag == "testsuite" else list(root.findall(".//testsuite"))
        if not suites:
            raise ValueError("JUnit XML contains no <testsuite> elements")

        records: list[dict[str, Any]] = []
        for suite in suites:
            for case in suite.findall("testcase"):
                classname = case.attrib.get("classname") or "tests"
                name = case.attrib.get("name") or "test"
                fpath = case.attrib.get("file") or classname.replace(".", "/") + ".py"
                lineno = max(1, int(case.attrib.get("line") or 1))
                failure_el = case.find("failure")
                error_el = case.find("error")
                skipped_el = case.find("skipped")

                if failure_el is not None or error_el is not None:
                    el = failure_el if failure_el is not None else error_el
                    msg = redact_evidence_text(
                        f"{el.attrib.get('message', '')}\n{el.text or ''}".strip()
                    )
                    status = "error" if error_el is not None else "failed"
                    fclass = classify_functional_failure(msg, status=status)
                    records.append(
                        {
                            "rule_id": f"pytest.{fclass.value}",
                            "title": f"{classname}::{name} [{status}]",
                            "description": msg[:300] or f"Test {name} failed",
                            "category": "functional_assurance",
                            "severity": _failure_severity(fclass),
                            "confidence": Confidence.CONFIRMED,
                            "file_path": fpath,
                            "start_line": lineno,
                            "end_line": lineno,
                            "symbol": f"{classname}::{name}",
                            "snippet": msg[:500],
                            "evidence_state": EvidenceState.FAIL,
                            "tier": EvidenceTier.E5_RUNTIME_TEST,
                            "metadata": {"failure_class": fclass.value, "status": status},
                        }
                    )
                elif skipped_el is not None:
                    records.append(
                        {
                            "rule_id": "pytest.skipped_or_incomplete",
                            "title": f"{classname}::{name} [skipped]",
                            "description": redact_evidence_text(skipped_el.attrib.get("message") or "Skipped"),
                            "category": "functional_assurance",
                            "severity": Severity.INFO,
                            "confidence": Confidence.CONFIRMED,
                            "file_path": fpath,
                            "start_line": lineno,
                            "end_line": lineno,
                            "symbol": f"{classname}::{name}",
                            "snippet": "skipped",
                            "evidence_state": EvidenceState.NOT_VERIFIED,
                            "tier": EvidenceTier.E5_RUNTIME_TEST,
                            "metadata": {"failure_class": FunctionalFailureClass.SKIPPED_OR_INCOMPLETE.value},
                        }
                    )
                else:
                    records.append(
                        {
                            "rule_id": "pytest.passed",
                            "title": f"{classname}::{name} [passed]",
                            "description": "Functional test passed.",
                            "category": "functional_assurance",
                            "severity": Severity.INFO,
                            "confidence": Confidence.CONFIRMED,
                            "file_path": fpath,
                            "start_line": lineno,
                            "end_line": lineno,
                            "symbol": f"{classname}::{name}",
                            "snippet": "passed",
                            "evidence_state": EvidenceState.PASS,
                            "tier": EvidenceTier.E5_RUNTIME_TEST,
                            "metadata": {"failure_class": FunctionalFailureClass.PASSED.value},
                        }
                    )

        if not records:
            return [
                {
                    "rule_id": "pytest.no_tests_collected",
                    "title": "JUnit XML contains zero testcases",
                    "description": "Zero test cases recorded in JUnit XML.",
                    "category": "functional_assurance",
                    "severity": Severity.LOW,
                    "confidence": Confidence.CONFIRMED,
                    "file_path": "tests",
                    "start_line": 1,
                    "end_line": 1,
                    "snippet": "testcases=0",
                    "evidence_state": EvidenceState.NOT_VERIFIED,
                    "tier": EvidenceTier.E5_RUNTIME_TEST,
                    "metadata": {"failure_class": FunctionalFailureClass.SKIPPED_OR_INCOMPLETE.value},
                }
            ]
        return records

    def _extract_pytest_text(self, text: str) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for ln in text.splitlines():
            m = _PYTEST_FAILED_LINE_RE.match(ln.strip())
            if m:
                nodeid = m.group("nodeid")
                msg = redact_evidence_text(m.group("msg") or ln)
                fclass = classify_functional_failure(msg, status="failed")
                fpath = nodeid.split("::", 1)[0]
                records.append(
                    {
                        "rule_id": f"pytest.{fclass.value}",
                        "title": f"{nodeid} [{m.group('kind').lower()}]",
                        "description": msg[:300],
                        "category": "functional_assurance",
                        "severity": _failure_severity(fclass),
                        "confidence": Confidence.HIGH,
                        "file_path": fpath,
                        "start_line": 1,
                        "end_line": 1,
                        "symbol": nodeid,
                        "snippet": msg[:500],
                        "evidence_state": EvidenceState.FAIL,
                        "tier": EvidenceTier.E5_RUNTIME_TEST,
                        "metadata": {"failure_class": fclass.value, "nodeid": nodeid},
                    }
                )

        if records:
            return records

        sm = _PYTEST_SUMMARY_RE.search(text)
        if sm and "passed" in sm.group("body").lower() and "failed" not in sm.group("body").lower() and "error" not in sm.group("body").lower():
            return [
                {
                    "rule_id": "pytest.passed",
                    "title": f"pytest suite passed ({sm.group('body').strip()})",
                    "description": sm.group("body").strip(),
                    "category": "functional_assurance",
                    "severity": Severity.INFO,
                    "confidence": Confidence.HIGH,
                    "file_path": "tests",
                    "start_line": 1,
                    "end_line": 1,
                    "snippet": sm.group("body").strip(),
                    "evidence_state": EvidenceState.PASS,
                    "tier": EvidenceTier.E5_RUNTIME_TEST,
                    "metadata": {"failure_class": FunctionalFailureClass.PASSED.value},
                }
            ]

        raise ValueError("Unrecognized or malformed pytest text output")


class VitestFunctionalAdapter(BaseEngineeringAdapter):
    """E05 adapter for Vitest functional unit/component test runner."""

    engine_id = "E05"
    tool_name = "vitest"
    tools_lock_key = "vitest"
    version = "3.0.4"
    declared_inputs = ("js_ts_tests", "package.json", "vitest.config.ts")
    capabilities = ("functional_test_execution", "frontend_unit_classification")
    timeout_seconds = 240
    valid_exit_codes = frozenset({0, 1})
    default_tier = EvidenceTier.E5_RUNTIME_TEST
    validation_method = "e05_vitest_functional"
    allows_empty_stdout_on_zero_exit = False
    cli_binary_names = ("vitest",)

    def supports(self, worktree_dir: Path) -> bool:
        if any((worktree_dir / cfg).is_file() for cfg in ("vitest.config.ts", "vitest.config.js", "vitest.config.mts")):
            return True
        for f in iter_repo_files(worktree_dir, frozenset({".ts", ".tsx", ".js", ".jsx"})):
            if ".test." in f.name or ".spec." in f.name:
                return True
        return False

    def build_command(self, worktree_dir: Path, context: dict[str, Any] | None = None) -> list[str]:
        return ["npx", "--no-install", "vitest", "run", "--reporter=json"]

    def _extract_records(
        self,
        payload: Any,
        *,
        exit_code: int | None = 0,
        stderr: str = "",
    ) -> list[dict[str, Any]]:
        if not isinstance(payload, dict) or "testResults" not in payload or not isinstance(payload["testResults"], list):
            raise ValueError("Expected Vitest JSON object with 'testResults' list")

        records: list[dict[str, Any]] = []
        for suite in payload["testResults"]:
            if not isinstance(suite, dict) or "name" not in suite:
                raise ValueError("Vitest testResults entry missing 'name'")
            suite_file = str(suite["name"])
            assertions = suite.get("assertionResults")
            if not isinstance(assertions, list):
                raise ValueError("Vitest suite missing 'assertionResults' list")
            for assertion in assertions:
                if not isinstance(assertion, dict):
                    raise ValueError("Vitest assertionResult must be an object")
                title = str(assertion.get("fullName") or assertion.get("title") or "test")
                status = str(assertion.get("status") or "failed").lower()
                loc = assertion.get("location") or {}
                line_num = max(1, int(loc.get("line") or 1))
                failures = assertion.get("failureMessages") or []
                msg = redact_evidence_text("\n".join(str(x) for x in failures))
                fclass = classify_functional_failure(msg, status=status)

                if status == "passed":
                    state = EvidenceState.PASS
                    sev = Severity.INFO
                elif status in ("skipped", "pending", "todo"):
                    state = EvidenceState.NOT_VERIFIED
                    sev = Severity.INFO
                else:
                    state = EvidenceState.FAIL
                    sev = _failure_severity(fclass)

                records.append(
                    {
                        "rule_id": f"vitest.{fclass.value}",
                        "title": f"{title} [{status}]",
                        "description": msg[:300] if msg else f"Vitest {title} {status}",
                        "category": "functional_assurance",
                        "severity": sev,
                        "confidence": Confidence.CONFIRMED,
                        "file_path": suite_file,
                        "start_line": line_num,
                        "end_line": line_num,
                        "symbol": title,
                        "snippet": msg[:500] or title,
                        "evidence_state": state,
                        "tier": EvidenceTier.E5_RUNTIME_TEST,
                        "metadata": {"status": status, "failure_class": fclass.value},
                    }
                )

        if not records:
            return [
                {
                    "rule_id": "vitest.no_tests_collected",
                    "title": "Vitest executed zero tests",
                    "description": "No Vitest test assertions were executed.",
                    "category": "functional_assurance",
                    "severity": Severity.LOW,
                    "confidence": Confidence.CONFIRMED,
                    "file_path": "tests",
                    "start_line": 1,
                    "end_line": 1,
                    "snippet": "numTotalTests=0",
                    "evidence_state": EvidenceState.NOT_VERIFIED,
                    "tier": EvidenceTier.E5_RUNTIME_TEST,
                    "metadata": {"failure_class": FunctionalFailureClass.SKIPPED_OR_INCOMPLETE.value},
                }
            ]
        return records


class PlaywrightFunctionalAdapter(BaseEngineeringAdapter):
    """E05 adapter for Playwright end-to-end functional test runner."""

    engine_id = "E05"
    tool_name = "playwright"
    tools_lock_key = "playwright"
    version = "1.65.2"
    declared_inputs = ("e2e_tests", "playwright.config.ts", "package.json")
    capabilities = ("e2e_browser_testing", "functional_test_classification")
    timeout_seconds = 360
    valid_exit_codes = frozenset({0, 1})
    default_tier = EvidenceTier.E5_RUNTIME_TEST
    validation_method = "e05_playwright_e2e"
    allows_empty_stdout_on_zero_exit = False
    cli_binary_names = ("playwright",)

    def supports(self, worktree_dir: Path) -> bool:
        return any(
            (worktree_dir / cfg).is_file()
            for cfg in ("playwright.config.ts", "playwright.config.js", "playwright.config.mts")
        )

    def build_command(self, worktree_dir: Path, context: dict[str, Any] | None = None) -> list[str]:
        return ["npx", "--no-install", "playwright", "test", "--reporter=json"]

    def _walk_suites(self, suites: list[Any], out: list[dict[str, Any]]) -> None:
        for suite in suites:
            if not isinstance(suite, dict):
                raise ValueError("Playwright suite entry must be an object")
            suite_file = suite.get("file") or "e2e"
            for spec in suite.get("specs") or []:
                if not isinstance(spec, dict):
                    raise ValueError("Playwright spec entry must be an object")
                spec_title = str(spec.get("title") or "spec")
                spec_file = str(spec.get("file") or suite_file)
                spec_line = max(1, int(spec.get("line") or 1))
                for test in spec.get("tests") or []:
                    if not isinstance(test, dict):
                        raise ValueError("Playwright test entry must be an object")
                    results = test.get("results") or []
                    if not isinstance(results, list) or not results:
                        continue
                    last_res = results[-1]
                    if not isinstance(last_res, dict):
                        raise ValueError("Playwright result entry must be an object")
                    status = str(last_res.get("status") or "failed").lower()
                    errors = last_res.get("errors") or []
                    err_msgs = []
                    for err in errors:
                        if isinstance(err, dict):
                            err_msgs.append(str(err.get("message") or err.get("stack") or ""))
                        else:
                            err_msgs.append(str(err))
                    msg = redact_evidence_text("\n".join(err_msgs))
                    fclass = classify_functional_failure(msg, status=status)

                    if status == "passed":
                        state = EvidenceState.PASS
                        sev = Severity.INFO
                    elif status == "skipped":
                        state = EvidenceState.NOT_VERIFIED
                        sev = Severity.INFO
                    else:
                        state = EvidenceState.FAIL
                        sev = _failure_severity(fclass)

                    out.append(
                        {
                            "rule_id": f"playwright.{fclass.value}",
                            "title": f"{spec_title} [{status}]",
                            "description": msg[:300] if msg else f"Playwright test '{spec_title}' {status}",
                            "category": "functional_assurance",
                            "severity": sev,
                            "confidence": Confidence.CONFIRMED,
                            "file_path": spec_file,
                            "start_line": spec_line,
                            "end_line": spec_line,
                            "symbol": spec_title,
                            "snippet": msg[:500] or spec_title,
                            "evidence_state": state,
                            "tier": EvidenceTier.E5_RUNTIME_TEST,
                            "metadata": {
                                "status": status,
                                "failure_class": fclass.value,
                                "duration_ms": last_res.get("duration"),
                            },
                        }
                    )
            child_suites = suite.get("suites") or []
            if child_suites:
                if not isinstance(child_suites, list):
                    raise ValueError("Playwright nested 'suites' must be a list")
                self._walk_suites(child_suites, out)

    def _extract_records(
        self,
        payload: Any,
        *,
        exit_code: int | None = 0,
        stderr: str = "",
    ) -> list[dict[str, Any]]:
        if not isinstance(payload, dict) or "suites" not in payload or not isinstance(payload["suites"], list):
            raise ValueError("Expected Playwright JSON object with 'suites' list")

        records: list[dict[str, Any]] = []
        self._walk_suites(payload["suites"], records)
        if not records:
            return [
                {
                    "rule_id": "playwright.no_tests_collected",
                    "title": "Playwright executed zero tests",
                    "description": "No Playwright test cases were executed.",
                    "category": "functional_assurance",
                    "severity": Severity.LOW,
                    "confidence": Confidence.CONFIRMED,
                    "file_path": "playwright.config.ts",
                    "start_line": 1,
                    "end_line": 1,
                    "snippet": "tests=0",
                    "evidence_state": EvidenceState.NOT_VERIFIED,
                    "tier": EvidenceTier.E5_RUNTIME_TEST,
                    "metadata": {"failure_class": FunctionalFailureClass.SKIPPED_OR_INCOMPLETE.value},
                }
            ]
        return records
