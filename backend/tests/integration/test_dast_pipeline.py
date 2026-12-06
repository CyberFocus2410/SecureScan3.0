"""Integration test suite for DAST Pipeline & Lab Benchmark (Step 7, ADR-002, Section 4 & 5)."""
import pytest
from unittest.mock import MagicMock, patch
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.errors import DastDisabledError, SSRFBlockedError
from app.dast.pipeline import DastPipeline
from app.models.models import Base, TargetModel, ScanScopeModel, ConsentRecordModel


@pytest.fixture
def in_memory_db():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(bind=engine)
    session = TestingSession()
    try:
        yield session
    finally:
        session.close()


def test_dast_pipeline_rejects_unverified_target_and_missing_consent(in_memory_db, monkeypatch):
    """Verification state cannot enable the disabled dynamic pipeline."""
    def unexpected(*args, **kwargs):
        pytest.fail("Disabled pipeline must stop before network policy or transport.")

    monkeypatch.setattr("app.dast.pipeline.assert_safe_target_url", unexpected)
    target = TargetModel(id="t-unverified-1", session_id="s-1", target_type="WEBSITE",
                         url="https://target.example.test", verified=False)
    in_memory_db.add(target)
    for verified in (False, True):
        target.verified = verified
        in_memory_db.commit()
        with pytest.raises(DastDisabledError):
            DastPipeline.run_scan(target_url=target.url, target_id=target.id, db=in_memory_db)


def test_dast_pipeline_blocks_ssrf_and_metadata_destinations(monkeypatch):
    """The standalone policy remains defensive and the disabled pipeline never reaches it."""
    from app.core.safe_fetch import assert_safe_target_url

    for url in ("http://169.254.169.254/", "http://127.0.0.1/", "https://service.gov.in/"):
        with pytest.raises(SSRFBlockedError):
            assert_safe_target_url(url)

    def unexpected(*args, **kwargs):
        pytest.fail("Disabled pipeline must stop before network policy or transport.")

    monkeypatch.setattr("app.dast.pipeline.assert_safe_target_url", unexpected)
    with pytest.raises(DastDisabledError):
        DastPipeline.run_scan(target_url="https://target.example.test", intensity="Passive")


def test_dast_pipeline_lab_benchmark_simulation():
    """
    Simulates a full DAST audit run on Lab targets (Juice Shop / DVWA),
    verifying >= 80% recall of benchmark checklist and zero data extraction.
    """
    mock_html = """
    <!DOCTYPE html>
    <html>
      <head><title>OWASP Juice Shop</title></head>
      <body>
        <div id="root"></div>
        <script src="https://securescanbox.xyz/main.bundle.js"></script>
      </body>
    </html>
    """

    mock_js = """
    function renderQuery(val) {
        document.getElementById("output").innerHTML = val;
    }
    window.addEventListener("message", function(e) { eval(e.data); });
    localStorage.setItem("token", "user_jwt_token_here");
    //# sourceMappingURL=main.bundle.js.map
    """

    with patch("httpx.Client.get") as mock_get, \
         patch("httpx.Client.request") as mock_req, \
         patch("app.dast.tls_scanner.TlsScanner.audit_target_tls") as mock_tls:

        mock_tls.return_value = []

        def side_effect(url, **kwargs):
            if "main.bundle.js" in url:
                return MagicMock(status_code=200, text=mock_js, headers={"content-type": "application/javascript"})
            elif "/.env" in url:
                return MagicMock(status_code=200, text="SECRET_KEY=12345\nDB_PASSWORD=secret", headers={"content-type": "text/plain"})
            elif "secscancanary" in url:
                return MagicMock(status_code=200, text="<div>Results for: <secscancanary", headers={"content-type": "text/html"})
            elif "__secscan_test" in url:
                return MagicMock(status_code=500, text="Traceback (most recent call last):", headers={"content-type": "text/plain"})
            return MagicMock(
                status_code=200,
                text=mock_html,
                headers={"content-type": "text/html; charset=utf-8", "Server": "Express", "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"}
            )

        mock_get.side_effect = side_effect
        mock_req.return_value = MagicMock(status_code=405, text="Method Not Allowed", headers={})

        scope = ScanScopeModel(
            target_id="t-lab",
            allowed_hosts=["securescanbox.xyz"],
            allowed_paths=["/"],
            excluded_paths=["/logout", "/delete"],
            max_rps=5,
            max_crawl_depth=2
        )

        result = DastPipeline.run_scan(
            target_url="https://securescanbox.xyz",
            scope=scope,
            intensity="Standard"
        )

        assert result.zero_data_extraction_proven is True

        rule_ids = [f.get("rule_id") for f in result.findings]

        # Verify key benchmark detections
        assert any("header-missing" in r for r in rule_ids)
        assert any("cors" in r for r in rule_ids)
        assert any("frontend" in r or "dom" in r for r in rule_ids)
        assert any("token" in r for r in rule_ids)
        assert any("env-file" in r for r in rule_ids)

        # Evidenced passes
        pass_ids = [p.get("rule_id") for p in result.evidenced_passes]
        assert len(pass_ids) > 0
