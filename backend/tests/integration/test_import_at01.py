"""AT-01: local repository fixture identity and framework discovery."""
import re
import shutil
import subprocess
from pathlib import Path

from app.services.github_import import detect_languages_and_frameworks

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures"


def _check_repository_fixture(tmp_path, source, language, framework):
    repo = tmp_path / source
    shutil.copytree(FIXTURES / source, repo, ignore=shutil.ignore_patterns(".git"))
    # A fresh worktree has the gitlink directories without checked-out submodules.
    # Seed just enough local source to exercise Git and framework detection offline.
    if not any(repo.iterdir()):
        if language == "Python":
            (repo / "main.py").write_text("from fastapi import FastAPI\napp = FastAPI()\n", encoding="utf-8")
            (repo / "requirements.txt").write_text("fastapi==0.115.6\n", encoding="utf-8")
        else:
            (repo / "index.js").write_text("const express = require('express');\n", encoding="utf-8")
            (repo / "package.json").write_text('{"dependencies": {"express": "4.21.0"}}', encoding="utf-8")


    def git(*args):
        return subprocess.check_output(
            ["git", "-C", str(repo), "-c", "core.hooksPath=.git/no-hooks",
             "-c", "commit.gpgSign=false", *args], text=True,
        ).strip()

    git("init", "--quiet")
    git("add", "--all")
    git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
        "commit", "--quiet", "-m", "Synthetic fixture")
    assert Path(git("rev-parse", "--show-toplevel")).resolve() == repo.resolve()
    assert re.fullmatch(r"[0-9a-f]{40}", git("rev-parse", "HEAD"))
    languages, frameworks = detect_languages_and_frameworks(repo)
    assert language in languages
    assert framework in frameworks


def test_at01_python_fixture_sha_and_framework(tmp_path, allow_inert_source_fixture):
    _check_repository_fixture(tmp_path, "valid-python-api", "Python", "FastAPI")


def test_at01_node_fixture_sha_and_framework(tmp_path, allow_inert_source_fixture):
    _check_repository_fixture(tmp_path, "valid-node-api", "JavaScript", "Express")
