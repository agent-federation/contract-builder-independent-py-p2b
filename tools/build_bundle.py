#!/usr/bin/env python3
"""
Собрать Phase 2b handoff-репозиторий для одного языка (go|python|rust).

Результат — рабочее дерево в `--target-root`, готовое к коммиту и пушу. Бандл
содержит ТОЛЬКО нормативные источники Phase 2b из contract-builder на пине:

    docs/architecture/portable-assurance-package-rfc.md          (RFC целиком)
    docs/decisions/ODR-PAP-009-phase-2b-conformance-profile.md  (профиль сравнения)
    pap/schemas/*.json                                          (все схемы: RFC §8.2 требует
                                                                 check-record.schema.json, Appendix C —
                                                                 verification-report.schema.json)
    pap/fixtures/pap-v0.1/base/                                 (базовый пакет)
    pap/fixtures/pap-v0.1/trust-policy/                         (политики; кейсы ссылаются на них)
    pap/fixtures/pap-v0.1/cases.json                            (нормативный корпус §12)
    pap/fixtures/pap-v0.1/cases-phase2b.json                    (без блока expect, см. ниже)
    pap/fixtures/pap-v0.1/<fixture>/                            (17 исполняемых фикстур кейсов)

НЕ берётся: pap/src/, pipeline/, contracts/, tests/, audit/ из blind-lab, meta-*/,
records-*/, другие handoff-репозитории, а также cases-phase2a.json (Phase 2a вне
скоупа 2b) и archive.tar.

Ключевая гарантия слепоты: из `cases-phase2b.json` удаляется ключ `expect` у
каждого кейса, а также `comparedByCase`, `notCompared`, `checkFamily` и `summary`
— всё, что пересказывает исход (сводка «full: 17, excluded: …» — тоже оракул).
В сгенерированный файл добавляется `expectWithheld: true` и объяснение.

Нормализация каталога: verify_snapshot.py сверяет байты по путям manifest'а,
поэтому файлы кладутся в корень бандла ОДИН раз. Если нужна секция
`pap/fixtures/pap-v0.1/` как в contract-builder — её даёт `--fixtures-root`.

Usage:
    python3 tools/phase2b/build_bundle.py \
        --source ../contract-builder \
        --commit d04c21e... \
        --language go \
        --fixtures-root repo \
        --target-root /tmp/p2b/contract-builder-independent-go
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

RFC_PATH = "docs/architecture/portable-assurance-package-rfc.md"
ODR_PATH = "docs/decisions/ODR-PAP-009-phase-2b-conformance-profile.md"
SCHEMAS_DIR = "pap/schemas"
FIXTURES = "pap/fixtures/pap-v0.1"
CASES_JSON = f"{FIXTURES}/cases.json"
CASES_2B = f"{FIXTURES}/cases-phase2b.json"

LANGUAGES = ("go", "python", "rust")

# Поля cases-phase2b.json, которые пересказывают ожидаемый исход: оракул
# владельца харнесса, место которого — в experiment-record/сравнении, а не в
# бандле агента.
ORACLE_KEYS = ("expect", "comparedByCase", "notCompared", "checkFamily", "summary")

FORBIDDEN_PREFIXES = ("pap/src", "pipeline/", "contracts/", "tests/", "audit/", "meta/", "records/")

HERE = Path(__file__).resolve().parent


def git(source: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=source,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed:\n{result.stderr.strip()}")
    return result.stdout


def git_show_bytes(source: Path, commit: str, path: str) -> bytes:
    result = subprocess.run(
        ["git", "show", f"{commit}:{path}"],
        cwd=source,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"git show {commit}:{path} failed:\n{result.stderr.decode(errors='replace')}"
        )
    return result.stdout


def list_tree(source: Path, commit: str, prefix: str) -> list[str]:
    out = git(source, "ls-tree", "-r", "--name-only", commit, "--", prefix)
    return [line for line in out.splitlines() if line.strip()]


def render_cases_2b(raw: bytes) -> bytes:
    """Убрать оракул: `expect` у каждого кейса и сводки, пересказывающие исходы."""
    data = json.loads(raw)

    if "expect" in data:
        raise RuntimeError("cases-phase2b.json has a top-level 'expect' — update ORACLE_KEYS")

    for key in ORACLE_KEYS[1:]:
        data.pop(key, None)

    stripped = 0
    for case in data.get("cases", []):
        if case.pop("expect", None) is not None:
            stripped += 1
    if stripped != len(data.get("cases", [])):
        raise RuntimeError(
            f"only {stripped} of {len(data.get('cases', []))} cases carried an 'expect' block"
        )

    data["expectWithheld"] = True
    data["expectWithheldReason"] = (
        "The `expect` block and every summary that restates it "
        "(comparedByCase, notCompared, checkFamily, summary) are the harness "
        "owner's oracle and are withheld from the implementation session: an "
        "implementation that reads them tunes to expected outcomes instead of "
        "implementing the checks from the RFC. Only `caseId`, `profile`, "
        "`fixture` and `command` are supplied. Expected outcomes are compared "
        "by the harness owner after the reports exist."
    )
    data["caseInputFields"] = ["caseId", "profile", "fixture", "command"]

    return (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def collect(source: Path, commit: str) -> tuple[list[tuple[str, bytes]], dict]:
    cases_2b_raw = git_show_bytes(source, commit, CASES_2B)
    cases_2b_data = json.loads(cases_2b_raw)
    case_fixtures = sorted({case["fixture"] for case in cases_2b_data["cases"]})

    inventory: list[tuple[str, bytes]] = [
        (RFC_PATH, git_show_bytes(source, commit, RFC_PATH)),
        (ODR_PATH, git_show_bytes(source, commit, ODR_PATH)),
    ]

    for path in sorted(list_tree(source, commit, SCHEMAS_DIR)):
        if path.endswith(".json"):
            inventory.append((path, git_show_bytes(source, commit, path)))

    for prefix in (f"{FIXTURES}/base", f"{FIXTURES}/trust-policy"):
        for path in sorted(list_tree(source, commit, prefix)):
            inventory.append((path, git_show_bytes(source, commit, path)))

    inventory.append((CASES_JSON, git_show_bytes(source, commit, CASES_JSON)))

    for fixture in case_fixtures:
        for path in sorted(list_tree(source, commit, fixture)):
            inventory.append((path, git_show_bytes(source, commit, path)))

    inventory.append((CASES_2B, render_cases_2b(cases_2b_raw)))

    seen: dict[str, bytes] = {}
    for path, content in inventory:
        if path in seen:
            if seen[path] != content:
                raise RuntimeError(f"conflicting content for {path}")
            continue
        if any(path == p.rstrip("/") or path.startswith(p) for p in FORBIDDEN_PREFIXES):
            raise RuntimeError(f"forbidden path in bundle: {path}")
        seen[path] = content

    return sorted(seen.items()), {"case_fixtures": case_fixtures, "cases_source": cases_2b_raw}


def template(language: str) -> bytes:
    text = (HERE / "AGENT_BRIEF.template.md").read_text(encoding="utf-8")
    marker = 'IMPLEMENTATION_LANGUAGE = "<select-language>"'
    if text.count(marker) != 1:
        raise RuntimeError("brief template must contain the language placeholder exactly once")
    text = text.replace(marker, f'IMPLEMENTATION_LANGUAGE = "{language}"')
    if text.count("{{EXPERIMENT_METADATA}}") != 1:
        raise RuntimeError("brief template must contain exactly one EXPERIMENT_METADATA marker")
    return text.encode("utf-8")


def build(source: Path, commit: str, language: str, target: Path) -> dict:
    if language not in LANGUAGES:
        raise RuntimeError(f"unknown language: {language!r} (choose from {list(LANGUAGES)})")

    files, meta = collect(source, commit)

    if target.exists():
        raise RuntimeError(f"target already exists: {target} (use a fresh path)")
    target.mkdir(parents=True)

    entries = []
    for path, content in files:
        destination = target / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(content)
        entries.append({"path": path, "size": len(content), "sha256": sha256(content)})

    cases_2b_entry = next(
        {"path": p, "size": len(c), "sha256": sha256(c)} for p, c in files if p == CASES_2B
    )

    manifest = {
        "format": "pap-independent-snapshot",
        "pap_version": "0.1",
        "source": {
            "repository": "agent-federation/contract-builder",
            "commit": commit,
        },
        # cases-phase2b.json — не байт-в-байт копия источника (из него вырезан
        # оракул), поэтому он bundle-local, а не source-origin.
        "files": [e for e in entries if e["path"] != CASES_2B],
        "bundle_local": [{**cases_2b_entry, "origin": "bundle-local"}],
    }

    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    (target / "snapshot").mkdir(parents=True, exist_ok=True)
    (target / "snapshot" / "manifest.json").write_bytes(manifest_bytes)

    sums = [f"{e['sha256']}  {e['path']}" for e in entries]
    sums.append(f"{sha256(manifest_bytes)}  snapshot/manifest.json")
    sums.sort(key=lambda line: line.split("  ", 1)[1])
    (target / "snapshot" / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")

    # Репозиторное обрамление: бриф с зашитым языком, README, .gitignore, LICENSE,
    # owner-side верификатор снапшота.
    (target / "AGENT_BRIEF.md").write_bytes(template(language))
    (target / "README.md").write_bytes((HERE / "README.template.md").read_bytes())
    (target / ".gitignore").write_text(
        "__pycache__/\n*.py[cod]\n.venv/\nbuild/\n/target\n/bin/\n*.log\n", encoding="utf-8"
    )
    (target / "tools").mkdir(parents=True, exist_ok=True)
    for helper in ("verify_snapshot.py", "build_bundle.py"):
        (target / "tools" / helper).write_bytes((HERE / helper).read_bytes())
        (target / "tools" / helper).chmod(0o755)

    # LICENSE и провенанс снапшота — из contract-builder / шаблона.
    (target / "LICENSE").write_bytes(git_show_bytes(source, commit, "LICENSE"))

    notice = (HERE / "NOTICE.template.md").read_text(encoding="utf-8")
    notice = notice.replace("{{SOURCE_COMMIT}}", commit)
    (target / "snapshot" / "NOTICE.md").write_text(notice, encoding="utf-8")

    provenance = (HERE / "source-provenance.template.md").read_text(encoding="utf-8")
    provenance = provenance.replace("{{SOURCE_COMMIT}}", commit)
    provenance = provenance.replace("{{LANGUAGE}}", language)
    (target / "snapshot" / "source-provenance.md").write_text(provenance, encoding="utf-8")

    return {
        "language": language,
        "target": str(target),
        "files": len(entries),
        "manifest_sha256": sha256(manifest_bytes),
        "case_fixtures": meta["case_fixtures"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, help="Checkout contract-builder")
    parser.add_argument("--commit", required=True, help="Пин-коммит contract-builder")
    parser.add_argument("--language", required=True, choices=LANGUAGES)
    parser.add_argument("--target-root", required=True, help="Куда собрать дерево бандла")
    args = parser.parse_args(argv)

    try:
        result = build(
            Path(args.source).expanduser().resolve(),
            args.commit,
            args.language,
            Path(args.target_root).expanduser().resolve(),
        )
    except Exception as exc:  # noqa: BLE001 — CLI: одна строка ошибки вместо трассы
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(f"bundle built: language={result['language']} files={result['files']}")
    print(f"target:            {result['target']}")
    print(f"manifest SHA-256:  {result['manifest_sha256']}")
    print(f"case fixtures:     {len(result['case_fixtures'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())