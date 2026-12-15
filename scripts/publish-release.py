#!/usr/bin/env python3
"""Upload a draft, download and verify both archives, then publish atomically."""
import argparse
import hashlib
import importlib.util
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("packaging", ROOT / "scripts/package-release.py")
packaging = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packaging)


def command(*args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True)


def main(tag, directory):
    packaging.validate_tag(tag)
    browser_report = ROOT / "release-diagnostics/browser-result.json"
    if not browser_report.is_file() or json.loads(browser_report.read_text(encoding="utf-8")).get("state") != "passed":
        raise RuntimeError("A successful real-browser verification report is required before publication")
    repository = os.environ["GITHUB_REPOSITORY"]
    expected = {f"x2shell-check-{tag}-linux-x86_64.tar.gz",
                f"x2shell-check-{tag}-windows-x86_64.zip"}
    archives = sorted(path for path in directory.iterdir() if path.name in expected)
    if {path.name for path in archives} != expected:
        raise RuntimeError("Both tested Windows and Linux archives are required")
    scripts = [directory / name for name in packaging.BASH_ASSETS]
    for script in scripts:
        if not script.is_file() or script.read_bytes() != (ROOT / "scripts" / script.name).read_bytes():
            raise RuntimeError("The tested Bash attachment must match the tagged source: " + script.name)
    files = archives + scripts
    hashes = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in files}
    sums = directory / "SHA256SUMS"
    sums.write_text("".join(f"{digest}  {name}\n" for name, digest in sorted(hashes.items())), encoding="utf-8")
    attachments = files + [sums]
    notes = directory / "release-notes.md"
    notes.write_text(f"""x2shell-check · 服务暴露面自查台 {tag}

| 附件 | 用途 |
| --- | --- |
| `x2shell-check-{tag}-windows-x86_64.zip` | Windows x86_64，网页服务和 URL 检查 |
| `x2shell-check-{tag}-linux-x86_64.tar.gz` | Linux x86_64，musl 静态程序，含主机采集和 Bash 脚本 |
| `x2shell-check.sh` | 独立 Bash 巡检脚本，可分发到目标主机 |
| `x2shell-batch.sh` | 独立无参批量脚本，固定输出 JSON |
| `SHA256SUMS` | 发布附件的 SHA-256 校验值 |

解压程序包后阅读 `START-HERE.txt`。运行 `bash x2shell-check.sh` 可查看 Java、NGINX 与 Apache 巡检结果。批量留档时单独分发批量版，执行 `bash x2shell-batch.sh > host-audit.json`。

扫描工作台按 Apache、NGINX、Java/JVM 和 PHP 展示各自证据。知识库按组件和 CVE 索引，`/tools` 提供 Bash 下载、批量用法及退出码说明。Linux 的 Rust `collect` 生成可导入网页的主机报告。

## 变更日志（自 v0.8.17）

- **NemesIIS 本机离线自查（Windows）**。新增无需 PowerShell 的原生 Rust 命令 `nemes-local`：通过 Win32 与 WMI 读取 IIS、.NET、补丁、重启与审计证据，生成中英双语报告，保存在可执行文件同级的独立 `NemesIIS-*` 目录；无需初始化或 Web 服务。
- **独立 PowerShell 巡检脚本**。新增 `check-nemesiis.ps1`（离线补丁与事件检查），可单独分发到 Windows 主机，与原生检查并列。
- **双语报告与并行指引**。帮助、控制台与报告并行输出中文与英文的结论、指引和标签，优先展示双语结果。
- **准确性**。区分 IIS 安装与日志记录、降低自检误报；按 KB 核对重启并关联 Windows Update 事件；v1.3.1 区分原始 .NET 4.0 与并排 CLR 2/CLR 4，并在 Windows Server 2022 上验证有/无 IIS、禁用 W3C 日志与常规 ASP.NET 编译等场景。

源码提供可选的体积优化构建，执行 `cargo build --profile release-small --locked -j 4` 即可。下方平台附件使用标准 Release 配置。
""", encoding="utf-8")
    existing = command("gh", "release", "view", tag, "--repo", repository,
                       "--json", "url,isDraft,assets,tagName", check=False)
    already_published = False
    if existing.returncode == 0:
        release = json.loads(existing.stdout)
        already_published = not release["isDraft"]
        if release["isDraft"]:
            command("gh", "release", "upload", tag, "--repo", repository,
                    "--clobber", *(str(path) for path in attachments))
    else:
        command("gh", "release", "create", tag, "--repo", repository, "--verify-tag",
                "--draft", "--title", f"x2shell-check · 服务暴露面自查台 {tag}",
                "--notes-file", str(notes), *(str(path) for path in attachments))
    # Never overwrite an already published release; it may only be verified again.
    with tempfile.TemporaryDirectory() as temp:
        command("gh", "release", "download", tag, "--repo", repository, "--dir", temp)
        for attachment in attachments:
            downloaded = Path(temp) / attachment.name
            if not downloaded.is_file() or hashlib.sha256(downloaded.read_bytes()).digest() != hashlib.sha256(attachment.read_bytes()).digest():
                raise RuntimeError("Uploaded release checksum mismatch: " + attachment.name)
    if not already_published:
        command("gh", "release", "edit", tag, "--repo", repository, "--draft=false", "--latest")
    release = json.loads(command("gh", "release", "view", tag, "--repo", repository,
                                 "--json", "url,isDraft,assets,tagName,publishedAt").stdout)
    if release["isDraft"] or not (expected | set(packaging.BASH_ASSETS) | {"SHA256SUMS"}).issubset({a["name"] for a in release["assets"]}):
        raise RuntimeError("Published release verification failed")
    status = {"state": "published", "tag": tag, "repository": repository,
              "source_commit": command("git", "rev-parse", "HEAD").stdout.strip(),
              "release_url": release["url"], "published_at": release["publishedAt"],
              "checksums": hashes, "verified_by_download": True,
              "workflow_run": f"https://github.com/{repository}/actions/runs/{os.environ['GITHUB_RUN_ID']}"}
    (ROOT / "release-status.json").write_text(json.dumps(status, indent=2) + "\n", encoding="utf-8")
    print(release["url"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args()
    main(args.tag, args.directory)
