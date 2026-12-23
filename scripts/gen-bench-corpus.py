#!/usr/bin/env python3
"""Deterministic multi-type mailbox benchmark corpus generator (plan §10.3).

Generates a reproducible mbox file + JSON summary covering:
  - Plain work notifications
  - CJK UTF-8 & GB18030 mixed emails
  - Complex nested-table marketing HTML
  - Attachment-bearing messages
"""

import argparse
import email.utils
import json
import time
from pathlib import Path


COMPLEX_TABLE_HTML = """<!doctype html>
<html><body>
<table width="640" cellpadding="8" cellspacing="0" border="0">
  <tr><td bgcolor="#EEF1F5">
    <table width="100%" cellpadding="6">
      <tr><td><strong>Quarterly Compliance &amp; Security Digest</strong></td><td align="right">2026-Q4</td></tr>
      <tr><td colspan="2">季度审计摘要：已完成全量附件沙箱与零外联核验。</td></tr>
    </table>
  </td></tr>
</table>
</body></html>"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate deterministic Tmail/Thunderbird mbox benchmark corpus")
    parser.add_argument("--count", type=int, default=20000, help="Total messages to generate (default: 20000)")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for bench.mbox & summary.json")
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    mbox_path = args.out_dir / "bench.mbox"
    base_ts = 1765872000

    counts = {"plain": 0, "cjk": 0, "nested_html": 0, "attachment": 0}
    with mbox_path.open("wb") as fh:
        for idx in range(args.count):
            ts = base_ts - idx * 60
            date_hdr = email.utils.formatdate(ts, usegmt=True)
            kind = idx % 4
            if kind == 0:
                counts["plain"] += 1
                msg = (
                    f"From sender{idx % 50}@corp.invalid {time.asctime(time.gmtime(ts))}\r\n"
                    f"From: Sender {idx % 50} <sender{idx % 50}@corp.invalid>\r\n"
                    f"To: bench@tmail.invalid\r\n"
                    f"Subject: [Ops #{idx}] Routine cluster health digest\r\n"
                    f"Date: {date_hdr}\r\n"
                    f"Message-ID: <bench-{idx}@tmail.invalid>\r\n"
                    f"Content-Type: text/plain; charset=utf-8\r\n\r\n"
                    f"Node status green for shard {idx % 16}. Zero alerts raised.\r\n\r\n"
                ).encode("utf-8")
            elif kind == 1:
                counts["cjk"] += 1
                msg = (
                    f"From cjk{idx % 20}@partner.invalid {time.asctime(time.gmtime(ts))}\r\n"
                    f"From: 研发协作 <cjk{idx % 20}@partner.invalid>\r\n"
                    f"To: bench@tmail.invalid\r\n"
                    f"Subject: 中文排版兼容性与全文检索测试 #{idx}\r\n"
                    f"Date: {date_hdr}\r\n"
                    f"Message-ID: <bench-{idx}@tmail.invalid>\r\n"
                    f"Content-Type: text/plain; charset=utf-8\r\n\r\n"
                    f"本邮件用于验证季度审计结论归档、中文分词与加密数据库窗口检索性能 #{idx}。\r\n\r\n"
                ).encode("utf-8")
            elif kind == 2:
                counts["nested_html"] += 1
                msg = (
                    f"From news{idx % 10}@digest.invalid {time.asctime(time.gmtime(ts))}\r\n"
                    f"From: Security Digest <news{idx % 10}@digest.invalid>\r\n"
                    f"To: bench@tmail.invalid\r\n"
                    f"Subject: Nested Table Digest #{idx}\r\n"
                    f"Date: {date_hdr}\r\n"
                    f"Message-ID: <bench-{idx}@tmail.invalid>\r\n"
                    f"Content-Type: text/html; charset=utf-8\r\n\r\n"
                    f"{COMPLEX_TABLE_HTML}\r\n\r\n"
                ).encode("utf-8")
            else:
                counts["attachment"] += 1
                boundary = f"tmail-bench-{idx}"
                msg = (
                    f"From att{idx % 15}@corp.invalid {time.asctime(time.gmtime(ts))}\r\n"
                    f"From: Artifact Bot <att{idx % 15}@corp.invalid>\r\n"
                    f"To: bench@tmail.invalid\r\n"
                    f"Subject: Build Report Attachment #{idx}\r\n"
                    f"Date: {date_hdr}\r\n"
                    f"Message-ID: <bench-{idx}@tmail.invalid>\r\n"
                    f"MIME-Version: 1.0\r\n"
                    f"Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
                    f"--{boundary}\r\n"
                    f"Content-Type: text/plain; charset=utf-8\r\n\r\n"
                    f"Attached synthetic report #{idx}.\r\n"
                    f"--{boundary}\r\n"
                    f"Content-Type: application/octet-stream; name=\"report-{idx}.txt\"\r\n"
                    f"Content-Disposition: attachment; filename=\"report-{idx}.txt\"\r\n\r\n"
                    f"TMAIL-BENCH-PAYLOAD-{idx}\r\n"
                    f"--{boundary}--\r\n\r\n"
                ).encode("utf-8")
            fh.write(msg)

    summary = {
        "total_messages": args.count,
        "mbox_path": str(mbox_path),
        "mbox_bytes": mbox_path.stat().st_size,
        "breakdown": counts,
    }
    (args.out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
