"""Chạy thử clip: lấy ĐÚNG các khối ```bash của một mục trong docs/GD8/huong-dan-quay-clip.md và sinh script cho cp-01.

  python scripts/gd8/clip_run.py "## 4." | ssh -F infra/ssh_config cp-01 'bash -s'

Script sinh ra nạp ~/demo/clip.sh, in "$ <lệnh>" rồi chạy từng lệnh trong cùng một shell, nên bản ghi giống màn hình khi
quay. Nhờ lấy lệnh từ chính tài liệu, chạy thử đạt nghĩa là tài liệu đúng. Không dùng cho KB5 (hai terminal, có chờ).
"""
import base64
import re
import sys
from pathlib import Path

GUIDE = Path(__file__).resolve().parents[2] / "docs/GD8/huong-dan-quay-clip.md"
DRIVER = r'''
source ~/demo/clip.sh >/dev/null 2>&1; pods >/dev/null; wake
run() { local buf="" line; while IFS= read -r line; do buf+="$line"$'\n'
    [[ $line == *\\ ]] && continue
    bash -n <<<"$buf" 2>/dev/null || continue
    printf '\n$ %s' "$buf"; eval "$buf" </dev/null; buf=""; done; }
'''


def main() -> None:
    text = GUIDE.read_text(encoding="utf-8")
    head = sys.argv[1]
    m = re.search(rf"^{re.escape(head)}.*?(?=^## |\Z)", text, re.M | re.S)
    if not m:
        sys.exit(f"không thấy mục {head!r}")
    out = [DRIVER]
    # tiêu đề "**Bước N. …**" / "### Phần …" xen với khối lệnh, theo đúng thứ tự trong tài liệu
    for t in re.finditer(r"^(\*\*Bước [^\n]+?\*\*)|^(### Phần [^\n]+)$|^```bash\n(.*?)^```", m.group(0), re.M | re.S):
        title = t.group(1) or t.group(2)
        if title:
            b = base64.b64encode(("\n── " + title.strip("*# ") + "\n").encode()).decode()
            out.append(f"base64 -d <<<{b}")
        else:
            b = base64.b64encode(t.group(3).encode()).decode()
            out.append(f"run < <(base64 -d <<<{b})")
    sys.stdout.buffer.write(("\n".join(out) + "\n").encode())


if __name__ == "__main__":
    main()
