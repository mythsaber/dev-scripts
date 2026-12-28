#!/usr/bin/env python3
"""查看进程累计/实时 minor page fault（缺页）次数。

用法: ./check_minflt.py <PID> [采样间隔秒] [采样次数]
示例: ./check_minflt.py 66695 1 5
"""

import os
import sys
import time


def read_faults(pid):
    """返回 (累计 minor fault, 累计 major fault)，取自 /proc/<pid>/stat 第 10/12 字段。"""
    with open(f"/proc/{pid}/stat") as f:
        stat = f.read()
    # comm 可能包含空格，从最后一个 ')' 之后开始解析：
    # fields[0] 是 state（原第3字段），因此 minflt=majflt 分别位于 fields[7]/fields[9]
    fields = stat[stat.rfind(")") + 2:].split()
    return int(fields[7]), int(fields[9])


def main():
    print(
        f"\033[1;33m更建议使用:\033[0m "
        f"\033[1;32mperf stat -ddd -p <pid>或<tid> -- sleep 10\033[0m"
    )
    if len(sys.argv) < 2:
        print(f"用法: {sys.argv[0]} <PID> [采样间隔秒] [采样次数]")
        return 1

    try:
        pid = int(sys.argv[1])
        interval = float(sys.argv[2]) if len(sys.argv) > 2 else 1.0
        count = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    except ValueError:
        print("参数格式错误：PID/采样次数需为整数，采样间隔需为数字")
        return 1

    if not os.path.isdir(f"/proc/{pid}"):
        print(f"进程不存在: {pid}")
        return 1

    with open(f"/proc/{pid}/comm") as f:
        comm = f.read().strip()
    minflt, majflt = read_faults(pid)

    print(f"PID={pid}  comm={comm}")
    print(f"累计 minflt={minflt:,}  majflt={majflt:,}  (约 {minflt * 4 // 1024 // 1024} MB 页)")

    prev_minflt, prev_majflt = minflt, majflt
    for _ in range(count):
        time.sleep(interval)
        cur_minflt, cur_majflt = read_faults(pid)
        d_minflt = cur_minflt - prev_minflt
        d_majflt = cur_majflt - prev_majflt
        print(
            f"{time.strftime('%H:%M:%S')}  "
            f"minflt 新增 {d_minflt} 次 => {d_minflt / interval:.0f} 次/秒  "
            f"majflt 新增 {d_majflt} 次 => {d_majflt / interval:.0f} 次/秒  "
            f"(累计 minflt={cur_minflt:,}, majflt={cur_majflt:,})"
        )
        prev_minflt, prev_majflt = cur_minflt, cur_majflt

    return 0


if __name__ == "__main__":
    sys.exit(main())
