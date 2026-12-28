#!/usr/bin/env python3
"""统计进程各线程处于 D（不可中断睡眠）状态的数量。

用法: ./check_dstate.py -p <PID> [-i 采样间隔秒] [-n 采样次数] [-t 目标线程名正则]
示例: python3 check_dstate.py -p $(pgrep MediaTransform) -i 1 -n 10 -t pool_.*_INPUT

输出包含：
- D_all=x/y：进程内处于 D 状态的线程数 x / 进程总线程数 y
- targetD=x/y：匹配 -t 正则且处于 D 状态的线程数 x / 匹配到的线程总数 y
- 匹配线程中 D 状态的 wchan / comm 分布
"""

import argparse
import collections
import os
import re
import sys
import time


def read_thread(pid, tid):
    """返回 (state, comm, wchan)。"""
    with open(f"/proc/{pid}/task/{tid}/stat") as f:
        stat = f.read()
    # comm 可能含空格，从最后一个 ')' 之后开始：fields[0] 是 state
    state = stat[stat.rfind(")") + 2:].split()[0]
    with open(f"/proc/{pid}/task/{tid}/comm") as f:
        comm = f.read().strip()
    try:
        with open(f"/proc/{pid}/task/{tid}/wchan") as f:
            wchan = f.read().strip()
    except OSError:
        wchan = ""
    return state, comm, wchan


def sample(pid, target_re):
    total_threads = 0
    d_all = 0
    target_total = 0
    target_d = 0
    by_wchan = collections.Counter()
    by_comm = collections.Counter()

    for tid in os.listdir(f"/proc/{pid}/task"):
        try:
            state, comm, wchan = read_thread(pid, tid)
        except OSError:
            continue  # 线程可能刚好退出
        total_threads += 1

        matched = target_re.search(comm) is not None
        if matched:
            target_total += 1

        if state != "D":
            continue
        d_all += 1
        if matched:
            target_d += 1
            by_wchan[wchan or "(unknown)"] += 1
            by_comm[comm] += 1

    return total_threads, d_all, target_total, target_d, by_wchan, by_comm


def main():
    parser = argparse.ArgumentParser(
        description="统计进程各线程 D 状态数量",
        epilog="示例: python3 check_dstate.py -p $(pgrep MediaTransform) -i 1 -n 10 -t pool_.*_INPUT",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-p", "--pid", dest="pid", type=int, required=True, help="进程 PID")
    parser.add_argument("-i", "--i", "--interval", dest="interval", type=float, default=1.0,
                        help="采样间隔秒，默认 1")
    parser.add_argument("-n", "--count", type=int, default=1, help="采样次数，默认 1")
    parser.add_argument("-t", "--target", default="pool_.*_INPUT",
                        help="要观察的目标线程 comm 正则，默认 pool_.*_INPUT")
    args = parser.parse_args()

    try:
        target_re = re.compile(args.target)
    except re.error as e:
        print(f"目标线程正则无效: {e}")
        return 1

    if not os.path.isdir(f"/proc/{args.pid}"):
        print(f"进程不存在: {args.pid}")
        return 1

    for i in range(args.count):
        try:
            total_threads, d_all, target_total, target_d, by_wchan, by_comm = sample(args.pid, target_re)
        except FileNotFoundError:
            print(f"进程已退出: {args.pid}")
            return 1
        wchan_top = ", ".join(f"{k}={v}" for k, v in by_wchan.most_common(5))
        comm_top = ", ".join(f"{k}={v}" for k, v in by_comm.most_common(5))
        print(
            f"{time.strftime('%H:%M:%S')}  D_all={d_all}/{total_threads}  "
            f"targetD={target_d}/{target_total}  "
            f"wchan[{wchan_top}]  comm[{comm_top}]"
        )
        if i + 1 < args.count:
            time.sleep(args.interval)

    return 0


if __name__ == "__main__":
    sys.exit(main())
