#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cal_latency.py -- 计算解码延时：以 pts/dts 为锚点，统计输入到输出的延时。

用法示例:
    python cal_latency.py in.csv out.csv
    python cal_latency.py in.csv out.csv --in_anchor_col pts --in_time_col "time(ms)"
    python cal_latency.py in.csv out.csv --in_anchor_col dts --out_anchor_col dts

列选择规则:
    pts 锚点列:
        表头中恰好有一列名为 pts -> 使用该列（只严格匹配列名 pts，不做子串匹配）;
        否则（没有或多个）       -> 打印原因与该文件表头，直接退出。
    time 列:
        表头中恰好有一列以 time 开头（如 time(ms)、time_us）-> 使用该列;
        没有匹配或多列匹配       -> 打印原因与该文件表头，直接退出。
    用户显式指定时一律以用户指定的列为准:
        列号: 0 基索引;
        列名: 必须与表头字符串完全一致，不做模糊匹配。

延时定义:
    输出行时间 - 同一锚点输入行时间。单位按表头中的 ms/us/ns 自动换算为 ms

重复锚点:
    同一文件内同一锚点出现多次时，只保留首次出现的那一行（输入=首次入队，
    输出=首次出队），重复行数会在结果中报告，避免同一帧被重复计数。
"""

import argparse
import csv
import math
import os
import statistics
import sys


# --------------------------------------------------------------------------- #
# 可调参数（按需修改）
# --------------------------------------------------------------------------- #

HISTOGRAM_BINS = 30   # 直方图分桶数
PREVIEW_ROWS = 3      # 每个文件预览的数据行数，0 表示不预览
MAX_UNMATCHED_EXAMPLES = 5   # 为匹配”锚点最多列出的示例个数


# --------------------------------------------------------------------------- #
# 基础工具
# --------------------------------------------------------------------------- #

def setup_console():
    """尽量把控制台切到 UTF-8，避免中文在 Windows 终端上报编码错误。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def die(message, code=2):
    print("错误: %s" % message, file=sys.stderr)
    raise SystemExit(code)


def looks_numeric(text):
    try:
        float(text)
    except ValueError:
        return False
    return True


def format_header(header):
    return ", ".join("%d:%s" % (i, name) for i, name in enumerate(header))


def percentiles(sorted_values, ps):
    """线性插值分位数（与 numpy 默认算法一致），输入必须已排序。"""
    n = len(sorted_values)
    result = {}
    for p in ps:
        if n == 1:
            result[p] = sorted_values[0]
            continue
        k = (n - 1) * (p / 100.0)
        lo = int(math.floor(k))
        hi = int(math.ceil(k))
        if lo == hi:
            result[p] = sorted_values[lo]
        else:
            result[p] = sorted_values[lo] * (hi - k) + sorted_values[hi] * (k - lo)
    return result


def time_scale(column_name):
    """根据 time 列表头返回换算到 ms 的系数；识别 ms/us/µs/ns，识别不了返回 None。"""
    name = column_name.strip().lower()
    if "ms" in name:
        return 1.0
    if "us" in name or "µs" in name or "μs" in name:
        return 0.001
    if "ns" in name:
        return 1e-6
    return None


# --------------------------------------------------------------------------- #
# 读取与列定位
# --------------------------------------------------------------------------- #

def read_table(path):
    """返回 (header, data_rows, first_data_line)。

    首行全为数字时视为无表头文件，生成 col0..colN 作为列名并警告。
    """
    if not os.path.isfile(path):
        die("文件不存在: %s" % path)
    try:
        with open(path, "r", newline="", encoding="utf-8-sig") as fh:
            raw = [row for row in csv.reader(fh) if any(cell.strip() for cell in row)]
    except OSError as exc:
        die("无法读取 %s: %s" % (path, exc))

    if not raw:
        die("文件为空: %s" % path)

    first = [cell.strip() for cell in raw[0]]
    if first and all(looks_numeric(cell) for cell in first):
        header = ["col%d" % i for i in range(len(first))]
        print("警告: %s 首行看起来是数据（缺少表头），已按无表头处理，"
              "列名用 col0..colN 代替。" % path, file=sys.stderr)
        return header, raw, 1
    return first, raw[1:], 2


def resolve_spec(header, spec):
    """把用户给的列名/列号解析成 0 基索引，解析不了返回 None。

    列名必须与表头字符串完全一致（区分大小写），不做子串/模糊匹配。
    """
    spec = spec.strip()
    if not spec:
        return None
    if spec.lstrip("+-").isdigit():
        idx = int(spec)
        return idx if 0 <= idx < len(header) else None
    matches = [i for i, name in enumerate(header) if name == spec]
    if len(matches) == 1:
        return matches[0]
    return None


def detect_pts(header):
    """返回 (索引或 None, 说明, 候选索引列表)。

    只严格匹配列名 pts，不做子串匹配（如 pts_delta、pts_90k 不会被选中）。
    """
    low = [name.strip().lower() for name in header]
    exact = [i for i, name in enumerate(low) if name == "pts"]
    if len(exact) == 1:
        return exact[0], "表头中存在 pts 列", exact
    if len(exact) > 1:
        return None, "表头中存在 %d 个名为 pts 的列" % len(exact), exact
    return None, "表头中没有名为 pts 的列", []


def detect_time(header):
    low = [name.strip().lower() for name in header]
    candidates = [i for i, name in enumerate(low) if name.startswith("time")]
    if len(candidates) == 1:
        return candidates[0], "表头中唯一以 time 开头的列", candidates
    if not candidates:
        return None, "表头中没有以 time 开头的列", candidates
    return None, "表头中有 %d 个以 time 开头的列" % len(candidates), candidates


def missing_column_error(path, role, flag, header, reason, candidates):
    """无法自动确定列且用户未指定时，打印提示后直接退出。"""
    print("\n无法确定 %s 的 %s 列：%s" % (path, role, reason), file=sys.stderr)
    print("该文件的表头为:", file=sys.stderr)
    for i, name in enumerate(header):
        mark = "   <-- 候选" if i in candidates else ""
        print("  %2d: %s%s" % (i, name, mark), file=sys.stderr)
    die("请用 %s <列名或 0 基列号> 手动指定 %s 列。"
        % (flag, role))


def choose_column(path, role, flag, header, user_spec, detector):
    """返回 (列索引, 来源说明)。用户指定优先，否则自动检测；检测不到直接报错退出。"""
    if user_spec is not None:
        idx = resolve_spec(header, user_spec)
        if idx is None:
            die("在 %s 中找不到指定的 %s 列 %r。\n"
                "该文件表头: %s"
                % (path, role, user_spec, format_header(header)))
        return idx, "用户指定"
    idx, reason, candidates = detector(header)
    if idx is not None:
        return idx, "自动: %s" % reason
    missing_column_error(path, role, flag, header, reason, candidates)


def print_column_map(in_anchor, in_time, out_anchor, out_time):
    """打印取数列供核对，格式: IN.CSV的锚点列是 列名(列号)，时间列是 列名(列号)。"""
    print()
    for label, anchor, time_col in (("IN.CSV", in_anchor, in_time),
                                    ("OUT.CSV", out_anchor, out_time)):
        print("%s的锚点列是 %s(%d)，时间列是 %s(%d)"
              % (label, anchor[0], anchor[1], time_col[0], time_col[1]))


# --------------------------------------------------------------------------- #
# 数据提取与匹配
# --------------------------------------------------------------------------- #

def parse_anchor(text):
    """锚点解析成 int（整数形式）或 float；解析失败返回 None。"""
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        pass
    try:
        value = float(text)
    except ValueError:
        return None
    if not math.isfinite(value):
        return None
    return int(value) if value.is_integer() else value


def extract_or_die(path, rows, anchor_idx, time_idx, first_line,
                   anchor_name, time_name):
    """返回 [(anchor, time, line_no)]。

    与 C++ 版保持一致：列数不足、锚点或时间无法解析时立即报错终止，
    不跳过坏行，便于排查数据源问题。
    """
    items = []
    for offset, row in enumerate(rows):
        line_no = first_line + offset
        raw_line = ",".join(row)

        def abort(reason):
            die("数据异常，已中止: %s 第 %d 行 %s\n  原始行: %s\n"
                "  （与 C++ 版行为一致，遇到异常数据立即终止，不做跳过；"
                "请排查数据源。）" % (path, line_no, reason, raw_line), code=1)

        if anchor_idx >= len(row) or time_idx >= len(row):
            abort("列数不足（本行只有 %d 列，需要至少 %d 列）"
                  % (len(row), max(anchor_idx, time_idx) + 1))

        anchor_raw = row[anchor_idx].strip()
        time_raw = row[time_idx].strip()
        anchor = parse_anchor(anchor_raw)
        if anchor is None:
            abort("锚点列 %r 无法解析: %r" % (anchor_name, anchor_raw))
        try:
            time_value = float(time_raw)
        except ValueError:
            abort("时间列 %r 无法解析: %r" % (time_name, time_raw))
        if not math.isfinite(time_value):
            abort("时间列 %r 不是有限数值: %r" % (time_name, time_raw))
        items.append((anchor, time_value, line_no))
    return items


def dedupe(items):
    """同一锚点只保留首次出现；返回 (dict, 被丢弃的重复行数)。"""
    mapping = {}
    duplicate_rows = 0
    for anchor, time_value, line_no in items:
        if anchor in mapping:
            duplicate_rows += 1
            continue
        mapping[anchor] = (time_value, line_no)
    return mapping, duplicate_rows


def print_preview(title, path, rows, header, idxs, limit):
    if limit <= 0 or not rows:
        return
    print("\n%s（%s，前 %d 行）:"
          % (title, os.path.basename(path), min(limit, len(rows))))
    print("  " + ", ".join(header[i] for i in idxs))
    for row in rows[:limit]:
        cells = [row[i].strip() if i < len(row) else "<缺失>" for i in idxs]
        print("  " + ", ".join(cells))


# --------------------------------------------------------------------------- #
# 统计输出
# --------------------------------------------------------------------------- #

def print_delay_stats(latencies, unit):
    values = sorted(latencies)
    n = len(values)
    mean = statistics.mean(values)
    median = statistics.median(values)
    std = statistics.stdev(values) if n >= 2 else 0.0
    ps = percentiles(values, (1, 5, 90, 95, 99))

    print("\n延时统计（单位: %s）:" % unit)
    print("  样本数     : %d" % n)
    print("  均值       : %.3f" % mean)
    print("  中位数     : %.3f" % median)
    print("  标准差     : %.3f" % std)
    print("  最小值     : %.3f" % values[0])
    print("  最大值     : %.3f" % values[-1])
    print("  P1 / P5    : %.3f / %.3f" % (ps[1], ps[5]))
    print("  P90/P95/P99: %.3f / %.3f / %.3f" % (ps[90], ps[95], ps[99]))

    negative = sum(1 for v in values if v < 0)
    if negative:
        print("  提示       : 有 %d 个负延时样本（输出时间早于输入时间），"
              "请检查锚点列或时钟。" % negative)


def print_histogram(latencies, bin_count, unit):
    if not latencies:
        return
    lo = min(latencies)
    hi = max(latencies)
    total = len(latencies)
    print("\n直方图（单位: %s，分桶数 %d）:" % (unit, bin_count))

    if hi == lo:
        print("  所有样本相同: %.3f %s（n=%d）" % (lo, unit, total))
        return

    width = (hi - lo) / bin_count
    counts = [0] * bin_count
    for value in latencies:
        idx = int((value - lo) / width)
        if idx >= bin_count:
            idx = bin_count - 1
        counts[idx] += 1

    max_count = max(counts)
    bar_max = 40
    for i, count in enumerate(counts):
        left = lo + i * width
        right = left + width
        bar = "#" * int(round(count / max_count * bar_max)) if max_count else ""
        print("  [%10.3f, %10.3f)  %6d  %5.1f%%  %s"
              % (left, right, count, 100.0 * count / total, bar))
    print("  注: 区间左闭右开，最后一桶包含最大值。")


# --------------------------------------------------------------------------- #
# 命令行
# --------------------------------------------------------------------------- #

def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="以 pts 为锚点，统计输入到输出的延时",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__)
    parser.add_argument("in_csv", metavar="IN.csv", help="输入侧 CSV（解码输入日志）")
    parser.add_argument("out_csv", metavar="OUT.csv", help="输出侧 CSV（解码输出日志）")
    parser.add_argument("--in_anchor_col", dest="in_anchor_col", default=None,
                        metavar="COL", help="输入文件的锚点列（列名或 0 基列号），默认自动检测 pts")
    parser.add_argument("--in_time_col", dest="in_time_col", default=None,
                        metavar="COL", help="输入文件的时间列（列名或 0 基列号），默认自动检测 time*")
    parser.add_argument("--out_anchor_col", dest="out_anchor_col", default=None,
                        metavar="COL", help="输出文件的锚点列（列名或 0 基列号），默认自动检测 pts")
    parser.add_argument("--out_time_col", dest="out_time_col", default=None,
                        metavar="COL", help="输出文件的时间列（列名或 0 基列号），默认自动检测 time*")
    return parser.parse_args(argv)


# --------------------------------------------------------------------------- #
# 主流程
# --------------------------------------------------------------------------- #

def main(argv=None):
    setup_console()
    args = parse_args(argv)
    max_examples = max(1, MAX_UNMATCHED_EXAMPLES)

    in_header, in_rows, in_first_line = read_table(args.in_csv)
    out_header, out_rows, out_first_line = read_table(args.out_csv)

    in_pts_idx, _ = choose_column(
        args.in_csv, "pts 锚点", "--in_anchor_col", in_header, args.in_anchor_col, detect_pts)
    in_time_idx, _ = choose_column(
        args.in_csv, "time", "--in_time_col", in_header, args.in_time_col, detect_time)
    out_pts_idx, _ = choose_column(
        args.out_csv, "pts 锚点", "--out_anchor_col", out_header, args.out_anchor_col, detect_pts)
    out_time_idx, _ = choose_column(
        args.out_csv, "time", "--out_time_col", out_header, args.out_time_col, detect_time)

    in_anchor_name = in_header[in_pts_idx]
    in_time_name = in_header[in_time_idx]
    out_anchor_name = out_header[out_pts_idx]
    out_time_name = out_header[out_time_idx]

    print_column_map(
        (in_anchor_name, in_pts_idx), (in_time_name, in_time_idx),
        (out_anchor_name, out_pts_idx), (out_time_name, out_time_idx))
    if in_anchor_name.strip().lower() != out_anchor_name.strip().lower():
        print("提示: 输入锚点列是 %r，输出锚点列是 %r，请确认两者语义一致。"
              % (in_anchor_name, out_anchor_name))

    # 时间单位必须能从表头识别（ms/us/ns），识别不出直接报错退出。
    in_scale = time_scale(in_time_name)
    if in_scale is None:
        die("无法从输入文件 %s 的时间列名 %r 识别时间单位（支持 ms/us/ns，如 time(ms)）。"
            % (args.in_csv, in_time_name))
    out_scale = time_scale(out_time_name)
    if out_scale is None:
        die("无法从输出文件 %s 的时间列名 %r 识别时间单位（支持 ms/us/ns，如 time(ms)）。"
            % (args.out_csv, out_time_name))

    sample_limit = max(0, PREVIEW_ROWS)
    print_preview("输入文件示例", args.in_csv, in_rows, in_header,
                  [in_pts_idx, in_time_idx], sample_limit)
    print_preview("输出文件示例", args.out_csv, out_rows, out_header,
                  [out_pts_idx, out_time_idx], sample_limit)

    in_items = extract_or_die(
        args.in_csv, in_rows, in_pts_idx, in_time_idx, in_first_line,
        in_anchor_name, in_time_name)
    out_items = extract_or_die(
        args.out_csv, out_rows, out_pts_idx, out_time_idx, out_first_line,
        out_anchor_name, out_time_name)

    in_map, in_dup = dedupe(in_items)
    out_map, out_dup = dedupe(out_items)

    common = [anchor for anchor in in_map if anchor in out_map]
    in_only = [anchor for anchor in in_map if anchor not in out_map]
    out_only = [anchor for anchor in out_map if anchor not in in_map]

    # 时间单位换算：输入/输出各自按表头识别出的单位换算到 ms（前面已校验可识别）。
    latencies = [out_map[a][0] * out_scale - in_map[a][0] * in_scale for a in common]

    print_histogram(latencies, max(1, HISTOGRAM_BINS), "ms")
    
    print("\n样本行统计:")
    print("  输入: 有效 %d 行，唯一锚点 %d 个，重复锚点 %d 行"
          % (len(in_items), len(in_map), in_dup))
    print("  输出: 有效 %d 行，唯一锚点 %d 个，重复锚点 %d 行"
          % (len(out_items), len(out_map), out_dup))
    print("  匹配: %d 个锚点" % len(common))
    print("  仅输入有: %d 个锚点%s"
          % (len(in_only), ("，例如 " + ", ".join(str(a) for a in in_only[:max_examples]))
             if in_only else ""))
    print("  仅输出有: %d 个锚点%s"
          % (len(out_only), ("，例如 " + ", ".join(str(a) for a in out_only[:max_examples]))
             if out_only else ""))

    if not latencies:
        die("没有匹配到任何锚点，无法统计延时。请检查两个文件是否使用同一锚点列。", code=1)

    print_delay_stats(latencies, "ms")

    return 0


if __name__ == "__main__":
    sys.exit(main())
