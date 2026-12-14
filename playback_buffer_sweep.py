# -*- coding: utf-8 -*-
"""
缓冲区容量扫描与上溢/下溢量化工具。

用法：
    python playback_buffer_sweep.py <filename>

输入：一路采集帧的 CSV（dts、arrive_ms 列号可配置，dts 为 90kHz 时钟）。
处理：模拟"固定容量抖动缓冲区 + 固定消费节拍"的播放器，并扫描不同缓冲容量，
      量化上溢丢内容、下溢卡顿、回收站丢帧的时长与频次。
输出：控制台扫描表 + 结论区；逐事件日志写入 <输入文件名>_detail.log。

设计说明见同目录 readme.md。
"""

import argparse
import csv
import os
import stat
import sys
from dataclasses import dataclass


# ============================================================
# 控制台着色（仅在终端且支持 ANSI 时启用）
# ============================================================
_ANSI_INIT_DONE = False
_ANSI_OK = False


def _enable_ansi_on_windows():
    """尝试为 Windows 控制台打开 VT 处理；非 Windows 直接视为支持。"""
    global _ANSI_INIT_DONE, _ANSI_OK
    if os.name != 'nt':
        return True
    if _ANSI_INIT_DONE:
        return _ANSI_OK
    _ANSI_INIT_DONE = True
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        # STD_OUTPUT_HANDLE=-11, STD_ERROR_HANDLE=-12
        for handle_id in (-11, -12):
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
                _ANSI_OK = True
    except Exception:
        _ANSI_OK = False
    return _ANSI_OK


def supports_color():
    """终端且未禁用颜色时返回 True。"""
    if os.environ.get('NO_COLOR') is not None:
        return False
    if os.environ.get('TERM') == 'dumb':
        return False
    force = os.environ.get('FORCE_COLOR')
    if force is not None and force != '0':
        return True

    try:
        if sys.stdout.isatty():
            if os.name == 'nt':
                # Git Bash / MinTTY 自带 ANSI 支持，不依赖 Windows 控制台 VT 开关
                if os.environ.get('MSYSTEM'):
                    return True
                return _enable_ansi_on_windows()
            return True
    except Exception:
        return False

    # Git Bash 下原生 Windows Python 的 stdout 可能是管道而非 TTY：
    # 只要不是被重定向到普通文件，就按终端处理
    if os.name == 'nt' and os.environ.get('MSYSTEM'):
        try:
            if not stat.S_ISREG(os.fstat(sys.stdout.fileno()).st_mode):
                return True
        except Exception:
            pass
    return False


def colorize(text, code):
    if not supports_color():
        return text
    return '\033[{}m{}\033[0m'.format(code, text)


def warn_text(text):
    return colorize(text, '1;33')  # 粗体黄色


def info_text(text):
    return colorize(text, '36')    # 青色


# ============================================================
# 数据结构
# ============================================================
@dataclass
class Frame:
    """一帧：dts/dur_dts 为 90kHz 时钟，arrive_ms 为墙钟毫秒。"""

    dts: int = 0
    dur_dts: int = 0
    arrive_ms: int = 0

    def copy(self):
        return Frame(self.dts, self.dur_dts, self.arrive_ms)


@dataclass
class SimResult:
    """单档仿真的完整结果。"""

    buffer_ms: float = 0.0
    init_ms: float = 0.0
    media_ms: float = 0.0
    out_ms: float = 0.0
    out_real_ms: float = 0.0
    content_loss_ms: float = 0.0
    content_loss_ratio: float = 0.0
    drop_ms: float = 0.0
    drop_ratio: float = 0.0
    drop_episodes: int = 0
    max_drop_ms: float = 0.0
    stall_ms: float = 0.0
    stall_ratio: float = 0.0
    stall_episodes: int = 0
    max_stall_ms: float = 0.0
    recycle_stall_ms: float = 0.0
    recycle_stall_episodes: int = 0
    recycle_other_ms: float = 0.0
    recycle_other_episodes: int = 0
    peak_occ_ms: float = 0.0
    mean_occ_ms: float = 0.0
    accounting_ok: bool = True
    accounting_delta_ms: float = 0.0
    status: str = ''

    @property
    def ok(self):
        return self.status == 'ok'

    @classmethod
    def empty(cls, buffer_ms, init_ms, status):
        return cls(buffer_ms=buffer_ms, init_ms=init_ms, status=status)


# ============================================================
# 帧序列工具
# ============================================================
def clone_frames(frames):
    """复制帧序列，避免扫描各档之间互相污染。"""
    return [frame.copy() for frame in frames]


def total_dur_dts(frames):
    return sum(frame.dur_dts for frame in frames)


def relay_frames_contiguous(frames, end_dts):
    """
    把初始缓冲帧的 dts 按 dur_dts 连续重排，并锚定到 end_dts。

    end_dts 是初始缓冲之后的下一帧的原始 dts：保持它不变，向前倒推，
    使最后一帧的结束时间恰好等于 end_dts。这样初始缓冲与后续入缓冲
    在时间轴上无缝衔接，不会在第一帧后出现强制跳变。

    采集数据的 dts 间隔常有抖动（例如 3528/3672 交替、平均 3600），
    仿真以"内容时长"为时间轴，因此重排只改变初始缓冲内部的 dts 间距。
    """
    cursor = end_dts
    for frame in reversed(frames):
        cursor -= frame.dur_dts
        frame.dts = cursor


def pop_front_frame(frames):
    """弹出一整帧。帧不可拆分，每次严格弹出队首的一帧。"""
    if not frames:
        sys.exit('param error: cannot pop: empty list')
    return frames.pop(0)


def find_init_frame_count(frames, init_buf_ms):
    """返回凑够 init_buf_ms 所需的整帧数；-1 表示帧数不足。"""
    total = len(frames)
    if total <= 0:
        return -1
    if init_buf_ms <= 0:
        return 0
    sum_dur_dts = 0
    for i in range(total):
        sum_dur_dts += frames[i].dur_dts
        if sum_dur_dts / 90.0 >= init_buf_ms:
            return i + 1
    return -1


# ============================================================
# 指标统计
# ============================================================
class SimMetrics:
    """累计各类异常事件的时长、段数与单段最长值。"""

    def __init__(self):
        # 上溢：丢弃的内容
        self.drop_ms = 0.0
        self.drop_episodes = 0
        self.max_drop_ms = 0.0
        self._drop_run_ms = 0.0
        self._in_drop = False

        # 下溢：卡顿时长
        self.stall_ms = 0.0
        self.stall_episodes = 0
        self.max_stall_ms = 0.0
        self._stall_run_ms = 0.0
        self._in_stall = False

        # 回收站：分"下溢追赶期"与"其他（源时间戳回退）"两类
        self.recycle_stall_ms = 0.0
        self.recycle_stall_episodes = 0
        self.recycle_other_ms = 0.0
        self.recycle_other_episodes = 0
        self._recycle_cat = None

    def record_drop(self, ms):
        self.drop_ms += ms
        if not self._in_drop:
            self.drop_episodes += 1
            self._drop_run_ms = 0.0
            self._in_drop = True
        self._drop_run_ms += ms
        if self._drop_run_ms > self.max_drop_ms:
            self.max_drop_ms = self._drop_run_ms

    def record_stall(self, ms):
        self.stall_ms += ms
        if not self._in_stall:
            self.stall_episodes += 1
            self._stall_run_ms = 0.0
            self._in_stall = True
        self._stall_run_ms += ms
        if self._stall_run_ms > self.max_stall_ms:
            self.max_stall_ms = self._stall_run_ms

    def record_consume(self):
        # 成功消费一拍，卡顿段结束
        self._in_stall = False
        self._stall_run_ms = 0.0

    def record_recycle(self, ms, is_stall_assoc):
        cat = 'stall' if is_stall_assoc else 'other'
        if self._recycle_cat != cat:
            self._recycle_cat = cat
            if cat == 'stall':
                self.recycle_stall_episodes += 1
            else:
                self.recycle_other_episodes += 1
        if cat == 'stall':
            self.recycle_stall_ms += ms
        else:
            self.recycle_other_ms += ms

    def end_produce(self, dropped, recycled):
        """结束一次生产事件：没有丢弃则关闭上溢段；没有回收则关闭回收段。"""
        if not dropped:
            self._in_drop = False
            self._drop_run_ms = 0.0
        if not recycled:
            self._recycle_cat = None


# ============================================================
# 输入
# ============================================================
@dataclass
class Config:
    """运行配置。消费节拍由帧时长推导，二者不再分开配置。"""

    media_type: str = 'video'
    dts_col: int = 0
    arrive_ms_col: int = 2
    dur_dts: int = 3600
    buffer_min_ms: int = 480
    buffer_max_ms: int = 3000
    buffer_step_ms: int = 120
    target_stall_ratio: float = 0.0
    target_loss_ratio: float = 0.0

    @property
    def consume_interval_ms(self):
        """一帧即一拍：消费节拍 = 帧时长。"""
        return self.dur_dts / 90.0

    def validate(self):
        if self.media_type not in ('video', 'audio'):
            sys.exit('invalid media type: {}'.format(self.media_type))
        if self.dur_dts <= 0:
            sys.exit('param error: dur_dts must be > 0')
        if (self.buffer_min_ms <= 0 or self.buffer_max_ms < self.buffer_min_ms
                or self.buffer_step_ms <= 0):
            sys.exit('param error: invalid buffer range')


def read_input_frames(filename, dts_col, arrive_ms_col):
    """读取 CSV；打印所取两列的实际表头，供用户核对列号。"""
    if not os.path.isfile(filename):
        sys.exit('input file not found: {}'.format(filename))

    frames = []
    with open(filename, newline='') as csvfile:
        reader = csv.reader(csvfile)
        try:
            header = next(reader)
        except StopIteration:
            sys.exit('empty csv file: {}'.format(filename))

        if (dts_col < 0 or arrive_ms_col < 0
                or dts_col >= len(header) or arrive_ms_col >= len(header)):
            sys.exit('column index out of range: dts_col={}, arrive_ms_col={}, header has {} columns'
                     .format(dts_col, arrive_ms_col, len(header)))

        print("CSV 列核对: dts -> 第 {} 列表头 {!r}; arrive_ms -> 第 {} 列表头 {!r}"
              .format(dts_col, header[dts_col], arrive_ms_col, header[arrive_ms_col]))

        line_no = 1
        for row in reader:
            line_no += 1
            if not row:
                continue
            try:
                dts = int(row[dts_col])
                arrive_ms = int(row[arrive_ms_col])
            except (IndexError, ValueError):
                sys.exit('bad csv row at line {}: {}'.format(line_no, row))
            frames.append(Frame(dts, -1, arrive_ms))
    return frames


def load_frames(filename, config):
    """读入并设置每帧时长。音视频一视同仁，帧不可拆分。"""
    frames = read_input_frames(filename, config.dts_col, config.arrive_ms_col)
    if len(frames) <= 1:
        print('in frames too less to analyze')
        quit(-1)

    for frame in frames:
        frame.dur_dts = config.dur_dts

    print('{}: 帧数={}'.format(config.media_type, len(frames)))
    return frames


def check_dts_interval(frames, dur_dts):
    """数据 dts 间隔与 dur_dts 不一致时告警（不中断）。"""
    if len(frames) <= 1:
        return
    deltas = sorted(frames[i].dts - frames[i - 1].dts for i in range(1, len(frames)))
    mid = len(deltas) // 2
    median_delta = deltas[mid] if len(deltas) % 2 == 1 else (deltas[mid - 1] + deltas[mid]) / 2.0
    if abs(median_delta - dur_dts) > 1:
        print(warn_text('[WARN] 数据 dts 间隔中位数 {:.1f} ticks ({:.2f} ms) 与 dur_dts={} ticks ({:.2f} ms) 不一致；'
                        '请按实际帧率设置 dur_dts（消费节拍 = dur_dts / 90），否则结果失真'
                        .format(median_delta, median_delta / 90.0, dur_dts, dur_dts / 90.0)))


# ============================================================
# 逐事件日志
# ============================================================
class DetailLog:
    """把逐事件日志写入文件；path=None 时为静默模式。"""

    def __init__(self, path=None):
        self._file = open(path, 'w', encoding='utf-8') if path else None

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        if self._file is not None:
            self._file.close()

    def line(self, text):
        if self._file is not None:
            print(text, file=self._file)

    def header(self, text):
        self.line('# ' + text)

    def tier(self, buffer_ms, init_ms):
        self.line('')
        self.line('===== buffer={} ms, init={} ms ====='.format(buffer_ms, init_ms))


# ============================================================
# 单档仿真
# ============================================================
class Simulator:
    """对一份帧序列模拟一次"生产-消费"过程。"""

    def __init__(self, consume_interval_ms, buffer_ms, init_buf_ms, log):
        self.consume_ms = consume_interval_ms
        self.consume_dts = int(round(consume_interval_ms * 90))
        self.buffer_ms = buffer_ms
        self.init_ms = init_buf_ms
        self.cap_dts = int(round(buffer_ms * 90))
        self.log = log

        self.frames = []
        self.total_frames = 0
        self.produce_index = 0
        self.buffered = []
        self.buffered_dur_dts = 0
        self.next_in = 0
        self.next_out = 0
        self.next_consume_time = 0
        self.metrics = SimMetrics()
        self.recovering = False
        self.out_ticks = 0
        self.out_real_ms = 0.0
        self.peak_occ_dts = 0
        self.mean_occ_accum = 0.0
        self.last_t = 0
        self.curtime = 0
        self.actual_init_ms = 0.0
        self.media_dts = 0

    def run(self, frames):
        """执行仿真并返回 SimResult。frames 会被原地修改，调用方应传深拷贝。"""
        self.frames = frames
        self.total_frames = len(frames)
        if self.total_frames <= 0 or self.consume_dts <= 0:
            return SimResult.empty(self.buffer_ms, self.init_ms, 'invalid_params')
        self.media_dts = total_dur_dts(frames)

        status = self._prepare()
        if status != 'ok':
            return SimResult.empty(self.buffer_ms, self.init_ms, status)

        self._first_consume()
        while True:
            if self._can_produce():
                self._produce_one()
            elif self._consume_tick():
                break
        return self._build_result()

    # -------- 初始缓冲 --------
    def _prepare(self):
        init_num = find_init_frame_count(self.frames, self.init_ms)
        if init_num < 0 or init_num >= self.total_frames:
            self.log.line('need buffer all elements to satisfy init buffer requirement: {} ms'
                          .format(self.init_ms))
            return 'na_init_too_large'

        self.buffered = self.frames[:init_num]
        self.produce_index = init_num

        # 以初始缓冲之后的下一帧为锚点向前倒推重排，保证无缝衔接
        relay_frames_contiguous(self.buffered, self.frames[init_num].dts)
        self.log.line('init buffer finished, totol {} ms'
                      .format(total_dur_dts(self.buffered) / 90.0))

        if not self.buffered:
            return 'na_init_too_small'

        self.curtime = self.buffered[-1].arrive_ms
        self.buffered_dur_dts = total_dur_dts(self.buffered)
        self.actual_init_ms = self.buffered_dur_dts / 90.0
        self.next_in = self.buffered[-1].dts + self.buffered[-1].dur_dts
        if self.buffered_dur_dts < self.consume_dts:
            return 'na_init_too_small'
        return 'ok'

    def _first_consume(self):
        frame = pop_front_frame(self.buffered)
        self.buffered_dur_dts -= frame.dur_dts
        self.next_out = frame.dts + frame.dur_dts
        self.next_consume_time = self.curtime + self.consume_ms
        self.out_ticks = 1
        self.out_real_ms = frame.dur_dts / 90.0
        self.peak_occ_dts = self.buffered_dur_dts + self.consume_dts  # 首次消费前的占用
        self.mean_occ_accum = 0.0
        self.last_t = self.curtime
        self.recovering = False

    # -------- 主循环 --------
    def _can_produce(self):
        return (self.produce_index < self.total_frames
                and self.frames[self.produce_index].arrive_ms <= self.next_consume_time)

    def _produce_one(self):
        frame = self.frames[self.produce_index]
        self._advance_to(frame.arrive_ms)

        # 之前下溢了：把期望入时间戳拉到期望出时间戳，进入追赶期
        if self.next_in < self.next_out:
            self.next_in = self.next_out
            self.recovering = True

        if self._drop_for_overflow(frame):
            return
        if self._recycle_if_late(frame):
            return
        self._append(frame)

    def _drop_for_overflow(self, frame):
        """上溢：帧不可拆分，超容量整帧丢弃。"""
        if self.buffered_dur_dts + frame.dur_dts <= self.cap_dts:
            return False
        self.metrics.record_drop(frame.dur_dts / 90.0)
        self.log.line('overflow, drop whole cur frame({} ms), dts={}'
                      .format(frame.dur_dts / 90.0, frame.dts))
        self.produce_index += 1
        self.metrics.end_produce(dropped=True, recycled=False)
        return True

    def _recycle_if_late(self, frame):
        """时间戳回退：帧不可拆分，整帧丢进回收站。"""
        if frame.dts >= self.next_in:
            return False
        self.metrics.record_recycle(frame.dur_dts / 90.0, self.recovering)
        self.log.line('move the whole input frame to recycle bin: dts={} < expected dts={}'
                      .format(frame.dts, self.next_in))
        self.produce_index += 1
        self.metrics.end_produce(dropped=False, recycled=True)
        return True

    def _append(self, frame):
        frame.dts = self.next_in
        self.buffered.append(frame)
        self.buffered_dur_dts += frame.dur_dts
        self.next_in = frame.dts + frame.dur_dts
        self.produce_index += 1
        self.recovering = False
        if self.buffered_dur_dts > self.peak_occ_dts:
            self.peak_occ_dts = self.buffered_dur_dts
        self.metrics.end_produce(dropped=False, recycled=False)

    def _consume_tick(self):
        """消费一拍；返回 True 表示输入耗尽、仿真结束。"""
        self._advance_to(self.next_consume_time)

        if self.buffered_dur_dts < self.consume_dts:
            if self.produce_index >= self.total_frames:
                self.log.line('finish produce-consume process')
                return True

            # 下溢：帧不可拆分，缓冲内容只能是 0 或 ≥ 一帧
            if self.buffered_dur_dts != 0:
                sys.exit('abnormal buffer state, dur dts=%d' % self.buffered_dur_dts)
            self.metrics.record_stall(self.consume_ms)
            self.log.line('underflow, fill {} ms frame, dts={}'
                          .format(self.consume_ms, self.next_out))
            self.next_out += self.consume_dts
            self.next_consume_time += self.consume_ms
            return False

        frame = pop_front_frame(self.buffered)
        self.buffered_dur_dts -= frame.dur_dts
        if frame.dts != self.next_out:
            print('unexpected dts to output: dts={}, expected={}'
                  .format(frame.dts, self.next_out))
            quit(-1)
        self.next_out = frame.dts + frame.dur_dts
        self.out_real_ms += frame.dur_dts / 90.0
        self.out_ticks += 1
        self.metrics.record_consume()
        self.next_consume_time += self.consume_ms
        return False

    def _advance_to(self, t):
        """把当前占用按墙钟积分到时刻 t（事件发生前）。"""
        if t > self.last_t:
            self.mean_occ_accum += self.buffered_dur_dts * (t - self.last_t)
            self.last_t = t

    # -------- 结果 --------
    def _build_result(self):
        media_ms = self.media_dts / 90.0
        metrics = self.metrics
        content_loss_ms = metrics.drop_ms + metrics.recycle_stall_ms + metrics.recycle_other_ms
        out_ms = self.out_ticks * self.consume_ms
        expected_real_ms = media_ms - content_loss_ms
        accounting_delta_ms = self.out_real_ms - expected_real_ms
        mean_occ_ms = (self.mean_occ_accum / 90.0 / (self.last_t - self.curtime)
                       if self.last_t > self.curtime else 0.0)

        def ratio(value):
            return (value / media_ms) if media_ms > 0 else 0.0

        return SimResult(
            buffer_ms=self.buffer_ms,
            init_ms=self.actual_init_ms,
            media_ms=media_ms,
            out_ms=out_ms,
            out_real_ms=self.out_real_ms,
            content_loss_ms=content_loss_ms,
            content_loss_ratio=ratio(content_loss_ms),
            drop_ms=metrics.drop_ms,
            drop_ratio=ratio(metrics.drop_ms),
            drop_episodes=metrics.drop_episodes,
            max_drop_ms=metrics.max_drop_ms,
            stall_ms=metrics.stall_ms,
            stall_ratio=ratio(metrics.stall_ms),
            stall_episodes=metrics.stall_episodes,
            max_stall_ms=metrics.max_stall_ms,
            recycle_stall_ms=metrics.recycle_stall_ms,
            recycle_stall_episodes=metrics.recycle_stall_episodes,
            recycle_other_ms=metrics.recycle_other_ms,
            recycle_other_episodes=metrics.recycle_other_episodes,
            peak_occ_ms=self.peak_occ_dts / 90.0,
            mean_occ_ms=mean_occ_ms,
            accounting_ok=abs(accounting_delta_ms) <= max(self.consume_ms, 1e-6),
            accounting_delta_ms=accounting_delta_ms,
            status='ok',
        )


# ============================================================
# 容量扫描
# ============================================================
class Sweeper:
    """按 buffer_min/max/step 逐档仿真。"""

    def __init__(self, config, log):
        self.config = config
        self.log = log

    def run(self, frames):
        rows = []
        i = 0
        while True:
            buffer_ms = self.config.buffer_min_ms + i * self.config.buffer_step_ms
            if buffer_ms > self.config.buffer_max_ms + 1e-9:
                break
            i += 1

            init_ms = buffer_ms / 2
            self.log.tier(buffer_ms, init_ms)
            simulator = Simulator(self.config.consume_interval_ms, buffer_ms, init_ms, self.log)
            row = simulator.run(clone_frames(frames))
            if not row.ok:
                self.log.line('status: {}'.format(row.status))
            rows.append(row)
        return rows


# ============================================================
# 控制台输出
# ============================================================
TABLE_HEADERS = ['buffer', 'init', 'drop_ms', 'drop%', 'd_ep', 'max_drop',
                 'stall_ms', 'stall%', 's_ep', 'max_stall',
                 'rc_stall', 'rc_other', 'peak', 'mean', 'status']
TABLE_WIDTHS = [9, 6, 9, 7, 5, 9, 9, 7, 5, 9, 9, 9, 7, 7, 20]


def format_table_row(row):
    if not row.ok:
        values = [row.buffer_ms, round(row.init_ms)] + ['-'] * 12 + [row.status]
    else:
        values = [
            row.buffer_ms,
            round(row.init_ms),
            '{:.1f}'.format(row.drop_ms),
            '{:.3f}'.format(row.drop_ratio * 100),
            row.drop_episodes,
            '{:.1f}'.format(row.max_drop_ms),
            '{:.1f}'.format(row.stall_ms),
            '{:.3f}'.format(row.stall_ratio * 100),
            row.stall_episodes,
            '{:.1f}'.format(row.max_stall_ms),
            '{:.1f}'.format(row.recycle_stall_ms),
            '{:.1f}'.format(row.recycle_other_ms),
            '{:.1f}'.format(row.peak_occ_ms),
            '{:.1f}'.format(row.mean_occ_ms),
            row.status,
        ]
    return ' '.join('{:<{}}'.format(str(v), w) for v, w in zip(values, TABLE_WIDTHS))


class Reporter:
    """打印扫描表与结论。"""

    def __init__(self, config):
        self.config = config

    def report(self, rows):
        self._print_table(rows)
        self._print_conclusion(rows)

    def _print_table(self, rows):
        header_line = ' '.join('{:<{}}'.format(h, w)
                               for h, w in zip(TABLE_HEADERS, TABLE_WIDTHS))
        print()
        print('==================== 扫描结果 ====================')
        print(header_line)
        print('-' * len(header_line))
        for row in rows:
            print(format_table_row(row))

    def _print_conclusion(self, rows):
        ok_rows = [row for row in rows if row.ok]

        print()
        print('==================== 结论 ====================')
        print('扫描档位数: {}, 有效档位: {}'.format(len(rows), len(ok_rows)))

        def first_match(pred):
            for row in ok_rows:
                if pred(row):
                    return row
            return None

        knee_drop = first_match(lambda r: r.drop_ms <= 1e-9)
        knee_stall = first_match(
            lambda r: r.stall_ratio <= self.config.target_stall_ratio + 1e-12)
        knee_loss = first_match(
            lambda r: r.content_loss_ratio <= self.config.target_loss_ratio + 1e-12)

        if knee_drop is not None:
            print('零上溢（内容丢弃=0）的最小容量: {} ms'.format(knee_drop.buffer_ms))
        else:
            print('扫描范围内未达到零上溢（可能已饱和，或存在超过容量的突发到达）')

        if self.config.target_stall_ratio > 0:
            desc = '卡顿占比 <= {:.3f}%'.format(self.config.target_stall_ratio * 100)
        else:
            desc = '零卡顿'
        if knee_stall is not None:
            print('满足"{}"的最小容量: {} ms'.format(desc, knee_stall.buffer_ms))
        else:
            print('扫描范围内未达到"{}"'.format(desc))

        if self.config.target_loss_ratio > 0:
            desc = '内容损失占比 <= {:.3f}%'.format(self.config.target_loss_ratio * 100)
        else:
            desc = '零内容损失'
        if knee_loss is not None:
            print('满足"{}"的最小容量: {} ms'.format(desc, knee_loss.buffer_ms))
        else:
            print('扫描范围内未达到"{}"'.format(desc))

        na_rows = [row for row in rows if not row.ok]
        if na_rows:
            print(warn_text('[WARN] {} 个档位未完成仿真: {}'.format(
                len(na_rows),
                ', '.join('{}ms({})'.format(r.buffer_ms, r.status) for r in na_rows))))

        bad_accounting = [row for row in ok_rows if not row.accounting_ok]
        if bad_accounting:
            print(warn_text('[WARN] {} 个档位内容守恒校验失败: {}'.format(
                len(bad_accounting),
                ', '.join('{}ms(delta={:.1f})'.format(r.buffer_ms, r.accounting_delta_ms)
                          for r in bad_accounting))))

        recycle_other_rows = [row for row in ok_rows if row.recycle_other_ms > 1e-9]
        if recycle_other_rows:
            print(info_text('[提示] 检测到非追赶期回收（源时间戳回退/乱序）：{} 个档位，'
                            '例如 {} ms 档丢 {} ms'
                            .format(len(recycle_other_rows),
                                    recycle_other_rows[0].buffer_ms,
                                    round(recycle_other_rows[0].recycle_other_ms, 1))))


# ============================================================
# 入口
# ============================================================
def parse_args(argv=None):
    """解析命令行参数：filename 为必填位置参数。"""
    parser = argparse.ArgumentParser(
        description='缓冲区容量扫描与上溢/下溢量化工具：'
                    'python playback_buffer_sweep.py <filename>')
    parser.add_argument('filename', help='输入采集 CSV 文件路径')
    return parser.parse_args(argv)


def main(argv=None):
    filename = parse_args(argv).filename

    # ==================== 用户配置区（按需修改） ====================
    config = Config(
        media_type='video',        # 'video' / 'audio'（同等处理，帧不可拆分）
        dts_col=1,                 # dts 所在列号（从 0 开始）
        arrive_ms_col=4,           # arrive_ms 所在列号（从 0 开始）
        dur_dts=3600,              # 每帧时长（90kHz），40 ms；消费节拍 = dur_dts / 90
        buffer_min_ms=480,         # 扫描下界
        buffer_max_ms=3000,        # 扫描上界
        buffer_step_ms=120,        # 扫描步长
        target_stall_ratio=0.0,    # 结论区"可接受卡顿占比"
        target_loss_ratio=0.0,     # 结论区"可接受内容损失占比"
    )
    # ===============================================================

    config.validate()
    frames = load_frames(filename, config)
    check_dts_interval(frames, config.dur_dts)

    media_ms = total_dur_dts(frames) / 90.0
    print('消费节拍={} ms, 媒体总长={:.1f} ms, 扫描范围 {}~{} ms, 步长 {} ms'
          .format(config.consume_interval_ms, media_ms,
                  config.buffer_min_ms, config.buffer_max_ms, config.buffer_step_ms))

    log_path = os.path.splitext(os.path.abspath(filename))[0] + '_detail.log'
    print('逐事件日志: {}'.format(log_path))
    with DetailLog(log_path) as log:
        log.header('input: {}'.format(filename))
        log.header('media_type={}, dur_dts={}, consume_interval_ms={:.4f}'.format(
            config.media_type, config.dur_dts, config.consume_interval_ms))
        log.header('buffer range: {}~{} ms, step {} ms'.format(
            config.buffer_min_ms, config.buffer_max_ms, config.buffer_step_ms))

        rows = Sweeper(config, log).run(frames)

    Reporter(config).report(rows)
    print('逐事件日志已写入: {}'.format(log_path))


if __name__ == '__main__':
    main()
