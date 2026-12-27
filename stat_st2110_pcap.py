
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ST 2110-20 PCAP 视频流分析工具

功能说明：
    1. 自动解析 PCAP 中的 ST 2110-20 (RFC 4175) 数据包。

使用限制：
    1. 假设抓包中只有一路 UDP 流，且其中只有一路 RTP 视频流。
    2. 根据 RTP Marker 位切分帧边界。如果存在乱序、Marker 丢失、
       Marker 错误或多个流交错，帧会被错误合并或拆分。脚本虽然会提示
       部分异常，但结果仍可能被当作正常帧输出。
    3. 扫描方式判断宽松。只要存在一个 F=1 的有效单元，就把整个视频
       判断为 Interlaced。单个异常包或错误解析可能改变全局判断。

"""

import argparse
import struct
from scapy.all import PcapReader, UDP


def seq32_diff(seq, base):
    """计算 seq 相对 base 的有符号差值，处理 32 位序列号回绕"""

    delta = (seq - base) & 0xFFFFFFFF

    if delta >= 0x80000000:
        delta -= 0x100000000

    return delta


def parse_rtp(data, index):
    """解析 RTP 固定头和 ST 2110-20 Payload Header"""

    if len(data) < 12:
        print(
            "ERROR: Packet #%s: UDP payload too short for RTP fixed header "
            "(got %d bytes, need 12)" % (index, len(data))
        )
        return None

    try:
        # "!BBHII" 格式说明：
        #   !  = 大端字节序（网络字节序）
        #   B  = 1字节无符号整数，共2个：b0(版本/P/X/CC字节), b1(M/PT字节)
        #   H  = 2字节无符号整数：seq16(RTP 序列号)
        #   I  = 4字节无符号整数，共2个：timestamp(RTP 时间戳), ssrc(同步源标识)
        # 合计 1+1+2+4+4 = 12 字节，即 RTP 固定头
        b0, b1, seq16, timestamp, ssrc = struct.unpack(
            "!BBHII", data[:12]
        )
    except struct.error as exc:
        print(
            "ERROR: Packet #%s: failed to unpack RTP fixed header: %s"
            % (index, exc)
        )
        return None

    version = (b0 >> 6) & 0x03
    padding = (b0 >> 5) & 0x01
    extension = (b0 >> 4) & 0x01
    cc = b0 & 0x0F

    marker = (b1 >> 7) & 0x01
    payload_type = b1 & 0x7F

    if version != 2:
        print(
            "ERROR: Packet #%s: invalid RTP version %d (expected 2)"
            % (index, version)
        )
        return None

    # 跳过 CSRC
    offset = 12 + cc * 4

    if len(data) < offset:
        print(
            "ERROR: Packet #%s: truncated CSRC list (got %d bytes, need %d)"
            % (index, len(data), offset)
        )
        return None

    # 跳过 RTP Extension
    if extension:
        if len(data) < offset + 4:
            print(
                "ERROR: Packet #%s: truncated RTP extension header "
                "(got %d bytes, need %d)"
                % (index, len(data), offset + 4)
            )
            return None

        # "!H" 格式说明：! = 大端字节序；H = 2字节无符号整数
        # 取 RTP 扩展头第 3~4 字节：扩展长度（单位：32bit 字）
        ext_len = struct.unpack(
            "!H", data[offset + 2:offset + 4]
        )[0]

        offset += 4 + ext_len * 4

        if len(data) < offset:
            print(
                "ERROR: Packet #%s: truncated RTP extension body "
                "(got %d bytes, need %d)"
                % (index, len(data), offset)
            )
            return None

    # 处理 RTP Padding
    payload_end = len(data)

    if padding:
        pad_len = data[-1]

        if pad_len == 0 or pad_len > payload_end - offset:
            print(
                "ERROR: Packet #%s: invalid RTP padding length %d "
                "(payload area %d bytes)"
                % (index, pad_len, payload_end - offset)
            )
            return None

        payload_end -= pad_len

    # RFC 4175 / ST 2110-20 Payload：
    #   2 字节扩展序列号（32 位序列号的高 16 位）
    #   + 1 个或多个 6 字节 SRD Header（Length + F/Row + C/Offset）
    #   + 所有 SRD 的行数据（长度为各 SRD Length 之和）
    # 所有 SRD Header 连续存放，C=1 表示后面还有下一个 SRD Header，
    # C=0 表示本包最后一个 SRD Header。
    if payload_end < offset + 8:
        print(
            "ERROR: Packet #%s: payload too short for RFC 4175 header "
            "(got %d bytes, need 8)"
            % (index, payload_end - offset)
        )
        return None

    try:
        # "!H" 格式说明：! = 大端字节序；H = 2字节无符号整数
        # 读取扩展序列号（32位序列号的高16位）
        ext_seq = struct.unpack(
            "!H", data[offset:offset + 2]
        )[0]
    except struct.error as exc:
        print(
            "ERROR: Packet #%s: failed to unpack RFC 4175 extended "
            "sequence number: %s" % (index, exc)
        )
        return None

    seq32 = (ext_seq << 16) | seq16

    pos = offset + 2
    srd_count = 0
    total_len = 0
    first_field = None
    first_srd = None
    row_numbers = []

    while True:

        if pos + 6 > payload_end:
            print(
                "ERROR: Packet #%s: truncated RFC 4175 SRD header #%d "
                "(got %d bytes, need 6)"
                % (index, srd_count + 1, payload_end - pos)
            )
            return None

        try:
            # "!HHH" 格式说明：! = 大端字节序；H = 2字节无符号整数，共3个
            # 合计 6 字节，即一个 SRD Header：
            #   H1 row_data_len = 本 SRD 行数据长度（字节）
            #   H2 row_word     = 最高位 F(场标志) + 低15位 Row Number
            #   H3 offset_word  = 最高位 C(连续标志) + 低15位 Row Offset
            srd_len, row_word, offset_word = struct.unpack(
                "!HHH", data[pos:pos + 6]
            )
        except struct.error as exc:
            print(
                "ERROR: Packet #%s: failed to unpack RFC 4175 SRD "
                "header #%d: %s" % (index, srd_count + 1, exc)
            )
            return None

        pos += 6
        srd_count += 1

        if srd_len == 0:
            print(
                "ERROR: Packet #%s: RFC 4175 SRD header #%d Length is 0"
                % (index, srd_count)
            )
            return None

        srd_f = (row_word >> 15) & 0x01
        srd_row = row_word & 0x7FFF
        srd_c = (offset_word >> 15) & 0x01
        srd_off = offset_word & 0x7FFF

        # 一个 RTP 包最多封装一帧或一场，所有 SRD 的 F 位应一致
        if first_field is None:
            first_field = srd_f
        elif srd_f != first_field:
            print(
                "ERROR: Packet #%s: RFC 4175 SRD header #%d has F=%d, "
                "expected F=%d (mixed F values in one packet)"
                % (index, srd_count, srd_f, first_field)
            )
            return None

        if first_srd is None:
            first_srd = {
                "row_number": srd_row,
                "c": srd_c,
                "row_offset": srd_off,
                "row_data_len": srd_len,
            }

        row_numbers.append(srd_row)
        total_len += srd_len

        # C=0 表示没有后续 SRD Header
        if srd_c == 0:
            break

    # 所有 SRD Length 之和应恰好等于 SRD Header 之后的剩余负载长度
    actual_len = payload_end - pos

    if total_len != actual_len:
        print(
            "ERROR: Packet #%s: RFC 4175 SRD Length sum mismatch: "
            "%d SRD(s) total Length=%d, actual payload after headers=%d "
            "(truncated or malformed)"
            % (index, srd_count, total_len, actual_len)
        )
        return None

    return {
        "version": version,
        "padding": padding,
        "extension": extension,
        "cc": cc,
        "marker": marker,
        "payload_type": payload_type,
        "seq16": seq16,
        "seq32": seq32,
        "timestamp": timestamp,
        "ssrc": ssrc,

        "f": first_field,
        "row_number": first_srd["row_number"],
        "row_numbers": row_numbers,
        "c": first_srd["c"],
        "row_offset": first_srd["row_offset"],
        "row_data_len": first_srd["row_data_len"],
        "payload_len": total_len,
    }


def print_packet_header(title, packet):

    info = packet["info"]

    print()
    print("[" + title + "]")
    print("PCAP Packet Index     :", packet["index"])

    print("\n[RTP Fixed Header]")
    print("Version               :", info["version"])
    print("Padding               :", info["padding"])
    print("Extension             :", info["extension"])
    print("CC                    :", info["cc"])
    print("Marker                :", info["marker"])
    print("Payload Type          :", info["payload_type"])
    print("Sequence Number (16)  :", info["seq16"])
    print("Sequence Number (32)  : {} (0x{:08X})".format(
        info["seq32"], info["seq32"]
    ))
    print("Timestamp             :", info["timestamp"])
    print("SSRC                  : 0x{:08X}".format(
        info["ssrc"]
    ))

    print("\n[ST 2110-20 Payload Header]")
    print("Extended Seq (high16) : 0x{:04X}".format(
        info["seq32"] >> 16
    ))
    print("Length                : {} bytes".format(
        info["row_data_len"]
    ))
    print("F (Field)             :", info["f"])
    print("Sample Row Number     :", info["row_number"])
    print("C                     :", info["c"])
    print("Sample Row Offset     :", info["row_offset"])
    print("Payload Data Length   : {} bytes".format(
        info["payload_len"]
    ))


def analyze_pcap(filename):

    # 按 RTP Marker 切分出的帧/场列表（捕获顺序）
    frames = []

    # 当前尚未遇到 Marker=1 的帧
    current_frame = None

    # 已结束的 Marker 帧计数，用于识别 PCAP 开头的第一帧
    marker_frame_count = 0

    # 全局 pcap_count 统计所有 PCAP 包，
    # 而帧内 pcap_count 实际只统计进入该帧的 UDP 包（RTP 包 + 解析失败的 UDP 包），并不包含非 UDP 的 PCAP 包；
    # 两者同名但口径不同
    pcap_count = 0
    rtp_count = 0

    # 已出现过的 RTP SSRC，用于检测多路流混入
    seen_ssrcs = set()

    print("Reading PCAP:", filename)

    # 逐包读取，不加载整个 PCAP
    with PcapReader(filename) as reader:

        for pkt in reader:
            pcap_count += 1

            if UDP not in pkt:
                continue

            info = parse_rtp(bytes(pkt[UDP].payload), pcap_count)

            if info is None:
                # 非 RTP：若当前帧已开始，仍计入该帧的 pcap_count
                if current_frame is not None:
                    current_frame["pcap_count"] += 1
                    current_frame["end_pcap_idx"] = pcap_count
                continue

            rtp_count += 1

            if info["ssrc"] not in seen_ssrcs:
                if seen_ssrcs:
                    print(
                        "ERROR: Packet #%d: new RTP SSRC 0x%08X detected "
                        "(previous: %s); sequence continuity checks may be "
                        "unreliable"
                        % (
                            pcap_count,
                            info["ssrc"],
                            ", ".join(
                                "0x%08X" % s for s in sorted(seen_ssrcs)
                            ),
                        )
                    )
                seen_ssrcs.add(info["ssrc"])

            # 只保留必要的包头信息，不保存 RTP Payload
            record = {
                "index": pcap_count,
                "info": info,
            }

            if current_frame is None:
                current_frame = {
                    "start_pcap_idx": pcap_count,
                    "end_pcap_idx": pcap_count,
                    "pcap_count": 0,
                    "rtp_count": 0,
                    "timestamps": set(),
                    "fields": set(),
                    "first": record,
                    "base_seq32": info["seq32"],
                    "min_rel": 0,
                    "max_rel": 0,
                    "min_seq32": info["seq32"],
                    "max_seq32": info["seq32"],
                    "seq32_set": set(),
                    "last_rel": None,
                    "out_of_order_count": 0,
                    "row_numbers": set(),
                    "min_row_number": info["row_number"],
                    "max_row_number": info["row_number"],
                }

            current_frame["pcap_count"] += 1
            current_frame["rtp_count"] += 1
            current_frame["end_pcap_idx"] = pcap_count
            current_frame["timestamps"].add(info["timestamp"])
            current_frame["fields"].add(info["f"])

            # 统计帧内 32 位扩展序列号的连续性与乱序情况
            # （相对首包 seq32 计算有符号偏移，以正确处理 32 位回绕）
            seq32 = info["seq32"]
            rel = seq32_diff(seq32, current_frame["base_seq32"])

            if rel < current_frame["min_rel"]:
                current_frame["min_rel"] = rel
                current_frame["min_seq32"] = seq32
                # 保留扩展序列号最小的包
                current_frame["first"] = record

            if rel > current_frame["max_rel"]:
                current_frame["max_rel"] = rel
                current_frame["max_seq32"] = seq32

            current_frame["seq32_set"].add(rel)

            if (
                current_frame["last_rel"] is not None
                and rel < current_frame["last_rel"]
            ):
                current_frame["out_of_order_count"] += 1

            current_frame["last_rel"] = rel

            # 统计帧内所有 SRD 的行号，用于行号连续性校验和隔行场配对
            for row_number in info["row_numbers"]:

                current_frame["row_numbers"].add(row_number)

                if row_number < current_frame["min_row_number"]:
                    current_frame["min_row_number"] = row_number

                if row_number > current_frame["max_row_number"]:
                    current_frame["max_row_number"] = row_number

            # Marker=1 表示一帧（隔行时为一场）结束
            if info["marker"] == 1:
                current_frame["marker_seq32"] = seq32
                current_frame["unique_seq_count"] = len(
                    current_frame.pop("seq32_set")
                )
                current_frame.pop("last_rel")
                row_numbers = current_frame.pop("row_numbers")
                current_frame["row_number_count"] = len(row_numbers)
                # 行号应从 0 连续到 max_row_number，缺失数包含前导缺失
                current_frame["row_missing_count"] = (
                    current_frame["max_row_number"] + 1 - len(row_numbers)
                )

                # PCAP 开头第一帧若行号不从 0 开始，说明抓包从帧中间开始，
                # 不视为完整帧，仅提示 INFO 并丢弃
                if (
                    marker_frame_count == 0
                    and current_frame["min_row_number"] != 0
                ):
                    print(
                        "INFO: Head of PCAP (%d rtp packets) NOT a complete "
                        "frame [pcap pkts #%d->#%d], row numbers start at %d "
                        "(expected 0)"
                        % (
                            current_frame["rtp_count"],
                            current_frame["start_pcap_idx"],
                            current_frame["end_pcap_idx"],
                            current_frame["min_row_number"],
                        )
                    )
                else:
                    frames.append(current_frame)

                marker_frame_count += 1
                current_frame = None

    # 抓包结束仍未遇到 Marker=1 的尾部数据，不是完整帧
    if current_frame is not None:
        print(
            "INFO: Tail of PCAP (%d rtp packets) NOT a complete frame [pcap pkts #%d->#%d], "
            "no RTP packet with Marker=1"
            % (
                current_frame["rtp_count"],
                current_frame["start_pcap_idx"],
                current_frame["end_pcap_idx"],
            )
        )

    if rtp_count == 0:
        print("No RTP packets found.")
        return

    # 检查每帧内部 RTP 序列号（32 位扩展序列号）连续性
    for frame in frames:

        span = frame["max_rel"] - frame["min_rel"] + 1
        missing = span - frame["unique_seq_count"]
        duplicates = frame["rtp_count"] - frame["unique_seq_count"]

        if missing > 0 or duplicates > 0:
            print(
                "ERROR: Frame [packets #%d-#%d]: RTP seq32 not continuous "
                "within frame: range [0x%08X..0x%08X] expects %d packets, "
                "rtp_count=%d, unique=%d (missing %d, duplicate %d) -- "
                "possible packet loss/duplication in network or capture"
                % (
                    frame["start_pcap_idx"],
                    frame["end_pcap_idx"],
                    frame["min_seq32"],
                    frame["max_seq32"],
                    span,
                    frame["rtp_count"],
                    frame["unique_seq_count"],
                    missing,
                    duplicates,
                )
            )

        if frame["out_of_order_count"] > 0:
            print(
                "WARNING: Frame [packets #%d-#%d]: %d RTP packet(s) out of "
                "order in capture -- Marker-based frame splitting may be wrong"
                % (
                    frame["start_pcap_idx"],
                    frame["end_pcap_idx"],
                    frame["out_of_order_count"],
                )
            )

        # 一帧/一场内所有 SRD 的行号应覆盖 0..max_row_number 且无空洞
        if frame["row_missing_count"] > 0:
            print(
                "WARNING: Frame [packets #%d-#%d]: row numbers do not cover "
                "0..%d without holes: got %d unique row(s) in range [%d..%d] "
                "(missing %d) -- possible packet loss or incomplete capture"
                % (
                    frame["start_pcap_idx"],
                    frame["end_pcap_idx"],
                    frame["max_row_number"],
                    frame["row_number_count"],
                    frame["min_row_number"],
                    frame["max_row_number"],
                    frame["row_missing_count"],
                )
            )

    # 检查相邻帧之间的 RTP 序列号连续性：
    # 下一帧的最小 seq32 应等于上一帧 Marker 包的 seq32 + 1（按 32 位回绕）
    for prev_frame, frame in zip(frames, frames[1:]):

        diff = seq32_diff(
            frame["min_seq32"], prev_frame["marker_seq32"]
        )

        if diff == 1:
            continue

        if diff == 0:
            detail = "duplicate/overlapping sequence number"
        elif diff > 0:
            detail = "missing %d sequence number(s)" % (diff - 1)
        else:
            detail = "sequence went backwards (out-of-order or source restart)"

        print(
            "ERROR: Between frames [packets #%d-#%d] and [packets #%d-#%d]: "
            "RTP seq32 not continuous after Marker: last=0x%08X, "
            "next=0x%08X (%s) -- possible lost packet(s)/frame(s), "
            "capture gap, out-of-order, or source restart"
            % (
                prev_frame["start_pcap_idx"],
                prev_frame["end_pcap_idx"],
                frame["start_pcap_idx"],
                frame["end_pcap_idx"],
                prev_frame["marker_seq32"],
                frame["min_seq32"],
                detail,
            )
        )

    # 整理 Marker 切分出的帧/场
    units = []

    for frame in frames:

        timestamps = frame["timestamps"]

        # 一帧内应只有一个 RTP Timestamp
        if len(timestamps) > 1:
            print(
                "ERROR: Frame [packets #%d-#%d]: multiple RTP timestamps "
                "in one frame: %s"
                % (
                    frame["start_pcap_idx"],
                    frame["end_pcap_idx"],
                    ", ".join(str(t) for t in sorted(timestamps)),
                )
            )
            continue

        fields = frame["fields"]

        # 一帧内应只有一个 F 值（逐行恒为 0，隔行每场单一 F）
        if len(fields) > 1:
            print(
                "ERROR: Frame [packets #%d-#%d]: mixed F values "
                "in one frame: %s"
                % (
                    frame["start_pcap_idx"],
                    frame["end_pcap_idx"],
                    ", ".join(str(v) for v in sorted(fields)),
                )
            )
            continue

        units.append({
            "timestamp": next(iter(timestamps)),
            "pcap_count": frame["pcap_count"],
            "rtp_count": frame["rtp_count"],
            "first": frame["first"],
            "field": next(iter(fields)),
            "min_row_number": frame["min_row_number"],
            "max_row_number": frame["max_row_number"],
        })

    # 按首包在 PCAP 中的位置排序
    units.sort(
        key=lambda u: u["first"]["index"]
    )

    # 自动识别扫描方式
    interlaced = any(
        u["field"] == 1 for u in units
    )

    print()
    print("=" * 90)
    print("PCAP:", filename)
    print("Total PCAP packets    :", pcap_count)
    print("Total RTP packets     :", rtp_count)
    print("Marker-defined frames :", len(frames))
    print("Video Scan Type       :",
          "Interlaced" if interlaced else "Progressive")
    print("=" * 90)

    # ========================================================
    # Progressive
    # ========================================================

    if not interlaced:

        frame_count = 0

        for unit in units:

            frame_count += 1

            print("\n" + "-" * 90)
            print("Frame [{}]".format(frame_count))
            print("RTP Timestamp         :", unit["timestamp"])
            print("RTP Packet Count      :", unit["rtp_count"])

            print_packet_header(
                "First RTP Packet",
                unit["first"]
            )

        print("\nTotal video frames    :", frame_count)
        return

    # ========================================================
    # Interlaced
    # ========================================================

    frame_count = 0
    pending_first_field = None
    incomplete_fields = []

    for unit in units:

        if unit["field"] == 0:

            if pending_first_field is not None:
                incomplete_fields.append(
                    pending_first_field
                )

            pending_first_field = unit

        else:  # F == 1

            if pending_first_field is None:
                incomplete_fields.append(unit)
                continue

            first_field = pending_first_field
            second_field = unit

            # 两个场的行号范围应一致，否则提示可能配对错误
            if (
                first_field["min_row_number"] != second_field["min_row_number"]
                or first_field["max_row_number"] != second_field["max_row_number"]
            ):
                print(
                    "WARNING: Frame [%d]: Field 0 rows [%d..%d] do not match "
                    "Field 1 rows [%d..%d] (timestamps %d / %d)"
                    % (
                        frame_count + 1,
                        first_field["min_row_number"],
                        first_field["max_row_number"],
                        second_field["min_row_number"],
                        second_field["max_row_number"],
                        first_field["timestamp"],
                        second_field["timestamp"],
                    )
                )

            frame_count += 1

            print("\n" + "=" * 90)
            print("Frame [{}]".format(frame_count))

            print("Field 0 Timestamp     :", first_field["timestamp"])
            print("Field 1 Timestamp     :", second_field["timestamp"])

            print("Field 0 Packet Count  :", first_field["rtp_count"])
            print("Field 1 Packet Count  :", second_field["rtp_count"])

            print_packet_header(
                "First RTP Packet - Field 0",
                first_field["first"]
            )

            print_packet_header(
                "First RTP Packet - Field 1",
                second_field["first"]
            )

            pending_first_field = None

    if pending_first_field is not None:
        incomplete_fields.append(pending_first_field)

    print("\n" + "=" * 90)
    print("Interlaced Video Summary")
    print("=" * 90)
    print("Total marker frames   :", len(frames))
    print("Complete video frames  :", frame_count)
    print("Incomplete fields      :", len(incomplete_fields))

    for field in incomplete_fields:
        print("  F={}, Timestamp={}".format(
            field["field"],
            field["timestamp"]
        ))


def main():

    parser = argparse.ArgumentParser(
        description="ST 2110-20 PCAP Analyzer"
    )

    parser.add_argument(
        "-i", "--input",
        required=True,
        help="Input PCAP file"
    )

    args = parser.parse_args()

    analyze_pcap(args.input)


if __name__ == "__main__":
    main()
