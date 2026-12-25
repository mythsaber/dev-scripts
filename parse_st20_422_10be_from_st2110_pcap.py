#!/usr/bin/env python3
"""Extract packed 422_10be from a single ST 2110-20 Ethernet/IPv4 PCAP."""
import argparse
import struct
import sys
from pathlib import Path


"""ST2110视频封装：
单个 Sample Row Data（SRD） 只能封装同一行的像素数据，不能跨越图像行边界。
RTP包头的M位为1标识视频帧的结束，据此切分视频帧
一个UDP包只封装一个RTP包
一个rtp包最多只能封装一帧或一场，因此同一个RTP包内的所有SRD的F位一致
C=0 仅表示当前SRD Header 后面没有其他 SRD Header，即本SRD是当前RTP包的最后一个SRD
一个RTP包内所有 Length of SRD字段之和，即payload部分的总长度
"""


"""从 PCAP 流中逐个产出通过长度检查的 UDP 包。

返回（yield）二元组 (address, payload)：
    - address：12 字节流标识，依次为 IPv4 源地址(4B)、目的地址(4B)、
                UDP 源端口(2B)、目的端口(2B)
    - payload：UDP 负载，按 UDP 头中的 length 字段截取（已去掉 8 字节 UDP 头）
"""
def udp_packets(src):
    # PCAP Global Header（24 字节）。
    header = src.read(24)
    if len(header) != 24:
        raise ValueError("PCAP 文件头不完整")
    # Magic Number 指示字节序，以及时间戳单位（微妙\纳秒）。
    magic = header[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian = ">"
    else:
        raise ValueError("无法识别的 PCAP 文件格式")

    # Global Header 的 链路层类型（network）字段位于偏移 20，长度为 4 字节。
    # 第一个参数 endian + "I" 是格式字符串：
    #   endian 为 "<"（小端）或 ">"（大端），取自文件头 Magic Number；
    #   "I" 表示 4 字节无符号整数（unsigned int）。
    link_type = struct.unpack_from(endian + "I", header, 20)[0]
    if link_type != 1:
        raise ValueError("仅支持 Ethernet 格式的经典 PCAP")
    while True:
        # 每个 PCAP 包前有 16 字节 Packet Header
        record = src.read(16)
        if len(record) < 16:
            if record:
                print("丢弃末尾不完整的 PCAP 记录头")
            return
        # 从当前 PCAP Packet Header 的 record[8:12] 读取实际捕获长度 incl_len。
        # 第一个参数 endian + "I"：endian 为 PCAP 文件字节序（"<" 小端 / ">" 大端），"I" 表示 4 字节无符号整数
        size = struct.unpack_from(endian + "I", record, 8)[0]
        p = src.read(size)
        if len(p) != size:
            print("丢弃末尾被截断的 PCAP 包")
            return
        # Ethernet Header 通常为 14 字节。0x8100/0x88a8 是 VLAN 标签，
        # 每个标签增加 4 字节。
        ip = 14
        while p[ip-2:ip] in (b"\x81\x00", b"\x88\xa8"):
            ip += 4
        # 0x0800 表示 IPv4。
        if p[ip-2:ip] != b"\x08\x00":
            continue
        # IPv4 头最少 20 字节。protocol=17 表示 UDP。
        if len(p) < ip + 20 or p[ip+9] != 17:
            continue
        # 从 IPv4 头的 p[ip+6:ip+8] 读取 flags 和 fragment offset。
        # 最高 3 位是 flags：保留位、DF（禁止分片）、MF（后面还有分片）。
        # 低 13 位是 fragment offset，单位为 8 字节。
        # 掩码 0x3fff 覆盖 MF 位和 offset：结果非 0 说明该包是某个 IPv4 分片
        # （首片 MF=1、中间片 MF=1 且 offset>0、末片 offset>0），
        # 本脚本不做分片重组，遇到分片直接报错退出，避免静默丢包造成误解。
        # 第一个参数 "!H"：'!' 表示网络字节序（大端、标准大小），
        # 'H' 表示 2 字节无符号短整数，用于读取 16-bit 的 IPv4 flags 和 fragment offset 字段。
        flags_frag = struct.unpack_from("!H", p, ip + 6)[0]
        if flags_frag & 0x3fff:
            raise ValueError(
                "检测到 IPv4 分片，本脚本不支持分片重组，请检查抓包或发送端配置"
            )
        # IPv4 IHL（Internet Header Length，首部长度）位于 IPv4 首字节 p[ip] 的低 4 位：
        #   IHL的数值单位是 4 字节。
        # ip 指向 IPv4 首字节，加上首部字节数即得到 UDP 首部的偏移：
        #   p[ip+0..ip+19] 为 IPv4 首部，p[udp..] 即 UDP 首部（源端口起始处）。
        udp = ip + (p[ip] & 15) * 4
        if udp < ip + 20 or udp + 8 > len(p):
            continue
        # UDP 头：源端口、目的端口、长度、校验和。这里读取长度字段。
        # 从 UDP 头的 p[udp+4:udp+6] 读取 UDP 长度，包含 UDP 头自身的 8 字节。
        # 第一个参数 "!H"：'!' 表示网络字节序（大端、标准大小），
        # 'H' 表示 2 字节无符号短整数，用于读取 16-bit 的 UDP 长度字段。
        length = struct.unpack_from("!H", p, udp + 4)[0]
        # UDP 负载不超出本包时产出：
        #   第一个元素 12 字节流标识 = IPv4 源地址(4B) + 目的地址(4B) + UDP 源端口(2B) + 目的端口(2B)，共 12 字节；
        #   第二个元素 UDP 负载，即 RTP 报文。
        if udp + length <= len(p):
            yield p[ip+12:ip+20] + p[udp:udp+4], p[udp+8:udp+length]


"""从 PCAP 流中解析 ST 2110-20 视频 RTP 包，逐个产出完整的单RTP包。

返回（yield）五元组 (field, seq, rows, payload, marker)：
    - field：场号（行头 F 位，0 或 1）。
    - seq：32 位扩展 sequence number，由 RTP 固定头的低 16 位与
            ST 2110-20 扩展头的高 16 位拼接而成。
    - rows：行头列表，每项为 (y, x, n)，其中
            y 为行号（去掉 F 位），x 为行内起始像素偏移（去掉 C 位，原始值），
            n 为该行数据字节数（422_10be 每 2 像素 5 字节）。
    - payload：本包承载的行数据字节（p[pos:end]，已去掉 RTP 头、扩展头和填充）。
    - marker：RTP 的 M 位（0 或 1），按 RFC 4175，帧/场最后一个包置 1。
"""
def v_rtp_packets(src):
    stream = None
    for address, p in udp_packets(src):
        # 基本合法性检查，任一条件成立即跳过该包：
        #   len(p) < 20：包太短，不够容纳 12 字节 RTP 固定头 + 2 字节扩展序号高 16 位
        #                + 至少 6 字节的第一个 SRD头（12 + 2 + 6 = 20）；
        #   p[0] >> 6 != 2：RTP 首字节最高 2 位是版本号 V，RFC 3550 规定必须为 2，
        #                   不等于 2 说明不是合法 RTP 包（数据损坏或非 RTP 协议）。
        if len(p) < 20 or p[0] >> 6 != 2:
            # 注意 p 可能为空（UDP 只含 8 字节头、无负载），取版本号前需判空。
            version = p[0] >> 6 if p else -1
            print(
                f"错误：RTP 包非法（Len={len(p)}, V={version}）",
                file=sys.stderr,
            )
            continue
        # RTP 固定头（12 字节）：
        # V/P/X/CC、M/PT、序列号（2字节）、时间戳（4字节）、SSRC（4字节）。
        # 这里用 SSRC、UDP 端口和 Payload Type 区分视频流。
        # 本脚本只处理单一视频流：一旦发现不同的 IP/UDP 端口、SSRC 或 Payload Type，
        # 直接报错退出，避免静默忽略其它流造成误解。
        key = address, p[8:12], p[1] & 127
        if stream is not None and key != stream:
            raise ValueError(
                "检测到不同的视频流（IP/UDP 端口、SSRC 或 Payload Type 不一致），"
                "本脚本仅支持单一视频流，请检查抓包"
            )
        if stream is None:
            stream = key
        # RTP 第二字节 p[1] 的高位是 M（Marker）标志位：M = p[1] >> 7（0 或 1）。
        # 按 RFC 4175 / ST 2110-20，帧（场）的最后一个 RTP 包置 M=1，其余包 M=0。
        marker = p[1] >> 7
        # pos 指向st2110的rtp payload header
        pos = 12 + 4 * (p[0] & 15)
        # X：扩展标志，占1位，如果X=1，则在RTP报头后跟有一个扩展报头
        if p[0] & 16:
            if pos + 4 > len(p):
                continue
            # 从 RTP 扩展头的 p[pos+2:pos+4] 读取扩展长度，单位为 32-bit word。
            # 第一个参数 "!H"：'!' 表示网络字节序（大端、标准大小），
            # 'H' 表示 2 字节无符号短整数，用于读取 16-bit 的 RTP 扩展长度。
            pos += 4 + 4 * struct.unpack_from("!H", p, pos+2)[0]
        # P：填充标志，位于 p[0] 的 bit5（即p[0] & 32）。
        #   P=1 时 RTP 包末尾带有填充字节，最后一个字节 p[-1] 保存填充长度
        #   （按 RFC 3550，填充长度包含该长度字节本身）。
        #   P=0 时无填充。
        # end 表示去掉填充后的有效数据结束位置（不含），用于后续边界检查与负载截取，
        # 例如下面判断 pos+8 > end，以及最终 p[pos:end]。
        end = len(p) - (p[-1] if p[0] & 32 else 0)
        if pos + 8 > end:
            continue
        # RTP sequence number 用于检测顺序和丢包。
        # 从 RTP 固定头 p[2:4] 读取 16-bit sequence number。
        # 第一个参数 "!H"：'!' 表示网络字节序（大端、标准大小），
        # 'H' 表示 2 字节无符号短整数。
        seq = struct.unpack_from("!H", p, 2)[0]
        # 第一个参数 "!H"：'!' 表示网络字节序（大端、标准大小），
        # 'H' 表示 2 字节无符号短整数，用于读取 16-bit 的扩展 sequence number 高 16 位。
        # 从 ST 2110 行头 p[pos:pos+2] 读取 sequence number 的高 16 位。
        seq |= struct.unpack_from("!H", p, pos)[0] << 16
        pos += 2
        # ST 2110-20 / RFC 4175 行头：
        # Length（2 字节）、F+行号（2 字节）、C+行内偏移（2 字节）。
        # F 表示场号，C=1 表示后面还有另一个行头。

        rows = []
        total = 0
        field = p[pos+2] >> 7
        while pos + 6 <= end:
            # 从 ST 2110 行头读取 Length、F+Line Number、C+Row Offset，均为 16-bit。
            # 第一个参数 "!HHH"：'!' 表示网络字节序（大端、标准大小），
            # 三个 'H' 各表示 2 字节无符号短整数，合计 6 字节，
            # 依次解包为 Length、F+Line Number、C+Row Offset。
            srd_len, line, x = struct.unpack_from("!HHH", p, pos)
            pos += 6
            # 行头合法性校验，任一条件成立即认为行头序列结束（break）：
            #   not srd_len：Length 为 0，单行数据长度必须大于 0；
            #   srd_len % 5：422_10be 每 2 个像素占 5 字节，行长必须是 5 的倍数；
            #   line >> 15 != field：行号最高位是 F（场号），须与本包首次读到的 field 一致。
            #   注，一个rtp包最多只能封装一帧或一场，因此 field 理应一致
            if not srd_len or srd_len % 5 or line >> 15 != field:
                print(
                    f"错误：RTP 行头非法（seq={seq}, Length={srd_len}, "
                    f"F+Line={line:#06x}, field={field}），终止本包行头解析",
                    file=sys.stderr,
                )
                break
            # 行号去掉 F 位（& 0x7fff 取低 15 位），偏移去掉 C 位（& 0x7fff 取低 15 位，单位为像素）。
            # 422 每两个像素占 5 字节。
            rows.append((line & 0x7fff, x & 0x7fff, srd_len))
            total += srd_len
            # C 位为 bit15（0x8000），C=0 表示没有后续行头，本行是本包最后一行。
            if not x & 0x8000:
                if pos + total == end:
                    yield field, seq, rows, p[pos:end], marker
                else:
                    # 异常分支：正常码流中各行头 Length 之和应恰好等于剩余负载长度，
                    # 不相等说明包被截断或多出数据，记录错误日志后跳过本包。
                    print(
                        f"错误：行头声明长度与负载长度不一致（seq={seq}, "
                        f"行头总长={total}, 实际剩余={end - pos}）",
                        file=sys.stderr,
                    )
                break



"""把相邻且同一场号（field）的 rtp 包归为一组。

逐个产出 (field, packet_list)，其中 packet_list 是 v_rtp_packets() 产出的
五元组列表：(field, seq, rows, payload, marker)。

分组规则：
  - 相邻且场号相同的包属于同一组；
  - 遇到 M=1（marker，RFC 4175 规定为帧/场的最后一个包）时当前组结束并产出；
  - 场号变化时也结束当前组（正常码流中 M=1 已先一步结束，这里只是兜底）；
  - 流结束时若还有未产出的组（抓包结束时帧不完整），最后产出。
  packet[4] 即 marker。
"""
def group_packets(packets):
    field = None
    group = []
    for packet in packets:
        if not group:
            field = packet[0]
            group.append(packet)
        else:
            if packet[0] == field:
                group.append(packet)
            else:
                yield field, group
                field = packet[0]
                # 必须新建列表：旧 group 已 yield 给调用方，不能再往里面追加。
                group = []
                group.append(packet)
        # 遇到 M=1：该包是本帧/本场的最后一个包，结束当前组并产出。
        if packet[4] == 1:
            yield field, group
            group = []

    if group:
        yield field, group


"""一个“数据单元”：即一帧或一场图像。
"""
class Unit:
    def __init__(self, field, packets, width, height):
        """把一组 RTP 包（同一场）的行数据拼进连续缓冲，并校验完整性。

        参数：
          field：场号（0 或 1）；
          packets：group_packets() 产出的包列表，每项为
                   (field, seq, rows, payload, marker)；
          width, height：目标图像分辨率。
        """
        self.field = field
        # 当前已分配的行数（随着包内行号增大按需扩展缓冲）。
        self.lines = 0
        pg_per_row = width // 2
        # 输出图像数据缓冲
        self.data = bytearray()
        # 覆盖标记：每个像素对占 1 字节，1 表示该像素对数据已收到；
        # 用于最后判断有没有缺口（丢包/重复包不会补上缺口）。
        pg_seen = bytearray()
        self.valid = True

        # 逐包、逐行把数据拷贝到缓冲中。
        for _, seq, rows, payload, _ in packets:
            # offset 是本包 payload 内当前行数据的起始偏移。
            offset = 0
            for y, x, n in rows:
                # 越界检查：y 为行号；rows 中的 x 是像素偏移，
                # n // 5 为该段数据占用的像素对数，换算为像素数需乘 2。
                # x（像素）+ 数据长度（像素）不能超过图像宽度 width。
                if y >= height or x + n // 5 * 2 > width:
                    print(
                        f"错误：RTP 行非法（seq={seq}, Line={y}, srd offset={x}，"
                        f"width={width}",
                        file=sys.stderr,
                    )
                    self.valid = False
                    break
                # 包里的行号可能跳跃（跳过的行没有数据），按需把缓冲扩展到第 y 行：
                # 新增 (y + 1 - self.lines) 行，每行 pg_per_row 个像素对，
                # pg_seen 每像素对 1 字节，data 每像素对 5 字节，新区域保持为 0。
                if y >= self.lines:
                    extra = (y + 1 - self.lines) * pg_per_row
                    pg_seen.extend(bytes(extra))
                    self.data.extend(bytes(extra * 5))
                    self.lines = y + 1
                # x 为像素偏移，除以 2 得到像素对偏移；start 为全局像素对下标。
                start = y * pg_per_row + x // 2
                # 把 pg_seen 里从 start 开始的 n // 5 个字节全部设为 0x01
                pg_seen[start:start+n//5] = b"\x01" * (n // 5)
                # 把 payload 中 offset 处的 n 字节拷贝到输出缓冲对应位置。
                self.data[start*5:start*5+n] = payload[offset:offset+n]
                # 记录覆盖到图像左上角、上半场右下角的包序号，
                # 供 extract() 判断隔行两场是否首尾相接。
                if start == 0:
                    self.first = seq
                if start + n // 5 == pg_per_row * (height // 2):
                    self.last = seq
                offset += n
        # 最终有效性：未出现越界，且所有已分配像素对都被覆盖（seen 中没有 0），
        # 且至少有一行数据。
        self.valid = self.valid and 0 not in pg_seen and self.lines > 0

    def discard(self):
        print(f"丢弃不完整或未配对的数据 F={self.field}")


"""从 PCAP 流中提取视频数据并写入输出文件，返回输出的图像单位数量。
参数：
    src：已打开的 PCAP 文件对象（二进制读）；
    out：已打开的输出文件对象（二进制写）；
    width, height：分辨率；
    merge：是否把隔行的两个场合并为一帧。
返回：
    实际写出的单位数（逐行帧数 / 隔行场数 / 合并后帧数）。
"""
def extract(src, out, width, height, merge=False):
    # 在隔行合并模式下，暂存等待与 F=1 场配对的 F=0 场。
    pending = None
    # 是否识别为隔行流（一旦发现 F=1 或半高单元即置 True）。
    interlaced = False
    pitch = width // 2 * 5
    count = 0

    # 按场号分组（同 field 且遇到 M=1 结束一组），每组拼成一个 Unit（一帧或一场）。
    for field, packets in group_packets(v_rtp_packets(src)):
        unit = Unit(field, packets, width, height)
        if not unit.valid:
            # 单元本身无效：丢弃后直接处理下一组，避免无效数据被写出或被当作待配对场。
            unit.discard()
            continue
        if unit.field:
            interlaced = True
        elif unit.lines * 2 == height:
            # F=0 的第一个场也需要在看到 F=1 之前被识别为隔行流。
            interlaced = True
        if interlaced and not merge:
            # 每个场必须有效且恰好是半高，才写入输出文件。
            if unit.lines * 2 == height:
                out.write(unit.data)
                count += 1
            else:
                unit.discard()
            continue

        if pending:
            # 已有待配对的 F=0 场，检查当前单元能否与之组成一帧：
            #   当前必须是 F=1 场、有效、半高，且其首包序号紧接 pending 的末包序号
            #   （(unit.first - pending.last) mod 2^32 == 1，即两个场连续发送）。
            if (unit.field and unit.lines * 2 == height
                    and (unit.first - pending.last) % (1 << 32) == 1):
                # 逐行交织：按 pitch 取一行，先写 F=0 场的一行，再写 F=1 场的一行。
                for y in range(0, len(unit.data), pitch):
                    out.write(pending.data[y:y+pitch])
                    out.write(unit.data[y:y+pitch])
                count += 1
                pending = None
                continue
            # 配对失败：丢弃待配对的场，继续用当前单元走下面的常规流程。
            pending.discard()
            pending = None
        if unit.field:
            # F=1 场没有等到配对的 F=0 场
            unit.discard()
        else:
            if unit.lines == height and not interlaced:
                # 逐行模式：满高且有效
                out.write(unit.data)
                count += 1
            elif unit.lines * 2 == height:
                # 隔行合并模式下的 F=0 半高场：暂存，等待下一组 F=1 场配对。
                pending = unit
            else:
                # 行数既不是 height 也不是 height//2，视为不完整数据。
                unit.discard()
    # 流结束时仍有未配对的暂存场，丢弃。
    if pending:
        pending.discard()
    mode = "隔行合并" if interlaced and merge else ("隔行场" if interlaced else ("逐行" if count else "无法判断"))
    unit_size = pitch * height if not interlaced or merge else pitch * (height // 2)
    print(f"{mode}，输出 {count} 个单位，每个 {unit_size} 字节")
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-i", dest="pcap", required=True, type=Path,
                        metavar="PCAP", help="输入 PCAP 文件路径")
    parser.add_argument("--size", required=True, metavar="1920x1080")
    parser.add_argument("--merge", action="store_true",
                        help="隔行视频将相邻的两个场交织为一帧")
    args = parser.parse_args()
    try:
        width, height = map(int, args.size.lower().split("x"))
        if width <= 0 or width % 2 or height <= 0:
            raise ValueError
    except ValueError:
        parser.error("分辨率应为 宽x高，宽度须为正偶数，高度须为正数")
    target = args.pcap.with_suffix(".st20_422_10be")
    if target.exists() and target.samefile(args.pcap):
        parser.error("输出文件与输入文件相同")
    try:
        with args.pcap.open("rb") as src, target.open("wb") as out:
            count = extract(src, out, width, height, args.merge)
        print(target)
        if not count:
            parser.error("没有完整视频帧，请检查分辨率和抓包格式")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
