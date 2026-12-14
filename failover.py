"""Summarize the lab's Ethernet PCAP or check the published event log."""
import argparse
import csv
import struct
from collections import Counter
from pathlib import Path

FIELDS = ('elapsed_ms', 'event', 'direction', 'echo_id', 'sequence')


def events(path):
    """Read classic little-endian microsecond PCAP from the R3–R7 link."""
    data = path.read_bytes()
    if data[:4] != b'\xd4\xc3\xb2\xa1' or data[20:24] != b'\x01\0\0\0':
        raise ValueError('Expected Ethernet PCAP with microsecond timestamps')
    start = None
    offset = 24
    while offset < len(data):
        sec, usec, size, original = struct.unpack_from('<IIII', data, offset)
        offset += 16
        frame = data[offset:offset + size]
        offset += size
        if size != original or len(frame) != size or size < 14:
            raise ValueError('Truncated frame')
        now = sec * 1000000 + usec
        if start is None:
            start = now
        kind, direction, ident, seq = 'other', '', '', ''
        if frame[12:14] == b'\x08\x06':
            kind = 'arp'
        elif frame[12:14] == b'\x08\x00':
            ip = frame[14:]
            body = ip[(ip[0] & 15) * 4:]
            if ip[9] == 89 and body[:2] == b'\x02\x01':
                kind = 'hello'
                direction = {2: 'R3', 3: 'R7'}.get(ip[15], 'unknown')
            elif ip[9] == 1 and body[0] in (0, 8):
                kind = 'request' if body[0] == 8 else 'reply'
                direction = 'to-server' if kind == 'request' else 'from-server'
                ident, seq = struct.unpack_from('!HH', body, 4)
        yield (f'{(now-start)/1000:.3f}', kind, direction, str(ident), str(seq))


def check(rows):
    counts = Counter()
    pending, delays = {}, {}
    for stamp, kind, direction, ident, seq in rows:
        counts[kind, direction] += 1
        key = (ident, seq)
        if kind == 'request':
            if key in pending or key in delays:
                raise ValueError('Duplicate request')
            pending[key] = float(stamp)
        elif kind == 'reply':
            if key not in pending or float(stamp) < pending[key]:
                raise ValueError('Unexpected reply or timestamp')
            delays[key] = float(stamp) - pending.pop(key)
    for (kind, direction), count in sorted(counts.items()):
        print(f'{kind:8} {direction:12} {count}')
    if pending or len(delays) != 5 or not all(counts['hello', r] for r in ('R3', 'R7')):
        raise ValueError('Expected five complete echo pairs and Hellos from both routers')
    print('PASS  Five matched echo pairs and OSPF Hellos from both routers')
    print(f'Mean request-to-reply interval at the link = {sum(delays.values())/5:.3f} ms')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pcap', type=Path, help='Original lab trace, optional')
    parser.add_argument('--export', type=Path, help='Write a new event CSV from the trace')
    args = parser.parse_args()
    if args.pcap:
        rows = list(events(args.pcap))
        if args.export:
            with args.export.open('x', newline='') as stream:
                writer = csv.writer(stream, lineterminator='\n')
                writer.writerow(FIELDS)
                writer.writerows(rows)
    else:
        if args.export:
            parser.error('--export requires --pcap')
        with Path(__file__).with_name('events.csv').open(newline='') as stream:
            reader = csv.reader(stream)
            if next(reader) != list(FIELDS):
                raise ValueError('Unexpected event format')
            rows = list(reader)
    check(rows)
