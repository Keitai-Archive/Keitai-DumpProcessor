"""Recognize standalone media and bounded NEC containers from their headers.

Only documented-by-structure offsets/lengths are used. Media signatures inside
arbitrary app archives, databases, or compressed assets are not carved.
"""
from dataclasses import dataclass
from pathlib import Path
import struct


@dataclass(frozen=True)
class Payload:
    offset: int
    size: int
    extension: str
    name: str
    warning: str = ""


def media_extension(head):
    for magic, extension in ((b'\xff\xd8\xff', '.jpg'), (b'GIF87a', '.gif'),
                             (b'GIF89a', '.gif'), (b'\x89PNG\r\n\x1a\n', '.png'),
                             (b'BM', '.bmp'), (b'FWS', '.swf'), (b'CWS', '.swf'),
                             (b'%PDF-', '.pdf'), (b'melo', '.mld'), (b'MThd', '.mid')):
        if head.startswith(magic):
            return extension
    if len(head) >= 16 and head[4:8] == b'ftyp':
        size = int.from_bytes(head[:4], 'big')
        if not 16 <= size <= 4096 or size % 4:
            return None
        brands = head[8:12] + head[16:min(size, len(head))]
        if any(brands[n:n + 3] == b'3g2' for n in range(0, len(brands), 4)):
            return '.3g2'
        if any(brands[n:n + 3] == b'3gp' for n in range(0, len(brands), 4)):
            return '.3gp'
        if head[8:12] in (b'M4A ', b'M4B '):
            return '.m4a'
        return '.mp4'
    return None


def iso_warning(path):
    """Check top-level ISO media box lengths without loading movie data."""
    total = path.stat().st_size
    pos = 0
    with path.open('rb') as stream:
        for _ in range(100000):
            if pos == total:
                return ''
            stream.seek(pos)
            head = stream.read(16)
            if len(head) < 8:
                return f'truncated media box header at {pos:#x}'
            size = int.from_bytes(head[:4], 'big')
            header_size = 8
            if size == 1:
                if len(head) < 16:
                    return f'truncated extended media box header at {pos:#x}'
                size = int.from_bytes(head[8:16], 'big')
                header_size = 16
            elif size == 0:
                size = total - pos
            if size < header_size or pos + size > total:
                return f'invalid or truncated {head[4:8]!r} media box at {pos:#x}'
            pos += size
    return 'media box count exceeds validation limit'


def _title(data, fallback):
    return data.split(b'\0', 1)[0].decode('cp932', errors='replace').strip() or fallback


def detected_payloads(path):
    """Return payload ranges only after matching an explicit container header."""
    path = Path(path)
    size = path.stat().st_size
    with path.open('rb') as stream:
        head = stream.read(2048)
    extension = media_extension(head)
    if extension:
        warning = iso_warning(path) if extension in ('.3gp', '.3g2', '.mp4', '.m4a') else ''
        return [Payload(0, size, extension, path.stem, warning)]
    if head.startswith(b'docomo:') and head[32:37] == b'%PDF-':
        return [Payload(32, size - 32, '.pdf', path.stem)]

    if path.suffix.lower() == '.img':
        # N902i image store: type, payload length, title, and a 0x88 header.
        if len(head) >= 136:
            kind, length = struct.unpack_from('<II', head)
            name = _title(head[8:72], path.stem)
            available = size - 136
            if kind in (1, 5) and length > 0:
                ext = media_extension(head[136:])
                if ext == ('.gif' if kind == 1 else '.jpg'):
                    warning = 'truncated NEC image payload' if length > available else ''
                    return [Payload(136, min(length, available), ext, name, warning)]
            if kind == 10 and 28 <= length <= available:
                thumbnail, flash = struct.unpack_from('<II', head, 136)
                start = 136 + 28
                flash_start = start + thumbnail
                if thumbnail > 0 and flash > 0 and 28 + thumbnail + flash == length:
                    with path.open('rb') as stream:
                        stream.seek(flash_start)
                        flash_magic = stream.read(3)
                    if head[start:start + 3] == b'\xff\xd8\xff' and flash_magic in (b'FWS', b'CWS'):
                        return [Payload(start, thumbnail, '.jpg', name + '_preview'),
                                Payload(flash_start, flash, '.swf', name)]
            if kind == 12 and 80 <= length <= available and head[136:140] == b'FSD\0':
                # FSD: variable-length name, followed by a length-prefixed image.
                block = struct.unpack_from('<I', head, 136 + 28)[0]
                name_size = struct.unpack_from('<I', head, 136 + 36)[0]
                if block == 40 + ((name_size + 3) & ~3) and 0 < name_size <= 1024:
                    data_start = 136 + block + 36
                    with path.open('rb') as stream:
                        stream.seek(136 + block)
                        fields = stream.read(36)
                        payload_magic = stream.read(8)
                    if len(fields) == 36:
                        block_size = struct.unpack_from('<I', fields)[0]
                        image_size = struct.unpack_from('<I', fields, 20)[0]
                        ext = media_extension(payload_magic)
                        if block + block_size == length and block_size == 36 + image_size and ext in ('.gif', '.jpg', '.png'):
                            return [Payload(data_start, image_size, ext, name)]
        # Existing legacy and later NEC JPEG wrappers remain supported.
        for offset, title_offset in ((0x80, 0x30), (0xBC, 0x1F)):
            if head[offset:offset + 3] == b'\xff\xd8\xff':
                return [Payload(offset, size - offset, '.jpg', _title(head[title_offset:title_offset + 36], path.stem))]

    # NEC saved attachment: type + filename length/name + payload length.
    if path.suffix.lower() in ('.att', '.img') and len(head) >= 28:
        kind = int.from_bytes(head[:4], 'little')
        name_size = int.from_bytes(head[20:24], 'little')
        start = 28 + name_size
        if kind in (2, 3) and 0 < name_size <= 1024 and start + 8 <= len(head):
            length = int.from_bytes(head[start - 4:start], 'little')
            ext = media_extension(head[start:])
            if ext and length > 0 and start < size:
                name = _title(head[24:24 + name_size], path.stem).removeprefix('cid:')
                warning = 'truncated attachment payload' if length > size - start else ''
                return [Payload(start, min(length, size - start), ext, Path(name).stem, warning)]
        # The later NEC message-image wrapper used by the complete exporter.
        if kind in (2, 3) and len(head) >= 472:
            name_size = int.from_bytes(head[460:464], 'little')
            start = 472 + name_size
            if 0 < name_size <= 1024 and start + 8 <= len(head):
                name = _title(head[468:468 + name_size], path.stem)
                length = int.from_bytes(head[start - 4:start], 'little')
                ext = media_extension(head[start:])
                if name.startswith('cid:') and ext and 0 < length <= size - start:
                    return [Payload(start, length, ext, Path(name[4:]).stem)]
    return []


def is_http_container(path):
    with Path(path).open('rb') as stream:
        head = stream.read(32)
    return head.startswith((b'NF32PS00', b'HTTP/', b'POST ', b'MIME-Version:',
                            b'Content-Type:', b'Decomail-Template'))


def nf32_responses(data):
    """Read bounded HTTP records in a NetFront saved page.

    Return complete records and any unparsed tail separately, so a damaged
    record cannot prevent recovery of earlier responses.
    """
    if not data.startswith(b'NF32PS00') or len(data) < 64:
        raise ValueError('Invalid NF32 header')
    count = int.from_bytes(data[8:12], 'little')
    if not 1 <= count <= 10000:
        raise ValueError('Invalid NF32 record count')
    messages = []
    pos = 0
    for index in range(count):
        fixed = 64 if index == 0 else 52
        offsets = (16, 24, 28) if index == 0 else (4, 12, 16)
        if pos + fixed > len(data):
            break
        url, headers, body = [struct.unpack_from('<I', data, pos + n)[0] for n in offsets]
        start = pos + fixed + url
        end = start + headers + body
        if (not 0 < url <= 65536 or not 8 <= headers <= 1024 * 1024
                or end > len(data) or not data[start:start + 5] == b'HTTP/'):
            break
        messages.append(data[start:end])
        pos = end
    return messages, data[pos:]
