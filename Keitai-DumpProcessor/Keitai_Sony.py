"""Bounded extraction of Sony/Symbian MBM images and DesignDress themes.
"""
from dataclasses import dataclass
import io
import struct

from PIL import Image


FILE_MBM = bytes.fromhex('37000010420000100000000039643947')
ROM_MBM = bytes.fromhex('41000010')
MAX_BITMAP_BYTES = 64 * 1024 * 1024
MAX_CONTAINER_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True)
class SonyAsset:
    category: str
    name: str
    data: bytes
    offset: object = None
    warning: str = ''


def sony_container(head):
    if head.startswith((FILE_MBM, ROM_MBM)):
        return 'system icons'
    if head.startswith(b'.DSK\0\0\0\1'):
        return 'kisekae'
    return None


def _palette(bits):
    if bits == 4:
        values = (0x000000, 0x555555, 0x000080, 0x008080,
                  0x008000, 0x0000ff, 0x00ffff, 0x00ff00,
                  0xff00ff, 0xff0000, 0xffff00, 0x800080,
                  0x800000, 0x808000, 0xaaaaaa, 0xffffff)
        return [(v & 255, (v >> 8) & 255, (v >> 16) & 255) for v in values]
    cube = [(r, g, b) for b in range(0, 256, 51)
            for g in range(0, 256, 51) for r in range(0, 256, 51)]
    low, high = (17, 34, 68, 85, 119), (136, 170, 187, 221, 238)
    extras = [(v, v, v) for v in low]
    extras += [(v, 0, 0) for v in low] + [(0, v, 0) for v in low] + [(0, 0, v) for v in low]
    extras += [(0, 0, v) for v in high] + [(0, v, 0) for v in high] + [(v, 0, 0) for v in high]
    extras += [(v, v, v) for v in high]
    return cube[:108] + extras + cube[108:]


def _expand(data, compression, expected):
    if compression == 0:
        if len(data) != expected:
            raise ValueError('Invalid uncompressed bitmap length')
        return data
    if compression not in (1, 2, 3, 4):
        raise ValueError(f'Unsupported MBM compression {compression}')
    result = bytearray()
    pos = 0
    unit = {1: 1, 2: 2, 3: 2, 4: 3}[compression]
    while pos < len(data):
        if compression == 2:
            if pos + 2 > len(data):
                raise ValueError('Truncated 12-bit RLE word')
            value = int.from_bytes(data[pos:pos + 2], 'little')
            pos += 2
            chunk = (value & 4095).to_bytes(2, 'little') * ((value >> 12) + 1)
        else:
            count = data[pos]
            pos += 1
            count = count if count < 128 else count - 256
            length = unit if count >= 0 else -count * unit
            if pos + length > len(data):
                raise ValueError('Truncated MBM RLE run')
            chunk = data[pos:pos + length]
            pos += length
            if count >= 0:
                chunk *= count + 1
        if len(result) + len(chunk) > expected:
            raise ValueError('MBM RLE exceeds bitmap dimensions')
        result.extend(chunk)
    if len(result) != expected:
        raise ValueError('MBM RLE does not fill bitmap dimensions')
    return bytes(result)


def _bitmap(data, offset, limit, rom):
    header = offset + (20 if rom else 0)
    if offset < 0 or header + 40 > limit:
        raise ValueError('MBM bitmap header outside container')
    size, hsize, width, height, _, _, bits, colour, palette, compression = struct.unpack_from('<10I', data, header)
    if hsize != 40 or size < 40 or palette != 0:
        raise ValueError('Unsupported MBM header or custom palette')
    if not (0 < width <= 16384 and 0 < height <= 16384) or bits not in (1, 2, 4, 8, 12, 16, 24):
        raise ValueError('Unsupported MBM dimensions or colour depth')
    if colour not in (0, 1) or (bits <= 2 and colour) or (bits >= 12 and not colour):
        raise ValueError('Unsupported MBM colour mode')
    stride = ((width * 3 + 11) // 12) * 12 if bits == 24 else ((width * (16 if bits == 12 else bits) + 31) // 32) * 4
    expected = stride * height
    if max(expected, width * height * 3) > MAX_BITMAP_BYTES:
        raise ValueError('MBM bitmap exceeds decode limit')
    start = header + 40
    if rom:
        if data[offset:offset + 4] != bytes.fromhex('40000010') or offset + 68 > limit:
            raise ValueError('Invalid ROM bitmap header')
        stored_stride = struct.unpack_from('<I', data, offset + 16)[0]
        data_offset = struct.unpack_from('<I', data, offset + 64)[0]
        if data_offset != 68 or stored_stride != stride:
            raise ValueError('Unsupported ROM bitmap layout')
        start = offset + data_offset
    end = start + size - 40
    if end > limit:
        raise ValueError('MBM bitmap payload outside container')
    if compression and compression != {1: 1, 2: 1, 4: 1, 8: 1, 12: 2, 16: 3, 24: 4}[bits]:
        raise ValueError('MBM compression does not match colour depth')
    raw = _expand(data[start:end], compression, expected)
    pixels = bytearray()
    palette = _palette(bits) if colour and bits in (4, 8) else None
    for y in range(height):
        row = raw[y * stride:(y + 1) * stride]
        for x in range(width):
            if bits <= 8:
                value = (row[x * bits // 8] >> (x * bits % 8)) & ((1 << bits) - 1)
                if palette:
                    pixel = palette[value]
                else:
                    pixel = (value * 255 // ((1 << bits) - 1),) * 3
            elif bits in (12, 16):
                value = int.from_bytes(row[x * 2:x * 2 + 2], 'little')
                pixel = (((value >> 8) & 15) * 17, ((value >> 4) & 15) * 17, (value & 15) * 17) if bits == 12 else (
                    ((value >> 11) & 31) * 255 // 31, ((value >> 5) & 63) * 255 // 63, (value & 31) * 255 // 31)
            else:
                pixel = tuple(reversed(row[x * 3:x * 3 + 3]))
            pixels.extend(pixel)
    image = Image.frombytes('RGB', (width, height), bytes(pixels))
    output = io.BytesIO()
    image.save(output, format='PNG')
    return output.getvalue()


def mbm_assets(data, stem):
    rom = data.startswith(ROM_MBM)
    if rom:
        table = 4
    elif data.startswith(FILE_MBM) and len(data) >= 20:
        table = struct.unpack_from('<I', data, 16)[0]
        if table < 20:
            raise ValueError('Invalid MBM table offset')
    else:
        raise ValueError('Invalid MBM signature')
    if table + 4 > len(data):
        raise ValueError('MBM table outside container')
    count = struct.unpack_from('<I', data, table)[0]
    if not 1 <= count <= 10000 or table + 4 + count * 4 > len(data):
        raise ValueError('Invalid MBM bitmap table')
    floor = table + 4 + count * 4 if rom else 20
    limit = len(data) if rom else table
    offsets = struct.unpack_from(f'<{count}I', data, table + 4)
    for index, offset in enumerate(offsets):
        name = f'{stem}_bitmap{index:04d}.png'
        try:
            if not floor <= offset < limit:
                raise ValueError('MBM bitmap offset outside bitmap area')
            # Each bitmap is bounded by its own table entry and the next one.
            following = offsets[index + 1] if index + 1 < count else limit
            if not offset < following <= limit:
                raise ValueError('Invalid MBM bitmap ordering')
            payload = _bitmap(data, offset, following, rom)
            yield SonyAsset('png', name, payload, offset)
        except ValueError as error:
            yield SonyAsset('', name, b'', offset, str(error))


def sony_assets(data, stem):
    if len(data) > MAX_CONTAINER_BYTES:
        raise ValueError('Sony container exceeds extraction limit')
    if data.startswith((FILE_MBM, ROM_MBM)):
        yield from mbm_assets(data, stem)
        return
    if not data.startswith(b'.DSK\0\0\0\1') or len(data) < 40:
        raise ValueError('Invalid DesignDress signature')
    total, count = struct.unpack_from('>II', data, 32)
    if total != len(data) or not 1 <= count <= 64 or 40 + count * 12 > total:
        raise ValueError('Invalid DesignDress section table')
    previous = 40 + count * 12
    for index in range(count):
        tag, offset, size = struct.unpack_from('>4sII', data, 40 + index * 12)
        if not previous <= offset or not 0 < size <= total - offset:
            raise ValueError('Invalid DesignDress section bounds')
        previous = offset + size
        payload = data[offset:previous]
        label = tag.decode('ascii', errors='replace')
        name = f'{stem}_{index:02d}_{label}'
        if payload.startswith((FILE_MBM, ROM_MBM)):
            yield SonyAsset('kisekae', name + '.mbm', payload, offset)
            for asset in mbm_assets(payload, name):
                yield SonyAsset(asset.category, asset.name, asset.data, offset + asset.offset, asset.warning)
        elif tag in (b'wall', b'prev') and payload.startswith(b'\xff\xd8\xff'):
            yield SonyAsset('jpgs', name + '.jpg', payload, offset)
        else:
            yield SonyAsset('kisekae', name + ('.skin' if tag == b'skin' else '.bin'), payload, offset)
