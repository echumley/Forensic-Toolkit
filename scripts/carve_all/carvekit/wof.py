"""Decompresses WOF (Windows Overlay Filter) compressed files.

A file Windows compressed with WOF (CompactOS, compact /exe) keeps its data in
its :WofCompressedData stream, and its own data stream is empty. The stream
holds a chunk offset table, then the chunks, each compressed on its own with
XPRESS Huffman (4, 8 or 16 KiB chunks) or LZX (32 KiB). Chunks that cannot be
decompressed are written as zeros, and the reason is returned.
"""

CHUNK = {"xpress4k": 4096, "xpress8k": 8192, "xpress16k": 16384, "lzx": 32768}


class Bad(Exception):
    pass


def huff_table(lens, nsyms):
    """Canonical Huffman decode table, codes read MSB first: entry = sym << 5 | len, -1 = no code."""
    maxlen = max(lens[:nsyms]) if nsyms else 0
    if maxlen == 0:
        return None, 0
    size = 1 << maxlen
    table = [-1] * size
    pos = 0
    for ln in range(1, maxlen + 1):
        n = 1 << (maxlen - ln)
        for sym in range(nsyms):
            if lens[sym] == ln:
                if pos + n > size:
                    raise Bad("over-subscribed Huffman code")
                table[pos:pos + n] = [sym << 5 | ln] * n
                pos += n
    return table, maxlen


def copy_match(out, olen, off, mlen):
    start = olen - off
    if off >= mlen:
        out += out[start:start + mlen]
    else:
        seg = bytes(out[start:])
        out += (seg * (mlen // off + 1))[:mlen]


def xpress(src, ulen):
    """MS-XCA LZ77+Huffman ("XPRESS Huffman"), one chunk of at most 64 KiB."""
    n = len(src)
    if n < 260:
        raise Bad("chunk shorter than its Huffman table")
    lens = bytearray(512)
    for i in range(256):
        b = src[i]
        lens[2 * i] = b & 15
        lens[2 * i + 1] = b >> 4
    table, maxlen = huff_table(lens, 512)
    if table is None:
        raise Bad("empty Huffman code")
    shift = 32 - maxlen
    s = bytes(src) + bytes(8)
    out = bytearray()
    olen = 0
    nb = (s[256] | s[257] << 8) << 16 | s[258] | s[259] << 8
    pos = 260
    extra = 16
    while olen < ulen:
        e = table[nb >> shift]
        if e < 0:
            raise Bad("invalid Huffman code")
        ln = e & 31
        sym = e >> 5
        nb = (nb << ln) & 0xFFFFFFFF
        extra -= ln
        if extra < 0:
            nb |= (s[pos] | s[pos + 1] << 8) << -extra
            extra += 16
            pos += 2
        if sym < 256:
            out.append(sym)
            olen += 1
            continue
        sym -= 256
        mlen = sym & 15
        obits = sym >> 4
        if mlen == 15:
            mlen = s[pos]
            pos += 1
            if mlen == 255:
                mlen = s[pos] | s[pos + 1] << 8
                pos += 2
                if mlen < 15:
                    raise Bad("invalid match length")
                mlen -= 15
            mlen += 15
        mlen += 3
        off = (nb >> (32 - obits) if obits else 0) + (1 << obits)
        nb = (nb << obits) & 0xFFFFFFFF
        extra -= obits
        if extra < 0:
            nb |= (s[pos] | s[pos + 1] << 8) << -extra
            extra += 16
            pos += 2
        if off > olen:
            raise Bad("match before the start of the chunk")
        if olen + mlen > ulen:
            raise Bad("match past the end of the chunk")
        copy_match(out, olen, off, mlen)
        olen += mlen
        if pos > n + 4:
            raise Bad("ran past the end of the chunk")
    if pos > n + 4:
        raise Bad("ran past the end of the chunk")
    return out


# LZX as WIM and WOF use it (wimlib's lzx_decompress.c): 32 KiB window, each
# chunk on its own, E8 call translation with a 12000000-byte file size.
LZX_SLOTS = 30
LZX_MAIN = 256 + LZX_SLOTS * 8
LZX_LEN = 249
LZX_EXTRA = [0, 0, 0, 0] + [min((s - 2) >> 1, 17) for s in range(4, 50)]
LZX_BASE = []
_b = 0
for _s in range(50):
    LZX_BASE.append(_b)
    _b += 1 << LZX_EXTRA[_s]


class Bits:
    """wimlib's input_bitstream: 16-bit little-endian words, read MSB first, filled one word at a time."""

    def __init__(self, data):
        self.d = data
        self.p = 0
        self.buf = 0
        self.left = 0

    def ensure(self, n):
        while self.left < n:
            d, p = self.d, self.p
            if p + 1 < len(d):
                self.buf = (self.buf << 16) | d[p] | d[p + 1] << 8
                self.p = p + 2
                self.left += 16
            else:   # past the end: zeros, as wimlib does
                self.buf <<= 32 - self.left
                self.left = 32
                self.p = len(d) + 2

    def read(self, n):
        if n == 0:
            return 0
        self.ensure(n)
        self.left -= n
        v = self.buf >> self.left
        self.buf &= (1 << self.left) - 1
        return v

    def sym(self, tab, ensure):
        table, maxlen = tab
        if table is None:
            raise Bad("symbol from an empty Huffman code")
        self.ensure(ensure)
        if self.left >= maxlen:
            idx = self.buf >> (self.left - maxlen)
        else:
            idx = self.buf << (maxlen - self.left)
        e = table[idx]
        if e < 0:
            raise Bad("invalid Huffman code")
        ln = e & 31
        if ln > self.left:
            raise Bad("ran past the end of the chunk")
        self.left -= ln
        self.buf &= (1 << self.left) - 1
        return e >> 5

    def align(self):   # wimlib: bitstream_ensure_bits(is, 1); bitstream_align(is)
        self.ensure(1)
        self.buf = 0
        self.left = 0

    def raw(self, n):
        d, p = self.d, self.p
        if p + n > len(d):
            raise Bad("ran past the end of the chunk")
        self.p = p + n
        return d[p:p + n]


def lzx_lens(bits, lens, start, end):
    pre = [bits.read(4) for _ in range(20)]
    tab = huff_table(pre, 20)
    i = start
    while i < end:
        presym = bits.sym(tab, 15)
        if presym < 17:
            lens[i] = (lens[i] - presym) % 17
            i += 1
            continue
        if presym == 17:
            run, ln = 4 + bits.read(4), 0
        elif presym == 18:
            run, ln = 20 + bits.read(5), 0
        elif presym == 19:
            run = 4 + bits.read(1)
            ln = (lens[i] - bits.sym(tab, 15)) % 17
        else:
            raise Bad("invalid pretree symbol")
        for _ in range(min(run, end - i)):
            lens[i] = ln
            i += 1


def lzx(src, ulen):
    bits = Bits(bytes(src))
    main_lens = [0] * LZX_MAIN
    len_lens = [0] * LZX_LEN
    recent = [1, 1, 1]
    out = bytearray()
    olen = 0
    while olen < ulen:
        btype = bits.read(3)
        bsize = 32768 if bits.read(1) else bits.read(16)
        if bsize == 0 or bsize > ulen - olen:
            raise Bad("invalid block size")
        if btype == 3:   # uncompressed
            bits.align()
            r = bits.raw(12)
            recent = [int.from_bytes(r[k:k + 4], "little") for k in (0, 4, 8)]
            if 0 in recent:
                raise Bad("invalid recent offset")
            out += bits.raw(bsize)
            olen += bsize
            if bsize & 1:
                bits.p += 1
            continue
        if btype not in (1, 2):
            raise Bad("invalid block type")
        aligned = None
        if btype == 2:
            aligned = huff_table([bits.read(3) for _ in range(8)], 8)
        lzx_lens(bits, main_lens, 0, 256)
        lzx_lens(bits, main_lens, 256, LZX_MAIN)
        lzx_lens(bits, len_lens, 0, LZX_LEN)
        main = huff_table(main_lens, LZX_MAIN)
        lent = huff_table(len_lens, LZX_LEN)
        end = olen + bsize
        while olen < end:
            sym = bits.sym(main, 16)
            if sym < 256:
                out.append(sym)
                olen += 1
                continue
            sym -= 256
            mlen = sym & 7
            slot = sym >> 3
            if mlen == 7:
                mlen += bits.sym(lent, 16)
            mlen += 2
            if slot < 3:
                off = recent[slot]
                recent[slot] = recent[0]
                recent[0] = off
            else:
                nx = LZX_EXTRA[slot]
                off = LZX_BASE[slot]
                if aligned is not None and nx >= 3:
                    off += bits.read(nx - 3) << 3
                    off += bits.sym(aligned, 7)
                else:
                    off += bits.read(nx)
                off -= 2
                recent[2] = recent[1]
                recent[1] = recent[0]
                recent[0] = off
            if off > olen:
                raise Bad("match before the start of the chunk")
            if mlen > end - olen:
                raise Bad("match past the end of the block")
            copy_match(out, olen, off, mlen)
            olen += mlen
    # Undo the E8 (x86 CALL) translation.
    i, last = 0, ulen - 10
    while i < last:
        i = out.find(0xE8, i, last)
        if i < 0:
            break
        a = int.from_bytes(out[i + 1:i + 5], "little", signed=True)
        if 0 <= a < 12000000:
            out[i + 1:i + 5] = ((a - i) & 0xFFFFFFFF).to_bytes(4, "little")
        elif a < 0 and a >= -i:
            out[i + 1:i + 5] = ((a + 12000000) & 0xFFFFFFFF).to_bytes(4, "little")
        i += 5
    return out


def chunks(data, size, cs):
    """(start, end) of each chunk in the stream, after its chunk offset table."""
    n = (size + cs - 1) // cs
    esz = 8 if size > 0xFFFFFFFF else 4
    tbl = (n - 1) * esz if n else 0
    if len(data) < tbl:
        raise Bad("stream shorter than its chunk table")
    offs = [0]
    for i in range(n - 1):
        offs.append(int.from_bytes(data[i * esz:(i + 1) * esz], "little"))
    offs.append(len(data) - tbl)
    return [(tbl + offs[i], tbl + offs[i + 1]) for i in range(n)]


def chunk(data, a, b, ulen, algo):
    if b < a or b > len(data):
        raise Bad("chunk table entry out of range")
    c = data[a:b]
    if len(c) == ulen:   # stored uncompressed
        return c
    if len(c) > ulen:
        raise Bad("chunk larger than its data")
    d = lzx(c, ulen) if algo == "lzx" else xpress(c, ulen)
    if len(d) != ulen:
        raise Bad("wrong decompressed size")
    return d


def guess(data, size):
    """The algorithm whose chunk table is consistent and whose first chunk decompresses."""
    for algo in ("xpress4k", "xpress8k", "xpress16k", "lzx"):
        cs = CHUNK[algo]
        try:
            ch = chunks(data, size, cs)
            if any(b < a for a, b in ch):
                continue
            if ch:
                chunk(data, ch[0][0], ch[0][1], min(cs, size), algo)
            return algo
        except Bad:
            continue
    return None


def decompress(data, algo, size):
    """(file data, problem or None) for a :WofCompressedData stream; algo may be "auto"."""
    if algo == "auto":
        algo = guess(data, size)
        if algo is None:
            return bytes(size), "no WOF algorithm fits the stream; written as zeros"
    cs = CHUNK[algo]
    try:
        ch = chunks(data, size, cs)
    except Bad as e:
        return bytes(size), f"{e} ({algo}); written as zeros"
    out = bytearray()
    bad, first = 0, ""
    for i, (a, b) in enumerate(ch):
        ulen = min(cs, size - i * cs)
        try:
            d = chunk(data, a, b, ulen, algo)
        except (Bad, IndexError) as e:
            bad += 1
            if not first:
                first = f"chunk {i}: {e}"
            d = bytes(ulen)
        out += d
    if bad:
        return bytes(out), (f"{bad} of {len(ch)} chunks could not be decompressed ({algo}), "
                            f"written as zeros; first {first}")
    return bytes(out), None
