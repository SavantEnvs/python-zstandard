"""Python drivers for the python-zstandard fuzz targets.

Each public function takes the fuzz input (bytes) and drives the C backend through the public
``zstandard`` API. mayhem/harnesses/pyfuzz.c embeds CPython, compiles the C extension in with
sanitizers, and calls one of these per input (chosen at compile time).

Only the documented rejections are caught (``REJECT``). Any other exception -- SystemError,
TypeError from inside the extension, a failed round-trip ``assert`` -- propagates and aborts the
process, so it is reported as a finding.

Memory bounds come from the library's own contract, not from skipping inputs that misbehave:
``ZstdDecompressor.decompress()`` (and ``multi_decompress_to_buffer``,
``decompress_content_dict_chain``) allocate the frame header's declared content size up front
(docs/api_usage.rst, "decompress() ... the output buffer is allocated to the frame's content
size"), so those calls are only made when ``frame_content_size()`` is within ``MAX_CONTENT``; the
window allocation is bounded with ``max_window_size``.
"""

import io
import struct

import zstandard as zstd

REJECT = (zstd.ZstdError, ValueError, OSError, MemoryError)
MAX_CONTENT = 1 << 24
CHUNK_CAP = 16
OUTPUT_BUDGET = 1 << 24
MIN_WRITE_SIZE = 4096
FORMATS = (zstd.FORMAT_ZSTD1, zstd.FORMAT_ZSTD1_MAGICLESS)


class Bytes:
    """Consume parameters from the front of the input; the rest is the payload."""

    def __init__(self, data):
        self.data = data
        self.pos = 0

    def u8(self):
        if self.pos >= len(self.data):
            return 0
        v = self.data[self.pos]
        self.pos += 1
        return v

    def u16(self):
        return self.u8() | (self.u8() << 8)

    def take(self, n):
        v = self.data[self.pos : self.pos + n]
        self.pos += len(v)
        return v

    def rest(self):
        v = self.data[self.pos :]
        self.pos = len(self.data)
        return v

    def chunks(self, payload):
        """Split payload into fuzz-chosen chunk sizes."""
        out = []
        i = 0
        while i < len(payload):
            n = (self.u8() % 64) + 1 if self.pos < len(self.data) else len(payload)
            out.append(payload[i : i + n])
            i += n
        return out


def _dctx(p, dict_data=None):
    return _dctx_fmt(p, dict_data)[0]


def _dctx_fmt(p, dict_data=None):
    window = 1 << (20 + p.u8() % 5)
    fmt = FORMATS[p.u8() & 1]
    return zstd.ZstdDecompressor(dict_data=dict_data, max_window_size=window, format=fmt), fmt


UNKNOWN_SIZE = (1 << 64) - 1  # ZSTD_CONTENTSIZE_UNKNOWN as reported by FrameParameters


def _content_ok(frame, fmt=zstd.FORMAT_ZSTD1):
    """True when decompress() would allocate at most MAX_CONTENT for this frame.

    A frame without a content size is bounded by max_output_size (or rejected)."""
    try:
        size = zstd.get_frame_parameters(frame, fmt).content_size
    except REJECT:
        return True  # decompress() rejects it before allocating
    return size <= MAX_CONTENT or size == UNKNOWN_SIZE


# --- 1: ZstdDecompressor.stream_reader -----------------------------------------------------------
def decompressor_stream_reader(data):
    p = Bytes(data)
    read_size = 1 + p.u16()
    across = bool(p.u8() & 1)
    use_bytesio = bool(p.u8() & 1)
    ops = p.take(8)
    dctx = _dctx(p)
    frame = p.rest()
    source = io.BytesIO(frame) if use_bytesio else frame
    try:
        reader = dctx.stream_reader(
            source, read_size=read_size, read_across_frames=across, closefd=True
        )
        with reader:
            for op in ops:
                k = op % 8
                n = (op >> 3) * 37 - 1
                if k == 0:
                    reader.read(n)
                elif k == 1:
                    reader.read1(n)
                elif k == 2:
                    reader.readinto(bytearray(max(n, 0)))
                elif k == 3:
                    reader.readinto1(bytearray(max(n, 0)))
                elif k == 4:
                    reader.seek(max(n, 0), io.SEEK_CUR)
                elif k == 5:
                    reader.seek(max(n, 0), io.SEEK_SET)
                elif k == 6:
                    reader.tell()
                    reader.readable()
                else:
                    reader.readall()
        reader.close()
        assert reader.closed
    except REJECT:
        pass


# --- 2: ZstdDecompressor.decompress + frame header functions ------------------------------------
def decompressor_decompress(data):
    p = Bytes(data)
    max_out = p.u16() * 16
    across = bool(p.u8() & 1)
    extra = bool(p.u8() & 1)
    dctx, fmt = _dctx_fmt(p)
    frame = p.rest()
    for fn in (zstd.frame_content_size, zstd.frame_header_size, zstd.get_frame_parameters):
        try:
            fn(frame)
        except REJECT:
            pass
    try:
        params = zstd.get_frame_parameters(frame)
        params.content_size, params.window_size, params.dict_id, params.has_checksum
    except REJECT:
        pass
    if not _content_ok(frame, fmt):
        return
    try:
        dctx.decompress(
            frame, max_output_size=max_out, read_across_frames=across, allow_extra_data=extra
        )
    except REJECT:
        pass


# --- 3: decompressobj ---------------------------------------------------------------------------
def decompressor_decompressobj(data):
    p = Bytes(data)
    write_size = MIN_WRITE_SIZE + p.u16()
    across = bool(p.u8() & 1)
    dctx = _dctx(p)
    n_chunks = p.u8()
    sizes = [1 + p.u8() % CHUNK_CAP for _ in range(n_chunks % 16)]
    payload = p.rest()
    try:
        dobj = dctx.decompressobj(write_size=write_size, read_across_frames=across)
        # decompress() returns all output for its input in one bytes object, grown by one
        # _PyBytes_Resize + copy per write_size-sized step (c-ext/decompressobj.c), so one call costs
        # O(output^2 / write_size). Under ASan (system malloc, quarantine) a single 128 KiB RLE block
        # with write_size=1 already exceeds 2.5 GB RSS. So the driver bounds what it asks for:
        # write_size >= MIN_WRITE_SIZE (still well below one 128 KiB block, so the drain loop runs),
        # at most CHUNK_CAP input bytes per call (a 4-byte RLE block is 128 KiB of output, so <= 512
        # KiB per call), and it stops feeding once the total output passes OUTPUT_BUDGET. No input
        # is rejected before the library runs.
        rest_sizes = [CHUNK_CAP] * (len(payload) // CHUNK_CAP + 1)
        i = 0
        total = 0
        for s in sizes + rest_sizes:
            chunk = payload[i : i + s]
            i += s
            total += len(dobj.decompress(chunk))
            dobj.unused_data, dobj.unconsumed_tail, dobj.eof
            if i >= len(payload) or total > OUTPUT_BUDGET:
                break
        dobj.flush()
        dobj.flush(1)
    except REJECT:
        pass


# --- 4: stream_writer / copy_stream / read_to_iter ----------------------------------------------
def decompressor_stream_writer(data):
    p = Bytes(data)
    sel = p.u8() % 3
    a = 1 + p.u16()
    b = 1 + p.u16()
    flag = bool(p.u8() & 1)
    dctx = _dctx(p)
    payload = p.rest()
    try:
        if sel == 0:
            sink = io.BytesIO()
            with dctx.stream_writer(sink, write_size=a, write_return_read=flag, closefd=False) as w:
                for c in p.chunks(payload[: b % 64 + 1]) + [payload[b % 64 + 1 :]]:
                    w.write(c)
                w.flush()
                w.memory_size()
        elif sel == 1:
            dctx.copy_stream(io.BytesIO(payload), io.BytesIO(), read_size=a, write_size=b)
        else:
            src = io.BytesIO(payload) if flag else payload
            skip = b % 8 if b % 8 < a else 0
            for _ in dctx.read_to_iter(src, read_size=a, write_size=b, skip_bytes=skip):
                pass
    except REJECT:
        pass


# --- 5: BufferWithSegments + multi_decompress_to_buffer -----------------------------------------
def buffer_segments(data):
    p = Bytes(data)
    nseg = p.u8() % 16
    seg_bytes = p.take(16 * nseg)
    threads = (0, 2)[p.u8() & 1]
    payload = p.rest()
    try:
        buf = zstd.BufferWithSegments(payload, seg_bytes)
        n = len(buf)
        buf.size, buf.tobytes()
        for i in range(n):
            s = buf[i]
            s.offset, len(s), s.tobytes(), bytes(memoryview(s))
        coll = zstd.BufferWithSegmentsCollection(buf, buf)
        for i in range(len(coll)):
            coll[i].tobytes()
        coll.size()
        if all(_content_ok(buf[i].tobytes()) for i in range(n)):
            zstd.ZstdDecompressor(max_window_size=1 << 22).multi_decompress_to_buffer(
                buf, threads=threads
            )
    except REJECT:
        pass
    # list-of-frames form with caller-supplied decompressed sizes
    q = Bytes(payload)
    frames = []
    while q.pos < len(payload) and len(frames) < 8:
        frames.append(q.take(1 + q.u8()))
    if not frames:
        return
    sizes = struct.pack("=%dQ" % len(frames), *[(len(f) * 7) % 4096 for f in frames])
    try:
        zstd.ZstdDecompressor(max_window_size=1 << 22).multi_decompress_to_buffer(
            frames, decompressed_sizes=sizes, threads=threads
        )
    except REJECT:
        pass


# --- 6: dictionaries + content-dict chain -------------------------------------------------------
def compression_dict(data):
    p = Bytes(data)
    dict_type = (zstd.DICT_TYPE_AUTO, zstd.DICT_TYPE_RAWCONTENT, zstd.DICT_TYPE_FULLDICT)[p.u8() % 3]
    level = (p.u8() % 22) - 3 or 1
    dlen = p.u16() % 4096
    blob = p.rest()
    dict_bytes, frame = blob[:dlen], blob[dlen:]
    try:
        d = zstd.ZstdCompressionDict(dict_bytes, dict_type=dict_type)
        d.dict_id(), d.as_bytes(), len(d)
        d.precompute_compress(level=level)
        cctx = zstd.ZstdCompressor(level=level, dict_data=d)
        plain = frame[:512]
        out = zstd.ZstdDecompressor(dict_data=d).decompress(cctx.compress(plain))
        assert out == plain, "dictionary round trip mismatch"
    except REJECT:
        d = None
    try:
        if d is not None and _content_ok(frame):
            zstd.ZstdDecompressor(dict_data=d, max_window_size=1 << 22).decompress(frame)
    except REJECT:
        pass
    q = Bytes(blob)
    chain = []
    while q.pos < len(blob) and len(chain) < 8:
        chain.append(q.take(1 + q.u8()))
    if chain and all(_content_ok(f) for f in chain):
        try:
            zstd.ZstdDecompressor(max_window_size=1 << 22).decompress_content_dict_chain(chain)
        except REJECT:
            pass


# --- 7: compression streaming, round-trip checked -----------------------------------------------
def compressor_streaming(data):
    p = Bytes(data)
    sel = p.u8() % 5
    level = (p.u8() % 12) - 2 or 1
    a = 1 + p.u16() % 8192
    b = 1 + p.u16() % 8192
    flag = p.u8()
    plain = p.rest()
    size = len(plain) if flag & 1 else -1
    cctx = zstd.ZstdCompressor(level=level, write_checksum=bool(flag & 2))
    if sel == 0:
        src = io.BytesIO(plain) if flag & 4 else plain
        reader = cctx.stream_reader(src, size=size, read_size=a, closefd=True)
        parts = []
        with reader:
            while True:
                chunk = reader.read1(b) if flag & 8 else reader.read(b)
                if not chunk:
                    break
                parts.append(chunk)
            reader.tell()
        reader.close()
        out = b"".join(parts)
    elif sel == 1:
        sink = io.BytesIO()
        w = cctx.stream_writer(sink, size=size, write_size=a, closefd=False)
        for c in p.chunks(plain[: b]) + [plain[b:]]:
            w.write(c)
            if flag & 4:
                w.flush(zstd.FLUSH_BLOCK)
        w.flush(zstd.FLUSH_FRAME)
        w.close()
        out = sink.getvalue()
    elif sel == 2:
        chunker = cctx.chunker(size=size, chunk_size=a)
        parts = []
        for c in [plain[:b], plain[b:]]:
            parts.extend(chunker.compress(c))
        if flag & 4:
            parts.extend(chunker.flush())
        parts.extend(chunker.finish())
        out = b"".join(parts)
    elif sel == 3:
        src = io.BytesIO(plain) if flag & 4 else plain
        out = b"".join(cctx.read_to_iter(src, size=size, read_size=a, write_size=b))
    else:
        dst = io.BytesIO()
        cctx.copy_stream(io.BytesIO(plain), dst, size=size, read_size=a, write_size=b)
        out = dst.getvalue()
    back = zstd.ZstdDecompressor().decompressobj().decompress(out)
    assert back == plain, "compression round trip mismatch (api %d)" % sel


# --- 8: compression parameters ------------------------------------------------------------------
def compression_params(data):
    p = Bytes(data)
    kw = dict(
        window_log=(0, 10 + p.u8() % 11)[p.u8() & 1],
        chain_log=(0, 6 + p.u8() % 18)[p.u8() & 1],
        hash_log=(0, 6 + p.u8() % 18)[p.u8() & 1],
        search_log=p.u8() % 12,
        min_match=p.u8() % 9,
        target_length=p.u16() % 1024,
        strategy=p.u8() % 10 - 1,
        write_content_size=p.u8() & 1,
        write_checksum=p.u8() & 1,
        enable_ldm=p.u8() & 1,
        ldm_hash_log=p.u8() % 21,
        ldm_min_match=p.u8() % 20,
        force_max_window=p.u8() & 1,
        compression_level=p.u8() % 20 - 2,
    )
    threads = (0, 0, 0, 2)[p.u8() % 4]
    plain = p.rest()
    try:
        params = zstd.ZstdCompressionParameters(**kw)
        params.estimated_compression_context_size()
        cctx = zstd.ZstdCompressor(compression_params=params)
        c1 = cctx.compress(plain)
        cobj = cctx.compressobj()
        c2 = cobj.compress(plain[: len(plain) // 2])
        c2 += cobj.flush(zstd.COMPRESSOBJ_FLUSH_BLOCK)
        c2 += cobj.compress(plain[len(plain) // 2 :])
        c2 += cobj.flush()
    except REJECT:
        return
    dctx = zstd.ZstdDecompressor()
    assert dctx.decompressobj().decompress(c1) == plain, "compress() round trip mismatch"
    assert dctx.decompressobj().decompress(c2) == plain, "compressobj round trip mismatch"
    if plain:
        q = Bytes(plain)
        pieces = []
        while q.pos < len(plain) and len(pieces) < 8:
            pieces.append(q.take(1 + q.u8()))
        try:
            res = zstd.ZstdCompressor(level=kw["compression_level"] or 1).multi_compress_to_buffer(
                pieces, threads=threads
            )
        except REJECT:
            return
        # Library contract: one output segment per input. Upstream bug: with threads > 1, zero-length
        # inputs after the first worker's split are never compressed (compress_from_datasources only
        # runs the last worker `if (workerBytes)`), e.g. multi_compress_to_buffer([b"a" * 100, b""],
        # threads=2) returns 1 segment.
        assert len(res) == len(pieces), (
            "multi_compress_to_buffer returned %d segments for %d inputs (threads=%d, sizes=%r)"
            % (len(res), len(pieces), threads, [len(x) for x in pieces])
        )
        for i, piece in enumerate(pieces):
            assert dctx.decompress(res[i].tobytes()) == piece, "multi_compress round trip"


# --- 9: train_dictionary ------------------------------------------------------------------------
def train_dictionary(data):
    p = Bytes(data)
    dict_size = 256 + p.u16() % 4096
    k = 16 + p.u8() % 48
    d = (6, 8)[p.u8() & 1]
    f = 10 + p.u8() % 6
    level = p.u8() % 6
    payload = p.rest()
    samples = [s for s in payload.split(b"\n") if s][:64]
    if not samples:
        return
    try:
        dct = zstd.train_dictionary(
            dict_size, samples, k=k, d=d, f=f, steps=1, level=level, threads=0, accel=1
        )
    except REJECT:
        return
    dct.dict_id()
    cctx = zstd.ZstdCompressor(dict_data=dct)
    out = zstd.ZstdDecompressor(dict_data=dct).decompress(cctx.compress(samples[0]))
    assert out == samples[0], "trained dictionary round trip mismatch"
