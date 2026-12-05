"""Sample PDF builders for the validation tests."""
import io, zlib, struct

def make_objstm_pdf(js=False, embedded=False, launch=False):
    """Hand-built PDF 1.5 whose pages AND any unsafe action live inside a compressed
    object stream, with an xref stream. A plain byte scan cannot see them."""
    inner = {
        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
    }
    if js:
        inner[5] = b"<< /S /JavaScript /JS (app.alert(1)) >>"
    if launch:
        inner[5] = b"<< /S /Launch /F (cmd.exe) >>"
    if embedded:
        inner[5] = b"<< /Type /Filespec /F (a.txt) /EF << /F 7 0 R >> >>"
    nums = sorted(inner)
    bodies, header, pos = b"", b"", 0
    for n in nums:
        header += b"%d %d " % (n, pos)
        bodies += inner[n] + b"\n"
        pos += len(inner[n]) + 1
    first = len(header)
    objstm_data = zlib.compress(header + bodies)

    catalog = b"<< /Type /Catalog /Pages 2 0 R"
    if 5 in inner:
        catalog += b" /OpenAction 5 0 R"
    catalog += b" >>"

    out = bytearray(b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
    off1 = len(out)
    out += b"1 0 obj\n" + catalog + b"\nendobj\n"
    off4 = len(out)
    out += (b"4 0 obj\n<< /Type /ObjStm /N %d /First %d /Filter /FlateDecode /Length %d >>\nstream\n"
            % (len(nums), first, len(objstm_data))) + objstm_data + b"\nendstream\nendobj\n"
    off6 = len(out)
    # xref stream entries, W [1 4 2]: type, field2, field3
    entries = [(0, 0, 65535)]                 # obj 0 free
    entries.append((1, off1, 0))              # obj 1
    entries.append((2, 4, nums.index(2)))     # obj 2 in objstm 4
    entries.append((2, 4, nums.index(3)))     # obj 3 in objstm 4
    entries.append((1, off4, 0))              # obj 4
    if 5 in inner:
        entries.append((2, 4, nums.index(5)))  # obj 5 in objstm 4
    else:
        entries.append((0, 0, 0))             # obj 5 free
    entries.append((1, off6, 0))              # obj 6 = xref stream itself
    raw = b"".join(struct.pack(">BIH", t, a, b) for t, a, b in entries)
    xdata = zlib.compress(raw)
    out += (b"6 0 obj\n<< /Type /XRef /Size %d /W [1 4 2] /Root 1 0 R /Filter /FlateDecode /Length %d >>\nstream\n"
            % (len(entries), len(xdata))) + xdata + b"\nendstream\nendobj\n"
    out += b"startxref\n%d\n%%%%EOF\n" % off6
    return bytes(out)


def make_bomb_pdf(inflated_size):
    """PDF whose object stream is tiny on disk but inflates to `inflated_size` bytes."""
    payload = zlib.compress(b"1 0 " + b" " * inflated_size, 9)
    out = bytearray(b"%PDF-1.5\n")
    off1 = len(out)
    out += b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    off4 = len(out)
    out += (b"4 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length %d >>\nstream\n"
            % len(payload)) + payload + b"\nendstream\nendobj\n"
    off6 = len(out)
    entries = [(0, 0, 65535), (1, off1, 0), (2, 4, 0), (1, off4, 0), (0, 0, 0), (0, 0, 0), (1, off6, 0)]
    xdata = zlib.compress(b"".join(struct.pack(">BIH", *e) for e in entries))
    out += (b"6 0 obj\n<< /Type /XRef /Size 7 /W [1 4 2] /Root 1 0 R /Filter /FlateDecode /Length %d >>\nstream\n"
            % len(xdata)) + xdata + b"\nendstream\nendobj\n"
    out += b"startxref\n%d\n%%%%EOF\n" % off6
    return bytes(out)
