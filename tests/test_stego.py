"""W3-P2-T1: LSB steganography (stego.py). Synthetic images only; nothing touches the disk.

The tests read and write frames with their OWN bit routines (getdata based, not the
tobytes based code in stego.py), so a bug shared by embed and extract cannot hide behind
a round trip.
"""

import builtins
import hashlib
import io
import random
import struct
import unittest
import zlib
from unittest import mock

from PIL import Image

import stego
from stego import StegoError, embed, extract

PAYLOAD_EXAMPLE = '{"v":1,"link":"A7F3C2","recipient":"Hostel X"}'


# ------------------------------------------------------------ independent helpers ---

def make_rgb(size=(64, 64), seed=1):
    """A noisy RGB image, so LSBs start random (no accidental all-zero frame)."""
    rng = random.Random(seed)
    width, height = size
    image = Image.new("RGB", size)
    image.putdata([(rng.randrange(256), rng.randrange(256), rng.randrange(256))
                   for _ in range(width * height)])
    return image


def channels(image):
    """Flat R, G, B list in row-major order (pixel access, not the deprecated getdata)."""
    pixels = image.load()
    width, height = image.size
    return [value for y in range(height) for x in range(width) for value in pixels[x, y][:3]]


def read_frame_bytes(image, count):
    """First `count` bytes hidden in the LSBs, MSB first, one bit per channel."""
    bits = [value & 1 for value in channels(image)[: count * 8]]
    out = bytearray()
    for index in range(count):
        byte = 0
        for bit in bits[index * 8:index * 8 + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)


def build_frame(payload, magic=b"SDD3", length=None, crc=None):
    length = len(payload) if length is None else length
    head = magic + struct.pack(">H", length)
    if crc is None:
        crc = zlib.crc32(head + payload) & 0xFFFFFFFF
    return head + payload + struct.pack(">I", crc)


def write_frame(image, frame):
    """Hand-write raw bytes into the LSBs of a copy of image (independent of stego.py)."""
    values = channels(image)
    for position in range(len(frame) * 8):
        bit = (frame[position // 8] >> (7 - position % 8)) & 1
        values[position] = (values[position] & 0xFE) | bit
    out = Image.new("RGB", image.size)
    out.putdata(list(zip(values[0::3], values[1::3], values[2::3])))
    return out


def digest(image):
    return hashlib.sha256(image.mode.encode() + repr(image.size).encode() + image.tobytes()).hexdigest()


def flip_lsb(image, channel_index):
    values = channels(image)
    values[channel_index] ^= 1
    out = Image.new("RGB", image.size)
    out.putdata(list(zip(values[0::3], values[1::3], values[2::3])))
    return out


def png_roundtrip(image):
    buffer = io.BytesIO()
    image.save(buffer, "PNG")
    return Image.open(io.BytesIO(buffer.getvalue()))


# ------------------------------------------------------------------- tests ---

class InterfaceTests(unittest.TestCase):
    def test_stego_error_is_a_value_error(self):
        self.assertTrue(issubclass(StegoError, ValueError))

    def test_signatures_and_constants_match_the_contract(self):
        import inspect
        self.assertEqual(list(inspect.signature(embed).parameters), ["img", "text"])
        self.assertEqual(list(inspect.signature(extract).parameters), ["img"])
        self.assertEqual(stego.MAGIC, b"SDD3")
        self.assertEqual(stego.MAX_PAYLOAD_BYTES, 512)


class FrameLayoutTests(unittest.TestCase):
    """The on-pixel layout is exactly: magic, 2-byte big-endian length, payload, CRC32."""

    def test_frame_bytes_are_exactly_as_specified(self):
        image = make_rgb()
        marked = embed(image, "Hello")
        expected = build_frame(b"Hello")
        self.assertEqual(len(expected), 4 + 2 + 5 + 4)
        self.assertEqual(read_frame_bytes(marked, len(expected)), expected)

    def test_length_field_is_big_endian_and_counts_utf8_bytes(self):
        text = "Z\u00fcrich \u5f20\u4f1f"                     # 2-byte and 3-byte characters
        payload = text.encode("utf-8")
        self.assertGreater(len(payload), len(text))
        marked = embed(make_rgb(), text)
        raw = read_frame_bytes(marked, 6)
        self.assertEqual(raw[:4], b"SDD3")
        self.assertEqual(raw[4:6], struct.pack(">H", len(payload)))
        self.assertEqual(read_frame_bytes(marked, 10 + len(payload)), build_frame(payload))

    def test_two_byte_length_really_is_two_bytes(self):
        payload = b"a" * 300                                    # needs the high byte (0x012C)
        marked = embed(make_rgb((64, 64)), payload.decode())
        self.assertEqual(read_frame_bytes(marked, 6)[4:6], b"\x01\x2c")

    def test_crc_covers_magic_length_and_payload(self):
        marked = embed(make_rgb(), "abc")
        frame = read_frame_bytes(marked, 4 + 2 + 3 + 4)
        self.assertEqual(frame[-4:], struct.pack(">I", zlib.crc32(frame[:-4]) & 0xFFFFFFFF))

    def test_only_lsbs_of_the_needed_channels_change(self):
        image = make_rgb()
        marked = embed(image, "Hello")
        frame_bits = len(build_frame(b"Hello")) * 8
        before, after = channels(image), channels(marked)
        for position, (a, b) in enumerate(zip(before, after)):
            if position < frame_bits:
                self.assertEqual(a >> 1, b >> 1, f"channel {position}: more than the LSB changed")
            else:
                self.assertEqual(a, b, f"channel {position}: changed beyond the frame")

    def test_embed_never_changes_a_channel_by_more_than_one(self):
        image = make_rgb()
        marked = embed(image, "x" * 512)
        self.assertLessEqual(max(abs(a - b) for a, b in zip(channels(image), channels(marked))), 1)


class EmbedInputTests(unittest.TestCase):
    def test_input_image_is_not_mutated_and_a_new_image_is_returned(self):
        image = make_rgb()
        before = digest(image)
        marked = embed(image, "Hello")
        self.assertIsNot(marked, image)
        self.assertEqual(digest(image), before)
        self.assertEqual((marked.mode, marked.size), ("RGB", image.size))
        self.assertNotEqual(digest(marked), before)             # something was written

    def test_round_trip_ascii_unicode_and_json(self):
        for text in ("Hello", "Z\u00fcrich B\u00fcro", "\u0639\u062b\u0645\u0627\u0646", "\U0001f600 Smith",
                     "line1\nline2\t\"quoted\" \\ back", PAYLOAD_EXAMPLE, "x" * 512):
            with self.subTest(text=text[:20]):
                self.assertEqual(extract(embed(make_rgb(), text)), text)

    def test_round_trip_for_odd_image_shapes(self):
        for size in ((64, 64), (1, 3000), (3, 1500), (7, 700), (5000, 1), (200, 3)):
            with self.subTest(size=size):
                self.assertEqual(extract(embed(make_rgb(size), "shape test")), "shape test")

    def test_payload_limit_is_512_bytes(self):
        big = make_rgb((64, 64))
        self.assertEqual(extract(embed(big, "a" * 512)), "a" * 512)
        with self.assertRaisesRegex(StegoError, "payload must be 1 to 512 bytes"):
            embed(big, "a" * 513)
        # the limit counts BYTES: 171 three-byte characters are 513 bytes
        with self.assertRaisesRegex(StegoError, "payload must be 1 to 512 bytes"):
            embed(big, "\u5f20" * 171)
        self.assertEqual(extract(embed(big, "\u5f20" * 170)), "\u5f20" * 170)

    def test_empty_or_non_string_text_is_rejected(self):
        for bad in ("", None, b"bytes", 5, ["a"], 1.5):
            with self.subTest(text=bad):
                with self.assertRaises(StegoError):
                    embed(make_rgb(), bad)

    def test_text_that_cannot_be_utf8_is_rejected(self):
        with self.assertRaisesRegex(StegoError, "not valid UTF-8"):
            embed(make_rgb(), "bad \ud800 surrogate")

    def test_only_rgb_images_are_accepted(self):
        base = make_rgb()
        for mode in ("L", "RGBA", "P", "CMYK", "1", "LA"):
            with self.subTest(mode=mode):
                with self.assertRaisesRegex(StegoError, "RGB mode"):
                    embed(base.convert(mode), "x")
        for bad in (None, b"bytes", "image.png", 5):
            with self.subTest(kind=type(bad).__name__):
                with self.assertRaisesRegex(StegoError, "PIL image"):
                    embed(bad, "x")

    def test_capacity_boundary_is_exact(self):
        # payload "ab" -> frame of 12 bytes = 96 bits = 32 pixels
        self.assertEqual(extract(embed(make_rgb((8, 4)), "ab")), "ab")      # 32 pixels: exact fit
        self.assertEqual(extract(embed(make_rgb((32, 1)), "ab")), "ab")
        for size in ((31, 1), (1, 31), (5, 6)):                              # 31, 31 and 30 pixels
            with self.subTest(size=size):
                with self.assertRaisesRegex(StegoError, "too small"):
                    embed(make_rgb(size), "ab")

    def test_capacity_is_checked_before_any_pixel_is_read(self):
        tiny = make_rgb((4, 4))
        with mock.patch.object(Image.Image, "crop", side_effect=AssertionError("pixels were read")), \
                mock.patch.object(Image.Image, "tobytes", side_effect=AssertionError("pixels were read")), \
                mock.patch.object(Image.Image, "paste", side_effect=AssertionError("pixels were written")):
            with self.assertRaises(StegoError):
                embed(tiny, "x" * 400)

    def test_error_messages_never_echo_the_text(self):
        secret = "Recipient-PII-98765"
        for call in (lambda: embed(make_rgb((2, 2)), secret), lambda: embed(make_rgb().convert("L"), secret),
                     lambda: embed(make_rgb(), secret + "\ud800")):
            with self.assertRaises(StegoError) as caught:
                call()
            self.assertNotIn(secret, str(caught.exception))


class ExtractTests(unittest.TestCase):
    def setUp(self):
        self.text = "Hello"
        self.marked = embed(make_rgb(), self.text)
        self.assertEqual(extract(self.marked), self.text)       # every test starts from a valid mark

    def test_unmarked_images_return_none(self):
        noise = make_rgb(seed=7)
        for image in (noise, Image.new("RGB", (64, 64), (0, 0, 0)), Image.new("RGB", (64, 64), (255, 255, 255)),
                      Image.new("RGB", (1, 1)), Image.new("RGB", (3, 5))):
            with self.subTest(size=image.size):
                self.assertIsNone(extract(image))

    def test_one_flipped_magic_bit_removes_the_marker(self):
        for channel in (0, 7, 8, 15, 16, 31):                   # one bit in each of the four magic bytes
            with self.subTest(channel=channel):
                self.assertIsNone(extract(flip_lsb(self.marked, channel)))

    def test_flipped_length_bits_are_rejected(self):
        # length bytes sit at bits 32..47; every single-bit change must be refused (CRC or bounds)
        for channel in range(32, 48):
            with self.subTest(channel=channel):
                self.assertIsNone(extract(flip_lsb(self.marked, channel)))

    def test_flipped_payload_and_crc_bits_are_rejected_by_the_crc(self):
        for channel in (48, 55, 56, 87, 88, 95, 96, 119):       # payload bytes, then the CRC
            with self.subTest(channel=channel):
                damaged = flip_lsb(self.marked, channel)
                self.assertNotEqual(digest(damaged), digest(self.marked))
                self.assertIsNone(extract(damaged))

    def test_hand_written_valid_frame_is_accepted(self):
        # proves the test-side writer matches the spec, and that the CRC is NOT authentication
        forged = write_frame(make_rgb(seed=3), build_frame(PAYLOAD_EXAMPLE.encode()))
        self.assertEqual(extract(forged), PAYLOAD_EXAMPLE)

    def test_bad_lengths_return_none_without_raising(self):
        base = make_rgb((64, 64), seed=4)
        good = build_frame(b"abc")
        self.assertEqual(extract(write_frame(base, good)), "abc")
        for label, frame in (
            ("zero length", build_frame(b"", length=0)),
            ("513", build_frame(b"a" * 513, length=513)),
            ("65535", build_frame(b"abc", length=65535)),
            ("longer than the data present", build_frame(b"abc", length=100)),
            ("shorter than the data present", build_frame(b"abcdef", length=2)),
        ):
            with self.subTest(case=label):
                self.assertIsNone(extract(write_frame(base, frame)))

    def test_frame_larger_than_the_image_returns_none(self):
        small = make_rgb((10, 4))                                # 120 bits = 15 bytes of capacity
        header_only = build_frame(b"x" * 20)[:6]                 # magic + length 20, rest missing
        marked = write_frame(small, header_only)
        calls = []
        real = Image.Image.crop

        def spy(self, *args, **kwargs):
            calls.append(args)
            return real(self, *args, **kwargs)

        with mock.patch.object(Image.Image, "crop", spy):
            self.assertIsNone(extract(marked))
        self.assertEqual(len(calls), 1)      # only the header was read; the oversized frame never was

    def test_image_smaller_than_the_header_returns_none(self):
        self.assertIsNone(extract(Image.new("RGB", (4, 4))))     # 48 bits: header fits, magic absent
        self.assertIsNone(extract(Image.new("RGB", (2, 2))))     # 12 bits: not even the header

    def test_valid_crc_but_invalid_utf8_returns_none(self):
        base = make_rgb(seed=5)
        self.assertEqual(extract(write_frame(base, build_frame(b"ok"))), "ok")
        for bad in (b"\xff\xfe", b"abc\x80", b"\xc3"):           # CRC is correct, UTF-8 is not
            with self.subTest(payload=bad):
                self.assertIsNone(extract(write_frame(base, build_frame(bad))))

    def test_valid_crc_with_wrong_magic_returns_none(self):
        base = make_rgb(seed=6)
        for magic in (b"SDD2", b"sdd3", b"SDD4", b"\x00\x00\x00\x00"):
            with self.subTest(magic=magic):
                self.assertIsNone(extract(write_frame(base, build_frame(b"abc", magic=magic))))

    def test_rgba_with_opaque_alpha_still_extracts_other_modes_do_not(self):
        self.assertEqual(extract(self.marked.convert("RGBA")), self.text)
        for mode in ("L", "P", "CMYK", "1", "LA"):
            with self.subTest(mode=mode):
                self.assertIsNone(extract(self.marked.convert(mode)))

    def test_non_images_raise_stego_error(self):
        for bad in (None, b"bytes", "x.png", 3):
            with self.subTest(kind=type(bad).__name__):
                with self.assertRaises(StegoError):
                    extract(bad)

    def test_extract_does_not_modify_the_image(self):
        before = digest(self.marked)
        extract(self.marked)
        self.assertEqual(digest(self.marked), before)

    def test_only_the_first_rows_are_read_for_a_large_image(self):
        image = Image.new("RGB", (4000, 3000), (10, 20, 30))
        marked = embed(image, PAYLOAD_EXAMPLE)
        sizes = []
        real = Image.Image.tobytes

        def spy(self, *args, **kwargs):
            data = real(self, *args, **kwargs)
            sizes.append(len(data))
            return data

        with mock.patch.object(Image.Image, "tobytes", spy):
            self.assertEqual(extract(marked), PAYLOAD_EXAMPLE)
        self.assertTrue(sizes)
        self.assertLess(max(sizes), 100_000)                    # not the 36 MB of the whole image


class SurvivalTests(unittest.TestCase):
    """What the mark does and does not survive. These document the stated limitations."""

    def setUp(self):
        self.marked = embed(make_rgb((200, 150), seed=9), PAYLOAD_EXAMPLE)

    def test_lossless_png_copy_keeps_the_mark(self):
        self.assertEqual(extract(png_roundtrip(self.marked).convert("RGB")), PAYLOAD_EXAMPLE)
        self.assertEqual(extract(png_roundtrip(self.marked)), PAYLOAD_EXAMPLE)

    def test_png_with_alpha_channel_keeps_the_mark(self):
        self.assertEqual(extract(png_roundtrip(self.marked.convert("RGBA"))), PAYLOAD_EXAMPLE)

    def test_jpeg_resize_crop_and_screenshot_style_changes_destroy_the_mark(self):
        buffer = io.BytesIO()
        self.marked.save(buffer, "JPEG", quality=95)
        jpeg = Image.open(io.BytesIO(buffer.getvalue())).convert("RGB")
        self.assertIsNone(extract(jpeg))
        self.assertIsNone(extract(self.marked.resize((199, 150))))
        self.assertIsNone(extract(self.marked.crop((0, 1, 200, 150))))      # top row removed
        self.assertIsNone(extract(self.marked.convert("L").convert("RGB")))


class NoSideEffectTests(unittest.TestCase):
    def test_no_file_is_opened_for_writing(self):
        real_open = builtins.open

        def guarded(file, mode="r", *args, **kwargs):
            if any(flag in str(mode) for flag in "wax+"):
                raise AssertionError(f"write attempt: {file!r}")
            return real_open(file, mode, *args, **kwargs)

        with mock.patch.object(builtins, "open", guarded):
            self.assertEqual(extract(embed(make_rgb(), "no disk")), "no disk")


class TracePayloadBuildTests(unittest.TestCase):
    def test_matches_the_contract_example_exactly(self):
        self.assertEqual(stego.build_trace_payload("A7F3C2", "Hostel X"), PAYLOAD_EXAMPLE)

    def test_only_link_and_recipient_can_be_supplied(self):
        import inspect
        self.assertEqual(list(inspect.signature(stego.build_trace_payload).parameters),
                         ["link_public_id", "recipient"])

    def test_link_id_must_be_six_uppercase_hex_characters(self):
        self.assertEqual(stego.build_trace_payload("0123AB", "r"), '{"v":1,"link":"0123AB","recipient":"r"}')
        for bad in ("a7f3c2", "A7F3C", "A7F3C22", "G7F3C2", "A7F3C2\n", " A7F3C2", "", None, 123456, b"A7F3C2",
                    "A7F3\u0663C", "\uff21\uff17\uff26\uff13\uff23\uff12"):
            with self.subTest(link=bad):
                with self.assertRaisesRegex(StegoError, "link_public_id"):
                    stego.build_trace_payload(bad, "Hostel X")

    def test_recipient_must_be_one_to_sixty_characters(self):
        for good in ("a", "x" * 60, "\u5f20" * 60):
            with self.subTest(length=len(good)):
                self.assertIn(good, stego.build_trace_payload("A7F3C2", good))
        for bad in ("", "x" * 61, None, 5, b"bytes", ["a"]):
            with self.subTest(recipient=bad):
                with self.assertRaisesRegex(StegoError, "recipient"):
                    stego.build_trace_payload("A7F3C2", bad)

    def test_worst_case_payload_always_fits_the_frame_limit(self):
        for recipient in ('"' * 60, "\\" * 60, "\x01" * 60, "\U0001f600" * 60, "\u5f20" * 60):
            with self.subTest(recipient=recipient[:3].encode("unicode_escape")):
                payload = stego.build_trace_payload("FFFFFF", recipient)
                self.assertLessEqual(len(payload.encode("utf-8")), stego.MAX_PAYLOAD_BYTES)
                self.assertEqual(extract(embed(make_rgb((64, 64)), payload)), payload)


class TracePayloadParseTests(unittest.TestCase):
    GOOD = '{"v":1,"link":"A7F3C2","recipient":"Hostel X"}'

    def test_round_trip(self):
        self.assertEqual(stego.parse_trace_payload(self.GOOD), ("A7F3C2", "Hostel X"))
        for recipient in ("Z\u00fcrich", '"quoted"', "back\\slash", "\U0001f600", "tab\there", "x" * 60):
            with self.subTest(recipient=recipient):
                built = stego.build_trace_payload("0A1B2C", recipient)
                self.assertEqual(stego.parse_trace_payload(built), ("0A1B2C", recipient))

    def test_duplicate_keys_are_refused_by_the_parser_hook_itself(self):
        import json
        duplicated = '{"v":1,"link":"A7F3C2","recipient":"a","recipient":"b"}'
        with self.assertRaises(ValueError):
            json.loads(duplicated, object_pairs_hook=stego._reject_duplicate_keys)
        self.assertEqual(json.loads(self.GOOD, object_pairs_hook=stego._reject_duplicate_keys)["v"], 1)

    def test_every_deviation_from_the_schema_is_refused(self):
        self.assertEqual(stego.parse_trace_payload(self.GOOD), ("A7F3C2", "Hostel X"))   # reason check
        cases = {
            "not a string": None, "bytes": self.GOOD.encode(), "empty": "", "not json": "Hostel X",
            "list": "[1,2,3]", "number": "1", "null": "null",
            "extra key": '{"v":1,"link":"A7F3C2","recipient":"Hostel X","ip":"127.0.0.1"}',
            "missing recipient": '{"v":1,"link":"A7F3C2"}', "missing v": '{"link":"A7F3C2","recipient":"r"}',
            "other keys": '{"v":1,"link":"A7F3C2","who":"r"}',
            "v is 2": '{"v":2,"link":"A7F3C2","recipient":"r"}',
            "v is a string": '{"v":"1","link":"A7F3C2","recipient":"r"}',
            "v is true": '{"v":true,"link":"A7F3C2","recipient":"r"}',
            "v is 1.0": '{"v":1.0,"link":"A7F3C2","recipient":"r"}',
            "lowercase link": '{"v":1,"link":"a7f3c2","recipient":"r"}',
            "short link": '{"v":1,"link":"A7F3C","recipient":"r"}',
            "long link": '{"v":1,"link":"A7F3C2A","recipient":"r"}',
            "link not hex": '{"v":1,"link":"A7F3CZ","recipient":"r"}',
            "link is a number": '{"v":1,"link":123456,"recipient":"r"}',
            "empty recipient": '{"v":1,"link":"A7F3C2","recipient":""}',
            "61 char recipient": '{"v":1,"link":"A7F3C2","recipient":"' + "x" * 61 + '"}',
            "recipient is a number": '{"v":1,"link":"A7F3C2","recipient":5}',
            "recipient is null": '{"v":1,"link":"A7F3C2","recipient":null}',
            "duplicate recipient": '{"v":1,"link":"A7F3C2","recipient":"a","recipient":"b"}',
            "duplicate link": '{"v":1,"link":"A7F3C2","link":"FFFFFF","recipient":"b"}',
            "spaces after colon": '{"v": 1,"link":"A7F3C2","recipient":"r"}',
            "trailing newline": self.GOOD + "\n",
            "trailing data": self.GOOD + "{}",
            "key order swapped": '{"link":"A7F3C2","v":1,"recipient":"r"}',
            "escaped unicode": '{"v":1,"link":"A7F3C2","recipient":"Z\\u00fcrich"}',
            "lone surrogate escape": '{"v":1,"link":"A7F3C2","recipient":"\\ud800"}',
            "NaN": '{"v":NaN,"link":"A7F3C2","recipient":"r"}',
            "deep nesting": "[" * 600 + "]" * 600,
            "huge integer": '{"v":' + "9" * 5000 + ',"link":"A7F3C2","recipient":"r"}',
        }
        for label, text in cases.items():
            with self.subTest(case=label):
                self.assertIsNone(stego.parse_trace_payload(text))


if __name__ == "__main__":
    unittest.main()
