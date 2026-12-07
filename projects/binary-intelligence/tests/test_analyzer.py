
import pytest
import struct

from analyzer.main import analyze_binary, detect_format
from analyzer.pe_analyzer import analyze_pe
from analyzer.elf_analyzer import detect_nx


def test_detect_nx_enabled():
    class FakeSegment:
        def __getitem__(self, key):
            if key == "p_type":
                return "PT_GNU_STACK"
            if key == "p_flags":
                return 0x6  # PF_R | PF_W
            raise KeyError(key)

    class FakeELF:
        def iter_segments(self):
            return iter([FakeSegment()])

    assert detect_nx(FakeELF()) is True


def test_detect_nx_disabled():
    class FakeSegment:
        def __getitem__(self, key):
            if key == "p_type":
                return "PT_GNU_STACK"
            if key == "p_flags":
                return 0x7  # PF_R | PF_W | PF_X
            raise KeyError(key)

    class FakeELF:
        def iter_segments(self):
            return iter([FakeSegment()])

    assert detect_nx(FakeELF()) is False


def test_detect_nx_missing_gnu_stack():
    class FakeELF:
        def iter_segments(self):
            return iter([])

    assert detect_nx(FakeELF()) is None


def test_malformed_pe(tmp_path):
    pe_path = tmp_path / "malformed.exe"

    # Has an MZ signature, but no valid PE header.
    pe_path.write_bytes(b"MZ" + b"\x00" * 62)

    with pytest.raises(ValueError, match="Invalid PE file"):
        analyze_binary(str(pe_path))
        
def test_detect_elf():
    assert detect_format("samples/hello") == "ELF"


def test_detect_unknown_format():
    assert detect_format("samples/hello.c") == "UNKNOWN"


def test_analyze_elf():
    result = analyze_binary("samples/hello")

    assert result["format"] == "ELF"
    assert result["architecture"] == "x64"
    assert result["bits"] == 64
    assert result["file_type"] == "PIE"


@pytest.mark.parametrize(
    "binary, expected_security",
    [
        (
            "samples/security_none",
            {
                "pie": False,
                "nx": True,
                "relro": "None",
                "stack_canary": False,
            },
        ),
        (
            "samples/security_partial",
            {
                "pie": False,
                "nx": True,
                "relro": "Partial",
                "stack_canary": True,
            },
        ),
        (
            "samples/security_full",
            {
                "pie": True,
                "nx": True,
                "relro": "Full",
                "stack_canary": True,
            },
        ),
    ],
)
def test_elf_security_features(binary, expected_security):
    result = analyze_binary(binary)

    assert result["format"] == "ELF"
    assert result["security"] == expected_security


def test_unsupported_file():
    with pytest.raises(ValueError, match="Unsupported"):
        analyze_binary("samples/hello.c")


def test_missing_file():
    with pytest.raises(FileNotFoundError):
        analyze_binary("samples/does_not_exist")


def create_minimal_pe(file_path):
    """Create a minimal 64-bit PE fixture for testing."""

    data = bytearray(0x400)

    # DOS header
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)

    # PE signature
    data[0x80:0x84] = b"PE\x00\x00"

    # COFF header
    struct.pack_into(
        "<HHIIIHH",
        data,
        0x84,
        0x8664,  # AMD64
        1,       # Number of sections
        0, 0, 0,
        0xF0,    # Optional header size
        0x0022
    )

    # PE32+ optional header
    optional = 0x98

    struct.pack_into("<H", data, optional, 0x20B)
    struct.pack_into("<I", data, optional + 16, 0x1000)
    struct.pack_into("<Q", data, optional + 24, 0x140000000)
    struct.pack_into("<I", data, optional + 32, 0x1000)
    struct.pack_into("<I", data, optional + 36, 0x200)
    struct.pack_into("<I", data, optional + 56, 0x2000)
    struct.pack_into("<I", data, optional + 60, 0x200)
    struct.pack_into("<H", data, optional + 68, 3)
    struct.pack_into("<H", data, optional + 70, 0x0140)
    struct.pack_into("<I", data, optional + 108, 16)

    # One executable .text section
    section_offset = optional + 0xF0

    struct.pack_into(
        "<8sIIIIIIHHI",
        data,
        section_offset,
        b".text",
        0x10,
        0x1000,
        0x200,
        0x200,
        0, 0,
        0, 0,
        0x60000020
    )

    file_path.write_bytes(data)


def test_analyze_pe(tmp_path):
    pe_path = tmp_path / "minimal.exe"
    create_minimal_pe(pe_path)

    result = analyze_pe(str(pe_path))

    assert result["format"] == "PE"
    assert result["pe_type"] == "PE32+"
    assert result["architecture"] == "x64"
    assert result["bits"] == 64
    assert result["image_base"] == "0x140000000"
    assert result["section_count"] == 1
    assert result["sections"][0]["name"] == ".text"
    assert result["sections"][0]["executable"] is True
    assert result["security"]["aslr"] is True
    assert result["security"]["nx_compat"] is True
    assert result["security"]["high_entropy_va"] is False
    assert result["security"]["guard_cf"] is False
