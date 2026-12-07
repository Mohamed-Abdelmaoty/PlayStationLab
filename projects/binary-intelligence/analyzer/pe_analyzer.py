
from pathlib import Path

import pefile


def analyze_pe(file_path: str) -> dict:
    """
    Extract metadata and security properties from a Windows PE file.
    """

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    try:
        pe = pefile.PE(str(path), fast_load=False)

        machine = pe.FILE_HEADER.Machine

        architectures = {
            0x014C: "x86",
            0x8664: "x64",
            0x01C0: "ARM",
            0x01C4: "ARMv7",
            0xAA64: "ARM64",
        }

        architecture = architectures.get(
            machine, f"Unknown (0x{machine:04X})"
        )

        magic = pe.OPTIONAL_HEADER.Magic

        if magic == 0x10B:
            bits = 32
            format_type = "PE32"
        elif magic == 0x20B:
            bits = 64
            format_type = "PE32+"
        else:
            bits = None
            format_type = "Unknown"

        dll_flags = pe.OPTIONAL_HEADER.DllCharacteristics

        security = {
            "aslr": bool(dll_flags & 0x0040),
            "nx_compat": bool(dll_flags & 0x0100),
            "high_entropy_va": bool(dll_flags & 0x0020),
            "guard_cf": bool(dll_flags & 0x4000),
        }

        sections = []

        for section in pe.sections:
            characteristics = section.Characteristics

            sections.append({
                "name": section.Name.rstrip(b"\x00").decode(
                    "ascii", errors="replace"
                ),
                "virtual_size": section.Misc_VirtualSize,
                "raw_size": section.SizeOfRawData,
                "executable": bool(characteristics & 0x20000000),
                "writable": bool(characteristics & 0x80000000),
            })

        imports = []

        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode(
                    "utf-8", errors="replace"
                )

                imports.append(dll_name)

        return {
            "filename": path.name,
            "format": "PE",
            "pe_type": format_type,
            "architecture": architecture,
            "bits": bits,
            "machine": f"0x{machine:04X}",
            "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
            "entry_point": hex(
                pe.OPTIONAL_HEADER.AddressOfEntryPoint
            ),
            "section_count": len(sections),
            "sections": sections,
            "security": security,
            "imported_dlls": imports,
        }

    except pefile.PEFormatError as error:
        raise ValueError(f"Invalid PE file: {error}") from error
