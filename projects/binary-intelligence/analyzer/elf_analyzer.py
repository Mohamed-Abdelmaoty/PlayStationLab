
from pathlib import Path

from elftools.elf.elffile import ELFFile

def detect_nx(elf) -> bool | None:
    """Detect whether the ELF requests a non-executable stack.

    Returns:
        True: GNU_STACK exists without execute permission.
        False: GNU_STACK exists with execute permission.
        None: GNU_STACK is absent; status is unknown.
    """

    for segment in elf.iter_segments():
        if segment["p_type"] == "PT_GNU_STACK":
            # PF_X = 0x1
            return not bool(segment["p_flags"] & 0x1)

    return None

def analyze_elf(file_path: str) -> dict:
    """Extract metadata and security properties from an ELF executable."""

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    with path.open("rb") as binary:
        elf = ELFFile(binary)

        interpreter = None
        has_relro = False

        for segment in elf.iter_segments():
            segment_type = segment["p_type"]

            if segment_type == "PT_INTERP":
                interpreter = segment.get_interp_name()

            elif segment_type == "PT_GNU_RELRO":
                has_relro = True

        nx_status = detect_nx(elf)
        elf_type = elf.header["e_type"]

        if elf_type == "ET_EXEC":
            file_type = "EXEC"
        elif elf_type == "ET_DYN" and interpreter:
            file_type = "PIE"
        elif elf_type == "ET_DYN":
            file_type = "Shared Object or PIE"
        else:
            file_type = str(elf_type)

        # Check whether immediate binding is enabled.
        bind_now = False

        for section in elf.iter_sections():
            if section["sh_type"] == "SHT_DYNAMIC":
                for tag in section.iter_tags():
                    tag_type = tag.entry.d_tag

                    if tag_type == "DT_BIND_NOW":
                        bind_now = True

                    elif tag_type == "DT_FLAGS":
                        bind_now |= bool(tag.entry.d_val & 0x8)

                    elif tag_type == "DT_FLAGS_1":
                        bind_now |= bool(tag.entry.d_val & 0x1)

        if has_relro and bind_now:
            relro_status = "Full"
        elif has_relro:
            relro_status = "Partial"
        else:
            relro_status = "None"

        # Look for stack-protector symbols.
        stack_canary = False

        for section in elf.iter_sections():
            if section["sh_type"] in ("SHT_SYMTAB", "SHT_DYNSYM"):
                for symbol in section.iter_symbols():
                    if symbol.name in (
                        "__stack_chk_fail",
                        "__stack_chk_guard",
                    ):
                        stack_canary = True
                        break

            if stack_canary:
                break

        sections = []

        for section in elf.iter_sections():
            sections.append({
                "name": section.name,
                "type": str(section["sh_type"]),
                "size": section["sh_size"],
            })

        security = {
            "pie": file_type == "PIE",
            "nx": nx_status,
            "relro": relro_status,
            "stack_canary": stack_canary,
        }

        return {
            "filename": path.name,
            "format": "ELF",
            "architecture": elf.get_machine_arch(),
            "bits": elf.elfclass,
            "endianness": (
                "little" if elf.little_endian else "big"
            ),
            "file_type": file_type,
            "entry_point": hex(elf.header["e_entry"]),
            "interpreter": interpreter,
            "section_count": len(sections),
            "sections": sections,
            "security": security,
        }
