
import json
import sys
from pathlib import Path

from analyzer.elf_analyzer import analyze_elf
from analyzer.pe_analyzer import analyze_pe


def detect_format(file_path: str) -> str:
    """Detect executable format using file signatures."""

    with open(file_path, "rb") as binary:
        magic = binary.read(4)

    if magic.startswith(b"\x7fELF"):
        return "ELF"

    if magic[:2] == b"MZ":
        return "PE"

    return "UNKNOWN"


def analyze_binary(file_path: str) -> dict:
    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    binary_format = detect_format(file_path)

    if binary_format == "ELF":
        return analyze_elf(file_path)

    if binary_format == "PE":
        return analyze_pe(file_path)

    raise ValueError("Unsupported binary format")



def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Analyze ELF and PE executable files."
    )

    parser.add_argument(
        "binary",
        help="Path to the executable to analyze"
    )

    parser.add_argument(
        "-o",
        "--output",
        help="Path to save the JSON report"
    )

    args = parser.parse_args()

    try:
        result = analyze_binary(args.binary)
        report = json.dumps(result, indent=4)

        if args.output:
            output_path = Path(args.output)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(report + "\n", encoding="utf-8")
            print(f"Report saved to: {output_path}")
        else:
            print(report)

    except (OSError, ValueError) as error:
        print(f"Analysis failed: {error}", file=sys.stderr)
        sys.exit(1)



if __name__ == "__main__":
    main()
