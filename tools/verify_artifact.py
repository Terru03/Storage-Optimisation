import argparse
from pathlib import Path


def contains_bytes(path: Path, needles: list[bytes]) -> bool:
    overlap = max((len(item) for item in needles), default=1) - 1
    tail = b""
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            data = tail + chunk
            if any(needle in data for needle in needles):
                return True
            tail = data[-overlap:] if overlap > 0 else b""
    return False


def verify(artifact: Path, source_root: Path) -> list[str]:
    failures: list[str] = []
    needles = []
    # Windows may expand short names, change case or resolve a junction. Build
    # artefacts can contain either spelling. Use strings to retain case differences.
    local_text = {
        text
        for original in (source_root, Path.home())
        for path in (original.absolute(), original.resolve())
        for text in (str(path), str(path).replace("\\", "/"))
    }
    for text in local_text:
        needles.extend([text.encode("utf-8"), text.encode("utf-16-le")])
    for path in artifact.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(artifact)
        lowered = {part.casefold() for part in relative.parts}
        if path.name.casefold() in {"config.json", "secrets.toml"}:
            failures.append(f"forbidden file: {relative}")
        if path.suffix.casefold() == ".pyc" or "__pycache__" in lowered:
            failures.append(f"cache file: {relative}")
        if contains_bytes(path, needles):
            failures.append(f"local machine path embedded: {relative}")
    for name in ("data", "reports"):
        if (artifact / name).exists():
            failures.append(f"app output included: {name}")
    return failures


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("artifact", type=Path)
    parser.add_argument("source_root", type=Path)
    args = parser.parse_args()
    failures = verify(args.artifact.resolve(), args.source_root)
    if failures:
        raise SystemExit("Artifact check failed:\n" + "\n".join(failures))
    print("ARTIFACT_CHECK_OK")


if __name__ == "__main__":
    main()
