from __future__ import annotations
from pathlib import Path
import re
import logging
from .common import ImportResult, ParseIssue, record, missing_counts

SOURCE = {"source_id":"rand_securing_ai_model_weights", "source_name":"RAND: Securing AI Model Weights",
 "source_url":"https://www.rand.org/pubs/research_reports/RRA2849-1.html",
 "licence":"Copyrighted RAND publication. Store only metadata and concise summaries; consult RAND terms before redistribution."}
CHAPTER = re.compile(r"^\s*CHAPTER\s+(\d+)\s*$", re.IGNORECASE)

def read_text(path: Path) -> str:
    if path.suffix.lower() == ".pdf":
        try: from pypdf import PdfReader
        except ImportError as exc: raise RuntimeError("PDF import requires optional dependency pypdf") from exc
        logging.getLogger("pypdf._cmap").setLevel(logging.ERROR)
        return "\n".join(page.extract_text() or "" for page in PdfReader(str(path)).pages)
    return path.read_text(encoding="utf-8", errors="replace")


def extract_vector_table(path: Path) -> list[tuple[str, str]]:
    """Read RAND Table 5.1 by PDF column positions; reject unexpected layouts."""
    from pypdf import PdfReader
    reader = PdfReader(str(path))
    page = next((page for page in reader.pages if "TABLE 5.1" in (page.extract_text() or "")), None)
    if page is None:
        return []
    rows: dict[int, list[tuple[float, str]]] = {}
    def collect(text, cm, tm, font_dict, font_size):
        x, y = tm[4], tm[5]
        if 180 < y < 700 and (80 <= x < 200 or 200 <= x < 400) and text.strip():
            rows.setdefault(round(y), []).append((x, text))
    page.extract_text(visitor_text=collect)

    category_lines = []
    for y, fragments in rows.items():
        if y < 250:  # Footnotes below the table are not category labels.
            continue
        left = "".join(text for x, text in sorted(fragments) if x < 200)
        left = " ".join(left.replace("•", "").split())
        if (left and left.casefold() != "attack category attack vector"
                and "zero-days are vulnerabilities" not in left.casefold()):
            category_lines.append((y, left))
    category_lines.sort(reverse=True)
    category_groups: list[list[tuple[int, str]]] = []
    for y, line in category_lines:
        if category_groups and category_groups[-1][-1][0] - y <= 11:
            category_groups[-1].append((y, line))
        else:
            category_groups.append([(y, line)])
    categories = [(max(y for y, _ in group), " ".join(line for _, line in group)) for group in category_groups]

    vectors: list[tuple[int, str]] = []
    current: list[str] | None = None
    for y, fragments in sorted(rows.items(), reverse=True):
        has_bullet = any("•" in text for _, text in fragments)
        right = "".join(text for x, text in sorted(fragments) if x >= 200).replace("•", "")
        right = " ".join(right.split())
        if has_bullet:
            if current:
                vectors.append((int(current[0]), "".join(current[1:])))
            current = [str(y), right]
        elif current and right:
            previous = current[-1]
            separator = "" if len(previous.split()[-1]) <= 3 else " "
            current[-1] = previous + separator + right
    if current:
        vectors.append((int(current[0]), "".join(current[1:])))

    def clean(value: str) -> str:
        value = " ".join(value.split())
        value = re.sub(r"\b([A-Z][a-z]{0,2})\s+([a-z]{2,})\b", r"\1\2", value)
        value = re.sub(r"\bt\s+o\b", "to", value)
        value = re.sub(r"\s+a$", "", value) if "zero-days" in value else value
        return value.strip(" .")

    if len(categories) != 9 or len(vectors) != 38:
        return []
    extracted = []
    for y, title in vectors:
        eligible = [item for item in categories if item[0] >= y]
        if not eligible:
            return []
        category = min(eligible, key=lambda item: item[0] - y)[1]
        extracted.append((clean(category), clean(title)))
    if any(not category or not title for category, title in extracted):
        return []
    return extracted

def ingest(paths: list[Path]) -> ImportResult:
    result = ImportResult(**SOURCE, status="imported")
    for path in paths:
        try:
            text = read_text(path)
            lines = text.splitlines()
            headings = []
            for i, line in enumerate(lines):
                match = CHAPTER.match(line)
                if not match:
                    continue
                title = next((candidate.strip() for candidate in lines[i + 1:] if candidate.strip()), None)
                if title:
                    headings.append((match.group(1), title))
            if not headings: raise ValueError("No reliably identifiable section headings found; no records emitted")
            if path.suffix.lower() == ".pdf":
                vectors = extract_vector_table(path)
                if not vectors:
                    raise ValueError("Could not reliably resolve RAND Table 5.1 category/vector layout")
                for category, title in vectors:
                    result.records.append(record(SOURCE, {"table":"5.1", "category":category, "vector":title},
                        section_id="5.1", title=title, category=category,
                        source_file=path.name))
            for section_id, title in headings:
                # Keep only source-authored chapter metadata; never copy the report prose.
                result.records.append(record(SOURCE, {"chapter":section_id,"title":title},
                    section_id=section_id, title=title,
                    category="report_chapter", source_file=path.name))
            result.imported_files.append(path.name)
        except Exception as exc: result.parsing_errors.append(ParseIssue(file=path.name, message=str(exc)))
    result.unmapped_records = sum(not item.reference_id for item in result.records)
    result.missing_metadata = missing_counts(result.records)
    if not paths: result.status = "unavailable"
    elif result.parsing_errors and not result.records: result.status = "parse_error"
    return result
