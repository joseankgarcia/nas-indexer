"""Bounded, local document conversion for the NAS indexer."""

import codecs
import io
import os
import re
import selectors
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import PurePosixPath
from typing import BinaryIO

EXTENSIONS = {
    "markdown": {".md", ".markdown"}, "text": {".txt", ".text", ".log", ".rst"},
    "docx": {".docx"}, "pdf": {".pdf"},
    "spreadsheet": {".xls", ".xlsx", ".ods", ".csv", ".tsv"},
    "presentation": {".ppt", ".pptx", ".odp", ".key"},
    "document": {".doc", ".odt", ".rtf", ".html", ".htm", ".epub", ".pages"},
    "image": {".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".tif", ".tiff", ".heic"},
    "audio": {".mp3", ".m4a", ".wav", ".flac", ".aac", ".ogg"},
    "video": {".mp4", ".mkv", ".mov", ".webm", ".avi", ".m4v"},
    "archive": {".zip", ".7z", ".gz", ".tgz", ".tar", ".rar", ".xz", ".bz2"},
}
CLASS_BY_EXTENSION = {ext: kind for kind, exts in EXTENSIONS.items() for ext in exts}
WORD_NAMESPACES = (
    "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "http://purl.oclc.org/ooxml/wordprocessingml/main",
)
PDF_TIMEOUT_SECONDS = 30
MAX_ZIP_MEMBERS = 2048
MAX_ZIP_EXPANDED_BYTES = 64 * 1024 * 1024
DOCX_XML_MAX_NODES = 100_000
DOCX_XML_MAX_DEPTH = 256


class _DocxTreeBuilder(ET.TreeBuilder):
    def __init__(self) -> None:
        super().__init__(); self._nodes = 0; self._depth = 0

    def start(self, tag: str, attrs: dict[str, str]) -> ET.Element:
        self._nodes += 1; self._depth += 1
        if self._nodes > DOCX_XML_MAX_NODES or self._depth > DOCX_XML_MAX_DEPTH:
            raise ValueError("DOCX XML exceeds the element count or nesting limit")
        return super().start(tag, attrs)

    def end(self, tag: str) -> ET.Element:
        self._depth -= 1; return super().end(tag)

    def doctype(self, name: str, public_id: str | None, system_id: str | None) -> None:
        raise ValueError("DOCX XML contains a document type declaration")


def _decode_text(data: bytes | bytearray) -> str:
    encoding = "utf-8-sig"
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)): encoding = "utf-32"
    elif data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)): encoding = "utf-16"
    try: content = data.decode(encoding)
    except UnicodeError as error: raise ValueError("text encoding is not UTF-8 or BOM-marked UTF-16/32") from error
    if "\x00" in content: raise ValueError("text contains NUL characters")
    return content


def _docx_text(data: bytes, max_bytes: int) -> str | None:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = archive.infolist()
        if len(members) > MAX_ZIP_MEMBERS: raise ValueError("DOCX archive exceeds the member-count limit")
        if sum(max(0, item.file_size) for item in members) > MAX_ZIP_EXPANDED_BYTES:
            raise ValueError("DOCX archive exceeds the expanded-size limit")
        documents = [item for item in members if item.filename == "word/document.xml"]
        if len(documents) != 1: raise ValueError("DOCX archive must contain one document XML part")
        document = documents[0]
        if document.file_size > max_bytes: return None
        if document.compress_type not in {zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED}:
            raise ValueError("DOCX document XML uses an unsupported compression method")
        if document.flag_bits & 1: raise ValueError("DOCX document XML is encrypted")
        with archive.open(document) as stream: xml = stream.read(max_bytes + 1)
    if len(xml) > max_bytes: return None
    root = ET.fromstring(xml, parser=ET.XMLParser(target=_DocxTreeBuilder()))
    namespace = next((f"{{{ns}}}" for ns in WORD_NAMESPACES if root.tag == f"{{{ns}}}document"), None)
    if namespace is None or (body := root.find(namespace + "body")) is None:
        raise ValueError("DOCX XML is missing the Word document body")
    text = []
    for node in body.iter():
        if node.tag == namespace + "p": text.append("\n")
        elif node.tag == namespace + "t" and node.text: text.append(node.text)
        elif node.tag in {namespace + "br", namespace + "cr"}: text.append("\n")
        elif node.tag == namespace + "tab": text.append("\t")
    return "".join(text)


def _pdf_text(executable: str, data: bytes, max_bytes: int) -> str | None:
    if not os.path.isabs(executable) or os.path.realpath(executable) != executable:
        raise ValueError("PDF extractor must resolve to a trusted absolute executable")
    with os.fdopen(os.memfd_create("nas-indexer-pdf"), "w+b") as source:
        source.write(data); source.seek(0)
        with subprocess.Popen(
            [executable, "-enc", "UTF-8", "-nopgbrk", "-", "-"], stdin=source,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}, start_new_session=True,
        ) as process:
            output = bytearray(); deadline = time.monotonic() + PDF_TIMEOUT_SECONDS
            try:
                assert process.stdout is not None
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not selector.select(remaining): raise ValueError("PDF text extraction timed out")
                        chunk = os.read(process.stdout.fileno(), min(65536, max_bytes + 1 - len(output)))
                        if not chunk: break
                        output.extend(chunk)
                        if len(output) > max_bytes: return None
                if process.wait(timeout=max(0, deadline - time.monotonic())) != 0:
                    raise ValueError("PDF text extraction failed")
            except subprocess.TimeoutExpired as error: raise ValueError("PDF text extraction timed out") from error
            finally:
                if process.poll() is None: process.kill()
    return _decode_text(output)


def _fenced_text(content: str, max_bytes: int) -> str:
    content = content.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    if not content.strip(): return "*No extractable text.*\n"
    backticks = max((len(run[0]) for run in re.finditer(r"`+", content)), default=0)
    tildes = max((len(run[0]) for run in re.finditer(r"~+", content)), default=0)
    fence_character = "`" if backticks <= tildes else "~"
    fence = fence_character * max(3, min(backticks, tildes) + 1)
    result = f"{fence}\n{content}\n{fence}\n"
    return result if len(result.encode("utf-8")) <= max_bytes else "*Metadata only. The extracted text exceeds the output limit.*\n"


def _pdf_metadata(message: str) -> str:
    return f"*Metadata only. {message}*\n"


def pdf_executable() -> str | None:
    candidate = shutil.which("pdftotext") if hasattr(os, "memfd_create") else None
    if candidate is None: return None
    resolved = os.path.realpath(candidate)
    return resolved if os.path.isabs(resolved) and os.access(resolved, os.X_OK) else None


def convert(name: str, source: BinaryIO, max_bytes: int) -> tuple[str, str]:
    """Return classification and bounded Markdown body for an open source."""
    if not 1 <= max_bytes <= 64 * 1024 * 1024: raise ValueError("extraction limit must be between 1 byte and 64 MiB")
    classification = CLASS_BY_EXTENSION.get(PurePosixPath(name).suffix.lower(), "other")
    if classification not in {"markdown", "text", "docx", "pdf"}:
        return classification, "*Metadata only. This file type has no text extractor.*\n"
    executable = pdf_executable() if classification == "pdf" else None
    if classification == "pdf" and executable is None:
        return classification, "*Metadata only. The local PDF extractor is unavailable.*\n"
    data = source.read(max_bytes + 1)
    if len(data) > max_bytes: return classification, "*Metadata only. The file exceeds the extraction limit.*\n"
    if classification == "docx":
        try: content = _docx_text(data, max_bytes)
        except (zipfile.BadZipFile, ET.ParseError, EOFError, LookupError, RuntimeError, zlib.error) as error:
            raise ValueError("DOCX archive or document XML is invalid") from error
    elif executable is not None:
        try:
            content = _pdf_text(executable, data, max_bytes)
        except (OSError, ValueError) as error:
            return classification, _pdf_metadata(f"PDF extraction failed: {error}")
    else: content = _decode_text(data)
    if content is None: return classification, "*Metadata only. The extracted text or XML exceeds the extraction limit.*\n"
    if classification == "pdf" and not content.strip():
        return classification, _pdf_metadata("PDF contains no extractable text.")
    return classification, _fenced_text(content, max_bytes)
