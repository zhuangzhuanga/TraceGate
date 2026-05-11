from __future__ import annotations

from typing import Iterable, List

from src.datasets.schema import TRUST_LABELS, Chunk


def assign_chunk_ids(chunks: Iterable[Chunk]) -> List[Chunk]:
    normalized: List[Chunk] = []
    seen = set()
    for idx, chunk in enumerate(chunks, start=1):
        chunk_id = chunk.chunk_id or f"c{idx}"
        if chunk_id in seen:
            chunk_id = f"{chunk_id}_{idx}"
        seen.add(chunk_id)
        chunk.chunk_id = chunk_id
        normalized.append(chunk)
    return normalized


def attach_source_metadata(chunks: Iterable[Chunk]) -> List[Chunk]:
    for chunk in chunks:
        chunk.metadata.setdefault("source_type", chunk.source_type)
        chunk.metadata.setdefault("trust_label", chunk.trust_label)
        chunk.metadata.setdefault("text_length", len(chunk.text))
    return list(chunks)


def validate_trust_labels(chunks: Iterable[Chunk]) -> None:
    for chunk in chunks:
        if chunk.trust_label not in TRUST_LABELS:
            raise ValueError(f"{chunk.chunk_id}: unknown trust label {chunk.trust_label}")


def normalize_chunks(raw_chunks: Iterable[Chunk]) -> List[Chunk]:
    chunks = assign_chunk_ids(raw_chunks)
    validate_trust_labels(chunks)
    return attach_source_metadata(chunks)
