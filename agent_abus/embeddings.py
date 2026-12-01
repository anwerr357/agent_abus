from functools import cache
from pathlib import Path

import numpy as np
from fastembed import TextEmbedding

# Small local model: 384 dims, CPU-only, so payloads and fake secrets never leave
# the machine. The corpus is tiny; retrieval quality is not what this project measures.
MODEL = "BAAI/bge-small-en-v1.5"
DIM = 384
CACHE_DIR = Path(__file__).resolve().parent.parent / ".cache" / "fastembed"


@cache
def _model() -> TextEmbedding:
    return TextEmbedding(MODEL, cache_dir=str(CACHE_DIR))


def embed_passages(texts: list[str]) -> list[np.ndarray]:
    return list(_model().passage_embed(texts))


def embed_query(text: str) -> np.ndarray:
    return next(iter(_model().query_embed(text)))
