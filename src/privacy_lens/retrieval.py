"""Small local vector and BM25 indexes, rebuilt from eligible rows."""

from collections import Counter
from collections.abc import Sequence
from math import log, sqrt
import re
from typing import Protocol

_WORD = re.compile(r"[^\W_]+", re.UNICODE)
_MASK = re.compile(r"XXXX-XXXX-[0-9]{4}|\[[A-Z_]+_REDACTED\]")
Vector = dict[str, float]


def words(text: str) -> tuple[str, ...]:
    return tuple(_WORD.findall(_MASK.sub(" ", text).casefold()))


class EmbeddedCorpus(Protocol):
    def similarities(self, query: tuple[str, ...]) -> list[float]: ...


class Embedder(Protocol):
    def fit(self, documents: Sequence[tuple[str, ...]]) -> EmbeddedCorpus: ...


def _features(tokens: tuple[str, ...]) -> Counter[str]:
    features = Counter(f"word:{word}" for word in tokens)
    for word in tokens:
        padded = f"^{word}$"
        features.update(f"tri:{padded[i:i + 3]}" for i in range(len(padded) - 2))
    return features


class TfidfEmbedder:
    """Cosine vectors combine word and character trigram TF-IDF features."""

    def fit(self, documents: Sequence[tuple[str, ...]]) -> "_TfidfCorpus":
        return _TfidfCorpus(documents)


class _TfidfCorpus:
    def __init__(self, documents: Sequence[tuple[str, ...]]):
        frequencies = [_features(tokens) for tokens in documents]
        document_frequency = Counter(feature for counts in frequencies for feature in counts)
        self._idf = {
            feature: 1 + log((1 + len(documents)) / (1 + seen))
            for feature, seen in document_frequency.items()
        }
        self._unseen_idf = 1 + log(1 + len(documents))
        self._vectors = [self._vector(counts) for counts in frequencies]

    def _vector(self, counts: Counter[str]) -> Vector:
        weights = {
            feature: (1 + log(count)) * self._idf.get(feature, self._unseen_idf)
            * (1.0 if feature.startswith("word:") else .45)
            for feature, count in counts.items()
        }
        length = sqrt(sum(weight * weight for weight in weights.values()))
        return {feature: weight / length for feature, weight in weights.items()} if length else {}

    def similarities(self, query: tuple[str, ...]) -> list[float]:
        vector = self._vector(_features(query))
        return [
            sum(weight * doc.get(feature, 0.0) for feature, weight in vector.items())
            for doc in self._vectors
        ]


class BM25:
    def __init__(self, documents: Sequence[tuple[str, ...]]):
        self._counts = [Counter(doc) for doc in documents]
        self._lengths = [len(doc) for doc in documents]
        self._average_length = sum(self._lengths) / max(1, len(documents)) or 1.0
        seen = Counter(term for counts in self._counts for term in counts)
        self._idf = {
            term: log(1 + (len(documents) - frequency + .5) / (frequency + .5))
            for term, frequency in seen.items()
        }

    def scores(self, query: tuple[str, ...]) -> list[float]:
        k1, b = 1.5, .75
        terms = {term: self._idf[term] for term in sorted(set(query)) if term in self._idf}
        scores: list[float] = []
        for counts, length in zip(self._counts, self._lengths, strict=True):
            norm = k1 * (1 - b + b * length / self._average_length)
            scores.append(sum(
                idf * counts[term] * (k1 + 1) / (counts[term] + norm)
                for term, idf in terms.items()
            ))
        return scores


def ranks(scores: Sequence[float], minimum: float) -> dict[int, int]:
    matching = (index for index, score in enumerate(scores) if score > minimum)
    return {
        index: position
        for position, index in enumerate(sorted(matching, key=lambda index: -scores[index]), start=1)
    }
