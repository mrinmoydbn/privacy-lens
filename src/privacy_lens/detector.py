"""Explainable Indian PII detection with offsets into the original text."""

import re
from time import perf_counter

from privacy_lens.schemas import Count, Entity, Model, PIISpan
from privacy_lens.verhoeff import valid_checksum

# Dots are allowed within addresses but never as the final character.
_LOCAL = r"[A-Za-z0-9][A-Za-z0-9_.+-]*"
_ADDRESS_START = r"(?<![\w@.+-])"
_UPI_HANDLES = frozenset({
    "upi", "ybl", "ibl", "axl", "paytm", "apl", "oksbi", "okaxis", "okicici",
    "okhdfcbank", "sbi", "hdfcbank", "icici", "axisbank", "kotak", "indus",
    "pingpay", "yesbank", "waaxis", "wahdfcbank", "waicici", "wasbi", "jupiteraxis",
})
_AADHAAR = re.compile(r"(?<!\w)(?:[0-9]{12}|[0-9]{4}([ -])[0-9]{4}\1[0-9]{4})(?!\w)")
_UPI = re.compile(rf"{_ADDRESS_START}(?P<value>{_LOCAL})@(?P<handle>[A-Za-z0-9]+)(?![\w@-]|\.\w)")
_NAME_PART = r"[A-Z](?:[a-z]+(?:[-'][A-Z]?[a-z]+)?|[-'][A-Z]?[a-z]+)"
_NAME = re.compile(
    rf"(?<!\w)(?:(?i:customer|patient|employee|applicant|account holder|name)[ \t]*:[ \t]*"
    rf"|(?i:Mr|Ms|Mrs|Dr)\.?[ \t]+)"
    rf"(?P<name>{_NAME_PART}(?:[ \t]+{_NAME_PART}){{1,2}})(?![\w'-])"
)
_RULES: tuple[tuple[Entity, float, re.Pattern[str]], ...] = (
    (Entity.PAN, .99, re.compile(r"(?<!\w)[A-Z]{3}[PCHABGJLFT][A-Z][0-9]{4}[A-Z](?!\w)")),
    (Entity.IFSC, .98, re.compile(r"(?<!\w)[A-Z]{4}0[A-Z0-9]{6}(?!\w)")),
    (Entity.EMAIL, .99, re.compile(
        rf"{_ADDRESS_START}{_LOCAL}@[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*"
        r"(?:\.[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*)*\.[A-Za-z]{2,63}(?![\w@-]|\.\w)"
    )),
    (Entity.IN_PHONE, .94, re.compile(
        r"(?<![\w+])(?:\+91[ -]?|0091[ -]?|91[ -])?[6-9][0-9]{4}[ -]?[0-9]{5}(?!\w)"
    )),
)


def detect_pii(text: str) -> tuple[PIISpan, ...]:
    candidates: list[PIISpan] = []
    for entity, confidence, pattern in _RULES:
        candidates.extend(
            PIISpan(entity=entity, start=m.start(), end=m.end(), confidence=confidence)
            for m in pattern.finditer(text)
        )

    for match in _AADHAAR.finditer(text):
        digits = match.group().replace(" ", "").replace("-", "")
        if valid_checksum(digits):
            candidates.append(PIISpan(
                entity=Entity.AADHAAR, start=match.start(), end=match.end(), confidence=1
            ))

    for match in _UPI.finditer(text):
        if match["handle"].lower() in _UPI_HANDLES:
            candidates.append(PIISpan(
                entity=Entity.UPI_ID, start=match.start(), end=match.end(), confidence=.99
            ))

    known_names = {tuple(m["name"].casefold().split()) for m in _NAME.finditer(text)}
    if known_names:
        # Repeated mentions in the same message can lack the identifying label.
        words = list(re.finditer(r"[^\W\d_]+(?:[-'][^\W\d_]+)*", text))
        for index in range(len(words)):
            for length in (3, 2):
                parts = words[index:index + length]
                if len(parts) != length or tuple(part.group().casefold() for part in parts) not in known_names:
                    continue
                if all(text[left.end():right.start()].isspace() for left, right in zip(parts, parts[1:])):
                    candidates.append(PIISpan(
                        entity=Entity.PERSON_NAME, start=parts[0].start(), end=parts[-1].end(), confidence=.75
                    ))
                    break

    # An address is a single span even when its local part resembles another identifier.
    addresses = {Entity.UPI_ID, Entity.EMAIL}
    ranked = sorted(
        candidates,
        key=lambda s: (s.entity not in addresses, -s.confidence, s.start, s.start - s.end, s.entity),
    )
    occupied = bytearray(len(text))
    accepted: list[PIISpan] = []
    for span in ranked:
        if not any(occupied[span.start:span.end]):
            occupied[span.start:span.end] = b"\x01" * (span.end - span.start)
            accepted.append(span)
    return tuple(sorted(accepted, key=lambda s: s.start))


class Scores(Model):
    precision: float
    recall: float
    f1: float
    true_positives: Count
    false_positives: Count
    false_negatives: Count


class BenchmarkReport(Model):
    per_entity: dict[Entity, Scores]
    structured: Scores
    documents: int
    latency_ms_per_document: float


Annotation = tuple[Entity, str]
BenchmarkCase = tuple[str, tuple[Annotation, ...]]
SpanKey = tuple[Entity, int, int]


def _scores(tp: int, fp: int, fn: int) -> Scores:
    return Scores(
        precision=tp / (tp + fp) if tp + fp else 0.0,
        recall=tp / (tp + fn) if tp + fn else 0.0,
        f1=2 * tp / (2 * tp + fp + fn) if tp + fp + fn else 0.0,
        true_positives=tp, false_positives=fp, false_negatives=fn,
    )


def evaluate_detector(cases: tuple[BenchmarkCase, ...] | None = None) -> BenchmarkReport:
    from privacy_lens.benchmark import BENCHMARK

    selected = BENCHMARK if cases is None else cases
    counts = {entity: [0, 0, 0] for entity in Entity}
    elapsed = 0.0
    for text, annotations in selected:
        expected: set[SpanKey] = set()
        for entity, value in annotations:
            start = text.index(value)
            if text.find(value, start + 1) >= 0:
                raise ValueError("ambiguous benchmark annotation")
            expected.add((entity, start, start + len(value)))
        started = perf_counter()
        detections = detect_pii(text)
        elapsed += perf_counter() - started
        actual = {(span.entity, span.start, span.end) for span in detections}
        for index, outcomes in enumerate((actual & expected, actual - expected, expected - actual)):
            for entity, _, _ in outcomes:
                counts[entity][index] += 1

    structured = [count for entity, count in counts.items() if entity != Entity.PERSON_NAME]
    return BenchmarkReport(
        per_entity={entity: _scores(*count) for entity, count in counts.items()},
        structured=_scores(*(sum(column) for column in zip(*structured, strict=True))),
        documents=len(selected),
        latency_ms_per_document=elapsed * 1000 / len(selected) if selected else 0.0,
    )
