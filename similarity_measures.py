"""similarity_measures: Contains all of the similarity measures to
be used for the Morefixes dataset.
Date of last change: 5/12.
Part of SSS Assignment 2."""

def exact_line_similarity(code1, code2, min_threshold=0):
    """exact_line_similarity: Look for exact line matching
    between code1 and code2 (both str!).
    Return True if > 0 (>= 1) lines are the same."""
    lines1 = set(code1.splitlines())
    lines2 = set(code2.splitlines())

    common_lines = lines1.intersection(lines2)

    return len(common_lines) > min_threshold


def jaccard_similarity(code1, code2):
    """jaccard_similarity: Look for the Jaccard similarity
    between code1 and code2 (both str!)"""

    # Avoid empty and spaces!!
    lines1 = {line.strip() for line in code1.splitlines() if line.strip()}
    lines2 = {line.strip() for line in code2.splitlines() if line.strip()}

    # Get intersection and union
    intersection = lines1.intersection(lines2)
    union = lines1.union(lines2)

    # Avoid DivisionByZeroError!
    if len(union) == 0:
        return 0.0

    # Return Jaccard Similarity
    return len(intersection) / len(union)
