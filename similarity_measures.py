"""similarity_measures: Contains all of the similarity measures to
be used for the Morefixes dataset.
Date of last change: 5/12.
Part of SSS Assignment 2."""

import re

def exact_line_similarity(code1, code2, min_threshold=0):
    """exact_line_similarity: Look for exact line matching
    between code1 and code2 (both str!).
    Return True if > 0 (>= 1) lines are the same."""
    lines1 = set(code1.splitlines())
    lines2 = set(code2.splitlines())

    common_lines = lines1.intersection(lines2)

    # Remember something like a } is not good enough!
    # Maybe also want to avoid comments ...

    common_lines = {i for i in common_lines if re.search(r"[a-zA-Z]", i)}

    return len(common_lines) > min_threshold


def jaccard_similarity(code1, code2, sim_threshold=0.5):
    """jaccard_similarity: Look for the Jaccard similarity
    between code1 and code2 (both str!):
    if higher than threshold, return True. Otherwise False."""

    # Avoid empty and spaces!!
    lines1 = {line.strip() for line in code1.splitlines() if line.strip()}
    lines2 = {line.strip() for line in code2.splitlines() if line.strip()}

    # Get intersection and union
    intersection = lines1.intersection(lines2)
    union = lines1.union(lines2)

    # Avoid DivisionByZeroError!
    if len(union) == 0:
        return False

    # Return if Jaccard Similarity has at least certain threshold
    return len(intersection) / len(union) >= sim_threshold


def get_intersection(code1, code2):
    """get_intersection: Return the intersection of code1 and code2."""

    # Avoid empty and spaces!!
    lines1 = {line.strip() for line in code1.splitlines() if line.strip()}
    lines2 = {line.strip() for line in code2.splitlines() if line.strip()}

    intersection = lines1.intersection(lines2)

    return "\n".join(sorted(intersection))
    