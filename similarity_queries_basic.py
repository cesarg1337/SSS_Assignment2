"""similarity_queries_basic: Contains the initial basic similarity queries for
SSS assignment 2 on the Morefixes dataset.
Date of last change: 5/12.
Part of SSS Assignment 2."""

# Necessary imports 
import json
import psycopg 

import sys


# Generating pairs to check
from itertools import combinations

# Loading the database :)
from load_database import connection

# Similarity measures
from similarity_measures import exact_line_similarity, jaccard_similarity

from pathlib import Path 


def load_top_vuln(conn, num_CWEs=10, min_score=100):
    """load_top_vuln: Load all the patches for the top Num_CWEs CWES,
    with minimum score >= min_score."""
    all_candidates = []

    # Get the top <Num_CWEs> CWE vulnerability types.
    cwe_top = conn.execute(
        f"""SELECT cwe_id, COUNT(DISTINCT cve_id) AS cve_count
        FROM public.cwe_classification
        WHERE cwe_id ~ '^CWE-[0-9]+$'
        GROUP BY cwe_id
        ORDER BY cve_count DESC, cwe_id
        LIMIT {num_CWEs};
        """).fetchall()

    # Interesting

    # See how many vulnerabilities there are for each CWE
    for i in range(len(cwe_top)):
        cwe_id = cwe_top[i]['cwe_id']

        # Get all CVEs for this specific cwe: where the 
        # score is >= 100.
        candidates = conn.execute(
            f"""
            SELECT f.cve_id, f.repo_url, f.hash, f.score
            FROM public.cwe_classification AS cw
            JOIN public.fixes AS f ON f.cve_id = cw.cve_id
            WHERE cw.cwe_id = '{cwe_id}'
            AND EXISTS (
                SELECT 1    
                FROM public.file_change AS fc
                WHERE fc.hash = f.hash
                    AND fc.diff IS NOT NULL
                    AND fc.diff <> ''
            ) AND f.score >= {min_score}
            ORDER BY f.score DESC
            """
        ).fetchall()

        all_candidates.append({cwe_id: candidates})

    return all_candidates


def matches_hash_repo(candidate_set, new_candidate):
    """matches_hash_repo: Check if the new candidate already matches 
    existing candidate commit hashes or repo URLs.""" 
    for i in candidate_set:
        # If the hash or repo_url matches, return True. Otherwise return False!
        if new_candidate[0] == i[0] or new_candidate[1] == i[1]:
            return True 

    return False

def filter_query1(conn, all_candidates):
    """filter_query1: Filter for the first set of attributes.
    Filter on: Equivalent CVE_ID, programming language. Different: hash (commit).
    Return: for each (CVE_ID, programming_language) the associated commits (not in the same repo),
    that are unique in commit hash and repo url (thus tuple of commit id and repo url)."""

    print("[*] Doing query 1...")

    resulting_pairs = {}

    # Filter on CWE_ID
    for cwe_dict in all_candidates:

        # Filter on candidates themselves
        for cwe_id, candidates in cwe_dict.items():
            for candidate in candidates:

                # Get candidate hash
                cand_hash = candidate["hash"]

                # All unique (not NULL) programming languages for one commit 
                lan = conn.execute(f"""
                SELECT DISTINCT programming_language FROM
                public.file_change WHERE hash = '{cand_hash}'
                AND programming_language IS NOT NULL""").fetchall()


                # Tuple!!
                new_candidate = (candidate["hash"], candidate["repo_url"])

                # For each language create the pair
                for language in lan:

                    attr_key = (candidate["cve_id"], language["programming_language"])

                    if attr_key not in resulting_pairs:
                        resulting_pairs[attr_key] = set()

                    resulting_pairs[attr_key].add(new_candidate)
                    

    return resulting_pairs


def get_files_diff(conn, hash, language):
    """get_files_diff: Retrieve changed files containing deleted lines."""

    files = conn.execute(f"""
        SELECT file_change_id, filename, diff
        FROM public.file_change
        WHERE hash = '{hash}'
            AND programming_language = '{language}'
            AND diff IS NOT NULL
            AND diff <> ''
            AND num_lines_deleted > 0
        """).fetchall()

    return files


def extract_removed_code(diff):
    """extract_removed_code: Given the diff extract the code 
    that was removed."""

    removed_lines = []
    inHunk = False

    for line in diff.splitlines():

        if line.startswith("@@"):
            inHunk = True

        # CODE REMOVED!!!
        elif inHunk and line.startswith("-"):
            # Remove the -!
            removed_lines.append(line[1:])

    return "\n".join(removed_lines)


def get_pairs(resulting_sets):
    """get_pairs: Return all commit pairs."""

    pairs = []

    for key, commits in resulting_sets.items():

        # Look at all combinations of commits
        for commit1, commit2 in combinations(commits, 2):

            # Check matching of hash and repo url.
            if commit1[0] != commit2[0] and commit1[1] != commit2[1]:
                pairs.append((key, commit1, commit2))

    return pairs


def compare_similarity(pairs):
    """compare_similarity: Compare the similarity between pairs of commits."""
    
    for key, commit1, commit2 in pairs:

        cve_id, language = key

        hash1, repo1 = commit1
        hash2, repo2 = commit2

        # Retrieve changed files for both commits
        files1 = get_files_diff(conn, hash1, language)
        files2 = get_files_diff(conn, hash2, language)

        # Compare every file from commit1 with every file from commit2
        for file1 in files1:
            for file2 in files2:

                code1 = extract_removed_code(file1["diff"])
                code2 = extract_removed_code(file2["diff"])

                # Ignore empty or only whitespace (stupid) code snippets!!
                if not code1.strip() or not code2.strip():
                    continue

                # TODO: calculate similarity
                # FOR NOW: USE SIMILARITY MEASURE 1
                # (exact_line_similarity)
                # FROM similarity_measures
                if exact_line_similarity(code1, code2):
                    print("*** Similar code snippets found ***")
                    print(f"Commits: {commit1}, {commit2}")
                    print(f"* Vulnerable Code Snippet for commit {commit1} (Removed Code)")
                    print(code1)
                    print("\n\n")
                    print(f"* Vulnerable Code Snippet for commit {commit2} (Removed Code)")
                    print(code2)




if __name__ == "__main__":
    try:
        num_cwes = int(sys.argv[1])

    except:
        print(f"Usage: {sys.argv[0]} <number of CWEs to check>")
        exit()

    # ContextManager - Remember Multimedia Systems?!
    with connection() as conn:

        # First get all candidate commits for each CWE-ID
        all_candidates = load_top_vuln(conn, num_CWEs=1)

        # Then filter based on CVE_ID, programming_language being equivalent
        # And hash, repo_url being different.
        # (The latter to avoid the same commit with forked projects, 
        #  or multiple commits for one fix.)
        res = filter_query1(conn, all_candidates)

        # Having the result - now finally get the set of all pairs to check 
        pairs = get_pairs(res)

        # For all pairs: now check the similarity using the helper fct.
        compare_similarity(pairs)



