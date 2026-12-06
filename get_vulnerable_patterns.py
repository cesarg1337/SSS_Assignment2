"""similarity_queries_basic: Contains the initial basic similarity queries for
SSS assignment 2 on the Morefixes dataset.
Date of last change: 6/12.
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
from similarity_measures import exact_line_similarity, jaccard_similarity, get_intersection

from pathlib import Path 



# The data structure we use to store the actual vulnerable patterns
# Idea: (<Language>, <Pattern>): {CVE_ID, hash, repo, filename_changed}
vulnerable_patterns = {}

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
    that are unique in commit hash and repo url (thus tuple of commit id and repo url).
    """

    print("[*] Doing query 1...")
    print("Matching: [CWE_ID, CVE_ID, language]")
    print("Different: [commit_hash, repo_url]")
    print("\n")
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


def filter_query2(conn, all_candidates):
    """filter_query2: Filter for the second set of attributes.
    Filter on: Matching CWE_ID, programming language, filename. Different: CVE_ID, commit_hash, repo_url.
    """
    print("[*] Doing query 2...")
    print("Matching: [CWE_ID, language, filename]")
    print("Different: [CVE_ID, commit_hash, repo_url]")

    resulting_pairs = {}

    for cwe_dict in all_candidates:
        for cwe_id, candidates in cwe_dict.items():
            for candidate in candidates:

                cand_hash = candidate["hash"]

                files = conn.execute(f"""
                    SELECT DISTINCT programming_language, filename
                    FROM public.file_change
                    WHERE hash = '{cand_hash}'
                        AND programming_language IS NOT NULL
                        AND filename IS NOT NULL
                        AND diff IS NOT NULL
                        AND diff <> ''
                        AND num_lines_deleted > 0
                    """).fetchall()

                # Tuple!!
                new_candidate = (candidate["cve_id"], candidate["hash"], candidate["repo_url"])

                # For each file create the pair
                for file in files:

                    attr_key = (cwe_id, file["programming_language"], file["filename"])

                    if attr_key not in resulting_pairs:
                        resulting_pairs[attr_key] = set()

                    resulting_pairs[attr_key].add(new_candidate)

    return resulting_pairs


def get_pairs2(resulting_sets):
    """get_pairs2: Get the pairs for query2 for the resulting candidates."""

    pairs = []

    for key, commits in resulting_sets.items():

        for commit1, commit2 in combinations(commits, 2):
            if (commit1[0] != commit2[0] and commit1[1] != commit2[1] and commit1[2] != commit2[2]):
                pairs.append((key, commit1, commit2))

    return pairs


def get_files_diff2(conn, hash, pr, filename):
    """get_files_diff2: Get the diff in files accordingly for query 2!
    For hash, pr, filename."""
    f = conn.execute(f"""
        SELECT file_change_id, filename, diff
        FROM public.file_change
        WHERE hash = '{hash}'
            AND programming_language = '{pr}'
            AND filename = '{filename}'
            AND diff IS NOT NULL
            AND diff <> ''
            AND num_lines_deleted > 0
        """).fetchall()

    return f



def get_vulnerable_patterns2(pairs, similarity="exact"):
    """get_vulnerable_patterns2: Get the vulnerable patterns for query 2."""
    global vulnerable_patterns

    for key, commit1, commit2 in pairs:

        cwe_id, language, filename = key

        cve_id1, hash1, repo1 = commit1
        cve_id2, hash2, repo2 = commit2

        # Retrieve changed files for both commits
        files1 = get_files_diff2(conn, hash1, language, filename)
        files2 = get_files_diff2(conn, hash2, language, filename)

        for file1 in files1:
            for file2 in files2:

                code1 = extract_removed_code(file1["diff"])
                code2 = extract_removed_code(file2["diff"])

                if not code1.strip() or not code2.strip():
                    continue

                if similarity == "exact":
                    if exact_line_similarity(code1, code2):

                        res_inters = get_intersection(code1, code2)
                        res_key = (language, res_inters)

                        if res_key not in vulnerable_patterns:
                            vulnerable_patterns[res_key] = set()

                        vulnerable_patterns[res_key].add((cve_id1, hash1, repo1, file1["file_change_id"]))

                        vulnerable_patterns[res_key].add((cve_id2, hash2, repo2, file2["file_change_id"]))

                elif similarity == "jaccard":
                    if jaccard_similarity(code1, code2, 0.2):

                        res_inters = get_intersection(code1, code2)
                        res_key = (language, res_inters)

                        if res_key not in vulnerable_patterns:
                            vulnerable_patterns[res_key] = set()

                        vulnerable_patterns[res_key].add(
                            (cve_id1, hash1, repo1, file1["file_change_id"])
                        )

                        vulnerable_patterns[res_key].add(
                            (cve_id2, hash2, repo2, file2["file_change_id"])
                        )

    return vulnerable_patterns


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



def get_vulnerable_patterns(pairs, similarity="exact"):
    """get_vulnerable_patterns: Return and update the vulnerable patterns 
    (global) after using similarity (str): says which similarity measure to use.
    For query 1!"""
    
    global vulnerable_patterns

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

                # 2 similarity measures! exact and jaccard.
                if similarity == "exact":
                    if exact_line_similarity(code1, code2):
                        res_inters = get_intersection(code1, code2)
                        res_key = (language, res_inters)
                        if not res_key in vulnerable_patterns.keys():
                            vulnerable_patterns[res_key] = set()

                        # Add for both commits (if not already there!) the <CVE_ID, commit ID, file_ID>
                        vulnerable_patterns[res_key].add((cve_id, hash1, repo1, file1["file_change_id"]))
                        vulnerable_patterns[res_key].add((cve_id, hash2, repo2, file2["file_change_id"]))


                elif similarity == "jaccard":
                    if jaccard_similarity(code1, code2, 0.2):
                        res_inters = get_intersection(code1, code2)
                        res_key = (language, res_inters)
                        if not res_key in vulnerable_patterns.keys():
                            vulnerable_patterns[res_key] = set()

                        # Add for both commits (if not already there!) the <CVE_ID, commit ID, file_ID>
                        vulnerable_patterns[res_key].add((cve_id, hash1, repo1, file1["file_change_id"]))
                        vulnerable_patterns[res_key].add((cve_id, hash2, repo2, file2["file_change_id"]))


    return vulnerable_patterns



def convert_patterns(vulnerable_patterns):
    """convert_patterns: convert to correct stupid format so we can let 
    JSON write it to ofile."""
    converted = {}

    for i, (key, occurrences) in enumerate(vulnerable_patterns.items()):

        language, pattern = key

        converted[i] = {
            "language": language,
            "pattern": pattern,
            "occurrences": [
                {
                    "cve_id": cve_id,
                    "hash": commit_hash,
                    "repo_url": repo_url,
                    "file_change_id": file_change_id
                }
                for cve_id, commit_hash, repo_url, file_change_id in occurrences
            ]
        }

    return converted


if __name__ == "__main__":
    try:
        num_cwes = int(sys.argv[1])
        similarity_measures = list(sys.argv[2].split(","))
        output_file = str(sys.argv[3])

    except:
        print(f"Usage: {sys.argv[0]} <number of CWEs to check> <similarity measures (csv)> <output file to write to>")
        exit()

    # ContextManager - Remember Multimedia Systems?!
    with connection() as conn:

        # First get all candidate commits for each CWE-ID
        all_candidates = load_top_vuln(conn, num_CWEs=num_cwes)

        # Then filter based on CVE_ID, programming_language being equivalent
        # And hash, repo_url being different.
        # (The latter to avoid the same commit with forked projects, 
        #  or multiple commits for one fix.)
        res_query1 = filter_query1(conn, all_candidates)
        

        # Also for query 2!
        res_query2 = filter_query2(conn, all_candidates)

        # Having the result - now finally get the set of all pairs to check 
        pairs_query1 = get_pairs(res_query1)

        pairs_query2 = get_pairs2(res_query2)

        # For all pairs: now check the similarity using the helper fct.
        for sim in similarity_measures:
            print(f"[*] Obtaining vulnerable patterns using {sim} similarity.")
            get_vulnerable_patterns(pairs_query1, sim)
            get_vulnerable_patterns2(pairs_query2, sim)

            print("Done.")

        
        # Write to file: first gotta convert to 
        with open(output_file, "w") as ofile:
            json.dump(convert_patterns(vulnerable_patterns), ofile, indent=4)

        print(f"[*] Wrote all recorded vulnerable patterns for query 1 to {output_file}.")

        
        


