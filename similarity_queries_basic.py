"""similarity_queries_basic: Contains the initial basic similarity queries for
SSS assignment 2 on the Morefixes dataset.
Date of last change: 5/12.
Part of SSS Assignment 2."""

# Necessary imports 
import psycopg 

# Loading the database :)
from load_database import connection

def initial_queries(conn):
    """initial_queries: Contains the initial queries."""


    # Initially look at the top 10 CWEs in this dataset
    Num_CWEs = 10

    # Get the top <Num_CWEs> CWE vulnerability types.
    cwe_top = conn.execute(
        f"""SELECT cwe_id, COUNT(DISTINCT cve_id) AS cve_count
        FROM public.cwe_classification
        WHERE cwe_id ~ '^CWE-[0-9]+$'
        GROUP BY cwe_id
        ORDER BY cve_count DESC, cwe_id
        LIMIT {Num_CWEs};
        """).fetchall()

    # Interesting
    print(f"Top CWEs: {cwe_top}")

    # See how many vulnerabilities there are for each CWE
    for i in range(len(cwe_top)):
        cwe_id = cwe_top[i]['cwe_id']

        # Get amount of pairs for this specific cwe: where the 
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
            ) AND f.score >= 100
            ORDER BY f.score DESC
            """
        ).fetchall()

        print(f"For {cwe_id} there are {len(candidates)} reported fixes.")
    

if __name__ == "__main__":
    with connection() as conn:
        initial_queries(conn)