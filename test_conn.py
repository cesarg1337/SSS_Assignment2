
import psycopg

from pprint import pprint
from psycopg.rows import dict_row

# Setup connection
conn = psycopg.connect(
    host="127.0.0.1",
    port=5432,
    dbname="postgrescvedumper",
    user="postgrescvedumper",
    password="a42a18537d74c3b7e584c769152c3d",
    row_factory=dict_row
)


# Get rows 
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

print(f"Top cwes: {cwe_top}")


for i in range(len(cwe_top)):
    cwe_id = cwe_top[i]['cwe_id']

    # Get amount of pairs for this specific cwe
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
        ) AND f.score >= 100 AND cw.cwe_id ~ '^CWE-[0-9]+$'
        ORDER BY f.score DESC
        """
    ).fetchall()


