from pathlib import Path

from load_database import connection


GREEN = "\033[92m"
RED = "\033[91m"
RESET = "\033[0m"


def print_cwe_report(
        cwe: int = 502,
        min_score: int = 70,
    ) -> None:
    # Setup the exact format for easier use
    cwe_id = f"CWE-{cwe}"

    with connection() as conn:
        # Information about cwe, quit if doesn't exist
        info = conn.execute(
            """
            SELECT cwe_id, cwe_name, description, url
            FROM cwe
            WHERE cwe_id = %s;
            """,
            (cwe_id,),
        ).fetchone()
        if info is None:
            print(f"{cwe_id} not found")
            return

        # Information about CVE counts and fixes
        totals = conn.execute(
            """
            SELECT
                COUNT(DISTINCT f.cve_id) AS cves,
                COUNT(DISTINCT f.hash) AS fixes,
                COUNT(DISTINCT f.repo_url) AS repos
            FROM cwe_classification AS cw
            JOIN fixes AS f ON f.cve_id = cw.cve_id
            WHERE cw.cwe_id = %s
              AND f.score >= %s;
            """,
            (cwe_id, min_score),
        ).fetchone()

        # Programming languages counts per CVE
        languages = conn.execute(
            """
            SELECT
                fc.programming_language AS language,
                COUNT(DISTINCT f.cve_id) AS cves,
                COUNT(DISTINCT f.hash) AS fixes,
                COUNT(DISTINCT f.repo_url) AS repos,
                COUNT(*) AS file_changes
            FROM cwe_classification AS cw
            JOIN fixes AS f ON f.cve_id = cw.cve_id
            JOIN file_change AS fc ON fc.hash = f.hash
            WHERE cw.cwe_id = %s
              AND f.score >= %s
              AND fc.programming_language IS NOT NULL
            GROUP BY fc.programming_language
            ORDER BY cves DESC, language;
            """,
            (cwe_id, min_score),
        ).fetchall()

    # Print the extracts
    print(f"\n{info['cwe_id']}: {info['cwe_name']}")
    print(f"URL: {info['url']}")
    print(f"Score threshold: >= {min_score}")
    print(f"Description: {(info['description'] or '')}")

    print(
        f"\nTotals: {totals['cves']} CVEs, "
        f"{totals['fixes']} fix commits, "
        f"{totals['repos']} repositories"
    )

    print("\nLanguage distribution:")
    print(f"{'Language':<20} {'CVEs':>6} {'Fixes':>6} {'Repos':>6} {'Files':>7}")
    for row in languages:
        print(
            f"{row['language']:<20} "
            f"{row['cves']:>6} "
            f"{row['fixes']:>6} "
            f"{row['repos']:>6} "
            f"{row['file_changes']:>7}"
        )


def find_patches(
        cwe: int = 502,
        min_score: int = 65,
        languages: list[str] | None = None,
        verbose: bool = True,
    ) -> list[Path]:
    # Setups
    there = []
    langs = ""
    languages = languages or ["Java","Python","PHP"]
    for language in languages:
        langs += f",'{language}'"
    langs = langs[1:]

    query = f"""
        SELECT DISTINCT
            f.cve_id AS cve_id,
            f.repo_url AS url,
            f.hash AS hash,
            f.score AS score,
            fc.programming_language AS language
        FROM cwe_classification AS cw
        JOIN fixes AS f ON f.cve_id = cw.cve_id
        JOIN file_change AS fc ON fc.hash = f.hash
        WHERE cw.cwe_id = 'CWE-{cwe}'
        AND f.score >= {min_score}
        AND fc.programming_language IN ({langs});
    """
    with connection() as conn:
        all = conn.execute(query).fetchall()
    if verbose and len(all) > 0:
        print(f"There?\t|{"Language":<16} {"CVE ID":^16} {"File name":>16}")
        last_language = ""

    for row in sorted(all, key=lambda x: x["language"]):
        file = f"{row["url"].split("://")[1].replace('/', '_')}_{row["hash"]}.patch"
        path = Path(f"../patch-files/{file}")
        exists = path.exists()
        if exists:
            there.append(path)

        # Printing
        if verbose:
            if row["language"] != last_language:
                print(f"------\t+{'-' * 50}")
                last_language = row["language"]
            print(
                f"{GREEN}Exists{RESET}" 
                if exists
                else f"{RED}Missing{RESET}",
                end="\t|"
            )
            print(f"{row["language"]:<16} {row["cve_id"]:^16}\t{file:>16}")

    if verbose:
        print(f"Total patches: {len(all)}, file exists: {len(there)}")
    return there

if __name__ == "__main__":
    # print_cwe_report()
    there = find_patches(verbose=False, languages=["Python"])
