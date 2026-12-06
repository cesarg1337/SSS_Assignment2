Get possible candidates from GitHub using the Repository Search API tool, this limits results to first 1000 but that should be sufficient for a demo and proof of concept.

I used the GitHub CLI tool (gh) and all instructions follow, so ensure you have it installed on a Linux system (done in Ubuntu 26.04 LTS).

Authenticate:
```bash
gh auth status

# If not logged in
gh auth login
```

Get the names of the repositories (make sure to modify the parameters to match!):
```bash
gh api search/repositories -X GET \
  -f q='language:php
        pushed:>2026-06-01
        stars:10..1000
        archived:false
        size:<50000' \
  -f per_page=100 \
  --paginate \
  --jq '.items[].full_name' > repos.txt

wc -l repos.txt
head -5 repos.txt
```

Shallow clone the repositories to prepare for search:
```bash
mkdir -p cloned_repos
while IFS= read -r repo; do
  dest="cloned_repos/${repo//\//_}"
  [ -d "$dest/.git" ] && continue
  git clone --depth 1 --single-branch "https://github.com/$repo" "$dest" \
  2>>clone.log || echo "FAILED $repo" >> clone-failures.txt
done < repos.txt

du -sh tmp_repos
ls cloned_repos | wc -l
```

You'll need the semgrep tool:
```bash
uv tool install semgrep
```

Ensure that you have the rules for filtering (obtained manually or otherwise) in a \"rules\" folder as yaml files, and validate these rules (assumed file name is cweX) before continuing for sanity:
```bash
uvx semgrep --validate --config rules/cweX.yaml
```
Additionally, it is recommended to try verifying that the rules hit the vulnerable code of this nature and misses on fixed code.

Then following the completing of shallow cloning for all repositories run the semgrep:
```bash
uvx semgrep --config rules/cweX.yaml cloned_repos --json -o results.json
```
